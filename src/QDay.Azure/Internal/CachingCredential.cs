// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.Core;

namespace QDay.Azure.Internal;

/// <summary>
/// Keeps the tokens of one credential in memory, so that every client of one service shares one token. Each client has a pipeline of its own and so a token cache of its own:
/// without this class a scan of 200 vaults asks the credential for the Key Vault token 200 times, and a credential that starts a process for every request (the Azure CLI)
/// would spend most of the run on that. The tokens stay in memory for as long as this object lives; nothing is written anywhere and nothing needs to be disposed.
/// <para>
/// The key of a token is the scopes joined with a space, the tenant (ignoring case) and <see cref="TokenRequestContext.IsCaeEnabled"/>. The parent request ID is for diagnostics only and
/// is not part of the key. A request that has claims always goes to the credential, and its token replaces the cached one of the key. A request for a proof-of-possession token goes to the
/// credential and is neither read from nor written to the cache, because that token is bound to one request.
/// </para>
/// <para>
/// A cached token is handed out while it expires in more than <see cref="MinimumRemainingLifetime"/> and while its refresh time, when it has one, has not passed. The SDK's own bearer-token
/// policy asks for a new token five minutes before the expiry (Azure.Core 1.64.0: <c>AccessTokenCache._tokenRefreshOffset</c>), so a token that this class hands out is never one that the SDK
/// already considers due. Concurrent asynchronous callers of one key share one request to the credential. It is started on the thread pool, not on the caller's
/// <see cref="SynchronizationContext"/>, and run without the cancellation token of any caller: each caller waits with its own token, so one that gives up does not fail the others.
/// A failed request is not kept: the next caller asks again. The synchronous <see cref="GetToken(TokenRequestContext, CancellationToken)"/> reads and writes the same cache and
/// asks the credential itself when it has to; it never waits for a task.
/// </para>
/// <para>
/// This class logs nothing and never puts a token into an exception, a message or a string. What the credential throws passes unchanged.
/// </para>
/// </summary>
internal sealed class CachingCredential : TokenCredential
{
    /// <summary>
    /// How long a token must still be valid for the cache to hand it out. It is longer than the time before expiry at which the SDK asks for a new token (five minutes), so that the
    /// SDK never gets a token that it considers due at once.
    /// </summary>
    internal static readonly TimeSpan MinimumRemainingLifetime = TimeSpan.FromMinutes(10);

    private readonly TokenCredential _inner;
    private readonly TimeProvider _timeProvider;
    private readonly Lock _gate = new();
    private readonly Dictionary<TokenKey, AccessToken> _tokens = [];
    private readonly Dictionary<TokenKey, Task<AccessToken>> _pending = [];

    // Counts the tokens that a request with claims has put into the cache. A request that began before such a token arrived must not overwrite it with an older one.
    private long _replacements;

    /// <summary>Initializes a new instance of the <see cref="CachingCredential"/> class.</summary>
    /// <param name="inner">The credential that is asked when the cache cannot answer.</param>
    /// <param name="timeProvider">The clock that decides whether a token is still valid. It is never the clock of the scoring.</param>
    public CachingCredential(TokenCredential inner, TimeProvider timeProvider)
    {
        ArgumentNullException.ThrowIfNull(inner);
        ArgumentNullException.ThrowIfNull(timeProvider);

        _inner = inner;
        _timeProvider = timeProvider;
    }

    /// <inheritdoc/>
    public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (requestContext.IsProofOfPossessionEnabled)
        {
            return _inner.GetToken(requestContext, cancellationToken);
        }

        var key = TokenKey.Of(requestContext);
        var hasClaims = !string.IsNullOrEmpty(requestContext.Claims);
        long started;
        lock (_gate)
        {
            if (!hasClaims && TryGetValid(key, out var cached))
            {
                return cached;
            }

            started = _replacements;
        }

        var token = _inner.GetToken(requestContext, cancellationToken);
        Store(key, token, hasClaims, started);
        return token;
    }

    /// <inheritdoc/>
    public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (requestContext.IsProofOfPossessionEnabled)
        {
            return _inner.GetTokenAsync(requestContext, cancellationToken);
        }

        var key = TokenKey.Of(requestContext);
        if (!string.IsNullOrEmpty(requestContext.Claims))
        {
            return GetTokenWithClaimsAsync(key, requestContext, cancellationToken);
        }

        Task<AccessToken> load;
        lock (_gate)
        {
            if (TryGetValid(key, out var cached))
            {
                return new ValueTask<AccessToken>(cached);
            }

            if (!_pending.TryGetValue(key, out var pending))
            {
                // The request starts on the thread pool: nothing of it may run on, or be posted to, the caller's SynchronizationContext.
                var started = _replacements;
                pending = Task.Run(() => LoadAsync(key, requestContext, started), CancellationToken.None);
                _pending.Add(key, pending);

                // A request that fails after every caller has stopped waiting must not end as an exception that nobody observed.
                _ = pending.ContinueWith(static task => task.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            }

            load = pending;
        }

        return new ValueTask<AccessToken>(load.WaitAsync(cancellationToken));
    }

    private async ValueTask<AccessToken> GetTokenWithClaimsAsync(TokenKey key, TokenRequestContext requestContext, CancellationToken cancellationToken)
    {
        long started;
        lock (_gate)
        {
            started = _replacements;
        }

        var token = await _inner.GetTokenAsync(requestContext, cancellationToken).ConfigureAwait(false);
        Store(key, token, replace: true, started);
        return token;
    }

    // The request that the callers of one key share. It ends by putting its token into the cache, or by taking itself out of the list of pending requests when it failed.
    private async Task<AccessToken> LoadAsync(TokenKey key, TokenRequestContext requestContext, long started)
    {
        AccessToken token;
        try
        {
            token = await _inner.GetTokenAsync(requestContext, CancellationToken.None).ConfigureAwait(false);
        }
        catch
        {
            lock (_gate)
            {
                _pending.Remove(key);
            }

            throw;
        }

        lock (_gate)
        {
            _pending.Remove(key);
            StoreUnderLock(key, token, replace: false, started);
        }

        return token;
    }

    private void Store(TokenKey key, AccessToken token, bool replace, long started)
    {
        lock (_gate)
        {
            StoreUnderLock(key, token, replace, started);
        }
    }

    // Called under the lock.
    private void StoreUnderLock(TokenKey key, AccessToken token, bool replace, long started)
    {
        if (replace)
        {
            _replacements++;
            _tokens[key] = token;
        }
        else if (started == _replacements)
        {
            _tokens[key] = token;
        }
    }

    // Called under the lock.
    private bool TryGetValid(TokenKey key, out AccessToken token)
    {
        if (_tokens.TryGetValue(key, out token))
        {
            var now = _timeProvider.GetUtcNow();
            if (token.ExpiresOn - now > MinimumRemainingLifetime && (token.RefreshOn is not { } refreshOn || refreshOn > now))
            {
                return true;
            }
        }

        token = default;
        return false;
    }

    private readonly record struct TokenKey(string Scopes, string? TenantId, bool IsCaeEnabled)
    {
        public static TokenKey Of(TokenRequestContext context) =>
            new(string.Join(' ', context.Scopes), context.TenantId?.ToUpperInvariant(), context.IsCaeEnabled);
    }
}
