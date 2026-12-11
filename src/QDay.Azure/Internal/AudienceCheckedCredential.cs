// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.Core;
using Azure.Identity;

namespace QDay.Azure.Internal;

/// <summary>
/// Wraps a credential so that one client can ask it for a token of its own service only. In the clients of QDay the credential that it wraps is the shared token cache
/// (<see cref="CachingCredential"/>), which wraps the caller's credential: the chain is the client, this check, the cache, the caller's credential, so only a scope that passed the check reaches the cache. The scope of a token request is not decided by QDay:
/// a vault's authentication challenge names it, and the SDK checks only that the host of the scope is a parent domain of the vault host, so a challenge can ask for
/// <c>https://azure.net/.default</c> or for two scopes at once. This wrapper closes that, whatever the SDK does: <see cref="GetToken(TokenRequestContext, CancellationToken)"/>
/// and <see cref="GetTokenAsync(TokenRequestContext, CancellationToken)"/> throw <see cref="ReadOnlyGuardException"/> unless the request has exactly one scope and that
/// scope is, compared ordinally, one of the allowed scopes. A request that passes is handed to the credential unchanged (tenant, claims, parent request ID and all):
/// the tenant and the claims of a token request come from the service's challenge, and the wrapper does not look at them.
/// <para>
/// The message of the exception says which client asked and that the scope is not the one of its service. It does not contain the scope: the text comes from a response.
/// A <see cref="ReadOnlyGuardException"/> is a <see cref="QDay.Core.Scanning.ScanIntegrityException"/>, so it is not turned into a skipped entry and it stops the scan,
/// like a refused request. The wrapper holds nothing that needs to be disposed and does not dispose the credential.
/// </para>
/// <para>
/// Not every challenge gets as far as this wrapper. A challenge that names a resource that the vault host does not belong to (for example
/// <c>resource="https://management.azure.com"</c>, or <c>https://management.azure.com@vault.azure.net</c>) is refused by the Key Vault client itself, before the
/// credential is asked, with an <see cref="InvalidOperationException"/>. That is not a refusal of QDay: the vault becomes a skipped entry (<c>Error</c>,
/// <c>UnreadableResponse</c>) and the scan goes on. A challenge that passes the client's own check but asks for another scope than the vault's is refused here and
/// stops the scan. In neither case is the credential asked.
/// </para>
/// <para>
/// What the credential throws is its own failure, not an answer of the service. An exception of the credential for which
/// <see cref="AzureErrors.IsUnreadableAnswer(Exception)"/> is true (for example an <see cref="InvalidOperationException"/>) would be taken for a body that could not be read,
/// because the credential is called from inside the SDK call; it is therefore replaced by an <see cref="AuthenticationFailedException"/> that has it as its inner exception.
/// Everything else passes unchanged: an <see cref="AuthenticationFailedException"/> and its subclasses, a cancellation, a network failure, and anything that is not
/// on the list of <see cref="AzureErrors.IsUnreadableAnswer(Exception)"/> (that is a bug of the credential and must surface as it is).
/// </para>
/// </summary>
internal sealed class AudienceCheckedCredential : TokenCredential
{
    private const string CredentialFailedMessage = "The credential failed to provide a token. See the inner exception.";

    private readonly TokenCredential _inner;
    private readonly string _clientName;
    private readonly string[] _allowedScopes;

    /// <summary>Initializes a new instance of the <see cref="AudienceCheckedCredential"/> class.</summary>
    /// <param name="inner">The credential that is asked when the scope is allowed: in the clients of QDay the shared token cache, which wraps the caller's credential.</param>
    /// <param name="clientName">Names the client in the message of the exception, for example <c>KeyVaultCertificates</c>. It must be plain text of this program, never text from a response.</param>
    /// <param name="allowedScopes">The scopes the client may ask for. At least one.</param>
    public AudienceCheckedCredential(TokenCredential inner, string clientName, IEnumerable<string> allowedScopes)
    {
        ArgumentNullException.ThrowIfNull(inner);
        ArgumentException.ThrowIfNullOrEmpty(clientName);
        ArgumentNullException.ThrowIfNull(allowedScopes);

        _inner = inner;
        _clientName = clientName;
        _allowedScopes = [.. allowedScopes];
        if (_allowedScopes.Length == 0)
        {
            throw new ArgumentException("At least one scope must be allowed.", nameof(allowedScopes));
        }
    }

    /// <inheritdoc/>
    /// <exception cref="ReadOnlyGuardException">The request does not have exactly one scope, or that scope is not an allowed one.</exception>
    /// <exception cref="AuthenticationFailedException">The credential threw an exception that would be taken for an answer that cannot be read; it is the inner exception.</exception>
    public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken)
    {
        Check(requestContext);

        try
        {
            return _inner.GetToken(requestContext, cancellationToken);
        }
        catch (Exception exception) when (AzureErrors.IsUnreadableAnswer(exception))
        {
            throw new AuthenticationFailedException(CredentialFailedMessage, exception);
        }
    }

    /// <inheritdoc/>
    /// <exception cref="ReadOnlyGuardException">The request does not have exactly one scope, or that scope is not an allowed one.</exception>
    /// <exception cref="AuthenticationFailedException">The credential threw an exception that would be taken for an answer that cannot be read; it is the inner exception.</exception>
    public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken)
    {
        // The scope is checked before anything is awaited, so a refused request throws at the call and never reaches the credential.
        Check(requestContext);
        return GetTokenCoreAsync(requestContext, cancellationToken);
    }

    private async ValueTask<AccessToken> GetTokenCoreAsync(TokenRequestContext requestContext, CancellationToken cancellationToken)
    {
        try
        {
            return await _inner.GetTokenAsync(requestContext, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (AzureErrors.IsUnreadableAnswer(exception))
        {
            throw new AuthenticationFailedException(CredentialFailedMessage, exception);
        }
    }

    private void Check(TokenRequestContext requestContext)
    {
        var scopes = requestContext.Scopes;
        if (scopes is { Length: 1 } && scopes[0] is { } scope)
        {
            foreach (var allowed in _allowedScopes)
            {
                if (string.Equals(scope, allowed, StringComparison.Ordinal))
                {
                    return;
                }
            }
        }

        // The scope is not in the message: it comes from a response and is not trusted text.
        throw new ReadOnlyGuardException($"The read-only guard refused a token request of the {_clientName} client: its scope is not the one of its service, so the credential was not asked.");
    }
}
