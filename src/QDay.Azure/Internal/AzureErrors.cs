// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Net.Sockets;
using System.Text.Json;

using Azure;
using Azure.Identity;

using QDay.Core.Model;
using QDay.Core.Scanning;

namespace QDay.Azure.Internal;

/// <summary>
/// Turns the exceptions of the Azure SDK, the credential and the network into a <see cref="SkipReason"/> and a short error code.
/// Only the code leaves this class: an exception message or a response body can hold the caller's object ID, application ID, tenant and IP
/// address, so neither is ever returned or logged here.
/// </summary>
internal static class AzureErrors
{
    private const int MaxCodeLength = 64;

    /// <summary>
    /// Maps an exception. It returns <see langword="false"/> when the exception must not become a skip entry: the caller cancelled,
    /// a <see cref="ScanIntegrityException"/> is involved, or the exception is not a known service, credential or network failure
    /// (then it is a bug and must surface).
    /// </summary>
    /// <param name="exception">The exception to map.</param>
    /// <param name="cancellationToken">The caller's cancellation token.</param>
    /// <param name="reason">The reason, when the method returns <see langword="true"/>.</param>
    /// <param name="errorCode">The error code, when the method returns <see langword="true"/>. It has no white space and is at most 64 characters.</param>
    /// <returns><see langword="true"/> when the exception was mapped.</returns>
    public static bool TryMap(Exception exception, CancellationToken cancellationToken, out SkipReason reason, out string errorCode)
    {
        ArgumentNullException.ThrowIfNull(exception);

        reason = SkipReason.Unknown;
        errorCode = string.Empty;

        // 1. An integrity failure is never a skip entry. The inner exceptions are searched too: the guard's exception must not be hidden by a wrapper.
        if (ContainsIntegrityFailure(exception))
        {
            return false;
        }

        // 2. The caller cancelled.
        if (cancellationToken.IsCancellationRequested && IsOnlyCancellation(exception))
        {
            return false;
        }

        // 3. The SDK throws an AggregateException when its retries run out: the last attempt is the one that counts.
        if (exception is AggregateException aggregate)
        {
            var last = aggregate.Flatten().InnerExceptions.LastOrDefault();
            if (last is null || (cancellationToken.IsCancellationRequested && last is OperationCanceledException))
            {
                return false;
            }

            exception = last;
        }

        switch (exception)
        {
            case RequestFailedException { Status: 0 } noResponse:
                reason = SkipReason.Unreachable;
                errorCode = NetworkCode(noResponse);
                return true;

            case RequestFailedException failed:
                MapStatus(failed, out reason, out errorCode);
                return true;

            case AuthenticationFailedException:
                reason = SkipReason.AuthenticationFailed;
                errorCode = exception.GetType().Name;
                return true;

            case HttpRequestException or IOException or SocketException:
                reason = SkipReason.Unreachable;
                errorCode = NetworkCode(exception);
                return true;

            case OperationCanceledException or TimeoutException:
                reason = SkipReason.Unreachable;
                errorCode = "Timeout";
                return true;

            default:
                return false;
        }
    }

    private static bool ContainsIntegrityFailure(Exception exception)
    {
        for (var current = exception; current is not null; current = current.InnerException)
        {
            if (current is ScanIntegrityException)
            {
                return true;
            }

            if (current is AggregateException aggregate && aggregate.InnerExceptions.Any(ContainsIntegrityFailure))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsOnlyCancellation(Exception exception) => exception switch
    {
        OperationCanceledException => true,
        AggregateException aggregate => aggregate.Flatten().InnerExceptions.Count > 0
            && aggregate.Flatten().InnerExceptions.All(static inner => inner is OperationCanceledException),
        _ => false,
    };

    private static string NetworkCode(Exception exception)
    {
        var chain = Chain(exception).ToArray();

        foreach (var current in chain)
        {
            if (current is HttpRequestException { HttpRequestError: not HttpRequestError.Unknown } http)
            {
                return http.HttpRequestError.ToString();
            }
        }

        foreach (var current in chain)
        {
            if (current is SocketException socket)
            {
                return socket.SocketErrorCode.ToString();
            }
        }

        return chain.Any(static current => current is OperationCanceledException or TimeoutException) ? "Timeout" : "NoResponse";
    }

    private static IEnumerable<Exception> Chain(Exception exception)
    {
        for (var current = exception; current is not null; current = current.InnerException)
        {
            yield return current;
        }
    }

    private static void MapStatus(RequestFailedException failed, out SkipReason reason, out string errorCode)
    {
        var status = failed.Status;
        errorCode = PickCode(failed) ?? FormattableString.Invariant($"Http{status}");

        reason = errorCode.ToUpperInvariant() switch
        {
            "FORBIDDENBYFIREWALL" or "FORBIDDENBYCONNECTION" => SkipReason.NetworkDenied,
            "INVALIDAUTHENTICATIONTOKENTENANT" => SkipReason.TenantMismatch,
            "MANAGEMENTGROUPSNOTFOUNDINTENANT" or "SUBSCRIPTIONNOTFOUND" or "CERTIFICATENOTFOUND" or "VAULTNOTFOUND" => SkipReason.NotFound,
            _ => status switch
            {
                401 => SkipReason.AuthenticationFailed,
                403 => SkipReason.Forbidden,
                404 => SkipReason.NotFound,
                429 => SkipReason.Throttled,
                _ => SkipReason.Error,
            },
        };
    }

    // The first usable of: error.innererror.code, error.details[0].code, error.code (all from the response body), then the SDK's own ErrorCode.
    private static string? PickCode(RequestFailedException failed)
    {
        foreach (var candidate in BodyCodes(failed))
        {
            if (IsUsableCode(candidate))
            {
                return candidate;
            }
        }

        return IsUsableCode(failed.ErrorCode) ? failed.ErrorCode : null;
    }

    private static IEnumerable<string?> BodyCodes(RequestFailedException failed)
    {
        var content = ReadBody(failed);
        if (content is null)
        {
            yield break;
        }

        using var document = content;
        if (document.RootElement.ValueKind != JsonValueKind.Object
            || !document.RootElement.TryGetProperty("error", out var error)
            || error.ValueKind != JsonValueKind.Object)
        {
            yield break;
        }

        yield return error.TryGetProperty("innererror", out var inner) ? StringProperty(inner, "code") : null;

        string? detailCode = null;
        if (error.TryGetProperty("details", out var details) && details.ValueKind == JsonValueKind.Array && details.GetArrayLength() > 0)
        {
            detailCode = StringProperty(details[0], "code");
        }

        yield return detailCode;
        yield return StringProperty(error, "code");
    }

    private static JsonDocument? ReadBody(RequestFailedException failed)
    {
        try
        {
            var content = failed.GetRawResponse()?.Content;
            return content is null || content.IsEmpty ? null : JsonDocument.Parse(content.ToMemory());
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or NotSupportedException or ObjectDisposedException or IOException or ArgumentException)
        {
            // A body that is unreadable or not JSON is skipped; the message of the exception is not used.
            return null;
        }
    }

    private static string? StringProperty(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object
        && element.TryGetProperty(name, out var value)
        && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;

    private static bool IsUsableCode(string? code)
    {
        if (code is null || code.Length is 0 or > MaxCodeLength)
        {
            return false;
        }

        foreach (var c in code)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('_' or '.' or '-'))
            {
                return false;
            }
        }

        return true;
    }
}
