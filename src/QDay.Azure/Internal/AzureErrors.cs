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
    private const string UnreadableResponseCode = "UnreadableResponse";
    private const int MaxCodeLength = 64;
    private const int GuidLength = 36;
    private const int GuidDigits = 32;

    /// <summary>
    /// Maps an exception. It returns <see langword="false"/> when the exception must not become a skip entry: a <see cref="ScanIntegrityException"/> is involved,
    /// or the exception is not a known service, credential or network failure (then it is a bug and must surface).
    /// <para>
    /// This method does not know the caller's cancellation token and does not decide who cancelled. An <see cref="OperationCanceledException"/> (a
    /// <see cref="TaskCanceledException"/> is one) is always mapped as a timeout (<see cref="SkipReason.Unreachable"/>, code <c>Timeout</c>), whoever cancelled. An
    /// <see cref="AggregateException"/> (the SDK throws one when its retries run out) is mapped by its last attempt: the last exception of its flattened inner
    /// exceptions. An empty aggregate is not mapped.
    /// </para>
    /// <para>
    /// A caller therefore checks its own token first. Every <c>catch</c> that goes through this method looks at the caller's token before anything else, in its
    /// first statement (<c>KeyVaultCertificateReader</c>) or in its filter (<c>ResourceGraphClient</c>), so that a caller that cancelled gets an <see cref="OperationCanceledException"/> whatever known failure
    /// came back from the request in flight (a timeout, an <see cref="IOException"/> from the torn-down connection, an <see cref="AuthenticationFailedException"/> from a
    /// credential that wraps the cancellation, an aggregate that ends in one of these) and not a skipped entry. This method runs in exception filters, so it does not
    /// throw. An exception that this method does not map (a bug, a refusal of the read-only guard) is not turned into a cancellation: it is thrown as it is.
    /// </para>
    /// <para>
    /// An answer that cannot be read (see <see cref="IsUnreadableAnswer(Exception)"/>) is mapped to <see cref="SkipReason.Error"/> with the code
    /// <c>UnreadableResponse</c>. That net is wide: it takes in <see cref="InvalidOperationException"/> and <see cref="ArgumentException"/>, which is also
    /// what a bug in QDay's own code throws. A caller must therefore use this method only in a <c>catch</c> whose <c>try</c> block holds nothing but the
    /// SDK call and trivial statements, so that a bug in QDay's own logic is not mistaken for a bad answer from the service.
    /// </para>
    /// </summary>
    /// <param name="exception">The exception to map.</param>
    /// <param name="reason">The reason, when the method returns <see langword="true"/>.</param>
    /// <param name="errorCode">The error code, when the method returns <see langword="true"/>. It is 1 to 64 characters, starts with a letter, has only ASCII letters, digits and <c>_ . -</c>, and holds no GUID, no run of 32 hexadecimal digits and no IPv4 address, so it cannot carry an object ID, a tenant ID or an IP address into a result or a log. A code from the service that breaks one of these rules is replaced by the next candidate, and in the end by <c>Http</c> and the status.</param>
    /// <returns><see langword="true"/> when the exception was mapped.</returns>
    public static bool TryMap(Exception exception, out SkipReason reason, out string errorCode)
    {
        ArgumentNullException.ThrowIfNull(exception);

        reason = SkipReason.Unknown;
        errorCode = string.Empty;

        // 1. An integrity failure is never a skip entry. The inner exceptions are searched too: the guard's exception must not be hidden by a wrapper.
        if (ContainsIntegrityFailure(exception))
        {
            return false;
        }

        // 2. The SDK throws an AggregateException when its retries run out: the last attempt is the one that counts. An empty aggregate stays as it is
        // and is not mapped (it falls through to the default case, where it is not an unreadable answer). Who cancelled is not decided here.
        exception = LastAttempt(exception);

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
                if (!IsUnreadableAnswer(exception))
                {
                    return false;
                }

                reason = SkipReason.Error;
                errorCode = UnreadableResponseCode;
                return true;
        }
    }

    /// <summary>
    /// Returns whether an exception says that the service, or something between QDay and the service such as a proxy, answered with data that the SDK
    /// could not read: a <see cref="JsonException"/>, a <see cref="FormatException"/> (a <see cref="UriFormatException"/> is one), an
    /// <see cref="InvalidDataException"/>, an <see cref="InvalidCastException"/>, a <see cref="KeyNotFoundException"/>, an <see cref="ArgumentException"/>
    /// (or a subclass) or an <see cref="InvalidOperationException"/> that is not an <see cref="ObjectDisposedException"/>. It is <see langword="false"/> for
    /// anything else, and always <see langword="false"/> when the exception is, or has anywhere in its inner chain or in any position of an aggregate, a
    /// <see cref="ScanIntegrityException"/>. An <see cref="AggregateException"/> (the SDK throws one when its retries run out, and a credential that blocks on a task
    /// throws one) is judged by its last attempt, the same one <see cref="TryMap(Exception, out SkipReason, out string)"/> uses: the last exception of its flattened
    /// inner exceptions. An empty aggregate is judged as itself, which is <see langword="false"/>. The exception message is never looked at: it can quote the body.
    /// </summary>
    /// <param name="exception">The exception to look at.</param>
    /// <returns><see langword="true"/> when the answer could not be read.</returns>
    public static bool IsUnreadableAnswer(Exception exception)
    {
        ArgumentNullException.ThrowIfNull(exception);

        // The integrity check looks at the whole exception first: a refusal of the guard must never be hidden by the attempt that came after it.
        if (ContainsIntegrityFailure(exception))
        {
            return false;
        }

        return LastAttempt(exception) switch
        {
            ObjectDisposedException => false,
            JsonException or FormatException or InvalidDataException or InvalidCastException or KeyNotFoundException or ArgumentException or InvalidOperationException => true,
            _ => false,
        };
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

    // The one place that decides what an aggregate stands for: the last exception of its flattened inner exceptions, or the aggregate itself when it is empty.
    // TryMap and IsUnreadableAnswer both use it, so that the two can never disagree.
    private static Exception LastAttempt(Exception exception) =>
        exception is AggregateException aggregate ? aggregate.Flatten().InnerExceptions.LastOrDefault() ?? exception : exception;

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

    // A code goes into results and logs, so it must not be able to carry an object ID, a tenant ID or an IP address there. It is usable only when it is
    // 1 to 64 characters, starts with a letter, has only ASCII letters, digits and _ . -, and holds no GUID, no run of 32 hex digits and no IPv4 address.
    private static bool IsUsableCode(string? code)
    {
        if (code is null || code.Length is 0 or > MaxCodeLength || !char.IsAsciiLetter(code[0]))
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

        return !ContainsGuidShape(code) && !ContainsHexRun(code, GuidDigits) && !ContainsIpv4Shape(code);
    }

    // 8-4-4-4-12 hexadecimal digits with hyphens, anywhere in the code.
    private static bool ContainsGuidShape(string code)
    {
        for (var start = 0; start + GuidLength <= code.Length; start++)
        {
            if (GuidText.HasGuidShape(code.AsSpan(start, GuidLength)))
            {
                return true;
            }
        }

        return false;
    }

    // A run of at least this many hexadecimal digits in a row.
    private static bool ContainsHexRun(string code, int length)
    {
        var run = 0;
        foreach (var c in code)
        {
            run = char.IsAsciiHexDigit(c) ? run + 1 : 0;
            if (run >= length)
            {
                return true;
            }
        }

        return false;
    }

    // Four groups of digits separated by dots, anywhere in the code: the first three groups are 1 to 3 digits, and so is the last, which may be
    // the start of a longer run (the same as the pattern \d{1,3}(\.\d{1,3}){3} without anchors).
    private static bool ContainsIpv4Shape(string code)
    {
        for (var start = 0; start < code.Length; start++)
        {
            var position = start;
            var matched = true;
            for (var group = 0; group < 4 && matched; group++)
            {
                if (group > 0)
                {
                    matched = position < code.Length && code[position] == '.';
                    position++;
                }

                var digits = 0;
                while (matched && position + digits < code.Length && char.IsAsciiDigit(code[position + digits]))
                {
                    digits++;
                }

                matched = matched && digits > 0 && (group == 3 || digits <= 3);
                position += digits;
            }

            if (matched)
            {
                return true;
            }
        }

        return false;
    }
}
