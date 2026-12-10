// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Azure.Core;
using Azure.Core.Pipeline;

using QDay.Core.Diagnostics;

namespace QDay.Azure.Internal;

/// <summary>Counts the throttled (429) and forbidden (403) responses of every attempt, so that the retry policy cannot hide them.</summary>
internal sealed class RequestCountingPolicy : HttpPipelineSynchronousPolicy
{
    private const int Forbidden = 403;
    private const int TooManyRequests = 429;

    private readonly string _providerName;

    /// <summary>Initializes a new instance of the <see cref="RequestCountingPolicy"/> class.</summary>
    /// <param name="providerName">The provider name to count the requests under.</param>
    public RequestCountingPolicy(string providerName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(providerName);

        _providerName = providerName;
    }

    /// <inheritdoc/>
    public override void OnReceivedResponse(HttpMessage message)
    {
        ArgumentNullException.ThrowIfNull(message);

        switch (message.Response.Status)
        {
            case TooManyRequests:
                QDayDiagnostics.RecordThrottledRequest(_providerName);
                break;
            case Forbidden:
                QDayDiagnostics.RecordForbiddenRequest(_providerName);
                break;
            default:
                break;
        }
    }
}
