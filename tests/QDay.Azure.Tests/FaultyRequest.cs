// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;

using Azure.Core;

namespace QDay.Azure.Tests;

/// <summary>What a <see cref="FaultyRequest"/> throws when it is looked at.</summary>
public enum RequestFault
{
    /// <summary>Reading the method throws.</summary>
    Method,

    /// <summary>Reading the URI throws.</summary>
    Uri,

    /// <summary>Enumerating the headers throws.</summary>
    Headers,
}

/// <summary>
/// A request double for the guarded transport: an allowed request (a GET of the subscription list of the public cloud, no headers) of which one thing throws
/// the given exception when the guard looks at it. It is a request class of its own, so nothing here can send anything.
/// </summary>
internal sealed class FaultyRequest : Request
{
    private readonly RequestFault _fault;
    private readonly Exception _exception;
    private readonly RequestUriBuilder _uri = new();

    public FaultyRequest(RequestFault fault, Exception exception)
    {
        _fault = fault;
        _exception = exception;
        _uri.Reset(new Uri("https://management.azure.com/subscriptions?api-version=2022-12-01"));
    }

    public override string ClientRequestId { get; set; } = "faulty-request";

    public override RequestMethod Method
    {
        get => _fault == RequestFault.Method ? throw _exception : RequestMethod.Get;
        set => throw new NotSupportedException("The request double is read-only.");
    }

    public override RequestUriBuilder Uri
    {
        get => _fault == RequestFault.Uri ? throw _exception : _uri;
        set => throw new NotSupportedException("The request double is read-only.");
    }

    public override void Dispose()
    {
    }

    protected override void AddHeader(string name, string value) => throw new NotSupportedException("The request double has no headers.");

    protected override bool ContainsHeader(string name) => false;

    protected override IEnumerable<HttpHeader> EnumerateHeaders() => _fault == RequestFault.Headers ? throw _exception : [];

    protected override bool RemoveHeader(string name) => false;

    protected override bool TryGetHeader(string name, [NotNullWhen(true)] out string? value)
    {
        value = null;
        return false;
    }

    protected override bool TryGetHeaderValues(string name, [NotNullWhen(true)] out IEnumerable<string>? values)
    {
        values = null;
        return false;
    }
}
