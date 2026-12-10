// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;

namespace QDay.Core.DependencyInjection;

/// <summary>Returned by <c>AddQDay</c> so that providers can be added to the same service collection.</summary>
public sealed class QDayBuilder
{
    internal QDayBuilder(IServiceCollection services)
    {
        Services = services;
    }

    /// <summary>Gets the service collection QDay is registered in.</summary>
    public IServiceCollection Services { get; }
}
