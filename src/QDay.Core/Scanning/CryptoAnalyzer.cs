// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Core;

/// <summary>Reads one kind of resource in a scope and reports the cryptography it finds. Analyzers only read.</summary>
public abstract class CryptoAnalyzer
{
    /// <summary>Gets the descriptor: ID, resource types, scope kinds and permissions.</summary>
    public abstract AnalyzerDescriptor Descriptor { get; }

    /// <summary>
    /// Analyzes one scope and reports through <paramref name="context"/>. Call <see cref="AnalyzerContext.ResourceExamined"/> for each resource
    /// read successfully; a pair that examines nothing and reports no asset does not count towards the scan being more than <see cref="ScanStatus.NothingScanned"/>.
    /// The provider's <see cref="ScanProvider.Analyzers"/> and this analyzer's <see cref="Descriptor"/> should not throw; if they do, the provider is reported as an unresolved target.
    /// </summary>
    /// <param name="context">Where the scope is described and results are reported.</param>
    /// <param name="cancellationToken">A token that is cancelled when the scan is stopped.</param>
    /// <returns>A task that completes when the scope has been analyzed.</returns>
    public abstract Task AnalyzeAsync(AnalyzerContext context, CancellationToken cancellationToken);
}
