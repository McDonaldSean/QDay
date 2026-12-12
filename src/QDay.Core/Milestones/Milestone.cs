// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

namespace QDay.Core.Milestones;

/// <summary>What a <see cref="Milestone"/> asks for.</summary>
public enum MilestoneKind
{
    /// <summary>The algorithm is deprecated after <see cref="Milestone.Date"/>: its use is discouraged and carries risk. In NIST IR 8547 a deprecated algorithm may still be used, and it is on the way to being disallowed.</summary>
    Deprecated = 1,

    /// <summary>The algorithm is disallowed after <see cref="Milestone.Date"/>: it may no longer be used under that standard.</summary>
    Disallowed = 2,

    /// <summary>The migration to post-quantum cryptography is to be done by <see cref="Milestone.Date"/>, including that day.</summary>
    MigrateBy = 3,
}

/// <summary>A document that publishes a <see cref="Milestone"/>.</summary>
public sealed record MilestoneSource
{
    /// <summary>Gets the name of the document, with its date, for example <c>NIST IR 8547 (October 2026)</c>.</summary>
    public required string Name { get; init; }

    /// <summary>Gets the address of the document.</summary>
    public required string Url { get; init; }
}

/// <summary>
/// A dated milestone that a published policy sets for cryptography, and who it applies to. A milestone is information for the people who report on a migration:
/// it never changes the quantum safety of an asset, its findings, its score or its priority.
/// </summary>
public sealed record Milestone
{
    /// <summary>Gets the stable ID, for example <c>NIST-IR-8547-DEPRECATED-2030</c>. It is safe to store and to compare.</summary>
    public required string Id { get; init; }

    /// <summary>Gets the short title, in plain words.</summary>
    public required string Title { get; init; }

    /// <summary>Gets who the milestone applies to, for example <c>US federal high value assets and high-impact systems</c>. QDay does not know whether the assets it scans are in that scope: it says what the milestone is and leaves that to the reader.</summary>
    public required string Scope { get; init; }

    /// <summary>Gets what the milestone asks for.</summary>
    public required MilestoneKind Kind { get; init; }

    /// <summary>
    /// Gets the date. For <see cref="MilestoneKind.Deprecated"/> and <see cref="MilestoneKind.Disallowed"/> it is the last day of the year after which the status applies
    /// (a milestone "after 2030" has the date 2030-12-31); for <see cref="MilestoneKind.MigrateBy"/> it is the last day on which the migration may be done.
    /// </summary>
    public required DateOnly Date { get; init; }

    /// <summary>Gets the documents that publish the milestone.</summary>
    public required IReadOnlyList<MilestoneSource> Sources { get; init; }
}

/// <summary>The number of assets that one <see cref="Milestone"/> applies to.</summary>
public sealed record MilestoneTally
{
    /// <summary>Gets the milestone.</summary>
    public required Milestone Milestone { get; init; }

    /// <summary>Gets the number of assets the milestone applies to. An asset can be counted for several milestones.</summary>
    public required int Assets { get; init; }
}
