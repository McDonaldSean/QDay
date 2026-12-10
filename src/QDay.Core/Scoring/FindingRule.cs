// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using QDay.Core.Algorithms;

namespace QDay.Core.Scoring;

/// <summary>One rule of the catalog: what a finding with a given rule ID means and what to do about it. See <see cref="FindingRules"/>.</summary>
public sealed record FindingRule
{
    internal FindingRule(string id, string name, string title, string description, string guidance, QuantumSafety safety)
    {
        Id = id;
        Name = name;
        Title = title;
        Description = description;
        Guidance = guidance;
        Safety = safety;
    }

    /// <summary>Gets the rule ID, for example <c>QDAY1001</c>. It is the <see cref="Model.Finding.RuleId"/> of a finding of the rule.</summary>
    public string Id { get; }

    /// <summary>Gets a stable identifier in PascalCase, for example <c>QuantumVulnerableCertificateKey</c>.</summary>
    public string Name { get; }

    /// <summary>Gets the short title, for example <c>Quantum-vulnerable certificate key</c>.</summary>
    public string Title { get; }

    /// <summary>Gets what the rule found, in one or two sentences.</summary>
    public string Description { get; }

    /// <summary>Gets what to do about it.</summary>
    public string Guidance { get; }

    /// <summary>Gets the classification of the algorithm that triggers the rule.</summary>
    public QuantumSafety Safety { get; }
}
