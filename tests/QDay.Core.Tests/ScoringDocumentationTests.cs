// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;
using System.Reflection;

using QDay.Core.Scoring;

namespace QDay.Core.Tests;

public class ScoringDocumentationTests
{
    private static string FindDocument()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "QDay.slnx")))
        {
            directory = directory.Parent;
        }

        Assert.NotNull(directory);
        var path = Path.Combine(directory.FullName, "docs", "scoring.md");
        Assert.True(File.Exists(path), $"{path} does not exist.");
        return path;
    }

    /// <summary>Parses the table whose header is <c>| Name | Default | Meaning |</c>.</summary>
    internal static Dictionary<string, string> ParseWeightsTable(IEnumerable<string> lines)
    {
        var rows = new Dictionary<string, string>(StringComparer.Ordinal);
        var inTable = false;
        foreach (var raw in lines)
        {
            var line = raw.Trim();
            if (!inTable)
            {
                inTable = Cells(line) is ["Name", "Default", "Meaning"];
                continue;
            }

            if (!line.StartsWith('|'))
            {
                break;
            }

            var cells = Cells(line);
            if (cells.Length != 3 || cells[0].StartsWith('-'))
            {
                continue;
            }

            Assert.True(rows.TryAdd(cells[0], cells[1]), $"Duplicate row {cells[0]}.");
        }

        return rows;
    }

    private static string[] Cells(string line) =>
        line.StartsWith('|') && line.EndsWith('|')
            ? line.Trim('|').Split('|', StringSplitOptions.TrimEntries)
            : [];

    private static List<PropertyInfo> WeightProperties() =>
        [.. typeof(ScoringWeights)
            .GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Where(p => p.PropertyType == typeof(int))
            .OrderBy(p => p.Name, StringComparer.Ordinal)];

    [Fact]
    public void Table_has_a_row_for_every_weight_with_the_default_value()
    {
        var table = ParseWeightsTable(File.ReadAllLines(FindDocument()));

        Assert.NotEmpty(table);
        foreach (var property in WeightProperties())
        {
            Assert.True(table.ContainsKey(property.Name), $"docs/scoring.md has no row for {property.Name}.");
            var expected = ((int)property.GetValue(ScoringWeights.Default)!).ToString(CultureInfo.InvariantCulture);
            Assert.Equal(expected, table[property.Name]);
        }
    }

    [Fact]
    public void Table_has_no_row_for_a_property_that_does_not_exist()
    {
        var table = ParseWeightsTable(File.ReadAllLines(FindDocument()));
        var names = WeightProperties().Select(p => p.Name).ToHashSet(StringComparer.Ordinal);

        Assert.All(table.Keys, k => Assert.Contains(k, names));
    }

    [Fact]
    public void Parser_reports_a_missing_row()
    {
        var lines = File.ReadAllLines(FindDocument()).Where(l => !l.StartsWith("| Expired ", StringComparison.Ordinal));

        var table = ParseWeightsTable(lines);

        Assert.False(table.ContainsKey("Expired"));
        Assert.Contains(WeightProperties(), p => !table.ContainsKey(p.Name));
    }

    [Fact]
    public void Worked_examples_match_the_default_weights()
    {
        var w = ScoringWeights.Default;
        var document = File.ReadAllText(FindDocument());

        Assert.Equal(80, w.VulnerableAlgorithm + w.AuthenticationExposure + w.CertificateAuthority + w.ValidBeyondHorizon);
        Assert.Equal(70, w.VulnerableAlgorithm + w.ConfidentialityExposure);
        Assert.Equal(20, w.VulnerableAlgorithm + w.AuthenticationExposure + w.Expired);
        Assert.Equal(40, w.VulnerableAlgorithm);
        Assert.Equal(10, w.AuthenticationExposure);
        Assert.Equal(-30, w.Expired);
        Assert.True(w.LowThreshold <= 20 && 20 < w.MediumThreshold);
        Assert.True(w.CriticalThreshold <= 80);
        Assert.True(w.HighThreshold <= 70 && 70 < w.CriticalThreshold);
        Assert.Contains("- Total: 80, which is Critical.", document, StringComparison.Ordinal);
        Assert.Contains("- Total: 70, which is High.", document, StringComparison.Ordinal);
        Assert.Contains("A leaf certificate with an RSA-2048 key that expired last year.", document, StringComparison.Ordinal);
        Assert.Contains("- Expired: -30", document, StringComparison.Ordinal);
        Assert.Contains("- Total: 20, which is Low.", document, StringComparison.Ordinal);
        Assert.DoesNotContain("score down to 50", document, StringComparison.Ordinal);
    }
}
