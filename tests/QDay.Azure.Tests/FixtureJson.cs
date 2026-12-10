// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;

namespace QDay.Azure.Tests;

/// <summary>Reads parts of a recorded fixture for tests that compare against what was recorded.</summary>
internal static class FixtureJson
{
    /// <summary>Parses a fixture. The element is detached from any document, so it needs no disposal.</summary>
    /// <param name="fixtureName">The fixture name.</param>
    /// <returns>The root element.</returns>
    public static JsonElement Root(string fixtureName)
    {
        var text = AzureFixtures.All().Single(f => f.Name == fixtureName).Text;
        using var document = JsonDocument.Parse(text);
        return document.RootElement.Clone();
    }

    /// <summary>Returns the <c>data</c> array of a Resource Graph response fixture.</summary>
    /// <param name="fixtureName">The fixture name.</param>
    /// <returns>The array.</returns>
    public static JsonElement Rows(string fixtureName) => Root(fixtureName).GetProperty("response").GetProperty("body").GetProperty("data");

    /// <summary>Returns the query a Resource Graph fixture sent.</summary>
    /// <param name="fixtureName">The fixture name.</param>
    /// <returns>The query text.</returns>
    public static string Query(string fixtureName) => Root(fixtureName).GetProperty("request").GetProperty("body").GetProperty("query").GetString()!;

    /// <summary>Parses a piece of JSON text into a detached element.</summary>
    /// <param name="json">The JSON text.</param>
    /// <returns>The element.</returns>
    public static JsonElement Parse(string json)
    {
        using var document = JsonDocument.Parse(json);
        return document.RootElement.Clone();
    }
}
