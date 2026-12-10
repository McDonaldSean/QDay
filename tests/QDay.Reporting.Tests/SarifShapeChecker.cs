// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;

using static QDay.Reporting.Tests.JsonShape;

namespace QDay.Reporting.Tests;

/// <summary>The shape of a SARIF 2.1.0 log as the writer writes it, taken from the official schema (errata 01). It has its own lists.</summary>
internal static class SarifShapeChecker
{
    // \z and not $: in a .NET pattern, $ also matches before a final line feed, which the schema (an ECMA pattern) does not accept.
    private const string DatePattern = @"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\z";

    private static readonly string[] Levels = ["none", "note", "warning", "error"];

    private static readonly Check Text = Obj(Req("text", NonEmptyStr));

    private static readonly Check DescriptorText = Obj(Req("text", Str));

    private static readonly Check Level = OneOf(Levels);

    // A property bag of a descriptor: free, but the tags are an array of distinct strings.
    private static readonly Check DescriptorProperties = (element, path) =>
    {
        Bag(element, path);
        if (element.TryGetProperty("tags", out var tags))
        {
            Arr(Str, distinct: true)(tags, path + "/tags");
        }
    };

    private static readonly Check Descriptor = Obj(
        Req("id", Str),
        Req("name", Str),
        Req("shortDescription", DescriptorText),
        Opt("fullDescription", DescriptorText),
        Opt("help", DescriptorText),
        Req("defaultConfiguration", Obj(Req("level", Level))),
        Opt("properties", DescriptorProperties));

    private static readonly Check LogicalLocation = Obj(
        Opt("name", Str),
        Opt("fullyQualifiedName", Str),
        Req("kind", Const("resource")));

    private static readonly Check Location = Obj(Req("logicalLocations", Arr(LogicalLocation, exactly: 1)));

    private static readonly Check Notification = Obj(
        Req("descriptor", Obj(Req("id", Str), Req("index", Int(min: 0)))),
        Req("level", Level),
        Req("message", Text),
        Opt("locations", Arr(Location)),
        Opt("properties", Bag));

    private static readonly Check Result = Obj(
        Opt("ruleId", Str),
        Opt("ruleIndex", Int(min: 0)),
        Req("level", Level),
        Req("rank", Num(0, 100)),
        Req("message", Text),
        Opt("locations", Arr(Location, exactly: 1)),
        Opt("partialFingerprints", (element, path) =>
        {
            Bag(element, path);
            foreach (var property in element.EnumerateObject())
            {
                Str(property.Value, path + "/" + property.Name);
            }
        }),
        Req("properties", Bag));

    private static readonly Check Invocation = Obj(
        Req("executionSuccessful", Bool),
        Req("startTimeUtc", Matches(DatePattern)),
        Req("endTimeUtc", Matches(DatePattern)),
        Req("toolExecutionNotifications", Arr(Notification)));

    private static readonly Check Run = Obj(
        Req("tool", Obj(Req("driver", Obj(
            Req("name", Str),
            Req("version", Str),
            Req("rules", Arr(Descriptor)),
            Req("notifications", Arr(Descriptor)))))),
        Req("invocations", Arr(Invocation, exactly: 1)),
        Req("results", Arr(Result)),
        Req("properties", Bag));

    private static readonly Check Log = Obj(
        Req("$schema", Const("https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json")),
        Req("version", Const("2.1.0")),
        Req("runs", Arr(Run, exactly: 1)));

    /// <summary>Checks the shape of a log and the rules between its parts: every index points at the descriptor with that ID and an error means the run did not succeed.</summary>
    public static void Verify(JsonElement root)
    {
        Log(root, string.Empty);

        var run = root.GetProperty("runs")[0];
        var driver = run.GetProperty("tool").GetProperty("driver");
        var rules = driver.GetProperty("rules");
        var descriptors = driver.GetProperty("notifications");
        var successful = run.GetProperty("invocations")[0].GetProperty("executionSuccessful").GetBoolean();

        foreach (var notification in run.GetProperty("invocations")[0].GetProperty("toolExecutionNotifications").EnumerateArray())
        {
            var descriptor = notification.GetProperty("descriptor");
            var index = descriptor.GetProperty("index").GetInt32();
            if (index >= descriptors.GetArrayLength() || descriptors[index].GetProperty("id").GetString() != descriptor.GetProperty("id").GetString())
            {
                Fail("notification", "the index of the descriptor does not point at the descriptor with that id");
            }

            if (successful && notification.GetProperty("level").GetString() == "error")
            {
                Fail("notification", "a notification of level error in a run that succeeded");
            }
        }

        foreach (var result in run.GetProperty("results").EnumerateArray())
        {
            if (!result.TryGetProperty("ruleIndex", out var ruleIndex))
            {
                continue;
            }

            var index = ruleIndex.GetInt32();
            if (!result.TryGetProperty("ruleId", out var ruleId) || index >= rules.GetArrayLength() || rules[index].GetProperty("id").GetString() != ruleId.GetString())
            {
                Fail("result", "the ruleIndex does not point at the rule with the ruleId");
            }
        }
    }
}
