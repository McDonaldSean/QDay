// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using System.Text.RegularExpressions;

namespace QDay.Reporting.Tests;

/// <summary>
/// A small checker for the shape of a JSON document: the properties an object may have, the ones it must have and the type and the
/// values of each. It stands in for a schema library, which the tests cannot use. A checker of a format lists its own shapes with these
/// pieces and does not use a constant of <c>src</c>.
/// </summary>
internal static class JsonShape
{
    internal delegate void Check(JsonElement element, string path);

    internal readonly record struct Prop(string Name, bool Required, Check Check);

    public static Prop Req(string name, Check check) => new(name, true, check);

    public static Prop Opt(string name, Check check) => new(name, false, check);

    public static void Fail(string path, string message) => Assert.Fail($"{(path.Length == 0 ? "(root)" : path)}: {message}");

    public static Check Obj(params Prop[] props) => (element, path) => Object(element, path, props);

    public static void Object(JsonElement element, string path, Prop[] props)
    {
        if (element.ValueKind != JsonValueKind.Object)
        {
            Fail(path, $"expected an object, found {element.ValueKind}");
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var property in element.EnumerateObject())
        {
            var spec = props.FirstOrDefault(p => string.Equals(p.Name, property.Name, StringComparison.Ordinal));
            if (spec.Name is null)
            {
                Fail(path, $"the property '{property.Name}' is not allowed here");
            }

            seen.Add(property.Name);
            spec.Check(property.Value, path + "/" + property.Name);
        }

        foreach (var required in props.Where(p => p.Required))
        {
            if (!seen.Contains(required.Name))
            {
                Fail(path, $"the property '{required.Name}' is missing");
            }
        }
    }

    public static readonly Check Str = (element, path) =>
    {
        if (element.ValueKind != JsonValueKind.String)
        {
            Fail(path, $"expected a string, found {element.ValueKind}");
        }
    };

    public static readonly Check NonEmptyStr = (element, path) =>
    {
        Str(element, path);
        if (element.GetString()!.Length == 0)
        {
            Fail(path, "expected a string that is not empty");
        }
    };

    public static readonly Check Bool = (element, path) =>
    {
        if (element.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            Fail(path, $"expected a boolean, found {element.ValueKind}");
        }
    };

    /// <summary>A JSON number written as an integer, from <paramref name="min"/> to <paramref name="max"/>.</summary>
    public static Check Int(long min = long.MinValue, long max = long.MaxValue) => (element, path) =>
    {
        if (element.ValueKind != JsonValueKind.Number || !element.TryGetInt64(out var value))
        {
            Fail(path, $"expected an integer, found {element.ValueKind} {element.GetRawText()}");
            return;
        }

        if (value < min || value > max)
        {
            Fail(path, $"the integer {value} is outside {min} to {max}");
        }
    };

    public static Check Num(double min, double max) => (element, path) =>
    {
        if (element.ValueKind != JsonValueKind.Number)
        {
            Fail(path, $"expected a number, found {element.ValueKind}");
        }

        var value = element.GetDouble();
        if (value < min || value > max)
        {
            Fail(path, $"the number {value} is outside {min} to {max}");
        }
    };

    public static Check Const(string expected) => (element, path) =>
    {
        Str(element, path);
        if (!string.Equals(element.GetString(), expected, StringComparison.Ordinal))
        {
            Fail(path, $"expected '{expected}', found '{element.GetString()}'");
        }
    };

    public static Check OneOf(params string[] allowed) => (element, path) =>
    {
        Str(element, path);
        if (!allowed.Contains(element.GetString(), StringComparer.Ordinal))
        {
            Fail(path, $"'{element.GetString()}' is not one of {string.Join(", ", allowed)}");
        }
    };

    public static Check Matches(string pattern) => (element, path) =>
    {
        Str(element, path);
        if (!Regex.IsMatch(element.GetString()!, pattern, RegexOptions.CultureInvariant, TimeSpan.FromSeconds(10)))
        {
            Fail(path, $"'{element.GetString()}' does not match {pattern}");
        }
    };

    /// <summary>An array whose items all pass <paramref name="item"/>.</summary>
    public static Check Arr(Check item, int? exactly = null, bool nonEmpty = false, bool distinct = false) => (element, path) =>
    {
        if (element.ValueKind != JsonValueKind.Array)
        {
            Fail(path, $"expected an array, found {element.ValueKind}");
        }

        var length = element.GetArrayLength();
        if (exactly is { } count && length != count)
        {
            Fail(path, $"expected exactly {count} items, found {length}");
        }

        if (nonEmpty && length == 0)
        {
            Fail(path, "expected an array that is not empty");
        }

        var index = 0;
        var texts = new HashSet<string>(StringComparer.Ordinal);
        foreach (var child in element.EnumerateArray())
        {
            item(child, path + "/" + index++);
            if (distinct && !texts.Add(child.GetRawText()))
            {
                Fail(path, "the items are not distinct");
            }
        }
    };

    /// <summary>A free object (a property bag): any property names, but no value at any depth is JSON null.</summary>
    public static readonly Check Bag = (element, path) =>
    {
        if (element.ValueKind != JsonValueKind.Object)
        {
            Fail(path, $"expected an object, found {element.ValueKind}");
        }

        NoNulls(element, path);
    };

    public static void NoNulls(JsonElement element, string path)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Null:
                Fail(path, "a JSON null is not allowed");
                break;
            case JsonValueKind.Object:
                foreach (var property in element.EnumerateObject())
                {
                    NoNulls(property.Value, path + "/" + property.Name);
                }

                break;
            case JsonValueKind.Array:
                var index = 0;
                foreach (var child in element.EnumerateArray())
                {
                    NoNulls(child, path + "/" + index++);
                }

                break;
            default:
                break;
        }
    }

    /// <summary>Fails when an object of the raw bytes has the same property name twice. A parsed document hides this.</summary>
    public static void NoDuplicateNames(byte[] bytes)
    {
        var reader = new Utf8JsonReader(bytes);
        var scopes = new Stack<HashSet<string>?>();
        while (reader.Read())
        {
            switch (reader.TokenType)
            {
                case JsonTokenType.StartObject:
                    scopes.Push(new HashSet<string>(StringComparer.Ordinal));
                    break;
                case JsonTokenType.StartArray:
                    scopes.Push(null);
                    break;
                case JsonTokenType.EndObject:
                case JsonTokenType.EndArray:
                    scopes.Pop();
                    break;
                case JsonTokenType.PropertyName:
                    var name = reader.GetString()!;
                    if (!scopes.Peek()!.Add(name))
                    {
                        Fail(string.Empty, $"the property name '{name}' occurs twice in one object (at byte {reader.TokenStartIndex})");
                    }

                    break;
                default:
                    break;
            }
        }
    }

    /// <summary>Follows a path of property names and array indexes (separated by <c>/</c>) from an element.</summary>
    public static JsonElement At(JsonElement root, string path)
    {
        var current = root;
        foreach (var segment in path.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            current = current.ValueKind == JsonValueKind.Array
                ? current[int.Parse(segment, System.Globalization.CultureInfo.InvariantCulture)]
                : current.GetProperty(segment);
        }

        return current;
    }

    /// <summary>Follows a path and returns the string there, or null when a step is missing or the value is not a string.</summary>
    public static string? StringAt(JsonElement root, string path)
    {
        var current = root;
        foreach (var segment in path.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            if (current.ValueKind == JsonValueKind.Array)
            {
                var index = int.Parse(segment, System.Globalization.CultureInfo.InvariantCulture);
                if (index >= current.GetArrayLength())
                {
                    return null;
                }

                current = current[index];
            }
            else if (current.ValueKind != JsonValueKind.Object || !current.TryGetProperty(segment, out current))
            {
                return null;
            }
        }

        return current.ValueKind == JsonValueKind.String ? current.GetString() : null;
    }
}
