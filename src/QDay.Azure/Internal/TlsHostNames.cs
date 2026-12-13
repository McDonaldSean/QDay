// Copyright (c) Sean McDonald
// SPDX-License-Identifier: MIT

using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Text;

namespace QDay.Azure.Internal;

/// <summary>
/// Decides which names a TLS probe may connect to. A name comes from a resource of the customer, so it is still checked: a probe connects only to a plain DNS name, never to an IP address
/// in any notation (the resolver turns <c>0x7f.0x1</c> or <c>0177.0.0.1</c> into an address without asking DNS), a wildcard, a name of one label, a name that stands for the machine itself or the
/// local network, or the Kudu site of an App Service: <c>name.scm.azurewebsites.net</c>, and <c>name.scm.{environment}.appserviceenvironment.net</c> in an App Service Environment. Another name
/// that holds the label <c>scm</c> is the customer's own and is kept.
/// </summary>
internal static class TlsHostNames
{
    private const int MaxLength = 253;
    private const int MaxLabelLength = 63;

    /// <summary>Checks a host name and returns it in lower case.</summary>
    /// <param name="name">The name as the resource gave it.</param>
    /// <param name="host">The name in lower case, or an empty string.</param>
    /// <returns><see langword="true"/> when a probe may connect to the name: 2 to 127 labels of 1 to 63 ASCII letters, digits and hyphens (a hyphen is neither first nor last), at most 253 characters, a last label that starts with a letter, no trailing dot, nothing that <see cref="IPAddress.TryParse(string, out IPAddress)"/> reads as an address, not under <c>.local</c> or <c>.localhost</c>, and not a Kudu name of App Service.</returns>
    public static bool TryNormalize([NotNullWhen(true)] string? name, out string host)
    {
        host = string.Empty;
        if (string.IsNullOrEmpty(name) || name.Length > MaxLength || !Ascii.IsValid(name))
        {
            return false;
        }

        var lower = name.ToLowerInvariant();
        var labels = lower.Split('.');
        if (labels.Length < 2 || labels[^1] is "local" or "localhost" || labels[^1].Length == 0 || !char.IsAsciiLetter(labels[^1][0]) || IPAddress.TryParse(lower, out _))
        {
            return false;
        }

        foreach (var label in labels)
        {
            if (!IsLabel(label))
            {
                return false;
            }
        }

        // The Kudu site of an App Service is the management site, not the application that serves its users.
        if (IsKuduName(labels))
        {
            return false;
        }

        host = lower;
        return true;
    }

    private static bool IsLabel(string label)
    {
        if (label.Length is 0 or > MaxLabelLength || label[0] == '-' || label[^1] == '-')
        {
            return false;
        }

        foreach (var c in label)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c != '-')
            {
                return false;
            }
        }

        return true;
    }

    // name.scm.azurewebsites.net, and name.scm.{environment}.appserviceenvironment.net (an App Service Environment; the documented form of its Kudu site).
    private static bool IsKuduName(string[] labels) =>
        labels.Length >= 3 && labels[1] == "scm"
        && ((labels.Length == 4 && labels[2] == "azurewebsites" && labels[3] == "net")
            || (labels.Length == 5 && labels[3] == "appserviceenvironment" && labels[4] == "net"));
}
