using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace PirateBrig.Broker.Connections;

/// <summary>
/// The reviewed target helper (<c>target/piratebrig-exec</c>) as this broker was built with it. The broker never installs it; it knows the text so that
/// it can show the owner exactly what to install, and the digest so that it can tell whether the file on a host is that text (ADR 045).
/// The digest is taken over the text with LF line ends, which is how the file is stored and how it is installed.
/// </summary>
public static partial class HelperAssets
{
    public const string ResourceName = "piratebrig-exec";

    /// <summary>The helper's source, LF line ends.</summary>
    public static string Text { get; } = Load();

    /// <summary>Lower-case hex SHA-256 of <see cref="Text"/> as UTF-8: what <c>sha256sum</c> prints for the installed file.</summary>
    public static string Sha256 { get; } = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(Text)));

    /// <summary>The helper's own version, read from its VERSION line.</summary>
    public static string Version { get; } = ReadVersion(Text);

    private static string Load()
    {
        using var stream = typeof(HelperAssets).Assembly.GetManifestResourceStream(ResourceName) ?? throw new InvalidOperationException("The target helper is not embedded in this build.");
        using var reader = new StreamReader(stream, new UTF8Encoding(false));
        return reader.ReadToEnd().Replace("\r\n", "\n", StringComparison.Ordinal).TrimStart('﻿');
    }

    private static string ReadVersion(string text)
    {
        var m = VersionLine().Match(text);
        return m.Success ? m.Groups[1].Value : throw new InvalidOperationException("The target helper has no VERSION line.");
    }

    [GeneratedRegex("^VERSION = \"([0-9]+\\.[0-9]+\\.[0-9]+)\"$", RegexOptions.Multiline)]
    private static partial Regex VersionLine();

    /// <summary>How the helper found on a host compares with the one this broker carries.</summary>
    public static string Compare(string? reportedVersion, string? reportedDigest)
    {
        if (reportedDigest is { Length: 64 } && string.Equals(reportedDigest, Sha256, StringComparison.Ordinal)) return "matches";
        // A helper that does not report a digest is one that predates it.
        return reportedDigest is null || reportedVersion is null ? "older" : "differs";
    }
}
