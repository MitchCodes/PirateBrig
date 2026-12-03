using System.Text.Json;

namespace PirateBrig.AppHost;

/// <summary>
/// Where the published programs are for a development session, and what to refuse. The AppHost never builds, publishes or configures anything:
/// it starts programs that <c>scripts/publish.ps1</c> already put in one folder, the way the owner would start them by hand.
/// </summary>
internal sealed record DevLayout(string Root, string PortalExe, int PortalPort, string? BrokerExe, string? GatewayExe, bool OpenBrowser, string? PublishScript = null)
{
    /// <summary>Nothing is published yet, so the AppHost runs the publish script first, as a step the dashboard shows.</summary>
    public bool NeedsPublish => PublishScript is not null;

    public const int DefaultPortalPort = 5174;

    /// <summary>The default install folder for development: per user, outside any checkout.</summary>
    public static string DefaultRoot() => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolderOption.DoNotVerify), "PirateBrig", "dev");

    /// <param name="configuredRoot">The AppHost's own setting <c>PirateBrig:Root</c>, or null for the default.</param>
    /// <param name="repository">The checkout, so an install folder inside it can be refused.</param>
    /// <param name="autoPublish">When nothing is published, plan to run <c>scripts/publish.ps1</c> instead of stopping. It only builds and copies; it starts nothing.</param>
    /// <param name="openBrowser">Whether the portal may open a browser tab itself (the Aspire dashboard also links to it).</param>
    public static DevLayout Resolve(string? configuredRoot, string? repository, bool openBrowser, bool autoPublish = false, Func<string, bool>? exists = null, Func<string, string?>? readText = null)
    {
        exists ??= File.Exists;
        readText ??= p => File.Exists(p) ? File.ReadAllText(p) : null;
        var root = Path.GetFullPath(string.IsNullOrWhiteSpace(configuredRoot) ? DefaultRoot() : configuredRoot);

        // The same rule as scripts/publish.ps1: an installation inside a writable checkout is not protected from the agent.
        if (repository is not null && IsInside(root, repository))
            throw new DevLayoutException($"PirateBrig:Root is inside the repository ({root}). Choose a folder outside it: an installation in a writable checkout is not protected from the agent.");

        var portalExe = Path.Combine(root, "portal", Exe("piratebrig-portal"));
        var script = repository is null ? null : Path.Combine(repository, "scripts", "publish.ps1");
        if (!exists(portalExe) && autoPublish && script is not null && exists(script))
            return new DevLayout(root, portalExe, ReadPortalPort(readText(Path.Combine(root, "portal", "portal.json"))), null, null, openBrowser, script);
        if (!exists(portalExe))
            throw new DevLayoutException($"Nothing is published at {root} (no {portalExe}). Publish first:  powershell -ExecutionPolicy Bypass -File scripts/publish.ps1 -Root \"{root}\"");

        var brokerExe = Path.Combine(root, "broker", Exe("piratebrig-broker"));
        var gatewayExe = Path.Combine(root, "gateway", Exe("piratebrig-gateway"));
        return new DevLayout(root, portalExe, ReadPortalPort(readText(Path.Combine(root, "portal", "portal.json"))),
            exists(brokerExe) ? brokerExe : null, exists(gatewayExe) ? gatewayExe : null, openBrowser);
    }

    /// <summary>The port the portal will listen on. It reads its own <c>portal.json</c>; the AppHost reads the same key so the dashboard links to the right address.</summary>
    public static int ReadPortalPort(string? portalJson)
    {
        if (string.IsNullOrWhiteSpace(portalJson)) return DefaultPortalPort;
        try
        {
            using var doc = JsonDocument.Parse(portalJson.TrimStart('﻿'));
            if (doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty("port", out var p) && p.ValueKind == JsonValueKind.Number && p.TryGetInt32(out var n) && n is >= 1024 and <= 65535) return n;
        }
        catch (JsonException) { }
        // An invalid value: the portal uses its default for an out-of-range number (a value that is not a number stops it at start, which the dashboard shows).
        return DefaultPortalPort;
    }

    internal static bool IsInside(string path, string folder)
    {
        var f = Path.GetFullPath(folder).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
        var p = Path.GetFullPath(path).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
        return p.StartsWith(f, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
    }

    /// <summary>The checkout this AppHost was built from: the nearest folder above the program that holds PirateBrig.slnx.</summary>
    public static string? FindRepository(string start)
    {
        for (var d = new DirectoryInfo(start); d is not null; d = d.Parent)
            if (File.Exists(Path.Combine(d.FullName, "PirateBrig.slnx"))) return d.FullName;
        return null;
    }

    private static string Exe(string name) => OperatingSystem.IsWindows() ? name + ".exe" : name;
}

internal sealed class DevLayoutException(string message) : Exception(message);
