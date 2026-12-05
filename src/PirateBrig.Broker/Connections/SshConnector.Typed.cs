using System.Net;
using System.Text.Json;
using PirateBrig.Core;

namespace PirateBrig.Broker.Connections;

/// <summary>
/// Typed operations of the SSH connection (ADR 043): system resources, and in later steps systemd, Docker, Kubernetes and files. The agent sends a
/// closed set of fields; the broker decides the verdict from the connection's own settings and builds the request for the helper itself. No text an
/// agent sends is ever run as a command here.
/// </summary>
public sealed partial class SshConnector
{
    private static readonly OperationDef[] TypedOperations =
    [
        new("system_resources", "Look at system resources",
            "Show the processor, memory, swap, disk and network figures, the load and the uptime of the remote host of the SSH connection you name. A read-only snapshot taken by the helper on that host; no command is run. It describes the remote host, never the machine you are running on.",
            Schema.Element(Schema.Obj([])), Risk.Read, true),
    ];

    /// <summary>The settings class an operation belongs to, as <c>ssh_permissions</c> names it.</summary>
    internal static string ClassOf(string operation) => operation switch
    {
        "system_resources" => "resources",
        _ => "commands",
    };

    private static string? ModeFor(string operation, Config c) => operation switch
    {
        "system_resources" => c.Resources,
        _ => null,
    };

    private static bool TypedOffered(string operation, Config c) =>
        c.Mode == "strict" && TypedOperations.Any(o => o.Name == operation) && (c.AllowEverything || ModeFor(operation, c) is not null);

    private static bool AnyTypedConfigured(Config c) =>
        c.AllowEverything || SshAccessRules.AnyTyped(c.Resources, c.Systemd, c.Docker, c.Kubernetes, c.Files);

    /// <summary>One line per operation the agent is offered on this connection: what class it belongs to and how the owner set that class.</summary>
    public IReadOnlyList<(string Operation, string Class, string Setting)> Settings(JsonElement config)
    {
        var c = Read(config);
        var rows = new List<(string, string, string)>();
        foreach (var op in TypedOperations)
            if (TypedOffered(op.Name, c)) rows.Add((op.Name, ClassOf(op.Name), c.AllowEverything ? "everything" : ModeFor(op.Name, c) ?? AccessMode.Off));
        return rows;
    }

    // ---------------------------------------------------------------- judgement

    private sealed record TypedCall(string Class, string? Mode, string Summary, object Request, TimeSpan Timeout);

    private static TypedCall Plan(string operation, JsonElement args, Config c, string connectionName)
    {
        switch (operation)
        {
            case "system_resources":
                StrictJson.Read<NoArgs>(args);
                return new TypedCall("resources", c.Resources, $"look at system resources on {connectionName}", new { v = 2, op = "sys.resources" }, TimeSpan.FromSeconds(20));
            default:
                throw ToolException.Invalid("operation");
        }
    }

    private sealed record NoArgs;

    private RuleCheck CheckTyped(string operation, JsonElement args, ConnectorContext ctx)
    {
        var c = Read(ctx.Config);
        var call = Plan(operation, args, c, ctx.Connection.Name);
        var summary = Printable(call.Summary, 500) + "  (strict)";
        // The typed operations are carried out by the helper on the host, which only strict mode has.
        if (c.Mode != "strict") return RuleCheck.Blocked(summary, "typed operations need strict mode and the helper");
        // "Allow everything" makes every typed operation a listed one. It does not remove the review setting's meaning for a class that has no
        // setting: a class left off is still reached through it, which is what the setting says.
        if (c.AllowEverything) return RuleCheck.Listed(summary);
        return call.Mode switch
        {
            AccessMode.Allow => RuleCheck.Listed(summary),
            AccessMode.Review => RuleCheck.Review(summary),
            _ => RuleCheck.Blocked(summary, $"{call.Class} is switched off on this connection"),
        };
    }

    // ---------------------------------------------------------------- execution

    private async Task<object> ExecuteTypedAsync(string operation, JsonElement args, ConnectorContext ctx, CancellationToken ct)
    {
        var c = Read(ctx.Config);
        // The verdict is worked out again from the saved settings, so a request that was approved under settings that have since changed is not run.
        if (CheckTyped(operation, args, ctx).Verdict == RuleVerdict.Blocked) throw new ToolException(ErrorCodes.PolicyDenied, "rule");
        var call = Plan(operation, args, c, ctx.Connection.Name);
        var endpoint = new SshEndpoint(IPAddress.Parse(c.Address), c.Port, c.Username, c.Fingerprint, c.Authentication);
        var result = await RunHelperAsync(c, endpoint, ctx, call.Request, call.Timeout, ct).ConfigureAwait(false);
        return operation switch
        {
            "system_resources" => ProjectResources(result),
            _ => throw ToolException.Invalid("operation"),
        };
    }

    private sealed record HelperTwo(int V, string Helper, bool? Ok = null, JsonElement? Result = null, string? Error = null);

    private static readonly JsonSerializerOptions HelperOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow,
    };

    /// <summary>Sends one version 2 request to the helper and returns its result object. Anything else it says is refused without being repeated.</summary>
    private async Task<JsonElement> RunHelperAsync(Config c, SshEndpoint endpoint, ConnectorContext ctx, object request, TimeSpan timeout, CancellationToken ct)
    {
        var word = Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(request));
        if (word.Length > MaxRequestWord) throw ToolException.Invalid("arguments");
        var text = HelperCommand(c.Helper, word);
        var r = await runner.RunAsync(endpoint, ctx.Secret ?? throw new ToolException(ErrorCodes.CredentialUnavailable), text, timeout + TimeSpan.FromSeconds(5), 262144, ct).ConfigureAwait(false);
        return ParseHelperTwo(r);
    }

    private static JsonElement ParseHelperTwo(SshCommandResult r)
    {
        if (r.Truncated) throw new ToolException(ErrorCodes.ResponseRejected);
        if (r.ExitStatus is 126 or 127 && string.IsNullOrWhiteSpace(r.Stdout)) throw new ToolException(ErrorCodes.PreconditionFailed, "helper");
        HelperTwo? h;
        try { h = JsonSerializer.Deserialize<HelperTwo>(r.Stdout, HelperOptions); }
        catch (Exception e) when (e is JsonException or ArgumentException or NotSupportedException) { throw new ToolException(ErrorCodes.ResponseRejected); }
        if (h is null || h.Helper is not { Length: > 0 and <= 32 }) throw new ToolException(ErrorCodes.ResponseRejected);
        // A helper from before version 2 refuses the request as a bad request. That is "update the helper", not a fault of the request.
        if (h.V == 1 && h.Error == "bad_request") throw new ToolException(ErrorCodes.PreconditionFailed, "helper");
        if (h.V != 2) throw new ToolException(ErrorCodes.ResponseRejected);
        if (h.Error is not null) throw new ToolException(h.Error == "unsupported" ? ErrorCodes.CapabilityUnavailable : ErrorCodes.ResponseRejected);
        if (h.Ok != true || h.Result is not { ValueKind: JsonValueKind.Object } result) throw new ToolException(ErrorCodes.ResponseRejected);
        return result;
    }

    // ---------------------------------------------------------------- the helper pin

    private sealed record Pin(string Reviewed, string? Version, string? Digest);
    private sealed record HelloResult(string? Sha256 = null, IReadOnlyList<string>? Operations = null);

    /// <summary>Asks the helper who it is and compares the answer with the helper this broker carries. A host that cannot answer is "older" or "unknown", never "matches".</summary>
    private async Task<Pin> HelperPinAsync(Config c, SshEndpoint endpoint, ConnectorContext ctx, CancellationToken ct)
    {
        try
        {
            var result = await RunHelperAsync(c, endpoint, ctx, new { v = 2, op = "hello" }, TimeSpan.FromSeconds(15), ct).ConfigureAwait(false);
            var hello = result.Deserialize<HelloResult>(HelperOptions);
            var digest = hello?.Sha256 is { Length: 64 } d && d.All(Uri.IsHexDigit) ? d.ToLowerInvariant() : null;
            return new Pin(HelperAssets.Compare(HelperAssets.Version, digest), HelperAssets.Version, digest);
        }
        catch (Exception e) when (e is ToolException { Code: ErrorCodes.PreconditionFailed or ErrorCodes.ResponseRejected or ErrorCodes.CapabilityUnavailable } or JsonException)
        {
            return new Pin("older", null, null);
        }
        catch (ToolException)
        {
            return new Pin("unknown", null, null);
        }
    }

    private static string PinReason(string reviewed) => reviewed switch
    {
        "older" => "the helper on the host is older than this broker's and does not know the typed operations. Install the current helper (the connection's Host setup tab has it).",
        "differs" => "the helper on the host is not the text this broker carries. Reinstall it from the Host setup tab, or check what changed before trusting it.",
        _ => "the helper's identity could not be checked just now. Test again.",
    };

    // ---------------------------------------------------------------- system resources

    private sealed record DiskRow(string? Mount, long? UsedBytes, long? TotalBytes);
    private sealed record NetRow(string? Interface, long? RxBytes, long? TxBytes);
    private sealed record ResourcesRow(double? CpuPercent = null, int? CpuCount = null, IReadOnlyList<double>? LoadAverage = null,
        long? MemoryTotalBytes = null, long? MemoryAvailableBytes = null, long? MemoryUsedBytes = null, long? SwapTotalBytes = null, long? SwapUsedBytes = null,
        IReadOnlyList<DiskRow>? Disks = null, IReadOnlyList<NetRow>? Network = null, long? UptimeSeconds = null, string? Kernel = null, long? SampledAt = null);

    private static long? Count(long? value) => value is >= 0 ? value : null;

    /// <summary>Only numbers and short names come back, each bounded. Target output is untrusted, so nothing is passed along as it arrived.</summary>
    private static object ProjectResources(JsonElement result)
    {
        ResourcesRow? row;
        try { row = result.Deserialize<ResourcesRow>(HelperOptions); }
        catch (Exception e) when (e is JsonException or ArgumentException or NotSupportedException) { throw new ToolException(ErrorCodes.ResponseRejected); }
        if (row is null) throw new ToolException(ErrorCodes.ResponseRejected);
        var cpu = row.CpuPercent is { } p && double.IsFinite(p) ? Math.Clamp(Math.Round(p, 1), 0, 100) : (double?)null;
        var load = row.LoadAverage is { Count: 3 } l && l.All(double.IsFinite) ? l.Select(x => Math.Round(Math.Max(0, x), 2)).ToArray() : null;
        double? Percent(long? used, long? total) => used is >= 0 && total is > 0 ? Math.Round(100.0 * used.Value / total.Value, 1) : null;
        var memTotal = Count(row.MemoryTotalBytes); var memUsed = Count(row.MemoryUsedBytes);
        var swapTotal = Count(row.SwapTotalBytes); var swapUsed = Count(row.SwapUsedBytes);
        return new
        {
            cpuPercent = cpu,
            cpuCount = row.CpuCount is > 0 and < 100000 ? row.CpuCount : null,
            loadAverage = load,
            memory = new { totalBytes = memTotal, availableBytes = Count(row.MemoryAvailableBytes), usedBytes = memUsed, usedPercent = Percent(memUsed, memTotal) },
            swap = new { totalBytes = swapTotal, usedBytes = swapUsed, usedPercent = Percent(swapUsed, swapTotal) },
            disks = (row.Disks ?? []).Take(32).Select(d => new { mount = TextSanitizer.Clean(d.Mount ?? "", 256), usedBytes = Count(d.UsedBytes), totalBytes = Count(d.TotalBytes), usedPercent = Percent(Count(d.UsedBytes), Count(d.TotalBytes)) }),
            network = (row.Network ?? []).Take(16).Select(n => new { @interface = TextSanitizer.Clean(n.Interface ?? "", 32), rxBytes = Count(n.RxBytes), txBytes = Count(n.TxBytes) }),
            uptimeSeconds = Count(row.UptimeSeconds),
            kernel = TextSanitizer.Clean(row.Kernel ?? "", 64),
            sampledAt = Count(row.SampledAt),
        };
    }
}
