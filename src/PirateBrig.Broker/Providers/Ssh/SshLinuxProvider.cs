using System.Collections.Concurrent;
using System.Globalization;
using System.Text;
using System.Text.Json;
using PirateBrig.Core;

namespace PirateBrig.Broker.Providers.Ssh;

/// <summary>
/// Linux and Docker observations through the restricted target-side helper (see target/piratebrig-observe).
/// The broker sends one fixed verb and a JSON argument object on stdin; it never builds a shell command.
/// Helper output is untrusted: it is size-bounded, parsed against the expected shape, and mapped field by field.
/// Compatibility: helper schema 1. Any other schema is reported as unsupported rather than guessed at.
/// </summary>
public sealed class SshLinuxProvider(ISshExecutor ssh, TimeProvider clock) : IObservationProvider, IActionProvider
{
    public const string Id = "ssh-linux";
    public const int SupportedSchema = 1;
    private const int MaxOutput = 1024 * 1024;

    private static readonly Dictionary<string, string> ActionVerbs = new(StringComparer.Ordinal)
    {
        [ProviderActions.ServiceStart] = "service-start", [ProviderActions.ServiceStop] = "service-stop", [ProviderActions.ServiceRestart] = "service-restart",
        [ProviderActions.ContainerStart] = "container-start", [ProviderActions.ContainerStop] = "container-stop", [ProviderActions.ContainerRestart] = "container-restart",
    };

    private readonly ConcurrentDictionary<string, (DateTimeOffset At, HashSet<string> Capabilities)> _versions = new(StringComparer.Ordinal);

    public string ProviderId => Id;
    public bool RequiresCredential => true;
    public IReadOnlySet<string> Capabilities { get; } = new HashSet<string>(StringComparer.Ordinal)
        { "connectivity", "system.metrics", "system.logs", "systemd.services", "docker.observe", "docker.logs", "docker.control", "systemd.control", "system.processes" };
    public IReadOnlySet<string> SupportedActions => ProviderActions.All;

    // ---------------------------------------------------------------- plumbing

    private async Task<JsonElement> CallAsync(ProviderTarget target, CredentialLease? lease, string verb, object? args, CancellationToken ct)
    {
        if (lease is null) throw new ProviderException(ErrorCodes.CredentialUnavailable);
        SshExec result;
        try
        {
            var stdin = args is null ? null : JsonSerializer.SerializeToUtf8Bytes(args, StrictJson.Output);
            result = await ssh.RunAsync(target, lease, verb, stdin, MaxOutput, ct).ConfigureAwait(false);
        }
        catch (SshNotSentException e) { throw new ProviderException(e.Code); }
        catch (SshOutcomeUnknownException) { throw new ProviderException(ErrorCodes.TargetUnavailable); }

        var root = Parse(result.Stdout);
        switch (result.ExitStatus)
        {
            case 0 when root.TryGetProperty("ok", out var ok) && ok.ValueKind == JsonValueKind.True: return root;
            case 3: throw new ProviderException(ErrorCodes.CapabilityUnavailable);
            case 4: throw new ProviderException(ErrorCodes.NotFound);
            // The helper's own error text is not propagated; only the class of failure is.
            default: throw new ProviderException(ErrorCodes.ResponseRejected);
        }
    }

    private static JsonElement Parse(byte[] stdout)
    {
        try
        {
            using var doc = JsonDocument.Parse(stdout, new JsonDocumentOptions { MaxDepth = 8, AllowTrailingCommas = false, CommentHandling = JsonCommentHandling.Disallow });
            var root = doc.RootElement.Clone();
            if (root.ValueKind != JsonValueKind.Object) throw new ProviderException(ErrorCodes.ResponseRejected);
            if (!root.TryGetProperty("schema", out var schema) || !schema.TryGetInt32(out var s)) throw new ProviderException(ErrorCodes.ResponseRejected);
            if (s != SupportedSchema) throw new ProviderException(ErrorCodes.UnsupportedVersion);
            return root;
        }
        catch (JsonException)
        {
            throw new ProviderException(ErrorCodes.ResponseRejected);
        }
    }

    private async Task RequireAsync(ProviderTarget target, CredentialLease? lease, string capability, CancellationToken ct)
    {
        var key = target.EndpointId + "|" + (lease?.Generation ?? 0).ToString(CultureInfo.InvariantCulture);
        var now = clock.GetUtcNow();
        if (!_versions.TryGetValue(key, out var cached) || now - cached.At > TimeSpan.FromMinutes(5))
        {
            var root = await CallAsync(target, lease, "version", null, ct).ConfigureAwait(false);
            var caps = new HashSet<string>(StringComparer.Ordinal);
            if (root.TryGetProperty("capabilities", out var list) && list.ValueKind == JsonValueKind.Array)
                foreach (var c in list.EnumerateArray().Take(32))
                    if (c.ValueKind == JsonValueKind.String && Vocab.Capabilities.Contains(c.GetString()!)) caps.Add(c.GetString()!);
            cached = (now, caps);
            _versions[key] = cached;
        }
        // What the host reports is intersected with what this provider was built and tested for. It grants nothing by itself.
        if (!cached.Capabilities.Contains(capability)) throw new ProviderException(ErrorCodes.CapabilityUnavailable);
    }

    private static long? Long(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var n) && n >= 0 ? n : null;

    private static double? Number(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetDouble(out var n) && double.IsFinite(n) && n >= 0 ? n : null;

    private static string? Text(JsonElement e, string name, int max) =>
        e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? TextSanitizer.Clean(v.GetString(), max) : null;

    private static DateTimeOffset? Epoch(JsonElement e, string name) =>
        Long(e, name) is { } s and > 0 and < 4102444800 ? DateTimeOffset.FromUnixTimeSeconds(s) : null;

    private static IEnumerable<JsonElement> Items(JsonElement root, string name, int max)
    {
        if (!root.TryGetProperty(name, out var list) || list.ValueKind != JsonValueKind.Array) throw new ProviderException(ErrorCodes.ResponseRejected);
        return list.EnumerateArray().Where(i => i.ValueKind == JsonValueKind.Object).Take(max);
    }

    // ---------------------------------------------------------------- observations

    public Task<ConnectivityObservation> CheckConnectivityAsync(ProviderTarget target, CredentialLease? lease, CancellationToken ct) =>
        ssh.ProbeAsync(target, lease, ct);

    public async Task<HostMetrics> GetHostMetricsAsync(ProviderTarget target, CredentialLease? lease, CancellationToken ct)
    {
        await RequireAsync(target, lease, "system.metrics", ct).ConfigureAwait(false);
        var r = await CallAsync(target, lease, "metrics", null, ct).ConfigureAwait(false);
        var disks = new List<DiskUsage>();
        foreach (var d in Items(r, "disks", 32))
        {
            var mount = Text(d, "mount", 256);
            if (mount is { Length: > 0 } && Long(d, "usedBytes") is { } used && Long(d, "totalBytes") is { } total and > 0 && used <= total)
                disks.Add(new DiskUsage(mount, used, total));
        }
        var cpu = Number(r, "cpuPercent");
        if (cpu is > 100.0 * 1024) cpu = null;
        var memUsed = Long(r, "memoryUsedBytes"); var memTotal = Long(r, "memoryTotalBytes");
        if (memUsed > memTotal) memUsed = null;
        return new HostMetrics(cpu, memUsed, memTotal, disks, Long(r, "networkRxBytes"), Long(r, "networkTxBytes"), Long(r, "uptimeSeconds"),
            (int)Math.Clamp(Long(r, "sampleWindowSeconds") ?? 1, 1, 60), Epoch(r, "sampledAt") ?? clock.GetUtcNow());
    }

    public async Task<IReadOnlyList<ServiceObservation>> GetServicesAsync(ProviderTarget target, CredentialLease? lease, IReadOnlyList<string> units, CancellationToken ct)
    {
        // Units come from the administrator's registration, and are still re-validated before leaving the broker.
        if (units.Count is 0 or > 64 || units.Any(u => !InventoryValidator.IsValidUnit(u))) throw new ProviderException(ErrorCodes.InternalError);
        await RequireAsync(target, lease, "systemd.services", ct).ConfigureAwait(false);
        var r = await CallAsync(target, lease, "services", new { units }, ct).ConfigureAwait(false);
        var wanted = units.ToHashSet(StringComparer.Ordinal);
        var result = new List<ServiceObservation>();
        foreach (var s in Items(r, "services", 64))
        {
            var unit = Text(s, "unit", 128);
            // A reply about a unit that was not asked for is ignored: the target does not get to add entries.
            if (unit is null || !wanted.Contains(unit)) continue;
            result.Add(new ServiceObservation(unit, Text(s, "state", 32) ?? "unknown", Text(s, "startMode", 32), Epoch(s, "lastTransitionAt")));
        }
        return result;
    }

    public async Task<IReadOnlyList<ContainerObservation>> ListContainersAsync(ProviderTarget target, CredentialLease? lease, CancellationToken ct)
    {
        await RequireAsync(target, lease, "docker.observe", ct).ConfigureAwait(false);
        var r = await CallAsync(target, lease, "containers", null, ct).ConfigureAwait(false);
        var result = new List<ContainerObservation>();
        foreach (var c in Items(r, "containers", 500))
        {
            var id = Text(c, "nativeId", 64);
            if (id is null || id.Length != 64 || !id.All(char.IsAsciiHexDigitLower)) continue;
            var ports = new List<PortBinding>();
            if (c.TryGetProperty("ports", out var pl) && pl.ValueKind == JsonValueKind.Array)
                foreach (var p in pl.EnumerateArray().Where(p => p.ValueKind == JsonValueKind.Object).Take(64))
                    if (Long(p, "port") is { } port and >= 1 and <= 65535)
                        ports.Add(new PortBinding((int)port, Text(p, "protocol", 8) == "udp" ? "udp" : "tcp", Text(p, "exposure", 16) is "host" ? "host" : "internal"));
            DateTimeOffset? started = DateTimeOffset.TryParse(Text(c, "startedAt", 40), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var st) && st.Year > 2000 ? st : null;
            var restarts = Long(c, "restartCount");
            result.Add(new ContainerObservation(id, Text(c, "name", 128) ?? "", Text(c, "state", 32) ?? "unknown", Text(c, "healthStatus", 32), Text(c, "imageDigest", 71),
                restarts is <= int.MaxValue ? (int?)restarts : null, ports, started, Text(c, "composeProject", 64), Text(c, "composeService", 64)));
        }
        return result;
    }

    public async Task<ContainerStats?> GetContainerStatsAsync(ProviderTarget target, CredentialLease? lease, string nativeId, CancellationToken ct)
    {
        if (nativeId.Length != 64 || !nativeId.All(char.IsAsciiHexDigitLower)) throw new ProviderException(ErrorCodes.InternalError);
        await RequireAsync(target, lease, "docker.observe", ct).ConfigureAwait(false);
        try
        {
            var r = await CallAsync(target, lease, "container-stats", new { id = nativeId }, ct).ConfigureAwait(false);
            return new ContainerStats(Number(r, "cpuPercent"), Long(r, "memoryUsedBytes"), Long(r, "memoryLimitBytes"), Long(r, "networkRxBytes"), Long(r, "networkTxBytes"),
                1, Epoch(r, "sampledAt") ?? clock.GetUtcNow());
        }
        catch (ProviderException e) when (e.Code == ErrorCodes.NotFound)
        {
            return null;
        }
    }

    public async Task<IReadOnlyList<RawLogEvent>> GetLogsAsync(ProviderTarget target, CredentialLease? lease, LogQuery query, CancellationToken ct)
    {
        var capability = query.Source == "container" ? "docker.logs" : "system.logs";
        await RequireAsync(target, lease, capability, ct).ConfigureAwait(false);
        if (query.Source == "container" && (query.NativeSubject is not { Length: 64 } || !query.NativeSubject.All(char.IsAsciiHexDigitLower))) throw new ProviderException(ErrorCodes.InternalError);
        if (query.Source == "service" && (query.NativeSubject is null || !InventoryValidator.IsValidUnit(query.NativeSubject))) throw new ProviderException(ErrorCodes.InternalError);
        if (query.Source is not ("system" or "service" or "container")) throw new ProviderException(ErrorCodes.CapabilityUnavailable);

        var args = new Dictionary<string, object?>
        {
            ["source"] = query.Source,
            ["since"] = query.Since.ToUnixTimeSeconds(),
            ["until"] = query.Until.ToUnixTimeSeconds(),
            ["max"] = Math.Clamp(query.MaxEvents, 1, 2001),
        };
        if (query.NativeSubject is not null) args["subject"] = query.NativeSubject;
        if (query.Severity is not null) args["severity"] = query.Severity;

        var r = await CallAsync(target, lease, "logs", args, ct).ConfigureAwait(false);
        var events = new List<RawLogEvent>();
        foreach (var e in Items(r, "events", 2001))
        {
            if (Epoch(e, "timestamp") is not { } ts) continue;
            // The window is enforced again here: a target cannot slip in events from outside what was asked for.
            if (ts < query.Since.AddSeconds(-1) || ts > query.Until.AddSeconds(1)) continue;
            var message = e.TryGetProperty("message", out var m) && m.ValueKind == JsonValueKind.String ? m.GetString()! : null;
            if (message is null) continue;
            if (message.Length > 8192) message = message[..8192];
            events.Add(new RawLogEvent(ts, Text(e, "severity", 16) ?? "info", message));
        }
        return events;
    }

    public async Task<IReadOnlyList<ProcessObservation>> GetProcessesAsync(ProviderTarget target, CredentialLease? lease, string? namePrefix, string sort, int max, CancellationToken ct)
    {
        if (namePrefix is not null && (namePrefix.Length is 0 or > 64 || !namePrefix.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-'))) throw new ProviderException(ErrorCodes.InternalError);
        await RequireAsync(target, lease, "system.processes", ct).ConfigureAwait(false);
        var args = new Dictionary<string, object?> { ["sort"] = sort is "memory" or "name" ? sort : "cpu", ["max"] = Math.Clamp(max, 1, 100) };
        if (namePrefix is not null) args["prefix"] = namePrefix;
        var r = await CallAsync(target, lease, "processes", args, ct).ConfigureAwait(false);
        var result = new List<ProcessObservation>();
        foreach (var p in Items(r, "processes", 100))
        {
            var pid = Long(p, "pid") ?? 0;
            var name = Text(p, "name", 64) ?? "";
            if (pid is <= 0 or > int.MaxValue || name.Length == 0) continue;
            // A reply that ignores the requested prefix is filtered here too.
            if (namePrefix is not null && !name.StartsWith(namePrefix, StringComparison.Ordinal)) continue;
            result.Add(new ProcessObservation((int)pid, name, Number(p, "cpuPercent"), Long(p, "memoryBytes")));
        }
        return result;
    }

    // ---------------------------------------------------------------- actions (phase 3)

    /// <summary>
    /// Throws <see cref="ProviderException"/> only when the action certainly did not run. If the command may have
    /// reached the target and the result is not known, returns Delivered=false so the worker reconciles instead of retrying.
    /// </summary>
    public async Task<StepDispatch> ExecuteAsync(ProviderTarget target, CredentialLease? lease, ProviderStep step, CancellationToken ct)
    {
        if (lease is null || lease.Purpose != "operate") throw new ProviderException(ErrorCodes.CredentialUnavailable);
        if (!ActionVerbs.TryGetValue(step.Action, out var verb)) throw new ProviderException(ErrorCodes.PlanNotSupported);
        var isContainer = step.Action.StartsWith("container.", StringComparison.Ordinal);
        if (isContainer ? step.NativeSubject.Length != 64 || !step.NativeSubject.All(char.IsAsciiHexDigitLower) : !InventoryValidator.IsValidUnit(step.NativeSubject))
            throw new ProviderException(ErrorCodes.InternalError);

        var args = new Dictionary<string, object?> { ["subject"] = step.NativeSubject };
        if (isContainer && step.Action != ProviderActions.ContainerStart && step.GraceSeconds is { } grace) args["graceSeconds"] = Math.Clamp(grace, 5, 120);

        SshExec result;
        try
        {
            result = await ssh.RunAsync(target, lease, verb, JsonSerializer.SerializeToUtf8Bytes(args), 64 * 1024, ct).ConfigureAwait(false);
        }
        catch (SshNotSentException e) { throw new ProviderException(e.Code); }
        catch (SshOutcomeUnknownException) { return new StepDispatch(false, null); }
        catch (ProviderException) { return new StepDispatch(false, null); }
        catch (OperationCanceledException) { return new StepDispatch(false, null); }

        return result.ExitStatus switch
        {
            0 => new StepDispatch(true, null),
            2 => throw new ProviderException(ErrorCodes.PreconditionFailed),   // refused before acting
            3 => throw new ProviderException(ErrorCodes.CapabilityUnavailable), // helper or allowlist missing: nothing ran
            4 => throw new ProviderException(ErrorCodes.PolicyDenied),          // not in the target-side allowlist: nothing ran
            _ => new StepDispatch(false, null),                                 // started and failed or timed out: state unknown
        };
    }
}
