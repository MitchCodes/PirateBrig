using System.Collections.Concurrent;
using PirateBrig.Core;

namespace PirateBrig.Broker.Providers;

/// <summary>
/// Compiled synthetic provider for tests and demonstrations. It never opens a socket. Hosts are keyed by the
/// registered resource id; state is in memory and can be scripted by tests, including hostile output and failures.
/// </summary>
public sealed class FixtureProvider(TimeProvider clock) : IObservationProvider, IActionProvider, IDeploymentProvider, INetworkProvider
{
    public const string Id = "fixture";

    public sealed class FixtureContainer
    {
        public required string NativeId { get; init; }
        public required string Name { get; set; }
        public string State { get; set; } = "running";
        public string? Health { get; set; } = "healthy";
        public string? ImageDigest { get; set; } = "sha256:" + new string('a', 64);
        public int RestartCount { get; set; }
        public List<PortBinding> Ports { get; } = [new(8080, "tcp", "host")];
        public List<RawLogEvent> Logs { get; } = [];
        public DateTimeOffset? StartedAt { get; set; }
        public string? ComposeProject { get; set; }
        public string? ComposeService { get; set; }
    }

    public sealed class FixtureHost
    {
        public bool Reachable { get; set; } = true;
        public string? FailWith { get; set; }
        public TimeSpan Delay { get; set; }
        public double CpuPercent { get; set; } = 12.5;
        public long MemoryUsed { get; set; } = 2L << 30;
        public long MemoryTotal { get; set; } = 8L << 30;
        public List<DiskUsage> Disks { get; } = [new("/", 20L << 30, 100L << 30)];
        public long UptimeSeconds { get; set; } = 86_400;
        public ConcurrentDictionary<string, ServiceObservation> Services { get; } = new(StringComparer.Ordinal);
        public ConcurrentDictionary<string, FixtureContainer> Containers { get; } = new(StringComparer.Ordinal);
        public List<RawLogEvent> SystemLogs { get; } = [];

        /// <summary>Scripted behavior for the next mutation: "ok", "lost-response" (effect happens, delivery unknown), "no-effect-unknown", "ok-no-effect" (accepted but nothing changes) or an error code meaning it certainly did not run.</summary>
        public ConcurrentQueue<string> ActionScript { get; } = new();
        public List<string> ActionLog { get; } = [];
        public ConcurrentDictionary<string, string> ComposeDeployed { get; } = new(StringComparer.Ordinal);
        public ConcurrentDictionary<string, BackupFacts> Backups { get; } = new(StringComparer.Ordinal);
        public ConcurrentDictionary<string, DhcpReservation> Reservations { get; } = new(StringComparer.Ordinal);
        public List<DhcpLease> Leases { get; } = [];
        public List<ProcessObservation> Processes { get; } = [new(1, "systemd", 0.1, 12L << 20), new(812, "nginx", 3.5, 64L << 20), new(940, "postgres", 9.25, 512L << 20)];
        public int ObservationCalls;
    }

    private readonly ConcurrentDictionary<string, FixtureHost> _hosts = new(StringComparer.Ordinal);

    /// <summary>Carries synthetic host state into a new broker instance, as real hosts keep their state across a broker restart.</summary>
    public void AdoptFrom(FixtureProvider previous) { foreach (var (k, v) in previous._hosts) _hosts[k] = v; }

    public FixtureHost Host(string resourceId) => _hosts.GetOrAdd(resourceId, _ => DefaultHost());

    private FixtureHost DefaultHost()
    {
        var now = clock.GetUtcNow();
        var host = new FixtureHost();
        host.Services["nginx.service"] = new ServiceObservation("nginx.service", "running", "automatic", now.AddHours(-3));
        host.Services["postgresql.service"] = new ServiceObservation("postgresql.service", "running", "automatic", now.AddHours(-3));
        var web = new FixtureContainer { NativeId = new string('1', 64), Name = "web", StartedAt = now.AddHours(-2) };
        web.Logs.Add(new RawLogEvent(now.AddMinutes(-5), "info", "listening on 8080"));
        web.Logs.Add(new RawLogEvent(now.AddMinutes(-4), "error", "upstream timed out"));
        host.Containers[web.NativeId] = web;
        host.Containers[new string('2', 64)] = new FixtureContainer { NativeId = new string('2', 64), Name = "db", Health = null, StartedAt = now.AddHours(-2) };
        host.SystemLogs.Add(new RawLogEvent(now.AddMinutes(-10), "info", "Started Daily apt download activities."));
        host.SystemLogs.Add(new RawLogEvent(now.AddMinutes(-3), "warning", "disk usage above 80 percent on /"));
        return host;
    }

    public string ProviderId => Id;
    public bool RequiresCredential => false;
    public IReadOnlySet<string> Capabilities { get; } = new HashSet<string>(StringComparer.Ordinal)
        { "connectivity", "system.metrics", "system.logs", "systemd.services", "docker.observe", "docker.logs", "docker.control", "systemd.control", "compose.observe", "compose.control", "backup.observe", "backup.control", "updates.observe", "network.observe", "network.dhcp.control", "system.processes" };
    public IReadOnlySet<string> SupportedActions => ProviderActions.All;

    private async Task<FixtureHost> EnterAsync(ProviderTarget target, CancellationToken ct)
    {
        var host = Host(target.ResourceId);
        Interlocked.Increment(ref host.ObservationCalls);
        if (host.Delay > TimeSpan.Zero) await Task.Delay(host.Delay, clock, ct).ConfigureAwait(false);
        if (host.FailWith is { } code) throw new ProviderException(code);
        if (!host.Reachable) throw new ProviderException(ErrorCodes.TargetUnavailable);
        return host;
    }

    public async Task<ConnectivityObservation> CheckConnectivityAsync(ProviderTarget target, CredentialLease? lease, CancellationToken ct)
    {
        var host = Host(target.ResourceId);
        if (host.Delay > TimeSpan.Zero) await Task.Delay(host.Delay, clock, ct).ConfigureAwait(false);
        if (host.FailWith == ErrorCodes.TrustFailure) return new ConnectivityObservation(true, "failed", null, null);
        return new ConnectivityObservation(host.Reachable, host.Reachable ? "verified" : "not_applicable", null, host.Reachable ? 1.5 : null);
    }

    public async Task<HostMetrics> GetHostMetricsAsync(ProviderTarget target, CredentialLease? lease, CancellationToken ct)
    {
        var h = await EnterAsync(target, ct).ConfigureAwait(false);
        return new HostMetrics(h.CpuPercent, h.MemoryUsed, h.MemoryTotal, [.. h.Disks], 1_000_000, 2_000_000, h.UptimeSeconds, 1, clock.GetUtcNow());
    }

    public async Task<IReadOnlyList<ServiceObservation>> GetServicesAsync(ProviderTarget target, CredentialLease? lease, IReadOnlyList<string> units, CancellationToken ct)
    {
        var h = await EnterAsync(target, ct).ConfigureAwait(false);
        return units.Select(u => h.Services.TryGetValue(u, out var s) ? s : new ServiceObservation(u, "unknown", null, null)).ToList();
    }

    public async Task<IReadOnlyList<ContainerObservation>> ListContainersAsync(ProviderTarget target, CredentialLease? lease, CancellationToken ct)
    {
        var h = await EnterAsync(target, ct).ConfigureAwait(false);
        return h.Containers.Values.OrderBy(c => c.Name, StringComparer.Ordinal)
            .Select(c => new ContainerObservation(c.NativeId, c.Name, c.State, c.Health, c.ImageDigest, c.RestartCount, [.. c.Ports], c.StartedAt, c.ComposeProject, c.ComposeService)).ToList();
    }

    public async Task<ContainerStats?> GetContainerStatsAsync(ProviderTarget target, CredentialLease? lease, string nativeId, CancellationToken ct)
    {
        var h = await EnterAsync(target, ct).ConfigureAwait(false);
        return h.Containers.ContainsKey(nativeId) ? new ContainerStats(3.25, 256L << 20, 1L << 30, 1234, 5678, 1, clock.GetUtcNow()) : null;
    }

    public async Task<IReadOnlyList<RawLogEvent>> GetLogsAsync(ProviderTarget target, CredentialLease? lease, LogQuery query, CancellationToken ct)
    {
        var h = await EnterAsync(target, ct).ConfigureAwait(false);
        IEnumerable<RawLogEvent> source = query.Source switch
        {
            "system" => h.SystemLogs,
            "container" => query.NativeSubject is not null && h.Containers.TryGetValue(query.NativeSubject, out var c) ? c.Logs : throw new ProviderException(ErrorCodes.NotFound),
            _ => [],
        };
        return source.Where(e => e.Timestamp >= query.Since && e.Timestamp <= query.Until && (query.Severity is null || e.Severity == query.Severity))
            .OrderBy(e => e.Timestamp).Take(query.MaxEvents).ToList();
    }

    public async Task<StepDispatch> ExecuteAsync(ProviderTarget target, CredentialLease? lease, ProviderStep step, CancellationToken ct)
    {
        var host = Host(target.ResourceId);
        if (!ProviderActions.All.Contains(step.Action)) throw new ProviderException(ErrorCodes.PlanNotSupported);
        if (host.Delay > TimeSpan.Zero) await Task.Delay(host.Delay, clock, ct).ConfigureAwait(false);
        var script = host.ActionScript.TryDequeue(out var s) ? s : "ok";
        if (script is not ("ok" or "lost-response" or "no-effect-unknown" or "ok-no-effect")) throw new ProviderException(script);

        if (script is not ("no-effect-unknown" or "ok-no-effect"))
        {
            lock (host.ActionLog) host.ActionLog.Add($"{step.Action}:{step.NativeSubject}");
            Apply(host, step);
        }
        return script is "ok" or "ok-no-effect" ? new StepDispatch(true, "fx-" + Guid.NewGuid().ToString("N")[..12]) : new StepDispatch(false, null);
    }

    private void Apply(FixtureHost host, ProviderStep step)
    {
        var now = clock.GetUtcNow();
        if (step.Action.StartsWith("container.", StringComparison.Ordinal))
        {
            if (!host.Containers.TryGetValue(step.NativeSubject, out var c)) throw new ProviderException(ErrorCodes.NotFound);
            switch (step.Action)
            {
                case ProviderActions.ContainerStop: c.State = "stopped"; break;
                case ProviderActions.ContainerStart: c.State = "running"; c.StartedAt = now; break;
                case ProviderActions.ContainerRestart: c.State = "running"; c.StartedAt = now; c.RestartCount++; break;
            }
        }
        else
        {
            if (!host.Services.TryGetValue(step.NativeSubject, out var svc)) throw new ProviderException(ErrorCodes.NotFound);
            host.Services[step.NativeSubject] = step.Action switch
            {
                ProviderActions.ServiceStop => svc with { State = "stopped", LastTransitionAt = now },
                _ => svc with { State = "running", LastTransitionAt = now },
            };
        }
    }
    public async Task<IReadOnlyList<ProcessObservation>> GetProcessesAsync(ProviderTarget target, CredentialLease? lease, string? namePrefix, string sort, int max, CancellationToken ct)
    {
        var h = await EnterAsync(target, ct).ConfigureAwait(false);
        return h.Processes.Where(p => namePrefix is null || p.Name.StartsWith(namePrefix, StringComparison.Ordinal)).Take(max).ToList();
    }

    // ---------------------------------------------------------------- deployment and backup (synthetic)

    private string NextScript(FixtureHost host) => host.ActionScript.TryDequeue(out var s) ? s : "ok";

    private static void Log(FixtureHost host, string entry) { lock (host.ActionLog) host.ActionLog.Add(entry); }

    public Task<string?> GetDeployedDigestAsync(string resourceId, string project, CancellationToken ct) =>
        Task.FromResult(Host(resourceId).ComposeDeployed.TryGetValue(project, out var d) ? d : null);

    public Task<StepDispatch> ApplyRevisionAsync(string resourceId, string project, string revisionDigest, CancellationToken ct)
    {
        var host = Host(resourceId);
        var script = NextScript(host);
        switch (script)
        {
            case "ok": host.ComposeDeployed[project] = revisionDigest; Log(host, $"compose.apply:{project}"); return Task.FromResult(new StepDispatch(true, "fx-deploy"));
            // Some services moved to the new revision and some did not: the deployed state matches neither revision.
            case "partial": host.ComposeDeployed[project] = "partial:" + revisionDigest; Log(host, $"compose.apply:{project}"); return Task.FromResult(new StepDispatch(true, "fx-deploy"));
            case "lost-response": host.ComposeDeployed[project] = revisionDigest; Log(host, $"compose.apply:{project}"); return Task.FromResult(new StepDispatch(false, null));
            case "no-effect-unknown": return Task.FromResult(new StepDispatch(false, null));
            default: throw new ProviderException(script);
        }
    }

    public Task<BackupFacts?> GetBackupAsync(string resourceId, string backupId, CancellationToken ct) =>
        Task.FromResult(Host(resourceId).Backups.TryGetValue(backupId, out var b) ? b : null);

    public Task<StepDispatch> CreateBackupAsync(string resourceId, string repositoryId, string backupId, CancellationToken ct)
    {
        var host = Host(resourceId);
        var script = NextScript(host);
        if (script is not ("ok" or "backup-failed")) throw new ProviderException(script);
        host.Backups[backupId] = new BackupFacts(script == "ok" ? "successful" : "failed", script == "ok" ? 1024L * 1024 : null, "none", "unknown", null);
        Log(host, $"backup.create:{repositoryId}");
        return Task.FromResult(new StepDispatch(true, "fx-backup"));
    }

    public Task<StepDispatch> VerifyBackupAsync(string resourceId, string backupId, string method, CancellationToken ct)
    {
        var host = Host(resourceId);
        var script = NextScript(host);
        if (script is not ("ok" or "verify-failed")) throw new ProviderException(script);
        if (!host.Backups.TryGetValue(backupId, out var b)) throw new ProviderException(ErrorCodes.NotFound);
        host.Backups[backupId] = b with { VerificationMethod = method, VerificationOutcome = script == "ok" ? "passed" : "failed", VerifiedAt = clock.GetUtcNow() };
        Log(host, $"backup.verify:{method}");
        return Task.FromResult(new StepDispatch(true, "fx-verify"));
    }

    // ---------------------------------------------------------------- network (synthetic)

    public Task<IReadOnlyList<NetworkInterfaceInfo>> GetInterfacesAsync(string resourceId, CancellationToken ct) =>
        Task.FromResult<IReadOnlyList<NetworkInterfaceInfo>>([new("if_wan", "wan", "up", ["198.51.100.2/24"]), new("if_lan", "lan", "up", ["192.0.2.1/24"])]);

    public Task<IReadOnlyList<GatewayInfo>> GetGatewaysAsync(string resourceId, CancellationToken ct) =>
        Task.FromResult<IReadOnlyList<GatewayInfo>>([new("gw_wan", "online", 4.2)]);

    public Task<(bool Enabled, string? RulesetRevision)> GetFirewallStatusAsync(string resourceId, CancellationToken ct) =>
        Task.FromResult<(bool, string?)>((true, "rev-17"));

    public Task<IReadOnlyList<DhcpLease>> GetLeasesAsync(string resourceId, CancellationToken ct) =>
        Task.FromResult<IReadOnlyList<DhcpLease>>([.. Host(resourceId).Leases]);

    public Task<IReadOnlyList<DhcpReservation>> GetReservationsAsync(string resourceId, string networkId, CancellationToken ct) =>
        Task.FromResult<IReadOnlyList<DhcpReservation>>(networkId == "n_lan" ? [.. Host(resourceId).Reservations.Values.OrderBy(r => r.Id, StringComparer.Ordinal)] : []);

    public Task<IReadOnlyList<(string NetworkId, string Cidr, IReadOnlyList<string> ProtectedAddresses)>> GetNetworksAsync(string resourceId, CancellationToken ct) =>
        Task.FromResult<IReadOnlyList<(string, string, IReadOnlyList<string>)>>([("n_lan", "192.0.2.0/24", ["192.0.2.1", "192.0.2.2"])]);

    public Task<StepDispatch> PutReservationAsync(string resourceId, string networkId, DhcpReservation reservation, long? expectedRevision, CancellationToken ct)
    {
        var host = Host(resourceId);
        var script = NextScript(host);
        if (script == "no-effect-unknown") return Task.FromResult(new StepDispatch(false, null));
        if (script != "ok") throw new ProviderException(script);
        lock (host.Reservations)
        {
            var exists = host.Reservations.TryGetValue(reservation.Id, out var current);
            // Optimistic concurrency at the appliance: a stale revision changes nothing.
            if (expectedRevision is null ? exists : !exists || current!.Revision != expectedRevision) throw new ProviderException(ErrorCodes.StateDrift);
            host.Reservations[reservation.Id] = reservation with { Revision = (current?.Revision ?? 0) + 1 };
        }
        Log(host, $"dhcp.put:{reservation.Id}");
        return Task.FromResult(new StepDispatch(true, "fx-dhcp"));
    }
}