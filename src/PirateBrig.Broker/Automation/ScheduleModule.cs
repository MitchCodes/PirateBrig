using System.Text.Json;
using PirateBrig.Broker.Deployment;
using PirateBrig.Broker.Ipc;
using PirateBrig.Broker.Persistence;
using PirateBrig.Core;
using Microsoft.Extensions.Logging;

namespace PirateBrig.Broker.Automation;

public sealed record Schedule(string Id, string ResourceId, int IntervalMinutes, bool Enabled, DateTimeOffset? LastRunAt, string? LastOutcome);
public sealed record FindingRow(long Id, string DedupKey, string ResourceId, string Category, string Severity, string Summary, DateTimeOffset FirstSeen, DateTimeOffset LastSeen, int Occurrences, string State, DateTimeOffset? ResolvedAt);

/// <summary>
/// Phase 7: scheduled, bounded, read-only observations that run inside the broker whether or not any AI session
/// exists. They produce deduplicated findings for a human to review.
///
/// A schedule can only observe. It has no principal, cannot create or approve a plan, cannot extend any expiry and
/// has no path to a provider's action interface. Notifications are not implemented; findings are read through the
/// administrative channel and the maintenance report.
/// </summary>
public sealed class ScheduleModule(BrokerRuntime rt, DeploymentModule deployment) : IAsyncDisposable
{
    private const int MaxRunsPerTick = 5;
    private readonly CancellationTokenSource _stop = new();
    private readonly ILogger _log = rt.Logs.CreateLogger("PirateBrig.Broker.Scheduler");
    private Task? _loop;

    public TimeSpan TickInterval { get; set; } = TimeSpan.FromSeconds(30);

    public static void Attach(BrokerRuntime runtime, DeploymentModule deployment)
    {
        var module = new ScheduleModule(runtime, deployment);
        runtime.Extensions[typeof(ScheduleModule)] = module;
        runtime.Admin.Register("admin.schedule.add", module.AdminAdd);
        runtime.Admin.Register("admin.schedule.list", (_, _) => new { schedules = module.List() });
        runtime.Admin.Register("admin.schedule.remove", (p, _) => new { removed = runtime.Database.Write(db => db.Exec("DELETE FROM schedules WHERE id=$i", ("$i", Check.Id(StrictJson.Read<IdParams>(p, "params").Id, "id")))) > 0 });
        runtime.Admin.Register("admin.report.list", (_, _) => new { findings = module.Findings(null, includeResolved: true).Take(500) });
        runtime.AddDisposable(module);
        runtime.AddStatus(() => new { module = "scheduler", schedules = module.List().Count, openFindings = module.Findings(null, false).Count, writes = "none: schedules are read-only" });
        runtime.EnabledPhase = Math.Max(runtime.EnabledPhase, 7);
    }

    private sealed record IdParams(string Id);
    private sealed record AddParams(string Id, string ResourceId, int IntervalMinutes);

    private object AdminAdd(JsonElement p, IpcCaller caller)
    {
        var a = StrictJson.Read<AddParams>(p, "params");
        if (rt.Inventory.GetResource(Check.Id(a.ResourceId, "resourceId")) is null) throw new ToolException(ErrorCodes.NotFound);
        // A floor on the interval is the rate budget: no schedule can poll a host more often than every five minutes.
        if (a.IntervalMinutes is < 5 or > 1440) throw ToolException.Invalid("intervalMinutes");
        rt.Database.Write(db => db.Exec("INSERT INTO schedules(id, resource_id, interval_minutes, enabled) VALUES ($i,$r,$m,1)", ("$i", Check.Id(a.Id, "id")), ("$r", a.ResourceId), ("$m", a.IntervalMinutes)));
        return new { a.Id };
    }

    public IReadOnlyList<Schedule> List() => rt.Database.Read(db => db.Query("SELECT id, resource_id, interval_minutes, enabled, last_run_at, last_outcome FROM schedules ORDER BY id",
        r => new Schedule(r.GetString(0), r.GetString(1), r.GetInt32(2), r.GetInt64(3) != 0, r.TimeOrNull(4), r.Str(5))));

    public IReadOnlyList<FindingRow> Findings(string? resourceId, bool includeResolved) => rt.Database.Read(db => db.Query(
        "SELECT id, dedup_key, resource_id, category, severity, summary, first_seen, last_seen, occurrences, state, resolved_at FROM findings WHERE ($r IS NULL OR resource_id=$r) AND ($all=1 OR state='open') ORDER BY id DESC LIMIT 1000",
        r => new FindingRow(r.GetInt64(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetString(5), r.Time(6), r.Time(7), r.GetInt32(8), r.GetString(9), r.TimeOrNull(10)),
        ("$r", resourceId), ("$all", includeResolved ? 1 : 0)));

    public void Start() => _loop = Task.Run(async () =>
    {
        try
        {
            while (!_stop.IsCancellationRequested)
            {
                try { await RunDueAsync(_stop.Token).ConfigureAwait(false); }
                catch (Exception e) when (e is not OperationCanceledException) { _log.LogError("scheduler tick failed with {Type}", e.GetType().Name); }
                await Task.Delay(TickInterval, _stop.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) { }
    });

    /// <summary>
    /// Runs every schedule that is due, once. A schedule that missed many intervals while the host slept or the
    /// broker was down runs a single time, not once per missed interval. At most a few schedules run per tick.
    /// </summary>
    public async Task<int> RunDueAsync(CancellationToken ct)
    {
        var now = rt.Clock.GetUtcNow();
        var due = List().Where(s => s.Enabled && (s.LastRunAt is null || now - s.LastRunAt >= TimeSpan.FromMinutes(s.IntervalMinutes) || s.LastRunAt > now))
            .OrderBy(s => s.LastRunAt ?? DateTimeOffset.MinValue).Take(MaxRunsPerTick).ToList();
        foreach (var s in due)
        {
            var outcome = await ObserveAsync(s, ct).ConfigureAwait(false);
            var policyVersion = rt.Security.PolicyVersion;
            rt.Database.Write(db =>
            {
                db.Exec("UPDATE schedules SET last_run_at=$t, last_outcome=$o WHERE id=$i", ("$t", rt.Clock.GetUtcNow().Iso()), ("$o", outcome), ("$i", s.Id));
                AuditStore.Append(db, new AuditRecord(Guid.NewGuid().ToString("N"), "scheduler", null, "scheduled_observation", Permissions.HealthRead, s.ResourceId, null, null, policyVersion,
                    "allowed", outcome == "observed" ? "success" : "failure", outcome == "observed" ? null : ErrorCodes.TargetUnavailable, null, null, $"schedule {s.Id} {outcome}"), rt.Clock);
            });
        }
        return due.Count;
    }

    private async Task<string> ObserveAsync(Schedule schedule, CancellationToken ct)
    {
        var resource = rt.Inventory.GetResource(schedule.ResourceId);
        if (resource is null || !resource.Enabled) return "skipped";
        var seen = new Dictionary<string, (string Category, string Severity, string Summary)>(StringComparer.Ordinal);
        var checkedCategories = new HashSet<string>(StringComparer.Ordinal);
        var reachable = true;

        if (rt.Observations.Supports(resource, "system.metrics"))
        {
            try
            {
                var m = await rt.Observations.RunAsync(resource, "system.metrics", (p, t, l, c) => p.GetHostMetricsAsync(t, l, c), ct).ConfigureAwait(false);
                checkedCategories.Add("system"); checkedCategories.Add("storage");
                if (m.CpuPercent >= 95) seen["system:cpu"] = ("system", "warning", "CPU usage is at or above 95 percent.");
                if (m.MemoryUsedBytes is { } u && m.MemoryTotalBytes is > 0 && 100.0 * u / m.MemoryTotalBytes.Value >= 95) seen["system:memory"] = ("system", "warning", "Memory usage is at or above 95 percent.");
                var index = 0;
                foreach (var d in m.Disks.Take(32))
                {
                    var pct = d.TotalBytes > 0 ? 100.0 * d.UsedBytes / d.TotalBytes : 0;
                    // The mount path is not stored in a finding; filesystems are numbered in reported order.
                    if (pct >= 95) seen[$"storage:fs{index}"] = ("storage", "critical", $"Filesystem {index} is at or above 95 percent used.");
                    else if (pct >= 85) seen[$"storage:fs{index}"] = ("storage", "warning", $"Filesystem {index} is at or above 85 percent used.");
                    index++;
                }
            }
            catch (ToolException) { reachable = false; }
        }
        if (reachable && rt.Observations.Supports(resource, "docker.observe"))
        {
            try
            {
                var containers = await rt.Observations.RunAsync(resource, "docker.observe", (p, t, l, c) => p.ListContainersAsync(t, l, c), ct).ConfigureAwait(false);
                checkedCategories.Add("workloads");
                foreach (var c in containers.Take(500))
                {
                    if (c.NativeId is not { Length: >= 12 } || !c.NativeId.All(char.IsAsciiHexDigit)) continue;
                    var id = InventoryStore.WorkloadId(resource.Id, c.NativeId);
                    var state = Dispatch.StateMap.Container(c.State);
                    // Findings name the broker-issued workload id, never the container's own (untrusted) name.
                    if (c.HealthStatus == "unhealthy") seen[$"workloads:{id}:unhealthy"] = ("workloads", "warning", $"Workload {id} reports unhealthy.");
                    if (state == "failed") seen[$"workloads:{id}:failed"] = ("workloads", "critical", $"Workload {id} is in a failed state.");
                    if (state == "restarting") seen[$"workloads:{id}:restarting"] = ("workloads", "warning", $"Workload {id} is restarting.");
                }
            }
            catch (ToolException) { reachable = false; }
        }

        if (deployment.ListBackups(resource.Id) is { Count: > 0 })
        {
            checkedCategories.Add("backups");
            if (deployment.FreshVerifiedBackup(resource.Id) is null) seen["backups:stale"] = ("backups", "warning", "No backup inside the freshness window has passed a checksum or restore test.");
        }

        if (!reachable) seen["reachability"] = ("reachability", "critical", "A scheduled observation could not reach the resource. Health is unknown, not healthy.");
        else checkedCategories.Add("reachability");

        var now = rt.Clock.GetUtcNow().Iso();
        rt.Database.Write(db =>
        {
            foreach (var (key, f) in seen)
            {
                var dedup = resource.Id + "|" + key;
                // The same condition seen again updates one open finding instead of creating a new one each run.
                var updated = db.Exec("UPDATE findings SET last_seen=$t, occurrences=occurrences+1, severity=$s, summary=$sum WHERE dedup_key=$k AND state='open'", ("$t", now), ("$s", f.Severity), ("$sum", f.Summary), ("$k", dedup));
                if (updated == 0)
                    db.Exec("INSERT INTO findings(dedup_key, resource_id, category, severity, summary, first_seen, last_seen, occurrences, state, provenance) VALUES ($k,$r,$c,$s,$sum,$t,$t,1,'open','scheduled-observation')",
                        ("$k", dedup), ("$r", resource.Id), ("$c", f.Category), ("$s", f.Severity), ("$sum", f.Summary), ("$t", now));
            }
            // A finding is resolved only when its category was actually checked this run and the condition is gone.
            // An unreachable host resolves nothing.
            foreach (var open in db.Query("SELECT id, dedup_key, category FROM findings WHERE resource_id=$r AND state='open'", r => (Id: r.GetInt64(0), Key: r.GetString(1), Category: r.GetString(2)), ("$r", resource.Id)))
                if (checkedCategories.Contains(open.Category) && !seen.ContainsKey(open.Key[(resource.Id.Length + 1)..]))
                    db.Exec("UPDATE findings SET state='resolved', resolved_at=$t WHERE id=$i", ("$t", now), ("$i", open.Id));
        });
        return reachable ? "observed" : "unreachable";
    }

    private int _disposed;

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        await _stop.CancelAsync().ConfigureAwait(false);
        if (_loop is not null) await _loop.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        _stop.Dispose();
    }
}
