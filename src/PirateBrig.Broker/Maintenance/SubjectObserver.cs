using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using PirateBrig.Broker.Dispatch;
using PirateBrig.Core;

namespace PirateBrig.Broker.Maintenance;

/// <param name="Since">Container start time or service last transition time, as reported by the target.</param>
public sealed record SubjectState(bool Exists, string State, string Fingerprint, int? RestartCount, DateTimeOffset? Since)
{
    public string ToJson() => JsonSerializer.Serialize(this, StrictJson.Output);
    public static SubjectState? FromJson(string? json) => string.IsNullOrEmpty(json) ? null : JsonSerializer.Deserialize<SubjectState>(json, StrictJson.Output);
}

/// <summary>Observes the one container or registered service a plan targets, by immutable identity.</summary>
public sealed class SubjectObserver(ObservationService observations)
{
    public async Task<SubjectState> ObserveAsync(Resource resource, string targetKind, string nativeSubject, CancellationToken ct)
    {
        if (targetKind == "container")
        {
            var containers = await observations.RunAsync(resource, "docker.observe", (p, t, l, c) => p.ListContainersAsync(t, l, c), ct).ConfigureAwait(false);
            // A container recreated under the same name has a different id and is therefore a different, unplanned subject.
            var c = containers.FirstOrDefault(x => x.NativeId == nativeSubject);
            return c is null
                ? new SubjectState(false, "unknown", "", null, null)
                : new SubjectState(true, StateMap.Container(c.State), Fingerprint("container", c.NativeId, c.ImageDigest, c.ComposeProject, c.ComposeService), c.RestartCount, c.StartedAt);
        }

        var services = await observations.RunAsync(resource, "systemd.services", (p, t, l, c) => p.GetServicesAsync(t, l, [nativeSubject], c), ct).ConfigureAwait(false);
        var s = services.FirstOrDefault(x => x.Unit == nativeSubject);
        return s is null
            ? new SubjectState(false, "unknown", "", null, null)
            : new SubjectState(true, StateMap.Service(s.State), Fingerprint("service", s.Unit, StateMap.StartMode(s.StartMode)), null, s.LastTransitionAt);
    }

    /// <summary>Identity and deployment-relevant facts only. Run state, counters and timestamps are excluded so ordinary churn is not drift.</summary>
    public static string Fingerprint(params string?[] parts) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join("\n", parts.Select(p => p ?? "\u0000")))))[..32];

    public static bool PreconditionMet(string action, SubjectState s) => s.Exists && action switch
    {
        "container.restart" => s.State == "running",
        "container.start" => s.State is "stopped" or "created",
        "container.stop" => s.State == "running",
        "service.restart" => s.State is "running" or "failed",
        "service.start" => s.State is "stopped" or "failed",
        "service.stop" => s.State == "running",
        _ => false,
    };

    /// <summary>Whether the observed state shows that the action took effect, judged against what was recorded before it.</summary>
    public static bool PostconditionMet(string action, SubjectState before, SubjectState after)
    {
        if (!after.Exists || after.Fingerprint != before.Fingerprint) return false;
        if (action.EndsWith(".stop", StringComparison.Ordinal)) return after.State == "stopped";
        if (action.EndsWith(".start", StringComparison.Ordinal)) return after.State == "running";
        // A restart must be distinguishable from "nothing happened": it needs a newer start, or a higher restart count.
        var newer = after.Since is { } a && (before.Since is not { } b || a > b);
        var counted = after.RestartCount is { } ac && before.RestartCount is { } bc && ac > bc;
        return after.State == "running" && (newer || counted);
    }
}
