using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace PirateBrig.Core;

/// <summary>
/// Deterministic JSON for plan digests: object members sorted by ordinal name, no insignificant whitespace,
/// integers only (no floating point), minimal escaping. The broker produces this text; a digest supplied by a client
/// is never treated as proof of anything.
/// </summary>
public static class CanonicalJson
{
    public static string Serialize(JsonNode? node)
    {
        var sb = new StringBuilder();
        Write(sb, node);
        return sb.ToString();
    }

    public static string Digest(string canonical) => "sha256:" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));

    private static void Write(StringBuilder sb, JsonNode? node)
    {
        switch (node)
        {
            case null:
                sb.Append("null");
                break;
            case JsonObject o:
                sb.Append('{');
                var first = true;
                foreach (var (key, value) in o.OrderBy(p => p.Key, StringComparer.Ordinal))
                {
                    if (!first) sb.Append(',');
                    first = false;
                    WriteString(sb, key);
                    sb.Append(':');
                    Write(sb, value);
                }
                sb.Append('}');
                break;
            case JsonArray a:
                sb.Append('[');
                for (var i = 0; i < a.Count; i++)
                {
                    if (i > 0) sb.Append(',');
                    Write(sb, a[i]);
                }
                sb.Append(']');
                break;
            case JsonValue v:
                switch (v.GetValueKind())
                {
                    case JsonValueKind.String: WriteString(sb, v.GetValue<string>()); break;
                    case JsonValueKind.True: sb.Append("true"); break;
                    case JsonValueKind.False: sb.Append("false"); break;
                    case JsonValueKind.Number:
                        if (!long.TryParse(v.ToJsonString(), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var n))
                            throw new InvalidOperationException("canonical plans contain integers only");
                        sb.Append(n.ToString(CultureInfo.InvariantCulture));
                        break;
                    default: sb.Append("null"); break;
                }
                break;
        }
    }

    private static void WriteString(StringBuilder sb, string s)
    {
        sb.Append('"');
        foreach (var c in s)
        {
            switch (c)
            {
                case '"': sb.Append("\\\""); break;
                case '\\': sb.Append("\\\\"); break;
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                default:
                    if (c < 0x20 || c > 0x7e) sb.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                    else sb.Append(c);
                    break;
            }
        }
        sb.Append('"');
    }
}

// ---------- plan and operation tool contracts ----------

public sealed record PlanParameters(
    string? WorkloadId = null, string? ServiceId = null, int? GraceSeconds = null, string? ProjectId = null, string? RevisionId = null,
    string? CandidateDigest = null, string? RepositoryId = null, string? PolicyId = null, string? BackupId = null, string? Method = null, string? SourceOperationId = null,
    string? NetworkId = null, string? Address = null, string? Mac = null, string? Hostname = null, string? ReservationId = null, long? ExpectedRevision = null);

public sealed record PlanCreateRequest(string RequestKey, string Action, string ResourceId, PlanParameters Parameters);
public sealed record PlanIdRequest(string PlanId);
public sealed record PlanExecuteRequest(string PlanId, string RequestKey);
public sealed record OperationGetRequest(string OperationId, bool? IncludeSteps = null);

public sealed record PlanSummary(
    string Id, int Revision, string Digest, string Action, IReadOnlyList<string> TargetIds, int Risk, string State, DateTimeOffset ExpiresAt,
    IReadOnlyList<string> Impact, IReadOnlyList<string> BackupRequirements, string RollbackSummary, string ApprovalStatus, string ValidationStatus);

public sealed record PlanStepInfo(string Id, string ActionSummary, string TargetId, IReadOnlyList<string>? Preconditions, string VerificationSummary);

public sealed record PlanCreateData(PlanSummary Plan, IReadOnlyList<PlanStepInfo> Steps, string ApprovalInstructions);
public sealed record PlanGetData(PlanSummary Plan, IReadOnlyList<PlanStepInfo> Steps, DateTimeOffset? ValidationCheckedAt = null);

public sealed record PlanCheck(string Name, string Status, string? ReasonCode = null);
public sealed record PlanValidateData(string PlanId, bool Valid, IReadOnlyList<PlanCheck> Checks, DateTimeOffset CheckedAt, bool NewPlanRequired);

public sealed record OperationSummary(
    string Id, string PlanId, string State, DateTimeOffset CreatedAt, DateTimeOffset UpdatedAt, int StepCount, int CompletedSteps, string VerificationStatus, string RollbackStatus);

public sealed record OperationStepInfo(string Id, string State, string SafeSummary, DateTimeOffset? StartedAt = null, DateTimeOffset? FinishedAt = null);

public sealed record PlanExecuteData(OperationSummary Operation);
public sealed record OperationGetData(OperationSummary Operation, int NextPollAfterSeconds, IReadOnlyList<OperationStepInfo>? Steps = null, string? ManualActionRequired = null);

public static class PlanVocab
{
    public static readonly IReadOnlySet<string> TerminalOperationStates = new HashSet<string>(StringComparer.Ordinal)
        { "succeeded", "failed", "rolled_back", "rollback_failed", "cancelled", "needs_attention" };

    /// <summary>
    /// Units whose stop or restart can sever management access or weaken protection. They can never be planned,
    /// whatever policy says. Matching is by exact unit name without the ".service" suffix.
    /// </summary>
    public static readonly IReadOnlySet<string> ProtectedUnits = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "ssh", "sshd", "firewalld", "ufw", "nftables", "iptables", "ip6tables", "netfilter-persistent", "systemd-networkd", "networkmanager", "networking",
        "systemd-resolved", "systemd-logind", "systemd-journald", "dbus", "polkit", "sssd", "docker", "containerd", "auditd", "apparmor", "fail2ban", "wg-quick@wg0", "tailscaled",
    };

    public static bool IsProtectedUnit(string unit)
    {
        var name = unit.EndsWith(".service", StringComparison.OrdinalIgnoreCase) ? unit[..^8] : unit;
        return ProtectedUnits.Contains(name) || name.StartsWith("wg-quick@", StringComparison.OrdinalIgnoreCase) || name.StartsWith("sshd@", StringComparison.OrdinalIgnoreCase);
    }
}
