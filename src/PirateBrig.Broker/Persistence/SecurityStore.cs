using PirateBrig.Core;

namespace PirateBrig.Broker.Persistence;

/// <summary>Principals and policy rules. Every change bumps the policy version, which invalidates dependent plans.</summary>
public sealed class SecurityStore(Database database, TimeProvider clock)
{
    public long PolicyVersion => database.Read(db => long.Parse(db.Scalar<string>("SELECT value FROM meta WHERE key='policy_version'")!, System.Globalization.CultureInfo.InvariantCulture));

    private static Principal Map(Microsoft.Data.Sqlite.SqliteDataReader r) => new(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetInt64(4));

    /// <param name="sid">An operating-system identity: a Windows SID or "uid:N".</param>
    public Principal? FindByIdentity(string sid)
    {
        var (kind, value) = LocalIdentity.Split(sid);
        return database.Read(db => db.One("SELECT id, binding_kind, binding_value, status, revocation_generation FROM principals WHERE binding_kind=$k AND binding_value=$v", Map, ("$k", kind), ("$v", value)));
    }

    public Principal? Get(string id) =>
        database.Read(db => db.One("SELECT id, binding_kind, binding_value, status, revocation_generation FROM principals WHERE id=$i", Map, ("$i", id)));

    public IReadOnlyList<Principal> ListPrincipals() =>
        database.Read(db => db.Query("SELECT id, binding_kind, binding_value, status, revocation_generation FROM principals ORDER BY id", Map));

    public void AddPrincipal(string id, string sid) => database.Write(db =>
    {
        var (kind, value) = LocalIdentity.Split(sid);
        db.Exec("INSERT INTO principals(id, binding_kind, binding_value, status, created_at) VALUES ($i,$k,$v,'active',$t)", ("$i", id), ("$k", kind), ("$v", value), ("$t", clock.GetUtcNow().Iso()));
        InventoryStore.Bump(db, "policy_version");
    });

    /// <summary>Disabling takes effect on the next authorization check and bumps the revocation generation.</summary>
    public void SetStatus(string id, string status) => database.Write(db =>
    {
        var n = db.Exec("UPDATE principals SET status=$s, revocation_generation=revocation_generation+1 WHERE id=$i", ("$s", status), ("$i", id));
        if (n == 0) throw new ToolException(ErrorCodes.NotFound);
        InventoryStore.Bump(db, "policy_version");
    });

    public void AddRule(PolicyRule rule) => database.Write(db =>
    {
        db.Exec("INSERT INTO policy_rules(id, principal_id, effect, action, resource_selector, child_selector, enabled, created_at) VALUES ($i,$p,$e,$a,$r,$c,$en,$t)",
            ("$i", rule.Id), ("$p", rule.PrincipalId), ("$e", rule.Effect), ("$a", rule.Action), ("$r", rule.ResourceSelector), ("$c", rule.ChildSelector), ("$en", rule.Enabled ? 1 : 0), ("$t", clock.GetUtcNow().Iso()));
        InventoryStore.Bump(db, "policy_version");
    });

    public bool RemoveRule(string id) => database.Write(db =>
    {
        var n = db.Exec("DELETE FROM policy_rules WHERE id=$i", ("$i", id));
        if (n > 0) InventoryStore.Bump(db, "policy_version");
        return n > 0;
    });

    public IReadOnlyList<PolicyRule> ListRules(string? principalId = null) =>
        database.Read(db => db.Query("SELECT id, principal_id, effect, action, resource_selector, child_selector, enabled FROM policy_rules WHERE ($p IS NULL OR principal_id=$p) ORDER BY id",
            r => new PolicyRule(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetString(5), r.GetInt64(6) != 0), ("$p", principalId)));
}

public sealed record AuditRecord(
    string RequestId, string Channel, string? PrincipalId, string Tool, string? Action, string? ResourceId, string? ChildId,
    string? ArgsDigest, long PolicyVersion, string Authorization, string Outcome, string? ErrorCode, double? DurationMs, string? OperationId, string Summary);

public sealed record AuditRow(long Seq, DateTimeOffset Timestamp, AuditRecord Record);

public interface IAuditStore
{
    long Append(AuditRecord record);
    long MaxSeq();
    IReadOnlyList<AuditRow> Query(DateTimeOffset since, DateTimeOffset until, string? resourceId, string? operationId, string? outcome, long upperSeq, long offset, int limit);
}

/// <summary>Append-only logical audit. Summaries are fixed templates or sanitized text; raw infrastructure bodies and credentials never enter.</summary>
public sealed class AuditStore(Database database, TimeProvider clock) : IAuditStore
{
    public long Append(AuditRecord r) => database.Write(db => Append(db, r, clock));

    internal static long Append(Db db, AuditRecord r, TimeProvider clock)
    {
        db.Exec("""
            INSERT INTO audit(ts, request_id, channel, principal_id, tool, action, resource_id, child_id, args_digest, policy_version, authorization, outcome, error_code, duration_ms, operation_id, summary)
            VALUES ($ts,$rid,$ch,$p,$tool,$act,$res,$child,$args,$pv,$auth,$out,$err,$dur,$op,$sum)
            """,
            ("$ts", clock.GetUtcNow().Iso()), ("$rid", r.RequestId), ("$ch", r.Channel), ("$p", r.PrincipalId), ("$tool", r.Tool), ("$act", r.Action),
            ("$res", r.ResourceId), ("$child", r.ChildId), ("$args", r.ArgsDigest), ("$pv", r.PolicyVersion), ("$auth", r.Authorization), ("$out", r.Outcome),
            ("$err", r.ErrorCode), ("$dur", r.DurationMs), ("$op", r.OperationId), ("$sum", TextSanitizer.Clean(r.Summary, 512)));
        return db.LastInsertRowId();
    }

    public long MaxSeq() => database.Read(db => db.Scalar<long?>("SELECT MAX(seq) FROM audit") ?? 0);

    public IReadOnlyList<AuditRow> Query(DateTimeOffset since, DateTimeOffset until, string? resourceId, string? operationId, string? outcome, long upperSeq, long offset, int limit) =>
        database.Read(db => db.Query("""
            SELECT seq, ts, request_id, channel, principal_id, tool, action, resource_id, child_id, args_digest, policy_version, authorization, outcome, error_code, duration_ms, operation_id, summary
            FROM audit
            WHERE ts >= $since AND ts <= $until AND seq <= $upper
              AND ($res IS NULL OR resource_id = $res) AND ($op IS NULL OR operation_id = $op)
              AND ($out IS NULL OR ($out = 'denied' AND authorization = 'denied') OR ($out <> 'denied' AND authorization = 'allowed' AND outcome = $out))
            ORDER BY seq LIMIT $limit OFFSET $offset
            """,
            r => new AuditRow(r.GetInt64(0), r.Time(1), new AuditRecord(r.GetString(2), r.GetString(3), r.Str(4), r.GetString(5), r.Str(6), r.Str(7), r.Str(8), r.Str(9), r.GetInt64(10),
                r.GetString(11), r.GetString(12), r.Str(13), r.IsDBNull(14) ? null : r.GetDouble(14), r.Str(15), r.GetString(16))),
            ("$since", since.Iso()), ("$until", until.Iso()), ("$upper", upperSeq), ("$res", resourceId), ("$op", operationId), ("$out", outcome), ("$limit", limit), ("$offset", offset)));

    /// <summary>Retention purge. A privileged administrative action, never an agent tool. Sets the purge horizon the delete trigger checks.</summary>
    public int Purge(DateTimeOffset before) => database.Write(db =>
    {
        db.Exec("INSERT INTO meta(key,value) VALUES ('audit_purge_before',$v) ON CONFLICT(key) DO UPDATE SET value=$v", ("$v", before.Iso()));
        var n = db.Exec("DELETE FROM audit WHERE ts < $v", ("$v", before.Iso()));
        db.Exec("DELETE FROM meta WHERE key='audit_purge_before'");
        return n;
    });
}

public sealed class ContextStore(Database database, TimeProvider clock)
{
    public void Put(string id, string kind, string title, string provenance, string summary, IReadOnlyList<string> related) => database.Write(db =>
        db.Exec("""
            INSERT INTO context_records(id, kind, title, revision, updated_at, provenance, summary, related_json) VALUES ($i,$k,$t,1,$now,$p,$s,$r)
            ON CONFLICT(id) DO UPDATE SET kind=$k, title=$t, revision=revision+1, updated_at=$now, provenance=$p, summary=$s, related_json=$r
            """, ("$i", id), ("$k", kind), ("$t", title), ("$now", clock.GetUtcNow().Iso()), ("$p", provenance), ("$s", summary), ("$r", System.Text.Json.JsonSerializer.Serialize(related))));

    public IReadOnlyList<ContextDocument> List(string kind, string? contextId) =>
        database.Read(db => db.Query("SELECT id, kind, title, revision, updated_at, provenance, summary, related_json FROM context_records WHERE kind=$k AND ($i IS NULL OR id=$i) ORDER BY id",
            r => new ContextDocument(r.GetString(0), r.GetString(1), r.GetString(2), r.GetInt64(3), r.Time(4), r.GetString(5), r.GetString(6),
                System.Text.Json.JsonSerializer.Deserialize<List<string>>(r.GetString(7)) ?? []), ("$k", kind), ("$i", contextId)));
}
