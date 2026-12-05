using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using PirateBrig.Broker.Persistence;
using PirateBrig.Broker.Secrets;
using PirateBrig.Core;

namespace PirateBrig.Broker.Connections;

public sealed record ConnectionRecord(string Id, string Type, string Name, bool Enabled, long Revision, bool HasSecret, long SecretGeneration, DateTimeOffset CreatedAt, DateTimeOffset UpdatedAt);

/// <summary>
/// Connections, each with its configuration and secret sealed by the broker's protector (DPAPI on Windows, the
/// AES-GCM key file elsewhere). Only the id, type, name, state and revision are stored in clear, so a list can be
/// shown without decrypting anything. Each sealed blob starts with the connection id, so a blob copied onto another
/// connection's row is refused instead of being used there.
/// </summary>
public sealed class ConnectionStore(Database database, ISecretProtector protector, Redactor redactor, TimeProvider clock)
{
    public const int MaxSecretBytes = 64 * 1024;
    public const int MaxConfigBytes = 256 * 1024;

    private const string Columns = "id, type, name, enabled, revision, secret_blob IS NOT NULL, secret_generation, created_at, updated_at";

    private static ConnectionRecord Map(Microsoft.Data.Sqlite.SqliteDataReader r) =>
        new(r.GetString(0), r.GetString(1), r.GetString(2), r.GetInt64(3) != 0, r.GetInt64(4), r.GetInt64(5) != 0, r.GetInt64(6), r.Time(7), r.Time(8));

    public IReadOnlyList<ConnectionRecord> List() => database.Read(db => db.Query($"SELECT {Columns} FROM connections ORDER BY name, id", Map));

    public ConnectionRecord? Get(string id) => database.Read(db => db.One($"SELECT {Columns} FROM connections WHERE id=$i", Map, ("$i", id)));

    private byte[] Seal(string id, byte[] payload)
    {
        var prefix = Encoding.UTF8.GetBytes(id + "\n");
        var plain = new byte[prefix.Length + payload.Length];
        prefix.CopyTo(plain, 0);
        payload.CopyTo(plain, prefix.Length);
        try { return protector.Protect(plain); }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    private byte[] Open(string id, byte[] blob)
    {
        var plain = protector.Unprotect(blob);
        var prefix = Encoding.UTF8.GetBytes(id + "\n");
        if (plain.Length < prefix.Length || !plain.AsSpan(0, prefix.Length).SequenceEqual(prefix))
        {
            CryptographicOperations.ZeroMemory(plain);
            throw new ToolException(ErrorCodes.CredentialUnavailable);
        }
        var payload = plain[prefix.Length..];
        CryptographicOperations.ZeroMemory(plain);
        return payload;
    }

    public JsonElement LoadConfig(string id)
    {
        var blob = database.Read(db => db.Scalar<byte[]>("SELECT config_blob FROM connections WHERE id=$i", ("$i", id))) ?? throw new ToolException(ErrorCodes.NotFound);
        using var doc = JsonDocument.Parse(Open(id, blob));
        return doc.RootElement.Clone();
    }

    /// <summary>A fresh copy of the secret. The caller wipes it after use.</summary>
    public byte[]? LoadSecret(string id)
    {
        var blob = database.Read(db => db.Scalar<byte[]>("SELECT secret_blob FROM connections WHERE id=$i", ("$i", id)));
        return blob is null ? null : Open(id, blob);
    }

    private void RegisterForRedaction(byte[]? secret)
    {
        if (secret is null || secret.Length == 0) return;
        try
        {
            var text = Encoding.UTF8.GetString(secret);
            redactor.RegisterSecret(text);
            // A key or token file's individual lines are secrets too.
            foreach (var line in text.Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
                if (line.Length >= 16 && !line.StartsWith("-----", StringComparison.Ordinal)) redactor.RegisterSecret(line);
        }
        catch (ArgumentException) { }
    }

    /// <summary>At start, every stored secret is registered with the redactor so it cannot appear in a result.</summary>
    public void RegisterAllForRedaction()
    {
        foreach (var c in List().Where(c => c.HasSecret))
        {
            byte[]? s = null;
            try { s = LoadSecret(c.Id); RegisterForRedaction(s); }
            catch (Exception e) when (e is CryptographicException or ToolException) { }
            finally { if (s is not null) CryptographicOperations.ZeroMemory(s); }
        }
    }

    /// <summary>
    /// True when any connection's secret is this text, or contains it as a line. Used to keep an approval bot's token from also being a
    /// credential an agent can use through a connection (ADR 031).
    /// </summary>
    public bool AnySecretContains(string candidate)
    {
        foreach (var c in List().Where(c => c.HasSecret))
        {
            byte[]? s = null;
            try
            {
                s = LoadSecret(c.Id);
                if (s is null) continue;
                var text = Encoding.UTF8.GetString(s);
                if (text.Contains(candidate, StringComparison.Ordinal)) return true;
            }
            catch (Exception e) when (e is CryptographicException or ToolException) { }
            finally { if (s is not null) CryptographicOperations.ZeroMemory(s); }
        }
        return false;
    }

    public ConnectionRecord Create(string id, string type, string name, JsonElement config, byte[]? secret)
    {
        Check.Id(id, "id");
        var configBytes = JsonSerializer.SerializeToUtf8Bytes(config);
        if (configBytes.Length > MaxConfigBytes) throw ToolException.Invalid("config");
        if (secret is { Length: > MaxSecretBytes }) throw ToolException.Invalid("secret");
        var now = clock.GetUtcNow().Iso();
        database.Write(db =>
        {
            if (db.Scalar<long>("SELECT COUNT(*) FROM connections WHERE id=$i", ("$i", id)) > 0) throw ToolException.Invalid("id");
            db.Exec("INSERT INTO connections(id, type, name, enabled, config_blob, secret_blob, secret_generation, revision, created_at, updated_at) VALUES ($i,$t,$n,0,$c,$s,$g,1,$now,$now)",
                ("$i", id), ("$t", type), ("$n", name), ("$c", Seal(id, configBytes)), ("$s", secret is { Length: > 0 } ? Seal(id, secret) : null), ("$g", secret is { Length: > 0 } ? 1 : 0), ("$now", now));
        });
        RegisterForRedaction(secret);
        return Get(id)!;
    }

    /// <summary>Changes name, configuration and/or secret. Any change bumps the revision, which invalidates approvals given for the earlier one.</summary>
    public ConnectionRecord Update(string id, string? name, JsonElement? config, byte[]? secret, bool clearSecret)
    {
        var configBytes = config is { } c ? JsonSerializer.SerializeToUtf8Bytes(c) : null;
        if (configBytes is { Length: > MaxConfigBytes }) throw ToolException.Invalid("config");
        if (secret is { Length: > MaxSecretBytes }) throw ToolException.Invalid("secret");
        database.Write(db =>
        {
            if (db.Scalar<long>("SELECT COUNT(*) FROM connections WHERE id=$i", ("$i", id)) == 0) throw new ToolException(ErrorCodes.NotFound);
            if (name is not null) db.Exec("UPDATE connections SET name=$n WHERE id=$i", ("$n", name), ("$i", id));
            if (configBytes is not null) db.Exec("UPDATE connections SET config_blob=$c WHERE id=$i", ("$c", Seal(id, configBytes)), ("$i", id));
            if (secret is { Length: > 0 }) db.Exec("UPDATE connections SET secret_blob=$s, secret_generation=secret_generation+1 WHERE id=$i", ("$s", Seal(id, secret)), ("$i", id));
            else if (clearSecret) db.Exec("UPDATE connections SET secret_blob=NULL, secret_generation=secret_generation+1 WHERE id=$i", ("$i", id));
            db.Exec("UPDATE connections SET revision=revision+1, updated_at=$t WHERE id=$i", ("$t", clock.GetUtcNow().Iso()), ("$i", id));
        });
        RegisterForRedaction(secret);
        return Get(id)!;
    }

    public void SetEnabled(string id, bool enabled)
    {
        var n = database.Write(db => db.Exec("UPDATE connections SET enabled=$e, updated_at=$t WHERE id=$i", ("$e", enabled ? 1 : 0), ("$t", clock.GetUtcNow().Iso()), ("$i", id)));
        if (n == 0) throw new ToolException(ErrorCodes.NotFound);
    }

    /// <summary>Removes a switched-off connection, its grants, and any approval still waiting for it. The audit history stays.</summary>
    public void Delete(string id) => database.Write(db =>
    {
        var enabled = db.Scalar<long?>("SELECT enabled FROM connections WHERE id=$i", ("$i", id)) ?? throw new ToolException(ErrorCodes.NotFound);
        if (enabled != 0) throw new ToolException(ErrorCodes.PreconditionFailed);
        db.Exec("DELETE FROM grants WHERE connection_id=$i", ("$i", id));
        db.Exec("UPDATE connector_approvals SET state='cancelled' WHERE connection_id=$i AND state IN ('pending','approved')", ("$i", id));
        db.Exec("DELETE FROM connections WHERE id=$i", ("$i", id));
    });
}

public sealed record Grant(string Id, string PrincipalId, string ConnectionId, string Operation, string Mode, bool AllowAll, bool RawShell,
    DateTimeOffset StartsAt, DateTimeOffset? ExpiresAt, DateTimeOffset CreatedAt, string Note, DateTimeOffset? RevokedAt)
{
    public bool ActiveAt(DateTimeOffset now) => RevokedAt is null && StartsAt <= now && (ExpiresAt is null || now < ExpiresAt);
    public bool Covers(string operation) => Operation == "*" || Operation == operation;
}

/// <summary>Grants of operations on a connection to an agent. A grant is never edited: it is added, it expires, or it is revoked.</summary>
public sealed class GrantStore(Database database, TimeProvider clock)
{
    public static readonly IReadOnlyList<string> Modes = ["allow", "ask", "deny"];
    private const string Columns = "id, principal_id, connection_id, operation, mode, allow_all, raw_shell, starts_at, expires_at, created_at, note, revoked_at";

    private static Grant Map(Microsoft.Data.Sqlite.SqliteDataReader r) =>
        new(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetInt64(5) != 0, r.GetInt64(6) != 0, r.Time(7), r.TimeOrNull(8), r.Time(9), r.GetString(10), r.TimeOrNull(11));

    public IReadOnlyList<Grant> List(string? principalId = null, string? connectionId = null) => database.Read(db => db.Query(
        $"SELECT {Columns} FROM grants WHERE ($p IS NULL OR principal_id=$p) AND ($c IS NULL OR connection_id=$c) ORDER BY created_at, id", Map, ("$p", principalId), ("$c", connectionId)));

    public IReadOnlyList<Grant> Active(string principalId, string? connectionId = null)
    {
        var now = clock.GetUtcNow();
        return List(principalId, connectionId).Where(g => g.ActiveAt(now)).ToList();
    }

    public Grant Add(string principalId, string connectionId, string operation, string mode, bool allowAll, bool rawShell, TimeSpan? duration, string note)
    {
        Check.OneOf(mode, "mode", Modes);
        if (allowAll && mode != "allow") throw ToolException.Invalid("allowAll");
        if (rawShell && !allowAll) throw ToolException.Invalid("rawShell");
        if (duration is { } d && (d <= TimeSpan.Zero || d > TimeSpan.FromDays(365))) throw ToolException.Invalid("hours");
        var id = "g_" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8));
        var now = clock.GetUtcNow();
        database.Write(db =>
        {
            if (db.Scalar<long>("SELECT COUNT(*) FROM principals WHERE id=$p", ("$p", principalId)) == 0) throw new ToolException(ErrorCodes.NotFound);
            if (db.Scalar<long>("SELECT COUNT(*) FROM connections WHERE id=$c", ("$c", connectionId)) == 0) throw new ToolException(ErrorCodes.NotFound);
            db.Exec($"INSERT INTO grants({Columns}) VALUES ($i,$p,$c,$o,$m,$a,$r,$s,$e,$s,$n,NULL)",
                ("$i", id), ("$p", principalId), ("$c", connectionId), ("$o", operation), ("$m", mode), ("$a", allowAll ? 1 : 0), ("$r", rawShell ? 1 : 0),
                ("$s", now.Iso()), ("$e", duration is { } dd ? (now + dd).Iso() : null), ("$n", TextSanitizer.Clean(note, 200)));
            InventoryStore.Bump(db, "policy_version");
        });
        return List(principalId, connectionId).First(g => g.Id == id);
    }

    public bool Revoke(string id) => database.Write(db =>
    {
        var n = db.Exec("UPDATE grants SET revoked_at=$t WHERE id=$i AND revoked_at IS NULL", ("$t", clock.GetUtcNow().Iso()), ("$i", id));
        if (n > 0) InventoryStore.Bump(db, "policy_version");
        return n > 0;
    });

    /// <summary>
    /// Removes a grant for good, so it no longer shows in any list. An active grant stops working at once, like a revoked one; the
    /// audit trail keeps the record of the calls it allowed. Returns false when there is no such grant.
    /// </summary>
    public bool Delete(string id) => database.Write(db =>
    {
        var n = db.Exec("DELETE FROM grants WHERE id=$i", ("$i", id));
        if (n > 0) InventoryStore.Bump(db, "policy_version");
        return n > 0;
    });
}

public enum DecisionKind { NoGrant, Deny, Allow, Ask }

public sealed record Decision(DecisionKind Kind, RuleCheck? Check, bool AllowAll, bool RawShell, string? Reason);

/// <summary>
/// The order every call is judged in: an explicit deny grant; the connection's own block rules, which nothing
/// overrides; a "requires review" setting, which asks a person every time; an allow grant together with either an allow-all flag or the connection's allow rules; otherwise
/// approval when any allow or ask grant exists; otherwise nothing.
/// </summary>
public static class GrantEngine
{
    public static Decision Decide(IReadOnlyList<Grant> active, string operation, Func<bool, bool, RuleCheck> check)
    {
        var relevant = active.Where(g => g.Covers(operation)).ToList();
        if (relevant.Count == 0) return new(DecisionKind.NoGrant, null, false, false, "no grant");
        if (relevant.Any(g => g.Mode == "deny")) return new(DecisionKind.Deny, null, false, false, "denied by grant");

        var allows = relevant.Where(g => g.Mode == "allow").ToList();
        var allowAll = allows.Any(g => g.AllowAll);
        var rawShell = allows.Any(g => g.AllowAll && g.RawShell);
        var verdict = check(allowAll, rawShell);
        if (verdict.Verdict == RuleVerdict.Blocked) return new(DecisionKind.Deny, verdict, allowAll, rawShell, verdict.Reason ?? "blocked by rule");
        // A connection set to "requires review" asks a person every time: no grant, not even allow-all, turns it into a run.
        if (verdict.Verdict == RuleVerdict.Review) return new(DecisionKind.Ask, verdict, allowAll, rawShell, verdict.Reason ?? "requires review");
        if (allows.Count > 0 && (allowAll || verdict.Verdict == RuleVerdict.Listed)) return new(DecisionKind.Allow, verdict, allowAll, rawShell, null);
        return new(DecisionKind.Ask, verdict, allowAll, rawShell, verdict.Reason ?? "needs approval");
    }
}

public sealed record ApprovalRecord(string Id, string PrincipalId, string ConnectionId, string Operation, string Digest, string Summary, string Reason, int Risk,
    string State, DateTimeOffset CreatedAt, DateTimeOffset ExpiresAt, DateTimeOffset? DecidedAt, string? DecidedBy, string? Decision, int? Hours, long ConnectionRevision);

/// <summary>
/// Requests for approval of one exact operation. The arguments are sealed like connection secrets and digested; an
/// approved request is executed from the stored arguments, once, and only while the connection is at the revision
/// it was requested for.
/// </summary>
public sealed class ApprovalStore(Database database, ISecretProtector protector, TimeProvider clock)
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(30);
    public static readonly IReadOnlyList<string> Scopes = ["once", "remember", "pattern", "hours"];
    private const string Columns = "id, principal_id, connection_id, operation, digest, summary, reason, risk, state, created_at, expires_at, decided_at, decided_by, decision, hours, connection_revision";

    private static ApprovalRecord Map(Microsoft.Data.Sqlite.SqliteDataReader r) =>
        new(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetString(5), r.GetString(6), r.GetInt32(7), r.GetString(8),
            r.Time(9), r.Time(10), r.TimeOrNull(11), r.Str(12), r.Str(13), r.IsDBNull(14) ? null : r.GetInt32(14), r.GetInt64(15));

    public static string DigestOf(string connectionId, long revision, string operation, JsonElement args) =>
        "sha256:" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(connectionId + "\n" + revision + "\n" + operation + "\n" + CanonicalJson.Serialize(JsonNode.Parse(args.GetRawText())))));

    private void ExpireDue() =>
        database.Write(db => db.Exec("UPDATE connector_approvals SET state='expired' WHERE state IN ('pending','approved') AND expires_at <= $n", ("$n", clock.GetUtcNow().Iso())));

    public ApprovalRecord? Get(string id) { ExpireDue(); return database.Read(db => db.One($"SELECT {Columns} FROM connector_approvals WHERE id=$i", Map, ("$i", id))); }

    public IReadOnlyList<ApprovalRecord> List(string? state = null, int limit = 200)
    {
        ExpireDue();
        return database.Read(db => db.Query($"SELECT {Columns} FROM connector_approvals WHERE ($s IS NULL OR state=$s) ORDER BY created_at DESC LIMIT $l", Map, ("$s", state), ("$l", limit)));
    }

    public JsonElement LoadArgs(string id)
    {
        var blob = database.Read(db => db.Scalar<byte[]>("SELECT args_blob FROM connector_approvals WHERE id=$i", ("$i", id))) ?? throw new ToolException(ErrorCodes.NotFound);
        var plain = protector.Unprotect(blob);
        try { using var doc = JsonDocument.Parse(plain); return doc.RootElement.Clone(); }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    /// <summary>A pending request for the same agent, connection revision and exact arguments is reused rather than duplicated.</summary>
    public ApprovalRecord Request(string principalId, ConnectionRecord connection, string operation, JsonElement args, RuleCheck check, string reason, Risk risk)
    {
        ExpireDue();
        var digest = DigestOf(connection.Id, connection.Revision, operation, args);
        var existing = database.Read(db => db.One($"SELECT {Columns} FROM connector_approvals WHERE principal_id=$p AND digest=$d AND state='pending'", Map, ("$p", principalId), ("$d", digest)));
        if (existing is not null) return existing;
        var id = "ap_" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(10));
        var now = clock.GetUtcNow();
        var blob = protector.Protect(Encoding.UTF8.GetBytes(CanonicalJson.Serialize(JsonNode.Parse(args.GetRawText()))));
        database.Write(db => db.Exec(
            $"INSERT INTO connector_approvals({Columns}, args_blob, nonce) VALUES ($i,$p,$c,$o,$d,$su,$re,$ri,'pending',$n,$e,NULL,NULL,NULL,NULL,$rev,$b,$nonce)",
            ("$i", id), ("$p", principalId), ("$c", connection.Id), ("$o", operation), ("$d", digest), ("$su", TextSanitizer.Clean(check.Summary, 600)),
            ("$re", TextSanitizer.Clean(reason, 300)), ("$ri", (int)risk), ("$n", now.Iso()), ("$e", (now + Lifetime).Iso()), ("$rev", connection.Revision), ("$b", blob),
            ("$nonce", Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16)))));
        return Get(id)!;
    }

    /// <summary>Decides a pending request. Returns false when it was not pending any more (decided elsewhere, expired, cancelled).</summary>
    public bool Decide(string id, bool approve, string scope, int? hours, string decidedBy) => database.Write(db =>
        db.Exec("UPDATE connector_approvals SET state=$s, decided_at=$t, decided_by=$by, decision=$sc, hours=$h WHERE id=$i AND state='pending' AND expires_at > $t",
            ("$s", approve ? "approved" : "denied"), ("$t", clock.GetUtcNow().Iso()), ("$by", TextSanitizer.Clean(decidedBy, 120)), ("$sc", approve ? scope : "deny"), ("$h", hours), ("$i", id)) == 1);

    /// <summary>Single use: only one caller can move an approved request to used.</summary>
    public bool Consume(string id) => database.Write(db =>
        db.Exec("UPDATE connector_approvals SET state='used' WHERE id=$i AND state='approved' AND expires_at > $t", ("$i", id), ("$t", clock.GetUtcNow().Iso())) == 1);

    public string? Nonce(string id) => database.Read(db => db.Scalar<string>("SELECT nonce FROM connector_approvals WHERE id=$i", ("$i", id)));

    public void Cancel(string id) => database.Write(db => db.Exec("UPDATE connector_approvals SET state='cancelled' WHERE id=$i AND state IN ('pending','approved')", ("$i", id)));
}
