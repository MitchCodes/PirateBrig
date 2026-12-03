using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using PirateBrig.Broker.Persistence;
using PirateBrig.Core;

namespace PirateBrig.Broker.Admin;

public sealed record LoginResult(string Session, int IdleTimeoutSeconds, string SealStatus, IReadOnlyList<string> ModifiedGroups);

/// <summary>
/// Password authentication for the administrative channel (ADR 025). The broker verifies the password, so the
/// portal, the CLI and a raw pipe client are all held to it. The pipe ACL and SID check still apply as well.
///
/// What this does not do: it does not hide files from a program running as the same Windows account. Such a program
/// can read the database and could replace the stored hash. The tamper seal makes that visible at the next login;
/// it cannot prevent it. Only a separate broker account can.
/// </summary>
public sealed class AdminAuth(Database database, TimeProvider clock, int iterations, Func<string?> startupFileHash)
{
    public const int ProductionIterations = 600_000;
    public const int MinLength = 12;
    public const int MaxLength = 256;
    public static readonly TimeSpan IdleTimeout = TimeSpan.FromMinutes(15);
    public static readonly TimeSpan AbsoluteTimeout = TimeSpan.FromHours(8);
    private const int MaxSessions = 8;

    private sealed record PasswordRecord(string Alg, int Iterations, string Salt, string Hash);
    private sealed class Session { public required byte[] SealKey; public DateTimeOffset Created; public DateTimeOffset LastUsed; }

    private readonly Lock _gate = new();
    private readonly Dictionary<string, Session> _sessions = new(StringComparer.Ordinal);
    private int _failures;
    private DateTimeOffset _retryAfter = DateTimeOffset.MinValue;
    private IReadOnlyList<string> _modified = [];

    private PasswordRecord? Record()
    {
        var json = database.Read(db => db.Scalar<string>("SELECT value FROM meta WHERE key='admin_password'"));
        return json is null ? null : JsonSerializer.Deserialize<PasswordRecord>(json);
    }

    public bool Initialized => Record() is not null;

    public int RetryAfterSeconds { get { lock (_gate) return Math.Max(0, (int)Math.Ceiling((_retryAfter - clock.GetUtcNow()).TotalSeconds)); } }

    /// <summary>One derivation yields two independent 32-byte blocks: the stored verifier and the seal key, which is never stored.</summary>
    private static (byte[] Verifier, byte[] SealKey) Derive(string password, byte[] salt, int rounds)
    {
        var bytes = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password), salt, rounds, HashAlgorithmName.SHA256, 64);
        return (bytes[..32], bytes[32..]);
    }

    private static void CheckStrength(string? password, string field)
    {
        if (password is null || password.Length < MinLength || password.Length > MaxLength || password.Distinct().Count() < 5) throw ToolException.Invalid(field);
    }

    private byte[] Store(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var (verifier, sealKey) = Derive(password, salt, iterations);
        var record = JsonSerializer.Serialize(new PasswordRecord("pbkdf2-sha256", iterations, Convert.ToBase64String(salt), Convert.ToBase64String(verifier)));
        database.Write(db => db.Exec("INSERT INTO meta(key,value) VALUES ('admin_password',$v) ON CONFLICT(key) DO UPDATE SET value=$v", ("$v", record)));
        return sealKey;
    }

    /// <summary>Sets the first password. Refused once one exists. Until then, anything able to open the admin pipe could call this first.</summary>
    public void Initialize(string password)
    {
        lock (_gate)
        {
            if (Initialized) throw new ToolException(ErrorCodes.PreconditionFailed);
            CheckStrength(password, "password");
            WriteSeal(Store(password));
        }
    }

    public LoginResult Login(string password)
    {
        lock (_gate)
        {
            var now = clock.GetUtcNow();
            // During a backoff nothing is checked, so a correct guess is not confirmed early.
            if (now < _retryAfter) throw new ToolException(ErrorCodes.RateLimited);
            var record = Record() ?? throw new ToolException(ErrorCodes.PreconditionFailed);
            if (password is null || password.Length > MaxLength) password = "";
            var (verifier, sealKey) = Derive(password, Convert.FromBase64String(record.Salt), record.Iterations);
            if (!CryptographicOperations.FixedTimeEquals(verifier, Convert.FromBase64String(record.Hash)))
            {
                // Delay grows with consecutive failures and is capped. There is no permanent lockout to abuse.
                if (++_failures >= 5) _retryAfter = now.AddSeconds(Math.Min(300, Math.Pow(2, _failures - 5)));
                throw new ToolException(ErrorCodes.Unauthorized);
            }
            _failures = 0;
            _retryAfter = DateTimeOffset.MinValue;

            Prune(now);
            while (_sessions.Count >= MaxSessions) _sessions.Remove(_sessions.MinBy(s => s.Value.LastUsed).Key);
            var token = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
            _sessions[token] = new Session { SealKey = sealKey, Created = now, LastUsed = now };

            _modified = CompareSeal(sealKey);
            return new LoginResult(token, (int)IdleTimeout.TotalSeconds, _modified.Count == 0 ? "intact" : "modified", _modified);
        }
    }

    private void Prune(DateTimeOffset now)
    {
        foreach (var dead in _sessions.Where(s => now - s.Value.LastUsed > IdleTimeout || now - s.Value.Created > AbsoluteTimeout).Select(s => s.Key).ToList())
            _sessions.Remove(dead);
    }

    public bool Validate(string? token)
    {
        if (token is null || token.Length is < 40 or > 64) return false;
        lock (_gate)
        {
            var now = clock.GetUtcNow();
            Prune(now);
            if (!_sessions.TryGetValue(token, out var session)) return false;
            session.LastUsed = now;
            return true;
        }
    }

    public void Logout(string token) { lock (_gate) _sessions.Remove(token); }

    public void ChangePassword(string token, string current, string replacement)
    {
        lock (_gate)
        {
            var record = Record() ?? throw new ToolException(ErrorCodes.PreconditionFailed);
            var (verifier, _) = Derive(current ?? "", Convert.FromBase64String(record.Salt), record.Iterations);
            if (!CryptographicOperations.FixedTimeEquals(verifier, Convert.FromBase64String(record.Hash))) throw new ToolException(ErrorCodes.Unauthorized);
            CheckStrength(replacement, "newPassword");
            var sealKey = Store(replacement);
            // Every session ends, including the one that made the change.
            _sessions.Clear();
            if (_modified.Count == 0) WriteSeal(sealKey);
        }
    }

    // ---------------------------------------------------------------- tamper seal

    private static readonly (string Group, string[] Queries)[] SealGroups =
    [
        // A query starting with "?" contributes nothing while it returns no rows, so adding it does not alter existing seals.
        ("identities", ["SELECT id||'|'||binding_kind||'|'||binding_value||'|'||status FROM principals ORDER BY id",
            "?SELECT 'token|'||id||'|'||principal_id||'|'||sha256||'|'||COALESCE(expires_at,'')||'|'||COALESCE(revoked_at,'') FROM client_tokens ORDER BY id"]),
        ("policy", ["SELECT id||'|'||principal_id||'|'||effect||'|'||action||'|'||resource_selector||'|'||child_selector||'|'||enabled FROM policy_rules ORDER BY id",
            // Grants and connections join the groups only once they exist, so seals written before them stay intact.
            "?SELECT id||'|'||principal_id||'|'||connection_id||'|'||operation||'|'||mode||'|'||allow_all||'|'||raw_shell||'|'||starts_at||'|'||COALESCE(expires_at,'')||'|'||COALESCE(revoked_at,'') FROM grants ORDER BY id"]),
        ("trust", ["SELECT id||'|'||kind||'|'||fingerprints_json FROM trust_profiles ORDER BY id"]),
        ("hosts", [
            "SELECT id||'|'||kind||'|'||criticality||'|'||enabled FROM resources ORDER BY id",
            "SELECT id||'|'||resource_id||'|'||protocol||'|'||hostname||'|'||approved_addresses_json||'|'||port||'|'||COALESCE(trust_profile_id,'')||'|'||provider_id FROM endpoints ORDER BY id",
            "SELECT endpoint_id||'|'||purpose||'|'||credential_ref FROM credential_bindings ORDER BY endpoint_id, purpose",
            "SELECT id||'|'||resource_id||'|'||unit FROM services ORDER BY id",
            // The blobs are sealed by the protector; their digest still shows that one was swapped or replaced.
            "?SELECT id||'|'||type||'|'||name||'|'||enabled||'|'||revision||'|'||secret_generation||'|'||length(config_blob)||hex(substr(config_blob,1,48))||hex(substr(config_blob,-32))||COALESCE(length(secret_blob)||hex(substr(secret_blob,1,48))||hex(substr(secret_blob,-32)),'') FROM connections ORDER BY id"]),
        ("settings", [
            "SELECT key||'='||value FROM meta WHERE key LIKE 'log_policy:%' ORDER BY key",
            "SELECT id||'|'||resource_selector||'|'||timezone||'|'||days_json||'|'||start_minute||'|'||end_minute||'|'||enabled FROM maintenance_windows ORDER BY id",
            "SELECT key||'='||value FROM settings ORDER BY key",
            // Who may approve from chat, and where, is policy: a swapped blob or a flipped switch must show as a change.
            "?SELECT kind||'|'||enabled||'|'||revision||'|'||length(config_blob)||hex(substr(config_blob,1,48))||hex(substr(config_blob,-32)) FROM chat_channels ORDER BY kind"]),
    ];

    private Dictionary<string, string> Compute(byte[] sealKey)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (group, queries) in SealGroups)
        {
            var text = database.Read(db => string.Join("\n", queries.SelectMany(q =>
            {
                var optional = q[0] == '?';
                var rows = db.Query(optional ? q[1..] : q, r => r.GetString(0));
                return optional && rows.Count == 0 ? [] : rows.Append("--");
            })));
            result[group] = Convert.ToBase64String(HMACSHA256.HashData(sealKey, Encoding.UTF8.GetBytes(group + "\n" + text)));
        }
        result["startup-file"] = Convert.ToBase64String(HMACSHA256.HashData(sealKey, Encoding.UTF8.GetBytes("startup-file\n" + (startupFileHash() ?? ""))));
        return result;
    }

    private void WriteSeal(byte[] sealKey)
    {
        // Computed first: a read cannot run inside the write transaction.
        var seal = JsonSerializer.Serialize(Compute(sealKey));
        database.Write(db => db.Exec("INSERT INTO meta(key,value) VALUES ('tamper_seal',$v) ON CONFLICT(key) DO UPDATE SET value=$v", ("$v", seal)));
    }

    private List<string> CompareSeal(byte[] sealKey)
    {
        var stored = database.Read(db => db.Scalar<string>("SELECT value FROM meta WHERE key='tamper_seal'"));
        // A missing seal is itself a finding once a password exists: the seal is written when the password is set.
        if (stored is null) return ["seal-missing"];
        Dictionary<string, string> old;
        try { old = JsonSerializer.Deserialize<Dictionary<string, string>>(stored) ?? []; }
        catch (JsonException) { return ["seal-unreadable"]; }
        var now = Compute(sealKey);
        return now.Where(g => !old.TryGetValue(g.Key, out var v) || v != g.Value).Select(g => g.Key).Order(StringComparer.Ordinal).ToList();
    }

    public IReadOnlyList<string> ModifiedGroups { get { lock (_gate) return _modified; } }

    /// <summary>Called before an administrative call: anything that differs from the seal now was changed outside this channel.</summary>
    public void CheckSeal(string token)
    {
        lock (_gate)
        {
            if (_modified.Count == 0 && _sessions.TryGetValue(token, out var s)) _modified = CompareSeal(s.SealKey);
        }
    }

    /// <summary>Called after an administrative change. While an unexplained modification is outstanding the seal is left alone, so the evidence is not overwritten.</summary>
    public void SealAfterChange(string token)
    {
        lock (_gate)
        {
            if (_modified.Count == 0 && _sessions.TryGetValue(token, out var s)) WriteSeal(s.SealKey);
        }
    }

    /// <summary>The administrator has reviewed the current state and accepts it as the new baseline.</summary>
    public void Reseal(string token)
    {
        lock (_gate)
        {
            if (!_sessions.TryGetValue(token, out var s)) throw new ToolException(ErrorCodes.Unauthorized);
            WriteSeal(s.SealKey);
            _modified = [];
        }
    }
}

/// <summary>Broker settings that can be changed after setup. Stored in the database and applied at the next start.</summary>
public static class SettingsStore
{
    private static readonly Dictionary<string, (int Min, int Max, Func<BrokerOptions, int> Get, Action<BrokerOptions, int> Set)> Numeric = new(StringComparer.Ordinal)
    {
        ["maxGlobalReads"] = (1, 64, o => o.MaxGlobalReads, (o, v) => o.MaxGlobalReads = v),
        ["maxReadsPerResource"] = (1, 16, o => o.MaxReadsPerResource, (o, v) => o.MaxReadsPerResource = v),
        ["maxQueuedReads"] = (1, 1000, o => o.MaxQueuedReads, (o, v) => o.MaxQueuedReads = v),
        ["observationDeadlineSeconds"] = (1, 120, o => o.ObservationDeadlineSeconds, (o, v) => o.ObservationDeadlineSeconds = v),
        ["connectDeadlineSeconds"] = (1, 60, o => o.ConnectDeadlineSeconds, (o, v) => o.ConnectDeadlineSeconds = v),
        ["healthCacheSeconds"] = (0, 600, o => o.HealthCacheSeconds, (o, v) => o.HealthCacheSeconds = v),
        ["denialsPerMinute"] = (5, 1000, o => o.DenialsPerMinute, (o, v) => o.DenialsPerMinute = v),
        ["auditRetentionDays"] = (30, 3650, o => o.AuditRetentionDays, (o, v) => o.AuditRetentionDays = v),
        ["enableFixtureProvider"] = (0, 1, o => o.EnableFixtureProvider ? 1 : 0, (o, v) => o.EnableFixtureProvider = v == 1),
    };

    private static Dictionary<string, int> Stored(Database database) =>
        database.Read(db => db.Query("SELECT key, value FROM settings", r => (r.GetString(0), r.GetString(1))))
            .Where(kv => Numeric.ContainsKey(kv.Item1) && int.TryParse(kv.Item2, out _)).ToDictionary(kv => kv.Item1, kv => int.Parse(kv.Item2, System.Globalization.CultureInfo.InvariantCulture), StringComparer.Ordinal);

    /// <summary>Overlays stored settings onto the startup options. Out-of-range stored values are ignored, not trusted.</summary>
    public static void Apply(Database database, BrokerOptions options)
    {
        foreach (var (key, value) in Stored(database))
            if (value >= Numeric[key].Min && value <= Numeric[key].Max) Numeric[key].Set(options, value);
    }

    /// <param name="running">The options the broker is running with now.</param>
    public static object Get(Database database, BrokerOptions running)
    {
        var stored = Stored(database);
        var values = Numeric.ToDictionary(n => n.Key, n => stored.TryGetValue(n.Key, out var v) ? v : n.Value.Get(running), StringComparer.Ordinal);
        return new
        {
            values,
            limits = Numeric.ToDictionary(n => n.Key, n => new { min = n.Value.Min, max = n.Value.Max }, StringComparer.Ordinal),
            restartRequired = Numeric.Any(n => values[n.Key] != n.Value.Get(running)),
        };
    }

    public static void Set(Database database, IReadOnlyDictionary<string, int> values)
    {
        if (values.Count == 0) throw ToolException.Invalid("values");
        foreach (var (key, value) in values)
            if (!Numeric.TryGetValue(key, out var n) || value < n.Min || value > n.Max) throw ToolException.Invalid(n.Set is null ? "values" : key);
        database.Write(db =>
        {
            foreach (var (key, value) in values)
                db.Exec("INSERT INTO settings(key,value) VALUES ($k,$v) ON CONFLICT(key) DO UPDATE SET value=$v", ("$k", key), ("$v", value.ToString(System.Globalization.CultureInfo.InvariantCulture)));
        });
    }
}
