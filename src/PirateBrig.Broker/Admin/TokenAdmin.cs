using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using PirateBrig.Broker.Dispatch;
using PirateBrig.Broker.Ipc;
using PirateBrig.Broker.Persistence;
using PirateBrig.Core;
using Microsoft.Extensions.Logging;

namespace PirateBrig.Broker.Admin;

public sealed record ClientTokenInfo(string Id, string PrincipalId, string Label, DateTimeOffset CreatedAt, DateTimeOffset? ExpiresAt, DateTimeOffset? LastUsedAt, DateTimeOffset? RevokedAt);

/// <summary>
/// Bearer tokens for AI clients that reach a server broker over HTTPS (ADR 028). A token is a secret the client
/// holds, so it is weaker than an operating-system identity: whoever copies it is that client until it is revoked.
/// Only a SHA-256 digest is stored. The token has 256 bits of randomness, so a fast digest is sufficient; a slow
/// password hash would add cost to every call without adding protection.
/// </summary>
public sealed class TokenStore(Database database, SecurityStore security, TimeProvider clock)
{
    public const string Prefix = "pbt_";
    private const int IdLength = 12, SecretLength = 43;
    public const int TokenLength = 4 + IdLength + 1 + SecretLength;
    public const string BindingKind = "client-token";

    private static string Digest(string token) => Convert.ToHexStringLower(SHA256.HashData(Encoding.ASCII.GetBytes(token)));

    private static ClientTokenInfo Map(Microsoft.Data.Sqlite.SqliteDataReader r) =>
        new(r.GetString(0), r.GetString(1), r.GetString(2), r.Time(3), r.TimeOrNull(4), r.TimeOrNull(5), r.TimeOrNull(6));

    private const string Columns = "id, principal_id, label, created_at, expires_at, last_used_at, revoked_at";

    /// <summary>Creates a token for a client identity, creating that identity if it does not exist. The secret is returned once and never again.</summary>
    public (string Secret, ClientTokenInfo Info) Create(string principalId, string label, int? expiresInDays)
    {
        Check.Id(principalId, "principalId");
        if (label is not { Length: > 0 and <= 64 } || label.Any(char.IsControl)) throw ToolException.Invalid("label");
        if (expiresInDays is < 1 or > 3650) throw ToolException.Invalid("expiresInDays");

        var id = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(IdLength / 2));
        var secret = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var token = Prefix + id + "_" + secret;
        var now = clock.GetUtcNow();
        database.Write(db =>
        {
            if (db.Scalar<long>("SELECT COUNT(*) FROM principals WHERE id=$i", ("$i", principalId)) == 0)
            {
                // An identity that exists only through its tokens: it has no operating-system account behind it.
                db.Exec("INSERT INTO principals(id, binding_kind, binding_value, status, created_at) VALUES ($i,$k,$i,'active',$t)", ("$i", principalId), ("$k", BindingKind), ("$t", now.Iso()));
                InventoryStore.Bump(db, "policy_version");
            }
            db.Exec("INSERT INTO client_tokens(id, principal_id, sha256, label, created_at, expires_at) VALUES ($i,$p,$h,$l,$c,$e)",
                ("$i", id), ("$p", principalId), ("$h", Digest(token)), ("$l", TextSanitizer.Clean(label, 64)), ("$c", now.Iso()), ("$e", expiresInDays is { } d ? now.AddDays(d).Iso() : null));
        });
        return (token, Get(id)!);
    }

    public ClientTokenInfo? Get(string id) => database.Read(db => db.One($"SELECT {Columns} FROM client_tokens WHERE id=$i", Map, ("$i", id)));

    public IReadOnlyList<ClientTokenInfo> List() => database.Read(db => db.Query($"SELECT {Columns} FROM client_tokens ORDER BY created_at, id", Map));

    public bool Revoke(string id) =>
        database.Write(db => db.Exec("UPDATE client_tokens SET revoked_at=$t WHERE id=$i AND revoked_at IS NULL", ("$t", clock.GetUtcNow().Iso()), ("$i", id))) > 0;

    /// <summary>The token id inside a well-formed token, for rate limiting. Null when the text is not shaped like a token.</summary>
    /// <summary>Prefix of tokens issued before the rename (ADR 032). Still accepted, never issued.</summary>
    public const string LegacyPrefix = "hlb_";

    public static string? IdOf(string? token) =>
        token is { Length: TokenLength } && (token.StartsWith(Prefix, StringComparison.Ordinal) || token.StartsWith(LegacyPrefix, StringComparison.Ordinal)) && token[4 + IdLength] == '_'
        && token.AsSpan(4, IdLength).IndexOfAnyExcept("0123456789abcdef") < 0
        && token.AsSpan(5 + IdLength).IndexOfAnyExcept("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") < 0
            ? token.Substring(4, IdLength) : null;

    /// <summary>Checked on every call, so a revocation takes effect on the next request. Unknown, wrong, expired and revoked are indistinguishable to the caller.</summary>
    public (Principal Principal, string TokenId)? Verify(string? token)
    {
        if (IdOf(token) is not { } id) return null;
        var row = database.Read(db => db.One("SELECT principal_id, sha256, expires_at, revoked_at, last_used_at FROM client_tokens WHERE id=$i",
            r => new { Principal = r.GetString(0), Hash = r.GetString(1), Expires = r.TimeOrNull(2), Revoked = r.TimeOrNull(3), Used = r.TimeOrNull(4) }, ("$i", id)));
        // The digest is compared even when the row is missing, so timing does not reveal which ids exist.
        var matches = CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(Digest(token!)), Encoding.ASCII.GetBytes(row?.Hash ?? new string('0', 64)));
        var now = clock.GetUtcNow();
        if (row is null || !matches || row.Revoked is not null || row.Expires <= now) return null;
        if (security.Get(row.Principal) is not { } principal) return null;
        if (row.Used is null || now - row.Used > TimeSpan.FromMinutes(5))
            database.Write(db => db.Exec("UPDATE client_tokens SET last_used_at=$t WHERE id=$i", ("$t", now.Iso()), ("$i", id)));
        return (principal, id);
    }
}

/// <summary>Token administration. Like every administrative method, each needs a password session.</summary>
public static class TokenAdmin
{
    public const string Create = "admin.token.create";
    public const string List = "admin.token.list";
    public const string Revoke = "admin.token.revoke";

    private sealed record CreateParams(string PrincipalId, string Label, int? ExpiresInDays = null);
    private sealed record IdParams(string Id);

    public static void Attach(BrokerRuntime rt)
    {
        rt.Admin.Register(Create, (p, _) =>
        {
            var a = StrictJson.Read<CreateParams>(p, "params");
            var (secret, info) = rt.Tokens.Create(a.PrincipalId, a.Label, a.ExpiresInDays);
            // The only time the secret leaves the broker. It is not stored, logged or audited, and cannot be shown again.
            return new { token = secret, info.Id, info.PrincipalId, info.Label, info.CreatedAt, info.ExpiresAt };
        });
        rt.Admin.Register(List, (_, _) => new { tokens = rt.Tokens.List() });
        rt.Admin.Register(Revoke, (p, _) =>
        {
            var id = StrictJson.Read<IdParams>(p, "params").Id;
            if (id is not { Length: 12 } || id.AsSpan().IndexOfAnyExcept("0123456789abcdef") >= 0) throw ToolException.Invalid("id");
            return new { id, revoked = rt.Tokens.Revoke(id) };
        });
    }
}

/// <summary>
/// The endpoint used by the HTTPS gateway. Only the gateway's own operating-system identity may connect to it, and
/// the gateway never says who a caller is: it forwards the caller's token, and this dispatcher verifies it and
/// resolves the client identity. A compromised gateway can replay tokens it sees pass through. It cannot create
/// tokens, list them, or name a client it holds no token for.
/// </summary>
public sealed class GatewayDispatcher(BrokerOptions options, TokenStore tokens, AgentDispatcher agent, IAuditStore audit, SecurityStore security, TimeProvider clock, ILogger log)
{
    private readonly DenialLimiter _badTokens = new(Math.Max(5, options.DenialsPerMinute), clock);

    public async Task<IpcResponse> HandleAsync(IpcCaller caller, IpcRequest request, CancellationToken ct)
    {
        var started = Stopwatch.GetTimestamp();
        var rid = request.RequestId;
        if (!options.GatewayIdentities.Contains(caller.Identity, StringComparer.OrdinalIgnoreCase)) return Fail(rid, ErrorCodes.Unauthorized);
        if (request.Session is not null) return Fail(rid, ErrorCodes.InvalidArgument);

        // Guessing is slowed per token id, so one client's bad token cannot lock the others out.
        var key = "token:" + (TokenStore.IdOf(request.ClientToken) ?? "malformed");
        if (_badTokens.IsLimited(key)) return Fail(rid, ErrorCodes.RateLimited);
        if (tokens.Verify(request.ClientToken) is not (var principal, var tokenId))
        {
            _badTokens.Record(key);
            try
            {
                audit.Append(new AuditRecord(rid, "gateway", null, request.Method.Length <= 64 ? TextSanitizer.Clean(request.Method, 64) : "invalid", null, null, null, null,
                    security.PolicyVersion, "denied", "denied", ErrorCodes.Unauthorized, Stopwatch.GetElapsedTime(started).TotalMilliseconds, null, "client token not accepted"));
            }
            catch (Exception e) { log.LogError("audit write failed with {Type}", e.GetType().Name); }
            return Fail(rid, ErrorCodes.Unauthorized);
        }
        return await agent.HandleForPrincipalAsync(principal, "token:" + tokenId, request, started, ct).ConfigureAwait(false);
    }

    private static IpcResponse Fail(string requestId, string code) => new(requestId, false, null, new ToolException(code).ToError(requestId));
}
