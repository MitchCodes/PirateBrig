using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using PirateBrig.Core;

namespace PirateBrig.Broker.Connections;

/// <summary>A connection that signs in with Google OAuth. It says which scopes its configuration needs and no others.</summary>
public interface IOAuthConnector
{
    /// <summary>Exactly the Google scopes the connection's permissions need. Nothing is requested that no operation can use.</summary>
    IReadOnlyList<string> Scopes(JsonElement config);
}

/// <summary>The sealed secret of a Google connection: the administrator's own OAuth client, and the refresh token once they have signed in.</summary>
internal sealed record GoogleSecret(string ClientId, string ClientSecret, string? RefreshToken);

/// <summary>
/// Google sign-in with the administrator's own OAuth client (ADR 029). The client id and secret come from a Google Cloud project that
/// the administrator creates; PirateBrig has no client of its own and no one else's credentials. Consent uses the authorization-code
/// flow with PKCE and a loopback redirect to the portal. The broker builds the sign-in address and exchanges the returned code
/// itself, so the client secret and the refresh token never pass through the browser. Access tokens live in memory only.
/// </summary>
internal static class GoogleAuth
{
    private static readonly TimeSpan MatchTimeout = TimeSpan.FromMilliseconds(50);
    private static readonly Regex Id = new(@"^[A-Za-z0-9._-]{10,200}\z", RegexOptions.CultureInvariant, MatchTimeout);
    private static readonly Regex Refresh = new(@"^[A-Za-z0-9._/~+-]{10,600}\z", RegexOptions.CultureInvariant, MatchTimeout);
    private static readonly Regex Redirect = new(@"^http://(127\.0\.0\.1|localhost):[0-9]{2,5}/oauth/callback\z", RegexOptions.CultureInvariant, MatchTimeout);
    private static readonly ConcurrentDictionary<string, (string Token, DateTimeOffset Expires)> Tokens = new(StringComparer.Ordinal);

    public static GoogleSecret ParseSecret(byte[]? secret, bool needRefreshToken)
    {
        if (secret is not { Length: > 0 }) throw new ToolException(ErrorCodes.CredentialUnavailable);
        try
        {
            using var doc = JsonDocument.Parse(secret);
            var root = doc.RootElement;
            string Get(string name) => root.ValueKind == JsonValueKind.Object && root.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
            var clientId = Get("clientId");
            var clientSecret = Get("clientSecret");
            var refresh = Get("refreshToken");
            if (!Id.IsMatch(clientId) || !Id.IsMatch(clientSecret)) throw new ToolException(ErrorCodes.CredentialUnavailable);
            if (refresh.Length > 0 && !Refresh.IsMatch(refresh)) throw new ToolException(ErrorCodes.CredentialUnavailable);
            if (needRefreshToken && refresh.Length == 0) throw new ToolException(ErrorCodes.CredentialUnavailable);
            return new GoogleSecret(clientId, clientSecret, refresh.Length == 0 ? null : refresh);
        }
        catch (Exception e) when (e is JsonException or RegexMatchTimeoutException) { throw new ToolException(ErrorCodes.CredentialUnavailable); }
    }

    /// <summary>The secret as it is stored: one JSON object on one line.</summary>
    public static byte[] SealForm(GoogleSecret s) => JsonSerializer.SerializeToUtf8Bytes(new { clientId = s.ClientId, clientSecret = s.ClientSecret, refreshToken = s.RefreshToken });

    /// <summary>A fresh access token from the refresh token, cached in memory until a minute before it expires.</summary>
    public static async Task<string> AccessTokenAsync(ApiEndpoints endpoints, byte[]? secret, TimeProvider clock, CancellationToken ct)
    {
        var s = ParseSecret(secret, needRefreshToken: true);
        var key = endpoints.GoogleToken + "|" + s.ClientId + "|" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s.RefreshToken!)));
        if (Tokens.TryGetValue(key, out var cached) && cached.Expires > clock.GetUtcNow()) return cached.Token;
        try
        {
            using var doc = await ApiClient.SendFormAsync(HttpMethod.Post, endpoints.GoogleToken, "", "", new Dictionary<string, string>
            {
                ["client_id"] = s.ClientId, ["client_secret"] = s.ClientSecret, ["refresh_token"] = s.RefreshToken!, ["grant_type"] = "refresh_token",
            }, ct).ConfigureAwait(false);
            var token = doc.RootElement.TryGetProperty("access_token", out var t) && t.ValueKind == JsonValueKind.String ? t.GetString() ?? "" : "";
            if (token.Length is < 10 or > 4000 || token.Any(ch => ch <= ' ' || ch > '~')) throw new ToolException(ErrorCodes.ResponseRejected);
            var seconds = doc.RootElement.TryGetProperty("expires_in", out var e) && e.ValueKind == JsonValueKind.Number ? e.GetInt32() : 300;
            Tokens[key] = (token, clock.GetUtcNow().AddSeconds(Math.Clamp(seconds - 60, 30, 3600)));
            return token;
        }
        // A refused refresh token (revoked, expired, or for another client) is a credential problem, not an outage.
        catch (ToolException e) when (e.Code == ErrorCodes.PreconditionFailed) { throw new ToolException(ErrorCodes.CredentialUnavailable); }
    }

    public static string RedirectUri(string? value) => value is not null && Matches(Redirect, value) ? value : throw ToolException.Invalid("redirectUri");

    private static bool Matches(Regex r, string v)
    {
        try { return v.Length <= 100 && r.IsMatch(v); }
        catch (RegexMatchTimeoutException) { return false; }
    }

    public static string Base64Url(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}

/// <summary>Pending sign-ins, each usable once and for ten minutes, held in memory and bound to one connection.</summary>
internal sealed class OAuthFlows(ApiEndpoints endpoints, ConnectionStore connections, TimeProvider clock)
{
    private sealed record Flow(string ConnectionId, string Verifier, string RedirectUri, DateTimeOffset Expires);
    private readonly ConcurrentDictionary<string, Flow> _flows = new(StringComparer.Ordinal);
    private const int MaxPending = 20;

    /// <summary>Starts a sign-in for a connection that has an OAuth client stored. Returns the address to send the administrator's browser to.</summary>
    public string Start(string connectionId, IOAuthConnector connector, JsonElement config, string redirectUri)
    {
        redirectUri = GoogleAuth.RedirectUri(redirectUri);
        var secret = connections.LoadSecret(connectionId);
        GoogleSecret s;
        try { s = GoogleAuth.ParseSecret(secret, needRefreshToken: false); }
        finally { if (secret is not null) CryptographicOperations.ZeroMemory(secret); }
        var now = clock.GetUtcNow();
        foreach (var (k, f) in _flows) if (f.Expires <= now) _flows.TryRemove(k, out _);
        if (_flows.Count >= MaxPending) throw new ToolException(ErrorCodes.RateLimited);
        var state = GoogleAuth.Base64Url(RandomNumberGenerator.GetBytes(32));
        var verifier = GoogleAuth.Base64Url(RandomNumberGenerator.GetBytes(48));
        _flows[state] = new Flow(connectionId, verifier, redirectUri, now.AddMinutes(10));
        var challenge = GoogleAuth.Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
        var scopes = string.Join(' ', connector.Scopes(config));
        string Q(string v) => Uri.EscapeDataString(v);
        // offline access plus a consent prompt, so Google returns a refresh token; only the scopes the permissions need.
        return endpoints.GoogleAuth + "?response_type=code&access_type=offline&prompt=consent&include_granted_scopes=false"
            + "&client_id=" + Q(s.ClientId) + "&redirect_uri=" + Q(redirectUri) + "&scope=" + Q(scopes) + "&state=" + Q(state) + "&code_challenge=" + Q(challenge) + "&code_challenge_method=S256";
    }

    /// <summary>Finishes a sign-in: the code is exchanged here, and the refresh token is stored sealed with the client.</summary>
    public async Task<(string ConnectionId, string Scope)> CompleteAsync(string state, string code, CancellationToken ct)
    {
        if (state is not { Length: > 10 and <= 100 } || code is not { Length: > 3 and <= 2000 } || code.Any(ch => ch <= ' ' || ch > '~')) throw ToolException.Invalid("code");
        // Used once: a second attempt with the same state finds nothing.
        if (!_flows.TryRemove(state, out var flow) || flow.Expires <= clock.GetUtcNow()) throw new ToolException(ErrorCodes.PreconditionFailed, "state");
        var secret = connections.LoadSecret(flow.ConnectionId);
        GoogleSecret s;
        try { s = GoogleAuth.ParseSecret(secret, needRefreshToken: false); }
        finally { if (secret is not null) CryptographicOperations.ZeroMemory(secret); }
        JsonDocument doc;
        try
        {
            doc = await ApiClient.SendFormAsync(HttpMethod.Post, endpoints.GoogleToken, "", "", new Dictionary<string, string>
            {
                ["code"] = code, ["client_id"] = s.ClientId, ["client_secret"] = s.ClientSecret, ["redirect_uri"] = flow.RedirectUri, ["grant_type"] = "authorization_code", ["code_verifier"] = flow.Verifier,
            }, ct).ConfigureAwait(false);
        }
        catch (ToolException e) when (e.Code == ErrorCodes.PreconditionFailed) { throw new ToolException(ErrorCodes.CredentialUnavailable); }
        using (doc)
        {
            var refresh = doc.RootElement.TryGetProperty("refresh_token", out var r) && r.ValueKind == JsonValueKind.String ? r.GetString() ?? "" : "";
            var scope = doc.RootElement.TryGetProperty("scope", out var sc) && sc.ValueKind == JsonValueKind.String ? sc.GetString() ?? "" : "";
            // Without a refresh token nothing can be used later; Google omits it if consent was not asked for.
            if (refresh.Length == 0) throw new ToolException(ErrorCodes.PreconditionFailed, "code");
            var sealedSecret = GoogleAuth.SealForm(new GoogleSecret(s.ClientId, s.ClientSecret, refresh));
            try { connections.Update(flow.ConnectionId, null, null, sealedSecret, false); }
            finally { CryptographicOperations.ZeroMemory(sealedSecret); }
            return (flow.ConnectionId, ApiClient.Text(scope, 800));
        }
    }
}
