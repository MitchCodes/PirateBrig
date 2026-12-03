using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Threading.RateLimiting;
using PirateBrig.Core;
using PirateBrig.McpBridge;
using ModelContextProtocol.Protocol;

namespace PirateBrig.Gateway;

/// <summary>
/// Settings from gateway.json beside the executable. Nothing secret lives here except the path of the TLS key file,
/// which the gateway account must be able to read. Environment variables and arguments are not configuration sources.
/// </summary>
public sealed record GatewaySettings(
    string Endpoint, string? ExpectedBrokerIdentity, string Address, int Port, string? CertificatePath, string? CertificateKeyPath,
    IReadOnlyList<string> AllowedHosts, bool AllowWildcardBind = false, int RequestsPerMinute = 120, int ConnectTimeoutSeconds = 5)
{
    private sealed record FileModel(string? Endpoint, string? ExpectedBrokerIdentity, string? Address, int? Port, string? CertificatePath, string? CertificateKeyPath,
        List<string>? AllowedHosts, bool? AllowWildcardBind, int? RequestsPerMinute, int? ConnectTimeoutSeconds);

    public static GatewaySettings Load(string path)
    {
        ReadOnlySpan<byte> bytes = File.ReadAllBytes(path);
        if (bytes.StartsWith((ReadOnlySpan<byte>)[0xEF, 0xBB, 0xBF])) bytes = bytes[3..];
        // Unknown keys are rejected so a typo cannot quietly leave a default in force.
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web) { UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow };
        var f = JsonSerializer.Deserialize<FileModel>(bytes, options) ?? throw new JsonException("empty");
        var endpoint = f.Endpoint ?? "piratebrig-gateway";
        if (!OperatingSystem.IsWindows() && !endpoint.StartsWith('/')) endpoint = LocalSettings.DefaultSocketDirectory + "/" + endpoint + ".sock";
        return new GatewaySettings(endpoint, f.ExpectedBrokerIdentity, f.Address ?? "127.0.0.1", f.Port ?? 8443, f.CertificatePath, f.CertificateKeyPath,
            f.AllowedHosts ?? [], f.AllowWildcardBind ?? false, f.RequestsPerMinute ?? 120, f.ConnectTimeoutSeconds ?? 5);
    }

    public bool HasCertificate => !string.IsNullOrWhiteSpace(CertificatePath) && !string.IsNullOrWhiteSpace(CertificateKeyPath);

    /// <summary>Empty when the settings are usable. The gateway refuses to start otherwise.</summary>
    public IReadOnlyList<string> Problems()
    {
        var errors = new List<string>();
        if (!IPAddress.TryParse(Address, out var ip)) { errors.Add("address must be an IP address"); return errors; }
        var wildcard = ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any);
        if (wildcard && !AllowWildcardBind) errors.Add("binding to every interface needs allowWildcardBind; name one address instead");
        // Port 0 (any free port) is accepted on loopback only, where tests use it.
        if (Port is < 0 or > 65535 || (Port == 0 && !IPAddress.IsLoopback(ip))) errors.Add("port out of range");
        // Tokens are bearer secrets. Off this machine they travel only inside TLS.
        if (!IPAddress.IsLoopback(ip) && !HasCertificate) errors.Add("a non-loopback address needs certificatePath and certificateKeyPath; plain HTTP is refused");
        if (!IPAddress.IsLoopback(ip) && AllowedHosts.Count == 0) errors.Add("allowedHosts must list the name or address clients use");
        if (ExpectedBrokerIdentity is not null && !LocalIdentity.IsValid(ExpectedBrokerIdentity)) errors.Add("expectedBrokerIdentity invalid");
        if (RequestsPerMinute is < 10 or > 6000 || ConnectTimeoutSeconds is < 1 or > 60) errors.Add("limits out of range");
        if (AllowedHosts.Any(h => h.Length is 0 or > 253 || h.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '-' or '.' or ':' or '[' or ']')))) errors.Add("allowedHosts contains an invalid name");
        return errors;
    }
}

/// <summary>
/// The MCP Streamable HTTP endpoint. Each request carries a bearer token; the gateway checks only its shape and
/// forwards it to the broker on an endpoint that admits the gateway account alone. The broker verifies the token,
/// resolves the client and authorizes the call. The gateway therefore never asserts who a caller is.
/// </summary>
public static class GatewayApp
{
    private const string TokenItem = "piratebrig.client-token";
    private const int TokenLength = 60; // "pbt_" + 12 hex + "_" + 43 base64url

    private static bool LooksLikeToken(string s) =>
        s.Length == TokenLength && (s.StartsWith("pbt_", StringComparison.Ordinal) || s.StartsWith("hlb_", StringComparison.Ordinal)) && s.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    public static WebApplication Build(GatewaySettings settings)
    {
        var problems = settings.Problems();
        if (problems.Count > 0) throw new InvalidOperationException("Gateway configuration is invalid: " + string.Join("; ", problems));
        var address = IPAddress.Parse(settings.Address);
        var adapter = new AdapterSettings(settings.Endpoint, settings.ExpectedBrokerIdentity, settings.ConnectTimeoutSeconds);

        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions { Args = [] });
        builder.Logging.ClearProviders();
        builder.Logging.AddSimpleConsole();
        builder.Logging.SetMinimumLevel(LogLevel.Warning);
        builder.Host.UseWindowsService(o => o.ServiceName = "PirateBrigGateway");
        builder.WebHost.ConfigureKestrel(k =>
        {
            k.AddServerHeader = false;
            k.Limits.MaxRequestBodySize = 256 * 1024;
            k.Limits.MaxRequestHeadersTotalSize = 16 * 1024;
            k.Limits.MaxConcurrentConnections = 64;
            k.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(10);
            k.Listen(address, settings.Port, listen =>
            {
                if (settings.HasCertificate) listen.UseHttps(X509Certificate2.CreateFromPemFile(settings.CertificatePath!, settings.CertificateKeyPath!));
            });
        });
        builder.Services.AddHttpContextAccessor();
        builder.Services.AddRateLimiter(o =>
        {
            o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            o.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(ctx =>
                RateLimitPartition.GetFixedWindowLimiter(ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                    _ => new FixedWindowRateLimiterOptions { PermitLimit = settings.RequestsPerMinute, Window = TimeSpan.FromMinutes(1), QueueLimit = 0 }));
        });

        static BrokerBridge BridgeFor(IServiceProvider? services, AdapterSettings adapter)
        {
            var http = services?.GetRequiredService<IHttpContextAccessor>().HttpContext;
            // No token, no call: a handler reached without the authentication step forwards nothing useful.
            return new BrokerBridge(adapter, http?.Items[TokenItem] as string ?? "");
        }

        builder.Services
            .AddMcpServer(o =>
            {
                o.ServerInfo = new Implementation { Name = ServerDescription.Name, Version = ServerDescription.Version };
                o.ServerInstructions = ServerDescription.Instructions;
                o.Handlers.ListToolsHandler = async (ctx, ct) => { await using var bridge = BridgeFor(ctx.Services, adapter); return await bridge.ListToolsAsync(ct); };
                o.Handlers.CallToolHandler = async (ctx, ct) => { await using var bridge = BridgeFor(ctx.Services, adapter); return await bridge.CallToolAsync(ctx.Params?.Name, ctx.Params?.Arguments, ct); };
            })
            // Stateless: no server-side session to steal or exhaust. Every request stands alone and carries its own token.
            .WithHttpTransport(o => o.Stateless = true);

        var app = builder.Build();
        var allowedHosts = new HashSet<string>(settings.AllowedHosts, StringComparer.OrdinalIgnoreCase);
        if (IPAddress.IsLoopback(address)) { allowedHosts.Add("127.0.0.1"); allowedHosts.Add("localhost"); allowedHosts.Add("[::1]"); }

        app.Use(async (ctx, next) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
            // A request must name this server the way the administrator said clients would. Guards against DNS rebinding.
            if (!allowedHosts.Contains(ctx.Request.Host.Host)) { ctx.Response.StatusCode = 400; return; }
            // AI clients are not web pages. A browser-originated request has no business here, and there are no CORS grants.
            if (ctx.Request.Headers.Origin.Count > 0) { ctx.Response.StatusCode = 403; return; }
            if (!ctx.Request.Path.StartsWithSegments("/mcp")) { ctx.Response.StatusCode = 404; return; }
            await next(ctx);
        });
        app.UseRateLimiter();
        app.Use(async (ctx, next) =>
        {
            var header = ctx.Request.Headers.Authorization.ToString();
            var token = header.StartsWith("Bearer ", StringComparison.Ordinal) ? header["Bearer ".Length..].Trim() : "";
            if (!LooksLikeToken(token)) { Challenge(ctx); return; }

            // The broker decides. Asking first means a bad token is answered with 401 instead of an MCP error.
            await using (var bridge = new BrokerBridge(adapter, token))
            {
                switch (await bridge.PingAsync(ctx.RequestAborted))
                {
                    case "ok": break;
                    case null: ctx.Response.StatusCode = 503; return;
                    case ErrorCodes.RateLimited: ctx.Response.StatusCode = 429; return;
                    default: Challenge(ctx); return;
                }
            }
            ctx.Items[TokenItem] = token;
            await next(ctx);
        });
        app.MapMcp("/mcp");
        return app;
    }

    private static void Challenge(HttpContext ctx)
    {
        ctx.Response.StatusCode = 401;
        ctx.Response.Headers.WWWAuthenticate = "Bearer";
    }
}
