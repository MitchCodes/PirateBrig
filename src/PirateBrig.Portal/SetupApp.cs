using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using PirateBrig.Broker;
using PirateBrig.Core;

namespace PirateBrig.Portal;

/// <summary>
/// Container mode (ADR 038): the portal runs inside a container whose published port is the only way in. It is server mode (nothing local is
/// written, started or registered) plus the settings below. They exist only in this mode and nothing else can set them.
/// </summary>
/// <param name="Listen">The address to bind inside the container. The image sets 0.0.0.0; the default is loopback.</param>
/// <param name="PublicPort">The port the browser uses on the Docker host, when it differs from the one inside. It is what the Host and Origin checks and the Google redirect expect.</param>
public sealed record ContainerSettings(IPAddress Listen, int? PublicPort);

/// <param name="Root">Install root holding the broker, mcp and cli folders.</param>
/// <param name="Port">Port to listen on. 0 picks a free port (tests).</param>
/// <param name="AdminPipeOverride">Tests only: use this admin pipe instead of reading cli/admin.json.</param>
/// <param name="ServerMode">The broker is installed and run by the operating system (a service). The portal then only administers it: it does not write the startup file, start or stop the broker, or register AI clients on this machine.</param>
/// <param name="Container">Set only in container mode, which implies server mode.</param>
public sealed record SetupOptions(string Root, int Port = 5174, string? AdminPipeOverride = null, bool ServerMode = false, ContainerSettings? Container = null)
{
    public bool ContainerMode => Container is not null;

    /// <summary>The mode name shown to the browser.</summary>
    public string ModeName => ContainerMode ? "container" : ServerMode ? "server" : "local";

    /// <summary>The port the browser addresses: the published one in container mode, otherwise the one this process listens on.</summary>
    public int BrowserPort(int listeningPort) => Container?.PublicPort ?? listeningPort;

    public void Validate()
    {
        if (Container is not null && !ServerMode) throw new InvalidOperationException("Container settings need server mode.");
        if (Container?.PublicPort is { } p && p is < 1 or > 65535) throw new InvalidOperationException("publicPort is out of range.");
    }

    public static SetupOptions Load(string path)
    {
        var root = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, ".."));
        var port = 5174; var server = false; var container = false;
        IPAddress? listen = null; int? publicPort = null;
        if (File.Exists(path))
        {
            ReadOnlySpan<byte> bytes = File.ReadAllBytes(path);
            if (bytes.StartsWith((ReadOnlySpan<byte>)[0xEF, 0xBB, 0xBF])) bytes = bytes[3..];
            using var doc = JsonDocument.Parse(bytes.ToArray());
            if (doc.RootElement.TryGetProperty("root", out var r) && r.ValueKind == JsonValueKind.String) root = Path.GetFullPath(r.GetString()!);
            if (doc.RootElement.TryGetProperty("port", out var p) && p.TryGetInt32(out var n) && n is >= 1024 and <= 65535) port = n;
            if (doc.RootElement.TryGetProperty("mode", out var m) && m.ValueKind == JsonValueKind.String) { server = m.GetString() is "server" or "container"; container = m.GetString() == "container"; }
            // These two are read only in container mode, and refused anywhere else, so a stray line cannot widen a normal install.
            var hasListen = doc.RootElement.TryGetProperty("listen", out var l);
            var hasPublic = doc.RootElement.TryGetProperty("publicPort", out var pp);
            if ((hasListen || hasPublic) && !container) throw new InvalidDataException("portal.json: listen and publicPort are allowed only with mode \"container\".");
            if (hasListen && (l.ValueKind != JsonValueKind.String || !IPAddress.TryParse(l.GetString(), out listen))) throw new InvalidDataException("portal.json: listen must be an IP address.");
            if (hasPublic && (pp.ValueKind != JsonValueKind.Number || !pp.TryGetInt32(out var pub) || pub is < 1 or > 65535 || (publicPort = pub) is null)) throw new InvalidDataException("portal.json: publicPort must be a port number.");
        }
        return new SetupOptions(root, port, null, server, container ? new ContainerSettings(listen ?? IPAddress.Loopback, publicPort) : null);
    }
}

/// <summary>Runs one fixed external command. Abstracted so tests can observe the command without executing it.</summary>
public interface ICommandRunner
{
    Task<int> RunAsync(string file, IReadOnlyList<string> arguments, CancellationToken ct);
    bool Exists(string name);
}

public sealed class CommandRunner : ICommandRunner
{
    public bool Exists(string name) =>
        (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries)
            .Any(d => (OperatingSystem.IsWindows() ? new[] { ".cmd", ".exe", ".bat" } : [""]).Any(ext => { try { return File.Exists(Path.Combine(d, name + ext)); } catch (ArgumentException) { return false; } }));

    public async Task<int> RunAsync(string file, IReadOnlyList<string> arguments, CancellationToken ct)
    {
        var psi = new ProcessStartInfo(file) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var a in arguments) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi) ?? throw new InvalidOperationException("process did not start");
        _ = p.StandardOutput.ReadToEndAsync(ct); _ = p.StandardError.ReadToEndAsync(ct);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(60));
        try { await p.WaitForExitAsync(timeout.Token).ConfigureAwait(false); }
        catch (OperationCanceledException) { try { p.Kill(true); } catch (InvalidOperationException) { } return -1; }
        return p.ExitCode;
    }
}

// Request bodies. Unknown properties are rejected by the JSON options below.
public sealed record ConfigRequest(bool LocalMode, bool FixtureProvider, string? DataDirectory = null, string? AgentPipeName = null, string? AdminPipeName = null);
public sealed record ClientRequest(string Client, string? Agent = null);
public sealed record DocumentRequest(JsonElement Document);
public sealed record EnabledRequest(bool Enabled);
public sealed record PrincipalRequest(string Id, string? Sid = null);
public sealed record StatusRequest(string Status);
public sealed record GrantRequest(string PrincipalId, string Role, string ResourceSelector, bool IncludeLogs = false);
public sealed record CredentialRequest(string Reference, string Kind, string Username, string Secret);
public sealed record LogPolicyRequest(string ResourceId, string Source, bool Enabled);
public sealed record WindowRequest(string Id, string ResourceSelector, string Timezone, IReadOnlyList<string> Days, string Start, string End);
public sealed record ApproveRequest(string Confirm);
public sealed record ProbeRequest(string Address, int Port = 22);
public sealed record TokenRequest(string PrincipalId, string Label, int? ExpiresInDays = null);
public sealed record ReconcileRequest(string Outcome);
public sealed record NewConnectionRequest(string Id, string Type, string Name, JsonElement Config, string? Secret = null);
public sealed record EditConnectionRequest(string? Name = null, JsonElement? Config = null, string? Secret = null, bool ClearSecret = false);
public sealed record CheckRequest(string Operation, JsonElement Arguments);
public sealed record NewGrantRequest(string PrincipalId, string ConnectionId, string Operation, string Mode, bool AllowAll = false, bool RawShell = false, double? Hours = null, string Note = "");
public sealed record OAuthStartRequest(string Id);
public sealed record OAuthCompleteRequest(string State, string Code);
public sealed record ChatChannelRequest(bool Enabled, string Channel, string? BotToken = null, string? AppToken = null, IReadOnlyList<string>? Approvers = null, string? MaxRisk = null);
public sealed record DecideRequest(bool Approve, string Scope = "once", int? Hours = null, string? Confirm = null);
public sealed record EnrollRequest(string Name, int? ExpiresInDays = null);
public sealed record EmergencyRequest(bool Engaged);
public sealed record PasswordRequest(string Password);
public sealed record ChangePasswordRequest(string CurrentPassword, string NewPassword);
public sealed record SettingsRequest(IReadOnlyDictionary<string, int> Values);
public sealed record TrustRotateRequest(IReadOnlyList<string> Fingerprints, string Provenance);
public sealed record RuleRequest(string Id, string PrincipalId, string Effect, string Action, string ResourceSelector, string ChildSelector = "*", bool Enabled = true);
public sealed record ScheduleRequest(string Id, string ResourceId, int IntervalMinutes);

/// <summary>
/// Browser sessions. The browser holds only a random cookie; the broker's session token stays in this process and
/// is never sent to the page. Losing this process, or the broker, ends every session.
/// </summary>
public sealed class PortalSessions
{
    public const string Cookie = "piratebrig_session";
    private const int Max = 8;
    private readonly Lock _gate = new();
    private readonly Dictionary<string, (string Token, long Order)> _map = new(StringComparer.Ordinal);
    private long _order;

    public string Add(string brokerToken)
    {
        var id = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
        lock (_gate)
        {
            while (_map.Count >= Max) _map.Remove(_map.MinBy(s => s.Value.Order).Key);
            _map[id] = (brokerToken, ++_order);
        }
        return id;
    }

    public string? Find(string? id)
    {
        if (id is null || id.Length != 64) return null;
        lock (_gate) return _map.TryGetValue(id, out var s) ? s.Token : null;
    }

    public void Remove(string? id) { if (id is not null) lock (_gate) _map.Remove(id); }
    public void Clear() { lock (_gate) _map.Clear(); }

    public static CookieOptions Options => new() { HttpOnly = true, SameSite = SameSiteMode.Strict, Path = "/", IsEssential = true };
}

public sealed record RequestSession(string CookieId, string Token);

/// <summary>
/// Local setup and configuration site. Everything except first-run setup needs the administrator password
/// (ADR 025). The broker verifies the password and issues the session; this site only maps a browser cookie to
/// that session, so it adds no administrative path of its own. Every route maps to one typed admin method, and
/// the broker decides whether a decision is allowed: in a separated installation it never accepts an approval
/// from an agent identity (ADR 026). There is deliberately no route that forwards an arbitrary admin method.
/// </summary>
public static class SetupApp
{
    public static WebApplication Build(SetupOptions options, ICommandRunner runner)
    {
        options.Validate();
        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions { Args = [], ContentRootPath = AppContext.BaseDirectory, WebRootPath = Path.Combine(AppContext.BaseDirectory, "wwwroot") });
        // Loopback only, except in container mode, where the image binds the container's own interface and the published port is
        // offered to the Docker host's loopback only (ADR 038). Nothing else can widen this.
        builder.WebHost.ConfigureKestrel(k => { k.Listen(options.Container?.Listen ?? IPAddress.Loopback, options.Port); k.Limits.MaxRequestBodySize = 512 * 1024; k.AddServerHeader = false; });
        builder.Logging.ClearProviders();
        builder.Logging.AddSimpleConsole();
        builder.Logging.SetMinimumLevel(LogLevel.Warning);
        // No effect unless Windows starts this program as a service, which a server installation does.
        builder.Host.UseWindowsService(o => o.ServiceName = "PirateBrigPortal");
        builder.Services.ConfigureHttpJsonOptions(o =>
        {
            o.SerializerOptions.UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow;
            o.SerializerOptions.DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull;
        });

        var app = builder.Build();
        var bootstrap = new Bootstrap(options, runner);
        var sessions = new PortalSessions();
        var broker = new BrokerGateway(options, sessions);

        app.Use(Guards.Create(options));
        // Login gate for the API. One place, in front of every route, so a new route cannot forget it.
        app.Use(async (ctx, next) =>
        {
            if (!ctx.Request.Path.StartsWithSegments("/api")) { await next(ctx); return; }
            var write = !HttpMethods.IsGet(ctx.Request.Method) && !HttpMethods.IsHead(ctx.Request.Method);
            // A header a plain HTML form or a cross-site navigation cannot add.
            if (write && ctx.Request.Headers["X-PirateBrig-Request"].ToString() != "1") { await Fail(403, ErrorCodes.PolicyDenied, "The request is missing the X-PirateBrig-Request header.").ExecuteAsync(ctx); return; }

            var cookie = ctx.Request.Cookies[PortalSessions.Cookie];
            var token = sessions.Find(cookie);
            if (cookie is not null && token is null) ctx.Response.Cookies.Delete(PortalSessions.Cookie, PortalSessions.Options);
            broker.Current.Value = token is null ? null : new RequestSession(cookie!, token);
            if (token is null && !OpenRoutes.Contains(ctx.Request.Method.ToUpperInvariant() + " " + (ctx.Request.Path.Value ?? "").TrimEnd('/')))
            {
                await Fail(401, ErrorCodes.Unauthorized, "Log in first.").ExecuteAsync(ctx);
                return;
            }
            await next(ctx);
        });
        if (Directory.Exists(app.Environment.WebRootPath))
        {
            app.UseDefaultFiles();
            app.UseStaticFiles();
        }

        var api = app.MapGroup("/api");

        // ---- bootstrap: local files and processes
        // Before the startup file exists there is nothing to protect, so first-run setup needs no login. Afterwards
        // an anonymous caller learns only what the login page needs.
        api.MapGet("/bootstrap/state", async (CancellationToken ct) =>
            Results.Json(!bootstrap.Configured || await broker.HasSessionAsync(ct) ? bootstrap.State() : bootstrap.PublicState()));
        // On a server the installer owns the startup file, the service manager owns the broker process, and AI clients
        // are on other machines, so none of the local-machine routes exist there.
        IResult NotOnServer() => Fail(404, ErrorCodes.NotFound, "Not available on a server installation. The broker is managed as a service.");
        api.MapPost("/bootstrap/config", async (ConfigRequest r, CancellationToken ct) =>
            options.ServerMode ? NotOnServer()
            : !bootstrap.Configured || await broker.HasSessionAsync(ct) ? bootstrap.WriteConfig(r)
                : Fail(401, ErrorCodes.Unauthorized, "Start the broker and log in to change the configuration."));
        // Starting a stopped broker stays open: it has to be running before anyone can log in.
        api.MapPost("/bootstrap/broker/start", () => options.ServerMode ? NotOnServer() : bootstrap.StartBroker());
        api.MapPost("/bootstrap/broker/stop", async (CancellationToken ct) => options.ServerMode ? NotOnServer() : await broker.HasSessionAsync(ct) ? bootstrap.StopBroker() : Fail(401, ErrorCodes.Unauthorized, "Log in first."));
        api.MapPost("/bootstrap/client", async (ClientRequest r, CancellationToken ct) => options.ServerMode ? NotOnServer() : await broker.HasSessionAsync(ct) ? await bootstrap.RegisterClientAsync(r.Client, r.Agent, ct) : Fail(401, ErrorCodes.Unauthorized, "Log in first."));

        // ---- password and session. The broker checks the password; this site never stores it.
        api.MapGet("/auth/state", async (CancellationToken ct) =>
        {
            var state = await broker.SendAsync("admin.auth.state", new { }, ct);
            if (state is not { Ok: true, Result: { } s }) return Results.Json(new { brokerReachable = false, initialized = false, authenticated = false, retryAfterSeconds = 0 });
            var session = broker.Current.Value is null ? null : await broker.SendAsync("admin.auth.session", new { }, ct);
            var live = session is { Ok: true, Result: not null };
            return Results.Json(new
            {
                brokerReachable = true,
                initialized = s.GetProperty("initialized").GetBoolean(),
                retryAfterSeconds = s.GetProperty("retryAfterSeconds").GetInt32(),
                authenticated = live,
                sealStatus = live ? session!.Result!.Value.GetProperty("sealStatus").GetString() : null,
                modifiedGroups = live ? session!.Result!.Value.GetProperty("modifiedGroups") : (JsonElement?)null,
            });
        });
        api.MapPost("/auth/initialize", (PasswordRequest r, CancellationToken ct) => broker.CallAsync("admin.auth.initialize", new { password = r.Password }, ct));
        api.MapPost("/auth/login", async (PasswordRequest r, HttpContext ctx, CancellationToken ct) =>
        {
            var login = await broker.SendAsync("admin.auth.login", new { password = r.Password }, ct);
            // A wrong password here says nothing about a session the browser may already hold.
            if (login?.Error?.Code == ErrorCodes.Unauthorized) return Fail(401, ErrorCodes.Unauthorized, "The password was not accepted.");
            if (login is not { Ok: true, Result: { } result }) return broker.ToResult(login);
            sessions.Remove(broker.Current.Value?.CookieId);
            ctx.Response.Cookies.Append(PortalSessions.Cookie, sessions.Add(result.GetProperty("session").GetString()!), PortalSessions.Options);
            // The broker's token stays here. The page gets only what it needs to show.
            return Results.Json(new { authenticated = true, idleTimeoutSeconds = result.GetProperty("idleTimeoutSeconds").GetInt32(), sealStatus = result.GetProperty("sealStatus").GetString(), modifiedGroups = result.GetProperty("modifiedGroups") });
        });
        api.MapPost("/auth/logout", async (HttpContext ctx, CancellationToken ct) =>
        {
            if (broker.Current.Value is { } current)
            {
                await broker.SendAsync("admin.auth.logout", new { }, ct);
                sessions.Remove(current.CookieId);
            }
            ctx.Response.Cookies.Delete(PortalSessions.Cookie, PortalSessions.Options);
            return Results.Json(new { authenticated = false });
        });
        api.MapPost("/auth/password", async (ChangePasswordRequest r, HttpContext ctx, CancellationToken ct) =>
        {
            var changed = await broker.SendAsync("admin.auth.change_password", new { currentPassword = r.CurrentPassword, newPassword = r.NewPassword }, ct);
            if (changed is not { Ok: true })
            {
                // A wrong current password is a mistake in the form, not an expired session.
                if (changed?.Error?.Code == ErrorCodes.Unauthorized && await broker.HasSessionAsync(ct)) return Fail(400, ErrorCodes.InvalidArgument, "The current password was not accepted. Nothing was changed.");
                return broker.ToResult(changed);
            }
            // The broker ended every session. Do the same here.
            sessions.Clear();
            ctx.Response.Cookies.Delete(PortalSessions.Cookie, PortalSessions.Options);
            return Results.Json(new { changed = true, authenticated = false });
        });
        api.MapPost("/auth/reseal", (CancellationToken ct) => broker.CallAsync("admin.auth.reseal", new { }, ct));

        api.MapGet("/settings", (CancellationToken ct) => broker.CallAsync("admin.settings.get", new { }, ct));
        api.MapPost("/settings", (SettingsRequest r, CancellationToken ct) => broker.CallAsync("admin.settings.set", new { values = r.Values }, ct));

        // ---- broker: one typed route per administrative method
        api.MapGet("/status", (CancellationToken ct) => broker.CallAsync("admin.status", new { }, ct));
        api.MapGet("/inventory", (CancellationToken ct) => broker.CallAsync("admin.inventory.export", new { profile = "full" }, ct));
        api.MapPost("/inventory/preview", (DocumentRequest r, CancellationToken ct) => broker.CallAsync("admin.inventory.import", new { document = r.Document, dryRun = true }, ct));
        api.MapPost("/inventory/import", (DocumentRequest r, CancellationToken ct) => broker.CallAsync("admin.inventory.import", new { document = r.Document, dryRun = false }, ct));
        api.MapPost("/resources/{id}/enabled", (string id, EnabledRequest r, CancellationToken ct) => broker.CallAsync("admin.resource.set_enabled", new { resourceId = id, enabled = r.Enabled }, ct));

        // ---- connections
        api.MapPost("/connections/probe", (ProbeRequest r, CancellationToken ct) => broker.CallAsync("admin.connection.probe_host_key", new { address = r.Address, port = r.Port }, ct));
        api.MapPost("/connections/{id}/test", (string id, CancellationToken ct) => broker.CallAsync("admin.connection.test", new { resourceId = id }, ct));
        api.MapGet("/connections/{id}/logs", (string id, CancellationToken ct) => broker.CallAsync("admin.logpolicy.get", new { resourceId = id }, ct));
        api.MapDelete("/connections/{id}", (string id, CancellationToken ct) => broker.CallAsync("admin.resource.remove", new { resourceId = id }, ct));

        // ---- connections of every type (ADR 029): typed routes onto the connection methods; secrets are forwarded and never stored here
        api.MapGet("/connectors", (CancellationToken ct) => broker.CallAsync("admin.connectors.list", new { }, ct));
        api.MapGet("/gateway/connections", (CancellationToken ct) => broker.CallAsync("admin.connections.list", new { }, ct));
        api.MapGet("/gateway/connections/{id}", (string id, CancellationToken ct) => broker.CallAsync("admin.connections.get", new { id }, ct));
        api.MapPost("/gateway/connections", async (NewConnectionRequest r, CancellationToken ct) =>
        {
            if (r.Secret is { Length: > 64 * 1024 }) return Fail(400, ErrorCodes.InvalidArgument);
            var bytes = r.Secret is null ? null : Encoding.UTF8.GetBytes(r.Secret);
            try { return await broker.CallAsync("admin.connections.create", new { id = r.Id, type = r.Type, name = r.Name, config = r.Config, secretBase64 = bytes is null ? null : Convert.ToBase64String(bytes) }, ct); }
            finally { if (bytes is not null) CryptographicOperations.ZeroMemory(bytes); }
        });
        api.MapPost("/gateway/connections/{id}", async (string id, EditConnectionRequest r, CancellationToken ct) =>
        {
            if (r.Secret is { Length: > 64 * 1024 }) return Fail(400, ErrorCodes.InvalidArgument);
            var bytes = r.Secret is null ? null : Encoding.UTF8.GetBytes(r.Secret);
            try { return await broker.CallAsync("admin.connections.update", new { id, name = r.Name, config = r.Config, secretBase64 = bytes is null ? null : Convert.ToBase64String(bytes), clearSecret = r.ClearSecret }, ct); }
            finally { if (bytes is not null) CryptographicOperations.ZeroMemory(bytes); }
        });
        api.MapPost("/gateway/connections/{id}/enabled", (string id, EnabledRequest r, CancellationToken ct) => broker.CallAsync("admin.connections.set_enabled", new { id, enabled = r.Enabled }, ct));
        api.MapDelete("/gateway/connections/{id}", (string id, CancellationToken ct) => broker.CallAsync("admin.connections.delete", new { id }, ct));
        api.MapPost("/gateway/connections/{id}/test", (string id, CancellationToken ct) => broker.CallAsync("admin.connections.test", new { id }, ct));
        api.MapPost("/gateway/connections/{id}/check", (string id, CheckRequest r, CancellationToken ct) => broker.CallAsync("admin.connections.check", new { id, operation = r.Operation, arguments = r.Arguments }, ct));

        // ---- who may do what, and for how long
        api.MapGet("/grants", (string? principalId, string? connectionId, CancellationToken ct) => broker.CallAsync("admin.grants.list", new { principalId, connectionId }, ct));
        api.MapPost("/grants", (NewGrantRequest r, CancellationToken ct) => broker.CallAsync("admin.grants.add", new { principalId = r.PrincipalId, connectionId = r.ConnectionId, operation = r.Operation, mode = r.Mode, allowAll = r.AllowAll, rawShell = r.RawShell, hours = r.Hours, note = r.Note }, ct));
        api.MapPost("/grants/{id}/revoke", (string id, CancellationToken ct) => broker.CallAsync("admin.grants.revoke", new { id }, ct));

        // ---- approval requests from agents. The broker decides who may approve; this site adds the typed digest for risky ones.
        api.MapGet("/approvals", (string? state, CancellationToken ct) => broker.CallAsync("admin.approvals.list", new { state }, ct));
        api.MapGet("/approvals/{id}", (string id, CancellationToken ct) => broker.CallAsync("admin.approvals.get", new { id }, ct));
        api.MapPost("/approvals/{id}/decide", async (string id, DecideRequest r, CancellationToken ct) =>
        {
            string? digest = null;
            if (r.Approve)
            {
                var shown = await broker.SendAsync("admin.approvals.get", new { id }, ct);
                if (shown is not { Ok: true, Result: { } detail }) return broker.ToResult(shown);
                if (detail.GetProperty("digestRequired").GetBoolean())
                {
                    var full = detail.GetProperty("approval").GetProperty("digest").GetString() ?? "";
                    var hex = full.StartsWith("sha256:", StringComparison.Ordinal) ? full[7..] : full;
                    if (hex.Length < 12 || !CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(r.Confirm ?? ""), Encoding.ASCII.GetBytes(hex[..12])))
                        return Fail(400, ErrorCodes.InvalidArgument, "The digest confirmation did not match. Nothing was approved.");
                    digest = full;
                }
            }
            return await broker.CallAsync("admin.approvals.decide", new { id, approve = r.Approve, scope = r.Scope, hours = r.Hours, digest }, ct);
        });

        // ---- Slack and Discord as places to approve (ADR 031). Bot tokens travel to the broker once and are never returned.
        api.MapGet("/chat", (CancellationToken ct) => broker.CallAsync("admin.chat.get", new { }, ct));
        api.MapPost("/chat/{kind}", (string kind, ChatChannelRequest r, CancellationToken ct) => broker.CallAsync("admin.chat.set", new { kind, enabled = r.Enabled, channel = r.Channel, botToken = r.BotToken, appToken = r.AppToken, approvers = r.Approvers, maxRisk = r.MaxRisk }, ct));
        api.MapDelete("/chat/{kind}", (string kind, CancellationToken ct) => broker.CallAsync("admin.chat.remove", new { kind }, ct));
        api.MapPost("/chat/{kind}/test", (string kind, CancellationToken ct) => broker.CallAsync("admin.chat.test", new { kind }, ct));

        // ---- signing in to Google with the administrator's own OAuth client. The redirect goes to this portal, on its own loopback address.
        // The page that Google redirects to is the web app itself, which posts the code here (with its session) and removes it from the address bar.
        api.MapPost("/oauth/start", (OAuthStartRequest r, HttpContext ctx, CancellationToken ct) =>
            broker.CallAsync("admin.oauth.start", new { id = r.Id, redirectUri = $"http://127.0.0.1:{options.BrowserPort(ctx.Connection.LocalPort)}/oauth/callback" }, ct));
        api.MapPost("/oauth/complete", (OAuthCompleteRequest r, CancellationToken ct) => broker.CallAsync("admin.oauth.complete", new { state = r.State, code = r.Code }, ct));

        // ---- enrolling an agent: a token for a name. Locally the token is written beside the adapter so the client needs only the name.
        api.MapPost("/agents", async (EnrollRequest r, CancellationToken ct) =>
        {
            if (!Check.IsId(r.Name)) return Fail(400, ErrorCodes.InvalidArgument, "Use lower-case letters, digits, dashes, dots or underscores.");
            var made = await broker.SendAsync("admin.token.create", new { principalId = r.Name, label = "enrolled from the portal", expiresInDays = r.ExpiresInDays }, ct);
            if (made is not { Ok: true, Result: { } created }) return broker.ToResult(made);
            var token = created.GetProperty("token").GetString()!;
            if (options.ContainerMode)
            {
                // The token goes to the volume the agent's account reads, so `docker exec ... piratebrig-mcp --agent <name>` works. It is not shown again.
                var shared = bootstrap.WriteAgentToken(r.Name, token);
                return Results.Json(new { enrolled = true, name = r.Name, id = created.GetProperty("id").GetString(), token = (string?)null, tokenFile = shared });
            }
            if (options.ServerMode) return Results.Json(new { enrolled = true, name = r.Name, id = created.GetProperty("id").GetString(), token, tokenFile = (string?)null });
            var file = bootstrap.WriteAgentToken(r.Name, token);
            // The token is in the file now; the page does not need to show it. It is not returned when it was saved.
            return Results.Json(new { enrolled = true, name = r.Name, id = created.GetProperty("id").GetString(), token = (string?)null, tokenFile = file, command = bootstrap.AgentCommand(r.Name) });
        });

        // ---- AI clients that connect to a server over HTTPS
        api.MapGet("/tokens", (CancellationToken ct) => broker.CallAsync("admin.token.list", new { }, ct));
        // The secret is in this one response and nowhere else. The page shows it once.
        api.MapPost("/tokens", (TokenRequest r, CancellationToken ct) => broker.CallAsync("admin.token.create", new { principalId = r.PrincipalId, label = r.Label, expiresInDays = r.ExpiresInDays }, ct));
        api.MapPost("/tokens/{id}/revoke", (string id, CancellationToken ct) => broker.CallAsync("admin.token.revoke", new { id }, ct));

        api.MapGet("/principals", (CancellationToken ct) => broker.CallAsync("admin.principal.list", new { }, ct));
        api.MapPost("/principals", (PrincipalRequest r, CancellationToken ct) => broker.CallAsync("admin.principal.add", new { id = r.Id, sid = r.Sid ?? Bootstrap.CurrentSid }, ct));
        api.MapPost("/principals/{id}/status", (string id, StatusRequest r, CancellationToken ct) => broker.CallAsync("admin.principal.set_status", new { id, status = r.Status }, ct));
        api.MapGet("/policy", (CancellationToken ct) => broker.CallAsync("admin.policy.list", new { }, ct));
        api.MapPost("/policy/grant", (GrantRequest r, CancellationToken ct) => broker.CallAsync("admin.policy.grant_role", new { principalId = r.PrincipalId, role = r.Role, resourceSelector = r.ResourceSelector, includeLogs = r.IncludeLogs }, ct));
        api.MapDelete("/policy/{id}", (string id, CancellationToken ct) => broker.CallAsync("admin.policy.remove", new { id }, ct));
        api.MapPost("/policy/rules", (RuleRequest r, CancellationToken ct) => broker.CallAsync("admin.policy.add", new { rule = new { id = r.Id, principalId = r.PrincipalId, effect = r.Effect, action = r.Action, resourceSelector = r.ResourceSelector, childSelector = r.ChildSelector, enabled = r.Enabled } }, ct));
        api.MapPost("/trust/{id}/rotate", (string id, TrustRotateRequest r, CancellationToken ct) => broker.CallAsync("admin.trust.rotate", new { trustProfileId = id, fingerprints = r.Fingerprints, provenance = r.Provenance }, ct));

        api.MapGet("/schedules", (CancellationToken ct) => broker.CallAsync("admin.schedule.list", new { }, ct));
        api.MapPost("/schedules", (ScheduleRequest r, CancellationToken ct) => broker.CallAsync("admin.schedule.add", new { id = r.Id, resourceId = r.ResourceId, intervalMinutes = r.IntervalMinutes }, ct));
        api.MapDelete("/schedules/{id}", (string id, CancellationToken ct) => broker.CallAsync("admin.schedule.remove", new { id }, ct));
        api.MapGet("/reports", (CancellationToken ct) => broker.CallAsync("admin.report.list", new { }, ct));

        api.MapGet("/credentials", (CancellationToken ct) => broker.CallAsync("admin.credential.list", new { }, ct));
        api.MapPost("/credentials", async (CredentialRequest r, CancellationToken ct) =>
        {
            if (string.IsNullOrEmpty(r.Secret) || r.Secret.Length > 16 * 1024) return Fail(400, ErrorCodes.InvalidArgument);
            // The secret is forwarded to the broker and nothing else. It is not logged, stored or echoed.
            var bytes = Encoding.UTF8.GetBytes(r.Secret);
            try { return await broker.CallAsync("admin.credential.register", new { reference = r.Reference, kind = r.Kind, username = r.Username, secretBase64 = Convert.ToBase64String(bytes) }, ct); }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        });
        api.MapPost("/credentials/{reference}/revoke", (string reference, CancellationToken ct) => broker.CallAsync("admin.credential.revoke", new { reference }, ct));
        api.MapPost("/logpolicy", (LogPolicyRequest r, CancellationToken ct) => broker.CallAsync("admin.logpolicy.set", new { resourceId = r.ResourceId, source = r.Source, enabled = r.Enabled }, ct));

        api.MapGet("/windows", (CancellationToken ct) => broker.CallAsync("admin.window.list", new { }, ct));
        api.MapPost("/windows", (WindowRequest r, CancellationToken ct) => broker.CallAsync("admin.window.add", new { id = r.Id, resourceSelector = r.ResourceSelector, timezone = r.Timezone, days = r.Days, start = r.Start, end = r.End }, ct));
        api.MapDelete("/windows/{id}", (string id, CancellationToken ct) => broker.CallAsync("admin.window.remove", new { id }, ct));

        api.MapGet("/plans", (CancellationToken ct) => broker.CallAsync("admin.plan.list", new { }, ct));
        api.MapGet("/plans/{id}", (string id, CancellationToken ct) => broker.CallAsync("admin.plan.show", new { planId = id }, ct));
        api.MapGet("/operations", (CancellationToken ct) => broker.CallAsync("admin.operation.list", new { }, ct));
        api.MapGet("/operations/{id}", (string id, CancellationToken ct) => broker.CallAsync("admin.operation.show", new { operationId = id }, ct));
        api.MapGet("/audit", (string? since, CancellationToken ct) => broker.CallAsync("admin.audit.export", new { since = since ?? DateTimeOffset.UtcNow.AddDays(-1).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"), limit = 200 }, ct));

        // ---- maintenance decisions. The broker enforces who may decide; this site adds the typed digest.
        api.MapPost("/plans/{id}/approve", async (string id, ApproveRequest r, CancellationToken ct) =>
        {
            var shown = await broker.SendAsync("admin.plan.show", new { planId = id }, ct);
            if (shown is not { Ok: true, Result: { } plan }) return broker.ToResult(shown);
            var digest = plan.GetProperty("digest").GetString() ?? "";
            var hex = digest.StartsWith("sha256:", StringComparison.Ordinal) ? digest[7..] : digest;
            // Same rule as the CLI: the person approving types twelve characters of the digest of the plan they reviewed.
            if (hex.Length < 12 || !CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(r.Confirm ?? ""), Encoding.ASCII.GetBytes(hex[..12])))
                return Fail(400, ErrorCodes.InvalidArgument, "The digest confirmation did not match. Nothing was approved.");
            return await broker.CallAsync("admin.plan.approve", new { planId = id, digest }, ct);
        });
        api.MapPost("/plans/{id}/reject", (string id, CancellationToken ct) => broker.CallAsync("admin.plan.reject", new { planId = id }, ct));
        // An operation whose outcome is unknown is settled by a person who has looked at the host. Nothing is re-sent.
        api.MapPost("/operations/{id}/reconcile", (string id, ReconcileRequest r, CancellationToken ct) => broker.CallAsync("admin.operation.reconcile", new { operationId = id, outcome = r.Outcome }, ct));
        api.MapPost("/emergency-stop", (EmergencyRequest r, CancellationToken ct) => broker.CallAsync("admin.emergency.stop", new { engaged = r.Engaged }, ct));

        api.MapFallback(() => Fail(404, ErrorCodes.NotFound));
        if (File.Exists(Path.Combine(app.Environment.WebRootPath ?? "", "index.html"))) app.MapFallbackToFile("index.html");
        app.Lifetime.ApplicationStopping.Register(() => bootstrap.StopBroker());
        return app;
    }

    /// <summary>Routes that answer without a session. Everything else under /api returns 401.</summary>
    public static readonly IReadOnlySet<string> OpenRoutes = new HashSet<string>(StringComparer.Ordinal)
    {
        "GET /api/auth/state", "POST /api/auth/initialize", "POST /api/auth/login", "POST /api/auth/logout",
        "GET /api/bootstrap/state", "POST /api/bootstrap/broker/start",
        // Open only until the startup file exists; the handler requires a session afterwards.
        "POST /api/bootstrap/config",
    };

    internal static IResult Fail(int status, string code, string? message = null) =>
        Results.Json(new { error = new ToolError(code, message ?? ErrorCodes.SafeMessage(code), false, "setup") }, statusCode: status);
}

/// <summary>Browser-facing protections, applied before the login gate: they keep other web pages and other hosts from driving the site.</summary>
public static class Guards
{
    /// <summary>The guard for one portal. The checks are the same in every mode except where container mode is named.</summary>
    public static Func<HttpContext, RequestDelegate, Task> Create(SetupOptions options) => (ctx, next) => CheckAsync(options, ctx, next);

    /// <summary>
    /// Which peers may talk to the portal. Loopback always. In container mode also a private or link-local address, which is what the
    /// Docker bridge and Docker Desktop's proxy present: the published port is bound to the host's loopback by the compose file, and that
    /// binding is the boundary there. A public address is refused in every mode.
    /// </summary>
    public static bool RemoteAllowed(IPAddress? remote, bool containerMode)
    {
        if (remote is null) return true; // in-process test server
        if (remote.IsIPv4MappedToIPv6) remote = remote.MapToIPv4();
        if (IPAddress.IsLoopback(remote)) return true;
        if (!containerMode) return false;
        if (remote.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            var b = remote.GetAddressBytes();
            return b[0] == 10 || (b[0] == 172 && b[1] is >= 16 and <= 31) || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254);
        }
        return remote.IsIPv6LinkLocal || (remote.GetAddressBytes()[0] & 0xFE) == 0xFC; // fe80::/10 and fc00::/7
    }

    public static async Task CheckAsync(SetupOptions options, HttpContext ctx, RequestDelegate next)
    {
        // The port the browser used: the published one in container mode, otherwise the one we listen on.
        var port = options.BrowserPort(ctx.Connection.LocalPort);
        var host = ctx.Request.Host.Value ?? "";
        // DNS rebinding: a page on another origin can resolve its own name to 127.0.0.1, but cannot forge this header value.
        if (host != $"127.0.0.1:{port}" && host != $"localhost:{port}") { ctx.Response.StatusCode = 400; return; }
        if (!RemoteAllowed(ctx.Connection.RemoteIpAddress, options.ContainerMode)) { ctx.Response.StatusCode = 403; return; }

        var method = ctx.Request.Method;
        if (!HttpMethods.IsGet(method) && !HttpMethods.IsHead(method))
        {
            // Cross-site requests carry an Origin that is not ours. Simple cross-site forms cannot send JSON.
            var origin = ctx.Request.Headers.Origin.ToString();
            if (origin.Length > 0 && origin != $"http://127.0.0.1:{port}" && origin != $"http://localhost:{port}") { ctx.Response.StatusCode = 403; return; }
            if (ctx.Request.Headers["Sec-Fetch-Site"].ToString() is "cross-site" or "same-site") { ctx.Response.StatusCode = 403; return; }
            var hasBody = ctx.Request.ContentLength is > 0;
            if (hasBody && ctx.Request.ContentType?.StartsWith("application/json", StringComparison.OrdinalIgnoreCase) != true) { ctx.Response.StatusCode = 415; return; }
        }

        ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
        ctx.Response.Headers["Referrer-Policy"] = "no-referrer";
        ctx.Response.Headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
        if (ctx.Request.Path.StartsWithSegments("/api")) ctx.Response.Headers.CacheControl = "no-store";
        await next(ctx);
    }
}

/// <summary>Reaches the broker through the administrative pipe as the current Windows account.</summary>
public sealed class BrokerGateway(SetupOptions options, PortalSessions sessions)
{
    /// <summary>The session of the request being served, set by the login gate.</summary>
    public AsyncLocal<RequestSession?> Current { get; } = new();

    /// <summary>True when this request carries a session the broker still accepts.</summary>
    public async Task<bool> HasSessionAsync(CancellationToken ct) =>
        Current.Value is not null && await SendAsync("admin.auth.session", new { }, ct).ConfigureAwait(false) is { Ok: true };
    private (string Pipe, string? Sid) Settings()
    {
        if (options.AdminPipeOverride is { } pipe) return (pipe, null);
        var s = LocalSettings.Load(Path.Combine(options.Root, "cli", "admin.json"), IpcNames.DefaultAdminPipe);
        return (s.PipeName, s.ExpectedBrokerSid);
    }

    public async Task<IpcResponse?> SendAsync(string method, object payload, CancellationToken ct)
    {
        try
        {
            var (pipe, sid) = Settings();
            await using var client = await BrokerClient.ConnectAsync(pipe, sid, TimeSpan.FromSeconds(2), ct).ConfigureAwait(false);
            client.Session = Current.Value?.Token;
            return await client.SendAsync(method, payload, ct).ConfigureAwait(false);
        }
        catch (Exception e) when (e is TimeoutException or IOException or UnauthorizedAccessException or BrokerIdentityException or LocalSettingsException or InvalidDataException or JsonException)
        {
            return null;
        }
    }

    public async Task<IResult> CallAsync(string method, object payload, CancellationToken ct) => ToResult(await SendAsync(method, payload, ct).ConfigureAwait(false));

    internal IResult ToResult(IpcResponse? response)
    {
        if (response is null) return SetupApp.Fail(503, ErrorCodes.TargetUnavailable, "The broker is not running, or this account is not one of its administrators.");
        if (response.Ok) return Results.Json(response.Result);
        if (response.Error?.Code == ErrorCodes.Unauthorized)
        {
            // The broker no longer accepts this session (expired, logged out, or the broker restarted), or the password was wrong.
            sessions.Remove(Current.Value?.CookieId);
            return SetupApp.Fail(401, ErrorCodes.Unauthorized, Current.Value is null ? "The password was not accepted." : "The session has ended. Log in again.");
        }
        var status = response.Error?.Code switch { ErrorCodes.NotFound => 404, ErrorCodes.PolicyDenied => 403, ErrorCodes.RateLimited => 429, _ => 400 };
        // The broker's error is passed through unchanged: a closed code and a fixed message, plus field paths for an import.
        return Results.Json(new { error = response.Error, detail = response.Result }, statusCode: status);
    }
}

/// <summary>Writes the three configuration files, starts and stops the broker as a child process, and registers the adapter with a client.</summary>
public sealed class Bootstrap(SetupOptions options, ICommandRunner runner)
{
    private readonly Lock _gate = new();
    private Process? _broker;

    public static string CurrentSid => LocalIdentity.Current();

    private string BrokerDir => Path.Combine(options.Root, "broker");
    private static string Exe(string name) => OperatingSystem.IsWindows() ? name + ".exe" : name;
    private string BrokerExe => Path.Combine(BrokerDir, Exe("piratebrig-broker"));
    private string AdapterExe => Path.Combine(options.Root, "mcp", Exe("piratebrig-mcp"));

    private bool BrokerRunning { get { lock (_gate) return _broker is { HasExited: false }; } }

    private static bool InsideCheckout(string path)
    {
        for (var d = new DirectoryInfo(path); d is not null; d = d.Parent)
            if (Directory.Exists(Path.Combine(d.FullName, ".git"))) return true;
        return false;
    }

    public bool Configured => File.Exists(Path.Combine(BrokerDir, "broker.json"));

    /// <summary>What an anonymous caller may see once the installation is configured: no account, paths or client list.</summary>
    public object PublicState() => new { brokerInstalled = File.Exists(BrokerExe), adapterInstalled = File.Exists(AdapterExe), configured = Configured, brokerStartedHere = BrokerRunning, mode = options.ModeName };

    public object State() => new
    {
        mode = options.ModeName,
        platform = OperatingSystem.IsWindows() ? "windows" : "linux",
        root = options.Root,
        currentSid = CurrentSid,
        insideCheckout = InsideCheckout(options.Root),
        brokerInstalled = File.Exists(BrokerExe),
        adapterInstalled = File.Exists(AdapterExe),
        configured = File.Exists(Path.Combine(BrokerDir, "broker.json")),
        brokerStartedHere = BrokerRunning,
        clients = options.ServerMode ? [] : new[] { "codex", "claude" }.Where(runner.Exists).ToArray(),
        adapterCommand = AdapterExe,
        startup = Startup(),
    };

    /// <summary>Current values in the startup file, so the settings page can show what it is about to replace. No secrets live there.</summary>
    private object? Startup()
    {
        try
        {
            var path = Path.Combine(BrokerDir, "broker.json");
            if (!File.Exists(path)) return null;
            ReadOnlySpan<byte> bytes = File.ReadAllBytes(path);
            if (bytes.StartsWith((ReadOnlySpan<byte>)[0xEF, 0xBB, 0xBF])) bytes = bytes[3..];
            using var doc = JsonDocument.Parse(bytes.ToArray());
            if (!doc.RootElement.TryGetProperty("Broker", out var b) || b.ValueKind != JsonValueKind.Object) return null;
            string? Text(string name) => b.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
            bool Flag(string name) => b.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.True;
            return new { dataDirectory = Text("DataDirectory"), agentPipeName = Text("AgentPipeName"), adminPipeName = Text("AdminPipeName"), localMode = Flag("SingleAccountMode") || Flag("InsecureDevelopmentMode"), fixtureProvider = Flag("EnableFixtureProvider") };
        }
        catch (Exception e) when (e is IOException or JsonException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private string AgentsDir => Path.Combine(options.Root, "mcp", "agents");

    /// <summary>The command that registers the adapter for one agent. The name is not secret; the token is in the file.</summary>
    public string AgentCommand(string name) => $"\"{AdapterExe}\" --agent {name}";

    /// <summary>
    /// Writes the agent's token beside the adapter, readable by this account only. Another program running as this
    /// account can still read it: enrolment tells agents apart and stops unenrolled clients, not a hostile same-account process.
    /// </summary>
    public string WriteAgentToken(string name, string token)
    {
        if (!Check.IsId(name) || name.Contains('/', StringComparison.Ordinal) || name.Contains('\\', StringComparison.Ordinal)) throw new ToolException(ErrorCodes.InvalidArgument);
        Directory.CreateDirectory(AgentsDir);
        var path = Path.Combine(AgentsDir, name + ".token");
        if (OperatingSystem.IsWindows())
        {
            var directory = new DirectoryInfo(AgentsDir);
            var security = directory.GetAccessControl();
            // Only this account, SYSTEM and administrators; nothing inherited from a broader parent.
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(System.Security.Principal.WindowsIdentity.GetCurrent().User!, System.Security.AccessControl.FileSystemRights.FullControl, System.Security.AccessControl.InheritanceFlags.ContainerInherit | System.Security.AccessControl.InheritanceFlags.ObjectInherit, System.Security.AccessControl.PropagationFlags.None, System.Security.AccessControl.AccessControlType.Allow));
            directory.SetAccessControl(security);
            File.WriteAllText(path, token, new UTF8Encoding(false));
        }
        else
        {
            File.Delete(path);
            // In a container the adapter runs as another account in the directory's group (which has the setgid bit), so the group may read the file.
            var mode = options.ContainerMode ? UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead : UnixFileMode.UserRead | UnixFileMode.UserWrite;
            using (var stream = new FileStream(path, new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, UnixCreateMode = mode }))
                stream.Write(new UTF8Encoding(false).GetBytes(token));
            File.SetUnixFileMode(path, mode); // a restrictive umask must not take the group's read away
        }
        return path;
    }

    public IResult WriteConfig(ConfigRequest r)
    {
        // An installation inside a writable source checkout is not protected from the agent. Refuse to create one.
        if (InsideCheckout(options.Root)) return SetupApp.Fail(400, ErrorCodes.PreconditionFailed, "The install folder is inside a source checkout. Publish to a folder outside it.");
        var sid = CurrentSid;
        var broker = new BrokerOptions
        {
            DataDirectory = string.IsNullOrWhiteSpace(r.DataDirectory) ? Path.Combine(options.Root, "data") : r.DataDirectory,
            AgentPipeName = r.AgentPipeName ?? IpcNames.DefaultAgentPipe,
            AdminPipeName = r.AdminPipeName ?? IpcNames.DefaultAdminPipe,
            AgentSids = [sid],
            AdminSids = [sid],
            EnableFixtureProvider = r.FixtureProvider,
            SingleAccountMode = r.LocalMode,
        };
        if (!OperatingSystem.IsWindows())
        {
            // A local installation on Linux keeps its sockets and its credential key inside the install folder.
            broker.SocketDirectory = Path.Combine(options.Root, "run");
            broker.KeyFile = Path.Combine(options.Root, "keys", "credential.key");
        }
        // The broker's own validation decides. With one account in both roles it only passes in local mode.
        var problems = broker.Validate();
        if (problems.Count > 0) return Results.Json(new { error = new ToolError(ErrorCodes.InvalidArgument, ErrorCodes.SafeMessage(ErrorCodes.InvalidArgument), false, "setup"), detail = new { errors = problems } }, statusCode: 400);

        Directory.CreateDirectory(BrokerDir);
        Directory.CreateDirectory(Path.Combine(options.Root, "mcp"));
        Directory.CreateDirectory(Path.Combine(options.Root, "cli"));
        var indented = new JsonSerializerOptions { WriteIndented = true };
        File.WriteAllText(Path.Combine(BrokerDir, "broker.json"), JsonSerializer.Serialize(new { Broker = broker }, indented), new UTF8Encoding(false));
        string Endpoint(string name) => OperatingSystem.IsWindows() ? name : PirateBrig.Broker.Ipc.IpcServer.SocketPath(broker.SocketDirectory, name);
        File.WriteAllText(Path.Combine(options.Root, "mcp", "adapter.json"), JsonSerializer.Serialize(new { pipeName = Endpoint(broker.AgentPipeName) }, indented), new UTF8Encoding(false));
        File.WriteAllText(Path.Combine(options.Root, "cli", "admin.json"), JsonSerializer.Serialize(new { pipeName = Endpoint(broker.AdminPipeName) }, indented), new UTF8Encoding(false));
        return Results.Json(new { written = new[] { "broker/broker.json", "mcp/adapter.json", "cli/admin.json" }, localMode = broker.SingleAccountMode, dataDirectory = broker.DataDirectory });
    }

    public IResult StartBroker()
    {
        lock (_gate)
        {
            if (_broker is { HasExited: false }) return Results.Json(new { running = true, alreadyRunning = true });
            if (!File.Exists(BrokerExe) || !File.Exists(Path.Combine(BrokerDir, "broker.json"))) return SetupApp.Fail(400, ErrorCodes.PreconditionFailed, "The broker is not installed or not configured in the install folder.");
            // A child process of this site, under the same account. Not a Windows service, never elevated.
            var psi = new ProcessStartInfo(BrokerExe) { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = BrokerDir };
            _broker = Process.Start(psi);
            return Results.Json(new { running = _broker is { HasExited: false }, alreadyRunning = false });
        }
    }

    public IResult StopBroker()
    {
        lock (_gate)
        {
            if (_broker is { HasExited: false })
            {
                try { _broker.Kill(entireProcessTree: true); _broker.WaitForExit(5000); } catch (InvalidOperationException) { }
            }
            _broker?.Dispose();
            _broker = null;
            return Results.Json(new { running = false });
        }
    }

    public async Task<IResult> RegisterClientAsync(string client, string? agent, CancellationToken ct)
    {
        // The adapter refuses to start without an enrolled agent name and its token file, so register only for one that has both.
        if (agent is null || !Check.IsId(agent) || !File.Exists(Path.Combine(AgentsDir, agent + ".token"))) return SetupApp.Fail(400, ErrorCodes.PreconditionFailed, "Enroll the agent first, then register the client for it.");
        // A closed set of two clients and one fixed command each. Nothing from the request reaches the command line except the choice.
        if (client is not ("codex" or "claude")) return SetupApp.Fail(400, ErrorCodes.InvalidArgument);
        if (!File.Exists(AdapterExe)) return SetupApp.Fail(400, ErrorCodes.PreconditionFailed, "The adapter is not installed in the install folder.");
        if (AdapterExe.IndexOfAny(['"', '&', '|', '<', '>', '^', '%', '!', '\'', '`']) >= 0) return SetupApp.Fail(400, ErrorCodes.PreconditionFailed, "The install path contains characters that cannot be passed safely to the client.");
        // The client launchers are command scripts on Windows, so they are started through cmd.exe with a fixed argument list.
        var code = await runner.RunAsync("cmd.exe", ["/d", "/c", client, "mcp", "add", "piratebrig", "--", AdapterExe, "--agent", agent], ct).ConfigureAwait(false);
        return Results.Json(new { client, exitCode = code, registered = code == 0 });
    }
}
