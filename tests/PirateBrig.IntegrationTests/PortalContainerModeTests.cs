using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using PirateBrig.Portal;
using PirateBrig.Tests;

namespace PirateBrig.IntegrationTests;

/// <summary>Container mode of the portal (ADR 038): what it adds, and that nothing else about the guards changes.</summary>
public sealed class PortalContainerModeTests
{
    private const int Published = 5999;

    private sealed class NoRunner : ICommandRunner
    {
        public bool Exists(string name) => false;
        public Task<int> RunAsync(string file, IReadOnlyList<string> arguments, CancellationToken ct) => throw new InvalidOperationException("the portal must not run a command in container mode");
    }

    private sealed class Site(WebApplication app, HttpClient http, string root) : IAsyncDisposable
    {
        public HttpClient Http => http;
        public string Root => root;
        public int Port => new Uri(app.Urls.First()).Port;

        public async Task<(HttpStatusCode Status, JsonElement Body)> SendAsync(HttpMethod method, string path, object? body = null, string? host = null, string? origin = null)
        {
            using var request = new HttpRequestMessage(method, path);
            if (body is not null) request.Content = JsonContent.Create(body);
            if (method != HttpMethod.Get) request.Headers.Add("X-PirateBrig-Request", "1");
            if (host is not null) request.Headers.Host = host;
            if (origin is not null) request.Headers.Add("Origin", origin);
            using var response = await http.SendAsync(request);
            var text = await response.Content.ReadAsStringAsync();
            return (response.StatusCode, text.Length == 0 ? default : JsonDocument.Parse(text).RootElement.Clone());
        }

        public async ValueTask DisposeAsync()
        {
            http.Dispose();
            await app.StopAsync();
            await app.DisposeAsync();
            try { Directory.Delete(root, true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    private static async Task<Site> StartAsync(string adminPipe, int? publicPort)
    {
        var root = Path.Combine(Path.GetTempPath(), "piratebrig-tests", "container-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        var options = new SetupOptions(root, 0, adminPipe, ServerMode: true, Container: new ContainerSettings(IPAddress.Loopback, publicPort));
        var app = SetupApp.Build(options, new NoRunner());
        await app.StartAsync();
        return new Site(app, new HttpClient { BaseAddress = new Uri(app.Urls.First()) }, root);
    }

    private static string WriteSettings(string json)
    {
        var dir = Path.Combine(Path.GetTempPath(), "piratebrig-tests", "portal-json-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var file = Path.Combine(dir, "portal.json");
        File.WriteAllText(file, json);
        return file;
    }

    // ---------- portal.json

    [Fact]
    public void Container_settings_are_read_only_in_container_mode_and_default_to_loopback()
    {
        var plain = SetupOptions.Load(WriteSettings("""{ "mode": "container" }"""));
        Assert.True(plain.ContainerMode);
        Assert.True(plain.ServerMode);
        Assert.Equal(IPAddress.Loopback, plain.Container!.Listen);
        Assert.Null(plain.Container.PublicPort);
        Assert.Equal("container", plain.ModeName);

        var full = SetupOptions.Load(WriteSettings("""{ "mode": "container", "listen": "0.0.0.0", "port": 5174, "publicPort": 8080 }"""));
        Assert.Equal(IPAddress.Any, full.Container!.Listen);
        Assert.Equal(8080, full.Container.PublicPort);
        Assert.Equal(8080, full.BrowserPort(5174));
        Assert.Equal(5174, plain.BrowserPort(5174));

        var server = SetupOptions.Load(WriteSettings("""{ "mode": "server" }"""));
        Assert.True(server.ServerMode);
        Assert.False(server.ContainerMode);
        Assert.Equal("server", server.ModeName);
        Assert.Equal("local", SetupOptions.Load(WriteSettings("{}")).ModeName);
    }

    [Theory]
    [InlineData("""{ "listen": "0.0.0.0" }""")]
    [InlineData("""{ "mode": "server", "listen": "0.0.0.0" }""")]
    [InlineData("""{ "mode": "local", "publicPort": 8080 }""")]
    [InlineData("""{ "mode": "container", "listen": "everything" }""")]
    [InlineData("""{ "mode": "container", "listen": 7 }""")]
    [InlineData("""{ "mode": "container", "publicPort": "8080" }""")]
    [InlineData("""{ "mode": "container", "publicPort": 0 }""")]
    [InlineData("""{ "mode": "container", "publicPort": 70000 }""")]
    public void A_wide_listen_address_or_a_bad_setting_stops_the_portal_instead_of_being_ignored(string json)
    {
        Assert.Throws<InvalidDataException>(() => SetupOptions.Load(WriteSettings(json)));
    }

    [Fact]
    public void Container_settings_without_server_mode_are_refused_at_build_time()
    {
        var options = new SetupOptions("C:\\x", 0, null, ServerMode: false, Container: new ContainerSettings(IPAddress.Any, null));
        Assert.Throws<InvalidOperationException>(() => SetupApp.Build(options, new NoRunner()));
    }

    // ---------- who may connect

    [Theory]
    [InlineData("127.0.0.1", false, true)]
    [InlineData("::1", false, true)]
    [InlineData("::ffff:127.0.0.1", false, true)]
    [InlineData("172.17.0.1", false, false)]
    [InlineData("10.0.0.5", false, false)]
    [InlineData("192.168.1.9", false, false)]
    [InlineData("203.0.113.9", false, false)]
    [InlineData("127.0.0.1", true, true)]
    [InlineData("172.17.0.1", true, true)]
    [InlineData("172.31.255.255", true, true)]
    [InlineData("10.200.0.5", true, true)]
    [InlineData("192.168.65.1", true, true)]
    [InlineData("169.254.10.1", true, true)]
    [InlineData("::ffff:172.18.0.1", true, true)]
    [InlineData("fd00::1", true, true)]
    [InlineData("fe80::1", true, true)]
    [InlineData("172.15.0.1", true, false)]
    [InlineData("172.32.0.1", true, false)]
    [InlineData("11.0.0.1", true, false)]
    [InlineData("192.169.0.1", true, false)]
    [InlineData("203.0.113.9", true, false)]
    [InlineData("8.8.8.8", true, false)]
    [InlineData("2001:db8::1", true, false)]
    [InlineData("2606:4700::1111", true, false)]
    public void A_private_peer_is_accepted_only_in_container_mode_and_a_public_one_never(string address, bool container, bool allowed)
    {
        Assert.Equal(allowed, Guards.RemoteAllowed(IPAddress.Parse(address), container));
    }

    [Fact]
    public async Task The_host_and_origin_checks_follow_the_published_port_and_nothing_else()
    {
        await using var b = new TestBroker().Seed();
        await using var site = await StartAsync(b.Options.AdminPipeName, Published);

        // The browser reaches the portal on the published port. The port inside the container is not what it types.
        Assert.Equal(HttpStatusCode.OK, (await site.SendAsync(HttpMethod.Get, "/api/auth/state", host: $"127.0.0.1:{Published}")).Status);
        Assert.Equal(HttpStatusCode.OK, (await site.SendAsync(HttpMethod.Get, "/api/auth/state", host: $"localhost:{Published}")).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await site.SendAsync(HttpMethod.Get, "/api/auth/state")).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await site.SendAsync(HttpMethod.Get, "/api/auth/state", host: $"127.0.0.1:{site.Port}")).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await site.SendAsync(HttpMethod.Get, "/api/auth/state", host: $"attacker.example.invalid:{Published}")).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await site.SendAsync(HttpMethod.Get, "/api/auth/state", host: "192.168.1.20:" + Published)).Status);

        // A write needs the same origin. Another origin, or the inside port, is refused before login is looked at.
        var login = new { password = TestBroker.AdminPassword };
        Assert.Equal(HttpStatusCode.Forbidden, (await site.SendAsync(HttpMethod.Post, "/api/auth/login", login, host: $"127.0.0.1:{Published}", origin: "https://attacker.example.invalid")).Status);
        Assert.Equal(HttpStatusCode.Forbidden, (await site.SendAsync(HttpMethod.Post, "/api/auth/login", login, host: $"127.0.0.1:{Published}", origin: $"http://127.0.0.1:{site.Port}")).Status);
        Assert.Equal(HttpStatusCode.OK, (await site.SendAsync(HttpMethod.Post, "/api/auth/login", login, host: $"127.0.0.1:{Published}", origin: $"http://127.0.0.1:{Published}")).Status);
    }

    [Fact]
    public async Task Without_a_published_port_the_listening_port_is_the_one_checked()
    {
        await using var b = new TestBroker().Seed();
        await using var site = await StartAsync(b.Options.AdminPipeName, publicPort: null);
        Assert.Equal(HttpStatusCode.OK, (await site.SendAsync(HttpMethod.Get, "/api/auth/state")).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await site.SendAsync(HttpMethod.Get, "/api/auth/state", host: $"127.0.0.1:{Published}")).Status);
    }

    // ---------- what stays closed, and what the mode adds

    [Fact]
    public async Task It_stays_server_mode_nothing_local_is_written_started_or_registered_and_the_login_gate_is_unchanged()
    {
        await using var b = new TestBroker().Seed();
        await using var site = await StartAsync(b.Options.AdminPipeName, publicPort: null);

        Assert.Equal(HttpStatusCode.NotFound, (await site.SendAsync(HttpMethod.Post, "/api/bootstrap/config", new { localMode = true, fixtureProvider = true })).Status);
        Assert.Equal(HttpStatusCode.NotFound, (await site.SendAsync(HttpMethod.Post, "/api/bootstrap/broker/start", new { })).Status);
        Assert.False(Directory.Exists(Path.Combine(site.Root, "broker")));

        // Without a session everything else that needs one is refused, as in every mode.
        Assert.Equal(HttpStatusCode.Unauthorized, (await site.SendAsync(HttpMethod.Get, "/api/status")).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await site.SendAsync(HttpMethod.Post, "/api/agents", new { name = "agent-x" })).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await site.SendAsync(HttpMethod.Post, "/api/bootstrap/broker/stop", new { })).Status);
        Assert.Equal("container", (await site.SendAsync(HttpMethod.Get, "/api/bootstrap/state")).Body.GetProperty("mode").GetString());

        // Logged in, the routes that manage the machine are still not there.
        Assert.Equal(HttpStatusCode.OK, (await site.SendAsync(HttpMethod.Post, "/api/auth/login", new { password = TestBroker.AdminPassword })).Status);
        Assert.Equal(HttpStatusCode.NotFound, (await site.SendAsync(HttpMethod.Post, "/api/bootstrap/broker/stop", new { })).Status);
        Assert.Equal(HttpStatusCode.NotFound, (await site.SendAsync(HttpMethod.Post, "/api/bootstrap/client", new { client = "codex" })).Status);
        Assert.Equal(HttpStatusCode.NotFound, (await site.SendAsync(HttpMethod.Post, "/api/bootstrap/config", new { localMode = true, fixtureProvider = true })).Status);
        Assert.False(Directory.Exists(Path.Combine(site.Root, "broker")));
    }

    [Fact]
    public async Task An_enrolled_agent_gets_its_token_in_the_agents_folder_and_the_page_is_not_shown_it()
    {
        await using var b = new TestBroker().Seed();
        await using var site = await StartAsync(b.Options.AdminPipeName, publicPort: null);
        Assert.Equal(HttpStatusCode.OK, (await site.SendAsync(HttpMethod.Post, "/api/auth/login", new { password = TestBroker.AdminPassword })).Status);

        var r = await site.SendAsync(HttpMethod.Post, "/api/agents", new { name = "agent-x" });
        Assert.Equal(HttpStatusCode.OK, r.Status);
        Assert.Equal(JsonValueKind.Null, r.Body.TryGetProperty("token", out var t) ? t.ValueKind : JsonValueKind.Null);
        var file = r.Body.GetProperty("tokenFile").GetString()!;
        Assert.Equal(Path.Combine(site.Root, "mcp", "agents", "agent-x.token"), file);
        var token = File.ReadAllText(file);
        Assert.StartsWith("pbt_", token);
        Assert.NotNull(b.Runtime.Tokens.Verify(token));
        // The response carries no command that names a path on a machine the portal cannot know about.
        Assert.False(r.Body.TryGetProperty("command", out _));
        Assert.DoesNotContain(token, r.Body.GetRawText());

        if (!OperatingSystem.IsWindows())
        {
            // The adapter runs as another account in the folder's group, so the group reads the file. Nobody else does.
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead, File.GetUnixFileMode(file));
        }
    }

    [Fact]
    public async Task The_google_redirect_uses_the_published_port()
    {
        await using var b = new TestBroker().Seed();
        await using var site = await StartAsync(b.Options.AdminPipeName, Published);
        var host = $"127.0.0.1:{Published}";
        Assert.Equal(HttpStatusCode.OK, (await site.SendAsync(HttpMethod.Post, "/api/auth/login", new { password = TestBroker.AdminPassword }, host: host, origin: $"http://{host}")).Status);
        // There is no such connection, so the broker refuses; what matters is that the request is built and reaches it with this port.
        var r = await site.SendAsync(HttpMethod.Post, "/api/oauth/start", new { id = "no-such-connection" }, host: host, origin: $"http://{host}");
        Assert.NotEqual(HttpStatusCode.BadRequest, r.Status);
        Assert.NotEqual(HttpStatusCode.Forbidden, r.Status);
    }
}
