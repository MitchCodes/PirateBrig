using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using PirateBrig.Core;
using PirateBrig.Portal;
using PirateBrig.Tests;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Hosting;

namespace PirateBrig.IntegrationTests;

/// <summary>The setup site on a real loopback listener, talking to a real test broker over the admin pipe.</summary>
public sealed class SetupSiteTests
{
    private sealed class RecordingRunner : ICommandRunner
    {
        public List<(string File, string[] Args)> Calls { get; } = [];
        public bool Exists(string name) => name == "codex";
        public Task<int> RunAsync(string file, IReadOnlyList<string> arguments, CancellationToken ct) { Calls.Add((file, [.. arguments])); return Task.FromResult(0); }
    }

    private sealed class Site(WebApplication app, HttpClient http, string root, RecordingRunner runner) : IAsyncDisposable
    {
        public HttpClient Http => http;
        public WebApplication App => app;
        public string Root => root;
        public RecordingRunner Runner => runner;
        public string Origin => http.BaseAddress!.GetLeftPart(UriPartial.Authority);

        public async Task<(HttpStatusCode Status, JsonElement Body)> SendAsync(HttpMethod method, string path, object? body = null)
        {
            using var request = new HttpRequestMessage(method, path);
            if (body is not null) request.Content = JsonContent.Create(body);
            // The front end adds this header to every state-changing request.
            if (method != HttpMethod.Get) request.Headers.Add("X-PirateBrig-Request", "1");
            using var response = await http.SendAsync(request);
            var text = await response.Content.ReadAsStringAsync();
            return (response.StatusCode, text.Length == 0 ? default : JsonDocument.Parse(text).RootElement.Clone());
        }

        public Task<(HttpStatusCode Status, JsonElement Body)> GetAsync(string path) => SendAsync(HttpMethod.Get, path);
        public Task<(HttpStatusCode Status, JsonElement Body)> PostAsync(string path, object body) => SendAsync(HttpMethod.Post, path, body);

        public async Task<JsonElement> LoginAsync(string password = TestBroker.AdminPassword)
        {
            var r = await PostAsync("/api/auth/login", new { password });
            Assert.Equal(HttpStatusCode.OK, r.Status);
            return r.Body;
        }

        public async ValueTask DisposeAsync()
        {
            http.Dispose();
            await app.StopAsync();
            await app.DisposeAsync();
            try { Directory.Delete(root, true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    /// <param name="login">Log in with the test password when a broker is attached. Pass false to act as an anonymous caller.</param>
    private static async Task<Site> StartAsync(string? adminPipe, string? root = null, bool login = true, bool serverMode = false)
    {
        root ??= Path.Combine(Path.GetTempPath(), "piratebrig-tests", "setup-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        var runner = new RecordingRunner();
        var app = SetupApp.Build(new SetupOptions(root, 0, adminPipe ?? "piratebrig-test-no-such-pipe", serverMode), runner);
        await app.StartAsync();
        var site = new Site(app, new HttpClient { BaseAddress = new Uri(app.Urls.First()) }, root, runner);
        if (adminPipe is not null && login) await site.LoginAsync();
        return site;
    }

    private static object DemoDocument() => new
    {
        schemaVersion = 1,
        trustProfiles = new[] { new { id = "pin-demo", kind = "ssh-host-key", fingerprints = new[] { "SHA256:" + new string('A', 43) } } },
        resources = new[]
        {
            new
            {
                id = "demo-linux-01", displayName = "Demo Linux 01", kind = "linux", enabled = true,
                endpoints = new[] { new { id = "demo-linux-01-ssh", protocol = "ssh", hostname = "demo.example.invalid", approvedAddresses = new[] { "192.0.2.10" }, port = 22, providerId = "fixture", trustProfileId = "pin-demo" } },
                requestedCapabilities = new[] { "system.metrics", "docker.observe", "connectivity" },
            },
        },
    };

    [Fact]
    public async Task It_listens_on_loopback_only_and_refuses_foreign_hosts_origins_and_form_posts()
    {
        await using var b = new TestBroker();
        await using var site = await StartAsync(b.Options.AdminPipeName);
        Assert.StartsWith("http://127.0.0.1:", site.Origin);

        using (var rebinding = new HttpRequestMessage(HttpMethod.Get, "/api/status"))
        {
            rebinding.Headers.Host = "attacker.example.invalid";
            Assert.Equal(HttpStatusCode.BadRequest, (await site.Http.SendAsync(rebinding)).StatusCode);
        }
        using (var crossSite = new HttpRequestMessage(HttpMethod.Post, "/api/principals") { Content = JsonContent.Create(new { id = "x" }) })
        {
            crossSite.Headers.Add("Origin", "https://attacker.example.invalid");
            Assert.Equal(HttpStatusCode.Forbidden, (await site.Http.SendAsync(crossSite)).StatusCode);
        }
        using (var fetchSite = new HttpRequestMessage(HttpMethod.Post, "/api/principals") { Content = JsonContent.Create(new { id = "x" }) })
        {
            fetchSite.Headers.Add("Sec-Fetch-Site", "cross-site");
            Assert.Equal(HttpStatusCode.Forbidden, (await site.Http.SendAsync(fetchSite)).StatusCode);
        }
        using (var form = new HttpRequestMessage(HttpMethod.Post, "/api/principals") { Content = new StringContent("id=x", Encoding.UTF8, "application/x-www-form-urlencoded") })
            Assert.Equal(HttpStatusCode.UnsupportedMediaType, (await site.Http.SendAsync(form)).StatusCode);
        Assert.Empty(b.Runtime.Security.ListPrincipals());

        using var ok = new HttpRequestMessage(HttpMethod.Get, "/api/status");
        ok.Headers.Add("Origin", "https://attacker.example.invalid");
        using var response = await site.Http.SendAsync(ok);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        // No CORS grant: another origin's script cannot read the answer.
        Assert.False(response.Headers.Contains("Access-Control-Allow-Origin"));
        Assert.Contains("default-src 'self'", response.Headers.GetValues("Content-Security-Policy").Single());
        Assert.Equal("no-store", response.Headers.CacheControl!.ToString());
    }

    [Theory]
    [InlineData("/api/admin.status")]
    [InlineData("/api/admin.plan.approve")]
    [InlineData("/api/call")]
    [InlineData("/api/emergency")]
    [InlineData("/api/admin/admin.operation.reconcile")]
    [InlineData("/api/exec")]
    public async Task There_is_no_generic_passthrough_to_the_admin_channel(string path)
    {
        await using var b = new TestBroker();
        await using var site = await StartAsync(b.Options.AdminPipeName);
        Assert.Equal(HttpStatusCode.NotFound, (await site.PostAsync(path, new { method = "admin.plan.approve", planId = "x" })).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await site.PostAsync("/api/principals", new { id = "agent-x", role = "admin" })).Status); // unknown field
    }

    [Fact]
    public async Task The_wizard_path_configures_a_host_and_access_that_an_agent_can_then_use()
    {
        await using var b = new TestBroker();
        await using var site = await StartAsync(b.Options.AdminPipeName);

        var state = (await site.GetAsync("/api/bootstrap/state")).Body;
        Assert.Equal(TestBroker.CurrentSid, state.GetProperty("currentSid").GetString());
        Assert.Equal(["codex"], state.GetProperty("clients").EnumerateArray().Select(c => c.GetString()));

        var status = await site.GetAsync("/api/status");
        Assert.Equal("single-account", status.Body.GetProperty("isolation").GetString());

        var preview = await site.PostAsync("/api/inventory/preview", new { document = DemoDocument() });
        Assert.False(preview.Body.GetProperty("applied").GetBoolean());
        Assert.Empty(b.Runtime.Inventory.ListResources());
        Assert.Equal(HttpStatusCode.OK, (await site.PostAsync("/api/inventory/import", new { document = DemoDocument() })).Status);
        Assert.Equal(HttpStatusCode.OK, (await site.PostAsync("/api/principals", new { id = "agent-web" })).Status);
        Assert.Equal(HttpStatusCode.OK, (await site.PostAsync("/api/policy/grant", new { principalId = "agent-web", role = "observer", resourceSelector = "id:demo-linux-01" })).Status);

        var health = await b.CallAsAsync("agent-web", "health_get", """{"resourceId":"demo-linux-01"}""");
        Assert.True(health.Ok, health.Error?.Code);
        Assert.Contains("demo-linux-01", (await site.GetAsync("/api/inventory")).Body.GetRawText());
        Assert.Contains("health_get", (await site.GetAsync("/api/audit?since=2026-11-25T00:00:00Z")).Body.GetRawText());

        // A bad document comes back with field paths from the broker and changes nothing.
        var bad = await site.PostAsync("/api/inventory/import", new { document = new { schemaVersion = 1, resources = new[] { new { id = "x", displayName = "X", kind = "linux", endpoints = new[] { new { id = "x-ssh", protocol = "ssh", hostname = "x.example.invalid", approvedAddresses = new[] { "127.0.0.1" }, port = 22, providerId = "fixture" } } } } } });
        Assert.Equal(HttpStatusCode.BadRequest, bad.Status);
        Assert.Contains("approvedAddresses", bad.Body.GetRawText());

        Assert.Equal(HttpStatusCode.OK, (await site.PostAsync("/api/principals/agent-web/status", new { status = "disabled" })).Status);
        Assert.Equal(ErrorCodes.Unauthorized, (await b.CallAsAsync("agent-web", "inventory_list")).Error!.Code);
    }

    [Fact]
    public async Task Writing_configuration_uses_the_brokers_own_validation_and_refuses_a_source_checkout()
    {
        await using var site = await StartAsync(null);
        // One account in both roles is only valid in development mode.
        var secure = await site.PostAsync("/api/bootstrap/config", new { localMode = false, fixtureProvider = false });
        Assert.Equal(HttpStatusCode.BadRequest, secure.Status);
        Assert.Contains("both agent and admin", secure.Body.GetRawText());
        Assert.False(File.Exists(Path.Combine(site.Root, "broker", "broker.json")));
        Assert.Equal(HttpStatusCode.BadRequest, (await site.PostAsync("/api/bootstrap/config", new { localMode = true, fixtureProvider = true, agentPipeName = "bad name" })).Status);

        var ok = await site.PostAsync("/api/bootstrap/config", new { localMode = true, fixtureProvider = true, agentPipeName = "piratebrig-web-agent", adminPipeName = "piratebrig-web-admin" });
        Assert.Equal(HttpStatusCode.OK, ok.Status);
        using var written = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(site.Root, "broker", "broker.json")));
        Assert.Equal(TestBroker.CurrentSid, written.RootElement.GetProperty("Broker").GetProperty("AdminIdentities")[0].GetString());
        Assert.Equal("piratebrig-web-agent", LocalSettings.Load(Path.Combine(site.Root, "mcp", "adapter.json"), "x").PipeName);
        Assert.Equal("piratebrig-web-admin", LocalSettings.Load(Path.Combine(site.Root, "cli", "admin.json"), "x").PipeName);
        // Starting a broker that is not installed is refused rather than attempted.
        Assert.Equal(HttpStatusCode.BadRequest, (await site.PostAsync("/api/bootstrap/broker/start", new { })).Status);

        var repo = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        var inside = Path.Combine(repo, "tests", "PirateBrig.IntegrationTests", "bin", "setup-inside-" + Guid.NewGuid().ToString("N"));
        await using var checkout = await StartAsync(null, inside);
        Assert.Equal(HttpStatusCode.BadRequest, (await checkout.PostAsync("/api/bootstrap/config", new { localMode = true, fixtureProvider = true })).Status);
        Assert.False(Directory.Exists(Path.Combine(inside, "broker")));
    }

    [Fact]
    public async Task A_registered_secret_is_never_echoed_logged_or_written_by_the_site()
    {
        const string secret = "web-form-Secret-51c9e7";
        await using var b = new TestBroker().Seed();
        await using var site = await StartAsync(b.Options.AdminPipeName);

        var registered = await site.PostAsync("/api/credentials", new { reference = "cred-web", kind = "password", username = "svc", secret });
        Assert.Equal(HttpStatusCode.OK, registered.Status);
        var list = await site.GetAsync("/api/credentials");
        Assert.Contains("cred-web", list.Body.GetRawText());

        var sinks = registered.Body.GetRawText() + list.Body.GetRawText() + JsonSerializer.Serialize(b.AuditRows()) + string.Join("\n", b.Logs.Lines)
            + (await site.GetAsync("/api/audit?since=2026-11-25T00:00:00Z")).Body.GetRawText();
        Assert.DoesNotContain(secret, sinks);
        foreach (var file in Directory.GetFiles(site.Root, "*", SearchOption.AllDirectories))
            Assert.DoesNotContain(secret, Encoding.Latin1.GetString(File.ReadAllBytes(file)));

        Assert.Equal(HttpStatusCode.BadRequest, (await site.PostAsync("/api/credentials", new { reference = "cred-empty", kind = "password", username = "svc", secret = "" })).Status);
        Assert.Equal(HttpStatusCode.OK, (await site.PostAsync("/api/credentials/cred-web/revoke", new { })).Status);
    }

    [Fact]
    public async Task In_development_mode_a_synthetic_plan_is_approved_only_with_the_digest_of_the_plan_that_was_shown()
    {
        await using var b = Maint.Arrange();
        await using var site = await StartAsync(b.Options.AdminPipeName);
        var planId = await Maint.PlanAsync(b);

        var shown = await site.GetAsync("/api/plans/" + planId);
        var digest = shown.Body.GetProperty("digest").GetString()!;
        Assert.Contains("nativeSubject", shown.Body.GetProperty("canonical").GetString());

        // Nothing is typed, but a decision that names no digest, a short one or another plan's is refused.
        Assert.Equal(HttpStatusCode.BadRequest, (await site.PostAsync($"/api/plans/{planId}/approve", new { digest = "sha256:" + new string('0', 64) })).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await site.PostAsync($"/api/plans/{planId}/approve", new { digest = "" })).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await site.PostAsync($"/api/plans/{planId}/approve", new { })).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await site.PostAsync($"/api/plans/{planId}/approve", new { digest = digest[..19] })).Status);
        Assert.Equal("awaiting_approval", Maint.Module(b).Store.GetPlan(planId)!.State);

        Assert.Equal(HttpStatusCode.OK, (await site.PostAsync($"/api/plans/{planId}/approve", new { digest })).Status);
        var op = Maint.OperationId(await Maint.ExecuteAsync(b, planId));
        Assert.Equal("succeeded", Maint.State(await Maint.WaitAsync(b, op)));
        Assert.Contains(op, (await site.GetAsync("/api/operations")).Body.GetRawText());
        Assert.Equal(1, Maint.Actions(b));
    }

    [Fact]
    public async Task The_site_forwards_a_decision_and_the_broker_decides_who_may_make_it()
    {
        // A separated installation in which this account administers the broker and is also bound to an agent
        // identity. The site passes the approval on; the broker refuses it, because an agent identity never approves.
        await using var b = Maint.Arrange(options: o => { o.SingleAccountMode = false; o.AgentSids = ["S-1-5-21-1-2-3-1001"]; });
        await using var site = await StartAsync(b.Options.AdminPipeName);
        Assert.NotEqual("single-account", (await site.GetAsync("/api/status")).Body.GetProperty("isolation").GetString());

        var planId = await Maint.PlanAsync(b);
        var digest = (await site.GetAsync("/api/plans/" + planId)).Body.GetProperty("digest").GetString()!;
        var approve = await site.PostAsync($"/api/plans/{planId}/approve", new { digest });
        Assert.Equal(HttpStatusCode.Forbidden, approve.Status);
        Assert.Equal(ErrorCodes.PolicyDenied, approve.Body.GetProperty("error").GetProperty("code").GetString());
        Assert.Equal("awaiting_approval", Maint.Module(b).Store.GetPlan(planId)!.State);
        Assert.Equal(0, Maint.Actions(b));

        // Refusing a plan and stopping everything are always available to the administrator.
        Assert.Equal(HttpStatusCode.OK, (await site.PostAsync($"/api/plans/{planId}/reject", new { })).Status);
        Assert.Equal(HttpStatusCode.OK, (await site.PostAsync("/api/emergency-stop", new { engaged = true })).Status);
        Assert.True(Maint.Module(b).Store.EmergencyStopEngaged);
        Assert.Equal(HttpStatusCode.OK, (await site.PostAsync("/api/emergency-stop", new { engaged = false })).Status);
        Assert.False(Maint.Module(b).Store.EmergencyStopEngaged);
    }

    [Fact]
    public async Task An_operation_with_an_unknown_outcome_is_settled_from_the_site_without_resending_anything()
    {
        await using var b = Maint.Arrange();
        await using var site = await StartAsync(b.Options.AdminPipeName);
        b.Runtime.Fixture!.Host(Maint.L).ActionScript.Enqueue("no-effect-unknown");
        var op = Maint.OperationId(await Maint.ExecuteAsync(b, await Maint.ApprovedPlanAsync(b)));
        Assert.Equal("needs_attention", Maint.State(await Maint.WaitAsync(b, op)));
        var actions = Maint.Actions(b);

        Assert.Equal(HttpStatusCode.BadRequest, (await site.PostAsync($"/api/operations/{op}/reconcile", new { outcome = "retry" })).Status);
        Assert.Equal(HttpStatusCode.OK, (await site.PostAsync($"/api/operations/{op}/reconcile", new { outcome = "failed" })).Status);
        Assert.Equal("failed", Maint.Module(b).Store.GetOperation(op)!.State);
        Assert.Equal(actions, Maint.Actions(b));
    }

    [Fact]
    public async Task Connections_are_probed_tested_and_removed_and_client_tokens_are_shown_once()
    {
        var ssh = new FakeSsh();
        await using var b = Maint.Arrange(ssh: _ => ssh);
        await using var site = await StartAsync(b.Options.AdminPipeName);

        // Host identity: the key is fetched for the administrator to compare. Nothing is pinned by asking.
        var probe = await site.PostAsync("/api/connections/probe", new { address = "192.0.2.77", port = 22 });
        Assert.Equal(HttpStatusCode.OK, probe.Status);
        Assert.Equal("SHA256:" + new string('F', 43), probe.Body.GetProperty("fingerprint").GetString());
        Assert.False(probe.Body.GetProperty("pinned").GetBoolean());
        Assert.Equal(HttpStatusCode.BadRequest, (await site.PostAsync("/api/connections/probe", new { address = "evil.example.invalid" })).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await site.PostAsync("/api/connections/probe", new { address = "192.0.2.77", command = "id" })).Status); // unknown field
        Assert.Single(ssh.KeyFetches);

        var test = await site.PostAsync($"/api/connections/{Maint.L}/test", new { });
        Assert.Equal(HttpStatusCode.OK, test.Status);
        Assert.True(test.Body.GetProperty("reachable").GetBoolean());
        Assert.Equal(HttpStatusCode.NotFound, (await site.PostAsync("/api/connections/no-such-host/test", new { })).Status);

        Assert.Equal(HttpStatusCode.OK, (await site.PostAsync("/api/logpolicy", new { resourceId = Maint.L, source = "system", enabled = true })).Status);
        var logs = (await site.GetAsync($"/api/connections/{Maint.L}/logs")).Body.GetProperty("sources");
        Assert.True(logs.GetProperty("system").GetBoolean());
        Assert.False(logs.GetProperty("container").GetBoolean());

        // Removal needs the connection switched off first.
        Assert.Equal(HttpStatusCode.BadRequest, (await site.SendAsync(HttpMethod.Delete, "/api/connections/" + TestBroker.Hidden)).Status);
        Assert.Equal(HttpStatusCode.OK, (await site.PostAsync($"/api/resources/{TestBroker.Hidden}/enabled", new { enabled = false })).Status);
        Assert.Equal(HttpStatusCode.OK, (await site.SendAsync(HttpMethod.Delete, "/api/connections/" + TestBroker.Hidden)).Status);
        Assert.Null(b.Runtime.Inventory.GetResource(TestBroker.Hidden));
        Assert.NotNull(b.Runtime.Inventory.GetResource(Maint.L));

        // A client token is in the response that creates it and never in any later one.
        var created = await site.PostAsync("/api/tokens", new { principalId = "client-laptop", label = "Laptop", expiresInDays = 30 });
        Assert.Equal(HttpStatusCode.OK, created.Status);
        var token = created.Body.GetProperty("token").GetString()!;
        var id = created.Body.GetProperty("id").GetString()!;
        var listed = (await site.GetAsync("/api/tokens")).Body.GetRawText();
        Assert.Contains(id, listed);
        Assert.DoesNotContain(token[17..], listed);
        Assert.DoesNotContain(token[17..], (await site.GetAsync("/api/audit?since=2026-11-25T00:00:00Z")).Body.GetRawText());
        Assert.Equal(HttpStatusCode.BadRequest, (await site.PostAsync("/api/tokens", new { principalId = "Bad Id", label = "x" })).Status);
        Assert.Equal(HttpStatusCode.OK, (await site.PostAsync($"/api/tokens/{id}/revoke", new { })).Status);
        Assert.Null(b.Runtime.Tokens.Verify(token));
    }

    [Fact]
    public async Task On_a_server_the_site_administers_the_broker_but_does_not_manage_the_machine()
    {
        await using var b = new TestBroker().Seed();
        await using var anonymous = await StartAsync(b.Options.AdminPipeName, login: false, serverMode: true);
        // Even before any startup file exists here, first-run setup is not offered on a server.
        Assert.Equal(HttpStatusCode.NotFound, (await anonymous.PostAsync("/api/bootstrap/config", new { localMode = true, fixtureProvider = true })).Status);
        Assert.Equal(HttpStatusCode.NotFound, (await anonymous.PostAsync("/api/bootstrap/broker/start", new { })).Status);
        Assert.False(Directory.Exists(Path.Combine(anonymous.Root, "broker")));
        Assert.Equal("server", (await anonymous.GetAsync("/api/bootstrap/state")).Body.GetProperty("mode").GetString());

        await using var site = await StartAsync(b.Options.AdminPipeName, serverMode: true);
        Assert.Equal(HttpStatusCode.NotFound, (await site.PostAsync("/api/bootstrap/config", new { localMode = true, fixtureProvider = true })).Status);
        Assert.Equal(HttpStatusCode.NotFound, (await site.PostAsync("/api/bootstrap/broker/stop", new { })).Status);
        Assert.Equal(HttpStatusCode.NotFound, (await site.PostAsync("/api/bootstrap/client", new { client = "codex" })).Status);
        Assert.Empty(site.Runner.Calls);
        var state = (await site.GetAsync("/api/bootstrap/state")).Body;
        Assert.Equal("server", state.GetProperty("mode").GetString());
        Assert.Empty(state.GetProperty("clients").EnumerateArray());

        // Administration itself is unchanged.
        Assert.Equal(HttpStatusCode.OK, (await site.GetAsync("/api/status")).Status);
        Assert.Equal(HttpStatusCode.OK, (await site.GetAsync("/api/inventory")).Status);
        Assert.Equal(HttpStatusCode.OK, (await site.PostAsync("/api/tokens", new { principalId = "client-laptop", label = "Laptop" })).Status);
    }
    [Fact]
    public async Task Client_registration_runs_only_the_fixed_command_for_a_known_client()
    {
        await using var b = new TestBroker();
        await using var anonymous = await StartAsync(b.Options.AdminPipeName, login: false);
        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.PostAsync("/api/bootstrap/client", new { client = "codex" })).Status);
        Assert.Empty(anonymous.Runner.Calls);

        await using var site = await StartAsync(b.Options.AdminPipeName);
        Assert.Equal(HttpStatusCode.BadRequest, (await site.PostAsync("/api/bootstrap/client", new { client = "codex", agent = "agent-reg" })).Status); // adapter not installed

        Directory.CreateDirectory(Path.Combine(site.Root, "mcp"));
        var adapter = Path.Combine(site.Root, "mcp", "piratebrig-mcp.exe");
        await File.WriteAllBytesAsync(adapter, []);
        foreach (var hostile in new[] { "codex & calc", "powershell", "../codex", "", "codex mcp remove" })
            Assert.Equal(HttpStatusCode.BadRequest, (await site.PostAsync("/api/bootstrap/client", new { client = hostile, agent = "agent-reg" })).Status);
        // The adapter will not start without an enrolled agent, so the client is only registered for one that exists.
        Assert.Equal(HttpStatusCode.BadRequest, (await site.PostAsync("/api/bootstrap/client", new { client = "codex" })).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await site.PostAsync("/api/bootstrap/client", new { client = "codex", agent = "agent-reg" })).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await site.PostAsync("/api/bootstrap/client", new { client = "codex", agent = "../x" })).Status);
        Assert.Empty(site.Runner.Calls);

        Assert.Equal(HttpStatusCode.OK, (await site.PostAsync("/api/agents", new { name = "agent-reg" })).Status);
        var ok = await site.PostAsync("/api/bootstrap/client", new { client = "codex", agent = "agent-reg" });
        Assert.True(ok.Body.GetProperty("registered").GetBoolean());
        var call = Assert.Single(site.Runner.Calls);
        Assert.Equal("cmd.exe", call.File);
        Assert.Equal(["/d", "/c", "codex", "mcp", "add", "piratebrig", "--", adapter, "--agent", "agent-reg"], call.Args);
    }

    [Fact]
    public async Task When_the_broker_is_not_running_the_site_says_so_without_detail()
    {
        await using var site = await StartAsync(null);
        var state = (await site.GetAsync("/api/auth/state")).Body;
        Assert.False(state.GetProperty("brokerReachable").GetBoolean());
        Assert.False(state.GetProperty("authenticated").GetBoolean());
        var r = await site.PostAsync("/api/auth/login", new { password = TestBroker.AdminPassword });
        Assert.Equal(HttpStatusCode.ServiceUnavailable, r.Status);
        Assert.Equal(ErrorCodes.TargetUnavailable, r.Body.GetProperty("error").GetProperty("code").GetString());
        Assert.Equal(HttpStatusCode.Unauthorized, (await site.GetAsync("/api/status")).Status);
    }

    // ---------------------------------------------------------------- password and sessions (ADR 025)

    private static IEnumerable<(HttpMethod Method, string Path)> Routes(WebApplication app) =>
        ((Microsoft.AspNetCore.Routing.IEndpointRouteBuilder)app).DataSources.SelectMany(d => d.Endpoints).OfType<Microsoft.AspNetCore.Routing.RouteEndpoint>()
            .Where(e => e.RoutePattern.RawText is { } p && p.StartsWith("/api/", StringComparison.Ordinal) && !p.Contains("{*", StringComparison.Ordinal))
            .SelectMany(e => (e.Metadata.GetMetadata<Microsoft.AspNetCore.Routing.HttpMethodMetadata>()?.HttpMethods ?? []).Select(m =>
                (new HttpMethod(m), System.Text.RegularExpressions.Regex.Replace(e.RoutePattern.RawText!, @"\{[^}]+\}", "x"))));

    [Fact]
    public async Task Every_route_except_login_and_first_run_needs_a_session()
    {
        await using var b = new TestBroker().Seed();
        await using var site = await StartAsync(b.Options.AdminPipeName, login: false);
        // A configured installation: first-run setup is over.
        Directory.CreateDirectory(Path.Combine(site.Root, "broker"));
        await File.WriteAllTextAsync(Path.Combine(site.Root, "broker", "broker.json"), "{}");

        var routes = Routes(site.App).ToList();
        Assert.True(routes.Count > 40, $"only {routes.Count} routes found; the route table was not read");
        Assert.Contains(routes, r => r.Path == "/api/plans/x/approve");
        Assert.Contains(routes, r => r.Path == "/api/settings" && r.Method == HttpMethod.Post);
        var principals = b.Runtime.Security.ListPrincipals().Count;
        var rules = b.Runtime.Security.ListRules().Count;

        foreach (var (method, path) in routes)
        {
            var open = SetupApp.OpenRoutes.Contains(method.Method + " " + path);
            var (status, body) = await site.SendAsync(method, path, method == HttpMethod.Get ? null : new { });
            if (!open || path == "/api/bootstrap/config") Assert.True(status == HttpStatusCode.Unauthorized, $"{method} {path} answered {(int)status} without a session");
            else if (path != "/api/auth/login") Assert.NotEqual(HttpStatusCode.Unauthorized, status);
            if (status == HttpStatusCode.OK) Assert.DoesNotContain(TestBroker.CurrentSid, body.GetRawText());
        }
        Assert.Empty(site.Runner.Calls);
        Assert.Equal(principals, b.Runtime.Security.ListPrincipals().Count);
        Assert.Equal(rules, b.Runtime.Security.ListRules().Count);

        // Anonymous callers of a configured installation see only what the login page needs.
        var state = (await site.GetAsync("/api/bootstrap/state")).Body;
        Assert.True(state.GetProperty("configured").GetBoolean());
        Assert.False(state.TryGetProperty("currentSid", out _));
        Assert.False(state.TryGetProperty("root", out _));
        Assert.False(state.TryGetProperty("clients", out _));

        await site.LoginAsync();
        Assert.Equal(TestBroker.CurrentSid, (await site.GetAsync("/api/bootstrap/state")).Body.GetProperty("currentSid").GetString());
        Assert.Equal(HttpStatusCode.OK, (await site.GetAsync("/api/principals")).Status);
    }

    [Fact]
    public async Task Login_sets_a_browser_only_cookie_and_the_broker_token_never_leaves_the_site()
    {
        await using var b = new TestBroker().Seed();
        await using var site = await StartAsync(b.Options.AdminPipeName, login: false);

        Assert.Equal(HttpStatusCode.Unauthorized, (await site.PostAsync("/api/auth/login", new { password = "not-the-right-passphrase-77" })).Status);

        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/auth/login") { Content = JsonContent.Create(new { password = TestBroker.AdminPassword }) };
        request.Headers.Add("X-PirateBrig-Request", "1");
        using var response = await site.Http.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var cookie = Assert.Single(response.Headers.GetValues("Set-Cookie"));
        Assert.Contains("httponly", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("samesite=strict", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("path=/", cookie, StringComparison.OrdinalIgnoreCase);
        var value = cookie.Split(';')[0].Split('=', 2)[1];
        Assert.Equal(64, value.Length);

        // The cookie is the site's own identifier, not the broker's session, and the body carries no token.
        Assert.False(b.Runtime.Auth.Validate(value));
        var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement;
        Assert.False(body.TryGetProperty("session", out _));
        Assert.Equal(["authenticated", "idleTimeoutSeconds", "modifiedGroups", "sealStatus"], body.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));
        Assert.DoesNotContain(TestBroker.AdminPassword, body.GetRawText() + cookie);

        Assert.True((await site.GetAsync("/api/auth/state")).Body.GetProperty("authenticated").GetBoolean());
        Assert.Equal(HttpStatusCode.OK, (await site.GetAsync("/api/status")).Status);

        // A cookie value nobody was given is worth nothing.
        using var forged = new HttpRequestMessage(HttpMethod.Get, "/api/status");
        using var bare = new HttpClient(new HttpClientHandler { UseCookies = false }) { BaseAddress = site.Http.BaseAddress };
        forged.Headers.Add("Cookie", PortalSessions.Cookie + "=" + new string('a', 64));
        Assert.Equal(HttpStatusCode.Unauthorized, (await bare.SendAsync(forged)).StatusCode);
    }

    [Fact]
    public async Task A_state_changing_request_without_the_request_header_is_refused_even_when_logged_in()
    {
        await using var b = new TestBroker().Seed();
        await using var site = await StartAsync(b.Options.AdminPipeName);
        var before = b.Runtime.Security.ListPrincipals().Count;

        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/principals") { Content = JsonContent.Create(new { id = "agent-no-header" }) };
        using var response = await site.Http.SendAsync(request);
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        using var login = new HttpRequestMessage(HttpMethod.Post, "/api/auth/login") { Content = JsonContent.Create(new { password = TestBroker.AdminPassword }) };
        Assert.Equal(HttpStatusCode.Forbidden, (await site.Http.SendAsync(login)).StatusCode);
        Assert.Equal(before, b.Runtime.Security.ListPrincipals().Count);
    }

    [Fact]
    public async Task Sessions_end_on_logout_idle_timeout_and_password_change_and_guessing_is_slowed()
    {
        await using var b = new TestBroker().Seed();
        await using var site = await StartAsync(b.Options.AdminPipeName);
        await using var second = await StartAsync(b.Options.AdminPipeName);

        Assert.Equal(HttpStatusCode.OK, (await site.PostAsync("/api/auth/logout", new { })).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await site.GetAsync("/api/status")).Status);

        await site.LoginAsync();
        b.Clock.Advance(TimeSpan.FromMinutes(16));
        var expired = await site.GetAsync("/api/status");
        Assert.Equal(HttpStatusCode.Unauthorized, expired.Status);
        Assert.Contains("Log in again", expired.Body.GetRawText());
        Assert.False((await site.GetAsync("/api/auth/state")).Body.GetProperty("authenticated").GetBoolean());

        await site.LoginAsync();
        await second.LoginAsync();
        const string replacement = "replacement-passphrase-02";
        var wrong = await site.PostAsync("/api/auth/password", new { currentPassword = "not-the-right-passphrase-77", newPassword = replacement });
        Assert.Equal(HttpStatusCode.BadRequest, wrong.Status);
        Assert.Equal(HttpStatusCode.OK, (await site.GetAsync("/api/status")).Status); // a typing mistake does not log you out
        Assert.Equal(HttpStatusCode.BadRequest, (await site.PostAsync("/api/auth/password", new { currentPassword = TestBroker.AdminPassword, newPassword = "weak" })).Status);
        Assert.Equal(HttpStatusCode.OK, (await site.PostAsync("/api/auth/password", new { currentPassword = TestBroker.AdminPassword, newPassword = replacement })).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await site.GetAsync("/api/status")).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await second.GetAsync("/api/status")).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await site.PostAsync("/api/auth/login", new { password = TestBroker.AdminPassword })).Status);
        await site.LoginAsync(replacement);

        for (var i = 0; i < 5; i++) await second.PostAsync("/api/auth/login", new { password = "not-the-right-passphrase-77" });
        var limited = await second.PostAsync("/api/auth/login", new { password = replacement });
        Assert.Equal(HttpStatusCode.TooManyRequests, limited.Status);
        Assert.True((await second.GetAsync("/api/auth/state")).Body.GetProperty("retryAfterSeconds").GetInt32() > 0);
        // The session that was already open keeps working while guesses are being delayed.
        Assert.Equal(HttpStatusCode.OK, (await site.GetAsync("/api/status")).Status);
    }

    [Fact]
    public async Task First_run_configuration_is_open_until_the_startup_file_exists_and_needs_a_session_afterwards()
    {
        await using var b = new TestBroker();
        await using var site = await StartAsync(b.Options.AdminPipeName, login: false);
        var config = new { localMode = true, fixtureProvider = true, agentPipeName = "piratebrig-web-agent", adminPipeName = "piratebrig-web-admin" };

        Assert.Equal(TestBroker.CurrentSid, (await site.GetAsync("/api/bootstrap/state")).Body.GetProperty("currentSid").GetString());
        Assert.Equal(HttpStatusCode.OK, (await site.PostAsync("/api/bootstrap/config", config)).Status);
        var file = Path.Combine(site.Root, "broker", "broker.json");
        var written = await File.ReadAllTextAsync(file);

        var changed = new { localMode = true, fixtureProvider = false, agentPipeName = "piratebrig-web-agent", adminPipeName = "piratebrig-web-admin" };
        Assert.Equal(HttpStatusCode.Unauthorized, (await site.PostAsync("/api/bootstrap/config", changed)).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await site.PostAsync("/api/bootstrap/broker/stop", new { })).Status);
        Assert.Equal(written, await File.ReadAllTextAsync(file));

        await site.LoginAsync();
        Assert.Equal(HttpStatusCode.OK, (await site.PostAsync("/api/bootstrap/config", changed)).Status);
        Assert.NotEqual(written, await File.ReadAllTextAsync(file));
    }

    [Fact]
    public async Task The_first_password_is_set_through_the_site_and_settings_and_the_tamper_seal_are_managed_there()
    {
        await using var b = new TestBroker(setPassword: false);
        await using var site = await StartAsync(b.Options.AdminPipeName, login: false);

        Assert.False((await site.GetAsync("/api/auth/state")).Body.GetProperty("initialized").GetBoolean());
        Assert.Equal(HttpStatusCode.BadRequest, (await site.PostAsync("/api/auth/initialize", new { password = "short" })).Status);
        Assert.Equal(HttpStatusCode.OK, (await site.PostAsync("/api/auth/initialize", new { password = TestBroker.AdminPassword })).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await site.PostAsync("/api/auth/initialize", new { password = "another-passphrase-03" })).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await site.GetAsync("/api/settings")).Status);
        Assert.Equal("intact", (await site.LoginAsync()).GetProperty("sealStatus").GetString());

        var settings = (await site.GetAsync("/api/settings")).Body;
        Assert.False(settings.GetProperty("restartRequired").GetBoolean());
        Assert.Equal(HttpStatusCode.BadRequest, (await site.PostAsync("/api/settings", new { values = new { maxGlobalReads = 0 } })).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await site.PostAsync("/api/settings", new { values = new { adminSids = 1 } })).Status);
        Assert.Equal(HttpStatusCode.OK, (await site.PostAsync("/api/settings", new { values = new { healthCacheSeconds = 33 } })).Status);
        settings = (await site.GetAsync("/api/settings")).Body;
        Assert.Equal(33, settings.GetProperty("values").GetProperty("healthCacheSeconds").GetInt32());
        Assert.True(settings.GetProperty("restartRequired").GetBoolean());

        // A change made behind the broker's back is reported to the page until the administrator accepts it.
        b.Runtime.Database.Write(db => db.Exec("UPDATE settings SET value='34'"));
        Assert.Equal(HttpStatusCode.OK, (await site.GetAsync("/api/status")).Status);
        var state = (await site.GetAsync("/api/auth/state")).Body;
        Assert.Equal("modified", state.GetProperty("sealStatus").GetString());
        Assert.Equal(["settings"], state.GetProperty("modifiedGroups").EnumerateArray().Select(g => g.GetString()));
        Assert.Equal(HttpStatusCode.OK, (await site.PostAsync("/api/auth/reseal", new { })).Status);
        Assert.Equal("intact", (await site.GetAsync("/api/auth/state")).Body.GetProperty("sealStatus").GetString());

        // The other editing routes reach their typed admin methods.
        Assert.Equal(HttpStatusCode.OK, (await site.PostAsync("/api/inventory/import", new { document = DemoDocument() })).Status);
        Assert.Equal(HttpStatusCode.OK, (await site.PostAsync("/api/principals", new { id = "agent-web" })).Status);
        Assert.Equal(HttpStatusCode.OK, (await site.PostAsync("/api/policy/rules", new { id = "r-web-0000000001", principalId = "agent-web", effect = "allow", action = Permissions.HealthRead, resourceSelector = "id:demo-linux-01" })).Status);
        Assert.Contains("r-web-0000000001", (await site.GetAsync("/api/policy")).Body.GetRawText());
        var rotated = await site.PostAsync("/api/trust/pin-demo/rotate", new { fingerprints = new[] { "SHA256:" + new string('C', 43) }, provenance = "test-rotation" });
        Assert.True(rotated.Status == HttpStatusCode.OK, rotated.Body.GetRawText());
        Assert.Contains(new string('C', 43), (await site.GetAsync("/api/inventory")).Body.GetRawText());
        Assert.Equal(HttpStatusCode.OK, (await site.PostAsync("/api/schedules", new { id = "sch-web", resourceId = "demo-linux-01", intervalMinutes = 60 })).Status);
        Assert.Contains("sch-web", (await site.GetAsync("/api/schedules")).Body.GetRawText());
        Assert.Equal(HttpStatusCode.OK, (await site.SendAsync(HttpMethod.Delete, "/api/schedules/sch-web")).Status);
        Assert.Equal(HttpStatusCode.OK, (await site.GetAsync("/api/reports")).Status);
    }

    [Fact]
    public async Task Google_sign_in_runs_through_two_typed_routes_and_the_redirect_is_the_portals_own_loopback_address()
    {
        await using var g = await FakeGoogle.StartAsync();
        await using var b = new TestBroker(o => o.ApiEndpointsOverride = g.Endpoints());
        await using var site = await StartAsync(b.Options.AdminPipeName);
        var secret = JsonSerializer.Serialize(new { clientId = FakeGoogle.ClientId, clientSecret = FakeGoogle.ClientSecret });
        var created = await site.PostAsync("/api/gateway/connections", new { id = "mail", type = "gmail", name = "Mail", config = new { permissions = new[] { "read" } }, secret });
        Assert.Equal(HttpStatusCode.OK, created.Status);
        Assert.True((await site.GetAsync("/api/connectors")).Body.GetProperty("connectors").EnumerateArray().Single(c => c.GetProperty("type").GetString() == "gmail").GetProperty("oauth").GetBoolean());

        var start = await site.PostAsync("/api/oauth/start", new { id = "mail" });
        Assert.Equal(HttpStatusCode.OK, start.Status);
        var url = start.Body.GetProperty("url").GetString()!;
        var query = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(new Uri(url).Query);
        // The redirect is built by the portal from its own port; a page cannot choose it.
        Assert.Equal($"http://127.0.0.1:{new Uri(site.Origin).Port}/oauth/callback", query["redirect_uri"].ToString());
        Assert.DoesNotContain(FakeGoogle.ClientSecret, url);
        Assert.Equal(HttpStatusCode.BadRequest, (await site.PostAsync("/api/oauth/start", new { id = "mail", redirectUri = "https://evil.test/cb" })).Status);   // an unknown field is refused
        Assert.Equal(HttpStatusCode.NotFound, (await site.PostAsync("/api/oauth/start", new { id = "nothing" })).Status);

        g.ExpectedChallenge = query["code_challenge"].ToString();
        var done = await site.PostAsync("/api/oauth/complete", new { state = query["state"].ToString(), code = FakeGoogle.AuthCode });
        Assert.Equal(HttpStatusCode.OK, done.Status);
        Assert.True(done.Body.GetProperty("authorized").GetBoolean());
        Assert.DoesNotContain(FakeGoogle.RefreshToken, done.Body.GetRawText());
        Assert.NotEqual(HttpStatusCode.OK, (await site.PostAsync("/api/oauth/complete", new { state = query["state"].ToString(), code = FakeGoogle.AuthCode })).Status);   // once only
        var test = await site.PostAsync("/api/gateway/connections/mail/test", new { });
        Assert.Contains("\"authorized\":true", test.Body.GetRawText());
        Assert.DoesNotContain(FakeGoogle.RefreshToken, test.Body.GetRawText());
    }

    [Fact]
    public async Task The_portal_makes_an_ssh_key_and_shows_the_setup_for_it_without_the_private_half()
    {
        await using var b = new TestBroker();
        await using var site = await StartAsync(b.Options.AdminPipeName);
        var config = new
        {
            address = "192.0.2.60", port = 22, username = "brig", fingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", authentication = "key", mode = "strict", resources = "allow",
        };
        var created = await site.PostAsync("/api/gateway/connections", new { id = "host", type = "ssh", name = "Host", config, generateKey = true });
        Assert.Equal(HttpStatusCode.OK, created.Status);
        var fingerprint = created.Body.GetProperty("publicKey").GetProperty("fingerprint").GetString();
        Assert.StartsWith("SHA256:", fingerprint);

        var setup = await site.GetAsync("/api/gateway/connections/host/ssh-setup");
        Assert.Equal(HttpStatusCode.OK, setup.Status);
        Assert.Equal(fingerprint, setup.Body.GetProperty("publicKey").GetProperty("fingerprint").GetString());
        Assert.Contains("HARD RULES", setup.Body.GetProperty("instructions").GetString());
        Assert.DoesNotContain("PRIVATE KEY", setup.Body.GetRawText());
        Assert.DoesNotContain("PRIVATE KEY", (await site.GetAsync("/api/gateway/connections/host")).Body.GetRawText());
        Assert.Equal(HttpStatusCode.NotFound, (await site.GetAsync("/api/gateway/connections/nobody/ssh-setup")).Status);

        // A pasted secret and a made one together are refused, and the key stays as it was.
        var both = await site.PostAsync("/api/gateway/connections/host", new { secret = "synthetic", generateKey = true });
        Assert.Equal(HttpStatusCode.BadRequest, both.Status);
        Assert.Equal(fingerprint, (await site.GetAsync("/api/gateway/connections/host/ssh-setup")).Body.GetProperty("publicKey").GetProperty("fingerprint").GetString());
    }

    [Fact]
    public async Task Connections_grants_approvals_and_agent_enrolment_work_through_typed_portal_routes()
    {
        await using var b = new TestBroker();
        await using var site = await StartAsync(b.Options.AdminPipeName);

        var kinds = (await site.GetAsync("/api/connectors")).Body.GetProperty("connectors").EnumerateArray().Select(c => c.GetProperty("type").GetString()).ToArray();
        Assert.Contains("ssh", kinds);
        Assert.Contains("demo", kinds);

        // Enrolment locally: the token goes to a file beside the adapter and is not sent to the page.
        var enrolled = await site.PostAsync("/api/agents", new { name = "agent-portal" });
        Assert.Equal(HttpStatusCode.OK, enrolled.Status);
        Assert.False(enrolled.Body.TryGetProperty("token", out _)); // saved to the file; not sent to the page
        var tokenFile = enrolled.Body.GetProperty("tokenFile").GetString()!;
        var token = (await File.ReadAllTextAsync(tokenFile)).Trim();
        Assert.StartsWith("pbt_", token);
        Assert.Contains("--agent agent-portal", enrolled.Body.GetProperty("command").GetString());
        Assert.Equal(HttpStatusCode.BadRequest, (await site.PostAsync("/api/agents", new { name = "../evil" })).Status);
        Assert.False(File.Exists(Path.Combine(site.Root, "evil.token")));

        // A connection, switched on, with the agent granted ask on write.
        var created = await site.PostAsync("/api/gateway/connections", new { id = "store", type = "demo", name = "Store", config = new { allowedKeys = new[] { "alpha" }, blockedKeys = new[] { "secret" } } });
        Assert.Equal(HttpStatusCode.OK, created.Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await site.PostAsync("/api/gateway/connections", new { id = "bad", type = "demo", name = "Bad", config = new { allowedKeys = new[] { "Bad Key" } } })).Status);
        Assert.Equal(HttpStatusCode.OK, (await site.PostAsync("/api/gateway/connections/store/enabled", new { enabled = true })).Status);
        Assert.Equal(HttpStatusCode.OK, (await site.PostAsync("/api/grants", new { principalId = "agent-portal", connectionId = "store", operation = "*", mode = "allow", hours = 2 })).Status);
        Assert.Contains("active", (await site.GetAsync("/api/grants?connectionId=store")).Body.GetRawText());

        var tester = await site.PostAsync("/api/gateway/connections/store/check", new { operation = "write", arguments = new { key = "secret", value = "x" } });
        Assert.Equal("blocked", tester.Body.GetProperty("verdict").GetString());

        // The agent, enrolled by token, asks to delete (destructive): the approval must name the digest of the request that was shown.
        await using (var agent = await b.AgentRawAsync())
        {
            agent.ClientToken = token;
            var asked = await TestBroker.CallAsync(agent, "demo_delete", """{"connection":"store","key":"beta"}""");
            var id = asked.Result!.Value.GetProperty("data").GetProperty("requestId").GetString()!;
            var shown = await site.GetAsync("/api/approvals/" + id);
            Assert.True(shown.Body.GetProperty("digestRequired").GetBoolean());
            var digest = shown.Body.GetProperty("approval").GetProperty("digest").GetString()!;
            Assert.Equal(HttpStatusCode.BadRequest, (await site.PostAsync($"/api/approvals/{id}/decide", new { approve = true, scope = "once", digest = "sha256:" + new string('0', 64) })).Status);
            Assert.Equal(HttpStatusCode.BadRequest, (await site.PostAsync($"/api/approvals/{id}/decide", new { approve = true, scope = "once" })).Status);
            Assert.Equal(HttpStatusCode.OK, (await site.PostAsync($"/api/approvals/{id}/decide", new { approve = true, scope = "once", digest })).Status);
            var ran = await TestBroker.CallAsync(agent, "approval_wait", $$"""{"requestId":"{{id}}","timeoutSeconds":5}""");
            Assert.Equal("done", ran.Result!.Value.GetProperty("data").GetProperty("status").GetString());
        }

        // Revoking the grant and deleting the connection (off first).
        var grants = (await site.GetAsync("/api/grants?connectionId=store")).Body.GetProperty("grants").EnumerateArray().Select(g => g.GetProperty("id").GetString()!).ToArray();
        foreach (var g in grants) Assert.Equal(HttpStatusCode.OK, (await site.PostAsync($"/api/grants/{g}/revoke", new { })).Status);
        // A revoked permission can be deleted so it is not listed any more, even with the ended ones shown.
        var deleted = await site.SendAsync(HttpMethod.Delete, "/api/grants/" + grants[0]);
        Assert.Equal(HttpStatusCode.OK, deleted.Status);
        Assert.True(deleted.Body.GetProperty("deleted").GetBoolean());
        Assert.DoesNotContain(grants[0], (await site.GetAsync("/api/grants?connectionId=store")).Body.GetRawText());
        Assert.Equal(HttpStatusCode.BadRequest, (await site.SendAsync(HttpMethod.Delete, "/api/gateway/connections/store")).Status);
        Assert.Equal(HttpStatusCode.OK, (await site.PostAsync("/api/gateway/connections/store/enabled", new { enabled = false })).Status);
        Assert.Equal(HttpStatusCode.OK, (await site.SendAsync(HttpMethod.Delete, "/api/gateway/connections/store")).Status);
    }

    [Fact]
    public async Task On_a_server_enrolling_an_agent_shows_the_token_once_and_writes_no_file()
    {
        await using var b = new TestBroker();
        await using var site = await StartAsync(b.Options.AdminPipeName, serverMode: true);
        var enrolled = await site.PostAsync("/api/agents", new { name = "remote-agent" });
        Assert.Equal(HttpStatusCode.OK, enrolled.Status);
        Assert.StartsWith("pbt_", enrolled.Body.GetProperty("token").GetString());
        Assert.False(enrolled.Body.TryGetProperty("tokenFile", out _));
        Assert.False(Directory.Exists(Path.Combine(site.Root, "mcp", "agents")));
    }
}
