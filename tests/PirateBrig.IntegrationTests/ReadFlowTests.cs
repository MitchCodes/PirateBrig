using System.Text.Json;
using PirateBrig.Broker;
using PirateBrig.Broker.Persistence;
using PirateBrig.Core;
using PirateBrig.Tests;
using Microsoft.Data.Sqlite;

namespace PirateBrig.IntegrationTests;

public class ReadFlowTests
{
    private const string L = TestBroker.Linux;

    [Fact]
    public async Task Discovery_lists_only_the_twelve_mvp_tools_for_an_observer_with_logs()
    {
        await using var b = new TestBroker().Seed(grantLogs: true);
        b.Runtime.EnabledPhase = 2;
        await using var client = await b.AgentAsync();
        var r = await client.SendAsync(IpcMethods.ToolsList, new { }, CancellationToken.None);
        Assert.True(r.Ok);
        var names = r.Result!.Value.GetProperty("tools").EnumerateArray().Select(t => t.GetProperty("name").GetString()).Order().ToArray();
        Assert.Equal(12, names.Length);
        Assert.Contains("logs_get", names);
        Assert.DoesNotContain("plan_execute", names);
    }

    [Fact]
    public async Task Discovery_hides_tools_the_principal_has_no_grant_for()
    {
        await using var b = new TestBroker().Seed();
        await using var client = await b.AgentAsync();
        var r = await client.SendAsync(IpcMethods.ToolsList, new { }, CancellationToken.None);
        Assert.DoesNotContain("logs_get", r.Result!.Value.GetProperty("tools").EnumerateArray().Select(t => t.GetProperty("name").GetString()));
    }

    [Fact]
    public async Task Inventory_resource_health_and_metrics_flow()
    {
        await using var b = new TestBroker().Seed();

        var inv = await b.DataAsync("inventory_list");
        var resources = inv.GetProperty("resources").EnumerateArray().ToList();
        Assert.Single(resources);
        Assert.Equal(L, resources[0].GetProperty("id").GetString());
        // The summary carries no endpoint, address or credential binding.
        var raw = inv.GetRawText();
        Assert.DoesNotContain("192.0.2", raw);
        Assert.DoesNotContain("example.invalid", raw);
        Assert.DoesNotContain("pin-linux", raw);

        var res = await b.DataAsync("resource_get", $$"""{"resourceId":"{{L}}","sections":["summary","capabilities","dependencies"]}""");
        Assert.True(res.GetProperty("capabilities").EnumerateArray().All(c => c.GetProperty("available").GetBoolean()));
        Assert.Empty(res.GetProperty("dependencies").EnumerateArray()); // the only dependency points at a hidden resource

        var health = await b.DataAsync("health_get", $$"""{"resourceId":"{{L}}"}""");
        Assert.Equal("healthy", health.GetProperty("health").GetProperty("status").GetString());
        Assert.Equal(4, health.GetProperty("components").GetArrayLength());

        var metrics = await b.DataAsync("metrics_get", $$"""{"resourceId":"{{L}}","metrics":["cpu_percent","disk_used_bytes","uptime_seconds"]}""");
        var list = metrics.GetProperty("metrics").EnumerateArray().ToList();
        Assert.Equal(12.5, list.First(m => m.GetProperty("name").GetString() == "cpu_percent").GetProperty("value").GetDouble());
        var disk = list.First(m => m.GetProperty("name").GetString() == "disk_used_bytes");
        Assert.StartsWith("m_", disk.GetProperty("mountId").GetString());
        Assert.DoesNotContain("\"/\"", metrics.GetRawText()); // mount path is never returned
    }

    [Fact]
    public async Task Hidden_dependency_produces_a_scope_warning_not_a_reference()
    {
        await using var b = new TestBroker().Seed();
        var r = await b.CallAsync("resource_get", $$"""{"resourceId":"{{L}}","sections":["dependencies"]}""");
        Assert.True(r.Ok);
        Assert.Contains(r.Result!.Value.GetProperty("warnings").EnumerateArray(), w => w.GetProperty("code").GetString() == "scope_limited");
        Assert.DoesNotContain(TestBroker.Hidden, r.Result.Value.GetRawText());
    }

    [Fact]
    public async Task Workloads_and_services_flow_uses_broker_issued_ids()
    {
        await using var b = new TestBroker().Seed();
        var list = await b.DataAsync("workloads_list", $$"""{"resourceId":"{{L}}"}""");
        var workloads = list.GetProperty("workloads").EnumerateArray().ToList();
        Assert.Equal(2, workloads.Count);
        var web = workloads.First(w => w.GetProperty("name").GetString() == "web");
        var id = web.GetProperty("id").GetString()!;
        Assert.StartsWith("w_", id);
        Assert.DoesNotContain(new string('1', 64), list.GetRawText()); // native container id is not exposed

        var detail = await b.DataAsync("workload_get", $$"""{"resourceId":"{{L}}","workloadId":"{{id}}"}""");
        Assert.Equal("running", detail.GetProperty("workload").GetProperty("state").GetString());
        Assert.Equal(8080, detail.GetProperty("ports")[0].GetProperty("port").GetInt32());
        foreach (var forbidden in new[] { "env", "mounts", "labels", "command", "args" })
            Assert.False(detail.TryGetProperty(forbidden, out _));

        var stats = await b.DataAsync("metrics_get", $$"""{"resourceId":"{{L}}","workloadId":"{{id}}","metrics":["cpu_percent","uptime_seconds"]}""");
        var uptime = stats.GetProperty("metrics").EnumerateArray().First(m => m.GetProperty("name").GetString() == "uptime_seconds");
        Assert.Equal("unsupported", uptime.GetProperty("status").GetString());
        Assert.Equal(JsonValueKind.Null, uptime.GetProperty("value").ValueKind); // never a fabricated zero

        var services = await b.DataAsync("services_list", $$"""{"resourceId":"{{L}}"}""");
        Assert.Equal(2, services.GetProperty("services").GetArrayLength());
        var svc = await b.DataAsync("service_get", $$"""{"resourceId":"{{L}}","serviceId":"s_web"}""");
        Assert.Equal("running", svc.GetProperty("service").GetProperty("state").GetString());
        Assert.DoesNotContain("nginx.service", svc.GetRawText()); // the unit name stays inside the broker
    }

    [Fact]
    public async Task Logs_are_off_until_a_source_policy_is_accepted_then_bounded_and_labelled_untrusted()
    {
        await using var b = new TestBroker().Seed();
        b.Grant([Permissions.LogsRead], "id:" + L);
        var args = $$"""{"resourceId":"{{L}}","source":"system","since":"2026-11-25T00:00:00Z"}""";
        Assert.Equal(ErrorCodes.CapabilityUnavailable, (await b.CallAsync("logs_get", args)).Error!.Code);

        b.Runtime.LogPolicy.Set(L, "system", true);
        var r = await b.CallAsync("logs_get", args);
        Assert.True(r.Ok);
        Assert.Equal(2, r.Result!.Value.GetProperty("data").GetProperty("events").GetArrayLength());
        Assert.Contains(r.Result.Value.GetProperty("warnings").EnumerateArray(), w => w.GetProperty("code").GetString() == "untrusted_content");
    }

    [Theory]
    [InlineData("""{"resourceId":"lab-linux-01","source":"system","since":"2026-11-20T00:00:00Z"}""")]                     // more than 24 hours
    [InlineData("""{"resourceId":"lab-linux-01","source":"system","since":"2026-11-25T11:00:00Z","until":"2026-11-25T10:00:00Z"}""")]
    [InlineData("""{"resourceId":"lab-linux-01","source":"container","since":"2026-11-25T00:00:00Z"}""")]                  // subject required
    [InlineData("""{"resourceId":"lab-linux-01","source":"system","subjectId":"s_web","since":"2026-11-25T00:00:00Z"}""")] // subject not allowed
    [InlineData("""{"resourceId":"lab-linux-01","source":"system","since":"2026-11-25T00:00:00Z","follow":true}""")]
    [InlineData("""{"resourceId":"lab-linux-01","source":"system","since":"2026-11-25T00:00:00Z","limit":201}""")]
    [InlineData("""{"resourceId":"lab-linux-01","source":"file","since":"2026-11-25T00:00:00Z"}""")]
    public async Task Log_queries_outside_the_contract_are_rejected(string args)
    {
        await using var b = new TestBroker().Seed(grantLogs: true);
        Assert.Equal(ErrorCodes.InvalidArgument, (await b.CallAsync("logs_get", args)).Error!.Code);
    }

    [Fact]
    public async Task Log_pagination_walks_a_fixed_window()
    {
        await using var b = new TestBroker().Seed(grantLogs: true);
        var host = b.Runtime.Fixture!.Host(L);
        host.SystemLogs.Clear();
        for (var i = 0; i < 7; i++) host.SystemLogs.Add(new RawLogEvent(b.Clock.GetUtcNow().AddMinutes(-30 + i), "info", $"event {i}"));

        var seen = new List<string>();
        string? cursor = null;
        do
        {
            var args = $$"""{"resourceId":"{{L}}","source":"system","since":"2026-11-25T00:00:00Z","limit":3{{(cursor is null ? "" : $",\"cursor\":\"{cursor}\"")}}}""";
            var r = await b.CallAsync("logs_get", args);
            Assert.True(r.Ok, r.Error?.Code);
            seen.AddRange(r.Result!.Value.GetProperty("data").GetProperty("events").EnumerateArray().Select(e => e.GetProperty("message").GetString()!));
            cursor = r.Result.Value.TryGetProperty("nextCursor", out var c) ? c.GetString() : null;
        } while (cursor is not null);
        Assert.Equal(Enumerable.Range(0, 7).Select(i => $"event {i}"), seen);
    }

    [Fact]
    public async Task Oversized_log_output_is_capped_and_reported_as_dropped()
    {
        await using var b = new TestBroker().Seed(grantLogs: true);
        var host = b.Runtime.Fixture!.Host(L);
        host.SystemLogs.Clear();
        for (var i = 0; i < 100; i++) host.SystemLogs.Add(new RawLogEvent(b.Clock.GetUtcNow().AddMinutes(-30), "info", new string('x', 5000)));
        var r = await b.CallAsync("logs_get", $$"""{"resourceId":"{{L}}","source":"system","since":"2026-11-25T00:00:00Z","limit":200}""");
        Assert.True(r.Ok);
        var data = r.Result!.Value.GetProperty("data");
        Assert.True(data.GetProperty("droppedCount").GetInt32() > 0);
        Assert.All(data.GetProperty("events").EnumerateArray(), e => Assert.True(e.GetProperty("message").GetString()!.Length <= Limits.LogMessageChars));
        Assert.True(System.Text.Encoding.UTF8.GetByteCount(r.Result.Value.GetRawText()) <= Limits.ResultBytes);
        Assert.True(r.Result.Value.GetProperty("truncated").GetBoolean());
    }

    [Fact]
    public async Task Inventory_pagination_and_cursor_binding()
    {
        await using var b = new TestBroker().Seed();
        var many = Enumerable.Range(0, 30).Select(i => new ImportResource($"extra-{i:00}", $"Extra {i}", "linux", true, Tags: ["bulk"])).ToList();
        b.Runtime.Inventory.Import(new InventoryDocument(1, many), "test", null, false, new HashSet<string>(), b.Runtime.Providers.Keys.ToHashSet());
        b.Grant([Permissions.InventoryRead], "tag:bulk");

        var ids = new List<string>();
        string? cursor = null; string? firstCursor = null;
        do
        {
            var r = await b.CallAsync("inventory_list", cursor is null ? """{"limit":10}""" : $$"""{"limit":10,"cursor":"{{cursor}}"}""");
            Assert.True(r.Ok, r.Error?.Code);
            ids.AddRange(r.Result!.Value.GetProperty("data").GetProperty("resources").EnumerateArray().Select(x => x.GetProperty("id").GetString()!));
            cursor = r.Result.Value.TryGetProperty("nextCursor", out var c) ? c.GetString() : null;
            firstCursor ??= cursor;
        } while (cursor is not null);
        Assert.Equal(31, ids.Count);
        Assert.Equal(ids.Count, ids.Distinct().Count());
        Assert.DoesNotContain(TestBroker.Hidden, ids);

        // A cursor is bound to its filters and to its tool.
        Assert.Equal(ErrorCodes.InvalidCursor, (await b.CallAsync("inventory_list", $$"""{"limit":5,"cursor":"{{firstCursor}}"}""")).Error!.Code);
        Assert.Equal(ErrorCodes.InvalidCursor, (await b.CallAsync("inventory_list", $$"""{"limit":10,"kind":"linux","cursor":"{{firstCursor}}"}""")).Error!.Code);
        Assert.Equal(ErrorCodes.InvalidCursor, (await b.CallAsync("workloads_list", $$"""{"resourceId":"{{L}}","limit":10,"cursor":"{{firstCursor}}"}""")).Error!.Code);

        // An inventory change invalidates outstanding cursors rather than silently shifting pages.
        b.Runtime.Inventory.SetEnabled("extra-00", false);
        Assert.Equal(ErrorCodes.InvalidCursor, (await b.CallAsync("inventory_list", $$"""{"limit":10,"cursor":"{{firstCursor}}"}""")).Error!.Code);
    }

    [Fact]
    public async Task Health_is_cached_briefly_and_marked_as_cached()
    {
        await using var b = new TestBroker().Seed();
        var host = b.Runtime.Fixture!.Host(L);
        var args = $$"""{"resourceId":"{{L}}","components":["system"]}""";
        var first = await b.DataAsync("health_get", args);
        Assert.False(first.GetProperty("health").GetProperty("cached").GetBoolean());
        var calls = host.ObservationCalls;
        b.Clock.Advance(TimeSpan.FromSeconds(10));
        var second = await b.DataAsync("health_get", args);
        Assert.True(second.GetProperty("health").GetProperty("cached").GetBoolean());
        Assert.True(second.GetProperty("health").GetProperty("ageSeconds").GetDouble() >= 10);
        Assert.Equal(calls, host.ObservationCalls);
        b.Clock.Advance(TimeSpan.FromSeconds(31));
        await b.DataAsync("health_get", args);
        Assert.True(host.ObservationCalls > calls);
    }

    [Fact]
    public async Task An_unreachable_host_reads_as_unknown_never_healthy_and_is_not_cached()
    {
        await using var b = new TestBroker().Seed();
        var host = b.Runtime.Fixture!.Host(L);
        host.Reachable = false;
        var r = await b.CallAsync("health_get", $$"""{"resourceId":"{{L}}","components":["system","storage"]}""");
        Assert.True(r.Ok);
        Assert.Equal("unknown", r.Result!.Value.GetProperty("data").GetProperty("health").GetProperty("status").GetString());
        Assert.Contains(r.Result.Value.GetProperty("warnings").EnumerateArray(), w => w.GetProperty("code").GetString() == "check_failed");

        host.Reachable = true;
        var again = await b.DataAsync("health_get", $$"""{"resourceId":"{{L}}","components":["system","storage"]}""");
        Assert.Equal("healthy", again.GetProperty("health").GetProperty("status").GetString());
    }

    [Fact]
    public async Task Unhealthy_signals_are_reported()
    {
        await using var b = new TestBroker().Seed();
        var host = b.Runtime.Fixture!.Host(L);
        host.Disks.Clear();
        host.Disks.Add(new DiskUsage("/", 97, 100));
        host.Containers.Values.First().Health = "unhealthy";
        var h = await b.DataAsync("health_get", $$"""{"resourceId":"{{L}}","components":["storage","workloads"]}""");
        Assert.Equal("unhealthy", h.GetProperty("health").GetProperty("status").GetString());
    }

    [Fact]
    public async Task Requesting_an_unsupported_component_fails_instead_of_reporting_health()
    {
        await using var b = new TestBroker().Seed();
        Assert.Equal(ErrorCodes.CapabilityUnavailable, (await b.CallAsync("health_get", $$"""{"resourceId":"{{L}}","components":["backup"]}""")).Error!.Code);
    }

    [Fact]
    public async Task A_disabled_resource_stays_listed_but_refuses_observations()
    {
        await using var b = new TestBroker().Seed();
        b.Runtime.Inventory.SetEnabled(L, false);
        var inv = await b.DataAsync("inventory_list");
        Assert.Equal("disabled", inv.GetProperty("resources")[0].GetProperty("status").GetString());
        Assert.Equal(ErrorCodes.CapabilityUnavailable, (await b.CallAsync("metrics_get", $$"""{"resourceId":"{{L}}","metrics":["cpu_percent"]}""")).Error!.Code);
        Assert.Equal(0, b.Runtime.Fixture!.Host(L).ObservationCalls);
    }

    [Fact]
    public async Task Slow_provider_times_out_within_the_deadline_and_reports_timeout()
    {
        await using var b = new TestBroker(o => o.ObservationDeadlineSeconds = 1).Seed();
        b.Runtime.Fixture!.Host(L).Delay = TimeSpan.FromSeconds(10);
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var r = await b.CallAsync("metrics_get", $$"""{"resourceId":"{{L}}","metrics":["cpu_percent"]}""");
        Assert.Equal(ErrorCodes.Timeout, r.Error!.Code);
        Assert.True(r.Error.Retryable);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task One_slow_resource_does_not_starve_another()
    {
        await using var b = new TestBroker(o => { o.ObservationDeadlineSeconds = 4; o.MaxReadsPerResource = 1; }).Seed();
        b.Grant(PirateBrig.Broker.Admin.RoleBundles.Observer, "id:" + TestBroker.Hidden);
        b.Runtime.Fixture!.Host(L).Delay = TimeSpan.FromSeconds(3);
        var slow = Enumerable.Range(0, 3).Select(_ => b.CallAsync("metrics_get", $$"""{"resourceId":"{{L}}","metrics":["cpu_percent"]}""")).ToList();
        await Task.Delay(200);
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var fast = await b.CallAsync("metrics_get", $$"""{"resourceId":"{{TestBroker.Hidden}}","metrics":["cpu_percent"]}""");
        Assert.True(fast.Ok, fast.Error?.Code);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(2));
        await Task.WhenAll(slow);
    }

    [Fact]
    public async Task Closing_the_client_connection_cancels_an_in_flight_read()
    {
        await using var b = new TestBroker(o => o.ObservationDeadlineSeconds = 30).Seed();
        b.Runtime.Fixture!.Host(L).Delay = TimeSpan.FromSeconds(20);
        var client = await b.AgentAsync();
        using var cts = new CancellationTokenSource();
        var pending = TestBroker.CallAsync(client, "metrics_get", $$"""{"resourceId":"{{L}}","metrics":["cpu_percent"]}""", cts.Token);
        await Task.Delay(300);
        await cts.CancelAsync();
        await client.DisposeAsync();
        await Assert.ThrowsAnyAsync<Exception>(() => pending);

        // The queue drains: the broker did not keep the cancelled read running for the full provider delay.
        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (b.Runtime.Observations.Queued > 0 && DateTime.UtcNow < deadline) await Task.Delay(50);
        Assert.Equal(0, b.Runtime.Observations.Queued);
    }

    [Fact]
    public async Task Connectivity_checks_are_rate_limited_per_resource()
    {
        await using var b = new TestBroker().Seed();
        var args = $$"""{"resourceId":"{{L}}","protocol":"ssh"}""";
        var first = await b.DataAsync("connectivity_check", args);
        Assert.True(first.GetProperty("reachable").GetBoolean());
        Assert.Equal("verified", first.GetProperty("trustStatus").GetString());
        Assert.False(first.TryGetProperty("authenticated", out _));
        Assert.Equal(ErrorCodes.RateLimited, (await b.CallAsync("connectivity_check", args)).Error!.Code);
        b.Clock.Advance(TimeSpan.FromSeconds(11));
        Assert.True((await b.CallAsync("connectivity_check", args)).Ok);
        // A protocol with no registered endpoint is unavailable; nothing is probed.
        Assert.Equal(ErrorCodes.CapabilityUnavailable, (await b.CallAsync("connectivity_check", $$"""{"resourceId":"{{L}}","protocol":"https"}""")).Error!.Code);
    }

    [Fact]
    public async Task Audit_list_returns_the_callers_activity_and_context_tool_serves_generated_and_reviewed_documents()
    {
        await using var b = new TestBroker().Seed();
        await b.DataAsync("health_get", $$"""{"resourceId":"{{L}}"}""");
        await b.CallAsync("resource_get", $$"""{"resourceId":"{{TestBroker.Hidden}}"}""");
        var audit = await b.DataAsync("audit_list", $$"""{"resourceId":"{{L}}","since":"2026-11-25T00:00:00Z"}""");
        var events = audit.GetProperty("events").EnumerateArray().ToList();
        Assert.Contains(events, e => e.GetProperty("toolName").GetString() == "health_get" && e.GetProperty("outcome").GetString() == "success");
        Assert.DoesNotContain(TestBroker.Hidden, audit.GetRawText());

        b.Runtime.Context.Put("rb-restart", "runbooks", "Restart web", "admin", "Restart nginx after config changes.", [L]);
        b.Runtime.Context.Put("rb-hidden", "runbooks", "Vault recovery", "admin", "Recovery steps.", [TestBroker.Hidden]);
        var ctx = await b.DataAsync("context_get", """{"kind":"runbooks"}""");
        var docs = ctx.GetProperty("documents").EnumerateArray().ToList();
        Assert.Single(docs);
        Assert.Equal("rb-restart", docs[0].GetProperty("id").GetString());

        var summary = await b.DataAsync("context_get", """{"kind":"inventory-summary"}""");
        Assert.Contains(L, summary.GetRawText());
        Assert.DoesNotContain(TestBroker.Hidden, summary.GetRawText());
    }
}

public class PersistenceTests
{
    [Fact]
    public async Task Restart_preserves_inventory_principals_policy_and_a_resolvable_credential()
    {
        await using var b = new TestBroker().Seed();
        b.Runtime.Credentials.Register("cred-observe", "password", "observer", "synthetic-Passw0rd-Value"u8.ToArray(), null);
        var doc = new InventoryDocument(1,
        [
            new ImportResource("bound-1", "Bound", "linux", true, Endpoints: [new ImportEndpoint("bound-1-ssh", "ssh", "bound.example.invalid", ["192.0.2.30"], 22, "fixture", "pin-linux-01")],
                CredentialBindings: [new ImportBinding("bound-1-ssh", "observe", "cred-observe")]),
        ]);
        b.Runtime.Inventory.Import(doc, "test", null, false, b.Runtime.Credentials.References(), b.Runtime.Providers.Keys.ToHashSet());
        var revision = b.Runtime.Inventory.Revision;

        await b.RestartAsync();

        Assert.Equal(revision, b.Runtime.Inventory.Revision);
        Assert.NotNull(b.Runtime.Security.FindByIdentity(TestBroker.CurrentSid));
        Assert.True((await b.CallAsync("inventory_list")).Ok);
        // Real DPAPI round trip under the current identity, with no secret supplied at restart.
        using var lease = b.Runtime.Credentials.Resolve("bound-1-ssh", "observe");
        Assert.Equal("synthetic-Passw0rd-Value", System.Text.Encoding.UTF8.GetString(lease.Material));
        Assert.Equal("observer", lease.Username);
    }

    [Fact]
    public async Task Credential_resolution_is_bound_to_endpoint_and_purpose_with_no_fallback()
    {
        await using var b = new TestBroker().Seed();
        b.Runtime.Credentials.Register("cred-operate", "password", "operator", "operate-Secret-0001"u8.ToArray(), null);
        var doc = new InventoryDocument(1,
        [
            new ImportResource("bound-2", "Bound", "linux", true, Endpoints: [new ImportEndpoint("bound-2-ssh", "ssh", "bound.example.invalid", ["192.0.2.31"], 22, "fixture", "pin-linux-01")],
                CredentialBindings: [new ImportBinding("bound-2-ssh", "operate", "cred-operate")]),
        ]);
        b.Runtime.Inventory.Import(doc, "test", null, false, b.Runtime.Credentials.References(), b.Runtime.Providers.Keys.ToHashSet());

        // Only an operate credential exists. An observe request must not silently borrow it.
        Assert.Equal(ErrorCodes.CredentialUnavailable, Assert.Throws<ToolException>(() => b.Runtime.Credentials.Resolve("bound-2-ssh", "observe")).Code);
        Assert.Equal(ErrorCodes.CredentialUnavailable, Assert.Throws<ToolException>(() => b.Runtime.Credentials.Resolve("lab-linux-01-ssh", "operate")).Code);
        using (b.Runtime.Credentials.Resolve("bound-2-ssh", "operate")) { }
    }

    [Fact]
    public async Task Revoked_expired_and_damaged_credentials_fail_closed()
    {
        await using var b = new TestBroker().Seed();
        void Bind(string res, string cred) => b.Runtime.Inventory.Import(new InventoryDocument(1,
        [
            new ImportResource(res, "Bound", "linux", true, Endpoints: [new ImportEndpoint(res + "-ssh", "ssh", "bound.example.invalid", ["192.0.2.32"], 22, "fixture", "pin-linux-01")],
                CredentialBindings: [new ImportBinding(res + "-ssh", "observe", cred)]),
        ]), "test", null, false, b.Runtime.Credentials.References(), b.Runtime.Providers.Keys.ToHashSet());

        b.Runtime.Credentials.Register("cred-r", "token", "svc", "revoke-me-000001"u8.ToArray(), null);
        Bind("res-r", "cred-r");
        b.Runtime.Credentials.Revoke("cred-r");
        Assert.Equal(ErrorCodes.CredentialUnavailable, Assert.Throws<ToolException>(() => b.Runtime.Credentials.Resolve("res-r-ssh", "observe")).Code);
        Assert.Empty(Directory.GetFiles(Path.Combine(b.DataDirectory, "credentials"), "cred-r.*"));

        b.Runtime.Credentials.Register("cred-x", "token", "svc", "expire-me-000001"u8.ToArray(), b.Clock.GetUtcNow().AddMinutes(5));
        Bind("res-x", "cred-x");
        using (b.Runtime.Credentials.Resolve("res-x-ssh", "observe")) { }
        b.Clock.Advance(TimeSpan.FromMinutes(6));
        Assert.Equal(ErrorCodes.CredentialExpired, Assert.Throws<ToolException>(() => b.Runtime.Credentials.Resolve("res-x-ssh", "observe")).Code);

        b.Runtime.Credentials.Register("cred-d", "token", "svc", "damage-me-000001"u8.ToArray(), null);
        Bind("res-d", "cred-d");
        var blob = Directory.GetFiles(Path.Combine(b.DataDirectory, "credentials"), "cred-d.*").Single();
        File.WriteAllBytes(blob, [1, 2, 3, 4]);
        var e = Assert.Throws<ToolException>(() => b.Runtime.Credentials.Resolve("res-d-ssh", "observe"));
        Assert.Equal(ErrorCodes.CredentialUnavailable, e.Code);
    }

    [Fact]
    public async Task Rotation_replaces_material_and_removes_the_previous_blob()
    {
        await using var b = new TestBroker().Seed();
        b.Runtime.Credentials.Register("cred-rot", "password", "svc", "first-Password-01"u8.ToArray(), null);
        b.Runtime.Inventory.Import(new InventoryDocument(1,
        [
            new ImportResource("res-rot", "Bound", "linux", true, Endpoints: [new ImportEndpoint("res-rot-ssh", "ssh", "bound.example.invalid", ["192.0.2.33"], 22, "fixture", "pin-linux-01")],
                CredentialBindings: [new ImportBinding("res-rot-ssh", "observe", "cred-rot")]),
        ]), "test", null, false, b.Runtime.Credentials.References(), b.Runtime.Providers.Keys.ToHashSet());
        var g1 = b.Runtime.Credentials.GenerationFor("res-rot-ssh", "observe");
        b.Runtime.Credentials.Register("cred-rot", "password", "svc", "second-Password-02"u8.ToArray(), null);
        Assert.True(b.Runtime.Credentials.GenerationFor("res-rot-ssh", "observe") > g1);
        using var lease = b.Runtime.Credentials.Resolve("res-rot-ssh", "observe");
        Assert.Equal("second-Password-02", System.Text.Encoding.UTF8.GetString(lease.Material));
        Assert.Single(Directory.GetFiles(Path.Combine(b.DataDirectory, "credentials"), "cred-rot.*"));
    }

    [Fact]
    public async Task Stored_secret_is_not_readable_in_the_database_or_blob()
    {
        await using var b = new TestBroker().Seed();
        const string secret = "PLAINTEXT-CANARY-9f8e7d6c";
        b.Runtime.Credentials.Register("cred-plain", "password", "svc", System.Text.Encoding.UTF8.GetBytes(secret), null);
        b.Runtime.Database.BackupTo(Path.Combine(b.DataDirectory, "copy.db"));
        SqliteConnection.ClearAllPools();
        foreach (var file in Directory.GetFiles(b.DataDirectory, "*", SearchOption.AllDirectories).Where(f => !f.EndsWith("state.db", StringComparison.Ordinal) && !f.Contains("state.db-")))
            Assert.DoesNotContain(secret, System.Text.Encoding.Latin1.GetString(File.ReadAllBytes(file)));
    }

    [Fact]
    public async Task Invalid_import_is_rejected_without_partial_changes()
    {
        await using var b = new TestBroker().Seed();
        var before = b.Runtime.Inventory.Revision;
        var doc = new InventoryDocument(1,
        [
            new ImportResource("good-1", "Good", "linux"),
            new ImportResource("bad-1", "Bad", "linux", Endpoints: [new ImportEndpoint("bad-1-ssh", "ssh", "host.example.invalid", ["127.0.0.1"], 22, "fixture", "pin-linux-01")]),
        ]);
        var e = Assert.Throws<InventoryImportException>(() => b.Runtime.Inventory.Import(doc, "test", null, false, new HashSet<string>(), b.Runtime.Providers.Keys.ToHashSet()));
        Assert.Contains(e.Errors, x => x.Contains("approvedAddresses"));
        Assert.Equal(before, b.Runtime.Inventory.Revision);
        Assert.Null(b.Runtime.Inventory.GetResource("good-1"));
    }

    [Fact]
    public async Task Import_supports_dry_run_revision_checks_and_never_overwrites_trust_pins()
    {
        await using var b = new TestBroker().Seed();
        var rev = b.Runtime.Inventory.Revision;
        var add = new InventoryDocument(1, [new ImportResource("new-1", "New", "linux")]);
        var providers = b.Runtime.Providers.Keys.ToHashSet();

        var dry = b.Runtime.Inventory.Import(add, "test", null, true, new HashSet<string>(), providers);
        Assert.False(dry.Applied);
        Assert.Equal(["new-1"], dry.Added);
        Assert.Null(b.Runtime.Inventory.GetResource("new-1"));

        Assert.Throws<InventoryImportException>(() => b.Runtime.Inventory.Import(add, "test", rev - 1, false, new HashSet<string>(), providers));
        var applied = b.Runtime.Inventory.Import(add, "test", rev, false, new HashSet<string>(), providers);
        Assert.True(applied.Applied);
        Assert.Equal(rev + 1, applied.ToRevision);

        var again = b.Runtime.Inventory.Import(add, "test", null, false, new HashSet<string>(), providers);
        Assert.False(again.Applied);
        Assert.Equal(["new-1"], again.Unchanged);

        var repin = new InventoryDocument(1, [], [new ImportTrustProfile("pin-linux-01", "ssh-host-key", ["SHA256:" + new string('B', 43)])]);
        Assert.Throws<InventoryImportException>(() => b.Runtime.Inventory.Import(repin, "test", null, false, new HashSet<string>(), providers));
        Assert.Equal("SHA256:" + new string('A', 43), b.Runtime.Inventory.GetTrust("pin-linux-01")!.Fingerprints[0]);
    }

    [Fact]
    public async Task Exports_contain_no_secret_and_the_agent_profile_omits_endpoints()
    {
        await using var b = new TestBroker().Seed();
        b.Runtime.Credentials.Register("cred-e", "password", "svc", "export-Canary-12345"u8.ToArray(), null);
        var full = JsonSerializer.Serialize(b.Runtime.Inventory.Export(false), StrictJson.Output);
        var agent = JsonSerializer.Serialize(b.Runtime.Inventory.Export(true), StrictJson.Output);
        Assert.DoesNotContain("export-Canary-12345", full);
        Assert.Contains("192.0.2.10", full);
        Assert.DoesNotContain("192.0.2.10", agent);
        Assert.DoesNotContain("example.invalid", agent);
        Assert.DoesNotContain("pin-linux-01", agent);
    }

    [Fact]
    public async Task Audit_rows_cannot_be_updated_or_deleted_but_a_retention_purge_removes_old_rows()
    {
        await using var b = new TestBroker().Seed();
        await b.CallAsync("inventory_list");
        Assert.NotEmpty(b.AuditRows());
        Assert.Throws<SqliteException>(() => b.Runtime.Database.Write(db => db.Exec("UPDATE audit SET outcome='success'")));
        Assert.Throws<SqliteException>(() => b.Runtime.Database.Write(db => db.Exec("DELETE FROM audit")));
        var count = b.AuditRows().Count;

        b.Clock.Advance(TimeSpan.FromDays(100));
        await b.CallAsync("inventory_list");
        var purged = b.Runtime.Audit.Purge(b.Clock.GetUtcNow().AddDays(-90));
        Assert.Equal(count, purged);
        Assert.Single(b.AuditRows());
        Assert.Throws<SqliteException>(() => b.Runtime.Database.Write(db => db.Exec("DELETE FROM audit")));
    }

    [Fact]
    public async Task Online_backup_is_consistent_and_restorable()
    {
        await using var b = new TestBroker().Seed();
        await b.CallAsync("inventory_list");
        var copy = Path.Combine(b.DataDirectory, "restore", "state.db");
        Directory.CreateDirectory(Path.GetDirectoryName(copy)!);
        b.Runtime.Database.BackupTo(copy);

        await using var restored = new TestBroker(dataDirectory: Path.GetDirectoryName(copy));
        Assert.Equal("ok", restored.Runtime.Database.IntegrityCheck());
        Assert.Equal(b.Runtime.Inventory.Revision, restored.Runtime.Inventory.Revision);
        Assert.Equal(2, restored.Runtime.Inventory.ListResources().Count);
        Assert.NotEmpty(restored.AuditRows());
        SqliteConnection.ClearAllPools();
    }

    [Fact]
    public void A_database_from_a_newer_broker_is_refused()
    {
        var dir = Path.Combine(Path.GetTempPath(), "piratebrig-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            using (var db = new Database(Path.Combine(dir, "state.db")))
                db.Write(d => d.Exec("INSERT INTO schema_version(version, applied_at) VALUES (9999, 'x')"));
            var options = new BrokerOptions { DataDirectory = dir, AgentSids = [TestBroker.CurrentSid], AdminSids = [TestBroker.CurrentSid], SingleAccountMode = true };
            Assert.Throws<InvalidOperationException>(() => new BrokerRuntime(options));
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            try { Directory.Delete(dir, true); } catch (IOException) { }
        }
    }

    [Theory]
    [InlineData("relative/path", "a", "b")]
    [InlineData("C:\\data", "same", "same")]
    [InlineData("C:\\data", "bad name", "b")]
    public void Invalid_configuration_prevents_startup(string dir, string agentPipe, string adminPipe)
    {
        var options = new BrokerOptions { DataDirectory = dir, AgentPipeName = agentPipe, AdminPipeName = adminPipe, AgentSids = [TestBroker.CurrentSid], AdminSids = [TestBroker.CurrentSid], SingleAccountMode = true };
        Assert.NotEmpty(options.Validate());
        Assert.Throws<InvalidOperationException>(() => new BrokerRuntime(options));
    }
}
