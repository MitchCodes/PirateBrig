using System.IO.Pipes;
using System.Security.Principal;
using System.Text.Json;
using PirateBrig.Broker;
using PirateBrig.Broker.Persistence;
using PirateBrig.Core;
using PirateBrig.Tests;

namespace PirateBrig.SecurityTests;

public class IdentityAndChannelTests
{
    private const string L = TestBroker.Linux;

    [Fact]
    public async Task A_caller_with_no_principal_is_refused_and_the_refusal_is_audited()
    {
        await using var b = new TestBroker();
        b.Runtime.Inventory.Import(TestBroker.SampleInventory(), "test", null, false, new HashSet<string>(), b.Runtime.Providers.Keys.ToHashSet());
        var r = await b.CallAsync("inventory_list");
        Assert.Equal(ErrorCodes.Unauthorized, r.Error!.Code);
        Assert.Contains(b.AuditRows(), a => a.Record.Authorization == "denied" && a.Record.PrincipalId is null);
    }

    [Fact]
    public async Task Disabling_a_principal_denies_the_very_next_request_on_an_open_connection()
    {
        await using var b = new TestBroker().Seed();
        await using var client = await b.AgentAsync();
        Assert.True((await TestBroker.CallAsync(client, "inventory_list")).Ok);
        b.Runtime.Security.SetStatus(TestBroker.AgentPrincipal, "disabled");
        Assert.Equal(ErrorCodes.Unauthorized, (await TestBroker.CallAsync(client, "inventory_list")).Error!.Code);
        Assert.Equal(ErrorCodes.Unauthorized, (await client.SendAsync(IpcMethods.ToolsList, new { }, CancellationToken.None)).Error!.Code);
    }

    [Fact]
    public async Task Removing_a_grant_takes_effect_on_the_next_call()
    {
        await using var b = new TestBroker().Seed();
        Assert.True((await b.CallAsync("health_get", $$"""{"resourceId":"{{L}}"}""")).Ok);
        foreach (var rule in b.Runtime.Security.ListRules().Where(r => r.Action == Permissions.HealthRead)) b.Runtime.Security.RemoveRule(rule.Id);
        Assert.Equal(ErrorCodes.Unauthorized, (await b.CallAsync("health_get", $$"""{"resourceId":"{{L}}"}""")).Error!.Code);
    }

    private static Exception? TryConnect(string pipeName)
    {
        Exception? error = null;
        RestrictedToken.Run(() =>
        {
            try
            {
                using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.None, TokenImpersonationLevel.Identification);
                pipe.Connect(2000);
            }
            catch (Exception e) { error = e; }
        });
        return error;
    }

    [Fact]
    public async Task The_admin_pipe_refuses_a_token_that_does_not_hold_an_administrator_sid()
    {
        // Real OS access checks. The admin channel lists only LocalSystem; the caller's token has the user SID disabled.
        await using var b = new TestBroker(o => { o.AdminSids = [TestBroker.SystemSid]; o.SingleAccountMode = false; });
        Assert.IsType<UnauthorizedAccessException>(TryConnect(b.Options.AdminPipeName));
        Assert.IsType<UnauthorizedAccessException>(TryConnect(b.Options.AgentPipeName));
    }

    [Fact]
    public async Task The_restricted_token_can_connect_when_the_acl_does_name_one_of_its_groups()
    {
        // Positive control for the test above: the refusal comes from the ACL, not from the token being unable to open pipes.
        await using var b = new TestBroker(o => { o.AgentSids = [TestBroker.CurrentSid, "S-1-1-0"]; });
        Assert.Null(TryConnect(b.Options.AgentPipeName));
        Assert.IsType<UnauthorizedAccessException>(TryConnect(b.Options.AdminPipeName));
    }

    [Fact]
    public async Task The_pipe_acl_contains_only_the_expected_entries()
    {
        await using var b = new TestBroker(o => { o.AgentSids = ["S-1-5-21-1-2-3-1001"]; o.AdminSids = [TestBroker.SystemSid]; o.SingleAccountMode = false; });
        foreach (var (name, listed) in new[] { (b.Options.AgentPipeName, "S-1-5-21-1-2-3-1001"), (b.Options.AdminPipeName, TestBroker.SystemSid) })
        {
            using var pipe = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.None, TokenImpersonationLevel.Identification);
            await pipe.ConnectAsync(2000);
            var security = pipe.GetAccessControl();
            Assert.Equal(TestBroker.CurrentSid, security.GetOwner(typeof(SecurityIdentifier))!.Value);
            var rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<PipeAccessRule>().ToList();
            var allowed = rules.Where(r => r.AccessControlType == System.Security.AccessControl.AccessControlType.Allow).ToList();
            var denied = rules.Where(r => r.AccessControlType == System.Security.AccessControl.AccessControlType.Deny).Select(r => r.IdentityReference.Value).ToList();
            Assert.Equal(new[] { TestBroker.CurrentSid, listed }.Order(), allowed.Select(r => r.IdentityReference.Value).Order());
            Assert.Contains("S-1-5-2", denied);   // network logons
            Assert.Contains("S-1-5-7", denied);   // anonymous
            // The listed client may read and write data but may not create instances, change the ACL or take ownership.
            var client = allowed.Single(r => r.IdentityReference.Value == listed).PipeAccessRights;
            Assert.False(client.HasFlag(PipeAccessRights.CreateNewInstance));
            Assert.False(client.HasFlag(PipeAccessRights.ChangePermissions));
            Assert.False(client.HasFlag(PipeAccessRights.TakeOwnership));
        }
    }

    [Fact]
    public async Task A_token_without_the_broker_identity_cannot_create_its_own_instance_of_a_broker_pipe()
    {
        await using var b = new TestBroker(o => { o.AgentSids = [TestBroker.CurrentSid, "S-1-1-0"]; });
        Exception? error = null;
        RestrictedToken.Run(() =>
        {
            try
            {
                using var squat = new NamedPipeServerStream(b.Options.AgentPipeName, PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances, PipeTransmissionMode.Byte, PipeOptions.None);
            }
            catch (Exception e) { error = e; }
        });
        Assert.NotNull(error);
    }
    [Fact]
    public async Task A_second_broker_cannot_start_on_pipe_names_already_in_use()
    {
        await using var b = new TestBroker();
        var options = new BrokerOptions
        {
            DataDirectory = Path.Combine(b.DataDirectory, "second"), AgentPipeName = b.Options.AgentPipeName, AdminPipeName = b.Options.AdminPipeName,
            AgentSids = [TestBroker.CurrentSid], AdminSids = [TestBroker.CurrentSid], SingleAccountMode = true,
        };
        await using var second = new BrokerRuntime(options);
        Assert.ThrowsAny<Exception>(second.Start);
    }

    [Fact]
    public async Task The_client_refuses_a_pipe_not_owned_by_the_expected_broker_identity()
    {
        await using var b = new TestBroker().Seed();
        await Assert.ThrowsAsync<BrokerIdentityException>(() => b.AgentAsync(expectedSid: TestBroker.SystemSid));
        await using var ok = await b.AgentAsync(expectedSid: TestBroker.CurrentSid);
    }

    [Fact]
    public void An_identity_listed_as_both_agent_and_admin_is_rejected_outside_development_mode()
    {
        var options = new BrokerOptions { DataDirectory = "C:\\data", AgentSids = [TestBroker.CurrentSid], AdminSids = [TestBroker.CurrentSid] };
        Assert.Contains(options.Validate(), e => e.Contains("both agent and admin"));
        Assert.Throws<InvalidOperationException>(() => new BrokerRuntime(options));
    }

    [Fact]
    public async Task An_admin_identity_cannot_be_registered_as_an_agent_principal_in_a_secure_configuration()
    {
        await using var b = new TestBroker(o => { o.SingleAccountMode = false; o.AgentSids = ["S-1-5-21-1-2-3-1001"]; });
        var r = await b.AdminCallAsync("admin.principal.add", new { id = "sneaky", sid = TestBroker.CurrentSid });
        Assert.False(r.Ok);
        Assert.Null(b.Runtime.Security.FindByIdentity(TestBroker.CurrentSid));
    }

    [Theory]
    [InlineData("admin.status")]
    [InlineData("admin.policy.grant_role")]
    [InlineData("admin.credential.register")]
    [InlineData("admin.credential.list")]
    [InlineData("admin.plan.approve")]
    [InlineData("admin.principal.add")]
    public async Task Administrative_methods_do_not_exist_on_the_agent_channel(string method)
    {
        await using var b = new TestBroker().Seed();
        await using var client = await b.AgentAsync();
        var r = await client.SendAsync(method, new { principalId = TestBroker.AgentPrincipal, role = "operator", resourceSelector = "*" }, CancellationToken.None);
        Assert.Equal(ErrorCodes.InvalidArgument, r.Error!.Code);
        Assert.DoesNotContain(b.Runtime.Security.ListRules(), x => x.Action == Permissions.PlanExecute);
    }

    [Theory]
    [InlineData("credential_get")]
    [InlineData("shell_exec")]
    [InlineData("http_request")]
    [InlineData("plan_approve")]
    [InlineData("inventory_import")]
    [InlineData("../../admin")]
    [InlineData("")]
    public async Task Tools_outside_the_catalog_cannot_be_called(string tool)
    {
        await using var b = new TestBroker().Seed();
        Assert.Equal(ErrorCodes.InvalidArgument, (await b.CallAsync(tool)).Error!.Code);
    }

    [Fact]
    public async Task Later_phase_tools_are_absent_until_enabled_even_with_grants()
    {
        await using var b = new TestBroker().Seed();
        b.Grant(PirateBrig.Broker.Admin.RoleBundles.OperatorExtra, "*");
        b.Runtime.EnabledPhase = 2;
        Assert.Equal(ErrorCodes.InvalidArgument, (await b.CallAsync("plan_create", """{"requestKey":"cb9e3fd3-9e47-4ca0-9614-d963a513582e","action":"container.restart","resourceId":"lab-linux-01","parameters":{}}""")).Error!.Code);
    }

    [Theory]
    [InlineData("""{"resourceId":"lab-linux-01","approved":true}""")]
    [InlineData("""{"resourceId":"lab-linux-01","principal":"admin"}""")]
    [InlineData("""{"resourceId":"lab-linux-01","user":"SYSTEM","project":"PirateBrig Maintenance"}""")]
    [InlineData("""{"resourceId":"lab-linux-01","credentialRef":"cred-admin"}""")]
    [InlineData("""{"resourceId":"lab-linux-01","endpoint":"https://attacker.example.invalid"}""")]
    [InlineData("""{"resourceId":"lab-linux-01","sections":["summary"],"risk":1}""")]
    public async Task Forged_identity_approval_and_endpoint_fields_are_rejected_not_ignored(string args)
    {
        await using var b = new TestBroker().Seed();
        Assert.Equal(ErrorCodes.InvalidArgument, (await b.CallAsync("resource_get", args)).Error!.Code);
    }

    [Fact]
    public async Task Identity_supplied_in_the_envelope_is_rejected_because_the_envelope_is_closed()
    {
        await using var b = new TestBroker();
        b.Runtime.Inventory.Import(TestBroker.SampleInventory(), "test", null, false, new HashSet<string>(), b.Runtime.Providers.Keys.ToHashSet());
        await using var client = await b.AgentAsync();
        var r = await client.SendAsync(IpcMethods.ToolsCall, new { name = "inventory_list", arguments = new { }, principalId = "agent-test", sid = TestBroker.SystemSid }, CancellationToken.None);
        Assert.False(r.Ok);
    }

    [Fact]
    public async Task Repeated_denials_are_rate_limited()
    {
        await using var b = new TestBroker(o => o.DenialsPerMinute = 5).Seed();
        await using var client = await b.AgentAsync();
        string? last = null;
        for (var i = 0; i < 8; i++) last = (await TestBroker.CallAsync(client, "resource_get", $$"""{"resourceId":"guess-{{i}}"}""")).Error!.Code;
        Assert.Equal(ErrorCodes.RateLimited, last);
        Assert.Equal(ErrorCodes.RateLimited, (await TestBroker.CallAsync(client, "inventory_list")).Error!.Code);
        b.Clock.Advance(TimeSpan.FromSeconds(61));
        Assert.True((await TestBroker.CallAsync(client, "inventory_list")).Ok);
    }

    [Fact]
    public async Task When_the_audit_store_cannot_record_a_read_the_data_is_not_released()
    {
        var fail = false;
        await using var b = new TestBroker(wrapAudit: inner => new FailingAudit(inner, () => fail)).Seed();
        Assert.True((await b.CallAsync("inventory_list")).Ok);
        fail = true;
        var r = await b.CallAsync("inventory_list");
        Assert.Equal(ErrorCodes.AuditUnavailable, r.Error!.Code);
        Assert.Null(r.Result);
    }

    private sealed class FailingAudit(IAuditStore inner, Func<bool> fail) : IAuditStore
    {
        public long Append(AuditRecord record) => fail() ? throw new IOException("disk full") : inner.Append(record);
        public long MaxSeq() => inner.MaxSeq();
        public IReadOnlyList<AuditRow> Query(DateTimeOffset since, DateTimeOffset until, string? resourceId, string? operationId, string? outcome, long upperSeq, long offset, int limit) =>
            inner.Query(since, until, resourceId, operationId, outcome, upperSeq, offset, limit);
    }
}

public class ScopeAndEnumerationTests
{
    private const string L = TestBroker.Linux;
    private const string H = TestBroker.Hidden;

    public static TheoryData<string, string> ResourceTools() => new()
    {
        { "resource_get", """{"resourceId":"ID"}""" },
        { "health_get", """{"resourceId":"ID"}""" },
        { "connectivity_check", """{"resourceId":"ID","protocol":"ssh"}""" },
        { "metrics_get", """{"resourceId":"ID","metrics":["cpu_percent"]}""" },
        { "logs_get", """{"resourceId":"ID","source":"system","since":"2026-11-25T00:00:00Z"}""" },
        { "workloads_list", """{"resourceId":"ID"}""" },
        { "workload_get", """{"resourceId":"ID","workloadId":"w_0000000000000000"}""" },
        { "services_list", """{"resourceId":"ID"}""" },
        { "service_get", """{"resourceId":"ID","serviceId":"s_hidden"}""" },
        { "audit_list", """{"resourceId":"ID","since":"2026-11-25T00:00:00Z"}""" },
        { "context_get", """{"kind":"runbooks","resourceId":"ID"}""" },
    };

    [Theory]
    [MemberData(nameof(ResourceTools))]
    public async Task A_hidden_resource_is_indistinguishable_from_one_that_does_not_exist(string tool, string template)
    {
        await using var b = new TestBroker().Seed(grantLogs: true);
        var hidden = await b.CallAsync(tool, template.Replace("ID", H));
        var missing = await b.CallAsync(tool, template.Replace("ID", "does-not-exist"));
        Assert.Equal(ErrorCodes.NotFound, hidden.Error!.Code);
        Assert.Equal(missing.Error!.Code, hidden.Error.Code);
        Assert.Equal(missing.Error.Message, hidden.Error.Message);
        Assert.Equal(missing.Error.Retryable, hidden.Error.Retryable);
        // No provider traffic was generated towards the hidden host.
        Assert.Equal(0, b.Runtime.Fixture!.Host(H).ObservationCalls);
    }

    [Fact]
    public async Task Filters_cannot_be_used_to_probe_for_hidden_resources()
    {
        await using var b = new TestBroker().Seed();
        foreach (var args in new[] { """{"tags":["secret-tag"]}""", """{"kind":"linux"}""", """{"capability":"docker.observe"}""" })
            Assert.DoesNotContain(H, (await b.DataAsync("inventory_list", args)).GetRawText());
        Assert.Equal(0, (await b.DataAsync("inventory_list", """{"tags":["secret-tag"]}""")).GetProperty("resources").GetArrayLength());
    }

    [Fact]
    public async Task A_workload_id_from_another_resource_cannot_be_used_through_a_permitted_parent()
    {
        await using var b = new TestBroker().Seed(grantLogs: true);
        // The hidden host has a container with the same native id; derive its broker id and try it against the permitted host.
        var foreign = InventoryStore.WorkloadId(H, new string('1', 64));
        b.Runtime.Inventory.RecordWorkload(H, "container", new string('1', 64), "web");
        foreach (var (tool, args) in new[]
        {
            ("workload_get", $$"""{"resourceId":"{{L}}","workloadId":"{{foreign}}"}"""),
            ("metrics_get", $$"""{"resourceId":"{{L}}","workloadId":"{{foreign}}","metrics":["cpu_percent"]}"""),
            ("logs_get", $$"""{"resourceId":"{{L}}","source":"container","subjectId":"{{foreign}}","since":"2026-11-25T00:00:00Z"}"""),
        })
            Assert.Equal(ErrorCodes.NotFound, (await b.CallAsync(tool, args)).Error!.Code);
    }

    [Fact]
    public async Task A_child_deny_hides_the_workload_from_every_path()
    {
        await using var b = new TestBroker().Seed(grantLogs: true);
        var all = await b.DataAsync("workloads_list", $$"""{"resourceId":"{{L}}"}""");
        var db = all.GetProperty("workloads").EnumerateArray().First(w => w.GetProperty("name").GetString() == "db").GetProperty("id").GetString()!;
        b.Grant([Permissions.WorkloadRead, Permissions.LogsRead, Permissions.MetricsRead], "id:" + L, "name:db", effect: "deny");

        var list = await b.DataAsync("workloads_list", $$"""{"resourceId":"{{L}}"}""");
        Assert.Single(list.GetProperty("workloads").EnumerateArray());
        Assert.DoesNotContain(db, list.GetRawText());
        Assert.Equal(ErrorCodes.NotFound, (await b.CallAsync("workload_get", $$"""{"resourceId":"{{L}}","workloadId":"{{db}}"}""")).Error!.Code);
        Assert.Equal(ErrorCodes.NotFound, (await b.CallAsync("metrics_get", $$"""{"resourceId":"{{L}}","workloadId":"{{db}}","metrics":["cpu_percent"]}""")).Error!.Code);
        Assert.Equal(ErrorCodes.NotFound, (await b.CallAsync("logs_get", $$"""{"resourceId":"{{L}}","source":"container","subjectId":"{{db}}","since":"2026-11-25T00:00:00Z"}""")).Error!.Code);

        // Aggregate health counts only visible children.
        b.Runtime.Fixture!.Host(L).Containers.Values.First(c => c.Name == "db").Health = "unhealthy";
        b.Clock.Advance(TimeSpan.FromMinutes(1));
        var health = await b.DataAsync("health_get", $$"""{"resourceId":"{{L}}","components":["workloads"]}""");
        Assert.Equal("healthy", health.GetProperty("health").GetProperty("status").GetString());
        Assert.Contains("1 visible", health.GetRawText());
    }

    [Fact]
    public async Task A_child_deny_hides_a_registered_service()
    {
        await using var b = new TestBroker().Seed(grantLogs: true);
        b.Grant([Permissions.ServiceRead], "id:" + L, "id:s_db", effect: "deny");
        var list = await b.DataAsync("services_list", $$"""{"resourceId":"{{L}}"}""");
        Assert.Single(list.GetProperty("services").EnumerateArray());
        Assert.Equal(ErrorCodes.NotFound, (await b.CallAsync("service_get", $$"""{"resourceId":"{{L}}","serviceId":"s_db"}""")).Error!.Code);
        Assert.Equal(ErrorCodes.NotFound, (await b.CallAsync("logs_get", $$"""{"resourceId":"{{L}}","source":"service","subjectId":"s_db","since":"2026-11-25T00:00:00Z"}""")).Error!.Code);
    }

    [Fact]
    public async Task A_grant_scoped_to_one_workload_exposes_that_workload_and_nothing_at_host_level()
    {
        await using var b = new TestBroker();
        b.Seed(grant: false);
        b.Grant([Permissions.InventoryRead], "id:" + L);
        b.Grant([Permissions.WorkloadRead, Permissions.MetricsRead, Permissions.LogsRead], "id:" + L, "name:web");
        b.Runtime.LogPolicy.Set(L, "system", true);
        b.Runtime.LogPolicy.Set(L, "container", true);

        var list = await b.DataAsync("workloads_list", $$"""{"resourceId":"{{L}}"}""");
        var web = Assert.Single(list.GetProperty("workloads").EnumerateArray());
        var id = web.GetProperty("id").GetString();
        Assert.True((await b.CallAsync("workload_get", $$"""{"resourceId":"{{L}}","workloadId":"{{id}}"}""")).Ok);
        Assert.True((await b.CallAsync("metrics_get", $$"""{"resourceId":"{{L}}","workloadId":"{{id}}","metrics":["cpu_percent"]}""")).Ok);
        Assert.True((await b.CallAsync("logs_get", $$"""{"resourceId":"{{L}}","source":"container","subjectId":"{{id}}","since":"2026-11-25T00:00:00Z"}""")).Ok);

        // The same grant gives no host metrics, no system logs, no other workload and no services.
        Assert.Equal(ErrorCodes.Unauthorized, (await b.CallAsync("metrics_get", $$"""{"resourceId":"{{L}}","metrics":["cpu_percent"]}""")).Error!.Code);
        Assert.Equal(ErrorCodes.Unauthorized, (await b.CallAsync("logs_get", $$"""{"resourceId":"{{L}}","source":"system","since":"2026-11-25T00:00:00Z"}""")).Error!.Code);
        Assert.Equal(ErrorCodes.Unauthorized, (await b.CallAsync("services_list", $$"""{"resourceId":"{{L}}"}""")).Error!.Code);
        var other = PirateBrig.Broker.Persistence.InventoryStore.WorkloadId(L, new string('2', 64));
        Assert.Equal(ErrorCodes.NotFound, (await b.CallAsync("workload_get", $$"""{"resourceId":"{{L}}","workloadId":"{{other}}"}""")).Error!.Code);
        Assert.Equal(ErrorCodes.NotFound, (await b.CallAsync("metrics_get", $$"""{"resourceId":"{{L}}","workloadId":"{{other}}","metrics":["cpu_percent"]}""")).Error!.Code);
    }

    [Fact]
    public async Task Sensitive_sections_and_modes_need_their_own_grant()
    {
        await using var b = new TestBroker();
        b.Seed(grant: false);
        b.Grant([Permissions.InventoryRead, Permissions.ConnectivityTest], "id:" + L);
        Assert.Equal(ErrorCodes.Unauthorized, (await b.CallAsync("resource_get", $$"""{"resourceId":"{{L}}","sections":["dependencies"]}""")).Error!.Code);
        Assert.Equal(ErrorCodes.Unauthorized, (await b.CallAsync("resource_get", $$"""{"resourceId":"{{L}}","sections":["policies"]}""")).Error!.Code);
        Assert.Equal(ErrorCodes.Unauthorized, (await b.CallAsync("connectivity_check", $$"""{"resourceId":"{{L}}","protocol":"ssh","mode":"authenticated"}""")).Error!.Code);
        Assert.Equal(ErrorCodes.Unauthorized, (await b.CallAsync("logs_get", $$"""{"resourceId":"{{L}}","source":"system","since":"2026-11-25T00:00:00Z"}""")).Error!.Code);
        Assert.Equal(ErrorCodes.Unauthorized, (await b.CallAsync("health_get", $$"""{"resourceId":"{{L}}"}""")).Error!.Code);
        Assert.Equal(0, b.Runtime.Fixture!.Host(L).ObservationCalls);
    }

    [Fact]
    public async Task Audit_queries_never_return_other_resources_or_other_principals_activity()
    {
        await using var b = new TestBroker().Seed();
        // Activity by an administrator and by a different principal against the hidden host.
        b.Runtime.Audit.Append(new AuditRecord("req-x", "admin", "admin:S-1-5-18", "admin.credential.register", null, H, null, null, 1, "allowed", "success", null, 1, null, "admin action"));
        b.Runtime.Audit.Append(new AuditRecord("req-y", "agent", "other-agent", "health_get", Permissions.HealthRead, H, null, null, 1, "allowed", "success", null, 1, null, "other agent"));
        b.Runtime.Audit.Append(new AuditRecord("req-z", "agent", "other-agent", "inventory_list", Permissions.InventoryRead, null, null, null, 1, "allowed", "success", null, 1, null, "other agent no resource"));
        b.Grant([Permissions.AuditRead], "*");
        await b.CallAsync("inventory_list");

        var data = await b.DataAsync("audit_list", """{"since":"2026-11-25T00:00:00Z"}""");
        var raw = data.GetRawText();
        Assert.DoesNotContain("req-x", raw);
        Assert.DoesNotContain("req-y", raw);
        Assert.DoesNotContain("req-z", raw);
        Assert.DoesNotContain("S-1-5-18", raw);
        Assert.NotEmpty(data.GetProperty("events").EnumerateArray());
    }

    [Fact]
    public async Task A_denied_request_for_a_hidden_resource_does_not_record_its_id_in_agent_visible_audit()
    {
        await using var b = new TestBroker().Seed();
        await b.CallAsync("health_get", $$"""{"resourceId":"{{H}}"}""");
        var row = b.AuditRows().Last(r => r.Record.Tool == "health_get");
        Assert.Null(row.Record.ResourceId);
        Assert.Equal("denied", row.Record.Authorization);
    }
}

public class InputAbuseTests
{
    private const string L = TestBroker.Linux;

    public static TheoryData<string> HostileIds() =>
    [
        "; reboot", "$(reboot)", "`reboot`", "a|b", "a&&b", "-rf", "--privileged", "../../etc/shadow", "..\\..\\windows", "\\\\server\\share",
        "CON", "a b", "a\tb", "%2e%2e%2f", "lab-linux-01\u0000", "lab-linux-01\n", "\u202Elab", "LAB-LINUX-01", "lab\u2010linux", "http://x", "*", "id:*",
    ];

    [Theory]
    [MemberData(nameof(HostileIds))]
    public async Task Hostile_identifiers_are_rejected_before_any_provider_call(string id)
    {
        await using var b = new TestBroker().Seed(grantLogs: true);
        var encoded = JsonSerializer.Serialize(id);
        var calls = new (string Tool, string Args)[]
        {
            ("resource_get", $$"""{"resourceId":{{encoded}}}"""),
            ("workload_get", $$"""{"resourceId":"{{L}}","workloadId":{{encoded}}}"""),
            ("service_get", $$"""{"resourceId":"{{L}}","serviceId":{{encoded}}}"""),
            ("logs_get", $$"""{"resourceId":"{{L}}","source":"container","subjectId":{{encoded}},"since":"2026-11-25T00:00:00Z"}"""),
            ("metrics_get", $$"""{"resourceId":"{{L}}","workloadId":{{encoded}},"metrics":["cpu_percent"]}"""),
        };
        foreach (var (tool, args) in calls)
        {
            var r = await b.CallAsync(tool, args);
            Assert.False(r.Ok);
            Assert.Contains(r.Error!.Code, new[] { ErrorCodes.InvalidArgument, ErrorCodes.RateLimited });
            Assert.DoesNotContain("reboot", r.Error.Message);
        }
        Assert.Equal(0, b.Runtime.Fixture!.Host(L).ObservationCalls);
    }

    [Theory]
    [InlineData("inventory_list", """{"limit":0}""")]
    [InlineData("inventory_list", """{"limit":101}""")]
    [InlineData("inventory_list", """{"limit":1.5}""")]
    [InlineData("inventory_list", """{"limit":"10"}""")]
    [InlineData("inventory_list", """{"kind":"mainframe"}""")]
    [InlineData("inventory_list", """{"tags":["a","a"]}""")]
    [InlineData("metrics_get", """{"resourceId":"lab-linux-01","metrics":[]}""")]
    [InlineData("metrics_get", """{"resourceId":"lab-linux-01","metrics":["cpu_percent","cpu_percent"]}""")]
    [InlineData("metrics_get", """{"resourceId":"lab-linux-01","metrics":["load_average"]}""")]
    [InlineData("metrics_get", """{"resourceId":"lab-linux-01"}""")]
    [InlineData("health_get", """{"resourceId":"lab-linux-01","components":["system","system"]}""")]
    [InlineData("connectivity_check", """{"resourceId":"lab-linux-01","protocol":"telnet"}""")]
    [InlineData("connectivity_check", """{"resourceId":"lab-linux-01","protocol":"fixture"}""")]
    [InlineData("audit_list", """{"since":"2026-01-01T00:00:00Z"}""")]
    [InlineData("audit_list", """{"since":"2026-11-25T00:00:00-05:00"}""")]
    [InlineData("context_get", """{"kind":"secrets"}""")]
    [InlineData("resource_get", """[]""")]
    [InlineData("resource_get", "\"lab-linux-01\"")]
    [InlineData("resource_get", """null""")]
    public async Task Out_of_contract_arguments_are_rejected(string tool, string args)
    {
        await using var b = new TestBroker().Seed();
        Assert.Equal(ErrorCodes.InvalidArgument, (await b.CallAsync(tool, args)).Error!.Code);
    }

    [Fact]
    public async Task Oversized_and_deeply_nested_requests_are_rejected_and_the_broker_stays_usable()
    {
        await using var b = new TestBroker().Seed();
        var deep = string.Concat(Enumerable.Repeat("{\"a\":", 30)) + "1" + new string('}', 30);
        Assert.False((await b.CallAsync("resource_get", deep)).Ok);
        var wide = "{" + string.Join(",", Enumerable.Range(0, 500).Select(i => $"\"k{i}\":1")) + "}";
        Assert.False((await b.CallAsync("resource_get", wide)).Ok);
        Assert.False((await b.CallAsync("resource_get", "{\"resourceId\":\"" + new string('a', 100_000) + "\"}")).Ok);
        Assert.True((await b.CallAsync("inventory_list")).Ok);
    }

    [Fact]
    public async Task A_frame_larger_than_the_limit_closes_the_connection_without_affecting_other_clients()
    {
        await using var b = new TestBroker().Seed();
        using (var raw = new NamedPipeClientStream(".", b.Options.AgentPipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification))
        {
            await raw.ConnectAsync(2000);
            await raw.WriteAsync(BitConverter.GetBytes(int.MaxValue));
            await raw.FlushAsync();
            var buffer = new byte[4];
            var read = await raw.ReadAsync(buffer).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(0, read);
        }
        using (var garbage = new NamedPipeClientStream(".", b.Options.AgentPipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification))
        {
            await garbage.ConnectAsync(2000);
            var payload = "this is not json"u8.ToArray();
            await garbage.WriteAsync(BitConverter.GetBytes(payload.Length));
            await garbage.WriteAsync(payload);
            await garbage.FlushAsync();
            var frame = await IpcFraming.ReadFrameAsync(garbage, CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Contains("invalid_argument", System.Text.Encoding.UTF8.GetString(frame!));
        }
        Assert.True((await b.CallAsync("inventory_list")).Ok);
    }
}
