using System.Text.Json;
using System.Text.Json.Nodes;
using PirateBrig.Broker.Maintenance;
using PirateBrig.Core;
using PirateBrig.Tests;

namespace PirateBrig.IntegrationTests;

public class PlanLifecycleTests
{
    private const string L = Maint.L;

    [Fact]
    public async Task Restart_runs_exactly_once_after_independent_approval_and_leaves_a_full_audit_chain()
    {
        await using var b = Maint.Arrange();
        var workload = await Maint.WorkloadIdAsync(b);
        var created = await Maint.CreateAsync(b, "container.restart", $$"""{"workloadId":"{{workload}}","graceSeconds":20}""");
        Assert.True(created.Ok, created.Error?.Code);
        var data = created.Result!.Value.GetProperty("data");
        var plan = data.GetProperty("plan");
        var planId = plan.GetProperty("id").GetString()!;
        Assert.Equal("awaiting_approval", plan.GetProperty("state").GetString());
        Assert.Equal("pending", plan.GetProperty("approvalStatus").GetString());
        Assert.Equal(2, plan.GetProperty("risk").GetInt32());
        Assert.StartsWith("sha256:", plan.GetProperty("digest").GetString());
        Assert.Contains("separate administrator identity", data.GetProperty("approvalInstructions").GetString());
        // Nothing resembling an approval credential is handed to the agent.
        Assert.DoesNotContain("nonce", created.Result.Value.GetRawText());
        Assert.DoesNotContain("token", created.Result.Value.GetRawText());

        // Creating a plan authorizes nothing.
        Assert.Equal(ErrorCodes.ApprovalRequired, (await Maint.ExecuteAsync(b, planId)).Error!.Code);
        Assert.Equal(0, Maint.Actions(b));

        Assert.True((await Maint.ApproveAsync(b, planId)).Ok);
        var validate = await b.DataAsync("plan_validate", $$"""{"planId":"{{planId}}"}""");
        Assert.True(validate.GetProperty("valid").GetBoolean(), validate.GetRawText());

        var accepted = await Maint.ExecuteAsync(b, planId);
        var op = Maint.OperationId(accepted);
        var done = await Maint.WaitAsync(b, op);
        Assert.Equal("succeeded", Maint.State(done));
        Assert.Equal("passed", done.GetProperty("operation").GetProperty("verificationStatus").GetString());
        Assert.Equal("succeeded", done.GetProperty("steps")[0].GetProperty("state").GetString());
        Assert.Equal(1, Maint.Actions(b));
        Assert.Equal(1, b.Runtime.Fixture!.Host(L).Containers[new string('1', 64)].RestartCount);

        var audit = b.AuditRows().Select(r => $"{r.Record.Channel}:{r.Record.Tool}:{r.Record.Outcome}").ToList();
        foreach (var expected in new[] { "agent:plan_create:planned", "admin:admin.plan.approve:approved", "agent:plan_execute:accepted", "worker:operation:intent", "worker:operation:started", "worker:operation:succeeded" })
            Assert.Contains(expected, audit);
        // Intent is recorded before the outcome, and locks are released at the end.
        Assert.True(audit.IndexOf("worker:operation:intent") < audit.IndexOf("worker:operation:succeeded"));
        Assert.Empty(Maint.Module(b).Store.HeldLocks());

        var after = await b.DataAsync("plan_get", $$"""{"planId":"{{planId}}"}""");
        Assert.Equal("consumed", after.GetProperty("plan").GetProperty("state").GetString());
    }

    [Theory]
    [InlineData("container.stop", "running", "stopped")]
    [InlineData("container.restart", "running", "running")]
    public async Task Container_actions_reach_their_postcondition(string action, string before, string after)
    {
        await using var b = Maint.Arrange();
        var c = b.Runtime.Fixture!.Host(L).Containers[new string('1', 64)];
        Assert.Equal(before, c.State);
        var planId = await Maint.ApprovedPlanAsync(b, action);
        Assert.Equal("succeeded", Maint.State(await Maint.WaitAsync(b, Maint.OperationId(await Maint.ExecuteAsync(b, planId)))));
        Assert.Equal(after, c.State);
    }

    [Fact]
    public async Task Stop_then_start_each_need_their_own_plan_and_approval()
    {
        await using var b = Maint.Arrange();
        var c = b.Runtime.Fixture!.Host(L).Containers[new string('1', 64)];
        var workload = await Maint.WorkloadIdAsync(b);
        // Start is not plannable while the container is running.
        Assert.Equal(ErrorCodes.PreconditionFailed, (await Maint.CreateAsync(b, "container.start", $$"""{"workloadId":"{{workload}}"}""")).Error!.Code);

        var stop = await Maint.ApprovedPlanAsync(b, "container.stop");
        Assert.Equal("succeeded", Maint.State(await Maint.WaitAsync(b, Maint.OperationId(await Maint.ExecuteAsync(b, stop)))));
        Assert.Equal("stopped", c.State);

        var start = await Maint.ApprovedPlanAsync(b, "container.start");
        Assert.Equal("succeeded", Maint.State(await Maint.WaitAsync(b, Maint.OperationId(await Maint.ExecuteAsync(b, start)))));
        Assert.Equal("running", c.State);
        Assert.Equal(2, Maint.Actions(b));
    }

    [Fact]
    public async Task Service_restart_works_for_a_registered_service()
    {
        await using var b = Maint.Arrange();
        var planId = await Maint.ApprovedPlanAsync(b, "service.restart", """{"serviceId":"s_web"}""");
        b.Clock.Advance(TimeSpan.FromSeconds(5));
        Assert.Equal("succeeded", Maint.State(await Maint.WaitAsync(b, Maint.OperationId(await Maint.ExecuteAsync(b, planId)))));
        Assert.Contains("service.restart:nginx.service", b.Runtime.Fixture!.Host(L).ActionLog);
    }

    [Theory]
    [InlineData("container.restart", """{"serviceId":"s_web"}""")]
    [InlineData("container.restart", """{}""")]
    [InlineData("container.start", """{"workloadId":"w_0000000000000000","graceSeconds":30}""")]
    [InlineData("service.restart", """{"serviceId":"s_web","graceSeconds":30}""")]
    [InlineData("service.restart", """{"serviceId":"s_web","workloadId":"w_0000000000000000"}""")]
    [InlineData("container.restart", """{"workloadId":"w_0000000000000000","graceSeconds":3}""")]
    [InlineData("container.restart", """{"workloadId":"w_0000000000000000","graceSeconds":600}""")]
    [InlineData("container.restart", """{"workloadId":"w_0000000000000000","command":"reboot"}""")]
    [InlineData("container.restart", """{"workloadId":"w_0000000000000000","candidateDigest":"sha256:abc"}""")]
    [InlineData("host.reboot", """{}""")]
    [InlineData("container.exec", """{"workloadId":"w_0000000000000000"}""")]
    [InlineData("volume.delete", """{}""")]
    public async Task Malformed_or_unsupported_plan_requests_are_rejected(string action, string parameters)
    {
        await using var b = Maint.Arrange();
        var r = await Maint.CreateAsync(b, action, parameters);
        Assert.Contains(r.Error!.Code, new[] { ErrorCodes.InvalidArgument, ErrorCodes.NotFound });
        Assert.Empty(Maint.Module(b).Store.ListPlans());
    }

    [Fact]
    public async Task Plan_creation_is_idempotent_per_key_and_conflicts_on_changed_input()
    {
        await using var b = Maint.Arrange();
        var workload = await Maint.WorkloadIdAsync(b);
        var key = Maint.NewKey();
        var first = await Maint.CreateAsync(b, "container.restart", $$"""{"workloadId":"{{workload}}"}""", key);
        var second = await Maint.CreateAsync(b, "container.restart", $$"""{"workloadId":"{{workload}}"}""", key);
        Assert.Equal(first.Result!.Value.GetProperty("data").GetProperty("plan").GetProperty("id").GetString(), second.Result!.Value.GetProperty("data").GetProperty("plan").GetProperty("id").GetString());
        Assert.Single(Maint.Module(b).Store.ListPlans());
        Assert.Equal(ErrorCodes.IdempotencyConflict, (await Maint.CreateAsync(b, "container.stop", $$"""{"workloadId":"{{workload}}"}""", key)).Error!.Code);
        Assert.Equal(ErrorCodes.IdempotencyConflict, (await Maint.CreateAsync(b, "container.restart", $$"""{"workloadId":"{{workload}}","graceSeconds":60}""", key)).Error!.Code);
    }

    [Fact]
    public async Task A_retry_with_the_same_key_returns_the_same_operation_and_a_new_key_cannot_reuse_the_approval()
    {
        await using var b = Maint.Arrange();
        var planId = await Maint.ApprovedPlanAsync(b);
        var key = Maint.NewKey();
        var op1 = Maint.OperationId(await Maint.ExecuteAsync(b, planId, key));
        var op2 = Maint.OperationId(await Maint.ExecuteAsync(b, planId, key));
        Assert.Equal(op1, op2);
        await Maint.WaitAsync(b, op1);
        Assert.Equal(op1, Maint.OperationId(await Maint.ExecuteAsync(b, planId, key)));
        Assert.Equal(ErrorCodes.ApprovalRevoked, (await Maint.ExecuteAsync(b, planId)).Error!.Code);
        Assert.Equal(1, Maint.Actions(b));
    }

    [Fact]
    public async Task A_key_used_for_one_plan_cannot_be_reused_for_another()
    {
        await using var b = Maint.Arrange(startWorker: false);
        var p1 = await Maint.ApprovedPlanAsync(b, name: "web");
        var p2 = await Maint.ApprovedPlanAsync(b, name: "db");
        var key = Maint.NewKey();
        Maint.OperationId(await Maint.ExecuteAsync(b, p1, key));
        Assert.Equal(ErrorCodes.IdempotencyConflict, (await Maint.ExecuteAsync(b, p2, key)).Error!.Code);
    }

    [Fact]
    public async Task Simultaneous_execution_attempts_consume_the_approval_exactly_once()
    {
        await using var b = Maint.Arrange();
        var planId = await Maint.ApprovedPlanAsync(b);
        var results = await Task.WhenAll(Enumerable.Range(0, 12).Select(_ => Maint.ExecuteAsync(b, planId)));
        Assert.Single(results, r => r.Ok);
        Assert.All(results.Where(r => !r.Ok), r => Assert.Contains(r.Error!.Code, new[] { ErrorCodes.ApprovalRevoked, ErrorCodes.OperationConflict, ErrorCodes.StateDrift }));
        await Maint.WaitAsync(b, Maint.OperationId(results.Single(r => r.Ok)));
        Assert.Equal(1, Maint.Actions(b));
        Assert.Single(Maint.Module(b).Store.ListOperations(false));
    }

    [Fact]
    public async Task An_accepted_operation_completes_after_the_client_disconnects()
    {
        await using var b = Maint.Arrange();
        b.Runtime.Fixture!.Host(L).Delay = TimeSpan.FromMilliseconds(150);
        var planId = await Maint.ApprovedPlanAsync(b);
        string op;
        await using (var client = await b.AgentAsync())
        {
            var r = await TestBroker.CallAsync(client, "plan_execute", $$"""{"planId":"{{planId}}","requestKey":"{{Maint.NewKey()}}"}""");
            op = Maint.OperationId(r);
        } // connection closed while the worker is still running
        var done = await Maint.WaitAsync(b, op);
        Assert.Equal("succeeded", Maint.State(done));
        Assert.Equal(1, Maint.Actions(b));
    }
}

public class ApprovalIntegrityTests
{
    private const string L = Maint.L;

    [Fact]
    public async Task Approval_requires_the_exact_digest_of_the_reviewed_plan()
    {
        await using var b = Maint.Arrange();
        var planId = await Maint.PlanAsync(b);
        Assert.False((await b.AdminCallAsync("admin.plan.approve", new { planId })).Ok);
        Assert.False((await Maint.ApproveAsync(b, planId, "sha256:" + new string('0', 64))).Ok);
        Assert.Equal(ErrorCodes.ApprovalRequired, (await Maint.ExecuteAsync(b, planId)).Error!.Code);
        Assert.True((await Maint.ApproveAsync(b, planId)).Ok);
        // A second decision on the same plan is refused.
        Assert.False((await Maint.ApproveAsync(b, planId)).Ok);
    }

    [Fact]
    public async Task The_human_is_shown_the_canonical_plan_whose_digest_they_approve()
    {
        await using var b = Maint.Arrange();
        var planId = await Maint.PlanAsync(b);
        var shown = (await b.AdminCallAsync("admin.plan.show", new { planId })).Result!.Value;
        var canonical = shown.GetProperty("canonical").GetString()!;
        Assert.Equal(shown.GetProperty("digest").GetString(), CanonicalJson.Digest(canonical));
        var doc = JsonNode.Parse(canonical)!;
        // The digest covers identity, arguments, expected state, generations, locks, risk, steps, window and deadlines.
        foreach (var field in new[] { "action", "requesterPrincipalId", "nativeSubject", "targetId", "graceSeconds", "expectedFingerprint", "resourceRevision", "credentialGeneration", "lockDomains", "risk", "steps", "windowId", "expiresAt", "startBy", "maxDurationSeconds", "handlerVersion", "schemaVersion", "verification", "compensation" })
            Assert.True(doc[field] is not null, field);
        Assert.Equal(CanonicalJson.Serialize(doc), canonical);
    }

    [Fact]
    public async Task An_approval_expires_after_ten_minutes_and_a_plan_after_fifteen()
    {
        await using var b = Maint.Arrange();
        var approved = await Maint.ApprovedPlanAsync(b);
        b.Clock.Advance(TimeSpan.FromMinutes(11));
        Assert.Equal(ErrorCodes.ApprovalExpired, (await Maint.ExecuteAsync(b, approved)).Error!.Code);

        var pending = await Maint.PlanAsync(b, name: "db");
        b.Clock.Advance(TimeSpan.FromMinutes(16));
        Assert.Equal(ErrorCodes.PlanExpired, (await Maint.ApproveAsync(b, pending)).Error!.Code);
        Assert.Equal(ErrorCodes.PlanExpired, (await Maint.ExecuteAsync(b, pending)).Error!.Code);
        Assert.Equal(0, Maint.Actions(b));

        // Reading or validating a plan never extends anything.
        var v = await b.DataAsync("plan_validate", $$"""{"planId":"{{pending}}"}""");
        Assert.False(v.GetProperty("valid").GetBoolean());
        Assert.True(v.GetProperty("newPlanRequired").GetBoolean());
    }

    [Fact]
    public async Task Rejected_and_revoked_plans_cannot_run()
    {
        await using var b = Maint.Arrange();
        var rejected = await Maint.PlanAsync(b);
        Assert.True((await b.AdminCallAsync("admin.plan.reject", new { planId = rejected })).Ok);
        Assert.Equal(ErrorCodes.ApprovalRevoked, (await Maint.ExecuteAsync(b, rejected)).Error!.Code);

        var revoked = await Maint.ApprovedPlanAsync(b, name: "db");
        Assert.True((await b.AdminCallAsync("admin.approval.revoke", new { planId = revoked })).Ok);
        Assert.Equal(ErrorCodes.ApprovalRevoked, (await Maint.ExecuteAsync(b, revoked)).Error!.Code);
        Assert.Equal(0, Maint.Actions(b));
    }

    [Theory]
    [InlineData("""{"planId":"PLAN","requestKey":"KEY","approved":true}""")]
    [InlineData("""{"planId":"PLAN","requestKey":"KEY","approver":"admin"}""")]
    [InlineData("""{"planId":"PLAN","requestKey":"KEY","digest":"sha256:x"}""")]
    [InlineData("""{"planId":"PLAN","requestKey":"KEY","risk":1}""")]
    [InlineData("""{"planId":"PLAN","requestKey":"KEY","steps":[]}""")]
    [InlineData("""{"planId":"PLAN","requestKey":"KEY","parameters":{"graceSeconds":5}}""")]
    [InlineData("""{"planId":"PLAN","requestKey":"not-a-uuid"}""")]
    public async Task Execution_accepts_no_approval_flag_override_or_step_list(string template)
    {
        await using var b = Maint.Arrange();
        var planId = await Maint.PlanAsync(b);
        var r = await b.CallAsync("plan_execute", template.Replace("PLAN", planId).Replace("KEY", Maint.NewKey()));
        Assert.Equal(ErrorCodes.InvalidArgument, r.Error!.Code);
        Assert.Equal(0, Maint.Actions(b));
    }

    [Fact]
    public async Task Knowing_a_plan_id_grants_nothing_and_unknown_ids_look_like_missing_plans()
    {
        await using var b = Maint.Arrange();
        Assert.Equal(ErrorCodes.NotFound, (await Maint.ExecuteAsync(b, "pl_00000000000000000000")).Error!.Code);
        Assert.Equal(ErrorCodes.NotFound, (await b.CallAsync("plan_get", """{"planId":"pl_00000000000000000000"}""")).Error!.Code);
        Assert.Equal(ErrorCodes.NotFound, (await b.CallAsync("operation_get", """{"operationId":"op_00000000000000000000"}""")).Error!.Code);
    }

    [Fact]
    public async Task A_plan_created_by_one_principal_is_invisible_to_another()
    {
        await using var b = Maint.Arrange();
        var planId = await Maint.ApprovedPlanAsync(b);
        // Re-point the plan at a different requester, as if another principal had created it.
        b.Runtime.Security.AddPrincipal("other-agent", "S-1-5-21-9-9-9-1001");
        b.Runtime.Database.Write(db => db.Exec("UPDATE plans SET requester_principal_id='other-agent' WHERE id=$i", ("$i", planId)));
        Assert.Equal(ErrorCodes.NotFound, (await b.CallAsync("plan_get", $$"""{"planId":"{{planId}}"}""")).Error!.Code);
        Assert.Equal(ErrorCodes.NotFound, (await Maint.ExecuteAsync(b, planId)).Error!.Code);
        Assert.Equal(0, Maint.Actions(b));
    }

    [Fact]
    public async Task An_approval_bound_to_another_requester_is_not_accepted()
    {
        await using var b = Maint.Arrange();
        var planId = await Maint.ApprovedPlanAsync(b);
        b.Runtime.Database.Write(db => db.Exec("UPDATE approvals SET requester_principal_id='someone-else' WHERE plan_id=$i", ("$i", planId)));
        Assert.Equal(ErrorCodes.ApprovalRequired, (await Maint.ExecuteAsync(b, planId)).Error!.Code);
        Assert.Equal(0, Maint.Actions(b));
    }

    [Fact]
    public async Task A_plan_edited_after_approval_no_longer_matches_its_approval()
    {
        await using var b = Maint.Arrange();
        var planId = await Maint.ApprovedPlanAsync(b);
        // Simulated tampering with the stored plan: the approval still names the original digest.
        b.Runtime.Database.Write(db => db.Exec("UPDATE plans SET digest='sha256:tampered' WHERE id=$i", ("$i", planId)));
        var r = await Maint.ExecuteAsync(b, planId);
        Assert.False(r.Ok);
        Assert.Equal(0, Maint.Actions(b));
    }
}

public class DriftAndPolicyTests
{
    private const string L = Maint.L;
    private static readonly string Web = new('1', 64);

    [Fact]
    public async Task A_changed_image_or_a_recreated_container_invalidates_the_plan()
    {
        await using var b = Maint.Arrange();
        var host = b.Runtime.Fixture!.Host(L);

        var p1 = await Maint.ApprovedPlanAsync(b);
        host.Containers[Web].ImageDigest = "sha256:" + new string('c', 64);
        Assert.Equal(ErrorCodes.StateDrift, (await Maint.ExecuteAsync(b, p1)).Error!.Code);
        Assert.Equal("drifted", (await b.DataAsync("plan_get", $$"""{"planId":"{{p1}}"}""")).GetProperty("plan").GetProperty("state").GetString());
        // A drifted plan stays unusable even if the state changes back.
        host.Containers[Web].ImageDigest = "sha256:" + new string('a', 64);
        Assert.Equal(ErrorCodes.StateDrift, (await Maint.ExecuteAsync(b, p1)).Error!.Code);

        var p2 = await Maint.ApprovedPlanAsync(b);
        host.Containers.TryRemove(Web, out var old);
        host.Containers[new string('9', 64)] = new() { NativeId = new string('9', 64), Name = "web" }; // same name, new identity
        Assert.Equal(ErrorCodes.StateDrift, (await Maint.ExecuteAsync(b, p2)).Error!.Code);
        Assert.Equal(0, Maint.Actions(b));
    }

    [Fact]
    public async Task Unrelated_changes_do_not_invalidate_a_plan()
    {
        await using var b = Maint.Arrange();
        var host = b.Runtime.Fixture!.Host(L);
        var planId = await Maint.ApprovedPlanAsync(b);
        host.CpuPercent = 91; host.MemoryUsed += 1 << 20;
        host.Containers[new string('2', 64)].State = "restarting";
        host.Containers[Web].RestartCount += 0;
        b.Runtime.Security.AddRule(new PolicyRule("unrelated-rule", TestBroker.AgentPrincipal, "allow", Permissions.ContextRead, "tag:nothing", "*", true));
        Assert.Equal("succeeded", Maint.State(await Maint.WaitAsync(b, Maint.OperationId(await Maint.ExecuteAsync(b, planId)))));
    }

    [Fact]
    public async Task A_target_that_left_the_expected_state_is_drift()
    {
        await using var b = Maint.Arrange();
        var planId = await Maint.ApprovedPlanAsync(b);
        b.Runtime.Fixture!.Host(L).Containers[Web].State = "exited";
        Assert.Equal(ErrorCodes.StateDrift, (await Maint.ExecuteAsync(b, planId)).Error!.Code);
    }

    [Fact]
    public async Task An_inventory_or_credential_change_on_the_target_requires_a_new_plan()
    {
        await using var b = Maint.Arrange();
        var planId = await Maint.ApprovedPlanAsync(b);
        b.Runtime.Inventory.SetEnabled(L, false);
        b.Runtime.Inventory.SetEnabled(L, true);
        Assert.Equal(ErrorCodes.StateDrift, (await Maint.ExecuteAsync(b, planId)).Error!.Code);
        var v = await b.DataAsync("plan_validate", $$"""{"planId":"{{planId}}"}""");
        Assert.True(v.GetProperty("newPlanRequired").GetBoolean());
    }

    [Fact]
    public async Task Losing_the_action_permission_after_approval_blocks_execution()
    {
        await using var b = Maint.Arrange();
        var planId = await Maint.ApprovedPlanAsync(b);
        foreach (var rule in b.Runtime.Security.ListRules().Where(r => r.Action == Permissions.ContainerRestart)) b.Runtime.Security.RemoveRule(rule.Id);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Maint.ExecuteAsync(b, planId)).Error!.Code);
        Assert.Equal(0, Maint.Actions(b));
    }

    [Fact]
    public async Task Revocation_after_acceptance_stops_the_worker_before_any_step()
    {
        await using var b = Maint.Arrange(startWorker: false);
        var planId = await Maint.ApprovedPlanAsync(b);
        var op = Maint.OperationId(await Maint.ExecuteAsync(b, planId));
        b.Grant([Permissions.ContainerRestart], "id:" + L, effect: "deny");
        Maint.Module(b).Worker.Start();
        var done = await Maint.WaitAsync(b, op);
        Assert.Equal("cancelled", Maint.State(done));
        Assert.Equal(0, Maint.Actions(b));
        Assert.Empty(Maint.Module(b).Store.HeldLocks());
    }

    [Fact]
    public async Task A_child_scoped_grant_does_not_allow_planning_another_child()
    {
        await using var b = Maint.Arrange();
        foreach (var rule in b.Runtime.Security.ListRules().Where(r => r.Action == Permissions.ContainerRestart)) b.Runtime.Security.RemoveRule(rule.Id);
        b.Grant([Permissions.ContainerRestart], "id:" + L, "name:web");
        Assert.True((await Maint.CreateAsync(b, "container.restart", $$"""{"workloadId":"{{await Maint.WorkloadIdAsync(b, "web")}}"}""")).Ok);
        Assert.Equal(ErrorCodes.Unauthorized, (await Maint.CreateAsync(b, "container.restart", $$"""{"workloadId":"{{await Maint.WorkloadIdAsync(b, "db")}}"}""")).Error!.Code);
    }

    [Fact]
    public async Task Critical_resources_and_protected_services_cannot_be_planned()
    {
        await using var b = Maint.Arrange();
        b.Grant(PirateBrig.Broker.Admin.RoleBundles.Observer.Concat(PirateBrig.Broker.Admin.RoleBundles.OperatorExtra), "id:" + TestBroker.Hidden);
        var hiddenWorkload = await Maint.WorkloadIdAsync(b, "web", TestBroker.Hidden);
        // The second fixture host is registered as critical: its restart is level 3, which has no handler.
        Assert.Equal(ErrorCodes.PolicyDenied, (await Maint.CreateAsync(b, "container.restart", $$"""{"workloadId":"{{hiddenWorkload}}"}""", resource: TestBroker.Hidden)).Error!.Code);

        b.Runtime.Inventory.Import(new InventoryDocument(1,
        [
            new ImportResource("svc-host", "Service host", "linux", true, Endpoints: [new ImportEndpoint("svc-host-ssh", "ssh", "svc.example.invalid", ["192.0.2.60"], 22, "fixture", "pin-linux-01")],
                Services: [new ImportService("s_sshd", "sshd", "sshd.service"), new ImportService("s_fw", "firewall", "ufw.service"), new ImportService("s_docker", "docker", "docker.service")]),
        ]), "test", null, false, new HashSet<string>(), b.Runtime.Providers.Keys.ToHashSet());
        b.Grant(PirateBrig.Broker.Admin.RoleBundles.Observer.Concat(PirateBrig.Broker.Admin.RoleBundles.OperatorExtra), "id:svc-host");
        foreach (var s in new[] { "s_sshd", "s_fw", "s_docker" })
            foreach (var action in new[] { "service.restart", "service.stop" })
                Assert.Equal(ErrorCodes.PolicyDenied, (await Maint.CreateAsync(b, action, $$"""{"serviceId":"{{s}}"}""", resource: "svc-host")).Error!.Code);
        Assert.Empty(Maint.Module(b).Store.ListPlans());
    }

    [Fact]
    public async Task Two_plans_for_the_same_target_cannot_run_at_once_and_the_loser_keeps_its_approval()
    {
        await using var b = Maint.Arrange(startWorker: false);
        var p1 = await Maint.ApprovedPlanAsync(b);
        var p2 = await Maint.ApprovedPlanAsync(b);
        var op1 = Maint.OperationId(await Maint.ExecuteAsync(b, p1));
        Assert.Equal(ErrorCodes.OperationConflict, (await Maint.ExecuteAsync(b, p2)).Error!.Code);
        Assert.Equal("granted", Maint.Module(b).Store.GetApproval(p2)!.Status);

        Maint.Module(b).Worker.Start();
        Assert.Equal("succeeded", Maint.State(await Maint.WaitAsync(b, op1)));
        b.Clock.Advance(TimeSpan.FromSeconds(2));
        var op2 = Maint.OperationId(await Maint.ExecuteAsync(b, p2));
        Assert.Equal("succeeded", Maint.State(await Maint.WaitAsync(b, op2)));
        Assert.Equal(2, Maint.Actions(b));
    }
}

public class WindowAndClockTests
{
    private const string L = Maint.L;

    [Fact]
    public async Task Without_a_registered_window_no_write_can_be_planned()
    {
        await using var b = Maint.Arrange(window: false);
        var workload = await Maint.WorkloadIdAsync(b);
        Assert.Equal(ErrorCodes.MaintenanceWindowClosed, (await Maint.CreateAsync(b, "container.restart", $$"""{"workloadId":"{{workload}}"}""")).Error!.Code);
    }

    [Fact]
    public async Task A_plan_cannot_start_once_its_window_has_closed_or_cannot_finish_inside_it()
    {
        await using var b = Maint.Arrange(window: false);
        // Clock is Wednesday 12:00 UTC. Window: Wednesday 11:00 to 12:10.
        Maint.Module(b).Windows.Add(new MaintenanceWindow("short", "id:" + L, "UTC", ["wed"], 11 * 60, 12 * 60 + 10, true));
        var planId = await Maint.ApprovedPlanAsync(b);
        var shown = (await b.AdminCallAsync("admin.plan.show", new { planId })).Result!.Value;
        // Plan and approval are capped at the window's end, not at their usual lifetimes.
        Assert.True(shown.GetProperty("expiresAt").GetDateTimeOffset() <= new DateTimeOffset(2026, 11, 25, 12, 10, 0, TimeSpan.Zero));

        b.Clock.Advance(TimeSpan.FromMinutes(9)); // 12:09, one minute left, less than the plan's two-minute maximum duration
        Assert.Equal(ErrorCodes.MaintenanceWindowClosed, (await Maint.ExecuteAsync(b, planId)).Error!.Code);
        Assert.Equal(0, Maint.Actions(b));
    }

    [Fact]
    public async Task A_window_for_another_resource_or_day_does_not_apply()
    {
        await using var b = Maint.Arrange(window: false);
        Maint.Module(b).Windows.Add(new MaintenanceWindow("other-host", "id:some-other-host", "UTC", ["wed"], 0, 1440, true));
        Maint.Module(b).Windows.Add(new MaintenanceWindow("thursday", "id:" + L, "UTC", ["thu"], 0, 1440, true));
        var workload = await Maint.WorkloadIdAsync(b);
        Assert.Equal(ErrorCodes.MaintenanceWindowClosed, (await Maint.CreateAsync(b, "container.restart", $$"""{"workloadId":"{{workload}}"}""")).Error!.Code);
    }

    [Fact]
    public void Daylight_saving_never_extends_a_window()
    {
        var w = new MaintenanceWindow("ny", "*", "America/New_York", ["sun"], 60, 180, true); // Sunday 01:00 to 03:00 local

        // Fall back, 1 November 2026: 01:00-02:00 local happens twice. The repeated hour is treated as closed.
        Assert.Null(MaintenanceWindows.ClosesAt(w, new DateTimeOffset(2026, 11, 1, 5, 30, 0, TimeSpan.Zero)));  // 01:30 EDT, first pass
        Assert.Null(MaintenanceWindows.ClosesAt(w, new DateTimeOffset(2026, 11, 1, 6, 30, 0, TimeSpan.Zero)));  // 01:30 EST, second pass
        var afterFallBack = MaintenanceWindows.ClosesAt(w, new DateTimeOffset(2026, 11, 1, 7, 30, 0, TimeSpan.Zero)); // 02:30 EST
        Assert.Equal(new DateTimeOffset(2026, 11, 1, 8, 0, 0, TimeSpan.Zero), afterFallBack);

        // Spring forward, 8 March 2026: 02:00-03:00 local does not exist. 01:30 EST is open and closes at 03:00 EDT.
        var beforeGap = MaintenanceWindows.ClosesAt(w, new DateTimeOffset(2026, 3, 8, 6, 30, 0, TimeSpan.Zero));
        Assert.Equal(new DateTimeOffset(2026, 3, 8, 7, 0, 0, TimeSpan.Zero), beforeGap);
        // One hour of wall-clock window, not two: the window is not stretched by the skipped hour.
        Assert.Equal(TimeSpan.FromMinutes(30), beforeGap!.Value - new DateTimeOffset(2026, 3, 8, 6, 30, 0, TimeSpan.Zero));

        // A window that would end inside the missing hour is closed rather than guessed at.
        var endsInGap = new MaintenanceWindow("gap", "*", "America/New_York", ["sun"], 60, 150, true);
        Assert.Null(MaintenanceWindows.ClosesAt(endsInGap, new DateTimeOffset(2026, 3, 8, 6, 30, 0, TimeSpan.Zero)));

        // A window ending inside the repeated hour closes at the earlier of the two instants.
        var endsAmbiguous = new MaintenanceWindow("amb", "*", "America/New_York", ["sun"], 0, 90, true);
        Assert.Equal(new DateTimeOffset(2026, 11, 1, 5, 30, 0, TimeSpan.Zero), MaintenanceWindows.ClosesAt(endsAmbiguous, new DateTimeOffset(2026, 11, 1, 4, 30, 0, TimeSpan.Zero)));
    }

    [Theory]
    [InlineData("Not/AZone", "mon", 0, 60)]
    [InlineData("UTC", "monday", 0, 60)]
    [InlineData("UTC", "mon", 60, 60)]
    [InlineData("UTC", "mon", 120, 60)]
    [InlineData("UTC", "mon", 0, 1500)]
    public void Invalid_windows_are_rejected(string tz, string day, int start, int end) =>
        Assert.NotNull(MaintenanceWindows.Validate(new MaintenanceWindow("w", "*", tz, [day], start, end, true)));

    [Fact]
    public async Task A_clock_that_moved_backwards_blocks_approvals_and_writes_until_an_administrator_resets_it()
    {
        await using var b = Maint.Arrange();
        var approved = await Maint.ApprovedPlanAsync(b);
        var pending = await Maint.PlanAsync(b, name: "db");
        b.Clock.Advance(TimeSpan.FromMinutes(-9));

        Assert.False((await Maint.ApproveAsync(b, pending)).Ok);
        Assert.Equal(ErrorCodes.PreconditionFailed, (await Maint.ExecuteAsync(b, approved)).Error!.Code);
        var workload = await Maint.WorkloadIdAsync(b);
        Assert.Equal(ErrorCodes.PreconditionFailed, (await Maint.CreateAsync(b, "container.stop", $$"""{"workloadId":"{{workload}}"}""")).Error!.Code);
        Assert.Equal(0, Maint.Actions(b));

        Assert.True((await b.AdminCallAsync("admin.clock.reset", new { })).Ok);
        Assert.True((await Maint.ApproveAsync(b, pending)).Ok);
    }

    [Fact]
    public async Task Emergency_stop_revokes_pending_approvals_and_cancels_queued_work()
    {
        await using var b = Maint.Arrange(startWorker: false);
        var queued = Maint.OperationId(await Maint.ExecuteAsync(b, await Maint.ApprovedPlanAsync(b, name: "web")));
        var approved = await Maint.ApprovedPlanAsync(b, name: "db");

        var stop = await b.AdminCallAsync("admin.emergency.stop", new { engaged = true });
        Assert.True(stop.Ok);
        Assert.Equal(1, stop.Result!.Value.GetProperty("approvalsRevoked").GetInt32());

        Maint.Module(b).Worker.Start();
        Assert.Equal("cancelled", Maint.State(await Maint.WaitAsync(b, queued)));
        Assert.False((await Maint.ExecuteAsync(b, approved)).Ok);
        var workload = await Maint.WorkloadIdAsync(b);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Maint.CreateAsync(b, "container.stop", $$"""{"workloadId":"{{workload}}"}""")).Error!.Code);
        Assert.Equal(0, Maint.Actions(b));

        // Releasing the stop does not bring revoked approvals back.
        Assert.True((await b.AdminCallAsync("admin.emergency.stop", new { engaged = false })).Ok);
        Assert.Equal(ErrorCodes.ApprovalRevoked, (await Maint.ExecuteAsync(b, approved)).Error!.Code);
    }
}

public class DeliveryAndRecoveryTests
{
    private const string L = Maint.L;

    [Fact]
    public async Task A_lost_response_is_reconciled_from_observed_state_without_repeating_the_restart()
    {
        await using var b = Maint.Arrange();
        b.Runtime.Fixture!.Host(L).ActionScript.Enqueue("lost-response");
        var done = await Maint.WaitAsync(b, Maint.OperationId(await Maint.ExecuteAsync(b, await Maint.ApprovedPlanAsync(b))));
        Assert.Equal("succeeded", Maint.State(done));
        Assert.Equal(1, Maint.Actions(b));
        Assert.Equal(1, b.Runtime.Fixture.Host(L).Containers[new string('1', 64)].RestartCount);
    }

    [Fact]
    public async Task An_action_whose_effect_cannot_be_shown_stops_for_a_human_and_is_never_resent()
    {
        await using var b = Maint.Arrange();
        b.Runtime.Fixture!.Host(L).ActionScript.Enqueue("no-effect-unknown");
        var planId = await Maint.ApprovedPlanAsync(b);
        var op = Maint.OperationId(await Maint.ExecuteAsync(b, planId));
        var done = await Maint.WaitAsync(b, op);
        Assert.Equal("needs_attention", Maint.State(done));
        Assert.Equal("unknown", done.GetProperty("operation").GetProperty("verificationStatus").GetString());
        Assert.Contains("was not repeated", done.GetProperty("manualActionRequired").GetString());
        Assert.Equal(0, Maint.Actions(b));

        // Retrying the submission returns the same stopped operation; it does not start another attempt.
        await Task.Delay(200);
        Assert.Equal(ErrorCodes.ApprovalRevoked, (await Maint.ExecuteAsync(b, planId)).Error!.Code);
        Assert.Single(Maint.Module(b).Store.GetAttempts(op));
        Assert.Equal(0, Maint.Actions(b));

        // Only an administrator can close it, and the decision is recorded as a human one.
        var closed = await b.AdminCallAsync("admin.operation.reconcile", new { operationId = op, outcome = "failed" });
        Assert.True(closed.Ok);
        Assert.Equal("failed", Maint.State(await Maint.WaitAsync(b, op)));
        Assert.Equal("human", Maint.Module(b).Store.GetOperation(op)!.ReconciliationStatus);
        Assert.False((await b.AdminCallAsync("admin.operation.reconcile", new { operationId = op, outcome = "succeeded" })).Ok);
    }

    [Fact]
    public async Task A_provider_refusal_before_dispatch_fails_cleanly_with_no_effect()
    {
        await using var b = Maint.Arrange();
        b.Runtime.Fixture!.Host(L).ActionScript.Enqueue(ErrorCodes.TargetUnavailable);
        var done = await Maint.WaitAsync(b, Maint.OperationId(await Maint.ExecuteAsync(b, await Maint.ApprovedPlanAsync(b))));
        Assert.Equal("failed", Maint.State(done));
        Assert.Equal("not_started", done.GetProperty("operation").GetProperty("verificationStatus").GetString());
        Assert.Equal(0, Maint.Actions(b));
        Assert.Empty(Maint.Module(b).Store.HeldLocks());
    }

    [Fact]
    public async Task A_delivered_action_that_fails_verification_is_reported_failed_never_as_success()
    {
        await using var b = Maint.Arrange();
        b.Runtime.Fixture!.Host(L).ActionScript.Enqueue("ok-no-effect");
        var done = await Maint.WaitAsync(b, Maint.OperationId(await Maint.ExecuteAsync(b, await Maint.ApprovedPlanAsync(b))));
        Assert.Equal("failed", Maint.State(done));
        Assert.Equal("failed", done.GetProperty("operation").GetProperty("verificationStatus").GetString());
        Assert.Contains("verification failed", done.GetProperty("manualActionRequired").GetString());
        Assert.Equal("not_required", done.GetProperty("operation").GetProperty("rollbackStatus").GetString());
    }

    [Fact]
    public async Task Drift_detected_by_the_worker_immediately_before_dispatch_prevents_the_action()
    {
        await using var b = Maint.Arrange(startWorker: false);
        var op = Maint.OperationId(await Maint.ExecuteAsync(b, await Maint.ApprovedPlanAsync(b)));
        // An external writer changes the target after acceptance and before the worker's own check under lock.
        b.Runtime.Fixture!.Host(L).Containers[new string('1', 64)].ImageDigest = "sha256:" + new string('d', 64);
        Maint.Module(b).Worker.Start();
        var done = await Maint.WaitAsync(b, op);
        Assert.Equal("failed", Maint.State(done));
        Assert.Equal(0, Maint.Actions(b));
    }

    [Fact]
    public async Task A_queued_operation_that_misses_its_start_deadline_is_cancelled_without_effect_and_its_approval_is_spent()
    {
        await using var b = Maint.Arrange(startWorker: false);
        var planId = await Maint.ApprovedPlanAsync(b);
        var op = Maint.OperationId(await Maint.ExecuteAsync(b, planId));
        var startBy = Maint.Module(b).Store.GetOperation(op)!.StartBy;
        Assert.True(startBy - b.Clock.GetUtcNow() <= TimeSpan.FromSeconds(60));

        // The host is down for five minutes, then the broker restarts.
        b.Clock.Advance(TimeSpan.FromMinutes(5));
        await b.RestartAsync();
        Maint.Module(b).Worker.Start();
        var done = await Maint.WaitAsync(b, op);
        Assert.Equal("cancelled", Maint.State(done));
        Assert.Equal(ErrorCodes.StartDeadlineExceeded, Maint.Module(b).Store.GetOperation(op)!.LastErrorCode);
        Assert.Equal(0, Maint.Actions(b));
        Assert.Equal(ErrorCodes.ApprovalRevoked, (await Maint.ExecuteAsync(b, planId)).Error!.Code);
        Assert.Empty(Maint.Module(b).Store.HeldLocks());
    }

    public static TheoryData<string, bool, string, int> CrashPoints() => new()
    {
        // point, did the action reach the target before the crash, expected final state, expected number of actions on the target
        { "after_intent", false, "needs_attention", 0 },
        { "after_dispatch", true, "succeeded", 1 },
        { "after_verify", true, "succeeded", 1 },
    };

    [Theory]
    [MemberData(nameof(CrashPoints))]
    public async Task Killing_the_broker_at_each_step_boundary_never_causes_a_second_dispatch(string point, bool effectHappened, string expected, int expectedActions)
    {
        Func<string, OperationRow, Task>? fault = (p, _) => p == point ? throw new SimulatedCrashException(p) : Task.CompletedTask;
        await using var b = Maint.Arrange(m => m.Worker.Fault = (p, o) => fault?.Invoke(p, o) ?? Task.CompletedTask);
        var planId = await Maint.ApprovedPlanAsync(b);
        var op = Maint.OperationId(await Maint.ExecuteAsync(b, planId));

        // The worker dies at the chosen point without any cleanup.
        var worker = Maint.Module(b).Worker;
        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (!worker.Crashed && DateTime.UtcNow < deadline) await Task.Delay(20);
        Assert.True(worker.Crashed);
        Assert.Equal(effectHappened ? 1 : 0, Maint.Actions(b));
        var interrupted = Maint.Module(b).Store.GetOperation(op)!;
        Assert.Contains(interrupted.State, new[] { "running", "verifying" });
        Assert.NotEmpty(Maint.Module(b).Store.HeldLocks());
        // The journal shows the intent that was durably recorded before anything was sent.
        Assert.Single(Maint.Module(b).Store.GetAttempts(op));

        // Restart: the journal is reconciled before any new work, and nothing is sent again.
        fault = null;
        b.Clock.Advance(TimeSpan.FromSeconds(3));
        await b.RestartAsync();
        var done = await Maint.WaitAsync(b, op);
        Assert.Equal(expected, Maint.State(done));
        Assert.Equal(expectedActions, Maint.Actions(b));
        Assert.Single(Maint.Module(b).Store.GetAttempts(op));
        Assert.Empty(Maint.Module(b).Store.HeldLocks());
        if (expected == "succeeded") Assert.Equal("reconciled", Maint.Module(b).Store.GetOperation(op)!.ReconciliationStatus);

        // The spent approval cannot start anything else.
        Assert.Equal(ErrorCodes.ApprovalRevoked, (await Maint.ExecuteAsync(b, planId)).Error!.Code);
        Assert.Equal(expectedActions, Maint.Actions(b));
    }

    [Fact]
    public async Task While_an_interrupted_operation_holds_its_lock_no_conflicting_plan_is_accepted()
    {
        Func<string, OperationRow, Task>? fault = (p, _) => p == "after_intent" ? throw new SimulatedCrashException(p) : Task.CompletedTask;
        await using var b = Maint.Arrange(m => m.Worker.Fault = (p, o) => fault?.Invoke(p, o) ?? Task.CompletedTask);
        var second = await Maint.ApprovedPlanAsync(b);
        var first = await Maint.ApprovedPlanAsync(b);
        Maint.OperationId(await Maint.ExecuteAsync(b, first));
        var worker = Maint.Module(b).Worker;
        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (!worker.Crashed && DateTime.UtcNow < deadline) await Task.Delay(20);
        Assert.Equal(ErrorCodes.OperationConflict, (await Maint.ExecuteAsync(b, second)).Error!.Code);
        Assert.Equal(0, Maint.Actions(b));
    }

    [Fact]
    public async Task Status_survives_a_restart_and_can_be_read_after_reconnecting()
    {
        await using var b = Maint.Arrange();
        var op = Maint.OperationId(await Maint.ExecuteAsync(b, await Maint.ApprovedPlanAsync(b)));
        Assert.Equal("succeeded", Maint.State(await Maint.WaitAsync(b, op)));
        await b.RestartAsync();
        var again = await Maint.WaitAsync(b, op);
        Assert.Equal("succeeded", Maint.State(again));
        Assert.Equal(1, again.GetProperty("operation").GetProperty("completedSteps").GetInt32());
        Assert.Equal(1, Maint.Actions(b));
    }
}

public class CanonicalJsonTests
{
    [Fact]
    public void Member_order_and_whitespace_do_not_change_the_digest()
    {
        var a = CanonicalJson.Serialize(JsonNode.Parse("""{"b":1,"a":{"y":[1,2,{"k":"v","j":null}],"x":true}}"""));
        var b = CanonicalJson.Serialize(JsonNode.Parse("""{ "a": { "x": true, "y": [ 1, 2, { "j": null, "k": "v" } ] }, "b": 1 }"""));
        Assert.Equal(a, b);
        Assert.Equal("""{"a":{"x":true,"y":[1,2,{"j":null,"k":"v"}]},"b":1}""", a);
        Assert.Equal(CanonicalJson.Digest(a), CanonicalJson.Digest(b));
    }

    [Fact]
    public void Any_change_to_content_changes_the_digest_and_array_order_matters()
    {
        var baseline = CanonicalJson.Digest(CanonicalJson.Serialize(JsonNode.Parse("""{"graceSeconds":30,"steps":["a","b"]}""")));
        Assert.NotEqual(baseline, CanonicalJson.Digest(CanonicalJson.Serialize(JsonNode.Parse("""{"graceSeconds":31,"steps":["a","b"]}"""))));
        Assert.NotEqual(baseline, CanonicalJson.Digest(CanonicalJson.Serialize(JsonNode.Parse("""{"graceSeconds":30,"steps":["b","a"]}"""))));
    }

    [Fact]
    public void Non_ascii_and_control_characters_are_escaped_identically()
    {
        var s = CanonicalJson.Serialize(JsonNode.Parse("{\"n\":\"caf\\u00e9 \\\"q\\\" \\n\"}"));
        Assert.Equal("{\"n\":\"caf\\u00e9 \\\"q\\\" \\n\"}", s);
    }

    [Fact]
    public void Floating_point_values_are_refused() =>
        Assert.Throws<InvalidOperationException>(() => CanonicalJson.Serialize(JsonNode.Parse("""{"x":1.5}""")));
}
