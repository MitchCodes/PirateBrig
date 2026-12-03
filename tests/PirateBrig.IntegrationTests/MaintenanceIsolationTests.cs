using System.Text;
using System.Text.Json;
using PirateBrig.Broker.Maintenance;
using PirateBrig.Broker.Providers.Ssh;
using PirateBrig.Cli;
using PirateBrig.Core;
using PirateBrig.Tests;

namespace PirateBrig.IntegrationTests;

public class ApproverIndependenceTests
{
    private const string R = "ssh-host-1";
    private static readonly string C1 = new('a', 64);

    /// <summary>A host on the real SSH provider (scripted transport), with an operate credential and an open window.</summary>
    private static async Task<(TestBroker Broker, FakeSsh Ssh, string Workload)> ArrangeSshHostAsync(Action<PirateBrig.Broker.BrokerOptions>? options = null)
    {
        var ssh = new FakeSsh();
        ssh.Replies["containers"] = _ => FakeSsh.Ok($$"""{"containers":[{"nativeId":"{{C1}}","name":"web","state":"running","imageDigest":"sha256:{{new string('b', 64)}}","startedAt":"2026-11-25T08:00:00Z"}],"schema":1,"ok":true}""");
        var b = Maint.Arrange(options: options, ssh: _ => ssh);
        b.Runtime.Credentials.Register("cred-observe", "ssh-private-key", "observer", "synthetic-observe-key"u8.ToArray(), null);
        b.Runtime.Credentials.Register("cred-operate", "ssh-private-key", "operator", "synthetic-operate-key"u8.ToArray(), null);
        b.Runtime.Inventory.Import(new InventoryDocument(1,
        [
            new ImportResource(R, "SSH host", "linux", true,
                Endpoints: [new ImportEndpoint(R + "-ssh", "ssh", "fixture.example.invalid", ["192.0.2.50"], 22, SshLinuxProvider.Id, "pin-linux-01")],
                CredentialBindings: [new ImportBinding(R + "-ssh", "observe", "cred-observe"), new ImportBinding(R + "-ssh", "operate", "cred-operate")],
                RequestedCapabilities: ["docker.observe"]),
        ]), "test", null, false, b.Runtime.Credentials.References(), b.Runtime.Providers.Keys.ToHashSet());
        b.Grant(PirateBrig.Broker.Admin.RoleBundles.Observer.Concat(PirateBrig.Broker.Admin.RoleBundles.OperatorExtra), "id:" + R);
        return (b, ssh, await Maint.WorkloadIdAsync(b, "web", R));
    }

    [Fact]
    public async Task In_single_account_mode_the_owner_can_approve_a_plan_for_a_real_provider_and_the_other_gates_still_apply()
    {
        var (b, ssh, workload) = await ArrangeSshHostAsync();
        await using var _ = b;
        var created = await Maint.CreateAsync(b, "container.restart", $$"""{"workloadId":"{{workload}}"}""", resource: R);
        Assert.True(created.Ok, created.Error?.Code);
        var planId = created.Result!.Value.GetProperty("data").GetProperty("plan").GetProperty("id").GetString()!;
        var plan = Maint.Module(b).Store.GetPlan(planId)!;
        Assert.False(plan.InsecureFixtureOnly);

        // Nothing runs before approval, and a plan id without the reviewed digest approves nothing.
        Assert.Equal(ErrorCodes.ApprovalRequired, (await Maint.ExecuteAsync(b, planId)).Error!.Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await b.AdminCallAsync("admin.plan.approve", new { planId })).Error!.Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await b.AdminCallAsync("admin.plan.approve", new { planId, digest = "sha256:" + new string('0', 64) })).Error!.Code);
        Assert.DoesNotContain(ssh.Sent, s => s.Purpose == "operate");

        // The emergency stop still wins over an approval.
        Assert.True((await b.AdminCallAsync("admin.emergency.stop", new { engaged = true })).Ok);
        Assert.Equal(ErrorCodes.PolicyDenied, (await b.AdminCallAsync("admin.plan.approve", new { planId, digest = plan.Digest })).Error!.Code);
        Assert.True((await b.AdminCallAsync("admin.emergency.stop", new { engaged = false })).Ok);

        // This process is both the agent and the administrator (ADR 026). With the digest, the approval is accepted.
        var approval = await b.AdminCallAsync("admin.plan.approve", new { planId, digest = plan.Digest });
        Assert.True(approval.Ok, approval.Error?.Code);
        Assert.Equal("approved", Maint.Module(b).Store.GetPlan(planId)!.State);

        var status = JsonSerializer.Serialize(b.Runtime.Status());
        Assert.Contains("single-account", status);
        Assert.Contains("\"approverMayBeAgentIdentity\":true", status);
    }

    [Fact]
    public async Task In_a_separated_installation_an_agent_identity_can_never_approve()
    {
        // The administrator list names this account and the agent list does not, as on a server. A principal is still
        // bound to this account, which makes it an agent identity; its approval is refused whatever the target.
        var (b, ssh, workload) = await ArrangeSshHostAsync(o => { o.SingleAccountMode = false; o.AgentSids = ["S-1-5-21-1-2-3-1001"]; });
        await using var _ = b;
        Assert.NotNull(b.Runtime.Security.FindByIdentity(TestBroker.CurrentSid));
        var created = await Maint.CreateAsync(b, "container.restart", $$"""{"workloadId":"{{workload}}"}""", resource: R);
        Assert.True(created.Ok, created.Error?.Code);
        var planId = created.Result!.Value.GetProperty("data").GetProperty("plan").GetProperty("id").GetString()!;
        var digest = Maint.Module(b).Store.GetPlan(planId)!.Digest;

        Assert.Equal(ErrorCodes.PolicyDenied, (await b.AdminCallAsync("admin.plan.approve", new { planId, digest })).Error!.Code);
        Assert.Equal(ErrorCodes.ApprovalRequired, (await Maint.ExecuteAsync(b, planId)).Error!.Code);
        Assert.DoesNotContain(ssh.Sent, s => s.Purpose == "operate");
        Assert.Contains("\"approverMayBeAgentIdentity\":false", JsonSerializer.Serialize(b.Runtime.Status()));

        // A synthetic target is no exception.
        var fixturePlan = await Maint.PlanAsync(b);
        var fixtureDigest = Maint.Module(b).Store.GetPlan(fixturePlan)!.Digest;
        Assert.Equal(ErrorCodes.PolicyDenied, (await b.AdminCallAsync("admin.plan.approve", new { planId = fixturePlan, digest = fixtureDigest })).Error!.Code);
    }
    [Fact]
    public async Task A_plan_on_a_credentialed_provider_needs_an_operate_credential_and_records_its_generation()
    {
        var (b, _, workload) = await ArrangeSshHostAsync();
        await using var __ = b;
        b.Runtime.Credentials.Revoke("cred-operate");
        Assert.Equal(ErrorCodes.CredentialUnavailable, (await Maint.CreateAsync(b, "container.restart", $$"""{"workloadId":"{{workload}}"}""", resource: R)).Error!.Code);

        b.Runtime.Credentials.Register("cred-operate", "ssh-private-key", "operator", "synthetic-operate-key-2"u8.ToArray(), null);
        var created = await Maint.CreateAsync(b, "container.restart", $$"""{"workloadId":"{{workload}}"}""", resource: R);
        var planId = created.Result!.Value.GetProperty("data").GetProperty("plan").GetProperty("id").GetString()!;
        // Rotating the write credential after planning invalidates the plan.
        b.Runtime.Credentials.Register("cred-operate", "ssh-private-key", "operator", "synthetic-operate-key-3"u8.ToArray(), null);
        var v = await b.DataAsync("plan_validate", $$"""{"planId":"{{planId}}"}""");
        Assert.Contains(v.GetProperty("checks").EnumerateArray(), c => c.GetProperty("name").GetString() == "credential_generation" && c.GetProperty("status").GetString() == "failed");
        Assert.True(v.GetProperty("newPlanRequired").GetBoolean());
    }
}

public class CliApprovalTests
{
    private sealed class Transport(BrokerClient client) : IAdminTransport
    {
        public string? Session { get => client.Session; set => client.Session = value; }
        public Task<IpcResponse> SendAsync(string method, JsonElement parameters, CancellationToken ct) => client.SendAsync(method, parameters, ct);
    }

    private sealed class Prompt(Func<string?> answer) : ISecretPrompt
    {
        public byte[]? ReadHidden(string label) => answer() is { } a ? Encoding.UTF8.GetBytes(a) : null;
    }

    private static async Task<(int Code, string Output)> RunAsync(TestBroker b, Func<string?> answer, params string[] args)
    {
        await using var client = await b.AdminAsync();
        var writer = new StringWriter();
        return (await new AdminCli(new Transport(client), writer, new Prompt(answer)).RunAsync(args, CancellationToken.None), writer.ToString());
    }

    [Fact]
    public async Task The_cli_shows_the_canonical_plan_and_approves_only_after_the_digest_is_typed_back()
    {
        await using var b = Maint.Arrange();
        var planId = await Maint.PlanAsync(b);
        var digest = Maint.Module(b).Store.GetPlan(planId)!.Digest;

        var (wrongCode, wrongOut) = await RunAsync(b, () => "not-the-dig", "plan", "approve", planId);
        Assert.Equal(1, wrongCode);
        Assert.Contains("nothing was approved", wrongOut);
        Assert.Equal("awaiting_approval", Maint.Module(b).Store.GetPlan(planId)!.State);

        // The fixed prefix alone, or a short fragment, is not a confirmation.
        Assert.Equal(1, (await RunAsync(b, () => "sha256:", "plan", "approve", planId)).Code);
        Assert.Equal(1, (await RunAsync(b, () => digest[7..15], "plan", "approve", planId)).Code);
        var (noConsole, _) = await RunAsync(b, () => null, "plan", "approve", planId);
        Assert.Equal(2, noConsole);
        Assert.Equal("awaiting_approval", Maint.Module(b).Store.GetPlan(planId)!.State);

        var (code, output) = await RunAsync(b, () => digest[7..19], "plan", "approve", planId);
        Assert.Equal(0, code);
        Assert.Contains("\"nativeSubject\"", output);       // the canonical document was displayed
        Assert.Contains("container.restart", output);
        Assert.Contains("\"singleUse\": true", output);
        Assert.Equal("approved", Maint.Module(b).Store.GetPlan(planId)!.State);

        var op = Maint.OperationId(await Maint.ExecuteAsync(b, planId));
        Assert.Equal("succeeded", Maint.State(await Maint.WaitAsync(b, op)));
        var (showCode, shown) = await RunAsync(b, () => null, "operation", "show", op);
        Assert.Equal(0, showCode);
        Assert.Contains("passed", shown);
    }

    [Fact]
    public async Task Emergency_stop_and_reconcile_are_available_from_the_cli()
    {
        await using var b = Maint.Arrange();
        b.Runtime.Fixture!.Host(Maint.L).ActionScript.Enqueue("no-effect-unknown");
        var op = Maint.OperationId(await Maint.ExecuteAsync(b, await Maint.ApprovedPlanAsync(b)));
        Assert.Equal("needs_attention", Maint.State(await Maint.WaitAsync(b, op)));
        Assert.Equal(0, (await RunAsync(b, () => null, "operation", "reconcile", op, "failed")).Code);
        Assert.Equal("failed", Maint.Module(b).Store.GetOperation(op)!.State);

        var (code, output) = await RunAsync(b, () => null, "emergency", "stop");
        Assert.Equal(0, code);
        Assert.Contains("\"engaged\": true", output);
        Assert.True(Maint.Module(b).Store.EmergencyStopEngaged);
        Assert.Equal(0, (await RunAsync(b, () => null, "emergency", "resume")).Code);
        Assert.False(Maint.Module(b).Store.EmergencyStopEngaged);
    }
}
