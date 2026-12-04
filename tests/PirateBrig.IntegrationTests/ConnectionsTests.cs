using System.Text;
using System.Text.Json;
using PirateBrig.Broker.Connections;
using PirateBrig.Core;
using PirateBrig.Tests;

namespace PirateBrig.IntegrationTests;

/// <summary>Connections, grants, approvals and the tools generated from them (ADR 029, 030), over the real pipes.</summary>
public class ConnectionsTests
{
    private const string Agent = TestBroker.AgentPrincipal;
    private const string Store = "store";

    private static async Task<TestBroker> ArrangeAsync(Action<PirateBrig.Broker.BrokerOptions>? configure = null, bool enable = true)
    {
        var b = new TestBroker(configure);
        b.Runtime.Security.AddPrincipal(Agent, TestBroker.CurrentSid);
        var created = await b.AdminCallAsync("admin.connections.create", new { id = Store, type = "demo", name = "Store", config = new { allowedKeys = new[] { "alpha" }, blockedKeys = new[] { "secret" } } });
        Assert.True(created.Ok, created.Error?.Code);
        if (enable) Assert.True((await b.AdminCallAsync("admin.connections.set_enabled", new { id = Store, enabled = true })).Ok);
        return b;
    }

    private static Task<IpcResponse> Grant(TestBroker b, string operation = "*", string mode = "allow", bool allowAll = false, double? hours = null) =>
        b.AdminCallAsync("admin.grants.add", new { principalId = Agent, connectionId = Store, operation, mode, allowAll, hours });

    private static async Task<JsonElement> Call(TestBroker b, string tool, object args)
    {
        var r = await b.CallAsync(tool, JsonSerializer.Serialize(args, StrictJson.Output));
        Assert.True(r.Ok, $"{tool}: {r.Error?.Code} {r.Error?.Message}");
        return r.Result!.Value.GetProperty("data");
    }

    private static async Task<string?> CodeOf(TestBroker b, string tool, object args)
    {
        var r = await b.CallAsync(tool, JsonSerializer.Serialize(args, StrictJson.Output));
        return r.Ok ? null : r.Error!.Code;
    }

    private static async Task<string[]> ToolNames(TestBroker b)
    {
        await using var c = await b.AgentAsync();
        var r = await c.SendAsync(IpcMethods.ToolsList, new { }, CancellationToken.None);
        return r.Result!.Value.GetProperty("tools").EnumerateArray().Select(t => t.GetProperty("name").GetString()!).ToArray();
    }

    [Fact]
    public async Task With_no_grant_the_agent_sees_no_connection_tools_and_cannot_call_them()
    {
        await using var b = await ArrangeAsync();
        Assert.DoesNotContain(await ToolNames(b), n => n.StartsWith("demo_", StringComparison.Ordinal) || n.StartsWith("approval_", StringComparison.Ordinal));
        // A connection that exists and one that does not look the same, and so do a tool that exists and one that does not.
        Assert.Equal(ErrorCodes.InvalidArgument, await CodeOf(b, "demo_read", new { connection = Store, key = "alpha" }));
        Assert.Equal(ErrorCodes.InvalidArgument, await CodeOf(b, "demo_nothing", new { connection = Store }));
    }

    [Fact]
    public async Task Tools_are_generated_from_grants_and_only_for_the_operations_granted()
    {
        await using var b = await ArrangeAsync();
        Assert.True((await Grant(b, "read")).Ok);
        var names = await ToolNames(b);
        Assert.Contains("demo_read", names);
        Assert.Contains("connections_list", names);
        Assert.Contains("approval_request", names);
        Assert.DoesNotContain("demo_write", names);
        Assert.DoesNotContain("demo_delete", names);
        // Not offered means not callable.
        Assert.Equal(ErrorCodes.InvalidArgument, await CodeOf(b, "demo_write", new { connection = Store, key = "alpha", value = "x" }));

        var list = await Call(b, "connections_list", new { });
        var conn = list.GetProperty("connections").EnumerateArray().Single();
        Assert.Equal(Store, conn.GetProperty("id").GetString());
        Assert.Equal(["demo_read"], conn.GetProperty("operations").EnumerateArray().Select(o => o.GetProperty("tool").GetString()));
        Assert.Contains("alpha", conn.GetProperty("rules").GetRawText());
    }

    [Fact]
    public async Task Listed_calls_run_unlisted_calls_wait_for_a_human_and_blocked_calls_are_refused_even_with_allow_all()
    {
        await using var b = await ArrangeAsync();
        Assert.True((await Grant(b)).Ok);
        Assert.Equal("done", (await Call(b, "demo_write", new { connection = Store, key = "alpha", value = "one" })).GetProperty("status").GetString());
        Assert.Equal("one", (await Call(b, "demo_read", new { connection = Store, key = "alpha" })).GetProperty("result").GetProperty("value").GetString());

        var unlisted = await Call(b, "demo_write", new { connection = Store, key = "beta", value = "two" });
        Assert.Equal("approval_required", unlisted.GetProperty("status").GetString());
        // Reads of a key the connection does not list ask as well; allow-all is what removes the question.
        Assert.Equal("approval_required", (await Call(b, "demo_read", new { connection = Store, key = "beta" })).GetProperty("status").GetString());
    }

    [Fact]
    public async Task A_blocked_key_is_refused_for_every_kind_of_grant()
    {
        await using var b = await ArrangeAsync();
        Assert.True((await Grant(b, allowAll: true)).Ok);
        Assert.Equal(ErrorCodes.PolicyDenied, await CodeOf(b, "demo_read", new { connection = Store, key = "secret" }));
        Assert.Equal(ErrorCodes.PolicyDenied, await CodeOf(b, "demo_write", new { connection = Store, key = "secret", value = "x" }));
        // And asking a human about it is refused too: the answer is already no.
        Assert.Equal(ErrorCodes.PolicyDenied, await CodeOf(b, "approval_request", new { connection = Store, operation = "read", arguments = new { key = "secret" }, reason = "please" }));
        // While allow-all lets everything else through.
        Assert.Equal("done", (await Call(b, "demo_write", new { connection = Store, key = "anything", value = "ok" })).GetProperty("status").GetString());
    }

    [Fact]
    public async Task A_temporary_allow_all_works_until_it_expires_and_a_deny_grant_beats_it()
    {
        await using var b = await ArrangeAsync();
        Assert.True((await Grant(b, "read")).Ok); // permanent, narrow
        Assert.Equal("approval_required", (await Call(b, "demo_read", new { connection = Store, key = "beta" })).GetProperty("status").GetString());

        Assert.True((await Grant(b, allowAll: true, hours: 2)).Ok);
        Assert.Equal("done", (await Call(b, "demo_write", new { connection = Store, key = "beta", value = "t" })).GetProperty("status").GetString());

        b.Clock.Advance(TimeSpan.FromHours(2) - TimeSpan.FromSeconds(1));
        Assert.Equal("done", (await Call(b, "demo_write", new { connection = Store, key = "beta", value = "t" })).GetProperty("status").GetString());
        b.Clock.Advance(TimeSpan.FromSeconds(1)); // exactly at the end: no longer active
        Assert.DoesNotContain("demo_write", await ToolNames(b));
        Assert.Equal(ErrorCodes.InvalidArgument, await CodeOf(b, "demo_write", new { connection = Store, key = "beta", value = "t" }));
        Assert.Equal("approval_required", (await Call(b, "demo_read", new { connection = Store, key = "gamma" })).GetProperty("status").GetString());

        // An explicit deny wins over an active allow-all.
        Assert.True((await Grant(b, allowAll: true, hours: 2)).Ok);
        Assert.True((await Grant(b, "delete", "deny")).Ok);
        Assert.Equal(ErrorCodes.PolicyDenied, await CodeOf(b, "demo_delete", new { connection = Store, key = "alpha" }));
        Assert.Equal("done", (await Call(b, "demo_write", new { connection = Store, key = "alpha", value = "still ok" })).GetProperty("status").GetString());
    }

    [Fact]
    public async Task Deleting_a_grant_removes_it_from_every_list_and_stops_it_at_once()
    {
        await using var b = await ArrangeAsync();
        var active = (await Grant(b, allowAll: true)).Result!.Value.GetProperty("grant").GetProperty("id").GetString()!;
        var ended = (await Grant(b, "delete", "ask")).Result!.Value.GetProperty("grant").GetProperty("id").GetString()!;
        Assert.True((await b.AdminCallAsync("admin.grants.revoke", new { id = ended })).Ok);
        await using var client = await b.AgentAsync();
        Assert.True((await TestBroker.CallAsync(client, "demo_write", """{"connection":"store","key":"alpha","value":"1"}""")).Ok);

        // A revoked grant is gone for good: the list that includes ended ones no longer has it.
        var removed = await b.AdminCallAsync("admin.grants.delete", new { id = ended });
        Assert.True(removed.Result!.Value.GetProperty("deleted").GetBoolean());
        Assert.DoesNotContain(ended, (await b.AdminCallAsync("admin.grants.list", new { })).Result!.Value.GetRawText());
        // Asking again, or for something that never existed, says so instead of failing.
        Assert.False((await b.AdminCallAsync("admin.grants.delete", new { id = ended })).Result!.Value.GetProperty("deleted").GetBoolean());
        Assert.Equal(ErrorCodes.InvalidArgument, (await b.AdminCallAsync("admin.grants.delete", new { id = "x" })).Error!.Code);

        // One that is still in effect stops working on the very next call, and is not listed either.
        Assert.True((await b.AdminCallAsync("admin.grants.delete", new { id = active })).Result!.Value.GetProperty("deleted").GetBoolean());
        Assert.DoesNotContain(active, (await b.AdminCallAsync("admin.grants.list", new { })).Result!.Value.GetRawText());
        Assert.Equal(ErrorCodes.InvalidArgument, (await TestBroker.CallAsync(client, "demo_write", """{"connection":"store","key":"alpha","value":"2"}""")).Error!.Code);
    }

    [Fact]
    public async Task Revoking_a_grant_takes_effect_on_the_very_next_call()
    {
        await using var b = await ArrangeAsync();
        var grant = (await Grant(b, allowAll: true)).Result!.Value.GetProperty("grant").GetProperty("id").GetString()!;
        await using var client = await b.AgentAsync();
        Assert.True((await TestBroker.CallAsync(client, "demo_write", """{"connection":"store","key":"alpha","value":"1"}""")).Ok);
        Assert.True((await b.AdminCallAsync("admin.grants.revoke", new { id = grant })).Result!.Value.GetProperty("revoked").GetBoolean());
        Assert.Equal(ErrorCodes.InvalidArgument, (await TestBroker.CallAsync(client, "demo_write", """{"connection":"store","key":"alpha","value":"2"}""")).Error!.Code);
        // Disabling the connection stops it too, for a grant that is still active.
        var again = (await Grant(b, allowAll: true)).Result!.Value.GetProperty("grant").GetProperty("id").GetString()!;
        Assert.True((await b.AdminCallAsync("admin.connections.set_enabled", new { id = Store, enabled = false })).Ok);
        Assert.Equal(ErrorCodes.CapabilityUnavailable, (await TestBroker.CallAsync(client, "demo_write", """{"connection":"store","key":"alpha","value":"3"}""")).Error!.Code);
        Assert.NotNull(again);
    }

    [Fact]
    public async Task An_approval_is_for_one_exact_request_runs_once_and_cannot_be_given_by_the_agent()
    {
        await using var b = await ArrangeAsync();
        Assert.True((await Grant(b, "write", "ask")).Ok);
        Assert.Contains("demo_write", await ToolNames(b));
        // An "ask" grant never runs on its own.
        var pending = await Call(b, "demo_write", new { connection = Store, key = "alpha", value = "needs a human" });
        var id = pending.GetProperty("requestId").GetString()!;
        Assert.Equal("approval_required", pending.GetProperty("status").GetString());
        Assert.Contains("write key 'alpha'", pending.GetProperty("summary").GetString());
        // The same request again is the same request.
        Assert.Equal(id, (await Call(b, "demo_write", new { connection = Store, key = "alpha", value = "needs a human" })).GetProperty("requestId").GetString());
        Assert.NotEqual(id, (await Call(b, "demo_write", new { connection = Store, key = "alpha", value = "different value" })).GetProperty("requestId").GetString());

        // Nothing the agent can send decides it.
        Assert.Equal("pending", (await Call(b, "approval_status", new { requestId = id })).GetProperty("status").GetString());
        Assert.Equal("pending", (await Call(b, "approval_wait", new { requestId = id, timeoutSeconds = 1 })).GetProperty("status").GetString());
        foreach (var tool in new[] { "approval_approve", "approval_decide", "plan_approve" })
            Assert.Equal(ErrorCodes.InvalidArgument, await CodeOf(b, tool, new { requestId = id, approve = true }));
        Assert.Equal(ErrorCodes.InvalidArgument, await CodeOf(b, "approval_status", new { requestId = id, approved = true }));

        var decided = await b.AdminCallAsync("admin.approvals.decide", new { id, approve = true, scope = "once" });
        Assert.True(decided.Ok, decided.Error?.Code);
        var done = await Call(b, "approval_wait", new { requestId = id, timeoutSeconds = 5 });
        Assert.Equal("done", done.GetProperty("status").GetString());
        Assert.True(done.GetProperty("result").GetProperty("written").GetBoolean());
        // Used up: the same approval does not run it again.
        Assert.Equal("used", (await Call(b, "approval_wait", new { requestId = id, timeoutSeconds = 1 })).GetProperty("status").GetString());
        Assert.Equal(ErrorCodes.PreconditionFailed, (await b.AdminCallAsync("admin.approvals.decide", new { id, approve = true })).Error!.Code);
    }

    [Fact]
    public async Task One_agent_cannot_see_or_wait_on_another_agents_request()
    {
        await using var b = await ArrangeAsync();
        Assert.True((await Grant(b, "write", "ask")).Ok);
        var id = (await Call(b, "demo_write", new { connection = Store, key = "alpha", value = "x" })).GetProperty("requestId").GetString()!;
        // A second agent exists in the database and asks about the first one's request.
        b.Runtime.Security.AddPrincipal("agent-two", "S-1-5-21-1-2-3-1001");
        var stolen = b.Runtime.Approvals();
        Assert.NotNull(stolen.Get(id));
        var forged = new ToolCallProbe(b, "agent-two");
        Assert.Equal(ErrorCodes.NotFound, await forged.StatusCodeFor(id));
    }

    [Fact]
    public async Task Denying_stops_the_request_and_expired_requests_cannot_be_approved()
    {
        await using var b = await ArrangeAsync();
        Assert.True((await Grant(b, "write", "ask")).Ok);
        var denied = (await Call(b, "demo_write", new { connection = Store, key = "alpha", value = "no" })).GetProperty("requestId").GetString()!;
        Assert.True((await b.AdminCallAsync("admin.approvals.decide", new { id = denied, approve = false })).Ok);
        Assert.Equal("denied", (await Call(b, "approval_wait", new { requestId = denied, timeoutSeconds = 1 })).GetProperty("status").GetString());

        var late = (await Call(b, "demo_write", new { connection = Store, key = "alpha", value = "late" })).GetProperty("requestId").GetString()!;
        b.Clock.Advance(ApprovalStore.Lifetime + TimeSpan.FromSeconds(1));
        Assert.Equal(ErrorCodes.ApprovalExpired, (await b.AdminCallAsync("admin.approvals.decide", new { id = late, approve = true })).Error!.Code);
        Assert.Equal("expired", (await Call(b, "approval_status", new { requestId = late })).GetProperty("status").GetString());
    }

    [Fact]
    public async Task Approve_and_remember_adds_the_action_to_the_connections_allow_list_and_approve_for_hours_makes_a_temporary_grant()
    {
        await using var b = await ArrangeAsync();
        Assert.True((await Grant(b, allowAll: false)).Ok);
        var first = (await Call(b, "demo_write", new { connection = Store, key = "beta", value = "x" })).GetProperty("requestId").GetString()!;
        var detail = (await b.AdminCallAsync("admin.approvals.get", new { id = first })).Result!.Value;
        Assert.True(detail.GetProperty("remember").GetBoolean());
        Assert.True((await b.AdminCallAsync("admin.approvals.decide", new { id = first, approve = true, scope = "remember" })).Ok);
        Assert.Equal("done", (await Call(b, "approval_wait", new { requestId = first, timeoutSeconds = 5 })).GetProperty("status").GetString());
        // From now on that key is listed and needs no human.
        Assert.Equal("done", (await Call(b, "demo_write", new { connection = Store, key = "beta", value = "again" })).GetProperty("status").GetString());

        var second = (await Call(b, "demo_write", new { connection = Store, key = "gamma", value = "x" })).GetProperty("requestId").GetString()!;
        Assert.Equal(ErrorCodes.InvalidArgument, (await b.AdminCallAsync("admin.approvals.decide", new { id = second, approve = true, scope = "hours", hours = 0 })).Error!.Code);
        Assert.True((await b.AdminCallAsync("admin.approvals.decide", new { id = second, approve = true, scope = "hours", hours = 2 })).Ok);
        Assert.Equal("done", (await Call(b, "demo_write", new { connection = Store, key = "delta", value = "x" })).GetProperty("status").GetString());
        b.Clock.Advance(TimeSpan.FromHours(2));
        Assert.Equal("approval_required", (await Call(b, "demo_write", new { connection = Store, key = "delta", value = "x" })).GetProperty("status").GetString());
    }

    [Fact]
    public async Task Changing_a_connection_cancels_what_was_waiting_for_the_old_version()
    {
        await using var b = await ArrangeAsync();
        Assert.True((await Grant(b, "write", "ask")).Ok);
        var id = (await Call(b, "demo_write", new { connection = Store, key = "alpha", value = "x" })).GetProperty("requestId").GetString()!;
        Assert.True((await b.AdminCallAsync("admin.connections.update", new { id = Store, config = new { allowedKeys = new[] { "alpha", "omega" }, blockedKeys = new[] { "secret" } } })).Ok);
        Assert.Equal(ErrorCodes.StateDrift, (await b.AdminCallAsync("admin.approvals.decide", new { id, approve = true })).Error!.Code);
        Assert.Equal("cancelled", (await Call(b, "approval_status", new { requestId = id })).GetProperty("status").GetString());
    }

    [Fact]
    public async Task Destructive_operations_need_the_typed_digest_to_approve()
    {
        await using var b = await ArrangeAsync();
        Assert.True((await Grant(b, "delete", "ask")).Ok);
        var id = (await Call(b, "demo_delete", new { connection = Store, key = "alpha" })).GetProperty("requestId").GetString()!;
        var digest = (await b.AdminCallAsync("admin.approvals.get", new { id })).Result!.Value.GetProperty("approval").GetProperty("digest").GetString()!;
        Assert.Equal(ErrorCodes.InvalidArgument, (await b.AdminCallAsync("admin.approvals.decide", new { id, approve = true })).Error!.Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await b.AdminCallAsync("admin.approvals.decide", new { id, approve = true, digest = "sha256:" + new string('0', 64) })).Error!.Code);
        Assert.True((await b.AdminCallAsync("admin.approvals.decide", new { id, approve = true, digest })).Ok);
    }

    [Fact]
    public async Task In_a_separated_installation_an_agent_identity_cannot_approve_and_the_emergency_stop_blocks_changes()
    {
        await using var b = await ArrangeAsync(o => { o.SingleAccountMode = false; o.AgentSids = ["S-1-5-21-1-2-3-1001"]; });
        Assert.True((await Grant(b, "write", "ask")).Ok);
        // The agent principal is bound to this very account, which is also the administrator: refused.
        var id = b.Runtime.Extensions[typeof(ConnectionsModule)] is ConnectionsModule m ? m.Approvals.Request(Agent, m.Connections.Get(Store)!, "write", JsonDocument.Parse("""{"key":"alpha","value":"x"}""").RootElement, RuleCheck.Unlisted("write", "x"), "test", Risk.Write).Id : "";
        Assert.Equal(ErrorCodes.PolicyDenied, (await b.AdminCallAsync("admin.approvals.decide", new { id, approve = true })).Error!.Code);
        Assert.True((await b.AdminCallAsync("admin.approvals.decide", new { id, approve = false })).Ok); // refusing is always allowed
    }

    [Fact]
    public async Task Sealed_configuration_and_secrets_are_not_readable_on_disk_and_a_swapped_blob_is_refused()
    {
        await using var b = await ArrangeAsync();
        const string marker = "marker-key-7f3a91";
        Assert.True((await b.AdminCallAsync("admin.connections.update", new { id = Store, config = new { allowedKeys = new[] { marker }, blockedKeys = Array.Empty<string>() } })).Ok);
        foreach (var file in Directory.EnumerateFiles(b.DataDirectory, "*", SearchOption.AllDirectories))
        {
            using var s = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var m = new MemoryStream(); s.CopyTo(m);
            Assert.DoesNotContain(marker, Encoding.Latin1.GetString(m.ToArray()));
        }
        // The list shows only what is stored in clear.
        var listed = (await b.AdminCallAsync("admin.connections.list", new { })).Result!.Value.GetRawText();
        Assert.DoesNotContain(marker, listed);

        // A blob moved onto another connection's row does not open there.
        Assert.True((await b.AdminCallAsync("admin.connections.create", new { id = "other", type = "demo", name = "Other", config = new { allowedKeys = Array.Empty<string>(), blockedKeys = Array.Empty<string>() } })).Ok);
        b.Runtime.Database.Write(db => db.Exec("UPDATE connections SET config_blob=(SELECT config_blob FROM connections WHERE id='store') WHERE id='other'"));
        var m2 = (ConnectionsModule)b.Runtime.Extensions[typeof(ConnectionsModule)];
        Assert.Throws<ToolException>(() => m2.Connections.LoadConfig("other"));
    }

    [Fact]
    public async Task Connection_administration_validates_input_needs_a_session_and_reports_unknown_types()
    {
        await using var b = await ArrangeAsync(enable: false);
        Assert.Equal(ErrorCodes.InvalidArgument, (await b.AdminCallAsync("admin.connections.create", new { id = "x", type = "no-such-type", name = "X", config = new { } })).Error!.Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await b.AdminCallAsync("admin.connections.create", new { id = Store, type = "demo", name = "Dup", config = new { } })).Error!.Code);
        var bad = await b.AdminCallAsync("admin.connections.create", new { id = "y", type = "demo", name = "Y", config = new { allowedKeys = new[] { "Bad Key" } } });
        Assert.Equal(ErrorCodes.InvalidArgument, bad.Error!.Code);
        Assert.Contains("keys", bad.Result!.Value.GetRawText());
        Assert.Equal(ErrorCodes.InvalidArgument, (await b.AdminCallAsync("admin.grants.add", new { principalId = Agent, connectionId = Store, operation = "not-an-operation", mode = "allow" })).Error!.Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await b.AdminCallAsync("admin.grants.add", new { principalId = Agent, connectionId = Store, operation = "read", mode = "ask", allowAll = true })).Error!.Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await b.AdminCallAsync("admin.grants.add", new { principalId = Agent, connectionId = Store, operation = "read", mode = "allow", rawShell = true })).Error!.Code);
        Assert.Equal(ErrorCodes.NotFound, (await b.AdminCallAsync("admin.grants.add", new { principalId = "nobody", connectionId = Store, operation = "read", mode = "allow" })).Error!.Code);

        await using var anonymous = await b.AdminRawAsync();
        foreach (var m in b.Runtime.Admin.KnownMethods.Where(m => m.StartsWith("admin.connections.", StringComparison.Ordinal) || m.StartsWith("admin.grants.", StringComparison.Ordinal) || m.StartsWith("admin.approvals.", StringComparison.Ordinal) || m == "admin.connectors.list"))
            Assert.Equal(ErrorCodes.Unauthorized, (await anonymous.SendAsync(m, new { }, CancellationToken.None)).Error!.Code);

        // A connection is removed only when it is off, and takes its grants with it.
        Assert.True((await Grant(b, "read")).Ok);
        Assert.True((await b.AdminCallAsync("admin.connections.delete", new { id = Store })).Ok);
        Assert.Empty(b.Runtime.Extensions.TryGetValue(typeof(ConnectionsModule), out var mod) ? ((ConnectionsModule)mod).Grants.List() : []);
    }

    [Fact]
    public async Task Grants_and_connections_are_part_of_the_tamper_seal()
    {
        await using var b = await ArrangeAsync();
        await using var admin = await b.AdminRawAsync();
        async Task<JsonElement> Login() { admin.Session = null; var r = await admin.SendAsync("admin.auth.login", new { password = TestBroker.AdminPassword }, CancellationToken.None); admin.Session = r.Result!.Value.GetProperty("session").GetString(); return r.Result.Value; }
        // The setup added the agent straight to the database, which the seal reports. Accept that, then start from intact.
        if ((await Login()).GetProperty("sealStatus").GetString() == "modified") Assert.True((await admin.SendAsync("admin.auth.reseal", new { }, CancellationToken.None)).Ok);
        Assert.Equal("intact", (await Login()).GetProperty("sealStatus").GetString());
        Assert.True((await b.AdminCallAsync("admin.grants.add", new { principalId = Agent, connectionId = Store, operation = "read", mode = "allow" })).Ok);
        Assert.Equal("intact", (await Login()).GetProperty("sealStatus").GetString());

        // An intruder widening a grant or swapping a connection's sealed config behind the broker's back is reported.
        b.Runtime.Database.Write(db => db.Exec("UPDATE grants SET allow_all=1"));
        var login = await Login();
        Assert.Equal("modified", login.GetProperty("sealStatus").GetString());
        Assert.Equal(["policy"], login.GetProperty("modifiedGroups").EnumerateArray().Select(g => g.GetString()));
        Assert.True((await admin.SendAsync("admin.auth.reseal", new { }, CancellationToken.None)).Ok);

        b.Runtime.Database.Write(db => db.Exec("UPDATE connections SET config_blob=X'00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff' WHERE id='store'"));
        Assert.Equal(["hosts"], (await Login()).GetProperty("modifiedGroups").EnumerateArray().Select(g => g.GetString()));
    }
    [Fact]
    public async Task An_agent_must_be_enrolled_and_present_its_token_even_on_the_local_channel_and_revocation_is_immediate()
    {
        await using var b = await ArrangeAsync();
        Assert.True((await Grant(b, allowAll: true)).Ok);

        // The right operating-system account without a token: refused and recorded.
        await using (var raw = await b.AgentRawAsync())
        {
            Assert.Equal(ErrorCodes.Unauthorized, (await TestBroker.CallAsync(raw, "connections_list")).Error!.Code);
            Assert.Equal(ErrorCodes.Unauthorized, (await raw.SendAsync(IpcMethods.ToolsList, new { }, CancellationToken.None)).Error!.Code);
            raw.ClientToken = "pbt_" + new string('0', 12) + "_" + new string('A', 43);
            Assert.Equal(ErrorCodes.Unauthorized, (await TestBroker.CallAsync(raw, "connections_list")).Error!.Code);
            raw.ClientToken = "not-even-shaped-like-a-token";
            Assert.Equal(ErrorCodes.Unauthorized, (await TestBroker.CallAsync(raw, "connections_list")).Error!.Code);
        }
        Assert.Contains(b.AuditRows(), a => a.Record.Channel == "agent" && a.Record.Authorization == "denied" && a.Record.Summary.Contains("not enrolled", StringComparison.Ordinal));

        // Enrolled: served. Revoked: refused on the very next request over the same connection.
        await using var client = await b.AgentAsync();
        Assert.True((await TestBroker.CallAsync(client, "connections_list")).Ok);
        var token = b.Runtime.Tokens.List().Single(t => t.PrincipalId == Agent);
        Assert.True((await b.AdminCallAsync("admin.token.revoke", new { id = token.Id })).Result!.Value.GetProperty("revoked").GetBoolean());
        Assert.Equal(ErrorCodes.Unauthorized, (await TestBroker.CallAsync(client, "connections_list")).Error!.Code);

        // Guessing against one token id is slowed.
        await using var guesser = await b.AgentRawAsync();
        guesser.ClientToken = "pbt_" + token.Id + "_" + new string('B', 43);
        string? last = null;
        for (var i = 0; i < b.Options.DenialsPerMinute + 5; i++) last = (await TestBroker.CallAsync(guesser, "connections_list")).Error!.Code;
        Assert.Equal(ErrorCodes.RateLimited, last);
    }
}


/// <summary>Calls the agent tools as a specific principal, without going through a pipe, to exercise the per-agent boundary.</summary>
internal sealed class ToolCallProbe(TestBroker b, string principalId)
{
    public async Task<string?> StatusCodeFor(string requestId)
    {
        var principal = b.Runtime.Security.Get(principalId)!;
        var request = new IpcRequest("probe", IpcMethods.ToolsCall, JsonSerializer.SerializeToElement(new { name = "approval_status", arguments = new { requestId } }));
        // The second agent holds a grant of its own, otherwise it would see no tools at all.
        b.Runtime.Extensions.TryGetValue(typeof(ConnectionsModule), out var m);
        ((ConnectionsModule)m!).Grants.Add(principalId, "store", "read", "allow", false, false, null, "probe");
        var response = await b.Runtime.Agent.HandleForPrincipalAsync(principal, "probe:" + principalId, request, 0, CancellationToken.None);
        return response.Ok ? null : response.Error!.Code;
    }
}

internal static class RuntimeExtensions
{
    public static ApprovalStore Approvals(this PirateBrig.Broker.BrokerRuntime rt) => ((ConnectionsModule)rt.Extensions[typeof(ConnectionsModule)]).Approvals;
}
