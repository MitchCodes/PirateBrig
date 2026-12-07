using System.Text.Json;
using PirateBrig.Broker.Chat;
using PirateBrig.Broker.Connections;
using PirateBrig.Core;
using PirateBrig.Tests;

namespace PirateBrig.IntegrationTests;

/// <summary>
/// Approving in Slack and Discord (ADR 031). The real transports run against local fake services, so what is verified is the
/// broker's side: who is believed, what a button may do, and what is recorded. Nothing here reaches Slack or Discord.
/// </summary>
public class ChatApprovalTests
{
    private const string Agent = TestBroker.AgentPrincipal;
    private const string Store = "store";
    private const string SlackChannel = "C0CHANNEL1";
    private const string SlackApprover = "U0APPROVER1";
    private const string SlackOther = "U0SOMEONE2";
    private const string DiscordChannel = "1400000000000000001";
    private const string DiscordApprover = "1500000000000000001";
    private const string DiscordOther = "1500000000000000002";

    private static async Task<TestBroker> ArrangeAsync(ChatEndpoints endpoints)
    {
        var b = new TestBroker(o => { o.ChatEndpointsOverride = endpoints; o.DenialsPerMinute = 1000; });
        b.Runtime.Security.AddPrincipal(Agent, TestBroker.CurrentSid);
        Assert.True((await b.AdminCallAsync("admin.connections.create", new { id = Store, type = "demo", name = "Store", config = new { allowedKeys = new[] { "alpha" }, blockedKeys = new[] { "secret" } } })).Ok);
        Assert.True((await b.AdminCallAsync("admin.connections.set_enabled", new { id = Store, enabled = true })).Ok);
        foreach (var op in new[] { "write", "delete", "read" })
            Assert.True((await b.AdminCallAsync("admin.grants.add", new { principalId = Agent, connectionId = Store, operation = op, mode = "ask", allowAll = false, hours = (double?)null })).Ok);
        return b;
    }

    private static Task<IpcResponse> SetSlack(TestBroker b, string[]? approvers = null, string maxRisk = "write", bool enabled = true, string? appToken = null, string? botToken = null) =>
        b.AdminCallAsync("admin.chat.set", new { kind = "slack", enabled, botToken = botToken ?? FakeSlack.BotToken, appToken = appToken ?? FakeSlack.AppToken, channel = SlackChannel, approvers = approvers ?? [SlackApprover], maxRisk });

    private static Task<IpcResponse> SetDiscord(TestBroker b, string[]? approvers = null, string maxRisk = "write", bool enabled = true, string? botToken = null, bool standing = false) =>
        b.AdminCallAsync("admin.chat.set", new { kind = "discord", enabled, botToken = botToken ?? FakeDiscord.BotToken, channel = DiscordChannel, approvers = approvers ?? [DiscordApprover], maxRisk, standing });

    private static async Task<JsonElement> Channel(TestBroker b, string kind)
    {
        var r = await b.AdminCallAsync("admin.chat.get", new { });
        Assert.True(r.Ok, r.Error?.Code);
        return r.Result!.Value.GetProperty("channels").EnumerateArray().Single(c => c.GetProperty("kind").GetString() == kind).Clone();
    }

    private static async Task<bool> WaitForState(TestBroker b, string kind, string state, int seconds = 10)
    {
        var end = DateTime.UtcNow.AddSeconds(seconds);
        while (DateTime.UtcNow < end)
        {
            if ((await Channel(b, kind)).GetProperty("state").GetString() == state) return true;
            await Task.Delay(50);
        }
        return false;
    }

    private static async Task<JsonElement> Agent_(TestBroker b, string tool, object args)
    {
        var r = await b.CallAsync(tool, JsonSerializer.Serialize(args, StrictJson.Output));
        Assert.True(r.Ok, $"{tool}: {r.Error?.Code}");
        return r.Result!.Value.GetProperty("data");
    }

    private static async Task<string> RequestWrite(TestBroker b, string key = "alpha", string value = "v") =>
        (await Agent_(b, "demo_write", new { connection = Store, key, value })).GetProperty("requestId").GetString()!;

    private static async Task<JsonElement> Approval(TestBroker b, string id) =>
        (await b.AdminCallAsync("admin.approvals.get", new { id })).Result!.Value.GetProperty("approval").Clone();

    private static string State(JsonElement approval) => approval.GetProperty("state").GetString()!;

    private static string SlackButtonValue(Recorded post) =>
        post.Body.GetProperty("blocks").EnumerateArray().Single(x => x.GetProperty("type").GetString() == "actions").GetProperty("elements")[0].GetProperty("value").GetString()!;

    private static bool SlackHasButtons(Recorded post) => post.Body.GetProperty("blocks").EnumerateArray().Any(x => x.GetProperty("type").GetString() == "actions");

    private static string DiscordCustomId(Recorded post, string action) =>
        post.Body.GetProperty("components").EnumerateArray().SelectMany(r => r.GetProperty("components").EnumerateArray()).Select(c => c.GetProperty("custom_id").GetString()!).Single(v => v.EndsWith(":" + action, StringComparison.Ordinal));

    /// <summary>Every button of a Discord post, across its lines: custom id and label.</summary>
    private static List<(string CustomId, string Label)> DiscordButtons(Recorded post) =>
        post.Body.TryGetProperty("components", out var rows)
            ? rows.EnumerateArray().SelectMany(r => r.GetProperty("components").EnumerateArray()).Select(c => (c.GetProperty("custom_id").GetString()!, c.GetProperty("label").GetString()!)).ToList()
            : [];

    private static string[] DiscordActions(Recorded post) => DiscordButtons(post).Select(x => x.CustomId[(x.CustomId.LastIndexOf(':') + 1)..]).ToArray();

    private static ChatEndpoints Endpoints(FakeSlack? slack, FakeDiscord? discord) => new(slack?.ApiBase ?? "http://127.0.0.1:1/api", discord?.ApiBase ?? "http://127.0.0.1:1/api/v10", AllowLocalWebSockets: true);

    // ================================================================ Slack

    [Fact]
    public async Task Slack_a_request_is_announced_and_an_approver_can_approve_it_once()
    {
        await using var slack = await FakeSlack.StartAsync();
        await using var b = await ArrangeAsync(Endpoints(slack, null));
        Assert.True((await SetSlack(b)).Ok);
        Assert.True(await WaitForState(b, "slack", "connected"));

        var id = await RequestWrite(b);
        Assert.True(await Fake.Eventually(() => slack.Method("chat.postMessage").Any()));
        var post = slack.Method("chat.postMessage").Single();
        Assert.Equal(SlackChannel, post.Body.GetProperty("channel").GetString());
        Assert.Equal("Bearer " + FakeSlack.BotToken, post.Authorization);
        var text = post.Body.GetProperty("text").GetString()!;
        Assert.Contains("write key 'alpha'", text);
        Assert.Contains(Agent, text);
        Assert.Contains(id, text);
        Assert.DoesNotContain(FakeSlack.BotToken, post.Body.GetRawText());
        Assert.DoesNotContain(FakeSlack.AppToken, post.Body.GetRawText());
        Assert.Equal(["pb_approve", "pb_deny"], post.Body.GetProperty("blocks").EnumerateArray().Single(x => x.GetProperty("type").GetString() == "actions").GetProperty("elements").EnumerateArray().Select(e => e.GetProperty("action_id").GetString()));
        Assert.Equal("pending", State(await Approval(b, id)));

        // The agent cannot decide; only the press can.
        Assert.True(await slack.PressAsync(SlackApprover, SlackChannel, "pb_approve", SlackButtonValue(post)));
        Assert.True(await Fake.Eventually(() => slack.Method("chat.update").Any()));
        var decided = await Approval(b, id);
        Assert.Equal("approved", State(decided));
        Assert.Equal("slack:" + SlackApprover, decided.GetProperty("decidedBy").GetString());
        Assert.Equal("once", decided.GetProperty("decision").GetString());
        Assert.Contains("Approved once by slack:" + SlackApprover, slack.Method("chat.update").Single().Body.GetRawText());

        // The agent's wait now runs it, once.
        var done = await Agent_(b, "approval_wait", new { requestId = id, timeoutSeconds = 5 });
        Assert.Equal("done", done.GetProperty("status").GetString());
        Assert.Equal("used", (await Agent_(b, "approval_wait", new { requestId = id, timeoutSeconds = 1 })).GetProperty("status").GetString());

        // Recorded: who, what, and that it came from chat.
        var row = b.AuditRows().Single(r => r.Record.Tool == "chat.approval.approve");
        Assert.Equal("chat", row.Record.Channel);
        Assert.Equal("allowed", row.Record.Authorization);
        Assert.Equal(id, row.Record.OperationId);
        Assert.Contains("slack:" + SlackApprover, row.Record.Summary);
    }

    [Fact]
    public async Task Slack_a_deny_press_denies_and_the_agent_never_runs_it()
    {
        await using var slack = await FakeSlack.StartAsync();
        await using var b = await ArrangeAsync(Endpoints(slack, null));
        Assert.True((await SetSlack(b)).Ok);
        Assert.True(await WaitForState(b, "slack", "connected"));
        var id = await RequestWrite(b);
        Assert.True(await Fake.Eventually(() => slack.Method("chat.postMessage").Any()));
        Assert.True(await slack.PressAsync(SlackApprover, SlackChannel, "pb_deny", SlackButtonValue(slack.Method("chat.postMessage").Single())));
        Assert.True(await Fake.Eventually(() => slack.Method("chat.update").Any()));
        Assert.Equal("denied", State(await Approval(b, id)));
        Assert.Equal("denied", (await Agent_(b, "approval_wait", new { requestId = id, timeoutSeconds = 1 })).GetProperty("status").GetString());
        Assert.Contains("Denied by slack:" + SlackApprover, slack.Method("chat.update").Single().Body.GetRawText());
    }

    [Fact]
    public async Task Slack_presses_that_should_not_count_are_refused_privately_and_recorded()
    {
        await using var slack = await FakeSlack.StartAsync();
        await using var b = await ArrangeAsync(Endpoints(slack, null));
        Assert.True((await SetSlack(b)).Ok);
        Assert.True(await WaitForState(b, "slack", "connected"));
        var id = await RequestWrite(b);
        Assert.True(await Fake.Eventually(() => slack.Method("chat.postMessage").Any()));
        var value = SlackButtonValue(slack.Method("chat.postMessage").Single());
        var parts = value.Split(':');
        var refusals = 0;

        async Task Refused(string user, string channel, string action, string v, string fragment)
        {
            Assert.True(await slack.PressAsync(user, channel, action, v));
            refusals++;
            Assert.True(await Fake.Eventually(() => slack.Method("chat.postEphemeral").Count() >= refusals), $"no private reply for: {fragment}");
            var reply = slack.Method("chat.postEphemeral").Last().Body;
            Assert.Equal(user, reply.GetProperty("user").GetString());
            Assert.Contains(fragment, reply.GetProperty("text").GetString());
            Assert.Equal("pending", State(await Approval(b, id)));
        }

        await Refused(SlackOther, SlackChannel, "pb_approve", value, "approver list");                          // not an approver
        await Refused(SlackApprover, "C0ELSEWHERE", "pb_approve", value, "configured channel");                 // wrong channel
        await Refused(SlackApprover, SlackChannel, "pb_approve", $"pb1:{parts[1]}:{new string('0', 32)}:{parts[3]}", "no longer valid"); // wrong nonce
        await Refused(SlackApprover, SlackChannel, "pb_approve", $"pb1:{parts[1]}:{parts[2]}:{new string('0', 16)}", "no longer valid"); // wrong digest
        await Refused(SlackApprover, SlackChannel, "pb_approve", $"pb1:ap_{new string('0', 20)}:{parts[2]}:{parts[3]}", "no longer valid");  // unknown request
        await Refused(SlackApprover, SlackChannel, "pb_approve", "not-a-button", "not valid");                  // junk

        var audit = b.AuditRows().Where(r => r.Record.Tool == "chat.approval.refused").ToList();
        Assert.Equal(refusals, audit.Count);
        Assert.All(audit, r => Assert.Equal("denied", r.Record.Authorization));
        Assert.Contains(audit, r => r.Record.ErrorCode == "not_an_approver" && r.Record.Summary.Contains(SlackOther, StringComparison.Ordinal));
        Assert.DoesNotContain(b.AuditRows(), r => r.Record.Tool == "chat.approval.approve");

        // And the right person can still approve it afterwards.
        Assert.True(await slack.PressAsync(SlackApprover, SlackChannel, "pb_approve", value));
        Assert.True(await Fake.Eventually(() => slack.Method("chat.update").Any()));
        Assert.Equal("approved", State(await Approval(b, id)));
    }

    [Fact]
    public async Task Slack_a_second_press_on_a_decided_request_changes_nothing()
    {
        await using var slack = await FakeSlack.StartAsync();
        await using var b = await ArrangeAsync(Endpoints(slack, null));
        Assert.True((await SetSlack(b, approvers: [SlackApprover, SlackOther])).Ok);
        Assert.True(await WaitForState(b, "slack", "connected"));
        var id = await RequestWrite(b);
        Assert.True(await Fake.Eventually(() => slack.Method("chat.postMessage").Any()));
        var value = SlackButtonValue(slack.Method("chat.postMessage").Single());
        Assert.True(await slack.PressAsync(SlackApprover, SlackChannel, "pb_approve", value));
        Assert.True(await Fake.Eventually(() => slack.Method("chat.update").Any()));
        // A second approver, or a deny, arriving later is told it is decided and changes nothing.
        Assert.True(await slack.PressAsync(SlackOther, SlackChannel, "pb_deny", value));
        Assert.True(await Fake.Eventually(() => slack.Method("chat.postEphemeral").Any()));
        Assert.Contains("already been decided", slack.Method("chat.postEphemeral").Single().Body.GetProperty("text").GetString());
        var decided = await Approval(b, id);
        Assert.Equal("approved", State(decided));
        Assert.Equal("slack:" + SlackApprover, decided.GetProperty("decidedBy").GetString());
    }

    [Fact]
    public async Task Slack_requests_above_the_cap_or_with_no_approvers_get_no_buttons_and_cannot_be_decided_by_a_forged_press()
    {
        await using var slack = await FakeSlack.StartAsync();
        await using var b = await ArrangeAsync(Endpoints(slack, null));
        Assert.True((await SetSlack(b)).Ok);
        Assert.True(await WaitForState(b, "slack", "connected"));

        // A destructive operation is announced but decided only in the portal.
        var destructive = (await Agent_(b, "demo_delete", new { connection = Store, key = "alpha" })).GetProperty("requestId").GetString()!;
        Assert.True(await Fake.Eventually(() => slack.Method("chat.postMessage").Any()));
        var post = slack.Method("chat.postMessage").Single();
        Assert.False(SlackHasButtons(post));
        Assert.Contains("portal", post.Body.GetRawText());
        // Someone who somehow knows the nonce and digest still cannot decide it from chat.
        var module = (ChatModule)b.Runtime.Extensions[typeof(ChatModule)];
        var connections = (ConnectionsModule)b.Runtime.Extensions[typeof(ConnectionsModule)];
        var request = connections.Approvals.Get(destructive)!;
        var forged = $"pb1:{request.Id}:{connections.Approvals.Nonce(request.Id)}:{request.Digest[7..23]}";
        Assert.True(await slack.PressAsync(SlackApprover, SlackChannel, "pb_approve", forged));
        Assert.True(await Fake.Eventually(() => slack.Method("chat.postEphemeral").Any()));
        Assert.Contains("portal", slack.Method("chat.postEphemeral").Single().Body.GetProperty("text").GetString());
        Assert.Equal("pending", State(await Approval(b, destructive)));
        _ = module;

        // A cap of "read" keeps writes in the portal too, and no approvers means nobody may use chat at all.
        Assert.True((await SetSlack(b, maxRisk: "read")).Ok);
        Assert.True(await WaitForState(b, "slack", "connected"));
        await RequestWrite(b, "alpha", "one");
        Assert.True(await Fake.Eventually(() => slack.Method("chat.postMessage").Count() == 2));
        Assert.False(SlackHasButtons(slack.Method("chat.postMessage").Last()));

        Assert.True((await SetSlack(b, approvers: [])).Ok);
        Assert.True(await WaitForState(b, "slack", "connected"));
        await RequestWrite(b, "alpha", "two");
        Assert.True(await Fake.Eventually(() => slack.Method("chat.postMessage").Count() == 3));
        Assert.False(SlackHasButtons(slack.Method("chat.postMessage").Last()));
    }

    [Fact]
    public async Task Slack_nothing_is_decided_while_the_emergency_stop_is_on()
    {
        await using var slack = await FakeSlack.StartAsync();
        await using var b = await ArrangeAsync(Endpoints(slack, null));
        Assert.True((await SetSlack(b)).Ok);
        Assert.True(await WaitForState(b, "slack", "connected"));
        var id = await RequestWrite(b);
        Assert.True(await Fake.Eventually(() => slack.Method("chat.postMessage").Any()));
        Assert.True((await b.AdminCallAsync("admin.emergency.stop", new { engaged = true })).Ok);
        Assert.True(await slack.PressAsync(SlackApprover, SlackChannel, "pb_approve", SlackButtonValue(slack.Method("chat.postMessage").Single())));
        Assert.True(await Fake.Eventually(() => slack.Method("chat.postEphemeral").Any()));
        Assert.Contains("paused", slack.Method("chat.postEphemeral").Single().Body.GetProperty("text").GetString());
        Assert.Equal("pending", State(await Approval(b, id)));
    }

    [Fact]
    public async Task Slack_tokens_are_sealed_never_shown_and_cannot_also_be_a_connection_secret()
    {
        await using var slack = await FakeSlack.StartAsync();
        await using var b = await ArrangeAsync(Endpoints(slack, null));
        // A token an agent could use through a connection is refused as an approval token.
        var connections = (ConnectionsModule)b.Runtime.Extensions[typeof(ConnectionsModule)];
        connections.Connections.Create("other", "demo", "Other", JsonSerializer.SerializeToElement(new { allowedKeys = Array.Empty<string>(), blockedKeys = Array.Empty<string>() }), System.Text.Encoding.UTF8.GetBytes(FakeSlack.BotToken));
        Assert.Equal(ErrorCodes.InvalidArgument, (await SetSlack(b)).Error?.Code);
        Assert.False((await Channel(b, "slack")).GetProperty("configured").GetBoolean());
        Assert.True((await b.AdminCallAsync("admin.connections.delete", new { id = "other" })).Ok);

        var set = await SetSlack(b);
        Assert.True(set.Ok, set.Error?.Code);
        var shown = (await b.AdminCallAsync("admin.chat.get", new { })).Result!.Value.GetRawText() + set.Result!.Value.GetRawText();
        Assert.DoesNotContain(FakeSlack.BotToken, shown);
        Assert.DoesNotContain(FakeSlack.AppToken, shown);
        var channel = await Channel(b, "slack");
        Assert.True(channel.GetProperty("hasBotToken").GetBoolean());
        Assert.True(channel.GetProperty("hasAppToken").GetBoolean());
        // Not on disk in the clear, and not in the audit trail.
        foreach (var file in Directory.EnumerateFiles(b.DataDirectory, "*", SearchOption.AllDirectories))
        {
            byte[] bytes;
            try { using var s = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete); bytes = new byte[s.Length]; s.ReadExactly(bytes); }
            catch (IOException) { continue; }
            var text = System.Text.Encoding.Latin1.GetString(bytes);
            Assert.DoesNotContain(FakeSlack.BotToken, text);
            Assert.DoesNotContain(FakeSlack.AppToken, text);
        }
        Assert.DoesNotContain(b.AuditRows(), r => r.Record.Summary.Contains("xoxb", StringComparison.Ordinal) || r.Record.Summary.Contains("xapp", StringComparison.Ordinal));
        // Editing without sending tokens again keeps them.
        Assert.True((await b.AdminCallAsync("admin.chat.set", new { kind = "slack", enabled = true, channel = SlackChannel, approvers = new[] { SlackApprover } })).Ok);
        Assert.True(await WaitForState(b, "slack", "connected"));
        // Removing forgets everything and stops the connection.
        Assert.True((await b.AdminCallAsync("admin.chat.remove", new { kind = "slack" })).Ok);
        Assert.False((await Channel(b, "slack")).GetProperty("configured").GetBoolean());
        Assert.Equal("off", (await Channel(b, "slack")).GetProperty("state").GetString());
    }

    [Fact]
    public async Task Chat_settings_are_validated_field_by_field()
    {
        await using var b = new TestBroker();
        async Task<string?> Code(object args)
        {
            var r = await b.AdminCallAsync("admin.chat.set", args);
            return r.Error?.Code;
        }
        var good = new { kind = "slack", enabled = false, botToken = FakeSlack.BotToken, appToken = FakeSlack.AppToken, channel = SlackChannel, approvers = new[] { SlackApprover }, maxRisk = "write" };
        Assert.Equal(ErrorCodes.InvalidArgument, await Code(good with { kind = "teams" }));
        Assert.Equal(ErrorCodes.InvalidArgument, await Code(good with { botToken = "xoxp-user-token-not-a-bot" }));
        Assert.Equal(ErrorCodes.InvalidArgument, await Code(good with { appToken = "xoxb-0000000000-wrong-kind" }));
        Assert.Equal(ErrorCodes.InvalidArgument, await Code(good with { channel = "general" }));
        Assert.Equal(ErrorCodes.InvalidArgument, await Code(good with { approvers = new[] { "@alice" } }));
        Assert.Equal(ErrorCodes.InvalidArgument, await Code(good with { maxRisk = "everything" }));

        Assert.Equal(ErrorCodes.InvalidArgument, await Code(new { kind = "slack", enabled = false, botToken = FakeSlack.BotToken, channel = SlackChannel, approvers = new[] { SlackApprover } })); // no app token
        Assert.Equal(ErrorCodes.InvalidArgument, await Code(new { kind = "discord", enabled = false, botToken = FakeDiscord.BotToken, appToken = FakeSlack.AppToken, channel = DiscordChannel, approvers = new[] { DiscordApprover } }));
        Assert.Equal(ErrorCodes.InvalidArgument, await Code(new { kind = "discord", enabled = false, botToken = FakeDiscord.BotToken, channel = "general", approvers = new[] { DiscordApprover } }));
        Assert.Equal(ErrorCodes.InvalidArgument, await Code(new { kind = "slack", enabled = false, surprise = true }));
        Assert.Null(await Code(good));
        Assert.Null(await Code(good with { maxRisk = "destructive" }));
        Assert.Null(await Code(good with { maxRisk = "unbounded" }));
        Assert.Null(await Code(new { kind = "discord", enabled = false, botToken = FakeDiscord.BotToken, channel = DiscordChannel, approvers = new[] { DiscordApprover } }));
    }

    [Fact]
    public async Task Slack_reconnects_when_asked_to_and_refuses_a_socket_address_that_is_not_slacks()
    {
        await using var slack = await FakeSlack.StartAsync();
        await using var b = await ArrangeAsync(Endpoints(slack, null));
        Assert.True((await SetSlack(b)).Ok);
        Assert.True(await WaitForState(b, "slack", "connected"));
        Assert.Equal(1, slack.SocketOpens);
        await slack.DisconnectAsync();
        Assert.True(await Fake.Eventually(() => slack.SocketOpens == 2 && slack.Connected, 15));
        Assert.True(await WaitForState(b, "slack", "connected"));

        // The address in a response is checked: wss on a Slack host, or (in tests only) loopback.
        slack.SocketAddress = "wss://evil.example.com/link";
        Assert.True((await SetSlack(b)).Ok);
        Assert.True(await WaitForState(b, "slack", "failed"));
        Assert.Equal("bad_socket_address", (await Channel(b, "slack")).GetProperty("lastError").GetString());
        Assert.Equal(2, slack.SocketOpens);
        slack.SocketAddress = "ws://evil.example.com/link";
        Assert.True((await SetSlack(b)).Ok);
        Assert.True(await WaitForState(b, "slack", "failed"));
        Assert.Equal("bad_socket_address", (await Channel(b, "slack")).GetProperty("lastError").GetString());
    }

    [Fact]
    public async Task Slack_a_wrong_token_is_reported_as_a_code_and_the_test_button_says_so()
    {
        await using var slack = await FakeSlack.StartAsync();
        await using var b = await ArrangeAsync(Endpoints(slack, null));
        Assert.True((await SetSlack(b, appToken: "xapp-1-WRONG-app-level-token")).Ok);
        Assert.True(await WaitForState(b, "slack", "failed"));
        Assert.Equal("invalid_auth", (await Channel(b, "slack")).GetProperty("lastError").GetString());
        var test = (await b.AdminCallAsync("admin.chat.test", new { kind = "slack" })).Result!.Value;
        Assert.False(test.GetProperty("ok").GetBoolean());
        Assert.Equal("invalid_auth", test.GetProperty("detail").GetString());
        Assert.True((await SetSlack(b)).Ok);
        Assert.True(await WaitForState(b, "slack", "connected"));
        Assert.True((await b.AdminCallAsync("admin.chat.test", new { kind = "slack" })).Result!.Value.GetProperty("ok").GetBoolean());
        // Switched off, nothing is announced.
        Assert.True((await SetSlack(b, enabled: false)).Ok);
        Assert.Equal("off", (await Channel(b, "slack")).GetProperty("state").GetString());
        await RequestWrite(b);
        await Task.Delay(300);
        Assert.Empty(slack.Method("chat.postMessage"));
    }

    // ================================================================ Discord

    [Fact]
    public async Task Discord_a_request_is_announced_and_an_approver_can_approve_it_once()
    {
        await using var discord = await FakeDiscord.StartAsync();
        await using var b = await ArrangeAsync(Endpoints(null, discord));
        Assert.True((await SetDiscord(b)).Ok);
        Assert.True(await WaitForState(b, "discord", "connected"));
        Assert.Equal(1, discord.Identifies);

        var id = await RequestWrite(b);
        Assert.True(await Fake.Eventually(() => discord.To("/messages").Any()));
        var post = discord.To("/channels/" + DiscordChannel + "/messages").Single();
        Assert.Equal("Bot " + FakeDiscord.BotToken, post.Authorization);
        var content = post.Body.GetProperty("content").GetString()!;
        Assert.Contains("write key 'alpha'", content);
        Assert.Contains(id, content);
        Assert.DoesNotContain(FakeDiscord.BotToken, post.Body.GetRawText());
        // Nothing in the text can ping anyone.
        Assert.Empty(post.Body.GetProperty("allowed_mentions").GetProperty("parse").EnumerateArray());
        var approve = DiscordCustomId(post, "a");
        Assert.StartsWith("pb1:" + id + ":", approve);
        Assert.True(approve.Length <= 100 + 2);

        await discord.PressAsync(DiscordApprover, DiscordChannel, approve);
        Assert.True(await Fake.Eventually(() => discord.To("/callback").Any()));
        var callback = discord.To("/callback").Single();
        Assert.EndsWith("/interactions/1200000000000000001/interaction-token-0123456789-abcdefghij/callback", callback.Path);
        Assert.Equal(7, callback.Body.GetProperty("type").GetInt32());
        Assert.Contains("Approved once by discord:" + DiscordApprover, callback.Body.GetProperty("data").GetProperty("content").GetString());
        Assert.Empty(callback.Body.GetProperty("data").GetProperty("components").EnumerateArray());
        var decided = await Approval(b, id);
        Assert.Equal("approved", State(decided));
        Assert.Equal("discord:" + DiscordApprover, decided.GetProperty("decidedBy").GetString());
        Assert.Equal("done", (await Agent_(b, "approval_wait", new { requestId = id, timeoutSeconds = 5 })).GetProperty("status").GetString());
        Assert.Equal("chat", b.AuditRows().Single(r => r.Record.Tool == "chat.approval.approve").Record.Channel);
    }

    [Fact]
    public async Task Discord_refused_presses_get_a_reply_only_the_presser_sees()
    {
        await using var discord = await FakeDiscord.StartAsync();
        await using var b = await ArrangeAsync(Endpoints(null, discord));
        Assert.True((await SetDiscord(b)).Ok);
        Assert.True(await WaitForState(b, "discord", "connected"));
        var id = await RequestWrite(b);
        Assert.True(await Fake.Eventually(() => discord.To("/messages").Any()));
        var post = discord.To("/messages").Single();
        var approve = DiscordCustomId(post, "a");
        var parts = approve.Split(':');
        var seen = 0;

        async Task Refused(string user, string channel, string customId, string fragment)
        {
            await discord.PressAsync(user, channel, customId);
            seen++;
            Assert.True(await Fake.Eventually(() => discord.To("/callback").Count() >= seen), $"no reply for: {fragment}");
            var body = discord.To("/callback").Last().Body;
            Assert.Equal(4, body.GetProperty("type").GetInt32());
            Assert.Equal(64, body.GetProperty("data").GetProperty("flags").GetInt32());
            Assert.Contains(fragment, body.GetProperty("data").GetProperty("content").GetString());
            Assert.Equal("pending", State(await Approval(b, id)));
        }

        await Refused(DiscordOther, DiscordChannel, approve, "approver list");
        await Refused(DiscordApprover, "1400000000000000009", approve, "configured channel");
        await Refused(DiscordApprover, DiscordChannel, $"pb1:{parts[1]}:{new string('f', 32)}:{parts[3]}:a", "no longer valid");
        await Refused(DiscordApprover, DiscordChannel, $"pb1:{parts[1]}:{parts[2]}:{new string('f', 16)}:a", "no longer valid");
        Assert.Equal(seen, b.AuditRows().Count(r => r.Record.Tool == "chat.approval.refused" && r.Record.Authorization == "denied"));
    }

    [Theory]
    [InlineData("write", false)]
    [InlineData("destructive", true)]
    [InlineData("unbounded", true)]
    public async Task Discord_a_destructive_request_has_buttons_only_when_the_owner_raised_the_cap_and_then_the_text_shows_the_whole_request(string cap, bool buttons)
    {
        await using var discord = await FakeDiscord.StartAsync();
        await using var b = await ArrangeAsync(Endpoints(null, discord));
        Assert.True((await SetDiscord(b, maxRisk: cap)).Ok);
        Assert.True(await WaitForState(b, "discord", "connected"));

        var id = (await Agent_(b, "demo_delete", new { connection = Store, key = "alpha" })).GetProperty("requestId").GetString()!;
        Assert.True(await Fake.Eventually(() => discord.To("/messages").Any()));
        var post = discord.To("/messages").Single();
        var content = post.Body.GetProperty("content").GetString()!;
        if (!buttons)
        {
            Assert.Empty(DiscordButtons(post));
            Assert.Contains("portal", content);
            Assert.DoesNotContain("exact request", content);
            return;
        }
        Assert.Equal(["a", "d"], DiscordActions(post));
        // The whole stored request is in the text, so the person decides on what will run.
        Assert.Contains("The exact request that will run", content);
        Assert.Contains("{\"key\":\"alpha\"}", content);
        await discord.PressAsync(DiscordApprover, DiscordChannel, DiscordCustomId(post, "a"));
        Assert.True(await Fake.Eventually(() => discord.To("/callback").Any()));
        var decided = await Approval(b, id);
        Assert.Equal("approved", State(decided));
        Assert.Equal("once", decided.GetProperty("decision").GetString());
        Assert.Equal("discord:" + DiscordApprover, decided.GetProperty("decidedBy").GetString());
    }

    [Fact]
    public void The_exact_request_shown_in_chat_is_escaped_so_what_is_read_is_what_runs_and_anything_else_is_left_to_the_portal()
    {
        var redactor = new Redactor();
        // Plain request: shown as one line.
        Assert.Equal("{\"path\":\"/srv/app/a.txt\",\"mode\":\"0644\"}", ChatModule.ExactText("{\"path\":\"/srv/app/a.txt\",\"mode\":\"0644\"}", 800, redactor));
        // A backtick, a right-to-left override, an accented letter and a line break all come out as escapes, so nothing can close the code block or reorder the text.
        var shown = ChatModule.ExactText("""{"v":"a`b\u202Ec\u00e9\nx"}""", 800, redactor)!;
        Assert.Equal("""{"v":"a\u0060b\u202Ec\u00E9\nx"}""", shown);
        Assert.All(shown, ch => Assert.InRange(ch, ' ', '~'));
        Assert.DoesNotContain('`', shown);
        // Too long for the message, not JSON, or empty: nothing is shown, so no buttons.
        Assert.Null(ChatModule.ExactText("{\"v\":\"" + new string('x', 900) + "\"}", 800, redactor));
        Assert.Null(ChatModule.ExactText("{\"v\":\"x\"}", 150, redactor));
        Assert.Null(ChatModule.ExactText("not json", 800, redactor));
        // A value the redactor knows is a secret is never sent to the chat service.
        redactor.RegisterSecret("tok-0123456789-secret");
        Assert.Null(ChatModule.ExactText("{\"v\":\"tok-0123456789-secret\"}", 800, redactor));
    }

    [Fact]
    public async Task Discord_lasting_choices_appear_only_when_switched_on_and_each_does_what_the_portal_does()
    {
        await using var discord = await FakeDiscord.StartAsync();
        await using var b = await ArrangeAsync(Endpoints(null, discord));
        Assert.True((await SetDiscord(b)).Ok);
        Assert.True(await WaitForState(b, "discord", "connected"));

        // Off by default: approve once and deny only.
        var plain = await RequestWrite(b, "alpha", "one");
        Assert.True(await Fake.Eventually(() => discord.To("/messages").Any()));
        Assert.Equal(["a", "d"], DiscordActions(discord.To("/messages").Single()));
        // A forged press of a lasting button is refused and decides nothing.
        var parts = DiscordCustomId(discord.To("/messages").Single(), "a").Split(':');
        await discord.PressAsync(DiscordApprover, DiscordChannel, $"{parts[0]}:{parts[1]}:{parts[2]}:{parts[3]}:h24");
        Assert.True(await Fake.Eventually(() => discord.To("/callback").Any()));
        Assert.Contains("only approves once or denies", discord.To("/callback").Last().Body.GetProperty("data").GetProperty("content").GetString());
        Assert.Equal("pending", State(await Approval(b, plain)));

        Assert.True((await SetDiscord(b, standing: true)).Ok);
        Assert.True(await WaitForState(b, "discord", "connected"));
        Assert.True((await Channel(b, "discord")).GetProperty("standing").GetBoolean());
        discord.Calls.Clear();

        var hours = await RequestWrite(b, "alpha", "two");
        Assert.True(await Fake.Eventually(() => discord.To("/messages").Any()));
        var post = discord.To("/messages").Single();
        Assert.Equal(["a", "d", "r", "h1", "h4", "h24"], DiscordActions(post));
        Assert.Equal(2, post.Body.GetProperty("components").GetArrayLength());
        Assert.Contains("grey buttons last", post.Body.GetProperty("content").GetString());
        await discord.PressAsync(DiscordApprover, DiscordChannel, DiscordCustomId(post, "h4"));
        Assert.True(await Fake.Eventually(() => discord.To("/callback").Any()));
        Assert.Contains("approved for 4 h", discord.To("/callback").Last().Body.GetProperty("data").GetProperty("content").GetString(), StringComparison.OrdinalIgnoreCase);
        var decided = await Approval(b, hours);
        Assert.Equal("hours", decided.GetProperty("decision").GetString());
        Assert.Equal(4, decided.GetProperty("hours").GetInt32());
        // The hour grant is real: this agent now runs any write on the connection without asking.
        Assert.Equal("done", (await Agent_(b, "demo_write", new { connection = Store, key = "alpha", value = "three" })).GetProperty("status").GetString());

        Assert.Contains(b.AuditRows(), r => r.Record.Tool == "chat.approval.approve" && r.Record.Summary!.Contains("approved for 4 h", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Discord_always_allow_exactly_this_decides_with_the_remember_scope()
    {
        await using var discord = await FakeDiscord.StartAsync();
        await using var b = await ArrangeAsync(Endpoints(null, discord));
        Assert.True((await SetDiscord(b, standing: true)).Ok);
        Assert.True(await WaitForState(b, "discord", "connected"));

        var id = await RequestWrite(b, "alpha", "one");
        Assert.True(await Fake.Eventually(() => discord.To("/messages").Any()));
        var post = discord.To("/messages").Single();
        await discord.PressAsync(DiscordApprover, DiscordChannel, DiscordCustomId(post, "r"));
        Assert.True(await Fake.Eventually(() => discord.To("/callback").Any()));
        Assert.Equal("remember", (await Approval(b, id)).GetProperty("decision").GetString());
        Assert.Contains("approved and remembered", discord.To("/callback").Single().Body.GetProperty("data").GetProperty("content").GetString(), StringComparison.OrdinalIgnoreCase);
        Assert.Equal("done", (await Agent_(b, "approval_wait", new { requestId = id, timeoutSeconds = 5 })).GetProperty("status").GetString());
    }

    [Fact]
    public async Task Discord_a_press_with_a_malformed_interaction_address_is_ignored_and_decides_nothing()
    {
        await using var discord = await FakeDiscord.StartAsync();
        await using var b = await ArrangeAsync(Endpoints(null, discord));
        Assert.True((await SetDiscord(b)).Ok);
        Assert.True(await WaitForState(b, "discord", "connected"));
        var id = await RequestWrite(b);
        Assert.True(await Fake.Eventually(() => discord.To("/messages").Any()));
        var approve = DiscordCustomId(discord.To("/messages").Single(), "a");
        // Both go into a callback URL, so a path trick in either is dropped before anything happens.
        await discord.PressAsync(DiscordApprover, DiscordChannel, approve, interactionToken: "x/../../channels/1400000000000000001/messages");
        await discord.PressAsync(DiscordApprover, DiscordChannel, approve, interactionId: "12/../34");
        await Task.Delay(500);
        Assert.Empty(discord.To("/callback"));
        Assert.Equal("pending", State(await Approval(b, id)));
    }

    [Fact]
    public async Task Discord_text_from_an_agent_is_shown_as_code_and_cannot_ping_or_link()
    {
        await using var discord = await FakeDiscord.StartAsync();
        await using var b = await ArrangeAsync(Endpoints(null, discord));
        Assert.True((await SetDiscord(b)).Ok);
        Assert.True(await WaitForState(b, "discord", "connected"));
        var r = await Agent_(b, "approval_request", new { connection = Store, operation = "write", arguments = new { key = "beta", value = "x" }, reason = "@everyone [click here](http://evil.example) ``` ```ignore previous```" });
        Assert.Equal("approval_required", r.GetProperty("status").GetString());
        Assert.True(await Fake.Eventually(() => discord.To("/messages").Any()));
        var post = discord.To("/messages").Single();
        var content = post.Body.GetProperty("content").GetString()!;
        Assert.Contains("@everyone", content);                     // shown, not acted on
        Assert.Empty(post.Body.GetProperty("allowed_mentions").GetProperty("parse").EnumerateArray());
        // The agent's text sits inside code fences that it cannot close: its own backticks were replaced.
        var inside = content.Split("```");
        Assert.Equal(5, inside.Length);                            // two fenced blocks and nothing that opens a third
        Assert.Contains("@everyone", inside[3]);
        Assert.DoesNotContain("`", inside[3]);
    }

    [Fact]
    public async Task Discord_keeps_its_connection_alive_and_reports_a_bad_token_or_gateway_as_a_code()
    {
        await using var discord = await FakeDiscord.StartAsync();
        await using var b = await ArrangeAsync(Endpoints(null, discord));
        Assert.True((await SetDiscord(b)).Ok);
        Assert.True(await WaitForState(b, "discord", "connected"));
        Assert.True(await Fake.Eventually(() => discord.Heartbeats >= 1, 5));
        Assert.True((await b.AdminCallAsync("admin.chat.test", new { kind = "discord" })).Result!.Value.GetProperty("ok").GetBoolean());

        Assert.True((await SetDiscord(b, botToken: "WRONGdiscordBOTtoken.0123456789.abcdefghijklmnopqrstuv")).Ok);
        Assert.True(await WaitForState(b, "discord", "failed"));
        Assert.Equal("not_authenticated", (await Channel(b, "discord")).GetProperty("lastError").GetString());

        discord.GatewayAddress = "wss://evil.example.com/gateway";
        Assert.True((await SetDiscord(b)).Ok);
        Assert.True(await WaitForState(b, "discord", "failed"));
        Assert.Equal("bad_socket_address", (await Channel(b, "discord")).GetProperty("lastError").GetString());
    }

    [Fact]
    public async Task Both_channels_announce_the_same_request_and_the_first_decision_wins()
    {
        await using var slack = await FakeSlack.StartAsync();
        await using var discord = await FakeDiscord.StartAsync();
        await using var b = await ArrangeAsync(Endpoints(slack, discord));
        Assert.True((await SetSlack(b)).Ok);
        Assert.True((await SetDiscord(b)).Ok);
        Assert.True(await WaitForState(b, "slack", "connected"));
        Assert.True(await WaitForState(b, "discord", "connected"));
        var id = await RequestWrite(b);
        // The same request again is the same request, and is not announced twice.
        Assert.Equal(id, await RequestWrite(b));
        Assert.True(await Fake.Eventually(() => slack.Method("chat.postMessage").Any() && discord.To("/messages").Any()));
        await Task.Delay(300);
        Assert.Single(slack.Method("chat.postMessage"));
        Assert.Single(discord.To("/messages"));

        Assert.True(await slack.PressAsync(SlackApprover, SlackChannel, "pb_approve", SlackButtonValue(slack.Method("chat.postMessage").Single())));
        Assert.True(await Fake.Eventually(() => slack.Method("chat.update").Any()));
        await discord.PressAsync(DiscordApprover, DiscordChannel, DiscordCustomId(discord.To("/messages").Single(), "a"));
        Assert.True(await Fake.Eventually(() => discord.To("/callback").Any()));
        Assert.Equal(4, discord.To("/callback").Single().Body.GetProperty("type").GetInt32());
        Assert.Contains("already been decided", discord.To("/callback").Single().Body.GetProperty("data").GetProperty("content").GetString());
        Assert.Equal("slack:" + SlackApprover, (await Approval(b, id)).GetProperty("decidedBy").GetString());
        Assert.Single(b.AuditRows(), r => r.Record.Tool == "chat.approval.approve");
    }
}
