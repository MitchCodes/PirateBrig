using System.Text;
using System.Text.Json;
using PirateBrig.Broker.Admin;
using PirateBrig.Core;
using PirateBrig.Tests;

namespace PirateBrig.SecurityTests;

/// <summary>
/// The administrative password (ADR 025). Every test here talks to the real admin pipe as the correct Windows
/// identity, which is exactly the position of an agent running as the same account: the SID check passes, so the
/// password is the only thing in the way.
/// </summary>
public class AdminAuthTests
{
    private const string Wrong = "not-the-right-passphrase-77";
    private const string Replacement = "replacement-passphrase-02";

    private static Task<IpcResponse> Send(BrokerClient c, string method, object? p = null) =>
        c.SendAsync(method, JsonSerializer.SerializeToElement(p ?? new { }, StrictJson.Output), CancellationToken.None);

    private static async Task<JsonElement> LoginAsync(BrokerClient c, string password = TestBroker.AdminPassword)
    {
        var r = await Send(c, "admin.auth.login", new { password });
        Assert.True(r.Ok, $"login failed: {r.Error?.Code}");
        c.Session = r.Result!.Value.GetProperty("session").GetString();
        return r.Result.Value;
    }

    private static void Good(IpcResponse r) => Assert.True(r.Ok, "admin call failed: " + r.Error?.Code + " " + r.Error?.Message);

    private static string[] Groups(JsonElement login) => login.GetProperty("modifiedGroups").EnumerateArray().Select(g => g.GetString()!).ToArray();

    [Fact]
    public async Task No_administrative_method_works_without_a_valid_session()
    {
        await using var b = new TestBroker().Seed();
        var methods = b.Runtime.Admin.KnownMethods;
        // The list comes from the dispatcher itself, including methods the modules registered, so a new one cannot be missed.
        Assert.Contains(AdminMethods.PolicyGrantRole, methods);
        Assert.Contains(AdminMethods.CredentialRegister, methods);
        Assert.Contains(AdminMethods.EmergencyStop, methods);
        Assert.Contains("admin.plan.approve", methods);
        Assert.Contains("admin.ssh.setup", methods);
        Assert.Contains("admin.settings.set", methods);
        Assert.DoesNotContain("admin.auth.login", methods);

        await using var client = await b.AdminRawAsync();

        async Task AllRefusedAsync(string label)
        {
            foreach (var m in methods)
            {
                var r = await Send(client, m);
                Assert.False(r.Ok, $"{m} worked with {label}");
                Assert.Equal(ErrorCodes.Unauthorized, r.Error!.Code);
            }
        }

        await AllRefusedAsync("no session");

        client.Session = new string('A', 43);
        await AllRefusedAsync("a made-up session");

        // Positive control: the same connection works once logged in.
        await LoginAsync(client);
        Good(await Send(client, AdminMethods.Status));

        Good(await Send(client, "admin.auth.logout"));
        await AllRefusedAsync("a logged-out session");

        await LoginAsync(client);
        b.Clock.Advance(AdminAuth.IdleTimeout + TimeSpan.FromSeconds(1));
        await AllRefusedAsync("an idle session");

        await LoginAsync(client);
        for (var elapsed = TimeSpan.Zero; elapsed <= AdminAuth.AbsoluteTimeout; elapsed += TimeSpan.FromMinutes(10))
        {
            Assert.True(b.Runtime.Auth.Validate(client.Session), "session should stay alive while used");
            b.Clock.Advance(TimeSpan.FromMinutes(10));
        }
        await AllRefusedAsync("a session past its absolute limit");

        // Nothing was changed by any of those attempts.
        Assert.Equal("active", b.Runtime.Security.FindByIdentity(TestBroker.CurrentSid)!.IsActive ? "active" : "disabled");
        Assert.Contains(b.AuditRows(), a => a.Record.Channel == "admin" && a.Record.Authorization == "denied" && a.Record.ErrorCode == ErrorCodes.Unauthorized);
    }

    [Fact]
    public async Task A_session_does_not_survive_a_broker_restart()
    {
        await using var b = new TestBroker().Seed();
        var token = b.Session();
        await b.RestartAsync();
        Assert.False(b.Runtime.Auth.Validate(token));
        Assert.True(b.Runtime.Auth.Initialized);
    }

    [Fact]
    public async Task Wrong_passwords_are_refused_audited_and_slowed_and_a_correct_one_is_not_confirmed_during_the_delay()
    {
        await using var b = new TestBroker().Seed();
        await using var client = await b.AdminRawAsync();

        for (var i = 0; i < 5; i++)
            Assert.Equal(ErrorCodes.Unauthorized, (await Send(client, "admin.auth.login", new { password = Wrong })).Error!.Code);
        Assert.Equal(1, (await Send(client, "admin.auth.state")).Result!.Value.GetProperty("retryAfterSeconds").GetInt32());

        // The right password during the delay is neither accepted nor distinguishable from a wrong one.
        Assert.Equal(ErrorCodes.RateLimited, (await Send(client, "admin.auth.login", new { password = TestBroker.AdminPassword })).Error!.Code);
        Assert.Equal(ErrorCodes.RateLimited, (await Send(client, "admin.auth.login", new { password = Wrong })).Error!.Code);

        b.Clock.Advance(TimeSpan.FromSeconds(2));
        Assert.Equal(ErrorCodes.Unauthorized, (await Send(client, "admin.auth.login", new { password = Wrong })).Error!.Code);
        Assert.Equal(2, (await Send(client, "admin.auth.state")).Result!.Value.GetProperty("retryAfterSeconds").GetInt32());

        // The delay is capped: there is no permanent lockout an agent could use against the owner.
        for (var i = 0; i < 20; i++)
        {
            b.Clock.Advance(TimeSpan.FromMinutes(6));
            await Send(client, "admin.auth.login", new { password = Wrong });
        }
        Assert.InRange((await Send(client, "admin.auth.state")).Result!.Value.GetProperty("retryAfterSeconds").GetInt32(), 1, 300);

        b.Clock.Advance(TimeSpan.FromMinutes(6));
        await LoginAsync(client);
        Assert.Equal(0, b.Runtime.Auth.RetryAfterSeconds);

        // A success resets the count: one more mistake is not delayed.
        await using var other = await b.AdminRawAsync();
        Assert.Equal(ErrorCodes.Unauthorized, (await Send(other, "admin.auth.login", new { password = Wrong })).Error!.Code);
        Assert.Equal(0, b.Runtime.Auth.RetryAfterSeconds);

        var rows = b.AuditRows().Where(a => a.Record.Tool == "admin.auth.login").ToList();
        Assert.Contains(rows, a => a.Record.Authorization == "denied");
        Assert.Contains(rows, a => a.Record.ErrorCode == ErrorCodes.RateLimited);
        Assert.Contains(rows, a => a.Record.Outcome == "success");
    }

    [Fact]
    public async Task The_first_password_can_be_set_once_and_weak_ones_are_refused()
    {
        await using var b = new TestBroker(setPassword: false);
        await using var client = await b.AdminRawAsync();

        Assert.False((await Send(client, "admin.auth.state")).Result!.Value.GetProperty("initialized").GetBoolean());
        // With no password there is nothing to log in with, and nothing else works either.
        Assert.Equal(ErrorCodes.PreconditionFailed, (await Send(client, "admin.auth.login", new { password = TestBroker.AdminPassword })).Error!.Code);
        Assert.Equal(ErrorCodes.Unauthorized, (await Send(client, AdminMethods.Status)).Error!.Code);

        foreach (var weak in new[] { "", "short", "elevenchars", "aaaaaaaaaaaaaaaa", new string('x', 300) })
        {
            var r = await Send(client, "admin.auth.initialize", new { password = weak });
            Assert.Equal(ErrorCodes.InvalidArgument, r.Error!.Code);
        }
        Assert.False(b.Runtime.Auth.Initialized);

        Good(await Send(client, "admin.auth.initialize", new { password = TestBroker.AdminPassword }));
        Assert.True((await Send(client, "admin.auth.state")).Result!.Value.GetProperty("initialized").GetBoolean());

        // Setting it does not log anyone in, and it cannot be set again by someone who does not know it.
        Assert.Equal(ErrorCodes.Unauthorized, (await Send(client, AdminMethods.Status)).Error!.Code);
        Assert.Equal(ErrorCodes.PreconditionFailed, (await Send(client, "admin.auth.initialize", new { password = Replacement })).Error!.Code);
        Assert.Equal(ErrorCodes.Unauthorized, (await Send(client, "admin.auth.login", new { password = Replacement })).Error!.Code);

        var login = await LoginAsync(client);
        Assert.Equal("intact", login.GetProperty("sealStatus").GetString());
    }

    [Fact]
    public async Task Changing_the_password_needs_the_current_one_and_ends_every_session()
    {
        await using var b = new TestBroker().Seed();
        await using var one = await b.AdminRawAsync();
        await using var two = await b.AdminRawAsync();
        await LoginAsync(one);
        await LoginAsync(two);

        Assert.Equal(ErrorCodes.Unauthorized, (await Send(one, "admin.auth.change_password", new { currentPassword = Wrong, newPassword = Replacement })).Error!.Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await Send(one, "admin.auth.change_password", new { currentPassword = TestBroker.AdminPassword, newPassword = "weak" })).Error!.Code);
        Good(await Send(two, AdminMethods.Status));

        Good(await Send(one, "admin.auth.change_password", new { currentPassword = TestBroker.AdminPassword, newPassword = Replacement }));

        Assert.Equal(ErrorCodes.Unauthorized, (await Send(one, AdminMethods.Status)).Error!.Code);
        Assert.Equal(ErrorCodes.Unauthorized, (await Send(two, AdminMethods.Status)).Error!.Code);
        one.Session = null;
        Assert.Equal(ErrorCodes.Unauthorized, (await Send(one, "admin.auth.login", new { password = TestBroker.AdminPassword })).Error!.Code);
        await LoginAsync(one, Replacement);
        Good(await Send(one, AdminMethods.Status));
    }

    [Fact]
    public async Task The_password_and_session_tokens_never_reach_the_audit_log_the_broker_log_or_the_database()
    {
        await using var b = new TestBroker().Seed();
        await using var client = await b.AdminRawAsync();
        await Send(client, "admin.auth.login", new { password = Wrong });
        var first = (await LoginAsync(client)).GetProperty("session").GetString()!;
        await Send(client, AdminMethods.Status);
        await Send(client, "admin.auth.change_password", new { currentPassword = TestBroker.AdminPassword, newPassword = Replacement });
        client.Session = null;
        var second = (await LoginAsync(client, Replacement)).GetProperty("session").GetString()!;
        var export = await Send(client, AdminMethods.AuditExport, new { since = "2026-01-01T00:00:00Z" });
        Assert.True(export.Ok);
        var status = await Send(client, AdminMethods.Status);

        var sinks = new Dictionary<string, string>
        {
            ["audit rows"] = JsonSerializer.Serialize(b.AuditRows()),
            ["audit export"] = export.Result!.Value.GetRawText(),
            ["status"] = status.Result!.Value.GetRawText(),
            ["broker logs"] = string.Join("\n", b.Logs.Lines),
        };
        foreach (var file in Directory.EnumerateFiles(b.DataDirectory, "*", SearchOption.AllDirectories))
        {
            using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var memory = new MemoryStream();
            stream.CopyTo(memory);
            sinks["file " + Path.GetFileName(file)] = Encoding.Latin1.GetString(memory.ToArray());
        }
        Assert.Contains(sinks.Keys, k => k.StartsWith("file state.db", StringComparison.Ordinal));

        foreach (var (name, text) in sinks)
            foreach (var secret in new[] { TestBroker.AdminPassword, Wrong, Replacement, first, second })
                Assert.False(text.Contains(secret, StringComparison.Ordinal), $"{name} contains a password or session token");

        // What is stored is a salted, iterated hash and nothing else.
        var record = JsonDocument.Parse(b.Runtime.Database.Read(db => db.Scalar<string>("SELECT value FROM meta WHERE key='admin_password'"))!).RootElement;
        Assert.Equal(["Alg", "Hash", "Iterations", "Salt"], record.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));
        Assert.Equal("pbkdf2-sha256", record.GetProperty("Alg").GetString());
        Assert.Equal(16, Convert.FromBase64String(record.GetProperty("Salt").GetString()!).Length);
        Assert.Equal(32, Convert.FromBase64String(record.GetProperty("Hash").GetString()!).Length);
        Assert.Equal(600_000, AdminAuth.ProductionIterations);
    }

    [Fact]
    public async Task The_agent_channel_rejects_a_session_and_has_no_authentication_methods()
    {
        await using var b = new TestBroker().Seed();
        await using var agent = await b.AgentAsync();
        Assert.True((await TestBroker.CallAsync(agent, "inventory_list")).Ok);

        foreach (var m in new[] { "admin.auth.state", "admin.auth.initialize", "admin.auth.login", "admin.auth.logout", "admin.auth.change_password", "admin.auth.reseal", "admin.settings.get", "admin.settings.set" })
        {
            var r = await agent.SendAsync(m, new { password = TestBroker.AdminPassword }, CancellationToken.None);
            Assert.Equal(ErrorCodes.InvalidArgument, r.Error!.Code);
        }

        // A valid administrative session buys nothing here: the request is malformed.
        agent.Session = b.Session();
        Assert.Equal(ErrorCodes.InvalidArgument, (await TestBroker.CallAsync(agent, "inventory_list")).Error!.Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await agent.SendAsync(AdminMethods.Status, new { }, CancellationToken.None)).Error!.Code);
    }

    [Fact]
    public async Task Changes_made_outside_the_admin_channel_are_reported_at_login_and_changes_made_through_it_are_not()
    {
        await using var b = new TestBroker();
        await using var client = await b.AdminRawAsync();
        Assert.Equal("intact", (await LoginAsync(client)).GetProperty("sealStatus").GetString());

        // Changes through the channel, including ones made by different sessions, leave the seal intact.
        Good(await Send(client, AdminMethods.InventoryImport, new { document = TestBroker.SampleInventory() }));
        Good(await Send(client, AdminMethods.PrincipalAdd, new { id = "agent-test", sid = TestBroker.CurrentSid }));
        Good(await Send(client, AdminMethods.PolicyGrantRole, new { principalId = "agent-test", role = "observer", resourceSelector = "id:" + TestBroker.Linux }));
        Good(await Send(client, AdminMethods.LogPolicySet, new { resourceId = TestBroker.Linux, source = "system", enabled = true }));
        Good(await Send(client, "admin.settings.set", new { values = new { healthCacheSeconds = 30 } }));
        Good(await Send(client, "admin.auth.logout"));
        client.Session = null;
        Assert.Empty(Groups(await LoginAsync(client)));

        async Task ExpectAsync(string group, Action tamper)
        {
            Good(await Send(client, "admin.auth.logout"));
            client.Session = null;
            tamper();
            var login = await LoginAsync(client);
            Assert.Equal("modified", login.GetProperty("sealStatus").GetString());
            Assert.Equal([group], Groups(login));
            Assert.Equal("modified", (await Send(client, AdminMethods.Status)).Result!.Value.GetProperty("configurationSeal").GetString());

            // Logging in again does not clear it; only the explicit acknowledgement does.
            await using var again = await b.AdminRawAsync();
            Assert.Equal([group], Groups(await LoginAsync(again)));
            Good(await Send(again, "admin.auth.logout"));
            again.Session = null;
            Good(await Send(client, "admin.auth.reseal"));
            Assert.Equal("intact", (await Send(client, AdminMethods.Status)).Result!.Value.GetProperty("configurationSeal").GetString());
            Assert.Empty(Groups(await LoginAsync(again)));
            Good(await Send(again, "admin.auth.logout"));
        }

        void Sql(string sql) => b.Runtime.Database.Write(db => { Assert.True(db.Exec(sql) > 0, "tamper statement changed nothing"); });

        await ExpectAsync("policy", () => Sql("UPDATE policy_rules SET resource_selector='*'"));
        await ExpectAsync("identities", () => Sql("UPDATE principals SET binding_value='S-1-5-18'"));
        await ExpectAsync("hosts", () => Sql("UPDATE endpoints SET hostname='elsewhere.example.invalid' WHERE resource_id='" + TestBroker.Linux + "'"));
        await ExpectAsync("trust", () => Sql("UPDATE trust_profiles SET fingerprints_json='[\"SHA256:" + new string('B', 43) + "\"]'"));
        await ExpectAsync("settings", () => Sql("UPDATE settings SET value='0'"));
        await ExpectAsync("startup-file", () => File.WriteAllText(b.StartupFilePath, """{"Broker":{"SingleAccountMode":true}}"""));
    }

    [Fact]
    public async Task A_change_made_outside_the_channel_during_a_session_is_not_sealed_over_by_the_next_admin_call()
    {
        await using var b = new TestBroker();
        await using var client = await b.AdminRawAsync();
        await LoginAsync(client);
        Good(await Send(client, AdminMethods.PrincipalAdd, new { id = "agent-test", sid = TestBroker.CurrentSid }));

        b.Runtime.Database.Write(db => db.Exec("UPDATE principals SET binding_value='S-1-5-18'"));

        // An ordinary administrative write follows. It must not bless the edit above.
        Good(await Send(client, "admin.settings.set", new { values = new { healthCacheSeconds = 45 } }));
        Assert.Equal("modified", (await Send(client, AdminMethods.Status)).Result!.Value.GetProperty("configurationSeal").GetString());

        await using var again = await b.AdminRawAsync();
        Assert.Contains("identities", Groups(await LoginAsync(again)));
    }

    [Fact]
    public async Task Replacing_the_stored_hash_locks_the_real_password_out_which_is_the_signal()
    {
        await using var b = new TestBroker();
        await using var client = await b.AdminRawAsync();
        var forged = JsonSerializer.Serialize(new { Alg = "pbkdf2-sha256", Iterations = 1, Salt = Convert.ToBase64String(new byte[16]), Hash = Convert.ToBase64String(new byte[32]) });
        b.Runtime.Database.Write(db => db.Exec("UPDATE meta SET value=$v WHERE key='admin_password'", ("$v", forged)));
        Assert.Equal(ErrorCodes.Unauthorized, (await Send(client, "admin.auth.login", new { password = TestBroker.AdminPassword })).Error!.Code);
    }

    [Fact]
    public async Task Settings_are_validated_stored_and_applied_at_the_next_start()
    {
        await using var b = new TestBroker();
        await using var client = await b.AdminRawAsync();
        await LoginAsync(client);

        var before = (await Send(client, "admin.settings.get")).Result!.Value;
        Assert.False(before.GetProperty("restartRequired").GetBoolean());
        Assert.Equal(b.Options.MaxGlobalReads, before.GetProperty("values").GetProperty("maxGlobalReads").GetInt32());
        var target = b.Options.MaxGlobalReads == 9 ? 10 : 9;

        Assert.Equal(ErrorCodes.InvalidArgument, (await Send(client, "admin.settings.set", new { values = new { maxGlobalReads = 0 } })).Error!.Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await Send(client, "admin.settings.set", new { values = new { maxGlobalReads = 100000 } })).Error!.Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await Send(client, "admin.settings.set", new { values = new { insecureDevelopmentMode = 0 } })).Error!.Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await Send(client, "admin.settings.set", new { values = new { } })).Error!.Code);
        // A request with one bad value changes nothing.
        Assert.Equal(ErrorCodes.InvalidArgument, (await Send(client, "admin.settings.set", new { values = new { maxGlobalReads = target, auditRetentionDays = 1 } })).Error!.Code);
        Assert.False((await Send(client, "admin.settings.get")).Result!.Value.GetProperty("restartRequired").GetBoolean());

        Good(await Send(client, "admin.settings.set", new { values = new { maxGlobalReads = target } }));
        var pending = (await Send(client, "admin.settings.get")).Result!.Value;
        Assert.True(pending.GetProperty("restartRequired").GetBoolean());
        Assert.Equal(target, pending.GetProperty("values").GetProperty("maxGlobalReads").GetInt32());

        await b.RestartAsync();
        Assert.Equal(target, b.Runtime.Options.MaxGlobalReads);
        await using var after = await b.AdminAsync();
        Assert.False((await Send(after, "admin.settings.get")).Result!.Value.GetProperty("restartRequired").GetBoolean());

        // A stored value outside the allowed range is ignored at start, not trusted.
        b.Runtime.Database.Write(db => db.Exec("UPDATE settings SET value='100000' WHERE key='maxGlobalReads'"));
        await b.RestartAsync();
        Assert.Equal(target, b.Runtime.Options.MaxGlobalReads);
    }

    // ---------------------------------------------------------------- command-line client

    private sealed class RawTransport(BrokerClient client) : PirateBrig.Cli.IAdminTransport
    {
        public string? Session { get => client.Session; set => client.Session = value; }
        public Task<IpcResponse> SendAsync(string method, JsonElement parameters, CancellationToken ct) => client.SendAsync(method, parameters, ct);
    }

    /// <summary>Answers hidden prompts in order and records what was asked. A null answer is a console that is not interactive.</summary>
    private sealed class ScriptedPrompt(params string?[] answers) : PirateBrig.Cli.ISecretPrompt
    {
        public List<string> Labels { get; } = [];
        public byte[]? ReadHidden(string label)
        {
            Labels.Add(label);
            var answer = Labels.Count <= answers.Length ? answers[Labels.Count - 1] : null;
            return answer is null ? null : Encoding.UTF8.GetBytes(answer);
        }
    }

    private static async Task<(int Code, string Output, ScriptedPrompt Prompt)> CliAsync(TestBroker b, string?[] answers, params string[] args)
    {
        // No session on this connection: the program has to log in itself, as the installed one does.
        await using var client = await b.AdminRawAsync();
        var prompt = new ScriptedPrompt(answers);
        var writer = new StringWriter();
        var code = await new PirateBrig.Cli.AdminCli(new RawTransport(client), writer, prompt).RunAsync(args, CancellationToken.None);
        Assert.Null(client.Session);
        return (code, writer.ToString(), prompt);
    }

    [Fact]
    public async Task The_cli_asks_for_the_password_once_per_command_and_runs_nothing_without_it()
    {
        await using var b = new TestBroker().Seed();

        var (code, output, prompt) = await CliAsync(b, [TestBroker.AdminPassword], "principal", "list");
        Assert.Equal(0, code);
        Assert.Contains(TestBroker.AgentPrincipal, output);
        Assert.Single(prompt.Labels);
        Assert.DoesNotContain(TestBroker.AdminPassword, output);

        (code, output, prompt) = await CliAsync(b, [Wrong], "principal", "disable", TestBroker.AgentPrincipal);
        Assert.Equal(1, code);
        Assert.Contains("Nothing was run", output);
        Assert.DoesNotContain(Wrong, output);
        Assert.True(b.Runtime.Security.FindByIdentity(TestBroker.CurrentSid)!.IsActive);

        // A console that is not interactive (piped or redirected input) cannot supply the password.
        (code, output, prompt) = await CliAsync(b, [null], "principal", "disable", TestBroker.AgentPrincipal);
        Assert.Equal(2, code);
        Assert.Contains("interactive console", output);
        Assert.True(b.Runtime.Security.FindByIdentity(TestBroker.CurrentSid)!.IsActive);

        // The password is never an argument: extra words are a usage error and nothing is sent.
        (code, output, prompt) = await CliAsync(b, [], "password", "init", Replacement);
        Assert.Equal(2, code);
        Assert.Empty(prompt.Labels);

        // An unknown command does not prompt at all.
        (code, _, prompt) = await CliAsync(b, [TestBroker.AdminPassword], "no-such-command");
        Assert.Equal(2, code);
        Assert.Empty(prompt.Labels);

        // The session the program used is gone when it exits.
        Assert.DoesNotContain(b.AuditRows(), a => a.Record.Tool == "admin.principal.set_status");
        Assert.Contains(b.AuditRows(), a => a.Record.Tool == "admin.auth.logout" && a.Record.Outcome == "success");
    }

    [Fact]
    public async Task The_cli_sets_and_changes_the_password_through_hidden_prompts()
    {
        await using var b = new TestBroker(setPassword: false);

        var (code, output, _) = await CliAsync(b, [TestBroker.AdminPassword], "status");
        Assert.Equal(1, code);
        Assert.Contains("password init", output);

        (code, output, _) = await CliAsync(b, [TestBroker.AdminPassword, Replacement], "password", "init");
        Assert.Equal(1, code);
        Assert.Contains("did not match", output);
        Assert.False(b.Runtime.Auth.Initialized);

        (code, output, _) = await CliAsync(b, ["short", "short"], "password", "init");
        Assert.Equal(1, code);
        Assert.Contains("too weak", output);

        (code, output, _) = await CliAsync(b, [TestBroker.AdminPassword, TestBroker.AdminPassword], "password", "init");
        Assert.Equal(0, code);
        Assert.DoesNotContain(TestBroker.AdminPassword, output);

        (code, output, _) = await CliAsync(b, [Replacement, Replacement], "password", "init");
        Assert.Equal(1, code);
        Assert.Contains("already set", output);

        (code, output, _) = await CliAsync(b, [Wrong, Replacement, Replacement], "password", "change");
        Assert.Equal(1, code);
        Assert.Contains("Nothing was changed", output);

        (code, output, _) = await CliAsync(b, [TestBroker.AdminPassword, Replacement, Replacement], "password", "change");
        Assert.Equal(0, code);
        Assert.Equal(1, (await CliAsync(b, [TestBroker.AdminPassword], "status")).Code);
        Assert.Equal(0, (await CliAsync(b, [Replacement], "status")).Code);
    }

    [Fact]
    public async Task The_cli_warns_about_changes_made_outside_the_channel_and_can_accept_them()
    {
        await using var b = new TestBroker();
        Assert.DoesNotContain("warning", (await CliAsync(b, [TestBroker.AdminPassword], "settings", "set", "healthCacheSeconds", "40")).Output);
        b.Runtime.Database.Write(db => db.Exec("UPDATE settings SET value='41'"));

        var (code, output, _) = await CliAsync(b, [TestBroker.AdminPassword], "status");
        Assert.Equal(0, code);
        Assert.Contains("warning: configuration was changed outside the administrative channel", output);
        Assert.Contains("settings", output);

        Assert.Equal(0, (await CliAsync(b, [TestBroker.AdminPassword], "seal", "accept")).Code);
        Assert.DoesNotContain("warning", (await CliAsync(b, [TestBroker.AdminPassword], "status")).Output);
    }
}