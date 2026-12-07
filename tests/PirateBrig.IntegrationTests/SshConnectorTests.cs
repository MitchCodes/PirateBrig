using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using PirateBrig.Broker.Connections;
using PirateBrig.Core;
using PirateBrig.Tests;

namespace PirateBrig.IntegrationTests;

/// <summary>Records what would run and answers like a POSIX shell that quotes correctly. The line that asks which shell it is (ADR 050) is answered and counted, not recorded.</summary>
internal sealed class RecordingRunner : ISshCommandRunner
{
    public List<string> Commands { get; } = [];
    public string Stdout { get; set; } = "";
    public Func<string, SshCommandResult>? Reply { get; set; }
    /// <summary>What the host prints for the line that asks which shell it is. A POSIX shell's answer when not set.</summary>
    public Func<string, string>? ShellAnswer { get; set; }
    public int Probes;

    public Task<SshCommandResult> RunAsync(SshEndpoint endpoint, byte[] secret, string commandText, TimeSpan timeout, int maxBytes, CancellationToken ct)
    {
        if (SshLoginShell.IsProbe(commandText))
        {
            Interlocked.Increment(ref Probes);
            return Task.FromResult(new SshCommandResult(0, (ShellAnswer ?? SshLoginShell.PosixAnswer)(commandText), "", false));
        }
        lock (Commands) Commands.Add(commandText);
        return Task.FromResult(Reply?.Invoke(commandText) ?? new SshCommandResult(0, Stdout, "", false));
    }
}

public class SshRuleTests
{
    private const string Fingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private const string Safe = @"ls( -[la]+)? /var/log/[a-z.]+";

    private static object Config(string[]? allow = null, string[]? deny = null, bool ack = false, string auth = "key") => new
    {
        address = "192.0.2.50", port = 22, username = "brig", fingerprint = Fingerprint, authentication = auth,
        allow = allow ?? [Safe], deny = deny ?? [@".*/etc/(shadow|sudoers).*", @"rm .*"], acknowledgeRisky = ack,
    };

    private static async Task<(TestBroker Broker, RecordingRunner Runner)> ArrangeAsync(object? config = null, string secret = "synthetic-private-key-material")
    {
        var runner = new RecordingRunner();
        var b = new TestBroker(sshCommands: runner);
        b.Runtime.Security.AddPrincipal(TestBroker.AgentPrincipal, TestBroker.CurrentSid);
        var created = await b.AdminCallAsync("admin.connections.create", new { id = "box", type = "ssh", name = "Box", config = config ?? Config(), secretBase64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(secret)) });
        Assert.True(created.Ok, created.Error?.Code + " " + created.Result?.GetRawText());
        Assert.True((await b.AdminCallAsync("admin.connections.set_enabled", new { id = "box", enabled = true })).Ok);
        return (b, runner);
    }

    private static Task<IpcResponse> Grant(TestBroker b, string op = "exec", string mode = "allow", bool allowAll = false, bool raw = false, double? hours = null) =>
        b.AdminCallAsync("admin.grants.add", new { principalId = TestBroker.AgentPrincipal, connectionId = "box", operation = op, mode, allowAll, rawShell = raw, hours });

    private static async Task<JsonElement> Check(TestBroker b, object args)
    {
        var r = await b.AdminCallAsync("admin.connections.check", new { id = "box", operation = "exec", arguments = args });
        Assert.True(r.Ok, r.Error?.Code + " for " + JsonSerializer.Serialize(args));
        return r.Result!.Value;
    }

    private static string WithConnection(object args)
    {
        var node = JsonSerializer.SerializeToNode(args, StrictJson.Output)!.AsObject();
        node["connection"] = "box";
        return node.ToJsonString();
    }

    private static async Task<IpcResponse> Exec(TestBroker b, object args) => await b.CallAsync("ssh_exec", WithConnection(args));

    [Theory]
    [InlineData("ls", "ls")]
    [InlineData("/var/log/syslog", "/var/log/syslog")]
    [InlineData("-la", "-la")]
    [InlineData("a b", "'a b'")]
    [InlineData("it's", "'it'\\''s'")]
    [InlineData("", "''")]
    [InlineData("a;b", "'a;b'")]
    [InlineData("$(id)", "'$(id)'")]
    [InlineData("`id`", "'`id`'")]
    [InlineData("*", "'*'")]
    [InlineData("~", "'~'")]
    [InlineData("a\nb", "'a\nb'")]
    [InlineData("é", "'é'")]
    [InlineData("a=b", "a=b")]
    public void Every_word_with_a_meaning_to_the_shell_is_quoted_and_every_other_word_is_left_alone(string word, string expected) =>
        Assert.Equal(expected, SshCommandRules.Quote(word));

    [Fact]
    public void Words_that_cannot_be_sent_exactly_are_refused()
    {
        foreach (var bad in new[] { new[] { "ls", "a\0b" }, new[] { "ls", "\uD800" }, new[] { "ls", "\uDC00x" }, [""], new string[0], Enumerable.Repeat("x", 65).ToArray(), ["ls", new string('x', 4097)] })
            Assert.Throws<ToolException>(() => SshCommandRules.Render(bad));
        Assert.Equal("ls -la /tmp", SshCommandRules.Render(["ls", "-la", "/tmp"]));
        Assert.Throws<ToolException>(() => SshCommandRules.RenderRaw("a\0b"));
        Assert.Throws<ToolException>(() => SshCommandRules.RenderRaw(""));
    }

    [Fact]
    public async Task Rules_are_matched_against_the_exact_text_that_runs_and_must_match_all_of_it()
    {
        var (b, _) = await ArrangeAsync();
        await using var _b = b;
        string Verdict(JsonElement e) => e.GetProperty("verdict").GetString()!;

        Assert.Equal("listed", Verdict(await Check(b, new { argv = new[] { "ls", "-la", "/var/log/syslog" } })));
        Assert.Equal("listed", Verdict(await Check(b, new { argv = new[] { "ls", "/var/log/auth.log" } })));

        // Attempts to ride extra commands on an allowed one. Each extra is a word, so it is quoted and matches nothing.
        foreach (var attempt in new[]
        {
            new[] { "ls", "/var/log/a; id" }, new[] { "ls", "/var/log/a && id" }, new[] { "ls", "/var/log/a | sh" }, new[] { "ls", "/var/log/a\nid" },
            new[] { "ls", "/var/log/a", ";", "id" }, new[] { "ls", "/var/log/a", "&&", "id" }, new[] { "ls", "$(id)" }, new[] { "ls", "/var/log/`id`" },
            new[] { "ls", "/var/log/a", ">", "/etc/passwd" }, new[] { "ls", "-la", "/var/log/a", "extra" }, new[] { "ls", "/var/log/a b" }, new[] { "ls", "/var/log/*" },
            new[] { "ls ", "/var/log/a" }, new[] { "LS", "/var/log/a" }, new[] { "ls", "/var/log/ä" }, new[] { "ls", "/var/log/a​" },
        })
        {
            var e = await Check(b, new { argv = attempt });
            Assert.Equal("unlisted", Verdict(e));
        }
        // And the text the agent sees is the exact text.
        Assert.Contains("'/var/log/a; id'", (await Check(b, new { argv = new[] { "ls", "/var/log/a; id" } })).GetProperty("summary").GetString());
    }

    [Fact]
    public async Task Deny_rules_cannot_be_stepped_around_with_quoting_line_breaks_or_extra_words()
    {
        var (b, _) = await ArrangeAsync(Config(deny: [@"rm .*", @".*/etc/shadow.*", @"dd .*"], allow: [Safe]));
        await using var _b = b;
        foreach (var blocked in new[]
        {
            new[] { "rm", "-rf", "/" }, new[] { "rm", "a\nb" }, new[] { "rm", "-rf", "x\ny\nz" }, new[] { "cat", "/etc/shadow" }, new[] { "cat", "/etc/shadow\n" },
            new[] { "cat", "x\n/etc/shadow" }, new[] { "dd", "if=/dev/zero", "of=/dev/sda" }, new[] { "dd", "if=a\nb" },
        })
            Assert.Equal("blocked", (await Check(b, new { argv = blocked })).GetProperty("verdict").GetString());
        // Even a temporary allow-all does not lift a deny rule.
        Assert.Equal("blocked", (await Check(b, new { argv = new[] { "rm", "x" } })).GetProperty("underAllowAll").GetString());
        Assert.Equal("unlisted", (await Check(b, new { argv = new[] { "echo", "hi" } })).GetProperty("verdict").GetString());
        Assert.Equal("unlisted", (await Check(b, new { argv = new[] { "echo", "hi" } })).GetProperty("underAllowAll").GetString());
    }

    [Fact]
    public async Task A_rule_that_would_hang_or_cannot_be_evaluated_safely_is_refused_or_fails_safe()
    {
        // Lookaround and back-references are not available on the engine that cannot be made to take exponential time.
        foreach (var bad in new[] { "ls (?=a).*", "(a)\\1", "(?<=a)b", "(", "[", new string('a', 501), "" })
        {
            var r = await ConfigureAsync(allow: [bad]);
            Assert.Equal(ErrorCodes.InvalidArgument, r.Error!.Code);
        }
        // A pattern that is catastrophic for a backtracking engine is linear here.
        var evil = SshCommandRules.Compile("(a+)+b");
        var sw = Stopwatch.StartNew();
        Assert.False(SshCommandRules.Matches(evil, new string('a', 15000) + "c", failureCountsAsMatch: false));
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(2), "took " + sw.Elapsed);
        // Rules are anchored: a rule for "ls" does not allow "ls; id" and "a" does not match "aa".
        Assert.False(SshCommandRules.Matches(SshCommandRules.Compile("a"), "aa", false));
        Assert.True(SshCommandRules.Matches(SshCommandRules.Compile("a|aa"), "aa", false));
        Assert.True(SshCommandRules.Matches(SshCommandRules.Compile("rm .*"), "rm 'a\nb'", true));
    }

    private static async Task<IpcResponse> ConfigureAsync(string[]? allow = null, bool ack = false)
    {
        await using var b = new TestBroker(sshCommands: new RecordingRunner());
        return await b.AdminCallAsync("admin.connections.create", new { id = "bad", type = "ssh", name = "Bad", config = Config(allow: allow, ack: ack), secretBase64 = Convert.ToBase64String("k"u8.ToArray()) });
    }

    [Fact]
    public async Task An_allow_rule_that_also_permits_programs_that_run_anything_must_be_acknowledged()
    {
        foreach (var risky in new[] { ".*", "(ls|sh) .*", "/usr/bin/.*", "[a-z]+ .*", "bash( -c .*)?" })
        {
            var refused = await ConfigureAsync(allow: [risky]);
            Assert.Equal(ErrorCodes.InvalidArgument, refused.Error!.Code);
            Assert.Contains("allow", refused.Result!.Value.GetRawText());
            Assert.Contains("run other programs", refused.Result!.Value.GetRawText());
            Assert.True((await ConfigureAsync(allow: [risky], ack: true)).Ok, risky);
        }
        foreach (var fine in new[] { Safe, "uptime", "df -h", "systemctl status [a-z.-]+", @"cat /var/log/[a-z]+\.log" })
            Assert.True((await ConfigureAsync(allow: [fine])).Ok, fine);
        // The editor shows which programs the rule lets through.
        var shown = await ConfigureAsync(allow: ["(ls|sh|env) .*"]);
        Assert.Contains("sh", shown.Result!.Value.GetRawText());
        Assert.Contains("env", shown.Result!.Value.GetRawText());
    }

    [Fact]
    public async Task Configuration_is_validated_and_the_secret_is_required_and_never_returned()
    {
        await using var b = new TestBroker(sshCommands: new RecordingRunner());
        async Task<IpcResponse> Create(object config, string? secret = "k") => await b.AdminCallAsync("admin.connections.create", new { id = "x", type = "ssh", name = "X", config, secretBase64 = secret is null ? null : Convert.ToBase64String(Encoding.UTF8.GetBytes(secret)) });
        Assert.Equal(ErrorCodes.InvalidArgument, (await Create(Config(), null)).Error!.Code);
        foreach (var bad in new object[]
        {
            new { address = "host.example.invalid", username = "u", fingerprint = Fingerprint },
            new { address = "127.0.0.1", username = "u", fingerprint = Fingerprint },
            new { address = "169.254.169.254", username = "u", fingerprint = Fingerprint },
            new { address = "192.0.2.5", username = "u; id", fingerprint = Fingerprint },
            new { address = "192.0.2.5", username = "u", fingerprint = "SHA256:short" },
            new { address = "192.0.2.5", username = "u", fingerprint = Fingerprint, mode = "loose" },
            new { address = "192.0.2.5", username = "u", fingerprint = Fingerprint, port = 0 },
            new { address = "192.0.2.5", username = "u", fingerprint = Fingerprint, authentication = "telepathy" },
            new { address = "192.0.2.5", username = "u", fingerprint = Fingerprint, surprise = true },
        })
            Assert.Equal(ErrorCodes.InvalidArgument, (await Create(bad)).Error!.Code);
        Assert.True((await Create(Config())).Ok);
        var got = (await b.AdminCallAsync("admin.connections.get", new { id = "x" })).Result!.Value.GetRawText();
        Assert.DoesNotContain("synthetic", got);
        Assert.DoesNotContain("secretBase64", got);
        Assert.DoesNotContain(Convert.ToBase64String("k"u8.ToArray()), got);
        Assert.Contains("\"hasSecret\":true", got);
    }

    [Fact]
    public async Task Raw_shell_is_refused_unless_granted_and_deny_rules_still_apply_to_it()
    {
        var (b, runner) = await ArrangeAsync();
        await using var _b = b;
        Assert.True((await Grant(b, allowAll: true)).Ok); // allow-all without raw shell
        var raw = await Exec(b, new { shell = "ls /var/log | wc -l" });
        Assert.Equal(ErrorCodes.PolicyDenied, raw.Error!.Code);
        Assert.Empty(runner.Commands);

        Assert.True((await Grant(b, allowAll: true, raw: true)).Ok);
        var ok = await Exec(b, new { shell = "ls /var/log | wc -l" });
        Assert.True(ok.Ok, ok.Error?.Code);
        Assert.Equal(["ls /var/log | wc -l"], runner.Commands);
        // A deny rule is searched for anywhere in raw text, as a best effort.
        Assert.Equal(ErrorCodes.PolicyDenied, (await Exec(b, new { shell = "echo hi; rm -rf /tmp/x" })).Error!.Code);
        Assert.Single(runner.Commands);
        // Exactly one of argv and shell.
        Assert.Equal(ErrorCodes.InvalidArgument, (await Exec(b, new { shell = "id", argv = new[] { "id" } })).Error!.Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await Exec(b, new { })).Error!.Code);
    }

    [Fact]
    public async Task Allowed_commands_run_unlisted_ones_wait_for_a_human_and_what_runs_is_what_was_approved()
    {
        var (b, runner) = await ArrangeAsync();
        await using var _b = b;
        Assert.True((await Grant(b)).Ok);
        runner.Stdout = "total 0";
        var done = await Exec(b, new { argv = new[] { "ls", "-la", "/var/log/syslog" } });
        Assert.True(done.Ok, done.Error?.Code);
        Assert.Equal("done", done.Result!.Value.GetProperty("data").GetProperty("status").GetString());
        Assert.Equal("total 0", done.Result!.Value.GetProperty("data").GetProperty("result").GetProperty("stdout").GetString());
        Assert.Equal(["ls -la /var/log/syslog"], runner.Commands);

        // Not on the allow list: nothing runs until a person approves exactly this.
        var pending = (await Exec(b, new { argv = new[] { "systemctl", "restart", "nginx" } })).Result!.Value.GetProperty("data");
        Assert.Equal("approval_required", pending.GetProperty("status").GetString());
        Assert.Single(runner.Commands);
        var id = pending.GetProperty("requestId").GetString()!;
        var detail = (await b.AdminCallAsync("admin.approvals.get", new { id })).Result!.Value;
        Assert.Contains("systemctl restart nginx", detail.GetProperty("approval").GetProperty("summary").GetString());
        Assert.True(detail.GetProperty("digestRequired").GetBoolean()); // unbounded risk: the digest must be typed

        var digest = detail.GetProperty("approval").GetProperty("digest").GetString()!;
        Assert.Equal(ErrorCodes.InvalidArgument, (await b.AdminCallAsync("admin.approvals.decide", new { id, approve = true })).Error!.Code);
        Assert.True((await b.AdminCallAsync("admin.approvals.decide", new { id, approve = true, digest })).Ok);
        var ran = await b.CallAsync("approval_wait", $$"""{"requestId":"{{id}}","timeoutSeconds":5}""");
        Assert.Equal("done", ran.Result!.Value.GetProperty("data").GetProperty("status").GetString());
        Assert.Equal(["ls -la /var/log/syslog", "systemctl restart nginx"], runner.Commands);
        // It does not run again.
        await b.CallAsync("approval_wait", $$"""{"requestId":"{{id}}","timeoutSeconds":1}""");
        Assert.Equal(2, runner.Commands.Count);
    }

    [Fact]
    public async Task Remembering_a_command_allows_only_that_exact_command_and_a_command_that_runs_anything_cannot_be_remembered()
    {
        var (b, runner) = await ArrangeAsync();
        await using var _b = b;
        Assert.True((await Grant(b)).Ok);
        var id = (await Exec(b, new { argv = new[] { "systemctl", "status", "nginx" } })).Result!.Value.GetProperty("data").GetProperty("requestId").GetString()!;
        var digest = (await b.AdminCallAsync("admin.approvals.get", new { id })).Result!.Value.GetProperty("approval").GetProperty("digest").GetString()!;
        Assert.True((await b.AdminCallAsync("admin.approvals.decide", new { id, approve = true, scope = "remember", digest })).Ok);
        await b.CallAsync("approval_wait", $$"""{"requestId":"{{id}}","timeoutSeconds":5}""");

        Assert.Equal("done", (await Exec(b, new { argv = new[] { "systemctl", "status", "nginx" } })).Result!.Value.GetProperty("data").GetProperty("status").GetString());
        // Anything different, even by one word, still needs a person.
        foreach (var other in new[] { new[] { "systemctl", "status", "nginx", "extra" }, ["systemctl", "status", "ngin"], ["systemctl", "restart", "nginx"] })
            Assert.Equal("approval_required", (await Exec(b, new { argv = other })).Result!.Value.GetProperty("data").GetProperty("status").GetString());

        // A command that can run other programs is approved once, not remembered, and nothing is half-decided.
        var shell = (await Exec(b, new { argv = new[] { "sh", "a" } })).Result!.Value.GetProperty("data").GetProperty("requestId").GetString()!;
        var shellDigest = (await b.AdminCallAsync("admin.approvals.get", new { id = shell })).Result!.Value.GetProperty("approval").GetProperty("digest").GetString()!;
        // "sh a" exactly is not matched by the escape-hatch probes only if it differs; here it is the probe itself.
        var refused = await b.AdminCallAsync("admin.approvals.decide", new { id = shell, approve = true, scope = "remember", digest = shellDigest });
        Assert.Equal(ErrorCodes.InvalidArgument, refused.Error!.Code);
        Assert.Equal("pending", (await b.AdminCallAsync("admin.approvals.get", new { id = shell })).Result!.Value.GetProperty("approval").GetProperty("state").GetString());
        // Only the remembered command ran, twice. Nothing waiting for a person ran.
        Assert.Equal(2, runner.Commands.Count);
        Assert.All(runner.Commands, c => Assert.Equal("systemctl status nginx", c));
    }

    private static async Task<(string Id, string Digest)> AskAsync(TestBroker b, params string[] argv)
    {
        var id = (await Exec(b, new { argv })).Result!.Value.GetProperty("data").GetProperty("requestId").GetString()!;
        var digest = (await b.AdminCallAsync("admin.approvals.get", new { id })).Result!.Value.GetProperty("approval").GetProperty("digest").GetString()!;
        return (id, digest);
    }

    private static async Task<string> StatusOf(TestBroker b, params string[] argv)
    {
        var r = await Exec(b, new { argv });
        return r.Result is { } ok ? ok.GetProperty("data").GetProperty("status").GetString()! : "error:" + r.Error!.Code + " for " + string.Join(" ", argv);
    }

    [Fact]
    public async Task A_command_can_be_allowed_with_words_left_open_and_it_cannot_grow_into_another_command()
    {
        var (b, runner) = await ArrangeAsync();
        await using var _b = b;
        Assert.True((await Grant(b)).Ok);

        var (id, digest) = await AskAsync(b, "journalctl", "-u", "nginx", "-n", "50");
        var detail = (await b.AdminCallAsync("admin.approvals.get", new { id })).Result!.Value;
        Assert.True(detail.GetProperty("pattern").GetBoolean());
        // Any service name and any line count; the program and both options stay fixed.
        Assert.True((await b.AdminCallAsync("admin.approvals.decide", new { id, approve = true, scope = "pattern", digest, pattern = new[] { "exact", "exact", "name", "exact", "number" } })).Ok);
        Assert.Equal("done", (await b.CallAsync("approval_wait", $$"""{"requestId":"{{id}}","timeoutSeconds":5}""")).Result!.Value.GetProperty("data").GetProperty("status").GetString());

        Assert.Equal("done", await StatusOf(b, "journalctl", "-u", "sshd", "-n", "20"));
        Assert.Equal("done", await StatusOf(b, "journalctl", "-u", "my-app@1.service", "-n", "5"));
        Assert.Equal(["journalctl -u nginx -n 50", "journalctl -u sshd -n 20", "journalctl -u my-app@1.service -n 5"], runner.Commands);

        // Nothing else gets through the open words: more words, a second command in a word, an option in place of a name, a path, a different program,
        // a number with something after it, raw shell text.
        string[][] refused =
        [
            ["journalctl", "-u", "sshd", "-n", "20", "--file", "/var/log/x"],
            ["journalctl", "-u", "sshd; rm -rf /", "-n", "20"],
            ["journalctl", "-u", "sshd && id", "-n", "20"],
            ["journalctl", "-u", "$(id)", "-n", "20"],
            ["journalctl", "-u", "*", "-n", "20"],
            ["journalctl", "-u", "-D", "-n", "20"],
            ["journalctl", "-u", "../x", "-n", "20"],
            ["journalctl", "-u", "a/b", "-n", "20"],
            ["journalctl", "-u", "sshd", "-n", "20x"],
            ["journalctl", "-u", "sshd", "-n", "-1"],
            ["journalctl", "-u", "sshd", "-f", "20"],
            ["journalctl", "-u", "sshd"],
            ["journalctl", "-k", "sshd", "-n", "20"],
            ["/usr/bin/journalctl", "-u", "sshd", "-n", "20"],
            ["sh", "-u", "sshd", "-n", "20"],
        ];
        foreach (var argv in refused) Assert.Equal("approval_required", await StatusOf(b, argv));
        var raw = await b.CallAsync("ssh_exec", WithConnection(new { shell = "journalctl -u sshd -n 20; id" }));
        Assert.NotEqual("done", raw.Result?.GetProperty("data").GetProperty("status").GetString());
        // Only the three allowed commands ever ran.
        Assert.Equal(3, runner.Commands.Count);
    }

    [Fact]
    public async Task A_command_with_open_words_is_refused_unless_it_is_safe_and_nothing_is_half_decided()
    {
        var (b, runner) = await ArrangeAsync();
        await using var _b = b;
        Assert.True((await Grant(b)).Ok);

        async Task Refused(string[] argv, object? pattern, bool digestGiven = true, string scope = "pattern")
        {
            var (id, digest) = await AskAsync(b, argv);
            var r = await b.AdminCallAsync("admin.approvals.decide", new { id, approve = true, scope, digest = digestGiven ? digest : null, pattern });
            Assert.Equal(ErrorCodes.InvalidArgument, r.Error!.Code);
            Assert.Equal("pending", (await b.AdminCallAsync("admin.approvals.get", new { id })).Result!.Value.GetProperty("approval").GetProperty("state").GetString());
        }

        // The rule does not change anything about the connection when it is refused.
        var before = (await b.AdminCallAsync("admin.connections.get", new { id = "box" })).Result!.Value.GetRawText();
        await Refused(["journalctl", "-u", "a"], new[] { "exact", "exact", "exact" });               // nothing open: that is "remember", not a pattern
        await Refused(["journalctl", "-u", "a"], new[] { "exact", "name" });                          // wrong number of choices
        await Refused(["journalctl", "-u", "a"], new[] { "name", "exact", "name" });                  // the program cannot be open
        await Refused(["journalctl", "-u", "a"], new[] { "exact", "exact", "anything" });             // there is no "anything"
        await Refused(["journalctl", "-u", "a"], new[] { "exact", "exact", ".*" });                   // and no free-form pattern
        await Refused(["journalctl", "-u", "a"], new[] { "exact", "exact", "rest" });
        await Refused(["journalctl", "-u", "a"], null);                                               // no choices
        await Refused(["journalctl", "-u", "a"], "exact exact name");                                 // not a list
        await Refused(["journalctl", "-u", "a b"], new[] { "exact", "exact", "name" });               // the word asked for is not a plain name
        await Refused(["journalctl", "-u", "-x"], new[] { "exact", "exact", "name" });                // it starts with a dash
        await Refused(["journalctl", "-n", "007x"], new[] { "exact", "exact", "number" });
        await Refused(["a", "b", "c", "d", "e", "f"], new[] { "exact", "name", "name", "name", "name", "name" }); // five open words
        await Refused(["journalctl", "-u", "a"], new[] { "exact", "exact", "name" }, digestGiven: false);
        // A program that runs other programs is never given open words, whatever it is called or where it lives.
        foreach (var program in new[] { "env", "/usr/bin/env", "xargs", "git", "docker", "find", "sudo", "bash" })
        {
            var (id, digest) = await AskAsync(b, program, "x");
            Assert.False((await b.AdminCallAsync("admin.approvals.get", new { id })).Result!.Value.GetProperty("pattern").GetBoolean());
            Assert.Equal(ErrorCodes.InvalidArgument, (await b.AdminCallAsync("admin.approvals.decide", new { id, approve = true, scope = "pattern", digest, pattern = new[] { "exact", "name" } })).Error!.Code);
        }
        Assert.Equal(before, (await b.AdminCallAsync("admin.connections.get", new { id = "box" })).Result!.Value.GetRawText());
        Assert.Empty(runner.Commands);
    }

    [Fact]
    public async Task Open_words_are_offered_only_where_there_are_words_to_open()
    {
        var (b, _) = await ArrangeAsync();
        await using var _b = b;
        Assert.True((await Grant(b)).Ok);
        // A program with no arguments, and raw shell text, have nothing to open.
        var (single, _) = await AskAsync(b, "uptime");
        Assert.False((await b.AdminCallAsync("admin.approvals.get", new { id = single })).Result!.Value.GetProperty("pattern").GetBoolean());
        var (two, _) = await AskAsync(b, "uptime", "-p");
        Assert.True((await b.AdminCallAsync("admin.approvals.get", new { id = two })).Result!.Value.GetProperty("pattern").GetBoolean());
    }

    [Fact]
    public async Task Output_is_redacted_the_secret_is_never_shown_and_the_quoting_self_test_catches_a_bad_shell()
    {
        const string secret = "synthetic-password-9f8e7d6c5b4a";
        var (b, runner) = await ArrangeAsync(Config(auth: "password"), secret);
        await using var _b = b;
        Assert.True((await Grant(b)).Ok);
        runner.Stdout = "the password is " + secret + " ok";
        var r = await Exec(b, new { argv = new[] { "ls", "/var/log/a" } });
        var text = r.Result!.Value.GetRawText();
        Assert.DoesNotContain(secret, text);
        Assert.Contains("[REDACTED]", text);
        Assert.DoesNotContain(secret, string.Join("\n", b.Logs.Lines) + JsonSerializer.Serialize(b.AuditRows()));

        // A shell that quotes correctly passes; one that does not is reported.
        runner.Reply = cmd => new SshCommandResult(0, "a b'c\"d$HOME`id`;|&*?\\(){}<>!#~ é ", "", false);
        var good = (await b.AdminCallAsync("admin.connections.test", new { id = "box" })).Result!.Value;
        Assert.True(good.GetProperty("ok").GetBoolean());
        Assert.Equal("exact", good.GetProperty("quoting").GetString());
        runner.Reply = cmd => new SshCommandResult(0, "a b'c\"d/home/brig`id`;", "", false);
        var bad = (await b.AdminCallAsync("admin.connections.test", new { id = "box" })).Result!.Value;
        Assert.False(bad.GetProperty("ok").GetBoolean());
        Assert.Equal("failed", bad.GetProperty("quoting").GetString());
    }

    [Fact]
    public async Task The_agent_is_told_what_is_allowed_and_denied_and_how_to_send_commands()
    {
        var (b, _) = await ArrangeAsync();
        await using var _b = b;
        Assert.True((await Grant(b)).Ok);
        var info = (await b.CallAsync("connections_list")).Result!.Value.GetProperty("data").GetProperty("connections").EnumerateArray().Single();
        var rules = info.GetProperty("rules");
        Assert.Contains(Safe, rules.GetProperty("allowed").EnumerateArray().Select(x => x.GetString()));
        Assert.Contains("argv", rules.GetProperty("howToSend").GetString());
        var tool = await ToolSchema(b);
        Assert.Contains("argv", tool);
        Assert.Contains("\"additionalProperties\":false", tool.Replace(" ", ""));
    }

    private static async Task<string[]> ToolNames(TestBroker b)
    {
        await using var c = await b.AgentAsync();
        var list = (await c.SendAsync(IpcMethods.ToolsList, new { }, CancellationToken.None)).Result!.Value.GetProperty("tools").EnumerateArray();
        return list.Select(t => t.GetProperty("name").GetString()!).ToArray();
    }

    [Fact]
    public async Task The_ssh_rules_tool_shows_the_allowed_and_denied_lists_to_an_agent_that_may_run_commands_and_runs_nothing()
    {
        var (b, runner) = await ArrangeAsync();
        await using var _b = b;
        Assert.DoesNotContain("ssh_rules", await ToolNames(b));
        Assert.True((await Grant(b)).Ok);
        Assert.Contains("ssh_rules", await ToolNames(b));

        var r = await b.CallAsync("ssh_rules", "{}");
        Assert.True(r.Ok, r.Error?.Code);
        var data = r.Result!.Value.GetProperty("data");
        var box = data.GetProperty("connections").EnumerateArray().Single();
        Assert.Equal("box", box.GetProperty("id").GetString());
        var rules = box.GetProperty("rules");
        Assert.Equal([Safe], rules.GetProperty("allowed").EnumerateArray().Select(x => x.GetString()));
        Assert.Contains(@"rm .*", rules.GetProperty("denied").EnumerateArray().Select(x => x.GetString()));
        Assert.Equal("standard", rules.GetProperty("mode").GetString());
        Assert.Equal("allow", box.GetProperty("yourAccess").GetProperty("exec").GetString());
        Assert.False(box.GetProperty("yourAccess").GetProperty("allowAll").GetBoolean());
        Assert.Contains("single quotes", data.GetProperty("howRulesWork").GetString());

        // The same answer for one named connection, and the listing in connections_list agrees with it.
        var one = (await b.CallAsync("ssh_rules", """{"connection":"box"}""")).Result!.Value.GetProperty("data").GetProperty("connections").EnumerateArray().Single();
        Assert.Equal(rules.GetRawText(), one.GetProperty("rules").GetRawText());
        var listed = (await b.CallAsync("connections_list")).Result!.Value.GetProperty("data").GetProperty("connections").EnumerateArray().Single().GetProperty("rules");
        Assert.Equal(listed.GetRawText(), rules.GetRawText());

        // Nothing ran on the host, and nothing about the host or its credential is in the answer.
        Assert.Empty(runner.Commands);
        var text = r.Result!.Value.GetRawText();
        Assert.DoesNotContain("synthetic-private-key-material", text);
        Assert.DoesNotContain("192.0.2.50", text);
        Assert.DoesNotContain(Fingerprint, text);
    }

    [Fact]
    public async Task The_ssh_rules_tool_follows_the_right_to_run_commands_and_names_nothing_else()
    {
        var (b, _) = await ArrangeAsync();
        await using var _b = b;
        var other = await b.AdminCallAsync("admin.connections.create", new { id = "other", type = "ssh", name = "Other", config = Config(allow: [@"uptime"]), secretBase64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("synthetic-key-2")) });
        Assert.True(other.Ok, other.Error?.Code);

        // No grant at all: the tool is not offered and so cannot be called.
        Assert.Equal(ErrorCodes.InvalidArgument, (await b.CallAsync("ssh_rules", "{}")).Error!.Code);

        // A grant on one connection shows that connection only; the other one and one that does not exist answer alike.
        Assert.True((await Grant(b, mode: "ask")).Ok);
        var ask = (await b.CallAsync("ssh_rules", "{}")).Result!.Value.GetProperty("data").GetProperty("connections").EnumerateArray().Single();
        Assert.Equal("box", ask.GetProperty("id").GetString());
        Assert.Equal("ask", ask.GetProperty("yourAccess").GetProperty("exec").GetString());
        var notMine = await b.CallAsync("ssh_rules", """{"connection":"other"}""");
        var unknown = await b.CallAsync("ssh_rules", """{"connection":"nothing"}""");
        Assert.Equal(ErrorCodes.NotFound, notMine.Error!.Code);
        Assert.Equal(ErrorCodes.NotFound, unknown.Error!.Code);
        Assert.Equal(notMine.Error.Message, unknown.Error.Message);

        // Allow-all and raw shell are reported as the broker will treat them.
        Assert.True((await Grant(b, allowAll: true, raw: true)).Ok);
        var all = (await b.CallAsync("ssh_rules", "{}")).Result!.Value.GetProperty("data").GetProperty("connections").EnumerateArray().Single().GetProperty("yourAccess");
        Assert.Equal("allow", all.GetProperty("exec").GetString());
        Assert.True(all.GetProperty("allowAll").GetBoolean());
        Assert.True(all.GetProperty("rawShell").GetBoolean());

        // A deny grant on the connection takes the tool away with the right to use it.
        Assert.True((await Grant(b, mode: "deny")).Ok);
        Assert.DoesNotContain("ssh_rules", await ToolNames(b));
        Assert.Equal(ErrorCodes.InvalidArgument, (await b.CallAsync("ssh_rules", """{"connection":"box"}""")).Error!.Code);
    }

    [Fact]
    public async Task The_tool_descriptions_say_when_to_use_each_tool_and_that_none_of_them_runs_on_the_agents_own_machine()
    {
        var (b, _) = await ArrangeAsync();
        await using var _b = b;
        Assert.True((await Grant(b)).Ok);
        await using var c = await b.AgentAsync();
        var tools = (await c.SendAsync(IpcMethods.ToolsList, new { }, CancellationToken.None)).Result!.Value.GetProperty("tools").EnumerateArray()
            .ToDictionary(t => t.GetProperty("name").GetString()!, t => t.GetProperty("description").GetString()!);

        // The command tool says where it runs, what to do for local work, and where to look first.
        Assert.Contains("never runs on the machine you are running on", tools["ssh_exec"]);
        Assert.Contains("localhost", tools["ssh_exec"]);
        Assert.Contains("your own shell tool", tools["ssh_exec"]);
        Assert.Contains("ssh_rules", tools["ssh_exec"]);
        // It also says to use a typed tool where one fits, where the model reads it.
        Assert.Contains("use it instead of a command", tools["ssh_exec"]);
        Assert.Contains("typed tools", tools["ssh_rules"]);

        // Each fixed tool says when to call it, and what it does not do.
        Assert.Contains("first", tools["connections_list"]);
        Assert.Contains("approval_required", tools["approval_request"]);
        Assert.Contains("requestId", tools["approval_wait"]);
        Assert.Contains("without waiting", tools["approval_status"]);
        Assert.Contains("before ssh_exec", tools["ssh_rules"]);
        Assert.Contains("not a way to run a command", tools["ssh_rules"]);

        // Every tool generated from a connection repeats that it acts on the connection's system, so it cannot be missed.
        Assert.All(tools.Where(t => t.Key.StartsWith("ssh_exec", StringComparison.Ordinal)), t => Assert.Contains("does not act on the machine you are running on", t.Value));

        // The server's own instructions say the same thing before any tool is read.
        var instructions = PirateBrig.McpBridge.ServerDescription.Instructions;
        Assert.Contains("never on the machine you are running on", instructions);
        Assert.Contains("localhost", instructions);
        Assert.Contains("ssh_rules", instructions);
    }

    [Fact]
    public async Task The_ssh_rules_tool_takes_a_connection_id_and_nothing_else()
    {
        var (b, _) = await ArrangeAsync();
        await using var _b = b;
        Assert.True((await Grant(b)).Ok);
        foreach (var bad in new[] { """{"approved":true}""", """{"connection":"box","allow":["x"]}""", """{"connection":"../box"}""", """{"connection":7}""", """{"connection":""}""" })
            Assert.Equal(ErrorCodes.InvalidArgument, (await b.CallAsync("ssh_rules", bad)).Error!.Code);
    }

    private static async Task<string> ToolSchema(TestBroker b)
    {
        await using var c = await b.AgentAsync();
        var list = (await c.SendAsync(IpcMethods.ToolsList, new { }, CancellationToken.None)).Result!.Value.GetProperty("tools").EnumerateArray();
        return list.Single(t => t.GetProperty("name").GetString() == "ssh_exec").GetProperty("inputSchema").GetRawText();
    }
}

/// <summary>The real SSH.NET runner against the disposable WSL sshd, using a key that gets a plain shell as an unprivileged user.</summary>
[Collection("ssh-fixture")]
public sealed class SshExecutionFixtureTests(SshFixture fixture)
{
    private SshFixture.Info Need()
    {
        if (fixture.Value is null) Assert.Skip(fixture.Unavailable ?? "SSH fixture unavailable");
        return fixture.Value;
    }

    private static async Task<TestBroker> ArrangeAsync(SshFixture.Info f, string fingerprint, string[]? allow = null, string? key = null)
    {
        var b = new TestBroker(o => { o.ConnectDeadlineSeconds = 5; });
        b.Runtime.Security.AddPrincipal(TestBroker.AgentPrincipal, TestBroker.CurrentSid);
        var created = await b.AdminCallAsync("admin.connections.create", new
        {
            id = "box", type = "ssh", name = "Fixture", secretBase64 = Convert.ToBase64String(Encoding.ASCII.GetBytes(key ?? f.ShellKey)),
            config = new { address = f.Address, port = f.Port, username = f.Username, fingerprint, allow = allow ?? ["id -un", "printf .*"], deny = new[] { "rm .*" }, maxOutputBytes = 4096, acknowledgeRisky = true },
        });
        Assert.True(created.Ok, created.Error?.Code + " " + created.Result?.GetRawText());
        Assert.True((await b.AdminCallAsync("admin.connections.set_enabled", new { id = "box", enabled = true })).Ok);
        Assert.True((await b.AdminCallAsync("admin.grants.add", new { principalId = TestBroker.AgentPrincipal, connectionId = "box", operation = "exec", mode = "allow", allowAll = false })).Ok);
        return b;
    }

    private static async Task<JsonElement> Data(TestBroker b, object args)
    {
        var node = JsonSerializer.SerializeToNode(args, StrictJson.Output)!.AsObject();
        node["connection"] = "box";
        var r = await b.CallAsync("ssh_exec", node.ToJsonString());
        Assert.True(r.Ok, r.Error?.Code);
        return r.Result!.Value.GetProperty("data");
    }

    [Fact]
    public async Task What_the_shell_runs_is_exactly_the_words_the_agent_sent_for_a_corpus_of_hostile_words()
    {
        var f = Need();
        await using var b = await ArrangeAsync(f, f.HostKeyFingerprint, allow: ["printf .*"]);

        var test = (await b.AdminCallAsync("admin.connections.test", new { id = "box" })).Result!.Value;
        Assert.True(test.GetProperty("ok").GetBoolean(), test.GetRawText());

        string[] words =
        [
            "plain", "with space", "it's", "\"dq\"", "$HOME", "`id`", "$(id)", ";", "&&", "||", "|", ">", "<", "*", "?", "[a]", "{1,2}", "~", "~root", "!", "#x", "\\", "\\n",
            "line1\nline2", "tab\there", "-n", "--", "-e", "%s", "%n", "é", "日本語", "😀", "a b", "=", "a=b", "$IFS", "${PATH}", "‮evil", "'", "''", "'\"'\"'", new string('x', 3000),
        ];
        var argv = new List<string> { "printf", "%s\\001" };
        argv.AddRange(words);
        // The allow list covers "printf .*"; a deny rule would stop any word that makes it match, so this also proves quoted words cannot reach it.
        var d = await Data(b, new { argv });
        var expected = string.Concat(words.Select(w => w + "\u0001"));
        var got = d.GetProperty("result").GetProperty("stdout").GetString()!;
        Assert.Equal(expected.Length, got.Length);
        Assert.Equal(expected, got);
        Assert.Equal(0, d.GetProperty("result").GetProperty("exitStatus").GetInt32());
        Assert.Equal("", d.GetProperty("result").GetProperty("stderr").GetString());
    }

    [Fact]
    public async Task Injection_attempts_do_nothing_on_a_real_shell_and_a_listed_command_returns_real_output()
    {
        var f = Need();
        var marker = "/tmp/piratebrig-injection-" + Guid.NewGuid().ToString("N");
        await using var b = await ArrangeAsync(f, f.HostKeyFingerprint, allow: ["printf .*", "id -un"]);
        await using var _g = await UnrestrictedAsync(b);

        Assert.Equal(f.Username, (await Data(b, new { argv = new[] { "id", "-un" } })).GetProperty("result").GetProperty("stdout").GetString()!.Trim());

        // Each of these would create the marker file if any of it were interpreted by the shell.
        foreach (var hostile in new[] { $"x; touch {marker}", $"x && touch {marker}", $"x | tee {marker}", $"$(touch {marker})", $"`touch {marker}`", $"x\ntouch {marker}", $"x > {marker}" })
        {
            var d = await Data(b, new { argv = new[] { "printf", "%s", hostile } });
            Assert.Equal(hostile, d.GetProperty("result").GetProperty("stdout").GetString());
        }
        var (_, exists) = await SshFixture.WslAsync("-d", "Ubuntu", "--", "sh", "-c", $"test -e {marker} && echo YES || echo NO");
        Assert.Equal("NO", exists.Trim());
        await SshFixture.WslAsync("-d", "Ubuntu", "--", "rm", "-f", marker);
    }

    private static async Task<IAsyncDisposable> UnrestrictedAsync(TestBroker b)
    {
        // Allow-all, so words that match no allow rule still reach the real shell; the point is what the shell does with them.
        Assert.True((await b.AdminCallAsync("admin.grants.add", new { principalId = TestBroker.AgentPrincipal, connectionId = "box", operation = "exec", mode = "allow", allowAll = true })).Ok);
        return new Noop();
    }

    private sealed class Noop : IAsyncDisposable { public ValueTask DisposeAsync() => ValueTask.CompletedTask; }

    [Fact]
    public async Task Output_is_bounded_a_slow_command_times_out_and_exit_status_is_reported()
    {
        var f = Need();
        await using var b = await ArrangeAsync(f, f.HostKeyFingerprint);
        await using var _g = await UnrestrictedAsync(b);

        var big = await Data(b, new { argv = new[] { "yes", "0123456789abcdef" }, timeoutSeconds = 10 });
        Assert.True(big.GetProperty("result").GetProperty("truncated").GetBoolean());
        Assert.True(big.GetProperty("result").GetProperty("stdout").GetString()!.Length <= 4096);

        var fail = await Data(b, new { argv = new[] { "sh", "-c", "echo oops 1>&2; exit 3" } });
        Assert.Equal(3, fail.GetProperty("result").GetProperty("exitStatus").GetInt32());
        Assert.Contains("oops", fail.GetProperty("result").GetProperty("stderr").GetString());

        var sw = Stopwatch.StartNew();
        var slow = await b.CallAsync("ssh_exec", """{"connection":"box","argv":["sleep","30"],"timeoutSeconds":2}""");
        Assert.Equal(ErrorCodes.Timeout, slow.Error!.Code);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(15), "took " + sw.Elapsed);
    }

    [Fact]
    public async Task A_different_host_key_a_wrong_credential_and_a_closed_port_are_reported_without_running_anything()
    {
        var f = Need();
        var marker = "/tmp/piratebrig-should-not-exist-" + Guid.NewGuid().ToString("N");
        await using (var wrongKey = await ArrangeAsync(f, "SHA256:" + new string('Z', 43)))
        {
            Assert.True((await wrongKey.AdminCallAsync("admin.grants.add", new { principalId = TestBroker.AgentPrincipal, connectionId = "box", operation = "exec", mode = "allow", allowAll = true })).Ok);
            var r = await wrongKey.CallAsync("ssh_exec", JsonSerializer.Serialize(new { connection = "box", argv = new[] { "touch", marker } }));
            Assert.Equal(ErrorCodes.TrustFailure, r.Error!.Code);
            var test = (await wrongKey.AdminCallAsync("admin.connections.test", new { id = "box" })).Result!.Value;
            Assert.False(test.GetProperty("ok").GetBoolean());
            Assert.Equal("failed", test.GetProperty("hostKey").GetString());
        }
        await using (var wrongCredential = await ArrangeAsync(f, f.HostKeyFingerprint, key: f.StrayKey))
        {
            var test = (await wrongCredential.AdminCallAsync("admin.connections.test", new { id = "box" })).Result!.Value;
            Assert.False(test.GetProperty("ok").GetBoolean());
            Assert.Equal("credential_unavailable", test.GetProperty("reason").GetString());
        }
        var (_, exists) = await SshFixture.WslAsync("-d", "Ubuntu", "--", "sh", "-c", $"test -e {marker} && echo YES || echo NO");
        Assert.Equal("NO", exists.Trim());
    }
}
