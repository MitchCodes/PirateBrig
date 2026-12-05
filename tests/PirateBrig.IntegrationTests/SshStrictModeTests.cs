using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.Json;
using PirateBrig.Broker;
using PirateBrig.Broker.Connections;
using PirateBrig.Core;
using PirateBrig.Tests;

namespace PirateBrig.IntegrationTests;

/// <summary>Strict mode with a recording runner: what the broker sends, how it reads the helper's answer, and what it refuses before sending.</summary>
public class SshStrictModeRuleTests
{
    private const string Fingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private const string Helper = "/usr/local/sbin/piratebrig-exec";

    private static object Config(string mode = "strict", string? helper = null, string[]? allow = null) => helper is null
        ? new { address = "192.0.2.50", port = 22, username = "brig", fingerprint = Fingerprint, authentication = "key", mode, allow = allow ?? ["/usr/bin/printf .*", "/usr/bin/id -un"], deny = new[] { "/bin/rm .*" } }
        : (object)new { address = "192.0.2.50", port = 22, username = "brig", fingerprint = Fingerprint, authentication = "key", mode, helper, allow = allow ?? ["/usr/bin/printf .*", "/usr/bin/id -un"], deny = new[] { "/bin/rm .*" } };

    private static async Task<(TestBroker Broker, RecordingRunner Runner)> ArrangeAsync(object? config = null, bool allowAll = true)
    {
        var runner = new RecordingRunner();
        var b = new TestBroker(sshCommands: runner);
        b.Runtime.Security.AddPrincipal(TestBroker.AgentPrincipal, TestBroker.CurrentSid);
        var created = await b.AdminCallAsync("admin.connections.create", new { id = "box", type = "ssh", name = "Box", config = config ?? Config(), secretBase64 = Convert.ToBase64String("synthetic-private-key-material"u8.ToArray()) });
        Assert.True(created.Ok, created.Error?.Code + " " + created.Result?.GetRawText());
        Assert.True((await b.AdminCallAsync("admin.connections.set_enabled", new { id = "box", enabled = true })).Ok);
        Assert.True((await b.AdminCallAsync("admin.grants.add", new { principalId = TestBroker.AgentPrincipal, connectionId = "box", operation = "exec", mode = "allow", allowAll, rawShell = allowAll })).Ok);
        return (b, runner);
    }

    private static string Answer(int? status = 0, int? signal = null, string stdout = "", string stderr = "", bool truncated = false, bool timedOut = false) =>
        JsonSerializer.Serialize(new { v = 1, helper = "1.0.0", status, signal, stdout, stderr, truncated, timedOut });

    private static async Task<JsonElement> Check(TestBroker b, object args)
    {
        var r = await b.AdminCallAsync("admin.connections.check", new { id = "box", operation = "exec", arguments = args });
        Assert.True(r.Ok, r.Error?.Code);
        return r.Result!.Value;
    }

    [Fact]
    public async Task Strict_mode_and_a_helper_path_are_accepted_and_nonsense_is_refused()
    {
        var (b, _) = await ArrangeAsync(Config(helper: "/opt/brig/piratebrig-exec"));
        await using var _b = b;
        var saved = (await b.AdminCallAsync("admin.connections.get", new { id = "box" })).Result!.Value.GetRawText();
        Assert.Contains("strict", saved);
        Assert.Contains("/opt/brig/piratebrig-exec", saved);

        foreach (var (mode, helper) in new[] { ("loose", null), ("strict", "piratebrig-exec"), ("strict", "/usr/local/../bin/x"), ("strict", "/usr/local/sbin/exec;id"), ("strict", "//x"), ("strict", "/a b/c"), ("strict", "/..") })
        {
            var r = await b.AdminCallAsync("admin.connections.create", new { id = "bad", type = "ssh", name = "Bad", config = Config(mode, helper), secretBase64 = Convert.ToBase64String("k"u8.ToArray()) });
            Assert.False(r.Ok, mode + " " + helper);
        }
    }

    [Fact]
    public async Task In_strict_mode_raw_shell_and_a_program_without_a_full_path_are_blocked_even_under_allow_all()
    {
        var (b, runner) = await ArrangeAsync();
        await using var _b = b;
        Assert.Equal("blocked", (await Check(b, new { shell = "id | cat" })).GetProperty("verdict").GetString());
        Assert.Equal("blocked", (await Check(b, new { argv = new[] { "id", "-un" } })).GetProperty("verdict").GetString());
        Assert.Equal("listed", (await Check(b, new { argv = new[] { "/usr/bin/id", "-un" } })).GetProperty("verdict").GetString());
        Assert.Equal("blocked", (await Check(b, new { argv = new[] { "/bin/rm", "-rf", "/x" } })).GetProperty("verdict").GetString());

        var raw = await b.CallAsync("ssh_exec", """{"connection":"box","shell":"id | cat"}""");
        Assert.False(raw.Ok);
        var relative = await b.CallAsync("ssh_exec", """{"connection":"box","argv":["id","-un"]}""");
        Assert.False(relative.Ok);
        Assert.Empty(runner.Commands);
    }

    [Fact]
    public async Task The_host_receives_the_helper_and_one_encoded_word_and_hostile_text_never_appears_in_the_command_line()
    {
        var (b, runner) = await ArrangeAsync();
        await using var _b = b;
        runner.Reply = _ => new SshCommandResult(0, Answer(stdout: "ok\n"), "", false);
        string[] hostile = ["x; touch /tmp/pwn", "$(id)", "`id`", "a'b\"c", "line1\nline2", "| tee /tmp/x", "é日本語😀"];
        var argv = new List<string> { "/usr/bin/printf", "%s" };
        argv.AddRange(hostile);
        var r = await b.CallAsync("ssh_exec", JsonSerializer.Serialize(new { connection = "box", argv }));
        Assert.True(r.Ok, r.Error?.Code);
        var d = r.Result!.Value.GetProperty("data").GetProperty("result");
        Assert.Equal("ok\n", d.GetProperty("stdout").GetString());
        Assert.Equal(0, d.GetProperty("exitStatus").GetInt32());

        var sent = Assert.Single(runner.Commands);
        var parts = sent.Split(" ").Select(x => x.Trim((char)39)).ToArray();
        Assert.Equal(2, parts.Length);
        Assert.Equal(Helper, parts[0]);
        Assert.Matches("^[A-Za-z0-9+/=]+$", parts[1]);
        foreach (var h in hostile.Where(x => x.Length > 3)) Assert.DoesNotContain(h, sent);
        using var request = JsonDocument.Parse(Convert.FromBase64String(parts[1]));
        Assert.Equal(1, request.RootElement.GetProperty("v").GetInt32());
        Assert.Equal(argv, request.RootElement.GetProperty("argv").EnumerateArray().Select(x => x.GetString()!).ToList());
        Assert.InRange(request.RootElement.GetProperty("timeoutSeconds").GetInt32(), 1, 600);
        Assert.Equal(262144, request.RootElement.GetProperty("maxBytes").GetInt32());
        Assert.Equal(4, request.RootElement.EnumerateObject().Count());
    }

    [Fact]
    public async Task The_helpers_answer_is_read_strictly_and_a_missing_helper_a_timeout_and_a_cut_answer_are_told_apart()
    {
        var (b, runner) = await ArrangeAsync();
        await using var _b = b;
        const string call = """{"connection":"box","argv":["/usr/bin/id","-un"]}""";

        async Task<IpcResponse> With(SshCommandResult result) { runner.Reply = _ => result; return await b.CallAsync("ssh_exec", call); }

        var signalled = await With(new(0, Answer(status: null, signal: 9), "", false));
        Assert.Equal(137, signalled.Result!.Value.GetProperty("data").GetProperty("result").GetProperty("exitStatus").GetInt32());
        var failed = await With(new(0, Answer(status: 3, stderr: "boom"), "", false));
        Assert.Equal(3, failed.Result!.Value.GetProperty("data").GetProperty("result").GetProperty("exitStatus").GetInt32());
        var cut = await With(new(0, Answer(truncated: true, stdout: "abc"), "", false));
        Assert.True(cut.Result!.Value.GetProperty("data").GetProperty("result").GetProperty("truncated").GetBoolean());

        Assert.Equal(ErrorCodes.Timeout, (await With(new(0, Answer(status: null, signal: 9, timedOut: true), "", false))).Error!.Code);
        Assert.Equal(ErrorCodes.PreconditionFailed, (await With(new(127, "", "sh: 1: /usr/local/sbin/piratebrig-exec: not found", false))).Error!.Code);
        Assert.Equal(ErrorCodes.ResponseRejected, (await With(new(0, Answer(), "", true))).Error!.Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await With(new(2, """{"v":1,"helper":"1.0.0","error":"bad_request"}""", "", false))).Error!.Code);
        foreach (var bad in new[] { "", "not json", "[]", "null", """{"v":2,"helper":"1.0.0","status":0}""", """{"v":1,"helper":"1.0.0"}""", """{"v":1,"helper":"1.0.0","status":0,"signal":9}""",
                     """{"v":1,"helper":"1.0.0","status":0,"extra":1}""", """{"v":1,"helper":"","status":0}""", """{"v":1,"helper":"1.0.0","status":"0"}""" })
            Assert.Equal(ErrorCodes.ResponseRejected, (await With(new(0, bad, "", false))).Error!.Code);
    }

    [Fact]
    public async Task The_connection_test_runs_the_helper_and_reports_its_version_or_that_it_is_missing()
    {
        var (b, runner) = await ArrangeAsync();
        await using var _b = b;
        runner.Reply = cmd =>
        {
            using var req = JsonDocument.Parse(Convert.FromBase64String(cmd.Split(' ')[1].Trim((char)39)));
            // This host's helper is the first version: it does not know the question about its own identity.
            if (req.RootElement.GetProperty("v").GetInt32() == 2) return new SshCommandResult(2, """{"v":1,"helper":"1.0.0","error":"bad_request"}""", "", false);
            var argv = req.RootElement.GetProperty("argv").EnumerateArray().Select(x => x.GetString()).ToArray();
            Assert.Equal("/usr/bin/printf", argv[0]);
            return new SshCommandResult(0, Answer(stdout: argv[2] ?? ""), "", false);
        };
        var ok = (await b.AdminCallAsync("admin.connections.test", new { id = "box" })).Result!.Value;
        Assert.True(ok.GetProperty("ok").GetBoolean(), ok.GetRawText());
        Assert.Equal("1.0.0", ok.GetProperty("helper").GetString());

        runner.Reply = _ => new SshCommandResult(127, "", "not found", false);
        var missing = (await b.AdminCallAsync("admin.connections.test", new { id = "box" })).Result!.Value;
        Assert.False(missing.GetProperty("ok").GetBoolean());
        Assert.Contains("Install the helper", missing.GetProperty("reason").GetString());
    }

    [Fact]
    public async Task An_approved_command_is_remembered_with_the_mode_and_helper_kept()
    {
        var (b, _) = await ArrangeAsync(Config(helper: "/opt/brig/piratebrig-exec", allow: ["/usr/bin/id -un"]), allowAll: false);
        await using var _b = b;
        var desc = (await b.AdminCallAsync("admin.connections.get", new { id = "box" })).Result!.Value.GetRawText();
        Assert.Contains("/opt/brig/piratebrig-exec", desc);
        var info = (await b.CallAsync("connections_list")).Result!.Value.GetProperty("data").GetProperty("connections").EnumerateArray().Single().GetProperty("rules");
        Assert.Equal("strict", info.GetProperty("mode").GetString());
        Assert.Contains("full path", info.GetProperty("howToSend").GetString());
    }
}

/// <summary>Strict mode against the real helper and a real sshd, and the helper itself run directly under WSL.</summary>
[Collection("ssh-fixture")]
public sealed class SshStrictModeFixtureTests(SshFixture fixture)
{
    private SshFixture.Info Need()
    {
        if (fixture.Value is null) Assert.Skip(fixture.Unavailable ?? "SSH fixture unavailable");
        if (string.IsNullOrEmpty(fixture.Value.ExecHelper)) Assert.Skip("the fixture has no exec helper");
        return fixture.Value;
    }

    private static async Task<TestBroker> ArrangeAsync(SshFixture.Info f, string key, string? helper = null, string[]? allow = null)
    {
        var b = new TestBroker(o => { o.ConnectDeadlineSeconds = 5; });
        b.Runtime.Security.AddPrincipal(TestBroker.AgentPrincipal, TestBroker.CurrentSid);
        var created = await b.AdminCallAsync("admin.connections.create", new
        {
            id = "box", type = "ssh", name = "Fixture", secretBase64 = Convert.ToBase64String(Encoding.ASCII.GetBytes(key)),
            config = new { address = f.Address, port = f.Port, username = f.Username, fingerprint = f.HostKeyFingerprint, mode = "strict", helper = helper ?? f.ExecHelper, allow = allow ?? ["/usr/bin/printf .*", "/usr/bin/id -un"], deny = new[] { "/bin/rm .*" }, acknowledgeRisky = true },
        });
        Assert.True(created.Ok, created.Error?.Code + " " + created.Result?.GetRawText());
        Assert.True((await b.AdminCallAsync("admin.connections.set_enabled", new { id = "box", enabled = true })).Ok);
        Assert.True((await b.AdminCallAsync("admin.grants.add", new { principalId = TestBroker.AgentPrincipal, connectionId = "box", operation = "exec", mode = "allow", allowAll = true })).Ok);
        return b;
    }

    private static async Task<JsonElement> Data(TestBroker b, object args)
    {
        var node = JsonSerializer.SerializeToNode(args, StrictJson.Output)!.AsObject();
        node["connection"] = "box";
        var r = await b.CallAsync("ssh_exec", node.ToJsonString());
        Assert.True(r.Ok, JsonSerializer.Serialize(r.Error) + " for " + node.ToJsonString());
        return r.Result!.Value.GetProperty("data").GetProperty("result");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_hostile_word_corpus_comes_back_exactly_with_no_shell_on_the_path(bool forcedCommandKey)
    {
        var f = Need();
        await using var b = await ArrangeAsync(f, forcedCommandKey ? f.ExecKey : f.ShellKey);
        var test = (await b.AdminCallAsync("admin.connections.test", new { id = "box" })).Result!.Value;
        Assert.True(test.GetProperty("ok").GetBoolean(), test.GetRawText());
        Assert.Equal(HelperAssets.Version, test.GetProperty("helper").GetString());
        // The helper on the host is byte for byte the one this broker carries.
        Assert.Equal("matches", test.GetProperty("helperReviewed").GetString());
        Assert.Equal(HelperAssets.Sha256, test.GetProperty("helperDigest").GetString());

        string[] words =
        [
            "plain", "with space", "it's", "\"dq\"", "$HOME", "`id`", "$(id)", ";", "&&", "||", "|", ">", "<", "*", "?", "[a]", "{1,2}", "~", "~root", "!", "#x", "\\", "\\n",
            "line1\nline2", "tab\there", "-n", "--", "-e", "%s", "%n", "é", "日本語", "😀", "a b", "=", "a=b", "$IFS", "${PATH}", "‮evil", "'", "''", "'\"'\"'", new string('x', 3000),
        ];
        var argv = new List<string> { "/usr/bin/printf", "%s\\001" };
        argv.AddRange(words);
        var d = await Data(b, new { argv });
        Assert.Equal(string.Concat(words.Select(w => w + "\u0001")), d.GetProperty("stdout").GetString());
        Assert.Equal(0, d.GetProperty("exitStatus").GetInt32());
        Assert.Equal("", d.GetProperty("stderr").GetString());
    }

    [Fact]
    public async Task Nothing_in_an_argument_runs_and_a_program_still_gets_a_clean_environment_and_no_input()
    {
        var f = Need();
        var marker = "/tmp/piratebrig-strict-" + Guid.NewGuid().ToString("N");
        await using var b = await ArrangeAsync(f, f.ExecKey);
        foreach (var hostile in new[] { $"x; touch {marker}", $"$(touch {marker})", $"`touch {marker}`", $"x\ntouch {marker}", $"x > {marker}" })
            Assert.Equal(hostile, (await Data(b, new { argv = new[] { "/usr/bin/printf", "%s", hostile } })).GetProperty("stdout").GetString());
        var (_, exists) = await SshFixture.WslAsync("-d", "Ubuntu", "--", "sh", "-c", $"test -e {marker} && echo YES || echo NO");
        Assert.Equal("NO", exists.Trim());

        var env = (await Data(b, new { argv = new[] { "/usr/bin/env" } })).GetProperty("stdout").GetString()!;
        var known = new HashSet<string> { "PATH=/usr/bin:/bin", "LANG=C.UTF-8", "LC_ALL=C.UTF-8", "HOME=/", "SHELL=/usr/sbin/nologin" };
        Assert.All(env.Split('\n', StringSplitOptions.RemoveEmptyEntries), line => Assert.Contains(line, known));
        var pwd = (await Data(b, new { argv = new[] { "/usr/bin/pwd" } })).GetProperty("stdout").GetString();
        Assert.Equal("/\n", pwd);
        var cat = await Data(b, new { argv = new[] { "/usr/bin/cat" }, timeoutSeconds = 10 });
        Assert.Equal("", cat.GetProperty("stdout").GetString());
        Assert.Equal(0, cat.GetProperty("exitStatus").GetInt32());
    }

    [Fact]
    public async Task Output_is_bounded_a_slow_program_is_killed_and_a_missing_program_and_exit_codes_are_reported()
    {
        var f = Need();
        await using var b = await ArrangeAsync(f, f.ExecKey);

        var sw = Stopwatch.StartNew();
        var big = await Data(b, new { argv = new[] { "/usr/bin/yes", "0123456789abcdef" }, timeoutSeconds = 10 });
        Assert.True(big.GetProperty("truncated").GetBoolean());
        Assert.True(big.GetProperty("stdout").GetString()!.Length <= 262144 / 12);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(8), "took " + sw.Elapsed);

        Assert.Equal(3, (await Data(b, new { argv = new[] { "/bin/sh", "-c", "exit 3" } })).GetProperty("exitStatus").GetInt32());
        Assert.Equal(137, (await Data(b, new { argv = new[] { "/bin/sh", "-c", "kill -9 $$" } })).GetProperty("exitStatus").GetInt32());
        Assert.Equal(127, (await Data(b, new { argv = new[] { "/usr/bin/no-such-program-xyz" } })).GetProperty("exitStatus").GetInt32());

        sw.Restart();
        var slow = await b.CallAsync("ssh_exec", """{"connection":"box","argv":["/usr/bin/sleep","30"],"timeoutSeconds":3}""");
        Assert.Equal(ErrorCodes.Timeout, slow.Error!.Code);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(12), "took " + sw.Elapsed);
        // The helper kills the whole group, so no sleeper is left behind.
        await Task.Delay(500);
        var (_, left) = await SshFixture.WslAsync("-d", "Ubuntu", "--", "sh", "-c", "pgrep -fx 'sleep 30' >/dev/null && echo YES || echo NO");
        Assert.Equal("NO", left.Trim());
    }

    [Fact]
    public async Task A_missing_helper_is_reported_as_a_precondition_and_nothing_else_runs()
    {
        var f = Need();
        await using var b = await ArrangeAsync(f, f.ShellKey, helper: "/tmp/piratebrig-no-such-helper");
        var r = await b.CallAsync("ssh_exec", """{"connection":"box","argv":["/usr/bin/id","-un"]}""");
        Assert.Equal(ErrorCodes.PreconditionFailed, r.Error!.Code);
        var test = (await b.AdminCallAsync("admin.connections.test", new { id = "box" })).Result!.Value;
        Assert.False(test.GetProperty("ok").GetBoolean());
        Assert.Contains("Install the helper", test.GetProperty("reason").GetString());
    }

    [Fact]
    public async Task The_forced_command_key_can_run_the_helper_and_nothing_else()
    {
        var f = Need();
        var marker = "/tmp/piratebrig-forced-" + Guid.NewGuid().ToString("N");
        var runner = new SshNetCommandRunner(new BrokerOptions { ConnectDeadlineSeconds = 5 });
        var endpoint = new SshEndpoint(IPAddress.Parse(f.Address), f.Port, f.Username, f.HostKeyFingerprint, "key");
        var secret = Encoding.ASCII.GetBytes(f.ExecKey);
        var word = SshConnector.HelperWord(["/usr/bin/id", "-un"], 5, 4096);

        async Task<SshCommandResult> Run(string text) => await runner.RunAsync(endpoint, secret, text, TimeSpan.FromSeconds(10), 8192, CancellationToken.None);

        var good = await Run($"'{f.ExecHelper}' '{word}'");
        Assert.Equal(0, good.ExitStatus);
        Assert.Contains(f.Username, good.Stdout);

        foreach (var text in new[]
        {
            "id", $"id; touch {marker}", $"touch {marker}", "'/bin/sh' '" + word + "'", $"'{f.ExecHelper}' '{word}'; touch {marker}", $"'{f.ExecHelper}' '{word}' 'extra'",
            $"{f.ExecHelper} {word}", $"'{f.ExecHelper}'", "", $"'{f.ExecHelper}' '{word}' && touch {marker}", $"'/tmp/../tmp/piratebrig-ssh-fixture/piratebrig-exec' '{word}'",
        })
        {
            var r = await Run(text.Length == 0 ? " " : text);
            Assert.NotEqual(0, r.ExitStatus);
            Assert.DoesNotContain(f.Username, r.Stdout.Replace("\"helper\"", ""));
        }
        var (_, exists) = await SshFixture.WslAsync("-d", "Ubuntu", "--", "sh", "-c", $"test -e {marker} && echo YES || echo NO");
        Assert.Equal("NO", exists.Trim());
    }

    private static string Word(object request) => Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(request));

    private async Task<(int Code, JsonElement Json)> Direct(SshFixture.Info f, string word, params string[] more)
    {
        var args = new List<string> { "-d", "Ubuntu", "--", "/usr/bin/python3", "-I", f.ExecHelper };
        if (word.Length > 0) args.Add(word);
        args.AddRange(more);
        var (code, output) = await SshFixture.WslAsync(args.ToArray());
        using var doc = JsonDocument.Parse(output.Trim());
        return (code, doc.RootElement.Clone());
    }

    [Fact]
    public async Task Version_two_requests_are_a_closed_list_and_hello_reports_the_digest_the_broker_expects()
    {
        var f = Need();
        var (code, hello) = await Direct(f, Word(new { v = 2, op = "hello" }));
        Assert.Equal(0, code);
        Assert.Equal(2, hello.GetProperty("v").GetInt32());
        Assert.Equal(HelperAssets.Version, hello.GetProperty("helper").GetString());
        Assert.Equal(HelperAssets.Sha256, hello.GetProperty("result").GetProperty("sha256").GetString());

        var (rc, resources) = await Direct(f, Word(new { v = 2, op = "sys.resources" }));
        Assert.Equal(0, rc);
        var r = resources.GetProperty("result");
        Assert.True(r.GetProperty("memoryTotalBytes").GetInt64() > 0);
        Assert.True(r.GetProperty("cpuCount").GetInt32() > 0);
        Assert.Equal(3, r.GetProperty("loadAverage").GetArrayLength());
        Assert.True(r.GetProperty("uptimeSeconds").GetInt64() >= 0);
        Assert.NotEmpty(r.GetProperty("disks").EnumerateArray());
        Assert.DoesNotContain(r.GetProperty("network").EnumerateArray(), n => n.GetProperty("interface").GetString() == "lo");

        object[] bad =
        [
            new { v = 2, op = "fs.chown" }, new { v = 2, op = "exec" }, new { v = 2, op = "" }, new { v = 2 }, new { v = 2, op = "hello", extra = 1 },
            new { v = 2, op = "sys.resources", argv = new[] { "/bin/id" } }, new { v = 2, op = 7 }, new { v = 3, op = "hello" },
        ];
        foreach (var request in bad)
        {
            var (badCode, json) = await Direct(f, Word(request));
            Assert.Equal(2, badCode);
            Assert.Equal("bad_request", json.GetProperty("error").GetString());
        }
    }

    [Fact]
    public async Task A_version_two_exec_runs_one_program_and_only_the_kube_profile_adds_the_accounts_kubeconfig()
    {
        var f = Need();
        var plain = await Direct(f, Word(new { v = 2, op = "exec", argv = new[] { "/usr/bin/env" }, timeoutSeconds = 5, maxBytes = 8192 }));
        Assert.Equal(0, plain.Code);
        var plainEnv = plain.Json.GetProperty("result").GetProperty("stdout").GetString()!;
        Assert.DoesNotContain("KUBECONFIG", plainEnv);
        Assert.Contains("HOME=/\n", plainEnv);

        var kube = await Direct(f, Word(new { v = 2, op = "exec", argv = new[] { "/usr/bin/env" }, timeoutSeconds = 5, maxBytes = 8192, profile = "kube" }));
        var env = kube.Json.GetProperty("result").GetProperty("stdout").GetString()!.Split('\n', StringSplitOptions.RemoveEmptyEntries).ToDictionary(l => l[..l.IndexOf('=')], l => l[(l.IndexOf('=') + 1)..]);
        Assert.NotEqual("/", env["HOME"]);
        Assert.Equal(env["HOME"].TrimEnd('/') + "/.kube/config", env["KUBECONFIG"]);
        // Nothing else of the caller's environment comes along.
        Assert.Equal(["HOME", "KUBECONFIG", "LANG", "LC_ALL", "PATH", "SHELL"], env.Keys.Order().ToArray());

        object[] bad =
        [
            new { v = 2, op = "exec", argv = new[] { "/usr/bin/env" }, timeoutSeconds = 5, maxBytes = 8192, profile = "root" },
            new { v = 2, op = "exec", argv = new[] { "/usr/bin/env" }, timeoutSeconds = 5, maxBytes = 8192, profile = "kube", env = "X=1" },
            new { v = 2, op = "exec", argv = new[] { "env" }, timeoutSeconds = 5, maxBytes = 8192 },
            new { v = 2, op = "exec", argv = new[] { "/usr/bin/env" }, timeoutSeconds = 0, maxBytes = 8192 },
            new { v = 2, op = "exec", argv = new[] { "/usr/bin/env" }, maxBytes = 8192 },
            new { v = 1, op = "exec", argv = new[] { "/usr/bin/env" }, timeoutSeconds = 5, maxBytes = 8192 },
        ];
        foreach (var request in bad)
        {
            var (code, json) = await Direct(f, Word(request));
            Assert.Equal(2, code);
            Assert.Equal("bad_request", json.GetProperty("error").GetString());
        }
    }

    [Fact]
    public async Task The_helper_refuses_requests_it_will_not_run()
    {
        var f = Need();
        var good = new { v = 1, argv = new[] { "/usr/bin/true" }, timeoutSeconds = 5, maxBytes = 4096 };
        var (okCode, ok) = await Direct(f, Word(good));
        Assert.Equal(0, okCode);
        Assert.Equal(0, ok.GetProperty("status").GetInt32());

        object[] bad =
        [
            new { v = 1, argv = new[] { "true" }, timeoutSeconds = 5, maxBytes = 4096 },
            new { v = 1, argv = new[] { "./true" }, timeoutSeconds = 5, maxBytes = 4096 },
            new { v = 1, argv = Array.Empty<string>(), timeoutSeconds = 5, maxBytes = 4096 },
            new { v = 1, argv = new[] { "/usr/bin/true", "a\0b" }, timeoutSeconds = 5, maxBytes = 4096 },
            new { v = 1, argv = new[] { "/usr/bin/true" }, timeoutSeconds = 0, maxBytes = 4096 },
            new { v = 1, argv = new[] { "/usr/bin/true" }, timeoutSeconds = 601, maxBytes = 4096 },
            new { v = 1, argv = new[] { "/usr/bin/true" }, timeoutSeconds = 5, maxBytes = 100 },
            new { v = 1, argv = new[] { "/usr/bin/true" }, timeoutSeconds = 5, maxBytes = 99999999 },
            new { v = 2, argv = new[] { "/usr/bin/true" }, timeoutSeconds = 5, maxBytes = 4096 },
            new { v = 1, argv = new[] { "/usr/bin/true" }, timeoutSeconds = 5, maxBytes = 4096, env = "X=1" },
            new { v = 1, argv = new[] { "/usr/bin/true" }, timeoutSeconds = 5.5, maxBytes = 4096 },
            new { v = 1, argv = Enumerable.Repeat("/usr/bin/true", 65).ToArray(), timeoutSeconds = 5, maxBytes = 4096 },
        ];
        foreach (var request in bad)
        {
            var (code, json) = await Direct(f, Word(request));
            Assert.Equal(2, code);
            Assert.Equal("bad_request", json.GetProperty("error").GetString());
        }
        foreach (var word in new[] { "!!!", "e30=", Convert.ToBase64String("[]"u8.ToArray()), Convert.ToBase64String("{\"v\":1"u8.ToArray()) })
            Assert.Equal(2, (await Direct(f, word)).Code);
        Assert.Equal(2, (await Direct(f, Word(good), "extra")).Code);
        Assert.Equal(2, (await Direct(f, "")).Code);
    }
}
