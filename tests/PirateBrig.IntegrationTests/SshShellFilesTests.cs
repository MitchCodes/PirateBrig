using System.Text;
using System.Text.RegularExpressions;
using PirateBrig.Broker.Connections;
using PirateBrig.Core;
using PirateBrig.Tests;

namespace PirateBrig.IntegrationTests;

/// <summary>
/// The file verbs through the login shell without a real host: what the broker decides before it sends anything, what it sends, and what it makes of every kind
/// of answer. The scripts themselves run against a real shell in <see cref="SshShellFilesWslTests"/>.
/// </summary>
public class SshShellFilesTests
{
    private const string Fingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private const string Agent = TestBroker.AgentPrincipal;
    private const string Home = "/home/brig";

    private static readonly object Everywhere = new { general = new { read = "allow", create = "allow", write = "allow", modify = "allow", delete = "allow" } };

    private static async Task<(TestBroker Broker, RecordingRunner Runner)> ArrangeAsync(object files, string[]? denyCommands = null)
    {
        var runner = new RecordingRunner();
        var b = new TestBroker(sshCommands: runner);
        b.Runtime.Security.AddPrincipal(Agent, TestBroker.CurrentSid);
        var config = new Dictionary<string, object?>
        {
            ["address"] = "192.0.2.50", ["port"] = 22, ["username"] = "brig", ["fingerprint"] = Fingerprint, ["authentication"] = "password", ["mode"] = "standard",
            ["files"] = files, ["viaShell"] = new[] { "files" }, ["deny"] = denyCommands ?? [],
        };
        var created = await b.AdminCallAsync("admin.connections.create", new { id = "box", type = "ssh", name = "Box", config, secretBase64 = Convert.ToBase64String("synthetic-password"u8.ToArray()) });
        Assert.True(created.Ok, created.Error?.Code + " " + created.Result?.GetRawText());
        Assert.True((await b.AdminCallAsync("admin.connections.set_enabled", new { id = "box", enabled = true })).Ok);
        Assert.True((await b.AdminCallAsync("admin.grants.add", new { principalId = Agent, connectionId = "box", operation = "*", mode = "allow", allowAll = false })).Ok);
        SshConnector.ForgetHostPaths();
        return (b, runner);
    }

    private static string NonceOf(string command)
    {
        var m = Regex.Match(command, "^/bin/sh -c '[^']*' ([0-9a-f]{32}) ");
        Assert.True(m.Success, command);
        return m.Groups[1].Value;
    }

    private static SshCommandResult Framed(string command, string stdout, int rc = 0)
    {
        var n = NonceOf(command);
        return new SshCommandResult(0, $"{n} B\n{stdout}\n{n} E {rc}\n", $"{n} B\n\n{n} E {rc}\n", false);
    }

    private static string InnerOf(string command)
    {
        var nonce = NonceOf(command);
        return command[(command.IndexOf(nonce + " ", StringComparison.Ordinal) + nonce.Length + 1)..];
    }

    private static bool IsScript(string command) => InnerOf(command).Contains("/bin/sh -c ", StringComparison.Ordinal);

    /// <summary>Answers the home lookup and the real-path lookups as a plain host would, and the file script with <paramref name="script"/>.</summary>
    private static Func<string, SshCommandResult> Host(Func<string, string?> script, Func<string, string>? real = null) => command =>
    {
        var inner = InnerOf(command);
        if (inner.Contains("/usr/bin/getent passwd brig", StringComparison.Ordinal)) return Framed(command, $"brig:x:1000:1000:Brig:{Home}:/bin/sh\n");
        var at = inner.IndexOf("/usr/bin/realpath -m -- ", StringComparison.Ordinal);
        if (at >= 0)
            return Framed(command, string.Join("\n", inner[(at + "/usr/bin/realpath -m -- ".Length)..].Split(' ').Select(w => real is null ? w : real(w))) + "\n");
        return Framed(command, script(command) ?? "");
    };

    private static string Json(string text) => System.Text.Json.JsonSerializer.Serialize(text);

    // ---------------------------------------------------------------- the scripts as text

    [Fact]
    public void Every_script_is_one_plain_quoted_word_with_no_single_quote_and_fits_a_command_word()
    {
        var scripts = new Dictionary<string, string>
        {
            ["read"] = SshConnector.FsReadScript, ["create_directory"] = SshConnector.FsCreateDirectoryScript, ["create_file"] = SshConnector.FsCreateFileScript,
            ["write"] = SshConnector.FsWriteScript, ["append"] = SshConnector.FsAppendScript, ["chmod"] = SshConnector.FsChmodScript, ["rename"] = SshConnector.FsRenameScript,
            ["delete"] = SshConnector.FsDeleteScript,
        };
        foreach (var (name, script) in scripts)
        {
            Assert.DoesNotContain('\'', script);
            Assert.DoesNotContain('\0', script);
            Assert.DoesNotContain('\n', script);
            Assert.True(script.Length < 3800, name + " is " + script.Length);
            Assert.Equal("'" + script + "'", SshCommandRules.Quote(script));
            // No script takes a command from its parameters: nothing in it evaluates a parameter as text.
            Assert.DoesNotMatch(@"\beval\b|\bsource\b|\bsh -c\b|\bbash\b|\bxargs\b|\$\(\$|`", script);
        }
        // They are frozen: a change to what the host runs has to be a change to this list as well.
        var hash = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(string.Join("\n", scripts.OrderBy(s => s.Key).Select(s => s.Value)))))[..16];
        Assert.Equal(ExpectedScriptsHash, hash);
    }

    private const string ExpectedScriptsHash = "1c66c4829cc53db7";

    [Fact]
    public async Task The_largest_write_is_still_one_command_line_of_short_words()
    {
        var (b, runner) = await ArrangeAsync(Everywhere);
        await using var _b = b;
        runner.Reply = Host(_ => "OK\n6144");
        var content = Convert.ToBase64String(new byte[6144]);
        var r = await b.CallAsync("ssh_fs_create", $$"""{"connection":"box","action":"create_file","path":"~/big.bin","encoding":"base64","content":"{{content}}"}""");
        Assert.True(r.Ok, r.Error?.Code);
        var command = runner.Commands.Single(IsScript);
        Assert.True(command.Length <= SshCommandRules.MaxRenderedLength, command.Length.ToString());
        // Every word that is not the script is short; the content is in pieces.
        var words = InnerOf(command).Split(' ').Where(w => w.Length > 0);
        Assert.All(words, w => Assert.True(w.Length <= SshCommandRules.MaxWordLength || w.StartsWith('\'')));
        Assert.True(Regex.Matches(command, "[A-Za-z0-9+/=]{2048}").Count >= 4);
    }

    // ---------------------------------------------------------------- decided before anything is sent

    [Fact]
    public async Task A_protected_or_never_touch_path_is_refused_after_only_two_lookups_and_the_script_is_never_sent()
    {
        var (b, runner) = await ArrangeAsync(new { general = new { read = "allow", write = "allow", delete = "allow" }, deny = new[] { "~/private" } });
        await using var _b = b;
        runner.Reply = Host(_ => throw new InvalidOperationException("no script may be sent"));
        // Spelled with the home folder instead of "~", and through a private folder of the owner's.
        foreach (var path in new[] { Home + "/.ssh/id_ed25519", Home + "/.bashrc", "~/.kube/config", Home + "/private/notes", "/etc/sudoers.d/x", "/proc/self/environ" })
        {
            var r = await b.CallAsync("ssh_fs_write", $$"""{"connection":"box","path":{{Json(path)}},"content":"x"}""");
            Assert.True(r.Error?.Code == ErrorCodes.PolicyDenied, path + " -> " + (r.Ok ? "allowed" : r.Error?.Code));
        }
        Assert.DoesNotContain(runner.Commands, IsScript);
        // Reading is refused for the same places: the shell path does not read more than the helper does.
        var read = await b.CallAsync("ssh_fs_read", $$"""{"connection":"box","action":"read","path":"{{Home}}/.ssh/id_ed25519"}""");
        Assert.Equal(ErrorCodes.PolicyDenied, read.Error!.Code);
        Assert.DoesNotContain(runner.Commands, IsScript);
    }

    [Fact]
    public async Task A_protected_place_is_found_where_the_host_really_has_it()
    {
        var (b, runner) = await ArrangeAsync(Everywhere);
        await using var _b = b;
        // On this host the folder ~/.ssh is really /data/keys.
        runner.Reply = Host(_ => throw new InvalidOperationException("no script may be sent"), w => w == Home + "/.ssh" ? "/data/keys" : w);
        var r = await b.CallAsync("ssh_fs_read", """{"connection":"box","action":"read","path":"/data/keys/id"}""");
        Assert.Equal(ErrorCodes.PolicyDenied, r.Error!.Code);
        Assert.DoesNotContain(runner.Commands, IsScript);
    }

    [Fact]
    public async Task An_entry_given_with_a_tilde_is_the_real_home_by_the_time_it_is_used()
    {
        var (b, runner) = await ArrangeAsync(new { entries = new[] { new { path = "~/app", read = "allow", write = "allow" } } });
        await using var _b = b;
        string? seen = null;
        // Spelled with "~" it is inside the entry; the script is told the entry's real root, and the path as an absolute path.
        runner.Reply = Host(c => { seen = InnerOf(c); return "OK\n" + "f\t5\t644\t1700000000.0\tconfig.yml"; });
        var r = await b.CallAsync("ssh_fs_read", """{"connection":"box","action":"stat","path":"~/app/config.yml"}""");
        Assert.True(r.Ok, r.Error?.Code);
        Assert.Contains(" fs entry /home/brig/app /home/brig/app/config.yml stat", seen);
        // Spelled with the home folder instead, the first judgement (from the spelling alone) does not find the entry, and nothing is sent.
        seen = null;
        var r2 = await b.CallAsync("ssh_fs_read", $$"""{"connection":"box","action":"stat","path":"{{Home}}/app/config.yml"}""");
        Assert.False(r2.Ok);
        Assert.Null(seen);
    }

    // ---------------------------------------------------------------- what the host answers

    [Theory]
    [InlineData("ERR is_link", ErrorCodes.PolicyDenied)]
    [InlineData("ERR hard_link", ErrorCodes.PolicyDenied)]
    [InlineData("ERR outside_scope", ErrorCodes.PolicyDenied)]
    [InlineData("ERR not_found", ErrorCodes.NotFound)]
    [InlineData("ERR exists", ErrorCodes.PreconditionFailed)]
    [InlineData("ERR not_empty", ErrorCodes.PreconditionFailed)]
    [InlineData("ERR changed", ErrorCodes.PreconditionFailed)]
    [InlineData("ERR permission", ErrorCodes.PolicyDenied)]
    [InlineData("ERR unsupported", ErrorCodes.CapabilityUnavailable)]
    [InlineData("ERR io_error", ErrorCodes.OutcomeUnknown)]
    [InlineData("ERR something_new", ErrorCodes.ResponseRejected)]
    public async Task An_error_the_script_gives_becomes_one_of_the_closed_errors_and_nothing_else_is_repeated(string answer, string expected)
    {
        var (b, runner) = await ArrangeAsync(Everywhere);
        await using var _b = b;
        runner.Reply = Host(_ => answer);
        var r = await b.CallAsync("ssh_fs_delete", """{"connection":"box","path":"~/x.txt"}""");
        Assert.Equal(expected, r.Error!.Code);
        Assert.DoesNotContain(answer.Split(' ')[1], r.Error.Message ?? "");
        // Never sent twice.
        Assert.Single(runner.Commands, IsScript);
    }

    [Theory]
    [InlineData("ssh_fs_delete", """{"connection":"box","path":"~/x.txt"}""")]
    [InlineData("ssh_fs_write", """{"connection":"box","path":"~/x.txt","content":"x"}""")]
    [InlineData("ssh_fs_create", """{"connection":"box","action":"create_file","path":"~/x.txt","content":"x"}""")]
    [InlineData("ssh_fs_modify", """{"connection":"box","action":"chmod","path":"~/x.txt","mode":"0640"}""")]
    public async Task A_change_with_an_answer_that_cannot_be_understood_is_unknown_not_failed_and_not_retried(string tool, string args)
    {
        var (b, runner) = await ArrangeAsync(Everywhere);
        await using var _b = b;
        foreach (var answer in new[] { "", "maybe", "OK", "OK\nnot a number", "OK\n999999" })
        {
            runner.Commands.Clear();
            runner.Reply = Host(_ => answer);
            var r = await b.CallAsync(tool, args);
            Assert.True(r.Error?.Code == ErrorCodes.OutcomeUnknown, tool + " / '" + answer + "' -> " + (r.Ok ? "ok" : r.Error?.Code));
            Assert.Single(runner.Commands, IsScript);
        }
    }

    [Fact]
    public async Task An_append_is_done_only_when_the_host_says_how_big_the_file_is_now()
    {
        var (b, runner) = await ArrangeAsync(Everywhere);
        await using var _b = b;
        foreach (var answer in new[] { "", "maybe", "OK", "OK\nnot a number", "OK\n3" })
        {
            runner.Reply = Host(_ => answer);
            var r = await b.CallAsync("ssh_fs_modify", """{"connection":"box","action":"append","path":"~/x.txt","content":"hello"}""");
            Assert.True(r.Error?.Code == ErrorCodes.OutcomeUnknown, "'" + answer + "' -> " + (r.Ok ? "ok" : r.Error?.Code));
        }
        runner.Reply = Host(_ => "OK\n105");
        Assert.True((await b.CallAsync("ssh_fs_modify", """{"connection":"box","action":"append","path":"~/x.txt","content":"hello"}""")).Ok);
    }

    [Fact]
    public async Task A_change_is_reported_done_only_when_the_host_confirms_the_size_that_was_sent()
    {
        var (b, runner) = await ArrangeAsync(Everywhere);
        await using var _b = b;
        runner.Reply = Host(_ => "OK\n5");
        var created = await b.CallAsync("ssh_fs_create", """{"connection":"box","action":"create_file","path":"~/x.txt","content":"hello"}""");
        Assert.True(created.Ok, created.Error?.Code);
        var written = await b.CallAsync("ssh_fs_write", """{"connection":"box","path":"~/x.txt","content":"hello"}""");
        Assert.True(written.Ok, written.Error?.Code);
        var detail = written.Result!.Value.GetProperty("data").GetProperty("result");
        Assert.Equal(5, detail.GetProperty("written").GetInt64());
        // The script is told the guard "-" for a plain write, the mode for a create, and the content in pieces after them.
        var script = runner.Commands.Where(IsScript).Select(InnerOf).ToList();
        Assert.Contains(" fs general - /home/brig/x.txt 0600 aGVsbG8=", script[0]);
        Assert.Contains(" fs general - /home/brig/x.txt - aGVsbG8=", script[1]);
    }

    [Fact]
    public async Task A_read_of_a_different_file_at_the_end_than_at_the_start_is_refused_and_a_read_that_gave_nothing_is_an_error()
    {
        var (b, runner) = await ArrangeAsync(Everywhere);
        await using var _b = b;
        var good = Convert.ToBase64String("hello\n"u8.ToArray());
        runner.Reply = Host(_ => $"OK\n64768:1234 6\n{good}\n64768:1234");
        var r = await b.CallAsync("ssh_fs_read", """{"connection":"box","action":"read","path":"~/x.txt"}""");
        Assert.True(r.Ok, r.Error?.Code);
        Assert.Equal("hello\n", r.Result!.Value.GetProperty("data").GetProperty("result").GetProperty("content").GetString());

        runner.Reply = Host(_ => $"OK\n64768:1234 6\n{good}\n64768:9999");
        Assert.Equal(ErrorCodes.PolicyDenied, (await b.CallAsync("ssh_fs_read", """{"connection":"box","action":"read","path":"~/x.txt"}""")).Error!.Code);
        runner.Reply = Host(_ => "OK\n64768:1234 6\n\n64768:1234");
        Assert.Equal(ErrorCodes.TargetUnavailable, (await b.CallAsync("ssh_fs_read", """{"connection":"box","action":"read","path":"~/x.txt"}""")).Error!.Code);
        runner.Reply = Host(_ => "OK\n64768:1234 6\n!!!not base64!!!\n64768:1234");
        Assert.Equal(ErrorCodes.ResponseRejected, (await b.CallAsync("ssh_fs_read", """{"connection":"box","action":"read","path":"~/x.txt"}""")).Error!.Code);
        // More than was asked for is not an answer.
        runner.Reply = Host(_ => $"OK\n64768:1234 6\n{Convert.ToBase64String(new byte[100])}\n64768:1234");
        Assert.Equal(ErrorCodes.ResponseRejected, (await b.CallAsync("ssh_fs_read", """{"connection":"box","action":"read","path":"~/x.txt","length":10}""")).Error!.Code);
    }

    [Fact]
    public async Task A_listing_keeps_only_well_formed_lines_sorts_them_and_says_when_it_was_cut()
    {
        var (b, runner) = await ArrangeAsync(Everywhere);
        await using var _b = b;
        var lines = new List<string> { "OK", "f\t12\t644\t1700000000.5\tzeta", "d\t4096\t755\t1700000001.0\talpha", "l\t9\t777\t1700000002.0\tlink", "x garbage", "f\t7\t99999\t1\tbadmode", "p\t0\t600\t5\tpipe" };
        runner.Reply = Host(_ => string.Join("\n", lines));
        var r = await b.CallAsync("ssh_fs_read", """{"connection":"box","action":"list","path":"~"}""");
        Assert.True(r.Ok, r.Error?.Code);
        var data = r.Result!.Value.GetProperty("data").GetProperty("result");
        Assert.Equal(["alpha", "badmode", "link", "pipe", "zeta"], data.GetProperty("entries").EnumerateArray().Select(e => e.GetProperty("name").GetString()).ToArray());
        var alpha = data.GetProperty("entries").EnumerateArray().First();
        Assert.Equal("directory", alpha.GetProperty("type").GetString());
        Assert.Equal("0755", alpha.GetProperty("mode").GetString());
        Assert.Equal("other", data.GetProperty("entries").EnumerateArray().Single(e => e.GetProperty("name").GetString() == "pipe").GetProperty("type").GetString());
        Assert.False(data.GetProperty("truncated").GetBoolean());

        runner.Reply = Host(_ => "OK\n" + string.Join("\n", Enumerable.Range(0, 501).Select(i => $"f\t1\t644\t1\tn{i:D4}")));
        var cut = (await b.CallAsync("ssh_fs_read", """{"connection":"box","action":"list","path":"~"}""")).Result!.Value.GetProperty("data").GetProperty("result");
        Assert.True(cut.GetProperty("truncated").GetBoolean());
        Assert.Equal(500, cut.GetProperty("entries").GetArrayLength());
    }

    // ---------------------------------------------------------------- limits

    [Fact]
    public async Task Content_over_what_one_command_line_can_carry_is_refused_before_anything_is_sent_and_the_limit_is_the_login_shells_own()
    {
        var (b, runner) = await ArrangeAsync(Everywhere);
        await using var _b = b;
        runner.Reply = Host(_ => throw new InvalidOperationException("nothing may be sent"));
        var tooLong = new string('x', 6145);
        foreach (var (tool, args) in new[]
        {
            ("ssh_fs_write", $$"""{"connection":"box","path":"~/x","content":"{{tooLong}}"}"""),
            ("ssh_fs_create", $$"""{"connection":"box","action":"create_file","path":"~/x","content":"{{tooLong}}"}"""),
            ("ssh_fs_modify", $$"""{"connection":"box","action":"append","path":"~/x","content":"{{tooLong}}"}"""),
        })
        {
            var r = await b.CallAsync(tool, args);
            Assert.Equal(ErrorCodes.InvalidArgument, r.Error!.Code);
        }
        Assert.Empty(runner.Commands);
    }

    [Fact]
    public async Task Replacing_text_reads_the_file_changes_it_here_and_sends_it_back_with_the_digest_of_what_was_read()
    {
        var (b, runner) = await ArrangeAsync(Everywhere);
        await using var _b = b;
        var original = "port: 80\nname: a\nport: 80\n"u8.ToArray();
        var sha = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(original));
        var expected = "port: 8080\nname: a\nport: 8080\n";
        runner.Reply = Host(c =>
        {
            var inner = InnerOf(c);
            if (inner.Contains(" read 0 6145", StringComparison.Ordinal)) return $"OK\n64768:7 {original.Length}\n{Convert.ToBase64String(original)}\n64768:7";
            return "OK\n" + Encoding.UTF8.GetByteCount(expected);
        });
        var r = await b.CallAsync("ssh_fs_modify", """{"connection":"box","action":"replace_text","path":"~/c.yml","old":"port: 80","new":"port: 8080","expectedCount":2}""");
        Assert.True(r.Ok, r.Error?.Code);
        var write = InnerOf(runner.Commands.Last(IsScript));
        Assert.Contains($" fs general - /home/brig/c.yml {sha} {Convert.ToBase64String(Encoding.UTF8.GetBytes(expected))}", write);
        // A count that is not the one asked for changes nothing and sends no write.
        runner.Commands.Clear();
        var wrong = await b.CallAsync("ssh_fs_modify", """{"connection":"box","action":"replace_text","path":"~/c.yml","old":"port: 80","new":"x","expectedCount":1}""");
        Assert.Equal(ErrorCodes.PreconditionFailed, wrong.Error!.Code);
        Assert.Single(runner.Commands, IsScript);
        // A file that is too large for one command line is refused rather than cut.
        runner.Commands.Clear();
        runner.Reply = Host(_ => "OK\n64768:7 7000\n" + Convert.ToBase64String(new byte[6145]) + "\n64768:7");
        var big = await b.CallAsync("ssh_fs_modify", """{"connection":"box","action":"replace_text","path":"~/c.yml","old":"a","new":"b","expectedCount":1}""");
        Assert.Equal(ErrorCodes.PreconditionFailed, big.Error!.Code);
        Assert.Single(runner.Commands, IsScript);
    }

    [Fact]
    public async Task A_rename_is_judged_for_both_ends_and_both_go_to_the_script_as_real_paths()
    {
        var (b, runner) = await ArrangeAsync(new { general = new { modify = "allow" } });
        await using var _b = b;
        runner.Reply = Host(_ => "OK");
        Assert.True((await b.CallAsync("ssh_fs_modify", """{"connection":"box","action":"rename","path":"~/a","to":"~/b"}""")).Ok);
        Assert.Contains(" fs general - /home/brig/a /home/brig/b", InnerOf(runner.Commands.Last(IsScript)));
        // The destination is protected.
        runner.Commands.Clear();
        var r = await b.CallAsync("ssh_fs_modify", """{"connection":"box","action":"rename","path":"~/a","to":"~/.ssh/authorized_keys"}""");
        Assert.Equal(ErrorCodes.PolicyDenied, r.Error!.Code);
        Assert.DoesNotContain(runner.Commands, IsScript);
    }
}
