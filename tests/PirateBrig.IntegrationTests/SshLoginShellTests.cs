using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using PirateBrig.Broker.Connections;
using PirateBrig.Core;
using PirateBrig.Tests;

namespace PirateBrig.IntegrationTests;

/// <summary>
/// The login shell's family is asked for, and a command for a csh or tcsh host is sent in a form both families read the same way (ADR 050).
/// The pure parts and the broker's behaviour run everywhere; the real shells need WSL, and tcsh is tried only where it is installed.
/// </summary>
public class SshLoginShellTests
{
    private const string Fingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private const string Hostile = "a b'c\"d$HOME`id`;|&*?\\(){}<>!#~ é \n!! \\! %s %% -n ^x^y\t";

    private static string CshAnswer(string probe) => SshLoginShell.PosixAnswer(probe).Replace("-0shell-", "-1-", StringComparison.Ordinal);

    /// <summary>Undoes the spelling the way printf does, so a test can say what /bin/sh will be given.</summary>
    private static string Decode(string line)
    {
        var m = Regex.Match(line, "\\Aexec /bin/sh -c 'eval \"\\$\\(printf \"([A-Za-z0-9\\\\]*)\"\\)\"'\\z");
        Assert.True(m.Success, line);
        var format = m.Groups[1].Value;
        var bytes = new List<byte>();
        for (var i = 0; i < format.Length; i++)
        {
            if (format[i] != '\\') { bytes.Add((byte)format[i]); continue; }
            bytes.Add(Convert.ToByte(format.Substring(i + 1, 3), 8));
            i += 3;
        }
        return Encoding.UTF8.GetString(bytes.ToArray());
    }

    [Fact]
    public void The_probe_is_one_plain_line_and_each_family_is_told_from_its_answer()
    {
        var n = SshLoginShell.NewNonce();
        var probe = SshLoginShell.Probe(n);
        Assert.Matches("\\Aecho pb[0-9a-f]{32}-\\$\\?shell-pb[0-9a-f]{32}\\z", probe);
        Assert.True(SshLoginShell.IsProbe(probe));
        Assert.False(SshLoginShell.IsProbe(probe + " ; id"));
        Assert.False(SshLoginShell.IsProbe("echo " + n + "-$?shell-" + SshLoginShell.NewNonce()));

        Assert.Equal(LoginShell.Posix, SshLoginShell.Read($"{n}-0shell-{n}\n", n));
        Assert.Equal(LoginShell.Posix, SshLoginShell.Read($"motd line\r\nmore\n{n}-127shell-{n}\r\n", n));
        Assert.Equal(LoginShell.Csh, SshLoginShell.Read($"{n}-1-{n}\n", n));
        Assert.Equal(LoginShell.Csh, SshLoginShell.Read($"noise\n{n}-0-{n}\n", n));

        // Neither answer, a wrong marker, an answer that is not a whole line, or both answers: not known.
        foreach (var bad in new[]
        {
            "", "fish: $? is not the exit status\n", $"{n}-Trueshell-{n}\n", $"{n}--{n}\n", $"{n}-2-{n}\n", $"{n}-shell-{n}\n", $"{n}-$?shell-{n}\n",
            $"x{n}-1-{n}\n", $"{n}-1-{n}x\n", $"{SshLoginShell.NewNonce()}-1-{n}\n", $"{n}-1-{n}\n{n}-0shell-{n}\n", $"{n}-1234shell-{n}\n",
        })
            Assert.Null(SshLoginShell.Read(bad, n));
    }

    [Fact]
    public void A_posix_host_is_sent_the_command_unchanged_and_a_csh_host_a_line_with_nothing_csh_can_misread()
    {
        var text = SshCommandRules.Render(["printf", "%s", Hostile]);
        Assert.Equal(text, SshLoginShell.Wrap(LoginShell.Posix, text));

        Assert.Equal("exec /bin/sh -c 'eval \"$(printf \"ls\\040\\055la\\040\\047a\\041b\\047\")\"'", SshLoginShell.Wrap(LoginShell.Csh, "ls -la 'a!b'"));

        foreach (var posix in new[] { text, "-n", "-v x", "%s", "a\nb", "it's", "\\", "!!", "é\u00A0\U0001F600", new string('!', 4000) + "\n", SshCommandRules.Render(["/sbin/pfctl", "-s", "rules"]) })
        {
            var line = SshLoginShell.Wrap(LoginShell.Csh, posix);
            // Only these characters, one pair of single quotes, and every backslash in front of three octal digits: no "!", no line break, no "\\", "\'" or "\"".
            Assert.Matches("\\Aexec /bin/sh -c 'eval \"\\$\\(printf \"(?:[A-Za-z0-9]|\\\\[0-3][0-7]{2})+\"\\)\"'\\z", line);
            Assert.Equal(2, line.Count(ch => ch == '\''));
            // printf cannot take the format for an option.
            Assert.NotEqual('-', line["exec /bin/sh -c 'eval \"$(printf \"".Length]);
            Assert.Equal(posix, Decode(line));
        }
        Assert.Throws<ToolException>(() => SshLoginShell.Wrap(LoginShell.Csh, "a\0b"));
    }

    // ---------------------------------------------------------------- the broker

    private static async Task<(TestBroker Broker, RecordingRunner Runner)> ArrangeAsync(Func<string, string>? shellAnswer, object? extra = null)
    {
        var runner = new RecordingRunner { ShellAnswer = shellAnswer };
        var b = new TestBroker(sshCommands: runner);
        b.Runtime.Security.AddPrincipal(TestBroker.AgentPrincipal, TestBroker.CurrentSid);
        var config = new Dictionary<string, object?>
        {
            ["address"] = "192.0.2.50", ["port"] = 22, ["username"] = "brig", ["fingerprint"] = Fingerprint, ["authentication"] = "key",
            ["allow"] = new[] { "/sbin/pfctl -s (rules|nat)", "printf .*" }, ["deny"] = new[] { ".*config\\.xml.*" },
        };
        if (extra is not null) foreach (var p in JsonSerializer.SerializeToElement(extra).EnumerateObject()) config[p.Name] = p.Value;
        var created = await b.AdminCallAsync("admin.connections.create", new { id = "box", type = "ssh", name = "Box", config, secretBase64 = Convert.ToBase64String("synthetic-private-key-material"u8.ToArray()) });
        Assert.True(created.Ok, created.Error?.Code + " " + created.Result?.GetRawText());
        Assert.True((await b.AdminCallAsync("admin.connections.set_enabled", new { id = "box", enabled = true })).Ok);
        Assert.True((await b.AdminCallAsync("admin.grants.add", new { principalId = TestBroker.AgentPrincipal, connectionId = "box", operation = "*", mode = "allow", allowAll = false })).Ok);
        return (b, runner);
    }

    private static Task<IpcResponse> Exec(TestBroker b, params string[] argv) => b.CallAsync("ssh_exec", JsonSerializer.Serialize(new { connection = "box", argv }));

    [Fact]
    public async Task A_posix_host_gets_the_same_bytes_as_before_and_is_asked_once()
    {
        var (b, runner) = await ArrangeAsync(null);
        await using var _b = b;
        Assert.True((await Exec(b, "/sbin/pfctl", "-s", "rules")).Ok);
        Assert.True((await Exec(b, "printf", "%s", "a b")).Ok);
        Assert.Equal(["/sbin/pfctl -s rules", "printf %s 'a b'"], runner.Commands);
        Assert.Equal(1, runner.Probes);
    }

    [Fact]
    public async Task A_csh_host_is_handed_the_checked_text_through_sh_and_the_rules_judge_that_text()
    {
        var (b, runner) = await ArrangeAsync(CshAnswer);
        await using var _b = b;
        Assert.True((await Exec(b, "/sbin/pfctl", "-s", "rules")).Ok);
        Assert.True((await Exec(b, "printf", "%s", Hostile)).Ok);
        Assert.Equal(2, runner.Commands.Count);
        Assert.Equal("/sbin/pfctl -s rules", Decode(runner.Commands[0]));
        Assert.Equal(SshCommandRules.Render(["printf", "%s", Hostile]), Decode(runner.Commands[1]));
        Assert.DoesNotContain('!', runner.Commands[1]);
        Assert.DoesNotContain('\n', runner.Commands[1]);
        Assert.Equal(1, runner.Probes);

        // The rules see the POSIX text, not the wrapper: a denied command is refused and an unlisted one waits, and neither is sent.
        var denied = await Exec(b, "cat", "/cf/conf/config.xml");
        Assert.False(denied.Ok);
        var unlisted = await Exec(b, "/sbin/pfctl", "-d");
        Assert.Equal("approval_required", unlisted.Result!.Value.GetProperty("data").GetProperty("status").GetString());
        Assert.Equal(2, runner.Commands.Count);

        // The test asks again and says which family it found.
        runner.Reply = _ => new SshCommandResult(0, "a b'c\"d$HOME`id`;|&*?\\(){}<>!#~ é ", "", false);
        var test = (await b.AdminCallAsync("admin.connections.test", new { id = "box" })).Result!.Value;
        Assert.True(test.GetProperty("ok").GetBoolean(), test.GetRawText());
        Assert.Equal("csh", test.GetProperty("shell").GetString());
        Assert.Equal(2, runner.Probes);
        Assert.StartsWith("exec /bin/sh -c '", runner.Commands[^1]);
    }

    [Fact]
    public async Task A_shell_that_is_neither_family_is_sent_nothing_but_the_question()
    {
        var (b, runner) = await ArrangeAsync(_ => "fish: $? is not the exit status. In fish, please use $status.\n");
        await using var _b = b;
        var r = await Exec(b, "/sbin/pfctl", "-s", "rules");
        Assert.Equal(ErrorCodes.PreconditionFailed, r.Error?.Code);
        Assert.Empty(runner.Commands);

        var test = (await b.AdminCallAsync("admin.connections.test", new { id = "box" })).Result!.Value;
        Assert.False(test.GetProperty("ok").GetBoolean());
        Assert.Equal("unknown", test.GetProperty("shell").GetString());
        Assert.Equal("failed", test.GetProperty("quoting").GetString());
        Assert.Empty(runner.Commands);

        // Nothing was remembered: once the account has a shell the broker knows, the next command asks again and runs.
        runner.ShellAnswer = null;
        Assert.True((await Exec(b, "/sbin/pfctl", "-s", "rules")).Ok);
        Assert.Equal(["/sbin/pfctl -s rules"], runner.Commands);
    }

    [Fact]
    public async Task The_answer_is_kept_for_minutes_not_for_good_and_a_test_always_asks()
    {
        var (b, runner) = await ArrangeAsync(null);
        await using var _b = b;
        Assert.True((await Exec(b, "/sbin/pfctl", "-s", "rules")).Ok);
        Assert.True((await Exec(b, "/sbin/pfctl", "-s", "nat")).Ok);
        Assert.Equal(1, runner.Probes);

        // The owner changes the account's shell on the host. A test notices at once, and commands follow it.
        runner.ShellAnswer = CshAnswer;
        runner.Reply = _ => new SshCommandResult(0, "a b'c\"d$HOME`id`;|&*?\\(){}<>!#~ é ", "", false);
        Assert.Equal("csh", (await b.AdminCallAsync("admin.connections.test", new { id = "box" })).Result!.Value.GetProperty("shell").GetString());
        Assert.True((await Exec(b, "/sbin/pfctl", "-s", "rules")).Ok);
        Assert.StartsWith("exec /bin/sh -c '", runner.Commands[^1]);

        // Without a test, the next command after the answer has aged asks again.
        runner.ShellAnswer = null;
        b.Clock.Advance(TimeSpan.FromMinutes(11));
        Assert.True((await Exec(b, "/sbin/pfctl", "-s", "nat")).Ok);
        Assert.Equal("/sbin/pfctl -s nat", runner.Commands[^1]);
        Assert.Equal(3, runner.Probes);
    }

    [Fact]
    public async Task Typed_operations_through_the_login_shell_use_the_same_wrapper_on_a_csh_host()
    {
        var (b, runner) = await ArrangeAsync(CshAnswer, new { resources = "allow", viaShell = new[] { "resources" } });
        await using var _b = b;
        // The answer does not matter here: what is sent does.
        _ = await b.CallAsync("ssh_system_resources", """{"connection":"box"}""");
        Assert.NotEmpty(runner.Commands);
        Assert.All(runner.Commands, c => Assert.StartsWith("/bin/sh -c ", Decode(c)));
    }

    // ---------------------------------------------------------------- real shells

    private static async Task<(int Code, string Stdout)> ShellAsync(string shell, string line)
    {
        var psi = new ProcessStartInfo("wsl.exe") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true, StandardOutputEncoding = Encoding.UTF8 };
        foreach (var k in new[] { "SSH_AUTH_SOCK", "DOCKER_HOST", "DOCKER_CONTEXT", "KUBECONFIG", "AWS_PROFILE" }) psi.Environment.Remove(k);
        // As sshd does: the account's shell, "-c", and the line as one argument.
        foreach (var a in new[] { "-d", "Ubuntu", "--exec", shell, "-c", line }) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi)!;
        var so = p.StandardOutput.ReadToEndAsync(); var se = p.StandardError.ReadToEndAsync();
        await p.WaitForExitAsync();
        await se;
        return (p.ExitCode, await so);
    }

    private static async Task NeedAsync(string shell)
    {
        var (code, text) = await SshFixture.WslAsync("-d", "Ubuntu", "--exec", "sh", "-c", "echo up");
        if (code != 0 || !text.Contains("up")) Assert.Skip("WSL Ubuntu is not available");
        var (c2, t2) = await SshFixture.WslAsync("-d", "Ubuntu", "--exec", "sh", "-c", $"command -v {shell} >/dev/null && echo there");
        if (c2 != 0 || !t2.Contains("there")) Assert.Skip($"{shell} is not installed in WSL Ubuntu");
    }

    /// <summary>The probe, then hostile words and an exit status through the wrapper the probe's answer selects, in one real shell.</summary>
    private static async Task ThroughAsync(string shell, LoginShell expected)
    {
        var n = SshLoginShell.NewNonce();
        var (_, answer) = await ShellAsync(shell, SshLoginShell.Probe(n));
        Assert.Equal(expected, SshLoginShell.Read(answer, n));

        foreach (var word in new[] { Hostile, "!!", "a!b", "\\!", "it's", "a\nb", "-n", "$shell $?shell", "~", "*", "é\U0001F600" })
        {
            // base64, so a word is compared byte for byte whatever the terminal encoding does on the way back.
            var posix = SshCommandRules.Render(["printf", "%s", word]) + " | base64 -w0";
            var (code, stdout) = await ShellAsync(shell, SshLoginShell.Wrap(expected, posix));
            Assert.Equal(0, code);
            Assert.Equal(word, Encoding.UTF8.GetString(Convert.FromBase64String(stdout.Trim())));
        }
        // The exit status of the command is the exit status of the line.
        Assert.Equal(7, (await ShellAsync(shell, SshLoginShell.Wrap(expected, SshCommandRules.Render(["sh", "-c", "exit 7"])))).Code);
        // The frame of the typed operations survives the same way.
        var nonce = ShellFrame.NewNonce();
        var (fc, framed) = await ShellAsync(shell, SshLoginShell.Wrap(expected, ShellFrame.Render(nonce, ["/usr/bin/printf", "%s", Hostile])));
        Assert.Equal(0, fc);
        Assert.Equal(Hostile, ShellFrame.Read(new SshCommandResult(0, framed, "", false), nonce)!.Stdout);
    }

    [Theory]
    [InlineData("sh")]
    [InlineData("bash")]
    public async Task A_real_posix_shell_answers_the_probe_and_runs_the_unchanged_command(string shell)
    {
        await NeedAsync(shell);
        await ThroughAsync(shell, LoginShell.Posix);
    }

    [Theory]
    [InlineData("sh")]
    [InlineData("bash")]
    public async Task The_csh_line_means_the_same_to_a_real_posix_shell_so_a_wrong_guess_still_runs_the_right_command(string shell)
    {
        await NeedAsync(shell);
        foreach (var word in new[] { Hostile, "!!", "-v x", "it's", "a\nb" })
        {
            var (code, stdout) = await ShellAsync(shell, SshLoginShell.Wrap(LoginShell.Csh, SshCommandRules.Render(["printf", "%s", word]) + " | base64 -w0"));
            Assert.Equal(0, code);
            Assert.Equal(word, Encoding.UTF8.GetString(Convert.FromBase64String(stdout.Trim())));
        }
        Assert.Equal(7, (await ShellAsync(shell, SshLoginShell.Wrap(LoginShell.Csh, "exit 7"))).Code);
    }

    [Theory]
    [InlineData("tcsh")]
    [InlineData("csh")]
    public async Task A_real_csh_family_shell_answers_the_probe_and_hands_every_word_to_sh_exactly(string shell)
    {
        await NeedAsync(shell);
        await ThroughAsync(shell, LoginShell.Csh);
    }
}
