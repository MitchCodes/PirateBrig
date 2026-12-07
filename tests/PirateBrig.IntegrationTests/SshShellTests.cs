using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using PirateBrig.Broker.Connections;
using PirateBrig.Core;
using PirateBrig.Tests;

namespace PirateBrig.IntegrationTests;

/// <summary>The typed operations through the account's login shell, with no helper (ADR 048): what is sent, how the answer is told from noise, and what happens when it is not.</summary>
public class SshShellTests
{
    private const string Fingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private const string Agent = TestBroker.AgentPrincipal;
    private const string Prefix = "/usr/bin/timeout -k 5 29 /usr/bin/env -i PATH=/usr/bin:/bin LANG=C.UTF-8 LC_ALL=C.UTF-8 ";

    private static Dictionary<string, object?> Config(object? systemd = null, object? docker = null, object? kubernetes = null, string[]? via = null, string[]? deny = null, string auth = "password", bool allowEverything = false) => new()
    {
        ["address"] = "192.0.2.50", ["port"] = 22, ["username"] = "brig", ["fingerprint"] = Fingerprint, ["authentication"] = auth, ["mode"] = "standard",
        ["systemd"] = systemd, ["docker"] = docker, ["kubernetes"] = kubernetes, ["deny"] = deny ?? [], ["allowEverything"] = allowEverything, ["acknowledgeRisky"] = allowEverything,
        ["viaShell"] = via ?? ["systemd", "docker", "kubernetes"],
    };

    private static async Task<(TestBroker Broker, RecordingRunner Runner)> ArrangeAsync(object config)
    {
        var runner = new RecordingRunner();
        var b = new TestBroker(sshCommands: runner);
        b.Runtime.Security.AddPrincipal(Agent, TestBroker.CurrentSid);
        var created = await b.AdminCallAsync("admin.connections.create", new { id = "box", type = "ssh", name = "Box", config, secretBase64 = Convert.ToBase64String("synthetic-password"u8.ToArray()) });
        Assert.True(created.Ok, created.Error?.Code + " " + created.Result?.GetRawText());
        Assert.True((await b.AdminCallAsync("admin.connections.set_enabled", new { id = "box", enabled = true })).Ok);
        Assert.True((await b.AdminCallAsync("admin.grants.add", new { principalId = Agent, connectionId = "box", operation = "*", mode = "allow", allowAll = false })).Ok);
        return (b, runner);
    }

    private static readonly object AllSystemd = new { read = "allow", update = "allow", write = "allow" };
    private static readonly object AllDocker = new { read = "allow", update = "allow", write = "allow", delete = "allow" };

    /// <summary>The marker the broker put on this call, read from the command line it sent.</summary>
    private static string NonceOf(string command)
    {
        var m = Regex.Match(command, "^/bin/sh -c '[^']*' ([0-9a-f]{32}) ");
        Assert.True(m.Success, command);
        return m.Groups[1].Value;
    }

    /// <summary>What a host prints for a command: noise from a start-up file, the begin marker, the output, the end marker.</summary>
    private static SshCommandResult Framed(string command, string stdout, int rc = 0, string stderr = "", string noise = "")
    {
        var n = NonceOf(command);
        return new SshCommandResult(0, $"{noise}{n} B\n{stdout}\n{n} E {rc}\n", $"{n} B\n{stderr}\n{n} E {rc}\n", false);
    }

    private static string InnerOf(string command)
    {
        var nonce = NonceOf(command);
        var at = command.IndexOf(nonce + " ", StringComparison.Ordinal);
        return command[(at + nonce.Length + 1)..];
    }

    // ---------------------------------------------------------------- what is sent

    [Fact]
    public async Task A_systemd_read_is_one_fixed_command_with_a_clean_environment_and_the_noise_before_it_is_ignored()
    {
        var (b, runner) = await ArrangeAsync(Config(systemd: AllSystemd));
        await using var _b = b;
        runner.Reply = c => Framed(c, "ssh.service loaded active running OpenBSD Secure Shell server\n", noise: "Welcome to the host\nLast login: yesterday\n");
        var r = await b.CallAsync("ssh_systemd_read", """{"connection":"box","action":"list_units"}""");
        Assert.True(r.Ok, r.Error?.Code);
        var command = Assert.Single(runner.Commands);
        Assert.StartsWith("/bin/sh -c '" + ShellFrame.Script + "' ", command);
        Assert.Equal(Prefix + "/usr/bin/systemctl list-units --type=service --all --no-pager --no-legend --plain", InnerOf(command));
        Assert.Contains("ssh.service", r.Result!.Value.GetRawText());
        Assert.DoesNotContain("Welcome", r.Result!.Value.GetRawText());
    }

    [Fact]
    public async Task A_change_goes_through_sudo_without_a_password_and_every_word_is_quoted_as_one_word()
    {
        var (b, runner) = await ArrangeAsync(Config(docker: AllDocker));
        await using var _b = b;
        runner.Reply = c => Framed(c, "web\n");
        var r = await b.CallAsync("ssh_docker_update", """{"connection":"box","action":"restart","container":"web"}""");
        Assert.True(r.Ok, r.Error?.Code);
        var command = Assert.Single(runner.Commands);
        Assert.Equal(Prefix + "/usr/bin/sudo -n -- /usr/bin/docker restart --time 10 -- web", InnerOf(command));
        // A format template with braces and bars is one quoted word, and nothing in the line is read by the shell as anything else.
        runner.Reply = c => Framed(c, "");
        await b.CallAsync("ssh_docker_read", """{"connection":"box","action":"list_containers"}""");
        Assert.Contains("'{{.ID}}|{{.Names}}|{{.Image}}|{{.State}}|{{.Status}}|{{.Ports}}'", runner.Commands[1]);
    }

    [Fact]
    public async Task Kubernetes_runs_with_the_home_and_kubeconfig_of_the_account_found_with_one_fixed_lookup_that_is_kept()
    {
        var (b, runner) = await ArrangeAsync(Config(kubernetes: new { read = "allow" }));
        await using var _b = b;
        runner.Reply = c => InnerOf(c).StartsWith("/usr/bin/getent", StringComparison.Ordinal) ? Framed(c, "brig:x:1000:1000:Brig,,,:/home/brig:/bin/bash\n") : Framed(c, "NAME READY\nweb 1/1\n");
        var r = await b.CallAsync("ssh_kubernetes_read", """{"connection":"box","action":"get","kind":"pods","namespace":"apps"}""");
        Assert.True(r.Ok, r.Error?.Code);
        Assert.Equal(2, runner.Commands.Count);
        Assert.Equal("/usr/bin/getent passwd brig", InnerOf(runner.Commands[0]));
        var kube = InnerOf(runner.Commands[1]);
        Assert.True(kube.StartsWith(Prefix + "HOME=/home/brig KUBECONFIG=/home/brig/.kube/config /usr/local/bin/kubectl ", StringComparison.Ordinal), kube);
        // The second request does not ask the host again.
        await b.CallAsync("ssh_kubernetes_read", """{"connection":"box","action":"get","kind":"pods","namespace":"apps"}""");
        Assert.Equal(3, runner.Commands.Count);
    }

    [Theory]
    [InlineData("brig:x:1000:1000::/home/b rig:/bin/sh")]
    [InlineData("brig:x:1000:1000::/home/../etc:/bin/sh")]
    [InlineData("brig:x:1000:1000::relative:/bin/sh")]
    [InlineData("other:x:1000:1000::/home/brig:/bin/sh")]
    [InlineData("brig:x:1000")]
    public async Task A_home_folder_that_is_not_a_plain_path_is_refused_and_kubectl_is_not_run(string line)
    {
        var (b, runner) = await ArrangeAsync(Config(kubernetes: new { read = "allow" }));
        await using var _b = b;
        runner.Reply = c => Framed(c, line + "\n");
        var r = await b.CallAsync("ssh_kubernetes_read", """{"connection":"box","action":"get","kind":"pods","namespace":"apps"}""");
        Assert.Equal(ErrorCodes.PreconditionFailed, r.Error!.Code);
        Assert.Single(runner.Commands);
    }

    // ---------------------------------------------------------------- who can use it

    [Fact]
    public async Task A_class_that_was_not_allowed_through_the_login_shell_is_not_offered_and_never_runs()
    {
        var (b, runner) = await ArrangeAsync(Config(systemd: AllSystemd, via: ["systemd"]));
        await using var _b = b;
        await using var c = await b.AgentAsync();
        var tools = (await c.SendAsync(IpcMethods.ToolsList, new { }, CancellationToken.None)).Result!.Value.GetProperty("tools").EnumerateArray().Select(x => x.GetProperty("name").GetString()!).ToArray();
        Assert.Contains("ssh_systemd_read", tools);
        Assert.DoesNotContain("ssh_docker_read", tools);
        var r = await b.CallAsync("ssh_docker_read", """{"connection":"box","action":"list_containers"}""");
        Assert.False(r.Ok);
        Assert.Empty(runner.Commands);
    }

    [Fact]
    public async Task The_blocked_command_patterns_the_scope_and_the_protected_units_still_apply_through_the_login_shell()
    {
        var (b, runner) = await ArrangeAsync(Config(systemd: AllSystemd, docker: new { read = "allow", update = "allow", onlyContainers = true, containers = new[] { "web" } }, deny: [@".*/docker restart .*"]));
        await using var _b = b;
        runner.Reply = c => Framed(c, "");
        Assert.False((await b.CallAsync("ssh_systemd_update", """{"connection":"box","action":"stop","unit":"sshd.service"}""")).Ok);
        Assert.False((await b.CallAsync("ssh_docker_read", """{"connection":"box","action":"logs","container":"db"}""")).Ok);
        Assert.False((await b.CallAsync("ssh_docker_update", """{"connection":"box","action":"restart","container":"web"}""")).Ok);
        Assert.Empty(runner.Commands);
    }

    [Fact]
    public async Task Allow_everything_does_not_open_a_class_that_was_not_allowed_through_the_login_shell()
    {
        var (b, runner) = await ArrangeAsync(Config(via: ["docker"], allowEverything: true));
        await using var _b = b;
        runner.Reply = c => Framed(c, "");
        Assert.True((await b.CallAsync("ssh_docker_read", """{"connection":"box","action":"list_images"}""")).Ok);
        Assert.False((await b.CallAsync("ssh_systemd_read", """{"connection":"box","action":"list_units"}""")).Ok);
        Assert.Single(runner.Commands);
    }

    // ---------------------------------------------------------------- telling the answer from noise

    [Fact]
    public async Task An_answer_that_does_not_carry_this_calls_markers_is_never_used_and_a_change_is_never_sent_again()
    {
        var (b, runner) = await ArrangeAsync(Config(systemd: AllSystemd, docker: AllDocker));
        await using var _b = b;
        const string read = """{"connection":"box","action":"list_units"}""";
        const string change = """{"connection":"box","action":"restart","container":"web"}""";
        // Output from some other call (another marker), output with no markers at all, and output that stops before the end marker.
        runner.Reply = _ => new SshCommandResult(0, $"{new string('0', 32)} B\nssh.service loaded active running x\n{new string('0', 32)} E 0\n", "", false);
        Assert.Equal(ErrorCodes.ResponseRejected, (await b.CallAsync("ssh_systemd_read", read)).Error!.Code);
        runner.Reply = _ => new SshCommandResult(0, "ssh.service loaded active running x\n", "", false);
        Assert.Equal(ErrorCodes.ResponseRejected, (await b.CallAsync("ssh_systemd_read", read)).Error!.Code);
        runner.Reply = c => new SshCommandResult(0, $"{NonceOf(c)} B\nweb\n", "", false);
        Assert.Equal(ErrorCodes.OutcomeUnknown, (await b.CallAsync("ssh_docker_update", change)).Error!.Code);
        runner.Reply = _ => new SshCommandResult(0, "", "", false);
        var before = runner.Commands.Count;
        Assert.Equal(ErrorCodes.OutcomeUnknown, (await b.CallAsync("ssh_docker_update", change)).Error!.Code);
        Assert.Equal(before + 1, runner.Commands.Count);
    }

    [Fact]
    public async Task Text_in_the_output_that_looks_like_a_marker_cannot_end_the_answer_early_or_set_the_status()
    {
        var (b, runner) = await ArrangeAsync(Config(systemd: AllSystemd));
        await using var _b = b;
        // The output carries a line shaped like an end marker with a made-up marker, and the real end marker closes the answer.
        runner.Reply = c => Framed(c, "ssh.service loaded active running x\n" + new string('a', 32) + " E 0\nnginx.service loaded active running y\n", rc: 0);
        var r = await b.CallAsync("ssh_systemd_read", """{"connection":"box","action":"list_units"}""");
        Assert.True(r.Ok, r.Error?.Code);
        Assert.Contains("nginx.service", r.Result!.Value.GetRawText());
        // The status comes from the real end marker only.
        runner.Reply = c => Framed(c, "ssh.service loaded active running x\n" + NonceOf(c)[..31] + " E 0\n", rc: 3);
        var failed = (await b.CallAsync("ssh_systemd_read", """{"connection":"box","action":"status","unit":"nginx.service"}""")).Result!.Value.GetProperty("data").GetProperty("result");
        Assert.False(failed.GetProperty("ok").GetBoolean());
        Assert.Equal(3, failed.GetProperty("exitStatus").GetInt32());
    }

    [Fact]
    public async Task A_read_that_was_cut_short_is_returned_as_far_as_it_got_and_a_change_that_was_cut_short_is_unknown()
    {
        var (b, runner) = await ArrangeAsync(Config(systemd: AllSystemd));
        await using var _b = b;
        runner.Reply = c => new SshCommandResult(0, $"{NonceOf(c)} B\nssh.service loaded active running x\n", "", true);
        var read = await b.CallAsync("ssh_systemd_read", """{"connection":"box","action":"list_units"}""");
        Assert.True(read.Ok, read.Error?.Code);
        Assert.Equal(ErrorCodes.OutcomeUnknown, (await b.CallAsync("ssh_systemd_update", """{"connection":"box","action":"restart","unit":"nginx.service"}""")).Error!.Code);
    }

    [Fact]
    public async Task A_command_ended_by_the_time_limit_a_missing_program_and_a_missing_sudoers_line_each_have_their_own_closed_answer()
    {
        var (b, runner) = await ArrangeAsync(Config(systemd: AllSystemd, docker: AllDocker));
        await using var _b = b;
        runner.Reply = c => Framed(c, "", rc: 124);
        Assert.Equal(ErrorCodes.Timeout, (await b.CallAsync("ssh_systemd_read", """{"connection":"box","action":"list_units"}""")).Error!.Code);
        Assert.Equal(ErrorCodes.OutcomeUnknown, (await b.CallAsync("ssh_systemd_update", """{"connection":"box","action":"restart","unit":"nginx.service"}""")).Error!.Code);
        runner.Reply = c => Framed(c, "", rc: 127);
        Assert.Equal(ErrorCodes.PreconditionFailed, (await b.CallAsync("ssh_systemd_read", """{"connection":"box","action":"list_units"}""")).Error!.Code);
        runner.Reply = c => Framed(c, "", rc: 1, stderr: "sudo: a password is required");
        Assert.Equal(ErrorCodes.PreconditionFailed, (await b.CallAsync("ssh_docker_update", """{"connection":"box","action":"restart","container":"web"}""")).Error!.Code);
    }

    [Theory]
    [InlineData("sudo: interactive authentication is required")]
    [InlineData("sudo: a terminal is required to read the password; either use the -S option to read from standard input or configure an askpass helper")]
    [InlineData("sudo: no tty present and no askpass program specified")]
    public async Task Every_wording_sudo_uses_for_a_missing_sudoers_line_gives_the_same_closed_answer_for_a_read_too(string stderr)
    {
        var (b, runner) = await ArrangeAsync(Config(docker: AllDocker));
        await using var _b = b;
        runner.Reply = c => Framed(c, "", rc: 1, stderr: stderr);
        var r = await b.CallAsync("ssh_docker_read", """{"connection":"box","action":"list_containers"}""");
        Assert.Equal(ErrorCodes.PreconditionFailed, r.Error!.Code);
    }

    [Theory]
    [InlineData("target_unavailable")]
    [InlineData("timeout")]
    public async Task When_a_change_may_have_run_the_answer_is_outcome_unknown_and_it_is_not_sent_again(string thrown)
    {
        var (b, runner) = await ArrangeAsync(Config(docker: AllDocker));
        await using var _b = b;
        runner.Reply = _ => throw new ToolException(thrown);
        var r = await b.CallAsync("ssh_docker_update", """{"connection":"box","action":"restart","container":"web"}""");
        Assert.Equal(ErrorCodes.OutcomeUnknown, r.Error!.Code);
        Assert.Single(runner.Commands);
        Assert.Equal(thrown, (await b.CallAsync("ssh_docker_read", """{"connection":"box","action":"list_images"}""")).Error!.Code);
    }

    // ---------------------------------------------------------------- system resources

    private static string Head(params (string File, string Text)[] parts) => string.Join("\n", parts.Select(p => $"==> {p.File} <==\n{p.Text}"));

    private static readonly (string, string)[] GoodProc =
    [
        ("/proc/stat", "cpu  1 2 3 4\ncpu0 1 2 3 4\ncpu1 1 2 3 4\nintr 0\n"),
        ("/proc/meminfo", "MemTotal:       16384000 kB\nMemFree: 1 kB\nMemAvailable:    8192000 kB\nSwapTotal:       2048000 kB\nSwapFree:        2048000 kB\n"),
        ("/proc/loadavg", "0.10 0.20 0.30 1/200 12345\n"), ("/proc/uptime", "3600.55 7000.00\n"),
        ("/proc/net/dev", "Inter-|   Receive |  Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n    lo: 5 1 0 0 0 0 0 0 5 1 0 0 0 0 0 0\n  eth0: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n"),
        ("/proc/sys/kernel/osrelease", "6.1.0-test\n"),
    ];

    private static Dictionary<string, object?> ResourcesConfig()
    {
        var c = Config(via: ["resources"]);
        c["resources"] = "allow";
        return c;
    }

    [Fact]
    public async Task Resources_are_worked_out_from_two_fixed_commands_and_a_part_that_is_missing_or_wrong_is_left_out()
    {
        var (b, runner) = await ArrangeAsync(ResourcesConfig());
        await using var _b = b;
        runner.Reply = c => InnerOf(c).Contains("/usr/bin/head", StringComparison.Ordinal)
            ? Framed(c, Head(GoodProc))
            : Framed(c, "Filesystem Type 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 ext4 1000000 250000 750000 25% /\ntmpfs tmpfs 100 1 99 1% /run\n/dev/sdb1 ext4 2000 not-a-number 1 1% /bad\n/dev/sdc1 xfs 2000 1000 1000 50% /mnt/with space\n");
        var r = await b.CallAsync("ssh_system_resources", """{"connection":"box"}""");
        Assert.True(r.Ok, r.Error?.Code);
        var d = r.Result!.Value.GetProperty("data").GetProperty("result");
        Assert.Equal(2, d.GetProperty("cpuCount").GetInt32());
        Assert.Equal(16384000L * 1024, d.GetProperty("memory").GetProperty("totalBytes").GetInt64());
        Assert.Equal(50, d.GetProperty("memory").GetProperty("usedPercent").GetDouble());
        Assert.Equal(0, d.GetProperty("swap").GetProperty("usedBytes").GetInt64());
        Assert.Equal(3600, d.GetProperty("uptimeSeconds").GetInt64());
        Assert.Equal("6.1.0-test", d.GetProperty("kernel").GetString());
        var net = Assert.Single(d.GetProperty("network").EnumerateArray());
        Assert.Equal(("eth0", 1000L, 2000L), (net.GetProperty("interface").GetString(), net.GetProperty("rxBytes").GetInt64(), net.GetProperty("txBytes").GetInt64()));
        // Only real file systems, and a line that is not made of numbers is skipped.
        Assert.Equal(["/", "/mnt/with space"], d.GetProperty("disks").EnumerateArray().Select(x => x.GetProperty("mount").GetString()).ToArray());
        // Both commands are fixed and carry no word from the agent.
        Assert.Equal(Prefix.Replace(" 29 ", " 19 ") + "/usr/bin/head -v -c 65536 -- /proc/stat /proc/meminfo /proc/loadavg /proc/uptime /proc/net/dev /proc/sys/kernel/osrelease", InnerOf(runner.Commands[0]));
        Assert.Equal(Prefix.Replace(" 29 ", " 19 ") + "/usr/bin/df -P -k -T", InnerOf(runner.Commands[1]));
    }

    [Fact]
    public async Task A_resources_answer_with_a_file_missing_or_repeated_is_not_used_and_a_df_that_fails_only_loses_the_disks()
    {
        var (b, runner) = await ArrangeAsync(ResourcesConfig());
        await using var _b = b;
        runner.Reply = c => Framed(c, Head(GoodProc.Skip(1).ToArray()));
        Assert.Equal(ErrorCodes.ResponseRejected, (await b.CallAsync("ssh_system_resources", """{"connection":"box"}""")).Error!.Code);
        runner.Reply = c => Framed(c, Head([.. GoodProc, GoodProc[1]]));
        Assert.Equal(ErrorCodes.ResponseRejected, (await b.CallAsync("ssh_system_resources", """{"connection":"box"}""")).Error!.Code);
        runner.Reply = c => InnerOf(c).Contains("/usr/bin/head", StringComparison.Ordinal) ? Framed(c, Head(GoodProc)) : Framed(c, "", rc: 1, stderr: "df: invalid option -- 'T'");
        var r = await b.CallAsync("ssh_system_resources", """{"connection":"box"}""");
        Assert.True(r.Ok, r.Error?.Code);
        Assert.Equal(0, r.Result!.Value.GetProperty("data").GetProperty("result").GetProperty("disks").GetArrayLength());
    }

    // ---------------------------------------------------------------- hostile words

    public static TheoryData<string> Hostile =>
    [
        "web;id", "web$(id)", "web`id`", "web|id", "web&id", "web\nid", "web\0id", "web'id", "web\"id", "-rf", "--privileged", "=web", "%1", "~root", "web web", "../web", "*", "web‮",
        new string('a', 4096),
    ];

    [Theory]
    [MemberData(nameof(Hostile))]
    public async Task A_hostile_word_in_any_field_is_refused_before_anything_is_sent_through_the_shell(string word)
    {
        var (b, runner) = await ArrangeAsync(Config(systemd: AllSystemd, docker: AllDocker, kubernetes: new { read = "allow", update = "allow", write = "allow", delete = "allow" }));
        await using var _b = b;
        runner.Reply = c => Framed(c, "");
        var w = JsonSerializer.Serialize(word);
        var calls = new[]
        {
            ("ssh_systemd_update", $$"""{"connection":"box","action":"restart","unit":{{w}}}"""),
            ("ssh_docker_update", $$"""{"connection":"box","action":"restart","container":{{w}}}"""),
            ("ssh_docker_write", $$"""{"connection":"box","action":"pull","image":{{w}}}"""),
            ("ssh_docker_write", $$"""{"connection":"box","action":"rename","container":"web","newName":{{w}}}"""),
            ("ssh_kubernetes_update", $$"""{"connection":"box","action":"scale","kind":"deployments","namespace":{{w}},"name":"web","replicas":1}"""),
            ("ssh_kubernetes_delete", $$"""{"connection":"box","action":"delete_pod","namespace":"apps","name":{{w}}}"""),
            ("ssh_kubernetes_write", $$"""{"connection":"box","action":"set_image","kind":"deployments","namespace":"apps","name":"web","container":"c","image":{{w}}}"""),
        };
        foreach (var (tool, args) in calls)
        {
            var r = await b.CallAsync(tool, args);
            Assert.False(r.Ok, tool + " " + word);
        }
        // Whatever was sent, if anything was, is the exact fixed command with each word quoted as one word: nothing but the fixed words can be a command.
        foreach (var sent in runner.Commands)
            Assert.DoesNotMatch(@"[;&|`$<>]\s*(id|sh)\b", InnerOf(sent).Replace("'", ""));
    }

    [Fact]
    public void The_fixed_script_has_no_single_quote_and_takes_everything_it_runs_from_its_parameters()
    {
        Assert.DoesNotContain('\'', ShellFrame.Script);
        Assert.Contains("\"$@\"", ShellFrame.Script);
        // Frozen: a change to it is a change to what runs on every host, so it has to be made on purpose.
        Assert.Equal(
            "printf \"%s B\\n\" \"$0\"; printf \"%s B\\n\" \"$0\" >&2; cd / 2>/dev/null; \"$@\" </dev/null; rc=$?; printf \"\\n%s E %s\\n\" \"$0\" \"$rc\"; printf \"\\n%s E %s\\n\" \"$0\" \"$rc\" >&2",
            ShellFrame.Script);
    }

    [Theory]
    [InlineData("=x")]
    [InlineData("%1")]
    [InlineData("a b")]
    [InlineData("it's")]
    [InlineData("")]
    [InlineData("a=b")]
    public void Words_that_a_shell_could_read_as_more_than_a_word_are_quoted(string word)
    {
        var line = ShellFrame.Render(new string('f', 32), ["/usr/bin/printf", word]);
        var tail = line[(line.IndexOf(new string('f', 32), StringComparison.Ordinal) + 33)..];
        var quoted = tail["/usr/bin/printf ".Length..];
        if (word.Length == 0 || word[0] is '=' or '%' || word.Any(ch => !(char.IsAsciiLetterOrDigit(ch) || ch is '_' or '-' or '.' or '/' or ':' or ',' or '@' or '%' or '+' or '=')))
            Assert.StartsWith("'", quoted);
        else
            Assert.Equal(word, quoted);
    }

    // ---------------------------------------------------------------- a real shell

    // Runs the fixed script under the shell with its error stream dropped, because the test host hands back both streams as one text.
    private static Task<(int Code, string Output)> Run(string shell, string nonce, params string[] command) =>
        SshFixture.WslAsync([.. new[] { "-d", "Ubuntu", "--exec", shell, "-c", "exec 2>/dev/null; exec \"$@\"", "x", shell, "-c", ShellFrame.Script, nonce }, .. command]);

    /// <summary>The fixed script run by the shells of the test host: what comes out is what the broker parses. Skipped when WSL is not there.</summary>
    [Theory]
    [InlineData("sh")]
    [InlineData("bash")]
    public async Task The_fixed_script_frames_the_output_of_a_real_shell_exactly(string shell)
    {
        var (code, probe) = await SshFixture.WslAsync("-d", "Ubuntu", "--exec", shell, "-c", "echo up");
        if (code != 0 || !probe.Contains("up")) Assert.Skip("WSL Ubuntu is not available");
        var nonce = ShellFrame.NewNonce();
        // A hostile word, no trailing newline in the output, and output on the error stream too.
        var (_, text) = await Run(shell, nonce, "/usr/bin/printf", "%s|%s", "a;id $(id) `id` '\"", "no newline");
        var parsed = ShellFrame.Read(new SshCommandResult(0, text, "", false), nonce);
        Assert.True(parsed is not null, System.Text.Json.JsonSerializer.Serialize(text));
        Assert.Equal(0, parsed!.Status);
        Assert.Equal("a;id $(id) `id` '\"|no newline", parsed.Stdout);
        var (_, failed) = await Run(shell, nonce, "/usr/bin/test", "-d", "/nonexistent-folder");
        Assert.Equal(1, ShellFrame.Read(new SshCommandResult(0, failed, "", false), nonce)!.Status);
        var (_, missing) = await Run(shell, nonce, "/usr/bin/no-such-program");
        Assert.Equal(127, ShellFrame.Read(new SshCommandResult(0, missing, "", false), nonce)!.Status);
    }
}
