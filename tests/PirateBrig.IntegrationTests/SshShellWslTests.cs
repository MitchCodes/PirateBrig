using System.Diagnostics;
using System.Text;
using System.Text.Json;
using PirateBrig.Broker.Connections;
using PirateBrig.Core;
using PirateBrig.Tests;

namespace PirateBrig.IntegrationTests;

/// <summary>
/// Runs the command line the broker sends through a real <c>sh</c> in WSL, as the login shell of an SSH account would, and hands back what it printed. No network,
/// no sshd: it is the same string and the same shell, which is what the quoting and the framing have to survive. A line of noise comes first, as a start-up file's would.
/// </summary>
internal sealed class WslShellRunner : ISshCommandRunner
{
    public List<(string Command, string Stdout, string Stderr)> Calls { get; } = [];

    public async Task<SshCommandResult> RunAsync(SshEndpoint endpoint, byte[] secret, string commandText, TimeSpan timeout, int maxBytes, CancellationToken ct)
    {
        var psi = new ProcessStartInfo("wsl.exe") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
        foreach (var k in new[] { "SSH_AUTH_SOCK", "DOCKER_HOST", "DOCKER_CONTEXT", "KUBECONFIG", "AWS_PROFILE" }) psi.Environment.Remove(k);
        foreach (var a in new[] { "-d", "Ubuntu", "--exec", "sh", "-c", "echo 'noise from a start-up file'; " + commandText }) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi)!;
        var so = p.StandardOutput.ReadToEndAsync(ct); var se = p.StandardError.ReadToEndAsync(ct);
        await p.WaitForExitAsync(ct);
        var (stdout, stderr) = (( await so).Replace("\0", ""), (await se).Replace("\0", ""));
        // The line that asks which shell this is (ADR 050) goes through the real shell too; it is not one of the calls a test counts.
        if (!SshLoginShell.IsProbe(commandText)) Calls.Add((commandText, stdout, stderr));
        return new SshCommandResult(p.ExitCode, stdout, stderr, false);
    }
}

/// <summary>The login-shell path from the broker's own code to a real shell and real programs (ADR 048). Skipped when WSL is not available.</summary>
public class SshShellWslTests
{
    private const string Fingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private const string Agent = TestBroker.AgentPrincipal;
    private const string StubDir = "/tmp/piratebrig-shell-tests";

    private static async Task NeedWslAsync()
    {
        var (code, text) = await SshFixture.WslAsync("-d", "Ubuntu", "--exec", "sh", "-c", "echo up");
        if (code != 0 || !text.Contains("up")) Assert.Skip("WSL Ubuntu is not available");
    }

    /// <summary>Puts a small script on the test host and makes it executable. The script travels as base64, so nothing in it is read by a shell on the way.</summary>
    private static async Task StubAsync(string name, string script)
    {
        var b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(script));
        var (code, text) = await SshFixture.WslAsync("-d", "Ubuntu", "--exec", "sh", "-c", $"mkdir -p {StubDir} && echo {b64} | base64 -d > {StubDir}/{name} && chmod 755 {StubDir}/{name}");
        Assert.True(code == 0, text);
    }

    private static async Task<(TestBroker Broker, WslShellRunner Runner)> ArrangeAsync(object config)
    {
        var runner = new WslShellRunner();
        var b = new TestBroker(sshCommands: runner);
        b.Runtime.Security.AddPrincipal(Agent, TestBroker.CurrentSid);
        var created = await b.AdminCallAsync("admin.connections.create", new { id = "box", type = "ssh", name = "Box", config, secretBase64 = Convert.ToBase64String("synthetic-password"u8.ToArray()) });
        Assert.True(created.Ok, created.Error?.Code + " " + created.Result?.GetRawText());
        Assert.True((await b.AdminCallAsync("admin.connections.set_enabled", new { id = "box", enabled = true })).Ok);
        Assert.True((await b.AdminCallAsync("admin.grants.add", new { principalId = Agent, connectionId = "box", operation = "*", mode = "allow", allowAll = false })).Ok);
        return (b, runner);
    }

    private static Dictionary<string, object?> Config(Dictionary<string, object?> extra)
    {
        var c = new Dictionary<string, object?>
        {
            ["address"] = "192.0.2.50", ["port"] = 22, ["username"] = "brig", ["fingerprint"] = Fingerprint, ["authentication"] = "password", ["mode"] = "standard",
        };
        foreach (var (k, v) in extra) c[k] = v;
        return c;
    }

    [Fact]
    public async Task System_resources_are_read_from_a_real_host_through_a_real_shell_with_noise_in_front()
    {
        await NeedWslAsync();
        var (b, runner) = await ArrangeAsync(Config(new() { ["resources"] = "allow", ["viaShell"] = new[] { "resources" } }));
        await using var _b = b;
        var r = await b.CallAsync("ssh_system_resources", """{"connection":"box"}""");
        Assert.True(r.Ok, r.Error?.Code);
        var d = r.Result!.Value.GetProperty("data").GetProperty("result");
        Assert.True(d.GetProperty("memory").GetProperty("totalBytes").GetInt64() > 100_000_000);
        Assert.True(d.GetProperty("cpuCount").GetInt32() >= 1);
        Assert.Equal(3, d.GetProperty("loadAverage").GetArrayLength());
        Assert.True(d.GetProperty("uptimeSeconds").GetInt64() > 0);
        Assert.False(string.IsNullOrWhiteSpace(d.GetProperty("kernel").GetString()));
        // One reading cannot give a percentage of processor time, and says so by saying nothing.
        Assert.True(!d.TryGetProperty("cpuPercent", out var cpu) || cpu.ValueKind == JsonValueKind.Null);
        Assert.Equal(2, runner.Calls.Count);
        Assert.Contains("noise from a start-up file", runner.Calls[0].Stdout);
        Assert.DoesNotContain("noise from a start-up file", r.Result!.Value.GetRawText());
    }

    [Fact]
    public async Task Words_reach_the_program_exactly_as_the_broker_built_them_through_sudo_and_a_clean_environment()
    {
        await NeedWslAsync();
        // A program that reports each of its words, base64-encoded one per line, so any word can be told apart from any other.
        await StubAsync("report", "#!/bin/sh\nfor a in \"$@\"; do printf '%s' \"$a\" | base64 -w0; echo; done\n");
        // A sudo that behaves as the real one is asked to: "-n --", then the program and its words.
        await StubAsync("sudo", "#!/bin/sh\n[ \"$1\" = \"-n\" ] && shift\n[ \"$1\" = \"--\" ] && shift\nexec \"$@\"\n");
        var (b, runner) = await ArrangeAsync(Config(new()
        {
            ["docker"] = new { read = "allow", write = "allow" }, ["viaShell"] = new[] { "docker" },
            ["programs"] = new { docker = StubDir + "/report", sudo = StubDir + "/sudo" },
        }));
        await using var _b = b;
        const string image = "registry.example.com:5000/team/app:2.1@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        var r = await b.CallAsync("ssh_docker_write", $$"""{"connection":"box","action":"pull","image":"{{image}}"}""");
        Assert.True(r.Ok, r.Error?.Code);
        var call = Assert.Single(runner.Calls);
        // The words, as the program saw them: found by reading the framed answer back.
        var nonce = System.Text.RegularExpressions.Regex.Match(call.Command, "' ([0-9a-f]{32}) ").Groups[1].Value;
        var parsed = ShellFrame.Read(new SshCommandResult(0, call.Stdout, call.Stderr, false), nonce)!;
        var words = parsed.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(x => Encoding.UTF8.GetString(Convert.FromBase64String(x))).ToArray();
        Assert.Equal(["pull", "--", image], words);

        // The list template, with its braces and bars, arrives as one word.
        runner.Calls.Clear();
        await b.CallAsync("ssh_docker_read", """{"connection":"box","action":"list_containers"}""");
        var listed = Assert.Single(runner.Calls);
        var n2 = System.Text.RegularExpressions.Regex.Match(listed.Command, "' ([0-9a-f]{32}) ").Groups[1].Value;
        var w2 = ShellFrame.Read(new SshCommandResult(0, listed.Stdout, listed.Stderr, false), n2)!.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(x => Encoding.UTF8.GetString(Convert.FromBase64String(x))).ToArray();
        Assert.Equal(["ps", "-a", "--no-trunc", "--format", "{{.ID}}|{{.Names}}|{{.Image}}|{{.State}}|{{.Status}}|{{.Ports}}"], w2);
    }

    [Fact]
    public async Task The_environment_the_program_runs_in_is_the_fixed_one_whatever_the_account_has()
    {
        await NeedWslAsync();
        await StubAsync("envdump", "#!/bin/sh\nenv | sort | base64 -w0; echo\npwd | base64 -w0; echo\n");
        var (b, runner) = await ArrangeAsync(Config(new()
        {
            ["systemd"] = new { read = "allow" }, ["viaShell"] = new[] { "systemd" }, ["programs"] = new { systemctl = StubDir + "/envdump" },
        }));
        await using var _b = b;
        // The test host's own environment has these; the program must not see them.
        var r = await b.CallAsync("ssh_systemd_read", """{"connection":"box","action":"list_timers"}""");
        Assert.True(r.Ok, r.Error?.Code);
        var call = Assert.Single(runner.Calls);
        var nonce = System.Text.RegularExpressions.Regex.Match(call.Command, "' ([0-9a-f]{32}) ").Groups[1].Value;
        var lines = ShellFrame.Read(new SshCommandResult(0, call.Stdout, call.Stderr, false), nonce)!.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        var env = Encoding.UTF8.GetString(Convert.FromBase64String(lines[0]));
        Assert.Contains("PATH=/usr/bin:/bin", env);
        Assert.Contains("LANG=C.UTF-8", env);
        Assert.DoesNotContain("SSH_", env);
        Assert.DoesNotContain("USER=", env);
        Assert.Equal("/", Encoding.UTF8.GetString(Convert.FromBase64String(lines[1])).Trim());
    }

    [Fact]
    public async Task A_command_that_runs_past_its_time_is_ended_on_the_host_and_reported_as_a_timeout()
    {
        await NeedWslAsync();
        await StubAsync("slow", "#!/bin/sh\nsleep 30\n");
        var (b, _) = await ArrangeAsync(Config(new()
        {
            ["systemd"] = new { read = "allow" }, ["viaShell"] = new[] { "systemd" }, ["timeoutSeconds"] = 2, ["programs"] = new { systemctl = StubDir + "/slow" },
        }));
        await using var _b = b;
        var started = DateTime.UtcNow;
        var r = await b.CallAsync("ssh_systemd_read", """{"connection":"box","action":"list_timers"}""");
        Assert.Equal(ErrorCodes.Timeout, r.Error!.Code);
        Assert.True(DateTime.UtcNow - started < TimeSpan.FromSeconds(20));
    }
}
