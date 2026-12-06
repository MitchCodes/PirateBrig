using System.Text.Json;
using System.Text.RegularExpressions;
using PirateBrig.Broker.Connections;
using PirateBrig.Core;
using PirateBrig.Tests;

namespace PirateBrig.IntegrationTests;

/// <summary>What an agent and an owner are told about a connection that uses the login shell (ADR 048): the agent-facing answers, the connection test and the setup text.</summary>
public class SshShellDescribeTests
{
    private const string Fingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private const string Agent = TestBroker.AgentPrincipal;
    private const string Probe = "a b'c\"d$HOME`id`;|&*?\\(){}<>!#~ é ";

    private static Dictionary<string, object?> Config(object? files = null, string auth = "password", string[]? via = null, object? systemd = null, object? docker = null, string mode = "standard", object? kubernetes = null) => new()
    {
        ["address"] = "192.0.2.50", ["port"] = 22, ["username"] = "brig", ["fingerprint"] = Fingerprint, ["authentication"] = auth, ["mode"] = mode,
        ["files"] = files, ["systemd"] = systemd, ["docker"] = docker, ["kubernetes"] = kubernetes, ["resources"] = "allow", ["viaShell"] = via ?? ["resources", "systemd", "docker", "files"],
    };

    private static async Task<(TestBroker Broker, RecordingRunner Runner)> ArrangeAsync(object config, object? secret = null)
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

    private static readonly object Everywhere = new { general = new { read = "allow", create = "allow", write = "allow", modify = "allow", delete = "allow" } };
    private static readonly object SystemdRead = new { read = "allow" };

    private static string NonceOf(string command)
    {
        var m = Regex.Match(command, "^/bin/sh -c '[^']*' ([0-9a-f]{32}) ");
        return m.Success ? m.Groups[1].Value : "";
    }

    private static SshCommandResult Framed(string command, string stdout, string noise = "")
    {
        var n = NonceOf(command);
        return new SshCommandResult(0, $"{noise}{n} B\n{stdout}\n{n} E 0\n", $"{n} B\n\n{n} E 0\n", false);
    }

    // ---------------------------------------------------------------- what an agent is told

    [Fact]
    public async Task Permissions_say_how_each_operation_reaches_the_host_what_that_does_not_confine_and_which_programs_are_used()
    {
        var (b, _) = await ArrangeAsync(Config(Everywhere, systemd: SystemdRead, docker: new { read = "allow" }));
        await using var _b = b;
        var r = await b.CallAsync("ssh_permissions", "{}");
        Assert.True(r.Ok, r.Error?.Code);
        var data = r.Result!.Value.GetProperty("data");
        var connection = data.GetProperty("connections").EnumerateArray().Single();
        Assert.All(connection.GetProperty("operations").EnumerateArray(), o => Assert.Equal("login_shell", o.GetProperty("via").GetString()));
        var transport = connection.GetProperty("transport");
        Assert.Equal("standard", transport.GetProperty("mode").GetString());
        var how = transport.GetProperty("how").GetString()!;
        Assert.Contains("login shell", how);
        Assert.Contains("no helper", how, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("not confined", how.Replace("is not confined", "not confined"));
        Assert.Contains("You never send shell text", how);
        var programs = transport.GetProperty("programs");
        Assert.Equal("/usr/bin/systemctl", programs.GetProperty("systemctl").GetString());
        Assert.Equal("/usr/bin/docker", programs.GetProperty("docker").GetString());
        Assert.Contains("6144", transport.GetProperty("limits").GetProperty("files").GetString());
        Assert.Contains("cpuPercent", transport.GetProperty("limits").GetProperty("resources").GetString());
        // No value that does not exist: an operation is offered or it is not named.
        Assert.DoesNotContain("refused", data.GetRawText());
        Assert.Contains("login_shell", data.GetProperty("howToRead").GetString());
    }

    [Fact]
    public async Task Files_say_the_content_limit_the_race_and_that_links_are_never_followed()
    {
        var (b, _) = await ArrangeAsync(Config(Everywhere));
        await using var _b = b;
        var connection = (await b.CallAsync("ssh_files", "{}")).Result!.Value.GetProperty("data").GetProperty("connections").EnumerateArray().Single();
        var settings = connection.GetProperty("settings");
        Assert.Equal("login_shell", settings.GetProperty("via").GetString());
        var text = settings.GetProperty("transport").GetString()!;
        Assert.Contains("6 KiB", text);
        Assert.Contains("rearrange the folders", text);
        Assert.Contains("link is refused", text);
        Assert.Equal(6144, settings.GetProperty("limits").GetProperty("contentBytes").GetInt32());
        Assert.Equal(6144, settings.GetProperty("limits").GetProperty("replaceTextFileBytes").GetInt32());
        Assert.Equal(49152, settings.GetProperty("limits").GetProperty("readBytesPerCall").GetInt32());

        // The helper's own figures are unchanged.
        var (b2, _) = await ArrangeAsync(Config(Everywhere, auth: "key", via: [], mode: "strict"));
        await using var _b2 = b2;
        var helper = (await b2.CallAsync("ssh_files", "{}")).Result!.Value.GetProperty("data").GetProperty("connections").EnumerateArray().Single().GetProperty("settings");
        Assert.Equal("helper", helper.GetProperty("via").GetString());
        Assert.Equal(49152, helper.GetProperty("limits").GetProperty("contentBytes").GetInt32());
        Assert.Equal(262144, helper.GetProperty("limits").GetProperty("replaceTextFileBytes").GetInt32());
    }

    [Fact]
    public void The_server_instructions_tell_an_agent_there_are_two_ways_and_that_it_never_sends_shell_text()
    {
        var text = PirateBrig.McpBridge.ServerDescription.Instructions;
        Assert.Contains("reviewed helper", text);
        Assert.Contains("login shell", text);
        Assert.Contains("never send shell text", text);
    }

    [Fact]
    public async Task The_operation_descriptions_do_not_claim_a_helper_that_a_login_shell_connection_does_not_have()
    {
        var (b, _) = await ArrangeAsync(Config(Everywhere));
        await using var _b = b;
        await using var agent = await b.AgentAsync();
        var tools = (await agent.SendAsync(IpcMethods.ToolsList, new { }, CancellationToken.None)).Result!.Value.GetProperty("tools").EnumerateArray()
            .ToDictionary(t => t.GetProperty("name").GetString()!, t => t.GetProperty("description").GetString()!);
        Assert.Contains("login shell", tools["ssh_system_resources"]);
        Assert.DoesNotContain("taken by the helper on that host", tools["ssh_system_resources"]);
        Assert.Contains("6 KiB", tools["ssh_fs_write"]);
    }

    // ---------------------------------------------------------------- the connection test

    /// <summary>The word that was quoted at the end of a command line, as the host's shell would read it back.</summary>
    private static string Echo(string command, string after)
    {
        var quoted = command[(command.IndexOf(after, StringComparison.Ordinal) + after.Length)..];
        Assert.StartsWith("'", quoted);
        return quoted[1..^1].Replace("'\\''", "'", StringComparison.Ordinal);
    }

    private static Func<string, SshCommandResult> Host(string[]? missing = null, bool breakFraming = false, string noise = "") => command =>
    {
        if (!command.StartsWith("/bin/sh -c '", StringComparison.Ordinal)) return new SshCommandResult(0, Echo(command, "printf %s "), "", false);
        if (command.Contains(" /usr/bin/printf ", StringComparison.Ordinal)) return breakFraming ? new SshCommandResult(0, "garbage", "", false) : Framed(command, Echo(command, " /usr/bin/printf '%s' "), noise);
        // The tools check: answers with the names the test says are missing (and one it never asked about).
        return Framed(command, string.Join("\n", (missing ?? []).Append("/never/asked")));
    };

    private static async Task<JsonElement> TestAsync(TestBroker b)
    {
        var r = await b.AdminCallAsync("admin.connections.test", new { id = "box" });
        Assert.True(r.Ok, r.Error?.Code);
        return r.Result!.Value;
    }

    [Fact]
    public async Task The_test_runs_a_word_through_the_frame_and_looks_for_the_programs_the_settings_need()
    {
        var (b, runner) = await ArrangeAsync(Config(Everywhere, systemd: SystemdRead));
        await using var _b = b;
        runner.Reply = Host(noise: "Welcome\n");
        var t = await TestAsync(b);
        Assert.True(t.GetProperty("ok").GetBoolean(), t.GetRawText() + " :: " + string.Join(" || ", runner.Commands));
        Assert.Equal("exact", t.GetProperty("quoting").GetString());
        Assert.Equal("ok", t.GetProperty("framing").GetString());
        Assert.True(t.GetProperty("shellNoise").GetBoolean());
        Assert.Equal("ready", t.GetProperty("typedOperations").GetString());
        Assert.Equal(0, t.GetProperty("shellTools").GetProperty("missing").GetArrayLength());
        // The tools check names what it asked about: the files tools, the systemd programs, but not sudo (nothing here needs it).
        var asked = runner.Commands.Last();
        Assert.Contains("/usr/bin/systemctl", asked);
        Assert.Contains("realpath", asked);
        Assert.DoesNotContain("/usr/bin/sudo", asked);
    }

    [Fact]
    public async Task A_missing_program_or_an_unreadable_frame_makes_the_connection_not_ready_and_says_why_without_repeating_the_host()
    {
        var (b, runner) = await ArrangeAsync(Config(Everywhere, systemd: new { read = "allow", update = "allow" }));
        await using var _b = b;
        runner.Reply = Host(missing: ["/usr/bin/systemctl", "sha256sum", "/usr/bin/sudo"]);
        var t = await TestAsync(b);
        Assert.False(t.GetProperty("ok").GetBoolean());
        Assert.Equal("not_ready", t.GetProperty("typedOperations").GetString());
        var missing = t.GetProperty("shellTools").GetProperty("missing").EnumerateArray().Select(x => x.GetString()).ToArray();
        Assert.Equal(["/usr/bin/systemctl", "sha256sum", "/usr/bin/sudo"], missing);
        Assert.DoesNotContain("/never/asked", t.GetRawText());
        Assert.Contains("not found on the host", t.GetProperty("reason").GetString());

        runner.Reply = Host(breakFraming: true);
        var broken = await TestAsync(b);
        Assert.False(broken.GetProperty("ok").GetBoolean());
        Assert.Equal("failed", broken.GetProperty("framing").GetString());
        Assert.DoesNotContain("garbage", broken.GetRawText());
    }

    // ---------------------------------------------------------------- the setup text

    [Fact]
    public async Task The_setup_text_for_a_password_connection_never_handles_the_password_and_installs_no_helper_and_no_forced_command()
    {
        var (b, _) = await ArrangeAsync(Config(Everywhere, systemd: new { read = "allow", update = "allow" }, docker: new { read = "allow" }));
        await using var _b = b;
        var r = await b.AdminCallAsync("admin.ssh.setup", new { id = "box" });
        Assert.True(r.Ok, r.Error?.Code);
        Assert.Equal("login_shell", r.Result!.Value.GetProperty("transport").GetString());
        Assert.True(!r.Result!.Value.TryGetProperty("helper", out var helper) || helper.ValueKind == JsonValueKind.Null);
        var text = r.Result!.Value.GetProperty("instructions").GetString()!;
        Assert.Contains("NOTHING ON THE MACHINE confines the account", text);
        Assert.Contains("DO NOT set one yourself and do not ask for it", text);
        Assert.Contains("passwordauthentication yes", text);
        // No helper, no forced command, no key file for a password connection.
        Assert.DoesNotContain("ForceCommand", text);
        Assert.DoesNotContain("piratebrig-exec", text);
        Assert.DoesNotContain("authorized_keys", text);
        // sudo only for what is on: systemd update, not Docker changes.
        Assert.Contains("/etc/sudoers.d/piratebrig-brig", text);
        Assert.Contains("systemctl", text);
        Assert.DoesNotContain("synthetic-password", text);
        Assert.Contains("fingerprint", text.ToLowerInvariant());
    }

    [Fact]
    public async Task The_setup_text_for_a_key_connection_has_the_public_key_only_and_no_sudoers_when_nothing_needs_root()
    {
        var runner = new RecordingRunner();
        var b = new TestBroker(sshCommands: runner);
        await using var _b = b;
        var created = await b.AdminCallAsync("admin.connections.create", new { id = "k", type = "ssh", name = "K", generateKey = true, config = Config(Everywhere, auth: "key", via: ["resources", "files"]) });
        Assert.True(created.Ok, created.Error?.Code + " " + created.Result?.GetRawText());
        var r = await b.AdminCallAsync("admin.ssh.setup", new { id = "k" });
        Assert.True(r.Ok, r.Error?.Code);
        var text = r.Result!.Value.GetProperty("instructions").GetString()!;
        Assert.Matches("restrict (ssh-|ecdsa-)", text);
        Assert.Contains("/etc/ssh/piratebrig/brig.authorized_keys", text);
        Assert.DoesNotContain("PRIVATE KEY", text);
        Assert.Contains("Nothing that is switched on needs root", text);
        Assert.DoesNotContain("ForceCommand", text);
        Assert.False(r.Result!.Value.GetProperty("sudoers").GetProperty("needed").GetBoolean());
    }

    [Fact]
    public async Task A_login_shell_connection_with_no_class_through_the_shell_and_a_strict_one_keep_their_old_answers()
    {
        var (b, _) = await ArrangeAsync(new Dictionary<string, object?> { ["address"] = "192.0.2.50", ["port"] = 22, ["username"] = "brig", ["fingerprint"] = Fingerprint, ["authentication"] = "password", ["mode"] = "standard" });
        await using var _b = b;
        Assert.Equal(ErrorCodes.PreconditionFailed, (await b.AdminCallAsync("admin.ssh.setup", new { id = "box" })).Error!.Code);
    }
}
