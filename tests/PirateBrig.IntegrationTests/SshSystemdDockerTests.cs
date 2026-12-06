using System.Text;
using System.Text.Json;
using PirateBrig.Broker.Connections;
using PirateBrig.Core;
using PirateBrig.Tests;

namespace PirateBrig.IntegrationTests;

/// <summary>The exact commands behind the systemd and Docker operations, who may ask for them, and what happens when the outcome is not known (ADR 043).</summary>
public class SshArgvTests
{
    private const string Ctl = "/usr/bin/systemctl";
    private const string Sudo = "/usr/bin/sudo";
    private const string Docker = "/usr/bin/docker";

    [Fact]
    public void Systemd_commands_are_fixed_and_a_change_goes_through_sudo_with_the_unit_after_a_double_dash()
    {
        Assert.Equal([Ctl, "list-units", "--type=service", "--all", "--no-pager", "--no-legend", "--plain"], SshArgv.ListUnits(Ctl).Full);
        Assert.Equal([Ctl, "list-timers", "--all", "--no-pager", "--no-legend"], SshArgv.ListTimers(Ctl).Full);
        Assert.Equal([Ctl, "show", "--no-pager", "--property=Id,Description,LoadState,ActiveState,SubState,UnitFileState,MainPID,ExecMainStatus,Result,ActiveEnterTimestamp,NRestarts", "--", "nginx.service"], SshArgv.UnitStatus(Ctl, "nginx.service").Full);
        Assert.Equal(["/usr/bin/journalctl", "--no-pager", "--output=short-iso", "-n", "100", "--unit=nginx.service"], SshArgv.UnitLogs("/usr/bin/journalctl", "nginx.service", 100).Full);
        Assert.Equal([Sudo, "-n", "--", Ctl, "--no-ask-password", "try-restart", "--", "nginx.service"], SshArgv.SystemdChange(Sudo, Ctl, SshArgv.SystemdVerb("try_restart")!, "nginx.service").Full);
        Assert.Equal([Sudo, "-n", "--", Ctl, "--no-ask-password", "daemon-reload"], SshArgv.SystemdChange(Sudo, Ctl, SshArgv.SystemdVerb("daemon_reload")!, null).Full);
        // "Environment" can hold a secret, and it is not among the properties that are asked for.
        Assert.DoesNotContain("Environment", string.Join(',', SshArgv.UnitProperties));
        Assert.Null(SshArgv.SystemdVerb("exec"));
    }

    [Fact]
    public void Docker_commands_are_fixed_use_fixed_templates_and_never_force_anything()
    {
        Assert.Equal([Sudo, "-n", "--", Docker, "ps", "-a", "--no-trunc", "--format", "{{.ID}}|{{.Names}}|{{.Image}}|{{.State}}|{{.Status}}|{{.Ports}}"], SshArgv.DockerList(Sudo, Docker).Full);
        Assert.Equal([Sudo, "-n", "--", Docker, "stop", "--time", "10", "--", "web"], SshArgv.DockerUpdate(Sudo, Docker, "stop", "web").Full);
        Assert.Equal([Sudo, "-n", "--", Docker, "rm", "--", "web"], SshArgv.DockerRemoveContainer(Sudo, Docker, "web").Full);
        Assert.Equal([Sudo, "-n", "--", Docker, "rmi", "--", "nginx:1.27"], SshArgv.DockerRemoveImage(Sudo, Docker, "nginx:1.27").Full);
        Assert.Equal([Sudo, "-n", "--", Docker, "update", "--restart", "always", "--", "web"], SshArgv.DockerRestartPolicy(Sudo, Docker, "web", "always").Full);
        Assert.Equal([Sudo, "-n", "--", Docker, "logs", "--tail", "50", "--timestamps", "--", "web"], SshArgv.DockerLogs(Sudo, Docker, "web", 50).Full);
        // No inspect or list template reaches environment variables, mounts, labels or the command line.
        foreach (var template in new[] { SshArgv.PsFormat, SshArgv.InspectFormat, SshArgv.StatsFormat, SshArgv.ImagesFormat })
        {
            Assert.DoesNotContain(".Env", template);
            Assert.DoesNotContain("Mounts", template);
            Assert.DoesNotContain("Labels", template);
            Assert.DoesNotContain("Cmd", template);
        }
        foreach (var plan in new[] { SshArgv.DockerRemoveContainer(Sudo, Docker, "x"), SshArgv.DockerRemoveImage(Sudo, Docker, "x") })
        {
            Assert.DoesNotContain("-f", plan.Full);
            Assert.DoesNotContain("--force", plan.Full);
            Assert.DoesNotContain("-v", plan.Full);
        }
    }

    [Theory]
    [InlineData("nginx.service", true)]
    [InlineData("backup.timer", true)]
    [InlineData("docker.socket", true)]
    [InlineData("getty@tty1.service", true)]
    [InlineData("-rf.service", false)]
    [InlineData("--now.service", false)]
    [InlineData("a b.service", false)]
    [InlineData("a;id.service", false)]
    [InlineData("../x.service", false)]
    [InlineData("/etc/systemd/system/x.service", false)]
    [InlineData("nginx", false)]
    [InlineData("nginx.service\n", false)]
    [InlineData("x.service$(id)", false)]
    [InlineData("x.mount", false)]
    [InlineData("", false)]
    public void A_unit_name_is_a_plain_name_ending_in_service_timer_or_socket(string unit, bool valid) => Assert.Equal(valid, SshArgv.IsUnitName(unit));

    [Theory]
    [InlineData("ssh.service", true)]
    [InlineData("sshd.service", true)]
    [InlineData("ssh.socket", true)]
    [InlineData("dbus.service", true)]
    [InlineData("systemd-logind.service", true)]
    [InlineData("systemd-networkd.service", true)]
    [InlineData("getty@tty1.service", true)]
    [InlineData("piratebrig-broker.service", true)]
    [InlineData("nginx.service", false)]
    [InlineData("docker.service", false)]
    [InlineData("sshfs.service", false)]
    public void The_units_that_keep_a_host_reachable_are_never_changed(string unit, bool isProtected) => Assert.Equal(isProtected, SshArgv.IsProtectedUnit(unit));

    [Theory]
    [InlineData("web", true)]
    [InlineData("my-app_1.v2", true)]
    [InlineData("0123456789ab", true)]
    [InlineData("--privileged", false)]
    [InlineData("-f", false)]
    [InlineData("a b", false)]
    [InlineData("web;id", false)]
    [InlineData("web\nid", false)]
    [InlineData("", false)]
    [InlineData("/web", false)]
    public void A_container_reference_cannot_be_read_as_an_option_or_as_a_second_word(string name, bool valid) => Assert.Equal(valid, SshArgv.IsContainerRef(name));

    [Theory]
    [InlineData("nginx", true)]
    [InlineData("nginx:1.27", true)]
    [InlineData("library/nginx:1.27", true)]
    [InlineData("registry.example.com:5000/team/app:2.1", true)]
    [InlineData("ghcr.io/owner/app@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", true)]
    [InlineData("-x", false)]
    [InlineData("--all-tags", false)]
    [InlineData("http://evil.example/x", false)]
    [InlineData("nginx latest", false)]
    [InlineData("nginx;id", false)]
    [InlineData("NGINX", false)]
    [InlineData("a/../b", false)]
    [InlineData("", false)]
    public void An_image_reference_is_a_name_with_an_optional_tag_or_digest(string image, bool valid) => Assert.Equal(valid, SshArgv.IsImageRef(image));
}

public class SshSystemdDockerTests
{
    private const string Fingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private const string Agent = TestBroker.AgentPrincipal;

    private static Dictionary<string, object?> Config(object? systemd = null, object? docker = null, string[]? deny = null, bool allowEverything = false) => new()
    {
        ["address"] = "192.0.2.50", ["port"] = 22, ["username"] = "brig", ["fingerprint"] = Fingerprint, ["authentication"] = "key", ["mode"] = "strict",
        ["systemd"] = systemd, ["docker"] = docker, ["deny"] = deny ?? [], ["allowEverything"] = allowEverything, ["acknowledgeRisky"] = allowEverything,
    };

    private static async Task<(TestBroker Broker, RecordingRunner Runner)> ArrangeAsync(object config, string grantMode = "allow", bool allowAll = false)
    {
        var runner = new RecordingRunner();
        var b = new TestBroker(sshCommands: runner);
        b.Runtime.Security.AddPrincipal(Agent, TestBroker.CurrentSid);
        var created = await b.AdminCallAsync("admin.connections.create", new { id = "box", type = "ssh", name = "Box", config, secretBase64 = Convert.ToBase64String("synthetic-private-key-material"u8.ToArray()) });
        Assert.True(created.Ok, created.Error?.Code + " " + created.Result?.GetRawText());
        Assert.True((await b.AdminCallAsync("admin.connections.set_enabled", new { id = "box", enabled = true })).Ok);
        Assert.True((await b.AdminCallAsync("admin.grants.add", new { principalId = Agent, connectionId = "box", operation = "*", mode = grantMode, allowAll })).Ok);
        return (b, runner);
    }

    private static async Task<(string Verdict, string UnderAllowAll, string? Reason)> Verdict(TestBroker b, string operation, object arguments)
    {
        var r = await b.AdminCallAsync("admin.connections.check", new { id = "box", operation, arguments });
        Assert.True(r.Ok, r.Error?.Code);
        var v = r.Result!.Value;
        return (v.GetProperty("verdict").GetString()!, v.GetProperty("underAllowAll").GetString()!, v.TryGetProperty("reason", out var reason) ? reason.GetString() : null);
    }

    private static string Answer(int status = 0, string stdout = "", string stderr = "", bool truncated = false, bool timedOut = false) =>
        JsonSerializer.Serialize(new { v = 1, helper = HelperAssets.Version, status, signal = (int?)null, stdout, stderr, truncated, timedOut });

    private static string[] Argv(string command)
    {
        var parts = command.Split(' ').Select(x => x.Trim('\'')).ToArray();
        using var doc = JsonDocument.Parse(Convert.FromBase64String(parts[1]));
        return doc.RootElement.GetProperty("argv").EnumerateArray().Select(x => x.GetString()!).ToArray();
    }

    private static readonly object AllSystemd = new { read = "allow", update = "allow", write = "allow" };
    private static readonly object AllDocker = new { read = "allow", update = "allow", write = "allow", delete = "allow" };

    // ---------------------------------------------------------------- verdicts

    [Fact]
    public async Task Each_kind_of_request_follows_its_own_setting_off_allow_or_review()
    {
        var (b, _) = await ArrangeAsync(Config(
            systemd: new { read = "allow", update = "review" },
            docker: new { read = "allow", update = "review", write = "allow" }));
        await using var _b = b;
        var read = await Verdict(b, "systemd_read", new { action = "list_units" });
        Assert.Equal(("listed", "listed"), (read.Verdict, read.UnderAllowAll));
        Assert.Equal("review", (await Verdict(b, "systemd_update", new { action = "restart", unit = "nginx.service" })).Verdict);
        // A review is a review even when the agent holds an allow-all grant.
        Assert.Equal("review", (await Verdict(b, "systemd_update", new { action = "restart", unit = "nginx.service" })).UnderAllowAll);
        Assert.Equal("blocked", (await Verdict(b, "systemd_write", new { action = "enable", unit = "nginx.service" })).Verdict);
        Assert.Equal("listed", (await Verdict(b, "docker_read", new { action = "list_containers" })).Verdict);
        Assert.Equal("review", (await Verdict(b, "docker_update", new { action = "stop", container = "web" })).Verdict);
        Assert.Equal("listed", (await Verdict(b, "docker_write", new { action = "pull", image = "nginx:1.27" })).Verdict);
        Assert.Equal("blocked", (await Verdict(b, "docker_delete", new { action = "remove_container", container = "web" })).Verdict);
    }

    [Fact]
    public async Task The_units_that_keep_the_host_reachable_are_refused_even_when_everything_is_allowed()
    {
        var (b, _) = await ArrangeAsync(Config(systemd: AllSystemd, allowEverything: true));
        await using var _b = b;
        foreach (var unit in new[] { "ssh.service", "sshd.service", "dbus.service", "systemd-logind.service" })
        {
            var v = await Verdict(b, "systemd_update", new { action = "stop", unit });
            Assert.Equal("blocked", v.Verdict);
            Assert.Equal("blocked", v.UnderAllowAll);
        }
        Assert.Equal("blocked", (await Verdict(b, "systemd_write", new { action = "mask", unit = "ssh.service" })).Verdict);
        // Reading them is fine.
        Assert.Equal("listed", (await Verdict(b, "systemd_read", new { action = "status", unit = "ssh.service" })).Verdict);
        Assert.Equal("listed", (await Verdict(b, "systemd_update", new { action = "restart", unit = "nginx.service" })).Verdict);
    }

    [Fact]
    public async Task Only_the_listed_containers_can_be_named_and_a_rename_cannot_leave_the_list()
    {
        var (b, _) = await ArrangeAsync(Config(docker: new { read = "allow", update = "allow", write = "allow", delete = "allow", onlyContainers = true, containers = new[] { "web", "cache" } }));
        await using var _b = b;
        Assert.Equal("listed", (await Verdict(b, "docker_update", new { action = "restart", container = "web" })).Verdict);
        Assert.Equal("blocked", (await Verdict(b, "docker_update", new { action = "restart", container = "db" })).Verdict);
        Assert.Equal("blocked", (await Verdict(b, "docker_read", new { action = "logs", container = "db" })).Verdict);
        Assert.Equal("blocked", (await Verdict(b, "docker_delete", new { action = "remove_container", container = "db" })).Verdict);
        // An id, or the start of one, is never "listed".
        Assert.Equal("blocked", (await Verdict(b, "docker_update", new { action = "stop", container = "0123456789ab" })).Verdict);
        Assert.Equal("blocked", (await Verdict(b, "docker_update", new { action = "stop", container = "WEB" })).Verdict);
        // A rename must start and end inside the list.
        Assert.Equal("listed", (await Verdict(b, "docker_write", new { action = "rename", container = "web", newName = "cache" })).Verdict);
        Assert.Equal("blocked", (await Verdict(b, "docker_write", new { action = "rename", container = "web", newName = "other" })).Verdict);
        Assert.Equal("blocked", (await Verdict(b, "docker_write", new { action = "rename", container = "other", newName = "web" })).Verdict);
        // Requests that do not name a container are not limited by the list; what comes back is.
        Assert.Equal("listed", (await Verdict(b, "docker_read", new { action = "list_containers" })).Verdict);
        Assert.Equal("listed", (await Verdict(b, "docker_write", new { action = "pull", image = "nginx:1.27" })).Verdict);
    }

    [Fact]
    public async Task Allow_everything_lifts_the_container_list_but_not_the_blocked_command_patterns()
    {
        var (b, _) = await ArrangeAsync(Config(docker: new { read = "allow", onlyContainers = true, containers = new[] { "web" } }, deny: [".*docker.* rm .*"], allowEverything: true));
        await using var _b = b;
        Assert.Equal("listed", (await Verdict(b, "docker_update", new { action = "restart", container = "db" })).Verdict);
        var removed = await Verdict(b, "docker_delete", new { action = "remove_container", container = "web" });
        Assert.Equal("blocked", removed.Verdict);
        Assert.Equal("matches a deny rule", removed.Reason);
    }

    [Fact]
    public async Task A_blocked_command_pattern_also_covers_what_a_typed_request_would_run()
    {
        var (b, _) = await ArrangeAsync(Config(systemd: AllSystemd, docker: AllDocker, deny: [@"/usr/bin/systemctl .*restart.*", @".*/docker pull .*"]));
        await using var _b = b;
        Assert.Equal("blocked", (await Verdict(b, "systemd_update", new { action = "restart", unit = "nginx.service" })).Verdict);
        Assert.Equal("listed", (await Verdict(b, "systemd_update", new { action = "start", unit = "nginx.service" })).Verdict);
        Assert.Equal("blocked", (await Verdict(b, "docker_write", new { action = "pull", image = "nginx" })).Verdict);
        Assert.Equal("listed", (await Verdict(b, "docker_read", new { action = "list_images" })).Verdict);
    }

    [Fact]
    public async Task Arguments_that_do_not_fit_the_action_or_could_become_an_option_are_refused_before_anything_is_judged()
    {
        var (b, runner) = await ArrangeAsync(Config(systemd: AllSystemd, docker: AllDocker));
        await using var _b = b;
        (string Operation, object Args)[] bad =
        [
            ("systemd_read", new { action = "list_units", unit = "nginx.service" }), ("systemd_read", new { action = "status" }), ("systemd_read", new { action = "status", unit = "-rf.service" }),
            ("systemd_read", new { action = "logs", unit = "nginx.service", lines = 501 }), ("systemd_read", new { action = "logs", unit = "nginx.service", lines = 0 }), ("systemd_read", new { action = "edit", unit = "nginx.service" }),
            ("systemd_update", new { action = "enable", unit = "nginx.service" }), ("systemd_update", new { action = "restart" }), ("systemd_write", new { action = "daemon_reload", unit = "nginx.service" }),
            ("systemd_write", new { action = "restart", unit = "nginx.service" }),
            ("docker_read", new { action = "inspect", container = "--format" }), ("docker_read", new { action = "list_containers", container = "web" }), ("docker_read", new { action = "exec", container = "web" }),
            ("docker_update", new { action = "kill", container = "web" }), ("docker_update", new { action = "stop", container = "web", image = "x" }), ("docker_update", new { action = "stop", container = "web;id" }),
            ("docker_write", new { action = "pull", image = "-x" }), ("docker_write", new { action = "pull", image = "nginx", container = "web" }), ("docker_write", new { action = "rename", container = "web" }),
            ("docker_write", new { action = "set_restart_policy", container = "web", restartPolicy = "sometimes" }), ("docker_delete", new { action = "remove_container", container = "web", image = "x" }),
            ("docker_delete", new { action = "prune" }),
        ];
        foreach (var (operation, args) in bad)
        {
            var r = await b.AdminCallAsync("admin.connections.check", new { id = "box", operation, arguments = args });
            Assert.False(r.Ok, operation + " " + JsonSerializer.Serialize(args));
        }
        Assert.Empty(runner.Commands);
    }

    // ---------------------------------------------------------------- execution

    [Fact]
    public async Task A_service_restart_sends_one_fixed_command_through_sudo_and_reports_the_result_once()
    {
        var (b, runner) = await ArrangeAsync(Config(systemd: AllSystemd));
        await using var _b = b;
        runner.Reply = _ => new SshCommandResult(0, Answer(), "", false);
        var r = await b.CallAsync("ssh_systemd_update", """{"connection":"box","action":"restart","unit":"nginx.service"}""");
        Assert.True(r.Ok, r.Error?.Code);
        var d = r.Result!.Value.GetProperty("data").GetProperty("result");
        Assert.True(d.GetProperty("ok").GetBoolean());
        Assert.Equal("restart", d.GetProperty("action").GetString());
        Assert.Equal(["/usr/bin/sudo", "-n", "--", "/usr/bin/systemctl", "--no-ask-password", "restart", "--", "nginx.service"], Argv(Assert.Single(runner.Commands)));
    }

    [Fact]
    public async Task A_command_that_fails_on_the_host_is_reported_with_its_message_and_not_as_an_error_of_the_broker()
    {
        var (b, runner) = await ArrangeAsync(Config(systemd: AllSystemd));
        await using var _b = b;
        runner.Reply = _ => new SshCommandResult(0, Answer(status: 1, stderr: "sudo: a password is required\u0007"), "", false);
        var d = (await b.CallAsync("ssh_systemd_update", """{"connection":"box","action":"stop","unit":"nginx.service"}""")).Result!.Value.GetProperty("data").GetProperty("result");
        Assert.False(d.GetProperty("ok").GetBoolean());
        Assert.Equal(1, d.GetProperty("exitStatus").GetInt32());
        Assert.Equal("sudo: a password is required", d.GetProperty("message").GetString());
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
        Assert.False(r.Error.Retryable);
        // A read that fails the same way is an ordinary failure, and may simply be asked again.
        var read = await b.CallAsync("ssh_docker_read", """{"connection":"box","action":"list_containers"}""");
        Assert.Equal(thrown, read.Error!.Code);
    }

    [Fact]
    public async Task A_helper_that_timed_out_or_answers_nonsense_after_a_change_was_sent_is_also_outcome_unknown()
    {
        var (b, runner) = await ArrangeAsync(Config(docker: AllDocker));
        await using var _b = b;
        const string call = """{"connection":"box","action":"stop","container":"web"}""";
        runner.Reply = _ => new SshCommandResult(0, Answer(timedOut: true), "", false);
        Assert.Equal(ErrorCodes.OutcomeUnknown, (await b.CallAsync("ssh_docker_update", call)).Error!.Code);
        runner.Reply = _ => new SshCommandResult(0, "not json", "", false);
        Assert.Equal(ErrorCodes.OutcomeUnknown, (await b.CallAsync("ssh_docker_update", call)).Error!.Code);
        // Nothing ran when the helper itself is missing, and that is said as it is.
        runner.Reply = _ => new SshCommandResult(127, "", "not found", false);
        Assert.Equal(ErrorCodes.PreconditionFailed, (await b.CallAsync("ssh_docker_update", call)).Error!.Code);
        // And nothing ran when the host was never reached.
        runner.Reply = _ => throw new ToolException(ErrorCodes.TrustFailure);
        Assert.Equal(ErrorCodes.TrustFailure, (await b.CallAsync("ssh_docker_update", call)).Error!.Code);
    }

    [Fact]
    public async Task The_container_list_is_filtered_to_the_allowed_containers_before_it_reaches_the_agent()
    {
        var (b, runner) = await ArrangeAsync(Config(docker: new { read = "allow", onlyContainers = true, containers = new[] { "web" } }));
        await using var _b = b;
        runner.Reply = _ => new SshCommandResult(0, Answer(stdout:
            "aaaa|web|nginx:1.27|running|Up 2 hours|0.0.0.0:80->80/tcp\nbbbb|db|postgres:16|running|Up 2 hours|5432/tcp\ncccc|web-2|nginx|exited|Exited (0)|\ndddd|other,web|x|running|Up|\n"), "", false);
        var d = (await b.CallAsync("ssh_docker_read", """{"connection":"box","action":"list_containers"}""")).Result!.Value.GetProperty("data").GetProperty("result");
        var names = d.GetProperty("containers").EnumerateArray().Select(c => c.GetProperty("names").GetString()).ToArray();
        Assert.Equal(["web", "other,web"], names);
        Assert.True(d.GetProperty("onlyAllowedContainers").GetBoolean());

        runner.Reply = _ => new SshCommandResult(0, Answer(stdout: "web|0.5%|10MiB / 1GiB|1%|1kB / 2kB|0B / 0B|3\ndb|9%|1GiB / 2GiB|50%|1kB / 2kB|0B / 0B|9\n"), "", false);
        var stats = (await b.CallAsync("ssh_docker_read", """{"connection":"box","action":"stats"}""")).Result!.Value.GetProperty("data").GetProperty("result");
        Assert.Equal(["web"], stats.GetProperty("containers").EnumerateArray().Select(c => c.GetProperty("name").GetString()).ToArray());
    }

    [Fact]
    public async Task Units_and_properties_are_parsed_and_only_the_asked_for_properties_come_back()
    {
        var (b, runner) = await ArrangeAsync(Config(systemd: AllSystemd));
        await using var _b = b;
        runner.Reply = _ => new SshCommandResult(0, Answer(stdout: "nginx.service loaded active running A high performance web server\n● failed.service loaded failed failed Broken thing\nnot a unit line\ncron.timer loaded active waiting x\n"), "", false);
        var units = (await b.CallAsync("ssh_systemd_read", """{"connection":"box","action":"list_units"}""")).Result!.Value.GetProperty("data").GetProperty("result").GetProperty("units").EnumerateArray().ToArray();
        Assert.Equal(["nginx.service", "failed.service"], units.Select(u => u.GetProperty("unit").GetString()).ToArray());
        Assert.Equal("A high performance web server", units[0].GetProperty("description").GetString());
        Assert.Equal("failed", units[1].GetProperty("active").GetString());

        runner.Reply = _ => new SshCommandResult(0, Answer(stdout: "Id=nginx.service\nActiveState=active\nEnvironment=SECRET=hunter2\nExecStart=/bin/sh -c x\nMainPID=42\n"), "", false);
        var props = (await b.CallAsync("ssh_systemd_read", """{"connection":"box","action":"status","unit":"nginx.service"}""")).Result!.Value.GetProperty("data").GetProperty("result").GetProperty("properties");
        Assert.Equal("42", props.GetProperty("MainPID").GetString());
        Assert.False(props.TryGetProperty("Environment", out _));
        Assert.False(props.TryGetProperty("ExecStart", out _));
    }

    [Fact]
    public async Task Log_text_keeps_its_line_breaks_but_loses_control_and_direction_characters()
    {
        var (b, runner) = await ArrangeAsync(Config(systemd: AllSystemd));
        await using var _b = b;
        runner.Reply = _ => new SshCommandResult(0, Answer(stdout: "line one\nline\u0007 two ‮evil\n"), "", false);
        var text = (await b.CallAsync("ssh_systemd_read", """{"connection":"box","action":"logs","unit":"nginx.service","lines":20}""")).Result!.Value.GetProperty("data").GetProperty("result").GetProperty("text").GetString()!;
        Assert.Equal("line one\nline two evil\n", text);
    }

    [Fact]
    public async Task A_review_setting_asks_a_person_and_a_changed_setting_stops_an_approved_request()
    {
        var (b, runner) = await ArrangeAsync(Config(docker: new { read = "allow", update = "review" }), allowAll: true);
        await using var _b = b;
        runner.Reply = _ => new SshCommandResult(0, Answer(), "", false);
        var pending = (await b.CallAsync("ssh_docker_update", """{"connection":"box","action":"restart","container":"web"}""")).Result!.Value.GetProperty("data");
        Assert.Equal("approval_required", pending.GetProperty("status").GetString());
        Assert.Contains("restart container web", pending.GetProperty("summary").GetString());
        Assert.Contains("as root through sudo", pending.GetProperty("summary").GetString());
        Assert.Empty(runner.Commands);
        var id = pending.GetProperty("requestId").GetString()!;
        Assert.True((await b.AdminCallAsync("admin.approvals.decide", new { id, approve = true, scope = "once" })).Ok);
        var done = (await b.CallAsync("approval_wait", $$"""{"requestId":"{{id}}","timeoutSeconds":5}""")).Result!.Value.GetProperty("data");
        Assert.Equal("done", done.GetProperty("status").GetString());
        Assert.Single(runner.Commands);
    }

    [Fact]
    public async Task Tools_follow_the_settings_and_the_agents_own_grants()
    {
        var (b, _) = await ArrangeAsync(Config(systemd: new { read = "allow" }, docker: new { read = "allow", delete = "review" }));
        await using var _b = b;
        await using var c = await b.AgentAsync();
        var names = (await c.SendAsync(IpcMethods.ToolsList, new { }, CancellationToken.None)).Result!.Value.GetProperty("tools").EnumerateArray().Select(t => t.GetProperty("name").GetString()).ToArray();
        Assert.Contains("ssh_systemd_read", names);
        Assert.Contains("ssh_docker_read", names);
        Assert.Contains("ssh_docker_delete", names);
        Assert.DoesNotContain("ssh_systemd_update", names);
        Assert.DoesNotContain("ssh_systemd_write", names);
        Assert.DoesNotContain("ssh_docker_update", names);
        Assert.DoesNotContain("ssh_docker_write", names);
        Assert.DoesNotContain("ssh_system_resources", names);
        Assert.Equal(ErrorCodes.InvalidArgument, (await b.CallAsync("ssh_systemd_update", """{"connection":"box","action":"restart","unit":"nginx.service"}""")).Error!.Code);
        // A field that grants or approves anything is not part of any of them.
        Assert.Equal(ErrorCodes.InvalidArgument, (await b.CallAsync("ssh_systemd_read", """{"connection":"box","action":"list_units","approved":true}""")).Error!.Code);
    }

    [Fact]
    public async Task The_permissions_tool_names_the_container_list_and_what_each_tool_does()
    {
        var (b, _) = await ArrangeAsync(Config(docker: new { read = "allow", update = "review", onlyContainers = true, containers = new[] { "web", "cache" } }));
        await using var _b = b;
        var d = (await b.CallAsync("ssh_permissions", "{}")).Result!.Value.GetProperty("data").GetProperty("connections").EnumerateArray().Single();
        Assert.Equal(["web", "cache"], d.GetProperty("limits").GetProperty("dockerContainers").EnumerateArray().Select(x => x.GetString()).ToArray());
        var ops = d.GetProperty("operations").EnumerateArray().ToDictionary(o => o.GetProperty("tool").GetString()!, o => o);
        Assert.Equal("runs_at_once", ops["ssh_docker_read"].GetProperty("effective").GetString());
        Assert.Equal("needs_approval", ops["ssh_docker_update"].GetProperty("effective").GetString());
        Assert.Equal("docker", ops["ssh_docker_update"].GetProperty("class").GetString());
        Assert.True(ops["ssh_docker_read"].GetProperty("readOnly").GetBoolean());
        Assert.False(ops["ssh_docker_update"].GetProperty("readOnly").GetBoolean());
    }
}

/// <summary>The sudoers text is generated from the same commands the broker sends, so the two cannot drift apart (ADR 046).</summary>
public class SshSudoersTests
{
    private const string Fingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    private static SshConnector.Config Cfg(SystemdAccess? systemd = null, DockerAccess? docker = null, bool everything = false) =>
        new("192.0.2.50", "brig", Fingerprint, Mode: "strict", AllowEverything: everything, Systemd: systemd, Docker: docker, AcknowledgeRisky: everything);

    /// <summary>What sudo does with one pattern: the text after the program is one string, "*" matches anything (spaces too), "?" one character, "[...]" a class, and a backslash makes the next character plain.</summary>
    private static bool Permits(string pattern, string command)
    {
        var rx = new System.Text.StringBuilder("\\A");
        for (var i = 0; i < pattern.Length; i++)
        {
            var ch = pattern[i];
            if (ch == '\\' && i + 1 < pattern.Length) { rx.Append(System.Text.RegularExpressions.Regex.Escape(pattern[++i].ToString())); continue; }
            if (ch == '*') rx.Append(".*");
            else if (ch == '?') rx.Append('.');
            else if (ch == '[') { var end = pattern.IndexOf(']', i); rx.Append(pattern[i..(end + 1)]); i = end; }
            else rx.Append(System.Text.RegularExpressions.Regex.Escape(ch.ToString()));
        }
        return System.Text.RegularExpressions.Regex.IsMatch(command, rx + "\\z", System.Text.RegularExpressions.RegexOptions.Singleline);
    }

    private static bool Allowed(IReadOnlyList<string> commands, IReadOnlyList<string> argvAfterSudo) => commands.Any(c => Permits(c, string.Join(" ", argvAfterSudo)));

    [Fact]
    public void Every_command_the_broker_sends_for_an_enabled_class_is_permitted_and_nothing_for_a_class_that_is_off()
    {
        const string Ctl = "/usr/bin/systemctl"; const string Sudo = "/usr/bin/sudo"; const string Docker = "/usr/bin/docker";
        var all = SshSudoers.Commands(Cfg(new SystemdAccess("allow", "allow", "allow"), new DockerAccess("allow", "allow", "allow", "allow")));
        var plans = new[]
        {
            SshArgv.SystemdChange(Sudo, Ctl, "restart", "nginx.service"), SshArgv.SystemdChange(Sudo, Ctl, "try-restart", "backup.timer"), SshArgv.SystemdChange(Sudo, Ctl, "enable", "x.socket"),
            SshArgv.SystemdChange(Sudo, Ctl, "daemon-reload", null),
            SshArgv.DockerList(Sudo, Docker), SshArgv.DockerStats(Sudo, Docker), SshArgv.DockerImages(Sudo, Docker), SshArgv.DockerInspect(Sudo, Docker, "web"), SshArgv.DockerLogs(Sudo, Docker, "web", 250),
            SshArgv.DockerUpdate(Sudo, Docker, "start", "web"), SshArgv.DockerUpdate(Sudo, Docker, "stop", "web"), SshArgv.DockerUpdate(Sudo, Docker, "restart", "web"), SshArgv.DockerUpdate(Sudo, Docker, "pause", "web"),
            SshArgv.DockerPull(Sudo, Docker, "nginx:1.27"), SshArgv.DockerRename(Sudo, Docker, "web", "web2"), SshArgv.DockerRestartPolicy(Sudo, Docker, "web", "unless-stopped"),
            SshArgv.DockerRemoveContainer(Sudo, Docker, "web"), SshArgv.DockerRemoveImage(Sudo, Docker, "nginx:1.27"),
        };
        foreach (var plan in plans) Assert.True(Allowed(all, plan.Display), string.Join(" ", plan.Display));

        // Read-only Docker: no change is permitted.
        var readOnly = SshSudoers.Commands(Cfg(docker: new DockerAccess(Read: "allow")));
        Assert.True(Allowed(readOnly, SshArgv.DockerList(Sudo, Docker).Display));
        Assert.False(Allowed(readOnly, SshArgv.DockerUpdate(Sudo, Docker, "stop", "web").Display));
        Assert.False(Allowed(readOnly, SshArgv.DockerRemoveContainer(Sudo, Docker, "web").Display));
        Assert.Empty(SshSudoers.Commands(Cfg()));
        Assert.Empty(SshSudoers.Commands(Cfg(systemd: new SystemdAccess(Read: "allow"))));
    }

    [Fact]
    public void Commands_that_the_broker_never_sends_are_not_permitted()
    {
        const string Docker = "/usr/bin/docker"; const string Ctl = "/usr/bin/systemctl";
        var all = SshSudoers.Commands(Cfg(new SystemdAccess("allow", "allow", "allow"), new DockerAccess("allow", "allow", "allow", "allow")));
        string[][] never =
        [
            [Docker, "run", "--privileged", "-v", "/:/host", "alpine"], [Docker, "rm", "-f", "web"], [Docker, "rm", "-v", "--", "web"], [Docker, "exec", "web", "sh"], [Docker, "rmi", "-f", "--", "x"],
            [Docker, "stop", "--time", "0", "--", "web"], [Docker, "cp", "web:/etc/passwd", "/tmp/x"], [Docker, "inspect", "--", "web"], [Docker, "logs", "--tail", "all", "--", "web"],
            [Ctl, "--no-ask-password", "edit", "--", "x.service"], [Ctl, "--no-ask-password", "restart", "--", "x.mount"], [Ctl, "poweroff"], [Ctl, "--no-ask-password", "restart", "--now", "--", "a.service"],
            ["/bin/sh", "-c", "id"], ["/usr/bin/systemctl", "--no-ask-password", "kill", "--", "x.service"],
        ];
        foreach (var argv in never) Assert.False(Allowed(all, argv), string.Join(" ", argv));
    }

    [Fact]
    public void A_container_list_narrows_the_lines_to_those_names_and_allow_everything_widens_them()
    {
        var scoped = SshSudoers.Commands(Cfg(docker: new DockerAccess("allow", "allow", "allow", "allow", true, ["web", "cache"])));
        Assert.Contains(scoped, l => l.EndsWith(" restart --time 10 -- web", StringComparison.Ordinal));
        Assert.Contains(scoped, l => l.EndsWith(" rename -- web cache", StringComparison.Ordinal));
        Assert.DoesNotContain(scoped, l => l.EndsWith(" rename -- web web2", StringComparison.Ordinal));
        Assert.DoesNotContain(scoped, l => l.EndsWith("-- web *", StringComparison.Ordinal) || l.EndsWith("-- * web", StringComparison.Ordinal));
        Assert.False(Allowed(scoped, ["/usr/bin/docker", "stop", "--time", "10", "--", "db"]));
        Assert.True(Allowed(scoped, ["/usr/bin/docker", "stop", "--time", "10", "--", "cache"]));

        var wide = SshSudoers.Commands(Cfg(docker: new DockerAccess("allow", OnlyContainers: true, Containers: ["web"]), everything: true));
        Assert.True(Allowed(wide, ["/usr/bin/docker", "stop", "--time", "10", "--", "db"]));
        Assert.True(Allowed(wide, ["/usr/bin/systemctl", "--no-ask-password", "restart", "--", "x.service"]));
    }

    [Fact]
    public void The_file_is_one_rule_for_the_account_with_no_password_and_says_when_there_is_nothing_to_install()
    {
        var text = SshSudoers.File(Cfg(systemd: new SystemdAccess(Update: "allow")));
        Assert.Contains("brig ALL=(root) NOPASSWD: \\\n", text);
        Assert.Contains("/usr/bin/systemctl --no-ask-password restart -- *.service", text);
        Assert.DoesNotContain("docker", text);
        Assert.DoesNotContain("ALL=(ALL)", text);
        Assert.Contains("nothing to install", SshSudoers.File(Cfg(systemd: new SystemdAccess(Read: "allow"))));
        // The only characters a command can contain are the ones that were validated; nothing here is a second rule.
        foreach (var line in text.Split('\n').Where(l => l.Length > 0 && !l.StartsWith('#') && !l.StartsWith("Defaults", StringComparison.Ordinal) && !l.StartsWith("brig ", StringComparison.Ordinal)))
            Assert.StartsWith("    /usr/bin/", line);
    }
}

/// <summary>The generated sudoers text is accepted by a real <c>visudo</c> (under WSL, when it is there). Nothing is installed.</summary>
public class SshSudoersVisudoTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Visudo_accepts_the_generated_file(bool everything)
    {
        var cfg = new SshConnector.Config("192.0.2.50", "brig", "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", Mode: "strict", AllowEverything: everything, AcknowledgeRisky: everything,
            Systemd: new SystemdAccess("allow", "allow", "allow"), Docker: new DockerAccess("allow", "allow", "allow", "allow", true, ["web", "cache", "my-app_1.v2"]));
        var text = SshSudoers.File(cfg);
        string output; int code;
        try
        {
            // A hosted Windows runner has a wsl.exe but no distribution: the call does not throw, it answers with an error, so ask first.
            var (upCode, up) = await SshFixture.WslAsync("-d", "Ubuntu", "--exec", "sh", "-c", "echo up");
            if (upCode != 0 || !up.Contains("up", StringComparison.Ordinal)) { Assert.Skip("WSL Ubuntu is not available"); return; }
            var file = "/tmp/piratebrig-sudoers-" + Guid.NewGuid().ToString("N");
            (code, output) = await SshFixture.WslAsync("-d", "Ubuntu", "--", "sh", "-c", $"command -v visudo >/dev/null || {{ echo NOVISUDO; exit 0; }}; echo {Convert.ToBase64String(Encoding.UTF8.GetBytes(text))} | base64 -d > {file}; visudo -cf {file} && echo ACCEPTED || echo REFUSED; rm -f {file}");
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or IOException) { Assert.Skip("WSL is not available"); return; }
        if (output.Contains("NOVISUDO", StringComparison.Ordinal)) { Assert.Skip("visudo is not installed in the WSL distribution"); return; }
        Assert.True(code == 0, output + "\n" + text);
        Assert.Contains("parsed OK", output);
    }
}
