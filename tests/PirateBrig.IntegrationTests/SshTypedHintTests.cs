using System.Text.Json;
using PirateBrig.Broker.Connections;
using PirateBrig.Tests;

namespace PirateBrig.IntegrationTests;

/// <summary>
/// An agent that sends a command a typed tool covers is pointed at the tool, only when it is offered the tool. The hint grants and approves nothing:
/// the command still waits for a person, and a command that is not recognised, or a tool the agent cannot reach, gets no hint.
/// </summary>
public class SshTypedHintTests
{
    private const string Fingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private const string Agent = TestBroker.AgentPrincipal;

    private static Dictionary<string, object?> Config(object? docker, object? systemd = null) => new()
    {
        ["address"] = "192.0.2.50", ["port"] = 22, ["username"] = "brig", ["fingerprint"] = Fingerprint, ["authentication"] = "password", ["mode"] = "standard",
        ["systemd"] = systemd, ["docker"] = docker, ["kubernetes"] = null, ["deny"] = Array.Empty<string>(), ["allowEverything"] = false, ["acknowledgeRisky"] = false,
        ["viaShell"] = systemd is null ? new[] { "docker" } : new[] { "systemd", "docker" },
    };

    private static async Task<TestBroker> ArrangeAsync(object config, string operation = "*")
    {
        var b = new TestBroker(sshCommands: new RecordingRunner());
        b.Runtime.Security.AddPrincipal(Agent, TestBroker.CurrentSid);
        Assert.True((await b.AdminCallAsync("admin.connections.create", new { id = "box", type = "ssh", name = "Box", config, secretBase64 = Convert.ToBase64String("synthetic-password"u8.ToArray()) })).Ok);
        Assert.True((await b.AdminCallAsync("admin.connections.set_enabled", new { id = "box", enabled = true })).Ok);
        Assert.True((await b.AdminCallAsync("admin.grants.add", new { principalId = Agent, connectionId = "box", operation, mode = "allow", allowAll = false })).Ok);
        return b;
    }

    private static async Task<JsonElement> ExecAsync(TestBroker b, params string[] argv) =>
        (await b.CallAsync("ssh_exec", JsonSerializer.Serialize(new { connection = "box", argv }))).Result!.Value.GetProperty("data");

    [Fact]
    public async Task A_command_a_typed_tool_covers_waits_for_a_person_and_names_the_tool_that_is_offered()
    {
        await using var b = await ArrangeAsync(Config(new { read = "allow" }));
        var r = await ExecAsync(b, "docker", "ps", "--format", "table {{.Names}} {{.Image}} {{.Status}} {{.Ports}}");
        Assert.Equal("approval_required", r.GetProperty("status").GetString());
        var hint = r.GetProperty("hint").GetString()!;
        Assert.Contains("ssh_docker_read", hint);
        Assert.Contains("list_containers", hint);
        Assert.Contains("runs at once", hint);
        // The hint changes nothing: the command is still a pending request for a person.
        Assert.False(string.IsNullOrEmpty(r.GetProperty("requestId").GetString()));
    }

    [Fact]
    public async Task A_command_nothing_covers_and_a_tool_the_owner_did_not_switch_on_get_no_hint()
    {
        await using var b = await ArrangeAsync(Config(new { read = "allow" }));
        // No typed tool does this.
        Assert.False((await ExecAsync(b, "echo", "hello")).TryGetProperty("hint", out _));
        // A tool exists for it, but this connection does not offer it: no systemd class, so no pointer to a tool the agent cannot use.
        Assert.False((await ExecAsync(b, "systemctl", "status", "nginx")).TryGetProperty("hint", out _));
    }

    [Fact]
    public async Task An_agent_that_holds_no_permission_for_the_typed_tool_is_not_told_about_it()
    {
        await using var b = await ArrangeAsync(Config(new { read = "allow" }), operation: "exec");
        var r = await ExecAsync(b, "docker", "ps");
        Assert.Equal("approval_required", r.GetProperty("status").GetString());
        Assert.False(r.TryGetProperty("hint", out _));
    }

    [Fact]
    public async Task A_review_setting_is_described_as_possibly_asking_and_the_rules_tool_lists_the_typed_tools()
    {
        await using var b = await ArrangeAsync(Config(new { read = "review" }));
        var hint = (await ExecAsync(b, "docker", "ps")).GetProperty("hint").GetString()!;
        Assert.Contains("ssh_docker_read", hint);
        Assert.Contains("ask for approval", hint);

        var rules = (await b.CallAsync("ssh_rules", "{}")).Result!.Value.GetProperty("data");
        var box = rules.GetProperty("connections").EnumerateArray().Single();
        Assert.Contains("ssh_docker_read", box.GetProperty("typedTools").EnumerateArray().Select(t => t.GetString()));
        Assert.Contains("typedTools", rules.GetProperty("howRulesWork").GetString());
    }

    [Fact]
    public async Task The_read_tools_use_the_words_an_agent_searches_for_so_a_keyword_search_finds_them()
    {
        // A client that hides tools behind a keyword search (Hermes does) only finds a tool by words in its name and description:
        // a question about "deployments" or "what is running" must reach the Kubernetes and Docker tools.
        await using var b = await ArrangeAsync(Config(new { read = "allow" }));
        await using var c = await b.AgentAsync();
        var tools = (await c.SendAsync(PirateBrig.Core.IpcMethods.ToolsList, new { }, CancellationToken.None)).Result!.Value.GetProperty("tools").EnumerateArray()
            .ToDictionary(t => t.GetProperty("name").GetString()!, t => t.GetProperty("description").GetString()!);
        Assert.Contains("docker_read", string.Join(' ', tools.Keys));
        Assert.Contains("running", tools["ssh_docker_read"]);
        Assert.Contains("docker ps", tools["ssh_docker_read"]);
        Assert.Contains("deployments", SshConnectorDescription("kubernetes_read"));
        Assert.Contains("running", SshConnectorDescription("kubernetes_read"));
    }

    private static string SshConnectorDescription(string operation) =>
        new SshConnector(null!).Operations.First(o => o.Name == operation).Description;

    [Fact]
    public async Task The_connection_list_says_what_to_do_when_a_tool_it_names_is_missing_from_the_clients_own_list()
    {
        await using var b = await ArrangeAsync(Config(new { read = "allow" }));
        var data = (await b.CallAsync("connections_list", "{}")).Result!.Value.GetProperty("data");
        var note = data.GetProperty("ifAToolIsMissing").GetString()!;
        Assert.Contains("reload or restart", note);
        Assert.Contains("ssh_exec", note);
        // The tools it names are the ones the broker offers.
        Assert.Contains("ssh_docker_read", data.GetProperty("connections").EnumerateArray().Single().GetProperty("operations").EnumerateArray().Select(o => o.GetProperty("tool").GetString()));
    }

    [Theory]
    [InlineData("""{"argv":["docker","ps","-a"]}""", "docker_read", "list_containers")]
    [InlineData("""{"argv":["sudo","-n","/usr/bin/docker","container","ls"]}""", "docker_read", "list_containers")]
    [InlineData("""{"argv":["docker","restart","web"]}""", "docker_update", "restart")]
    [InlineData("""{"argv":["systemctl","restart","nginx"]}""", "systemd_update", "restart")]
    [InlineData("""{"argv":["journalctl","-u","nginx"]}""", "systemd_read", "logs")]
    [InlineData("""{"argv":["kubectl","rollout","status","deployment/web"]}""", "kubernetes_read", "rollout_status")]
    [InlineData("""{"argv":["kubectl","get","deployments","-A"]}""", "kubernetes_read", "get")]
    [InlineData("""{"argv":["df","-h"]}""", "system_resources", null)]
    [InlineData("""{"argv":["cat","/etc/hostname"]}""", "fs_read", "read")]
    [InlineData("""{"shell":"docker ps -a | grep web"}""", "docker_read", "list_containers")]
    public void Commands_are_matched_to_the_typed_operation_that_does_the_same_job(string args, string operation, string? action)
    {
        using var doc = JsonDocument.Parse(args);
        var hit = SshTypedHints.For(doc.RootElement);
        Assert.NotNull(hit);
        Assert.Equal(operation, hit!.Value.Operation);
        Assert.Equal(action, hit.Value.Action);
    }

    [Theory]
    [InlineData("""{"argv":["echo","hello"]}""")]
    [InlineData("""{"argv":["docker","compose","up"]}""")]
    [InlineData("""{"argv":["sudo"]}""")]
    [InlineData("""{"argv":[]}""")]
    [InlineData("""{}""")]
    public void Commands_no_typed_operation_covers_get_no_match(string args)
    {
        using var doc = JsonDocument.Parse(args);
        Assert.Null(SshTypedHints.For(doc.RootElement));
    }
}
