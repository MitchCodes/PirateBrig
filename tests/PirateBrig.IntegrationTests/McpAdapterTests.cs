using System.Text.Json;
using PirateBrig.Core;
using PirateBrig.Tests;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;

namespace PirateBrig.IntegrationTests;

/// <summary>
/// Drives the real adapter executable over stdio with the SDK client, against a real broker on real pipes.
/// This proves the wiring with a protocol-conformant client; it is not a test against Claude Code or Codex themselves.
/// </summary>
public sealed class McpAdapterTests : IAsyncLifetime
{
    private TestBroker _broker = null!;
    private string _adapterDir = null!;
    private McpClient _client = null!;
    private readonly List<string> _stderr = [];

    public async ValueTask InitializeAsync()
    {
        _broker = new TestBroker().Seed(grantLogs: true);

        var baseDir = AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar);
        var configuration = new DirectoryInfo(baseDir).Parent!.Name;
        var root = Path.GetFullPath(Path.Combine(baseDir, "..", "..", "..", "..", ".."));
        var built = Path.Combine(root, "src", "PirateBrig.Mcp", "bin", configuration, "net10.0");
        Assert.True(File.Exists(Path.Combine(built, "piratebrig-mcp.dll")), "adapter is not built");

        // The adapter reads adapter.json beside its executable, so each test run gets its own copy.
        _adapterDir = Path.Combine(_broker.DataDirectory, "adapter");
        Directory.CreateDirectory(_adapterDir);
        foreach (var file in Directory.GetFiles(built)) File.Copy(file, Path.Combine(_adapterDir, Path.GetFileName(file)));
        await File.WriteAllTextAsync(Path.Combine(_adapterDir, "adapter.json"), JsonSerializer.Serialize(new { pipeName = _broker.Options.AgentPipeName }));
        // Enrolment writes the agent's token beside the adapter; the adapter is started with the agent's name only.
        Directory.CreateDirectory(Path.Combine(_adapterDir, "agents"));
        await File.WriteAllTextAsync(Path.Combine(_adapterDir, "agents", "agent-test.token"), _broker.AgentToken);

        var transport = new StdioClientTransport(new StdioClientTransportOptions
        {
            Name = "piratebrig",
            Command = "dotnet",
            Arguments = [Path.Combine(_adapterDir, "piratebrig-mcp.dll"), "--agent", "agent-test"],
            StandardErrorLines = l => { lock (_stderr) _stderr.Add(l); },
        });
        _client = await McpClient.CreateAsync(transport);
    }

    public async ValueTask DisposeAsync()
    {
        await _client.DisposeAsync();
        await _broker.DisposeAsync();
    }

    private static string Text(CallToolResult r) => string.Join("|", r.Content.OfType<TextContentBlock>().Select(t => t.Text));

    [Fact]
    public async Task Discovery_publishes_closed_schemas_and_no_write_capable_tool_in_the_mvp()
    {
        _broker.Runtime.EnabledPhase = 2;
        var tools = await _client.ListToolsAsync();
        Assert.Equal(12, tools.Count);
        foreach (var t in tools)
        {
            Assert.True(t.ProtocolTool.InputSchema.TryGetProperty("additionalProperties", out var ap) && ap.ValueKind == JsonValueKind.False, t.Name);
            Assert.True(t.ProtocolTool.Annotations?.ReadOnlyHint);
        }
    }

    [Fact]
    public async Task A_read_returns_structured_content_through_the_adapter()
    {
        var r = await _client.CallToolAsync("inventory_list", new Dictionary<string, object?> { ["limit"] = 5 });
        Assert.NotEqual(true, r.IsError);
        var data = JsonSerializer.SerializeToElement(r.StructuredContent).GetProperty("data");
        Assert.Equal(TestBroker.Linux, data.GetProperty("resources")[0].GetProperty("id").GetString());
    }

    [Fact]
    public async Task An_undeclared_argument_is_rejected_by_the_broker_even_though_the_sdk_would_accept_it()
    {
        var r = await _client.CallToolAsync("resource_get", new Dictionary<string, object?> { ["resourceId"] = TestBroker.Linux, ["approved"] = true });
        Assert.True(r.IsError);
        Assert.StartsWith(ErrorCodes.InvalidArgument, Text(r));
    }

    [Fact]
    public async Task Errors_carry_a_code_and_fixed_message_only()
    {
        var r = await _client.CallToolAsync("resource_get", new Dictionary<string, object?> { ["resourceId"] = TestBroker.Hidden });
        Assert.True(r.IsError);
        Assert.Equal("not_found: The requested item was not found.", Text(r));
        var unknown = await _client.CallToolAsync("credential_get", new Dictionary<string, object?> { ["reference"] = "cred-admin" });
        Assert.True(unknown.IsError);
    }

    [Fact]
    public async Task Stdout_stays_protocol_only_and_stderr_carries_no_arguments_or_results()
    {
        const string marker = "arg-marker-5d2c9a";
        await _client.CallToolAsync("resource_get", new Dictionary<string, object?> { ["resourceId"] = marker });
        await _client.CallToolAsync("logs_get", new Dictionary<string, object?> { ["resourceId"] = TestBroker.Linux, ["source"] = "system", ["since"] = "2026-11-25T00:00:00Z" });
        // The session is still usable, so no non-protocol output corrupted stdout.
        Assert.NotEqual(true, (await _client.CallToolAsync("inventory_list", new Dictionary<string, object?>())).IsError);
        lock (_stderr)
        {
            Assert.DoesNotContain(_stderr, l => l.Contains(marker));
            Assert.DoesNotContain(_stderr, l => l.Contains("Started Daily apt"));
        }
    }

    [Fact]
    public async Task The_adapter_recovers_after_a_broker_restart_and_reports_unavailability_without_detail()
    {
        Assert.NotEqual(true, (await _client.CallToolAsync("inventory_list", new Dictionary<string, object?>())).IsError);
        await _broker.RestartAsync();
        Assert.NotEqual(true, (await _client.CallToolAsync("inventory_list", new Dictionary<string, object?>())).IsError);

        await _broker.Runtime.DisposeAsync();
        var down = await _client.CallToolAsync("inventory_list", new Dictionary<string, object?>());
        Assert.True(down.IsError);
        Assert.StartsWith(ErrorCodes.TargetUnavailable, Text(down));
    }

    [Fact]
    public void The_adapter_directory_holds_no_infrastructure_secret_or_inventory()
    {
        var config = File.ReadAllText(Path.Combine(_adapterDir, "adapter.json"));
        Assert.DoesNotContain("192.0.2", config);
        Assert.DoesNotContain("credential", config, StringComparison.OrdinalIgnoreCase);
        Assert.False(File.Exists(Path.Combine(_adapterDir, "state.db")));
    }
}
