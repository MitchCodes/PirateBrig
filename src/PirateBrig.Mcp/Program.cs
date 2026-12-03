using System.Text.Json;
using PirateBrig.Core;
using PirateBrig.McpBridge;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using ModelContextProtocol.Protocol;

// Thin stdio MCP adapter. It maps MCP tool calls to typed broker requests over the agent pipe and nothing else.
// It holds no infrastructure credentials, makes no authorization decisions and has no administrative methods.
// Configuration comes from adapter.json beside the executable. The one argument it reads is --agent <name>: the
// agent's enrolled name, which is not secret. Its token is read from agents/<name>.token beside the executable, which
// the administrator creates when enrolling the agent. Without a valid token the broker refuses every request.
// Environment variables are not read, and the token is never taken from a command line.

string? agentName = null;
for (var i = 0; i < args.Length; i++)
{
    if (args[i] == "--agent" && i + 1 < args.Length) agentName = args[++i];
    else { Console.Error.WriteLine("piratebrig-mcp: usage: piratebrig-mcp --agent <name>"); return 4; }
}
if (agentName is not { Length: > 0 and <= 64 } || !agentName.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.') || agentName[0] == '.')
{
    Console.Error.WriteLine("piratebrig-mcp: --agent <name> is required. Enrol an agent in the portal first (AI clients).");
    return 4;
}
string agentToken;
try
{
    agentToken = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "agents", agentName + ".token")).Trim();
}
catch (Exception e) when (e is IOException or UnauthorizedAccessException)
{
    Console.Error.WriteLine("piratebrig-mcp: no token for agent '" + agentName + "'. Enrol it in the portal first.");
    return 4;
}

LocalSettings local;
try
{
    local = LocalSettings.Load(Path.Combine(AppContext.BaseDirectory, "adapter.json"), IpcNames.DefaultAgentPipe);
}
catch (LocalSettingsException e)
{
    // stderr only: stdout belongs to the protocol.
    Console.Error.WriteLine("piratebrig-mcp: " + e.Message);
    return 4;
}
var settings = new AdapterSettings(local.PipeName, local.ExpectedBrokerSid, local.ConnectTimeoutSeconds);
var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { Args = [], DisableDefaults = true });

// stdout carries protocol frames only. Logs go to stderr, at warning level, and never include arguments or results.
builder.Logging.ClearProviders();
builder.Logging.AddConsole(o => o.LogToStandardErrorThreshold = LogLevel.Trace);
builder.Logging.SetMinimumLevel(LogLevel.Warning);

var bridge = new BrokerBridge(settings, agentToken);
builder.Services.AddSingleton(bridge);
builder.Services
    .AddMcpServer(o =>
    {
        o.ServerInfo = new Implementation { Name = ServerDescription.Name, Version = ServerDescription.Version };
        o.ServerInstructions = ServerDescription.Instructions;
        o.Handlers.ListToolsHandler = async (_, ct) => await bridge.ListToolsAsync(ct);
        o.Handlers.CallToolHandler = async (ctx, ct) => await bridge.CallToolAsync(ctx.Params?.Name, ctx.Params?.Arguments, ct);
    })
    .WithStdioServerTransport();

await builder.Build().RunAsync();
return 0;
