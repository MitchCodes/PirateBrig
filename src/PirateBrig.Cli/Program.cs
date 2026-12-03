using System.Text.Json;
using PirateBrig.Cli;
using PirateBrig.Core;

// Administrative client for the broker's admin pipe. Run it under the separate human administrator identity.
// Pipe name and the expected broker identity come from admin.json beside the executable.

LocalSettings settings;
try
{
    settings = LocalSettings.Load(Path.Combine(AppContext.BaseDirectory, "admin.json"), IpcNames.DefaultAdminPipe);
}
catch (LocalSettingsException e)
{
    Console.Error.WriteLine("error: " + e.Message);
    return 4;
}
var pipe = settings.PipeName;
var expectedSid = settings.ExpectedBrokerSid;
if (args.Length == 0 || args[0] is "help" or "--help" or "-h")
{
    Console.WriteLine(AdminCli.Usage);
    return 0;
}

using var cts = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };
try
{
    await using var transport = await PipeAdminTransport.ConnectAsync(pipe, expectedSid, cts.Token);
    return await new AdminCli(transport, Console.Out, new ConsoleSecretPrompt()).RunAsync(args, cts.Token);
}
catch (BrokerIdentityException)
{
    Console.Error.WriteLine("error: the admin pipe is not owned by the expected broker identity; nothing was sent");
    return 3;
}
catch (Exception e) when (e is TimeoutException or IOException or UnauthorizedAccessException)
{
    Console.Error.WriteLine("error: cannot reach the broker admin channel (" + e.GetType().Name + "). Is the broker running, and is this identity an administrator of it?");
    return 3;
}

internal sealed class PipeAdminTransport(BrokerClient client) : IAdminTransport, IAsyncDisposable
{
    public static async Task<PipeAdminTransport> ConnectAsync(string pipe, string? expectedSid, CancellationToken ct) =>
        new(await BrokerClient.ConnectAsync(pipe, expectedSid, TimeSpan.FromSeconds(5), ct));

    public Task<IpcResponse> SendAsync(string method, JsonElement parameters, CancellationToken ct) => client.SendAsync(method, parameters, ct);

    public string? Session { get => client.Session; set => client.Session = value; }

    public ValueTask DisposeAsync() => client.DisposeAsync();
}
