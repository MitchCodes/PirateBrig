using System.Text.Json;
using PirateBrig.Gateway;

// HTTPS entry point for AI clients that cannot use SSH (ADR 028). It runs under its own account, forwards each
// caller's bearer token to the broker over a local endpoint only this account may open, and holds no credentials.
GatewaySettings settings;
try
{
    settings = GatewaySettings.Load(Path.Combine(AppContext.BaseDirectory, "gateway.json"));
}
catch (Exception e) when (e is IOException or JsonException or UnauthorizedAccessException)
{
    Console.Error.WriteLine("piratebrig-gateway: gateway.json is missing or not valid (" + e.GetType().Name + ")");
    return 4;
}

try
{
    var app = GatewayApp.Build(settings);
    await app.RunAsync();
    return 0;
}
catch (InvalidOperationException e) when (e.Message.StartsWith("Gateway configuration is invalid", StringComparison.Ordinal))
{
    // Fail closed. The message lists setting names only.
    Console.Error.WriteLine("piratebrig-gateway: " + e.Message);
    return 4;
}
