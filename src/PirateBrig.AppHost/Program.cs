using Aspire.Hosting;
using Microsoft.Extensions.Configuration;
using PirateBrig.AppHost;

// Development orchestration for PirateBrig with .NET Aspire (ADR 037). It starts the programs that scripts/publish.ps1 published into
// one folder outside the checkout, so their logs, state and health show in the Aspire dashboard.
//
// What this does not do, on purpose:
//  - It does not configure anything. The broker and the portal read one JSON file beside their program and ignore environment variables
//    and arguments (AGENTS.md), so the AppHost cannot hand them settings. First-run setup, the administrator password and enrolling
//    agents are done in the portal, by the owner.
//  - It is not an installation. A server installation is deploy/ (docs/DEPLOYMENT.md), run by the owner.
//
// Settings for this program (appsettings.json, user secrets or a PirateBrig__Root style environment variable; none of them reach the other programs):
//   PirateBrig:Root          the published folder. Default: %LOCALAPPDATA%\PirateBrig\dev. Must be outside the repository.
//   PirateBrig:OpenBrowser   let the portal open a browser tab itself. Default: false (the dashboard links to it).
//   PirateBrig:Publish       when nothing is published yet, run scripts/publish.ps1 first, as a step in the dashboard. Default: true.
//                            It builds the front end and publishes the programs into the folder; it starts nothing. Needs Node.js 22 or later.
var builder = DistributedApplication.CreateBuilder(args);

DevLayout layout;
try
{
    layout = DevLayout.Resolve(
        builder.Configuration["PirateBrig:Root"],
        DevLayout.FindRepository(AppContext.BaseDirectory),
        builder.Configuration.GetValue("PirateBrig:OpenBrowser", false),
        builder.Configuration.GetValue("PirateBrig:Publish", true));
}
catch (DevLayoutException e)
{
    Console.Error.WriteLine("piratebrig-apphost: " + e.Message);
    return 4;
}

// The portal listens on its own loopback port and starts and stops the broker itself ("Set up and start"), so it is the one resource that
// starts with the AppHost. The address is fixed by portal.json, so the endpoint is only described to the dashboard, not proxied.
var portal = builder.AddExecutable("portal", layout.PortalExe, Path.GetDirectoryName(layout.PortalExe)!, layout.OpenBrowser ? [] : ["--no-browser"])
    .WithHttpEndpoint(port: layout.PortalPort, targetPort: layout.PortalPort, name: "http", isProxied: false)
    .WithHttpHealthCheck("/api/auth/state")
    .WithUrlForEndpoint("http", u => u.DisplayText = "Portal");

// For a server-like session: run the broker or the HTTPS gateway under the dashboard instead of from the portal. They appear only when they
// are configured and published, and they wait for a click. Do not start the broker here and from the portal too: a second broker is refused.
if (layout.BrokerExe is { } broker && File.Exists(Path.Combine(Path.GetDirectoryName(broker)!, "broker.json")))
    builder.AddExecutable("broker", broker, Path.GetDirectoryName(broker)!).WithExplicitStart();
if (layout.GatewayExe is { } gateway && File.Exists(Path.Combine(Path.GetDirectoryName(gateway)!, "gateway.json")))
    builder.AddExecutable("gateway", gateway, Path.GetDirectoryName(gateway)!).WithExplicitStart();

// First run: nothing is published, so publish first and start the portal when that has finished. A failed publish leaves the portal
// unstarted and its output in the dashboard.
if (layout.PublishScript is { } script)
{
    var publish = builder.AddExecutable("publish", OperatingSystem.IsWindows() ? "powershell" : "pwsh", Path.GetDirectoryName(script)!,
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script, "-Root", layout.Root);
    portal.WaitForCompletion(publish);
}
builder.Build().Run();
return 0;
