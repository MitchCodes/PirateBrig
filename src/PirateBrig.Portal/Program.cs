using System.Diagnostics;
using PirateBrig.Portal;

// Setup and configuration portal for the PirateBrig broker. Everything except first-run setup needs the administrator
// password (ADR 025). It listens on loopback and nowhere else; to reach it on a server, forward the port over SSH.
// portal.json; an install made before the rename (ADR 032) may still have setup.json.
var settingsFile = Path.Combine(AppContext.BaseDirectory, "portal.json");
if (!File.Exists(settingsFile) && File.Exists(Path.Combine(AppContext.BaseDirectory, "setup.json"))) settingsFile = Path.Combine(AppContext.BaseDirectory, "setup.json");
var options = SetupOptions.Load(settingsFile);
var app = SetupApp.Build(options, new CommandRunner());
app.Lifetime.ApplicationStarted.Register(() =>
{
    var url = $"http://127.0.0.1:{options.BrowserPort(options.Port)}/";
    Console.WriteLine($"PirateBrig portal is running at {url}  (install folder: {options.Root}, {options.ModeName} mode)");
    if (options.ContainerMode)
    {
        Console.WriteLine($"Container mode: listening on {options.Container!.Listen}:{options.Port}. Publish the port to this host's loopback only (127.0.0.1:{options.BrowserPort(options.Port)}:{options.Port}); from another machine use an SSH tunnel.");
        return;
    }
    if (options.ServerMode)
    {
        Console.WriteLine($"It accepts connections from this machine only. From your PC: ssh -L {options.Port}:127.0.0.1:{options.Port} <admin>@<this-server>  then open {url}");
        return;
    }
    if (!args.Contains("--no-browser"))
    {
        try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException) { }
    }
});
await app.RunAsync();
