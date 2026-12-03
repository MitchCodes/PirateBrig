using PirateBrig.Broker;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

// One offline subcommand, for an installation made before the rename. It takes folder paths only and never starts the broker.
if (args.Length > 0 && args[0] == "migrate-from-homelab") return PirateBrig.Broker.Migration.HomelabMigrationCommand.Run(args[1..], Console.Out);

// The broker reads one JSON file from its own installation directory (administrator-owned in a real install).
// Environment variables and command-line arguments are deliberately not configuration sources: neither may carry secrets or policy.
var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { Args = [], DisableDefaults = true });
builder.Configuration.AddJsonFile(Path.Combine(AppContext.BaseDirectory, "broker.json"), optional: false, reloadOnChange: false);
builder.Logging.ClearProviders();
builder.Logging.AddJsonConsole(o => { o.UseUtcTimestamp = true; o.IncludeScopes = false; });
builder.Logging.SetMinimumLevel(LogLevel.Information);
builder.Services.AddWindowsService(o => o.ServiceName = "PirateBrigBroker");
builder.Services.AddHostedService<BrokerService>();

await builder.Build().RunAsync();
return 0;

internal sealed class BrokerService(IConfiguration configuration, ILoggerFactory logs, IHostApplicationLifetime lifetime) : IHostedService
{
    private BrokerRuntime? _runtime;

    public Task StartAsync(CancellationToken cancellationToken)
    {
        var options = configuration.GetSection("Broker").Get<BrokerOptions>() ?? new BrokerOptions();
        try
        {
            _runtime = new BrokerRuntime(options, logs: logs, startupFilePath: Path.Combine(AppContext.BaseDirectory, "broker.json"));
            PirateBrig.Broker.Maintenance.MaintenanceModule.Attach(_runtime);
            if (_runtime.Extensions.TryGetValue(typeof(PirateBrig.Broker.Automation.ScheduleModule), out var scheduler)) ((PirateBrig.Broker.Automation.ScheduleModule)scheduler).Start();
            _runtime.Start();
            logs.CreateLogger("PirateBrig.Broker").LogInformation("broker started; singleAccountMode={SingleAccount}", options.SingleAccountMode);
        }
        catch (Exception e)
        {
            // Fail closed: an invalid configuration or unusable store never yields a partially working broker.
            logs.CreateLogger("PirateBrig.Broker").LogCritical("broker failed to start: {Type}", e.GetType().Name);
            lifetime.StopApplication();
            throw;
        }
        return Task.CompletedTask;
    }

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        if (_runtime is not null) await _runtime.DisposeAsync();
    }
}
