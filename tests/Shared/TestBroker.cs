using System.Collections.Concurrent;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Nodes;
using PirateBrig.Broker;
using PirateBrig.Broker.Persistence;
using PirateBrig.Broker.Secrets;
using PirateBrig.Core;
using Microsoft.Extensions.Logging;

namespace PirateBrig.Tests;

/// <summary>Manually advanced clock. Timers still use real time so short provider delays behave normally.</summary>
public sealed class ManualClock(DateTimeOffset start) : TimeProvider
{
    private long _ticks = start.UtcTicks;
    public override DateTimeOffset GetUtcNow() => new(Interlocked.Read(ref _ticks), TimeSpan.Zero);
    public void Advance(TimeSpan by) => Interlocked.Add(ref _ticks, by.Ticks);
    public void Set(DateTimeOffset to) => Interlocked.Exchange(ref _ticks, to.UtcTicks);
}

/// <summary>Captures every broker log line so tests can assert that nothing sensitive reached a diagnostic sink.</summary>
public sealed class CapturingLoggerFactory : ILoggerFactory
{
    public ConcurrentQueue<string> Lines { get; } = new();
    public void AddProvider(ILoggerProvider provider) { }
    public ILogger CreateLogger(string categoryName) => new Capture(this, categoryName);
    public void Dispose() { }

    private sealed class Capture(CapturingLoggerFactory owner, string category) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            owner.Lines.Enqueue($"{logLevel} {category} {formatter(state, exception)} {exception}");
    }
}

/// <summary>
/// A real broker over real named pipes and a temporary SQLite database, using only the synthetic fixture provider.
/// It runs as the current user on both channels, which is the insecure development mode by definition; tests that
/// need a different identity use ACLs naming other well-known SIDs.
/// </summary>
public sealed class TestBroker : IAsyncDisposable
{
    public const string Linux = "lab-linux-01";
    public const string Hidden = "lab-hidden-02";
    public const string AgentPrincipal = "agent-test";

    public static string CurrentSid { get; } = WindowsIdentity.GetCurrent().User!.Value;
    public const string SystemSid = "S-1-5-18";

    /// <summary>Synthetic administrator password. Low iteration count keeps tests fast; production uses AdminAuth.ProductionIterations.</summary>
    public const string AdminPassword = "synthetic-test-passphrase-01";
    public string StartupFilePath => Path.Combine(DataDirectory, "broker.json");
    private bool _setPassword = true;
    private readonly PirateBrig.Broker.Connections.ISshCommandRunner? _sshCommands;
    private string? _session;

    public string DataDirectory { get; }
    public BrokerOptions Options { get; }
    public BrokerRuntime Runtime { get; private set; }
    public ManualClock Clock { get; }
    public CapturingLoggerFactory Logs { get; } = new();
    private readonly bool _ownsDirectory;
    private PirateBrig.Broker.Providers.FixtureProvider? _previousFixture;
    private readonly Action<BrokerRuntime>? _attach;
    private readonly Func<IAuditStore, IAuditStore>? _wrapAudit;
    private readonly Func<BrokerOptions, PirateBrig.Broker.Providers.Ssh.ISshExecutor>? _ssh;

    public TestBroker(Action<BrokerOptions>? configure = null, string? dataDirectory = null, Action<BrokerRuntime>? attach = null, Func<IAuditStore, IAuditStore>? wrapAudit = null, DateTimeOffset? now = null, Func<BrokerOptions, PirateBrig.Broker.Providers.Ssh.ISshExecutor>? ssh = null, bool setPassword = true, PirateBrig.Broker.Connections.ISshCommandRunner? sshCommands = null)
    {
        _setPassword = setPassword;
        _sshCommands = sshCommands;
        _ownsDirectory = dataDirectory is null;
        DataDirectory = dataDirectory ?? Path.Combine(Path.GetTempPath(), "piratebrig-tests", Guid.NewGuid().ToString("N"));
        var suffix = Guid.NewGuid().ToString("N")[..12];
        Options = new BrokerOptions
        {
            DataDirectory = DataDirectory,
            AgentPipeName = "piratebrig-test-agent-" + suffix,
            AdminPipeName = "piratebrig-test-admin-" + suffix,
            GatewayPipeName = "piratebrig-test-gateway-" + suffix,
            AgentSids = [CurrentSid],
            AdminSids = [CurrentSid],
            EnableFixtureProvider = true,
            SingleAccountMode = true,
            ObservationDeadlineSeconds = 3,
        };
        configure?.Invoke(Options);
        Clock = new ManualClock(now ?? new DateTimeOffset(2026, 11, 25, 12, 0, 0, TimeSpan.Zero));
        _attach = attach ?? DefaultAttach;
        _wrapAudit = wrapAudit;
        _ssh = ssh;
        Runtime = Create();
    }

    /// <summary>Set by test assemblies that exercise maintenance, so every broker gets the same modules as production.</summary>
    public static Action<BrokerRuntime>? DefaultAttach { get; set; } = r => PirateBrig.Broker.Maintenance.MaintenanceModule.Attach(r);

    private BrokerRuntime Create()
    {
        var runtime = new BrokerRuntime(Options, Clock, logs: Logs, wrapAudit: _wrapAudit, sshExecutor: _ssh?.Invoke(Options), passwordIterations: 1000, startupFilePath: StartupFilePath, sshCommands: _sshCommands);
        if (_setPassword && !runtime.Auth.Initialized) runtime.Auth.Initialize(AdminPassword);
        _session = null;
        if (_previousFixture is not null) runtime.Fixture?.AdoptFrom(_previousFixture);
        _previousFixture = runtime.Fixture;
        _attach?.Invoke(runtime);
        runtime.Start();
        return runtime;
    }

    /// <summary>Stops the broker and starts a new instance on the same data directory, as after a crash or reboot.</summary>
    public async Task RestartAsync()
    {
        await Runtime.DisposeAsync();
        Runtime = Create();
    }

    public static InventoryDocument SampleInventory(bool enabled = true) => new(1,
    [
        new ImportResource(Linux, "Lab Linux 01", "linux", enabled, "normal", "lab", "Synthetic fixture host", ["docker", "lab"],
            [new ImportEndpoint("lab-linux-01-ssh", "ssh", "host.example.invalid", ["192.0.2.10"], 22, "fixture", "pin-linux-01")],
            null,
            [new ImportService("s_web", "web", "nginx.service"), new ImportService("s_db", "db", "postgresql.service")],
            ["system.metrics", "system.logs", "systemd.services", "docker.observe", "docker.logs", "connectivity"]),
        new ImportResource(Hidden, "Hidden host", "linux", enabled, "critical", "lab", "Not granted to the agent", ["secret-tag"],
            [new ImportEndpoint("lab-hidden-02-ssh", "ssh", "hidden.example.invalid", ["192.0.2.20"], 22, "fixture", "pin-linux-01")],
            null,
            [new ImportService("s_hidden", "vault", "vault.service")],
            ["system.metrics", "docker.observe"]),
    ],
    [new ImportTrustProfile("pin-linux-01", "ssh-host-key", ["SHA256:" + new string('A', 43)])],
    [new Dependency(Linux, Hidden, "requires")]);

    /// <summary>Registers inventory, one agent principal bound to the current user and an observer grant on the first resource only.</summary>
    public TestBroker Seed(bool grantLogs = false, bool grant = true)
    {
        Runtime.Inventory.Import(SampleInventory(), "test", null, false, Runtime.Credentials.References(), Runtime.Providers.Keys.ToHashSet());
        Runtime.Security.AddPrincipal(AgentPrincipal, CurrentSid);
        if (grant) Grant(PirateBrig.Broker.Admin.RoleBundles.Observer, "id:" + Linux);
        if (grantLogs)
        {
            Grant([Permissions.LogsRead], "id:" + Linux);
            Runtime.LogPolicy.Set(Linux, "system", true);
            Runtime.LogPolicy.Set(Linux, "container", true);
            Runtime.LogPolicy.Set(Linux, "service", true);
        }
        return this;
    }

    public void Grant(IEnumerable<string> actions, string resourceSelector, string childSelector = "*", string effect = "allow")
    {
        foreach (var a in actions)
            Runtime.Security.AddRule(new PolicyRule("r-" + Guid.NewGuid().ToString("N")[..16], AgentPrincipal, effect, a, resourceSelector, childSelector, true));
    }

    private string? _agentToken;

    /// <summary>The enrolment token of the test agent, created on first use once that agent exists. Null before it does.</summary>
    public string? AgentToken
    {
        get
        {
            if (_agentToken is null && Runtime.Security.Get(AgentPrincipal) is not null)
                _agentToken = Runtime.Tokens.Create(AgentPrincipal, "test agent", null).Secret;
            return _agentToken;
        }
    }

    /// <summary>An agent connection carrying the test agent's token, as the adapter would send it.</summary>
    public async Task<BrokerClient> AgentAsync(string? expectedSid = null)
    {
        var client = await AgentRawAsync(expectedSid);
        client.ClientToken = AgentToken;
        return client;
    }

    private readonly Dictionary<string, string> _tokens = new(StringComparer.Ordinal);

    /// <summary>Calls a tool as another enrolled agent, creating its token on first use. The agent must already exist.</summary>
    public async Task<IpcResponse> CallAsAsync(string principalId, string tool, string argumentsJson = "{}")
    {
        if (!_tokens.TryGetValue(principalId, out var token)) _tokens[principalId] = token = Runtime.Tokens.Create(principalId, "test", null).Secret;
        await using var client = await AgentRawAsync();
        client.ClientToken = token;
        return await CallAsync(client, tool, argumentsJson);
    }

    /// <summary>An agent connection that presents no token: any program running as an allowed account would get this.</summary>
    public Task<BrokerClient> AgentRawAsync(string? expectedSid = null) =>
        BrokerClient.ConnectAsync(Options.AgentPipeName, expectedSid, TimeSpan.FromSeconds(5), CancellationToken.None);

    /// <summary>Admin pipe connection with no session, as any program running as this user would get.</summary>
    public Task<BrokerClient> AdminRawAsync() =>
        BrokerClient.ConnectAsync(Options.AdminPipeName, null, TimeSpan.FromSeconds(5), CancellationToken.None);

    /// <summary>A valid administrative session, renewed when the test clock has moved past its lifetime.</summary>
    public string Session()
    {
        if (_session is null || !Runtime.Auth.Validate(_session)) _session = Runtime.Auth.Login(AdminPassword).Session;
        return _session;
    }

    /// <summary>Admin pipe connection that carries a logged-in session.</summary>
    public async Task<BrokerClient> AdminAsync()
    {
        var client = await AdminRawAsync();
        client.Session = Session();
        return client;
    }

    /// <summary>Calls a tool through the real agent pipe with raw JSON arguments.</summary>
    public async Task<IpcResponse> CallAsync(string tool, string argumentsJson = "{}", CancellationToken ct = default)
    {
        await using var client = await AgentAsync();
        return await CallAsync(client, tool, argumentsJson, ct);
    }

    public static Task<IpcResponse> CallAsync(BrokerClient client, string tool, string argumentsJson = "{}", CancellationToken ct = default)
    {
        var p = new JsonObject { ["name"] = tool, ["arguments"] = JsonNode.Parse(argumentsJson) };
        return client.SendAsync(IpcMethods.ToolsCall, JsonSerializer.SerializeToElement(p), ct);
    }

    public async Task<JsonElement> DataAsync(string tool, string argumentsJson = "{}")
    {
        var r = await CallAsync(tool, argumentsJson);
        Assert.True(r.Ok, $"{tool} failed: {r.Error?.Code}");
        return r.Result!.Value.GetProperty("data");
    }

    public async Task<IpcResponse> AdminCallAsync(string method, object parameters)
    {
        await using var client = await AdminAsync();
        return await client.SendAsync(method, JsonSerializer.SerializeToElement(parameters, StrictJson.Output), CancellationToken.None);
    }

    public IReadOnlyList<AuditRow> AuditRows() =>
        Runtime.Audit.Query(DateTimeOffset.MinValue.AddYears(1), DateTimeOffset.MaxValue.AddYears(-1), null, null, null, long.MaxValue, 0, 5000);

    public async ValueTask DisposeAsync()
    {
        await Runtime.DisposeAsync();
        if (_ownsDirectory)
        {
            try { Directory.Delete(DataDirectory, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }
}
