using System.Security.Cryptography;
using System.Security.Principal;
using PirateBrig.Broker.Admin;
using PirateBrig.Broker.Dispatch;
using PirateBrig.Broker.Ipc;
using PirateBrig.Broker.Persistence;
using PirateBrig.Broker.Providers;
using PirateBrig.Broker.Secrets;
using PirateBrig.Core;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace PirateBrig.Broker;

/// <summary>
/// Composition root for the broker. Invalid security configuration or an unusable database prevents startup:
/// the broker fails closed rather than running with partial state.
/// </summary>
public sealed class BrokerRuntime : IAsyncDisposable
{
    public BrokerOptions Options { get; }
    public TimeProvider Clock { get; }
    public Database Database { get; }
    public InventoryStore Inventory { get; }
    public SecurityStore Security { get; }
    public AuditStore Audit { get; }
    public ContextStore Context { get; }
    public CredentialStore Credentials { get; }
    public Redactor Redactor { get; } = new();
    public LogPolicy LogPolicy { get; }
    public FixtureProvider? Fixture { get; }
    public ObservationService Observations { get; }
    public ReadTools ReadTools { get; }
    public AgentDispatcher Agent { get; }
    public AdminDispatcher Admin { get; }
    public AdminAuth Auth { get; }
    public TokenStore Tokens { get; }
    public GatewayDispatcher Gateway { get; }
    public Dictionary<string, IObservationProvider> Providers { get; } = new(StringComparer.Ordinal);
    public Dictionary<string, IActionProvider> ActionProviders { get; } = new(StringComparer.Ordinal);
    public Dictionary<string, ToolHandler> Handlers { get; } = new(StringComparer.Ordinal);
    public CursorCodec Cursors { get; }
    public ILoggerFactory Logs { get; }
    public string InstanceId { get; } = Guid.NewGuid().ToString("N");
    public Dictionary<Type, object> Extensions { get; } = [];
    public Dictionary<string, IDeploymentProvider> DeploymentProviders { get; } = new(StringComparer.Ordinal);
    public Dictionary<string, INetworkProvider> NetworkProviders { get; } = new(StringComparer.Ordinal);
    public ISecretProtector Protector { get; }
    public PirateBrig.Broker.Providers.Ssh.ISshExecutor Ssh { get; }
    public PirateBrig.Broker.Connections.ISshCommandRunner SshCommands { get; }

    /// <summary>Highest catalog phase whose tools are offered. Tools from later phases are absent from discovery and calls.</summary>
    public int EnabledPhase { get; set; } = 2;

    private readonly List<Func<object>> _statusParts = [];
    private readonly List<IAsyncDisposable> _disposables = [];
    private IpcServer? _agentPipe;
    private IpcServer? _adminPipe;
    private IpcServer? _gatewayPipe;

    public BrokerRuntime(BrokerOptions options, TimeProvider? clock = null, ISecretProtector? protector = null, ILoggerFactory? logs = null, Func<IAuditStore, IAuditStore>? wrapAudit = null, PirateBrig.Broker.Providers.Ssh.ISshExecutor? sshExecutor = null, int passwordIterations = AdminAuth.ProductionIterations, string? startupFilePath = null, PirateBrig.Broker.Connections.ISshCommandRunner? sshCommands = null)
    {
        var problems = options.Validate();
        if (problems.Count > 0) throw new InvalidOperationException("Broker configuration is invalid: " + string.Join("; ", problems));

        Options = options;
        Clock = clock ?? TimeProvider.System;
        Logs = logs ?? NullLoggerFactory.Instance;
        var log = Logs.CreateLogger("PirateBrig.Broker");

        if (OperatingSystem.IsWindows()) Directory.CreateDirectory(options.DataDirectory);
        else
        {
            // Private to the broker account. An existing directory that others can enter is refused rather than tightened quietly.
            if (!Directory.Exists(options.DataDirectory)) Directory.CreateDirectory(options.DataDirectory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            const UnixFileMode Others = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
            if ((File.GetUnixFileMode(options.DataDirectory) & Others) != 0) throw new InvalidOperationException("Broker configuration is invalid: the data directory is accessible to group or others");
        }
        Database = new Database(Path.Combine(options.DataDirectory, "state.db"));
        // Settings changed after setup are stored in the database and take effect here, at start.
        SettingsStore.Apply(Database, options);
        Auth = new AdminAuth(Database, Clock, passwordIterations, () => startupFilePath is not null && File.Exists(startupFilePath) ? Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(startupFilePath))) : null);
        Inventory = new InventoryStore(Database, Clock);
        Security = new SecurityStore(Database, Clock);
        Audit = new AuditStore(Database, Clock);
        Context = new ContextStore(Database, Clock);
        LogPolicy = new LogPolicy(Database);
        Protector = protector ?? (OperatingSystem.IsWindows() ? new DpapiProtector() : new AesGcmFileKeyProtector(options.KeyFile));
        Credentials = new CredentialStore(Database, Protector, Inventory, Redactor, Clock, options.DataDirectory);
        Cursors = new CursorCodec(RandomNumberGenerator.GetBytes(32), Clock);

        if (options.EnableFixtureProvider)
        {
            Fixture = new FixtureProvider(Clock);
            Providers[FixtureProvider.Id] = Fixture;
            ActionProviders[FixtureProvider.Id] = Fixture;
            DeploymentProviders[FixtureProvider.Id] = Fixture;
            NetworkProviders[FixtureProvider.Id] = Fixture;
        }

        // Compiled, registered providers only. There is no runtime plugin loading.
        Ssh = sshExecutor ?? new PirateBrig.Broker.Providers.Ssh.SshNetExecutor(options);
        SshCommands = sshCommands ?? new PirateBrig.Broker.Connections.SshNetCommandRunner(options);
        var sshProvider = new PirateBrig.Broker.Providers.Ssh.SshLinuxProvider(Ssh, Clock);
        Providers[PirateBrig.Broker.Providers.Ssh.SshLinuxProvider.Id] = sshProvider;
        ActionProviders[PirateBrig.Broker.Providers.Ssh.SshLinuxProvider.Id] = sshProvider;

        Observations = new ObservationService(options, Inventory, Credentials, Providers, Clock, log);
        var auditSink = wrapAudit?.Invoke(Audit) ?? Audit;
        ReadTools = new ReadTools(options, Inventory, auditSink, Context, Observations, Cursors, Redactor, LogPolicy, Clock);
        ReadTools.Register(Handlers);

        Agent = new AgentDispatcher(Security, auditSink, new DenialLimiter(options.DenialsPerMinute, Clock), Clock, log, Handlers, () => EnabledPhase);
        Admin = new AdminDispatcher(options, Database, Inventory, Security, Audit, Credentials, Context, LogPolicy, Providers, Clock, log, Status, Auth);
        ConnectionAdmin.Attach(this);
        Tokens = new TokenStore(Database, Security, Clock);
        Gateway = new GatewayDispatcher(options, Tokens, Agent, auditSink, Security, Clock, log);
        TokenAdmin.Attach(this);
        Agent.RequireEnrollment = options.RequireAgentEnrollment;
        Agent.VerifyAgentToken = token => Tokens.Verify(token);
        Connections.ConnectionsModule.Attach(this);
    }

    public void AddStatus(Func<object> part) => _statusParts.Add(part);
    public void AddDisposable(IAsyncDisposable d) => _disposables.Add(d);

    /// <summary>Non-secret readiness and configuration summary for the administrator.</summary>
    public object Status()
    {
        var self = LocalIdentity.Current();
        var sameIdentity = (Options.AgentSids.Contains(self, StringComparer.OrdinalIgnoreCase) || Options.AdminSids.Contains(self, StringComparer.OrdinalIgnoreCase));
        return new
        {
            ready = true,
            adminPasswordSet = Auth.Initialized,
            configurationSeal = Auth.ModifiedGroups.Count == 0 ? "intact" : "modified",
            schemaVersion = Migrations.LatestVersion,
            inventoryRevision = Inventory.Revision,
            policyVersion = Security.PolicyVersion,
            enabledPhase = EnabledPhase,
            providers = Providers.Keys.Order(StringComparer.Ordinal),
            credentialBackend = Protector.BackendName,
            platform = OperatingSystem.IsWindows() ? "windows" : "linux",
            gateway = Options.GatewayIdentities.Count > 0 ? "enabled" : "off",
            agentIdentities = Options.AgentIdentities,
            isolation = Options.SingleAccountMode ? "single-account"
                : sameIdentity ? "broker-shares-a-client-identity" : "separate-identities",
            queuedReads = Observations.Queued,
            databaseIntegrity = Database.IntegrityCheck(),
            extensions = _statusParts.Select(p => p()).ToList(),
        };
    }

    public void Start()
    {
        var log = Logs.CreateLogger("PirateBrig.Broker.Ipc");
        _agentPipe = new IpcServer(Options.AgentPipeName, Options.AgentIdentities, Agent.HandleAsync, log, socketDirectory: Options.SocketDirectory, allowNetworkLogon: Options.AgentPipeAllowsNetworkLogon);
        _adminPipe = new IpcServer(Options.AdminPipeName, Options.AdminIdentities, Admin.HandleAsync, log, maxInstances: 4, socketDirectory: Options.SocketDirectory);
        _agentPipe.Start();
        _adminPipe.Start();
        if (Extensions.TryGetValue(typeof(PirateBrig.Broker.Chat.ChatModule), out var chat)) ((PirateBrig.Broker.Chat.ChatModule)chat).Start();
        if (Options.GatewayIdentities.Count > 0)
        {
            _gatewayPipe = new IpcServer(Options.GatewayPipeName, Options.GatewayIdentities, Gateway.HandleAsync, log, socketDirectory: Options.SocketDirectory);
            _gatewayPipe.Start();
        }
    }

    private int _disposed;

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        if (_agentPipe is not null) await _agentPipe.DisposeAsync().ConfigureAwait(false);
        if (_adminPipe is not null) await _adminPipe.DisposeAsync().ConfigureAwait(false);
        if (_gatewayPipe is not null) await _gatewayPipe.DisposeAsync().ConfigureAwait(false);
        foreach (var d in Enumerable.Reverse(_disposables)) await d.DisposeAsync().ConfigureAwait(false);
        Database.Dispose();
    }
}
