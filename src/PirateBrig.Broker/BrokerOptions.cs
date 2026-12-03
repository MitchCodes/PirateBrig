using PirateBrig.Core;

namespace PirateBrig.Broker;

/// <summary>
/// Host configuration. Holds only local paths, pipe names, limits and the identities allowed on each channel.
/// Secrets, target endpoints and policy live in broker-owned storage, never here.
/// </summary>
public sealed class BrokerOptions
{
    public string DataDirectory { get; set; } = "";
    public string AgentPipeName { get; set; } = IpcNames.DefaultAgentPipe;
    public string AdminPipeName { get; set; } = IpcNames.DefaultAdminPipe;

    /// <summary>Identities (Windows SIDs, or "uid:N" on Linux) allowed on the administrative channel. Must not include any agent identity in a separated installation.</summary>
    public List<string> AdminIdentities { get; set; } = [];

    /// <summary>Identities allowed on the agent channel. Each still needs an active principal in the database.</summary>
    public List<string> AgentIdentities { get; set; } = [];

    /// <summary>Earlier names, still read from existing startup files. Same lists.</summary>
    [System.Text.Json.Serialization.JsonIgnore] public List<string> AdminSids { get => AdminIdentities; set => AdminIdentities = value; }
    [System.Text.Json.Serialization.JsonIgnore] public List<string> AgentSids { get => AgentIdentities; set => AgentIdentities = value; }

    /// <summary>Name of the endpoint the HTTPS gateway uses. It is opened only when <see cref="GatewayIdentities"/> is not empty.</summary>
    public string GatewayPipeName { get; set; } = "piratebrig-gateway";

    /// <summary>
    /// The account the HTTPS gateway runs as. It may forward client tokens for the broker to verify; it is neither an
    /// agent nor an administrator and cannot name a client itself.
    /// </summary>
    public List<string> GatewayIdentities { get; set; } = [];

    /// <summary>Linux only: directory holding the broker's Unix sockets, named after the two channel names. Must not be writable by group or others.</summary>
    public string SocketDirectory { get; set; } = "/run/piratebrig";

    /// <summary>
    /// Linux only: file holding the key that encrypts stored credentials. Readable by the broker account alone and kept
    /// outside <see cref="DataDirectory"/>, so a copy of the data directory does not carry the key.
    /// </summary>
    public string KeyFile { get; set; } = "";

    /// <summary>Compiled synthetic provider for tests and demonstrations. Never contacts a network.</summary>
    public bool EnableFixtureProvider { get; set; }

    /// <summary>
    /// Local use on one PC (ADR 026). Permits the same identity on both channels, so the account that runs the AI
    /// agent may also administer the broker and approve plans. The administrator password is then the only barrier
    /// between that agent and a change; the broker reports itself as not isolated. A server installation leaves this off.
    /// </summary>
    public bool SingleAccountMode { get; set; }

    /// <summary>Earlier name of <see cref="SingleAccountMode"/>, still read from existing startup files.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool InsecureDevelopmentMode { get => SingleAccountMode; set => SingleAccountMode = SingleAccountMode || value; }

    /// <summary>
    /// Windows only. The agent pipe normally refuses network logons, which keeps it unreachable over file sharing.
    /// A client that arrives through an SSH server on the same machine may carry a network logon; set this only for
    /// that arrangement. The SID list and the principal check still apply.
    /// </summary>
    public bool AgentPipeAllowsNetworkLogon { get; set; }

    /// <summary>
    /// Every agent must present its own token on the local agent channel too (ADR 030), so being the right operating-system
    /// account is not enough to use PirateBrig. On by default. The operating-system check still applies as well.
    /// </summary>
    public bool RequireAgentEnrollment { get; set; } = true;

    public int MaxGlobalReads { get; set; } = 8;
    public int MaxReadsPerResource { get; set; } = 2;
    public int MaxQueuedReads { get; set; } = 100;
    public int ObservationDeadlineSeconds { get; set; } = 15;
    public int ConnectDeadlineSeconds { get; set; } = 5;
    public int HealthCacheSeconds { get; set; } = 30;
    public int DenialsPerMinute { get; set; } = 30;
    public int AuditRetentionDays { get; set; } = 90;

    /// <summary>
    /// Where the Slack and Discord clients connect. Internal on purpose: the configuration binder cannot set it, so the startup
    /// file cannot redirect bot tokens somewhere else. Tests point it at local fake services.
    /// </summary>
    internal PirateBrig.Broker.Chat.ChatEndpoints? ChatEndpointsOverride { get; set; }

    /// <summary>Where the GitHub, Slack and Discord connections call. Internal for the same reason: the startup file cannot redirect a token.</summary>
    internal PirateBrig.Broker.Connections.ApiEndpoints? ApiEndpointsOverride { get; set; }

    /// <summary>The database driver the SQL connections use. Internal: only tests replace it, so that the rules can be tried without a database server.</summary>
    internal PirateBrig.Broker.Connections.Sql.ISqlDriver? SqlDriverOverride { get; set; }

    /// <summary>The MongoDB driver the MongoDB connection uses; only tests replace it.</summary>
    internal PirateBrig.Broker.Connections.IMongoDriver? MongoDriverOverride { get; set; }

    public IReadOnlyList<string> Validate()
    {
        var errors = new List<string>();
        if (string.IsNullOrWhiteSpace(DataDirectory) || !Path.IsPathFullyQualified(DataDirectory)) errors.Add("DataDirectory must be an absolute path");
        if (!IsPipeName(AgentPipeName)) errors.Add("AgentPipeName invalid");
        if (!IsPipeName(AdminPipeName)) errors.Add("AdminPipeName invalid");
        if (AgentPipeName == AdminPipeName) errors.Add("agent and admin pipes must differ");
        if (!IsPipeName(GatewayPipeName) || GatewayPipeName == AgentPipeName || GatewayPipeName == AdminPipeName) errors.Add("GatewayPipeName invalid");
        if (GatewayIdentities.Any(s => !LocalIdentity.IsValid(s) || LocalIdentity.IsRoot(s))) errors.Add("GatewayIdentities contains an invalid value");
        // The web-facing process must hold no other role, or a fault in it would reach further than forwarding tokens.
        if (!SingleAccountMode && GatewayIdentities.Intersect(AdminIdentities.Concat(AgentIdentities), StringComparer.OrdinalIgnoreCase).Any())
            errors.Add("the gateway identity must not also be an agent or admin identity");
        if (AdminSids.Count == 0) errors.Add("AdminIdentities must list at least one identity");
        if (AgentSids.Concat(AdminSids).Any(s => !LocalIdentity.IsValid(s))) errors.Add("identity list contains an invalid value");
        // Root can already do anything on the machine; listing it as an agent would make every root process an agent.
        if (AgentSids.Any(LocalIdentity.IsRoot)) errors.Add("the root account cannot be an agent identity");
        if (!OperatingSystem.IsWindows())
        {
            if (!Path.IsPathFullyQualified(SocketDirectory)) errors.Add("SocketDirectory must be an absolute path");
            if (!Path.IsPathFullyQualified(KeyFile)) errors.Add("KeyFile must be an absolute path");
            else if (Path.IsPathFullyQualified(DataDirectory) && Path.GetFullPath(KeyFile).StartsWith(Path.GetFullPath(DataDirectory).TrimEnd('/') + "/", StringComparison.Ordinal)) errors.Add("KeyFile must be outside DataDirectory");
        }
        if (!SingleAccountMode && AgentSids.Intersect(AdminSids, StringComparer.OrdinalIgnoreCase).Any())
            errors.Add("an identity is listed as both agent and admin; this is only permitted with SingleAccountMode (local use on one PC)");
        if (MaxGlobalReads is < 1 or > 64 || MaxReadsPerResource is < 1 or > 16 || MaxQueuedReads is < 1 or > 1000) errors.Add("concurrency limits out of range");
        if (ObservationDeadlineSeconds is < 1 or > 120 || ConnectDeadlineSeconds is < 1 or > 60) errors.Add("deadlines out of range");
        return errors;
    }

    private static bool IsPipeName(string? n) => !string.IsNullOrEmpty(n) && n.Length <= 128 && n.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.');

}
