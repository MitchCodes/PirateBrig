using System.Text.Json;
using PirateBrig.Core;

namespace PirateBrig.Broker.Connections;

/// <summary>Risk of an operation. High-risk approvals need the typed digest in the portal and may be kept out of chat channels.</summary>
public enum Risk { Read = 0, Write = 1, Destructive = 2, Unbounded = 3 }

/// <param name="Name">Short name within the connector type, e.g. "exec". The agent-facing tool is "{type}_{name}".</param>
/// <param name="ArgsSchema">Closed JSON Schema for the arguments, without the "connection" property, which is added for the agent.</param>
public sealed record OperationDef(string Name, string Title, string Description, JsonElement ArgsSchema, Risk Risk, bool ReadOnly);

public enum RuleVerdict
{
    /// <summary>Within what the connection's own rules explicitly allow.</summary>
    Listed,
    /// <summary>Not covered by the connection's allow rules. Needs approval unless an allow-all grant is active.</summary>
    Unlisted,
    /// <summary>Refused by a deny rule or a hard boundary. No grant, approval or allow-all can override it.</summary>
    Blocked,
    /// <summary>
    /// The connection is set to "requires review" for this kind of action. A person decides every single one, whatever the grant says:
    /// an allow grant and even an allow-all grant do not run it, and the approval can be given for this one request only.
    /// </summary>
    Review,
}

/// <param name="Summary">What the action does, in words a human approver can check. Built from validated arguments only.</param>
/// <param name="Reason">Why it was blocked or unlisted; a fixed phrase or a rule name, never target content.</param>
public sealed record RuleCheck(RuleVerdict Verdict, string Summary, string? Reason = null)
{
    public static RuleCheck Listed(string summary) => new(RuleVerdict.Listed, summary);
    public static RuleCheck Unlisted(string summary, string reason) => new(RuleVerdict.Unlisted, summary, reason);
    public static RuleCheck Blocked(string summary, string reason) => new(RuleVerdict.Blocked, summary, reason);
    public static RuleCheck Review(string summary, string reason = "requires review") => new(RuleVerdict.Review, summary, reason);
}

/// <summary>Everything a connector needs for one call. The secret is a copy that the caller wipes afterwards.</summary>
public sealed class ConnectorContext
{
    public required ConnectionRecord Connection { get; init; }
    public required JsonElement Config { get; init; }
    public byte[]? Secret { get; init; }
    public required TimeProvider Clock { get; init; }
    /// <summary>An active grant allows anything the connection does not block (temporary or permanent allow-all).</summary>
    public bool AllowAll { get; init; }
    /// <summary>Shell features (pipes, redirection) are allowed for command-running connectors.</summary>
    public bool RawShell { get; init; }
    public required BrokerOptions Options { get; init; }
}

/// <summary>
/// One connection type. A connector validates its own configuration, publishes a closed set of operations, judges a
/// call against the connection's rules, and executes it. It never decides who the caller is or whether they hold a
/// grant: the grant engine does that before <see cref="ExecuteAsync"/> is reached.
/// </summary>
public interface IConnector
{
    string Type { get; }
    string Title { get; }
    string Description { get; }
    IReadOnlyList<OperationDef> Operations { get; }

    /// <summary>Validates an administrator's configuration and returns it in canonical form. Throws <see cref="ConnectionConfigException"/> with field paths.</summary>
    JsonElement NormalizeConfig(JsonElement config);

    /// <summary>Whether the connection needs a secret (password, key, token) to work.</summary>
    bool RequiresSecret { get; }

    /// <summary>Whether the connection may carry a secret even when it works without one (an optional password).</summary>
    bool AcceptsSecret => RequiresSecret;

    /// <summary>Validates the arguments (throwing <see cref="ToolException"/>) and judges them against the connection's rules.</summary>
    RuleCheck Check(string operation, JsonElement args, ConnectorContext ctx);

    /// <summary>
    /// Runs the operation. Throws <see cref="ToolException"/> only with a closed code. An outcome that cannot be known
    /// is reported, never retried.
    /// </summary>
    Task<object> ExecuteAsync(string operation, JsonElement args, ConnectorContext ctx, CancellationToken ct);

    /// <summary>A harmless check that the connection works: reachable, identity verified, credential accepted.</summary>
    Task<object> TestAsync(ConnectorContext ctx, CancellationToken ct);
}

public sealed class ConnectionConfigException(IReadOnlyList<string> errors) : Exception("connection configuration rejected")
{
    public IReadOnlyList<string> Errors { get; } = errors;
}

/// <summary>Compiled connectors. There is no runtime plugin loading.</summary>
public sealed class ConnectorRegistry
{
    private readonly Dictionary<string, IConnector> _byType = new(StringComparer.Ordinal);

    public void Add(IConnector connector) => _byType[connector.Type] = connector;
    public IConnector? Find(string type) => _byType.GetValueOrDefault(type);
    public IReadOnlyCollection<IConnector> All => _byType.Values;

    public static string ToolName(string type, string operation) => type.Replace('-', '_') + "_" + operation;
}
