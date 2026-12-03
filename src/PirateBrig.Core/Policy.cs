namespace PirateBrig.Core;

public static class Permissions
{
    public const string InventoryRead = "inventory.read";
    public const string TopologyRead = "topology.read";
    public const string PolicySummaryRead = "policy.summary.read";
    public const string HealthRead = "health.read";
    public const string ConnectivityTest = "connectivity.test";
    public const string CredentialUseTest = "credential.use.test";
    public const string MetricsRead = "metrics.read";
    public const string LogsRead = "logs.read";
    public const string WorkloadRead = "workload.read";
    public const string ServiceRead = "service.read";
    public const string AuditRead = "audit.read";
    public const string ContextRead = "context.read";
    public const string BackupPolicyRead = "backup.policy.read";
    public const string BackupRead = "backup.read";
    public const string UpdatesRead = "updates.read";
    public const string ComposeValidate = "compose.validate";
    public const string MaintenanceRead = "maintenance.read";
    public const string ProcessRead = "process.read";
    public const string PlanCreate = "plan.create";
    public const string PlanRead = "plan.read";
    public const string PlanExecute = "plan.execute";
    public const string OperationRead = "operation.read";
    public const string ContainerRestart = "container.restart";
    public const string ContainerStart = "container.start";
    public const string ContainerStop = "container.stop";
    public const string ServiceRestart = "service.restart";
    public const string ServiceStart = "service.start";
    public const string ServiceStop = "service.stop";
    public const string ComposeRestart = "compose.restart";
    public const string ComposeUpdate = "compose.update";
    public const string ComposeRollback = "compose.rollback";
    public const string ContainerUpdate = "container.update";
    public const string BackupCreate = "backup.create";
    public const string BackupVerify = "backup.verify";
    public const string NetworkHealthRead = "network.health.read";
    public const string NetworkInterfacesRead = "network.interfaces.read";
    public const string NetworkDhcpRead = "network.dhcp.read";
    public const string NetworkFirewallRead = "network.firewall.read";
    public const string NetworkGatewayRead = "network.gateway.read";
    public const string NetworkDhcpWrite = "network.dhcp.write";

    public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal)
    {
        InventoryRead, TopologyRead, PolicySummaryRead, HealthRead, ConnectivityTest, CredentialUseTest, MetricsRead,
        LogsRead, WorkloadRead, ServiceRead, AuditRead, ContextRead, BackupPolicyRead, BackupRead, UpdatesRead,
        ComposeValidate, MaintenanceRead, ProcessRead, PlanCreate, PlanRead, PlanExecute, OperationRead,
        ContainerRestart, ContainerStart, ContainerStop, ServiceRestart, ServiceStart, ServiceStop,
        ComposeRestart, ComposeUpdate, ComposeRollback, ContainerUpdate, BackupCreate, BackupVerify,
        NetworkHealthRead, NetworkInterfacesRead, NetworkDhcpRead, NetworkFirewallRead, NetworkGatewayRead, NetworkDhcpWrite,
    };

    /// <summary>Actions that change infrastructure. An observer role bundle never includes these.</summary>
    public static readonly IReadOnlySet<string> Mutating = new HashSet<string>(StringComparer.Ordinal)
    {
        ContainerRestart, ContainerStart, ContainerStop, ServiceRestart, ServiceStart, ServiceStop,
        ComposeRestart, ComposeUpdate, ComposeRollback, ContainerUpdate, BackupCreate, BackupVerify, NetworkDhcpWrite,
    };
}

public sealed record Principal(string Id, string BindingKind, string BindingValue, string Status, long RevocationGeneration)
{
    public bool IsActive => Status == "active";
}

/// <param name="Effect">allow or deny.</param>
/// <param name="Action">A permission name. "*" is valid only on deny rules.</param>
/// <param name="ResourceSelector">"*", "id:&lt;resourceId&gt;" or "tag:&lt;tag&gt;". Tags are administrator-controlled.</param>
/// <param name="ChildSelector">"*", "id:&lt;childId&gt;" or "name:&lt;registered name&gt;".</param>
public sealed record PolicyRule(string Id, string PrincipalId, string Effect, string Action, string ResourceSelector, string ChildSelector, bool Enabled);

public sealed record ResourceFacts(string Id, IReadOnlyCollection<string> Tags);

public sealed record ChildFacts(string Id, string? Name);

public sealed record PolicyDecision(bool Allowed, string Reason, string? RuleId)
{
    public static readonly PolicyDecision NoPrincipal = new(false, "no_active_principal", null);
    public static readonly PolicyDecision NoMatch = new(false, "no_matching_allow", null);
}

/// <summary>Deny by default. Any matching deny wins over any allow. Evaluated inside the broker on every request, resource and child.</summary>
public static class PolicyEvaluator
{
    public static PolicyDecision Evaluate(Principal? principal, IEnumerable<PolicyRule> rules, string action, ResourceFacts? resource, ChildFacts? child = null)
    {
        if (principal is null || !principal.IsActive) return PolicyDecision.NoPrincipal;
        if (!Permissions.All.Contains(action)) return PolicyDecision.NoMatch;

        PolicyRule? allow = null;
        foreach (var rule in rules)
        {
            if (!rule.Enabled || !string.Equals(rule.PrincipalId, principal.Id, StringComparison.Ordinal)) continue;
            if (!ActionMatches(rule, action) || !ResourceMatches(rule.ResourceSelector, resource) || !ChildMatches(rule.ChildSelector, child)) continue;
            if (rule.Effect == "deny") return new PolicyDecision(false, "explicit_deny", rule.Id);
            if (rule.Effect == "allow") allow ??= rule;
        }
        return allow is null ? PolicyDecision.NoMatch : new PolicyDecision(true, "allow", allow.Id);
    }

    /// <summary>True when the principal holds any enabled allow rule for the action on any selector. Used only to filter discovery; never to authorize a call.</summary>
    public static bool HasAnyAllow(Principal? principal, IEnumerable<PolicyRule> rules, string action) =>
        principal is { IsActive: true } &&
        rules.Any(r => r.Enabled && r.Effect == "allow" && r.PrincipalId == principal.Id && r.Action == action);

    /// <summary>
    /// True when the principal may use the action on at least one child of the resource: some enabled allow rule matches
    /// the resource (with any child selector) and no deny covers the whole resource. It only admits a caller to a
    /// child-level tool; every child returned or addressed is still evaluated individually.
    /// </summary>
    public static bool AllowedForSomeChild(Principal? principal, IEnumerable<PolicyRule> rules, string action, ResourceFacts resource)
    {
        if (principal is null || !principal.IsActive || !Permissions.All.Contains(action)) return false;
        var any = false;
        foreach (var rule in rules)
        {
            if (!rule.Enabled || rule.PrincipalId != principal.Id || !ActionMatches(rule, action) || !ResourceMatches(rule.ResourceSelector, resource)) continue;
            if (rule.Effect == "deny" && rule.ChildSelector == "*") return false;
            if (rule.Effect == "allow") any = true;
        }
        return any;
    }

    public static string? ValidateRule(PolicyRule rule)
    {
        if (!Check.IsId(rule.Id)) return "id";
        if (!Check.IsId(rule.PrincipalId)) return "principalId";
        if (rule.Effect is not ("allow" or "deny")) return "effect";
        if (rule.Action == "*")
        {
            if (rule.Effect != "deny") return "action";
        }
        else if (!Permissions.All.Contains(rule.Action)) return "action";
        if (!SelectorValid(rule.ResourceSelector, allowName: false)) return "resourceSelector";
        if (!SelectorValid(rule.ChildSelector, allowName: true)) return "childSelector";
        return null;
    }

    private static bool SelectorValid(string selector, bool allowName)
    {
        if (selector == "*") return true;
        var i = selector.IndexOf(':');
        if (i <= 0) return false;
        var kind = selector[..i];
        var value = selector[(i + 1)..];
        return kind switch
        {
            "id" => Check.IsId(value),
            "tag" when !allowName => Check.IsId(value),
            "name" when allowName => Check.IsId(value),
            _ => false,
        };
    }

    private static bool ActionMatches(PolicyRule rule, string action) =>
        rule.Action == action || (rule.Action == "*" && rule.Effect == "deny");

    private static bool ResourceMatches(string selector, ResourceFacts? resource)
    {
        if (selector == "*") return true;
        if (resource is null) return false;
        if (selector.StartsWith("id:", StringComparison.Ordinal)) return selector.AsSpan(3).SequenceEqual(resource.Id);
        if (selector.StartsWith("tag:", StringComparison.Ordinal)) return resource.Tags.Contains(selector[4..]);
        return false;
    }

    private static bool ChildMatches(string selector, ChildFacts? child)
    {
        if (selector == "*") return true;
        if (child is null) return false;
        if (selector.StartsWith("id:", StringComparison.Ordinal)) return selector.AsSpan(3).SequenceEqual(child.Id);
        if (selector.StartsWith("name:", StringComparison.Ordinal)) return child.Name is not null && selector.AsSpan(5).SequenceEqual(child.Name);
        return false;
    }
}
