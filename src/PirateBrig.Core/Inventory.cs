using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace PirateBrig.Core;

public static class Vocab
{
    public static readonly IReadOnlySet<string> ResourceKinds = Set("linux", "windows", "docker-host", "network", "hypervisor", "storage", "application");
    public static readonly IReadOnlySet<string> Criticality = Set("low", "normal", "high", "critical");
    public static readonly IReadOnlySet<string> Protocols = Set("ssh", "winrm", "docker", "https", "fixture");
    public static readonly IReadOnlySet<string> AgentProtocols = Set("ssh", "winrm", "docker", "https");
    public static readonly IReadOnlySet<string> CredentialPurposes = Set("observe", "operate", "backup");
    public static readonly IReadOnlySet<string> CredentialKinds = Set("password", "ssh-private-key", "token");
    public static readonly IReadOnlySet<string> DependencyTypes = Set("requires", "hosts", "network", "storage", "backup");
    public static readonly IReadOnlySet<string> TrustKinds = Set("ssh-host-key", "tls", "none");
    public static readonly IReadOnlySet<string> HealthComponents = Set("system", "storage", "network", "workloads", "backup");
    public static readonly IReadOnlySet<string> Metrics = Set("cpu_percent", "memory_used_bytes", "memory_total_bytes", "disk_used_bytes", "disk_total_bytes", "network_rx_bytes", "network_tx_bytes", "uptime_seconds");
    public static readonly IReadOnlySet<string> LogSources = Set("system", "container", "compose-service", "service");
    public static readonly IReadOnlySet<string> Severities = Set("error", "warning", "info");
    public static readonly IReadOnlySet<string> WorkloadKinds = Set("container", "compose-project");
    public static readonly IReadOnlySet<string> WorkloadStateFilter = Set("running", "stopped", "failed");
    public static readonly IReadOnlySet<string> WorkloadStates = Set("created", "running", "paused", "restarting", "stopped", "failed", "removing", "unknown");
    public static readonly IReadOnlySet<string> ServiceStates = Set("running", "stopped", "starting", "stopping", "failed", "unknown");
    public static readonly IReadOnlySet<string> ResourceSections = Set("summary", "capabilities", "dependencies", "policies");
    public static readonly IReadOnlySet<string> ContextKinds = Set("inventory-summary", "topology", "runbooks", "backup-policy", "maintenance-policy", "incidents", "known-issues");
    public static readonly IReadOnlySet<string> AuditOutcomes = Set("success", "failure", "denied");
    public static readonly IReadOnlySet<string> Capabilities = Set("system.metrics", "system.logs", "systemd.services", "docker.observe", "docker.logs", "connectivity", "docker.control", "systemd.control", "compose.observe", "compose.control", "backup.observe", "backup.control", "updates.observe", "network.observe", "network.dhcp.control", "system.processes");

    private static HashSet<string> Set(params string[] values) => new(values, StringComparer.Ordinal);
}

public sealed record Resource(string Id, string DisplayName, string Kind, string Description, string Environment, string Criticality, bool Enabled, long Revision, IReadOnlyList<string> Tags, IReadOnlyList<string> RequestedCapabilities);

public sealed record Endpoint(string Id, string ResourceId, string Protocol, string Hostname, IReadOnlyList<string> ApprovedAddresses, int Port, string? TrustProfileId, string ProviderId);

public sealed record TrustProfile(string Id, string Kind, IReadOnlyList<string> Fingerprints, string Provenance, DateTimeOffset VerifiedAt);

public sealed record CredentialBinding(string ResourceId, string EndpointId, string Purpose, string CredentialRef, long Generation);

public sealed record RegisteredService(string Id, string ResourceId, string Name, string Unit);

public sealed record Dependency(string FromId, string ToId, string Type);

/// <summary>Versioned, non-secret import format. Credential material never appears here; only opaque references.</summary>
public sealed record InventoryDocument(
    int SchemaVersion,
    IReadOnlyList<ImportResource>? Resources = null,
    IReadOnlyList<ImportTrustProfile>? TrustProfiles = null,
    IReadOnlyList<Dependency>? Dependencies = null);

public sealed record ImportResource(
    string Id,
    string DisplayName,
    string Kind,
    bool Enabled = false,
    string Criticality = "normal",
    string Environment = "lab",
    string Description = "",
    IReadOnlyList<string>? Tags = null,
    IReadOnlyList<ImportEndpoint>? Endpoints = null,
    IReadOnlyList<ImportBinding>? CredentialBindings = null,
    IReadOnlyList<ImportService>? Services = null,
    IReadOnlyList<string>? RequestedCapabilities = null);

public sealed record ImportEndpoint(string Id, string Protocol, string Hostname, IReadOnlyList<string> ApprovedAddresses, int Port, string ProviderId, string? TrustProfileId = null);

public sealed record ImportBinding(string EndpointId, string Purpose, string CredentialRef, long Generation = 1);

public sealed record ImportService(string Id, string Name, string Unit);

public sealed record ImportTrustProfile(string Id, string Kind, IReadOnlyList<string> Fingerprints, string Provenance = "admin-entered");

public static partial class InventoryValidator
{
    [GeneratedRegex(@"^(?=.{1,253}\z)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\z")]
    private static partial Regex HostnamePattern();

    [GeneratedRegex(@"^[A-Za-z0-9@._:-]{1,128}(\.service)?\z")]
    private static partial Regex UnitPattern();

    [GeneratedRegex(@"^SHA256:[A-Za-z0-9+/]{43}=?\z")]
    private static partial Regex SshFingerprintPattern();

    [GeneratedRegex(@"^[\p{L}\p{N} ._()/#-]{1,128}\z")]
    private static partial Regex DisplayNamePattern();

    public static bool IsValidUnit(string unit) => UnitPattern().IsMatch(unit) && !unit.StartsWith('-');

    /// <summary>Returns a list of problems as "path: reason" using only field paths and identifiers already validated as safe.</summary>
    public static IReadOnlyList<string> Validate(InventoryDocument doc, IReadOnlySet<string> existingCredentialRefs, IReadOnlySet<string> knownProviders, IReadOnlySet<string>? existingTrustProfiles = null)
    {
        var errors = new List<string>();
        if (doc.SchemaVersion != 1) errors.Add("schemaVersion: unsupported");

        var trustIds = new HashSet<string>(existingTrustProfiles ?? new HashSet<string>(), StringComparer.Ordinal);
        var newTrust = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (t, i) in (doc.TrustProfiles ?? []).Select((t, i) => (t, i)))
        {
            var p = $"trustProfiles[{i}]";
            if (!Check.IsId(t.Id)) { errors.Add($"{p}.id: invalid"); continue; }
            if (!newTrust.Add(t.Id)) errors.Add($"{p}.id: duplicate");
            trustIds.Add(t.Id);
            if (!Vocab.TrustKinds.Contains(t.Kind)) errors.Add($"{p}.kind: invalid");
            if (t.Fingerprints is null || t.Fingerprints.Count > 8) errors.Add($"{p}.fingerprints: invalid");
            else if (t.Kind == "ssh-host-key" && (t.Fingerprints.Count == 0 || t.Fingerprints.Any(f => f is null || !SshFingerprintPattern().IsMatch(f))))
                errors.Add($"{p}.fingerprints: must be SHA256 host key fingerprints");
            if (t.Provenance is null || !Check.IsId(t.Provenance)) errors.Add($"{p}.provenance: invalid");
        }

        var resourceIds = new HashSet<string>(StringComparer.Ordinal);
        var endpointIds = new HashSet<string>(StringComparer.Ordinal);
        var childIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (r, i) in (doc.Resources ?? []).Select((r, i) => (r, i)))
        {
            var p = $"resources[{i}]";
            if (!Check.IsId(r.Id)) { errors.Add($"{p}.id: invalid"); continue; }
            if (!resourceIds.Add(r.Id)) errors.Add($"{p}.id: duplicate");
            if (r.DisplayName is null || !DisplayNamePattern().IsMatch(r.DisplayName)) errors.Add($"{p}.displayName: invalid");
            if (!Vocab.ResourceKinds.Contains(r.Kind)) errors.Add($"{p}.kind: invalid");
            if (!Vocab.Criticality.Contains(r.Criticality)) errors.Add($"{p}.criticality: invalid");
            if (!Check.IsId(r.Environment)) errors.Add($"{p}.environment: invalid");
            if (r.Description is null || r.Description.Length > 2048 || r.Description.Any(char.IsControl)) errors.Add($"{p}.description: invalid");
            if ((r.Tags?.Count ?? 0) > 16 || (r.Tags ?? []).Any(t => !Check.IsId(t) || t.Length > 64)) errors.Add($"{p}.tags: invalid");
            if ((r.RequestedCapabilities ?? []).Any(c => !Vocab.Capabilities.Contains(c))) errors.Add($"{p}.requestedCapabilities: invalid");

            var localEndpoints = new HashSet<string>(StringComparer.Ordinal);
            foreach (var (e, j) in (r.Endpoints ?? []).Select((e, j) => (e, j)))
            {
                var ep = $"{p}.endpoints[{j}]";
                if (!Check.IsId(e.Id)) { errors.Add($"{ep}.id: invalid"); continue; }
                if (!endpointIds.Add(e.Id)) errors.Add($"{ep}.id: duplicate");
                localEndpoints.Add(e.Id);
                if (!Vocab.Protocols.Contains(e.Protocol)) errors.Add($"{ep}.protocol: invalid");
                if (e.ProviderId is null || !knownProviders.Contains(e.ProviderId)) errors.Add($"{ep}.providerId: unknown provider");
                if (e.Port is < 1 or > 65535) errors.Add($"{ep}.port: invalid");
                if (e.Hostname is null || !HostnamePattern().IsMatch(e.Hostname)) errors.Add($"{ep}.hostname: invalid");
                if (e.ApprovedAddresses is null || e.ApprovedAddresses.Count is 0 or > 8) errors.Add($"{ep}.approvedAddresses: required");
                else
                {
                    foreach (var a in e.ApprovedAddresses)
                    {
                        if (!IPAddress.TryParse(a, out var ip)) errors.Add($"{ep}.approvedAddresses: not an IP address");
                        else if (AddressPolicy.IsForbidden(ip)) errors.Add($"{ep}.approvedAddresses: address class not permitted");
                    }
                }
                if (e.TrustProfileId is not null && !trustIds.Contains(e.TrustProfileId)) errors.Add($"{ep}.trustProfileId: unresolved");
                if (e.Protocol is "ssh" or "https" && e.TrustProfileId is null) errors.Add($"{ep}.trustProfileId: required for this protocol");
            }

            foreach (var (b, j) in (r.CredentialBindings ?? []).Select((b, j) => (b, j)))
            {
                var bp = $"{p}.credentialBindings[{j}]";
                if (!localEndpoints.Contains(b.EndpointId ?? "")) errors.Add($"{bp}.endpointId: unresolved");
                if (!Vocab.CredentialPurposes.Contains(b.Purpose)) errors.Add($"{bp}.purpose: invalid");
                if (!Check.IsId(b.CredentialRef) || !existingCredentialRefs.Contains(b.CredentialRef)) errors.Add($"{bp}.credentialRef: unresolved");
                if (b.Generation < 1) errors.Add($"{bp}.generation: invalid");
            }

            foreach (var (s, j) in (r.Services ?? []).Select((s, j) => (s, j)))
            {
                var sp = $"{p}.services[{j}]";
                if (!Check.IsId(s.Id)) { errors.Add($"{sp}.id: invalid"); continue; }
                if (!childIds.Add(s.Id)) errors.Add($"{sp}.id: duplicate");
                if (!Check.IsId(s.Name)) errors.Add($"{sp}.name: invalid");
                if (s.Unit is null || !IsValidUnit(s.Unit)) errors.Add($"{sp}.unit: invalid");
            }
        }

        foreach (var (d, i) in (doc.Dependencies ?? []).Select((d, i) => (d, i)))
        {
            var p = $"dependencies[{i}]";
            if (!resourceIds.Contains(d.FromId ?? "") || !resourceIds.Contains(d.ToId ?? "")) errors.Add($"{p}: unresolved resource");
            if (d.FromId == d.ToId) errors.Add($"{p}: self reference");
            if (!Vocab.DependencyTypes.Contains(d.Type)) errors.Add($"{p}.type: invalid");
        }
        if (HasRequiresCycle(doc.Dependencies ?? [])) errors.Add("dependencies: cycle in requires relationships");
        return errors;
    }

    private static bool HasRequiresCycle(IReadOnlyList<Dependency> deps)
    {
        var graph = deps.Where(d => d.Type == "requires" && d.FromId is not null && d.ToId is not null)
            .GroupBy(d => d.FromId, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.Select(d => d.ToId).ToList(), StringComparer.Ordinal);
        var state = new Dictionary<string, int>(StringComparer.Ordinal);
        bool Visit(string n)
        {
            if (state.TryGetValue(n, out var s)) return s == 1;
            state[n] = 1;
            if (graph.TryGetValue(n, out var next) && next.Any(Visit)) return true;
            state[n] = 2;
            return false;
        }
        return graph.Keys.Any(Visit);
    }
}

/// <summary>Destination classes that are never valid management endpoints.</summary>
public static class AddressPolicy
{
    public static bool IsForbidden(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (IPAddress.IsLoopback(address) || address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any) || address.Equals(IPAddress.Broadcast))
            return true;
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = address.GetAddressBytes();
            if (b[0] == 0) return true;                       // "this network"
            if (b[0] == 169 && b[1] == 254) return true;      // link-local, includes cloud metadata
            if (b[0] >= 224) return true;                     // multicast and reserved
            if (b[0] == 100 && b[1] == 100 && b[2] == 100 && b[3] == 200) return true; // alternate metadata address
            return false;
        }
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (address.IsIPv6LinkLocal || address.IsIPv6Multicast || address.IsIPv6SiteLocal) return true;
            var b = address.GetAddressBytes();
            if (b[0] == 0xfd && b[1] == 0x00 && b[2] == 0x0e && b[3] == 0xc2) return true; // fd00:ec2::/32 metadata
            return false;
        }
        return true;
    }

    /// <summary>An address actually connected to must be one of the administrator-approved addresses, and never a forbidden class.</summary>
    public static bool IsApproved(IPAddress actual, IReadOnlyList<string> approved)
    {
        if (actual.IsIPv4MappedToIPv6) actual = actual.MapToIPv4();
        if (IsForbidden(actual)) return false;
        foreach (var a in approved)
            if (IPAddress.TryParse(a, out var ip) && (ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip).Equals(actual))
                return true;
        return false;
    }
}
