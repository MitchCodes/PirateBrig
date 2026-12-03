using System.Text.Json.Serialization;

namespace PirateBrig.Core;

/// <summary>
/// Short-lived credential material handed to a provider for one bound endpoint and purpose.
/// It is never serialized, logged or returned. Managed strings cannot be reliably erased; disposal clears what this object owns.
/// </summary>
public sealed class CredentialLease : IDisposable
{
    private byte[]? _material;

    public CredentialLease(string reference, string kind, string username, byte[] material, string endpointId, string purpose, long generation, DateTimeOffset expiresAt)
    {
        Reference = reference; Kind = kind; Username = username; _material = material;
        EndpointId = endpointId; Purpose = purpose; Generation = generation; ExpiresAt = expiresAt;
    }

    [JsonIgnore] public string Reference { get; }
    [JsonIgnore] public string Kind { get; }
    [JsonIgnore] public string Username { get; }
    [JsonIgnore] public string EndpointId { get; }
    [JsonIgnore] public string Purpose { get; }
    [JsonIgnore] public long Generation { get; }
    [JsonIgnore] public DateTimeOffset ExpiresAt { get; }

    /// <summary>Provider-internal use only.</summary>
    [JsonIgnore]
    public ReadOnlySpan<byte> Material => _material ?? throw new ObjectDisposedException(nameof(CredentialLease));

    public void Dispose()
    {
        var m = Interlocked.Exchange(ref _material, null);
        if (m is not null) System.Security.Cryptography.CryptographicOperations.ZeroMemory(m);
    }

    public override string ToString() => "CredentialLease(redacted)";
}

public sealed record ProviderTarget(string ResourceId, string EndpointId, string Protocol, string Hostname, IReadOnlyList<string> ApprovedAddresses, int Port, TrustProfile? Trust);

public sealed record DiskUsage(string Mount, long UsedBytes, long TotalBytes);

public sealed record HostMetrics(double? CpuPercent, long? MemoryUsedBytes, long? MemoryTotalBytes, IReadOnlyList<DiskUsage> Disks, long? NetworkRxBytes, long? NetworkTxBytes, long? UptimeSeconds, int SampleWindowSeconds, DateTimeOffset SampledAt);

public sealed record ServiceObservation(string Unit, string State, string? StartMode, DateTimeOffset? LastTransitionAt);

public sealed record PortBinding(int Port, string Protocol, string Exposure);

public sealed record ContainerObservation(string NativeId, string Name, string State, string? HealthStatus, string? ImageDigest, int? RestartCount, IReadOnlyList<PortBinding> Ports, DateTimeOffset? StartedAt, string? ComposeProject = null, string? ComposeService = null);

public sealed record ContainerStats(double? CpuPercent, long? MemoryUsedBytes, long? MemoryLimitBytes, long? NetworkRxBytes, long? NetworkTxBytes, int SampleWindowSeconds, DateTimeOffset SampledAt);

public sealed record RawLogEvent(DateTimeOffset Timestamp, string Severity, string Message);

/// <param name="Source">system, container or service.</param>
/// <param name="NativeSubject">Broker-resolved container id or unit name. Never caller text.</param>
public sealed record LogQuery(string Source, string? NativeSubject, DateTimeOffset Since, DateTimeOffset Until, string? Severity, int MaxEvents);

public sealed record ProcessObservation(int Pid, string Name, double? CpuPercent, long? MemoryBytes);

public sealed record ConnectivityObservation(bool Reachable, string TrustStatus, bool? Authenticated, double? LatencyMs);

/// <summary>Raised by providers. Carries only a closed error code; no target text.</summary>
public sealed class ProviderException(string code) : Exception(code)
{
    public string Code { get; } = ErrorCodes.IsKnown(code) ? code : ErrorCodes.InternalError;
}

/// <summary>
/// Typed read contract. Providers translate these into a management protocol. They do not authorize, do not accept
/// caller-supplied endpoints or command text, and return only these projected records. All output is untrusted input to the broker.
/// </summary>
public interface IObservationProvider
{
    string ProviderId { get; }
    IReadOnlySet<string> Capabilities { get; }
    bool RequiresCredential { get; }

    Task<ConnectivityObservation> CheckConnectivityAsync(ProviderTarget target, CredentialLease? lease, CancellationToken ct);
    Task<HostMetrics> GetHostMetricsAsync(ProviderTarget target, CredentialLease? lease, CancellationToken ct);
    Task<IReadOnlyList<ServiceObservation>> GetServicesAsync(ProviderTarget target, CredentialLease? lease, IReadOnlyList<string> units, CancellationToken ct);
    Task<IReadOnlyList<ContainerObservation>> ListContainersAsync(ProviderTarget target, CredentialLease? lease, CancellationToken ct);
    Task<ContainerStats?> GetContainerStatsAsync(ProviderTarget target, CredentialLease? lease, string nativeId, CancellationToken ct);
    Task<IReadOnlyList<RawLogEvent>> GetLogsAsync(ProviderTarget target, CredentialLease? lease, LogQuery query, CancellationToken ct);

    /// <summary>Process names and resource use. Providers must never return command lines or environments.</summary>
    Task<IReadOnlyList<ProcessObservation>> GetProcessesAsync(ProviderTarget target, CredentialLease? lease, string? namePrefix, string sort, int max, CancellationToken ct) =>
        throw new ProviderException(ErrorCodes.CapabilityUnavailable);
}

/// <summary>Closed set of infrastructure mutations a provider may perform. There is no generic or passthrough verb.</summary>
public static class ProviderActions
{
    public const string ContainerStart = "container.start";
    public const string ContainerStop = "container.stop";
    public const string ContainerRestart = "container.restart";
    public const string ServiceStart = "service.start";
    public const string ServiceStop = "service.stop";
    public const string ServiceRestart = "service.restart";

    public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal)
    {
        ContainerStart, ContainerStop, ContainerRestart, ServiceStart, ServiceStop, ServiceRestart,
    };
}

/// <param name="Action">One of <see cref="ProviderActions"/>.</param>
/// <param name="NativeSubject">Immutable container id or registered unit name resolved by the broker.</param>
public sealed record ProviderStep(string Action, string NativeSubject, int? GraceSeconds);

/// <param name="Delivered">True when the provider knows the target accepted the action. False means the outcome is unknown and must be reconciled, not retried.</param>
public sealed record StepDispatch(bool Delivered, string? ProviderTaskId);

public interface IActionProvider
{
    string ProviderId { get; }
    IReadOnlySet<string> SupportedActions { get; }
    Task<StepDispatch> ExecuteAsync(ProviderTarget target, CredentialLease? lease, ProviderStep step, CancellationToken ct);
}

/// <param name="VerificationMethod">none, metadata, checksum or restore-test.</param>
/// <param name="VerificationOutcome">passed, failed or unknown. A successful backup job is not evidence of recoverability.</param>
public sealed record BackupFacts(string Status, long? SizeBytes, string VerificationMethod, string VerificationOutcome, DateTimeOffset? VerifiedAt);

/// <summary>
/// Deployment and backup operations of a provider. Typed and narrow: apply one already-validated revision by digest,
/// run one registered backup job, run one bounded verification. No arbitrary Compose text, flags, paths or commands.
/// </summary>
public interface IDeploymentProvider
{
    string ProviderId { get; }
    Task<string?> GetDeployedDigestAsync(string resourceId, string project, CancellationToken ct);
    Task<StepDispatch> ApplyRevisionAsync(string resourceId, string project, string revisionDigest, CancellationToken ct);
    Task<BackupFacts?> GetBackupAsync(string resourceId, string backupId, CancellationToken ct);
    Task<StepDispatch> CreateBackupAsync(string resourceId, string repositoryId, string backupId, CancellationToken ct);
    Task<StepDispatch> VerifyBackupAsync(string resourceId, string backupId, string method, CancellationToken ct);
}

public sealed record DhcpReservation(string Id, string Address, string Mac, string? Hostname, long Revision);
public sealed record DhcpLease(string Id, string Address, string Mac, string? Hostname, DateTimeOffset? ExpiresAt);
public sealed record NetworkInterfaceInfo(string Id, string Name, string State, IReadOnlyList<string> AddressSummaries);
public sealed record GatewayInfo(string Id, string State, double? LatencyMs);

/// <summary>
/// Network appliance contract. Reads are typed views; the only writes are creating or updating one DHCP reservation
/// with optimistic concurrency. Firewall rules, NAT, authentication and interface configuration are not part of it.
/// </summary>
public interface INetworkProvider
{
    string ProviderId { get; }
    Task<IReadOnlyList<NetworkInterfaceInfo>> GetInterfacesAsync(string resourceId, CancellationToken ct);
    Task<IReadOnlyList<GatewayInfo>> GetGatewaysAsync(string resourceId, CancellationToken ct);
    Task<(bool Enabled, string? RulesetRevision)> GetFirewallStatusAsync(string resourceId, CancellationToken ct);
    Task<IReadOnlyList<DhcpLease>> GetLeasesAsync(string resourceId, CancellationToken ct);
    Task<IReadOnlyList<DhcpReservation>> GetReservationsAsync(string resourceId, string networkId, CancellationToken ct);
    Task<IReadOnlyList<(string NetworkId, string Cidr, IReadOnlyList<string> ProtectedAddresses)>> GetNetworksAsync(string resourceId, CancellationToken ct);
    /// <param name="expectedRevision">Null to create. Otherwise the update applies only if the stored revision still matches.</param>
    Task<StepDispatch> PutReservationAsync(string resourceId, string networkId, DhcpReservation reservation, long? expectedRevision, CancellationToken ct);
}