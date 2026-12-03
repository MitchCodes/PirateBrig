using System.Text.Json.Serialization;

namespace PirateBrig.Core;

// ---------- Envelope ----------

public sealed record Warning(string Code, string Message);

public sealed record ToolResult<T>(string SchemaVersion, string RequestId, DateTimeOffset ObservedAt, T Data, IReadOnlyList<Warning> Warnings, bool Truncated, string? NextCursor = null);

public static class Limits
{
    public const int ResultBytes = 64 * 1024;
    public const int LogPayloadBytes = 32 * 1024;
    public const int LogMessageChars = 2048;
    public const int DefaultPage = 25;
    public const int MaxPage = 100;
    public const int DefaultLogEvents = 50;
    public const int MaxLogEvents = 200;
    public const int MaxPlanSteps = 50;
}

// ---------- Requests (closed: unknown properties are rejected by StrictJson.Input) ----------

public sealed record InventoryListRequest(string? Kind = null, IReadOnlyList<string>? Tags = null, string? Capability = null, int? Limit = null, string? Cursor = null);
public sealed record ResourceGetRequest(string ResourceId, IReadOnlyList<string>? Sections = null);
public sealed record HealthGetRequest(string ResourceId, IReadOnlyList<string>? Components = null);
public sealed record ConnectivityCheckRequest(string ResourceId, string Protocol, string? Mode = null);
public sealed record MetricsGetRequest(string ResourceId, IReadOnlyList<string> Metrics, string? WorkloadId = null);
public sealed record LogsGetRequest(string ResourceId, string Source, string Since, string? SubjectId = null, string? Until = null, string? Severity = null, int? Limit = null, string? Cursor = null);
public sealed record WorkloadsListRequest(string ResourceId, string? Kind = null, string? State = null, int? Limit = null, string? Cursor = null);
public sealed record WorkloadGetRequest(string ResourceId, string WorkloadId);
public sealed record ServicesListRequest(string ResourceId, string? State = null, int? Limit = null, string? Cursor = null);
public sealed record ServiceGetRequest(string ResourceId, string ServiceId);
public sealed record AuditListRequest(string Since, string? ResourceId = null, string? OperationId = null, string? Until = null, string? Outcome = null, int? Limit = null, string? Cursor = null);
public sealed record ContextGetRequest(string Kind, string? ResourceId = null, string? ContextId = null, int? Limit = null, string? Cursor = null);

// ---------- Shared output records ----------

public sealed record ResourceSummary(string Id, string Name, string Kind, IReadOnlyList<string> Tags, string Criticality, string Status);

public sealed record HealthCheck(string Name, string Status, string Summary, DateTimeOffset ObservedAt);

public sealed record Health(string Status, IReadOnlyList<HealthCheck> Checks, double AgeSeconds, bool Cached);

public sealed record Metric(
    string Name,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.Never)] double? Value,
    string Unit,
    DateTimeOffset SampledAt,
    string Status,
    string? MountId = null);

public sealed record WorkloadSummary(string Id, string ResourceId, string Kind, string Name, string State, Health? Health = null, string? ImageDigest = null);

public sealed record ServiceSummary(string Id, string ResourceId, string Name, string State, string? StartMode = null);

// ---------- Tool outputs ----------

public sealed record InventoryListData(IReadOnlyList<ResourceSummary> Resources, long InventoryRevision);

public sealed record CapabilityInfo(string Name, bool Available, string? ReasonCode = null);
public sealed record DependencyInfo(string ResourceId, string Relationship);
public sealed record PolicySummaryInfo(string MaintenanceWindowSummary, string BackupPolicySummary);
public sealed record ResourceGetData(ResourceSummary Resource, long InventoryRevision, IReadOnlyList<CapabilityInfo>? Capabilities = null, IReadOnlyList<DependencyInfo>? Dependencies = null, PolicySummaryInfo? Policies = null);

public sealed record ComponentHealth(string Name, Health Health);
public sealed record HealthGetData(string ResourceId, Health Health, IReadOnlyList<ComponentHealth> Components);

public sealed record ConnectivityData(string ResourceId, string Protocol, bool Reachable, string TrustStatus, bool? Authenticated = null, double? LatencyMs = null);

public sealed record MetricsGetData(string ResourceId, IReadOnlyList<Metric> Metrics, string? WorkloadId = null, int? SampleWindowSeconds = null);

public sealed record LogEventDto(DateTimeOffset Timestamp, string Severity, string Message, string SourceId);
public sealed record LogsGetData(IReadOnlyList<LogEventDto> Events, int RedactedCount, int DroppedCount);

public sealed record WorkloadsListData(IReadOnlyList<WorkloadSummary> Workloads);

public sealed record PortInfo(int Port, string Protocol, string Exposure);
public sealed record ComposeServiceInfo(string Id, string Name, string State);
public sealed record WorkloadGetData(WorkloadSummary Workload, Health Health, string ResourceVersion, IReadOnlyList<PortInfo> Ports, IReadOnlyList<string>? Dependencies = null, int? RestartCount = null, IReadOnlyList<ComposeServiceInfo>? ComposeServices = null);

public sealed record ServicesListData(IReadOnlyList<ServiceSummary> Services);
public sealed record ServiceGetData(ServiceSummary Service, Health Health, string ResourceVersion, DateTimeOffset? LastTransitionAt = null);

public sealed record AuditEventDto(long Id, DateTimeOffset Timestamp, string RequestId, string ToolName, string Authorization, string Outcome, string SafeSummary, string? OperationId = null, string? ResourceId = null, string? Action = null, double? DurationMs = null);
public sealed record AuditListData(IReadOnlyList<AuditEventDto> Events);

public sealed record ContextDocument(string Id, string Kind, string Title, long Revision, DateTimeOffset UpdatedAt, string Provenance, string Summary, IReadOnlyList<string> RelatedResourceIds);
public sealed record ContextGetData(IReadOnlyList<ContextDocument> Documents);

public sealed record ProcessesListRequest(string ResourceId, string? NamePrefix = null, string? Sort = null, int? Limit = null, string? Cursor = null);
public sealed record ProcessInfo(int Pid, string Name, [property: JsonIgnore(Condition = JsonIgnoreCondition.Never)] double? CpuPercent, [property: JsonIgnore(Condition = JsonIgnoreCondition.Never)] long? MemoryBytes);
public sealed record ProcessesListData(IReadOnlyList<ProcessInfo> Processes);
