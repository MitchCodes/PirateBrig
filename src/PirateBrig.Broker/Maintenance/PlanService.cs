using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using PirateBrig.Broker.Dispatch;
using PirateBrig.Broker.Ipc;
using PirateBrig.Broker.Persistence;
using PirateBrig.Core;

namespace PirateBrig.Broker.Maintenance;

public sealed class MaintenanceOptions
{
    public TimeSpan PlanLifetime { get; set; } = TimeSpan.FromMinutes(15);
    public TimeSpan ApprovalLifetime { get; set; } = TimeSpan.FromMinutes(10);
    public TimeSpan MaxQueueDelay { get; set; } = TimeSpan.FromSeconds(60);
    public TimeSpan VerifyTimeout { get; set; } = TimeSpan.FromSeconds(30);
    public TimeSpan VerifyPollInterval { get; set; } = TimeSpan.FromSeconds(1);
    public TimeSpan WorkerIdleInterval { get; set; } = TimeSpan.FromSeconds(1);
}

/// <summary>What a typed action resolves to before a plan is built. Later phases add their own resolvers.</summary>
public sealed record ResolvedAction(
    string TargetKind, string TargetId, string TargetName, string NativeSubject, ChildFacts? Child, string Capability, int GraceSeconds,
    IReadOnlyList<PlanStepDocument> Steps, IReadOnlyList<string> ExtraLockDomains, IReadOnlyList<string> Impact, string Verification, string Compensation,
    string ExpectedFingerprint, IReadOnlyDictionary<string, string>? Extra = null, IReadOnlyList<string>? BackupRequirements = null);

/// <summary>
/// Plans are created from typed actions only. The broker, not the agent, expands the action into steps, locks,
/// checks and deadlines. Approval is granted only through the administrative channel and binds the exact digest.
/// No tool on the agent channel takes an approval flag, an approver, a step list or a risk override.
/// </summary>
public sealed class PlanService(BrokerRuntime rt, PlanStore store, MaintenanceWindows windows, ClockGuard clockGuard, SubjectObserver observer, MaintenanceOptions options, Action wake, IReadOnlyDictionary<string, IStepExecutor> executors)
{
    public const string HandlerVersion = "lifecycle-v1";

    private static readonly string[] LifecycleActions = ["container.restart", "container.start", "container.stop", "service.restart", "service.start", "service.stop"];

    /// <summary>Resolvers for actions beyond the lifecycle family, registered by later-phase modules.</summary>
    public Dictionary<string, Func<ToolCall, Resource, PlanParameters, CancellationToken, Task<ResolvedAction>>> Resolvers { get; } = new(StringComparer.Ordinal);

    public void Register()
    {
        rt.Handlers["plan_create"] = PlanCreate;
        rt.Handlers["plan_validate"] = PlanValidate;
        rt.Handlers["plan_get"] = PlanGet;
        rt.Handlers["plan_execute"] = PlanExecute;
        rt.Handlers["operation_get"] = OperationGet;

        rt.Admin.Register("admin.plan.list", (_, _) => new { plans = Expired().ListPlans().Select(p => new { p.Id, p.Action, p.ResourceId, p.State, p.Digest, p.Risk, p.ExpiresAt, requester = p.RequesterPrincipalId }) });
        rt.Admin.Register("admin.plan.show", AdminShow);
        rt.Admin.Register("admin.plan.approve", (p, c) => AdminDecide(p, c, approve: true));
        rt.Admin.Register("admin.plan.reject", (p, c) => AdminDecide(p, c, approve: false));
        rt.Admin.Register("admin.approval.revoke", (p, _) => new { revoked = store.RevokeApproval(Check.Id(StrictJson.Read<PlanIdRequest>(p, "params").PlanId, "planId")) });
        rt.Admin.Register("admin.emergency.stop", AdminEmergency);
        rt.Admin.Register("admin.operation.list", (_, _) => new { operations = store.ListOperations(false) });
        rt.Admin.Register("admin.operation.show", AdminOperationShow);
        rt.Admin.Register("admin.operation.reconcile", AdminReconcile);
        rt.Admin.Register("admin.window.add", AdminWindowAdd);
        rt.Admin.Register("admin.window.list", (_, _) => new { windows = windows.List() });
        rt.Admin.Register("admin.window.remove", (p, _) => new { removed = windows.Remove(Check.Id(StrictJson.Read<IdParams>(p, "params").Id, "id")) });
        rt.Admin.Register("admin.clock.reset", (_, _) => { clockGuard.Reset(); return new { reset = true }; });
    }

    private PlanStore Expired() { store.ExpireDue(); return store; }

    private sealed record IdParams(string Id);

    // ---------------------------------------------------------------- shared

    private IReadOnlyList<string> EnabledActions() => [.. LifecycleActions, .. Resolvers.Keys];

    private static string ApprovalStatus(PlanRow plan) => plan.State switch
    {
        "awaiting_approval" => "pending", "approved" or "consumed" => "approved", "rejected" => "denied", "expired" => "expired", _ => "pending",
    };

    private static PlanSummary Summarize(PlanRow plan, PlanDocument doc, string validation) =>
        new(plan.Id, plan.Revision, plan.Digest, plan.Action, [doc.TargetId], plan.Risk, plan.State, plan.ExpiresAt, doc.Impact,
            doc.Extra is not null && doc.Extra.TryGetValue("backupRequirements", out var br) && br.Length > 0 ? br.Split('|') : [], doc.Compensation, ApprovalStatus(plan), validation);

    private static List<PlanStepInfo> StepInfos(PlanDocument doc, bool withPreconditions) =>
        doc.Steps.Select(s => new PlanStepInfo(s.Id, $"{s.Action} on {s.TargetId}", s.TargetId, withPreconditions ? s.Preconditions : null, s.Postcondition)).ToList();

    /// <summary>A plan is visible only to the principal that requested it, and only while it may still read the target.</summary>
    private (PlanRow Plan, PlanDocument Doc, Resource Resource) RequirePlan(ToolCall call, string? planId, string permission)
    {
        var id = Check.Id(planId, "planId");
        store.ExpireDue();
        var plan = store.GetPlan(id);
        var resource = plan is null ? null : rt.Inventory.GetResource(plan.ResourceId);
        if (plan is null || resource is null || plan.RequesterPrincipalId != call.Principal.Id || !call.Allowed(Permissions.InventoryRead, resource))
        {
            call.Denied = plan is not null;
            throw new ToolException(ErrorCodes.NotFound);
        }
        call.ResourceId = resource.Id;
        if (!call.Allowed(permission, resource)) { call.Denied = true; throw new ToolException(ErrorCodes.Unauthorized); }
        return (plan, plan.Document, resource);
    }

    private static ChildFacts ChildOf(PlanDocument doc) => new(doc.TargetId, doc.TargetName);

    private (IActionProvider Provider, ProviderTarget Target)? FindActionProvider(Resource resource, string capability, string action)
    {
        var binding = rt.Observations.Find(resource, capability);
        if (binding is null || !rt.ActionProviders.TryGetValue(binding.Provider.ProviderId, out var ap) || !ap.SupportedActions.Contains(action)) return null;
        return (ap, binding.Target);
    }

    // ---------------------------------------------------------------- plan_create

    private async Task<object> PlanCreate(ToolCall call, CancellationToken ct)
    {
        var req = StrictJson.Read<PlanCreateRequest>(call.Args);
        var requestKey = Check.Uuid(req.RequestKey, "requestKey");
        var action = Check.OneOf(req.Action, "action", EnabledActions());
        var resource = rt.ReadTools.RequireResource(call, req.ResourceId, Permissions.PlanCreate);
        call.Action = action;

        var requestDigest = CanonicalJson.Digest(CanonicalJson.Serialize(JsonNode.Parse(call.Args.GetRawText())));
        if (store.FindIdempotent(call.Principal.Id, "plan_create", requestKey) is { } prior)
        {
            // Same principal, key and canonical input returns the same plan. The key never authorizes anything.
            if (prior.Digest != requestDigest) throw new ToolException(ErrorCodes.IdempotencyConflict);
            var (existing, existingDoc, _) = RequirePlan(call, prior.Id, Permissions.PlanCreate);
            return new PlanCreateData(Summarize(existing, existingDoc, "valid"), StepInfos(existingDoc, true), Instructions(existing.Id));
        }

        if (!resource.Enabled) throw new ToolException(ErrorCodes.CapabilityUnavailable);
        if (store.EmergencyStopEngaged) { call.Denied = true; throw new ToolException(ErrorCodes.PolicyDenied); }
        if (!clockGuard.IsTrustworthy()) throw new ToolException(ErrorCodes.PreconditionFailed, "clock");

        var resolved = LifecycleActions.Contains(action)
            ? await ResolveLifecycleAsync(call, resource, action, req.Parameters, ct).ConfigureAwait(false)
            : await Resolvers[action](call, resource, req.Parameters, ct).ConfigureAwait(false);

        // Authorization for the underlying action, on this resource and this exact child.
        if (!call.Allowed(PlanActions.PermissionFor(action), resource, resolved.Child)) { call.Denied = true; throw new ToolException(ErrorCodes.Unauthorized); }
        call.ChildId = resolved.Child?.Id;

        // Risk is decided here. A critical resource raises the action to level 3, and level 3 has no handler.
        var risk = resource.Criticality == "critical" ? 3 : 2;
        if (risk >= 3) { call.Denied = true; throw new ToolException(ErrorCodes.PolicyDenied); }

        // A provider must be registered for the capability, and a compiled executor must exist for the step. Nothing generic stands in.
        var provider = rt.Observations.Find(resource, resolved.Capability) ?? throw new ToolException(ErrorCodes.PlanNotSupported);
        if (!executors.ContainsKey(resolved.Steps[0].Action)) throw new ToolException(ErrorCodes.PlanNotSupported);
        if (LifecycleActions.Contains(action) && !(rt.ActionProviders.TryGetValue(provider.Provider.ProviderId, out var ap) && ap.SupportedActions.Contains(action)))
            throw new ToolException(ErrorCodes.PlanNotSupported);
        var requiresCredential = provider.Provider.RequiresCredential;
        var credentialGeneration = requiresCredential ? rt.Credentials.GenerationFor(provider.Target.EndpointId, "operate") : 0;
        if (requiresCredential && credentialGeneration == 0) throw new ToolException(ErrorCodes.CredentialUnavailable);

        var now = rt.Clock.GetUtcNow();
        var open = windows.OpenFor(resource, now) ?? throw new ToolException(ErrorCodes.MaintenanceWindowClosed);
        var maxDuration = resolved.Steps.Sum(s => s.TimeoutSeconds) + (int)options.VerifyTimeout.TotalSeconds + 30;
        var expires = Min(now + options.PlanLifetime, open.ClosesAt);
        var startBy = Min(expires, open.ClosesAt.AddSeconds(-maxDuration));
        // Never plan something that could not finish inside the window.
        if (startBy <= now) throw new ToolException(ErrorCodes.MaintenanceWindowClosed);
        if (resolved.Steps.Count > Limits.MaxPlanSteps) throw new ToolException(ErrorCodes.PlanTooLarge);

        var planId = "pl_" + Guid.NewGuid().ToString("N")[..20];
        var locks = new[] { $"resource:{resource.Id}/{resolved.TargetKind}:{resolved.NativeSubject}" }.Concat(resolved.ExtraLockDomains).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        var extra = resolved.Extra is null && resolved.BackupRequirements is null ? null : new Dictionary<string, string>(resolved.Extra ?? new Dictionary<string, string>(), StringComparer.Ordinal);
        if (resolved.BackupRequirements is { Count: > 0 }) extra!["backupRequirements"] = string.Join("|", resolved.BackupRequirements);

        var doc = new PlanDocument(1, HandlerVersion, planId, 1, call.Principal.Id, action, resource.Id, resource.Criticality,
            resolved.TargetKind, resolved.TargetId, resolved.TargetName, resolved.NativeSubject, provider.Provider.ProviderId, provider.Target.EndpointId,
            resolved.GraceSeconds, resolved.ExpectedFingerprint, resource.Revision, credentialGeneration, call.PolicyVersion,
            locks, risk, resolved.Steps, resolved.Impact, resolved.Verification, resolved.Compensation,
            open.Window.Id, now.Iso(), expires.Iso(), startBy.Iso(), maxDuration, extra);

        var canonical = CanonicalJson.Serialize(JsonSerializer.SerializeToNode(doc, StrictJson.Output));
        if (Encoding.UTF8.GetByteCount(canonical) > Limits.ResultBytes / 2) throw new ToolException(ErrorCodes.PlanTooLarge);
        var plan = new PlanRow(planId, 1, call.Principal.Id, action, resource.Id, canonical, CanonicalJson.Digest(canonical), risk, "awaiting_approval", now, expires, startBy, maxDuration,
            InsecureFixtureOnly: provider.Provider.ProviderId == Providers.FixtureProvider.Id);

        store.InsertPlan(plan, requestKey, requestDigest,
            new AuditRecord(call.RequestId, "agent", call.Principal.Id, "plan_create", action, resource.Id, resolved.Child?.Id, null, call.PolicyVersion, "allowed", "planned", null, null, null, $"plan {planId} created for {action}"));
        clockGuard.Advance();
        return new PlanCreateData(Summarize(plan, doc, "valid"), StepInfos(doc, true), Instructions(planId));
    }

    private static DateTimeOffset Min(DateTimeOffset a, DateTimeOffset b) => a < b ? a : b;

    private static string Instructions(string planId) =>
        $"This plan is not approved. A human administrator must review the canonical plan and approve it with the local administrative utility under their separate administrator identity (piratebrig-admin plan show {planId}; piratebrig-admin plan approve {planId}). Approval cannot be given through this conversation or through any tool input. After approval, call plan_execute with this plan id.";

    private async Task<ResolvedAction> ResolveLifecycleAsync(ToolCall call, Resource resource, string action, PlanParameters p, CancellationToken ct)
    {
        var isContainer = action.StartsWith("container.", StringComparison.Ordinal);
        var verb = action[(action.IndexOf('.') + 1)..];

        // Only the parameters this action defines may be present.
        if (p.ProjectId is not null || p.RevisionId is not null || p.CandidateDigest is not null || p.RepositoryId is not null || p.PolicyId is not null || p.BackupId is not null || p.Method is not null || p.SourceOperationId is not null ||
            p.NetworkId is not null || p.Address is not null || p.Mac is not null || p.Hostname is not null || p.ReservationId is not null || p.ExpectedRevision is not null)
            throw ToolException.Invalid("parameters");
        if (isContainer ? p.ServiceId is not null : p.WorkloadId is not null || p.GraceSeconds is not null) throw ToolException.Invalid("parameters");
        if (verb == "start" && p.GraceSeconds is not null) throw ToolException.Invalid("graceSeconds");

        string kind, targetId, name, native, capability; ChildFacts child;
        if (isContainer)
        {
            var workload = rt.Inventory.GetWorkload(resource.Id, Check.Id(p.WorkloadId, "workloadId"));
            child = new ChildFacts(workload?.Id ?? "", workload?.Name);
            if (workload is null || !call.Allowed(Permissions.WorkloadRead, resource, child)) { call.Denied = workload is not null; throw new ToolException(ErrorCodes.NotFound); }
            (kind, targetId, name, native, capability) = ("container", workload.Id, workload.Name, workload.NativeId, "docker.control");
        }
        else
        {
            var service = rt.Inventory.GetService(resource.Id, Check.Id(p.ServiceId, "serviceId"));
            child = new ChildFacts(service?.Id ?? "", service?.Name);
            if (service is null || !call.Allowed(Permissions.ServiceRead, resource, child)) { call.Denied = service is not null; throw new ToolException(ErrorCodes.NotFound); }
            // Services that carry management access or protection are never plannable, whatever policy says.
            if (PlanVocab.IsProtectedUnit(service.Unit)) { call.Denied = true; throw new ToolException(ErrorCodes.PolicyDenied); }
            (kind, targetId, name, native, capability) = ("service", service.Id, service.Name, service.Unit, "systemd.control");
        }

        var grace = isContainer && verb != "start" ? Check.Range(p.GraceSeconds, "graceSeconds", 5, 120, 30) : 0;

        SubjectState state;
        try { state = await observer.ObserveAsync(resource, kind, native, ct).ConfigureAwait(false); }
        catch (ToolException e) when (e.Code is ErrorCodes.TargetUnavailable or ErrorCodes.Timeout) { throw new ToolException(ErrorCodes.TargetUnavailable); }
        if (!state.Exists) throw new ToolException(ErrorCodes.NotFound);
        if (!SubjectObserver.PreconditionMet(action, state)) throw new ToolException(ErrorCodes.PreconditionFailed);

        var timeout = isContainer ? grace + 60 : 120;
        var pre = action switch
        {
            "container.restart" or "container.stop" or "service.stop" => "state is running",
            "container.start" => "state is stopped or created",
            "service.restart" => "state is running or failed",
            _ => "state is stopped or failed",
        };
        var post = verb switch { "stop" => "state is stopped", "start" => "state is running", _ => "state is running with a start time later than before the action" };

        var dependents = rt.Inventory.GetDependencies(resource.Id).Where(d => d.ToId == resource.Id && d.Type is "requires" or "hosts").Select(d => d.FromId).Distinct().ToList();
        var visible = dependents.Where(id => rt.Inventory.GetResource(id) is { } r && call.Allowed(Permissions.InventoryRead, r)).Order(StringComparer.Ordinal).Take(20).ToList();
        var impact = new List<string>
        {
            $"{verb} {kind} {name} on {resource.Id}; resource criticality is {resource.Criticality}",
            verb == "start" ? "the workload is started; no downtime is expected" : $"the {kind} is unavailable until it is running again; allow up to {timeout} seconds",
        };
        if (verb == "stop") impact.Add($"the {kind} stays stopped until a separate approved start");
        if (dependents.Count > 0)
            impact.Add($"{dependents.Count} registered resource(s) depend on this host" + (visible.Count > 0 ? ": " + string.Join(", ", visible) : "") + (visible.Count < dependents.Count ? " (some are outside the requester's scope)" : ""));

        var step = new PlanStepDocument("s1", action, targetId, timeout, [pre, "target identity and deployment fingerprint unchanged"], post);
        return new ResolvedAction(kind, targetId, name, native, child, capability, grace, [step], [], impact,
            "re-observe the target after the action and require the postcondition", "none: a failed verification stops for human review", state.Fingerprint);
    }

    // ---------------------------------------------------------------- plan_get / plan_validate

    private Task<object> PlanGet(ToolCall call, CancellationToken ct)
    {
        var req = StrictJson.Read<PlanIdRequest>(call.Args);
        var (plan, doc, _) = RequirePlan(call, req.PlanId, Permissions.PlanRead);
        return Task.FromResult<object>(new PlanGetData(Summarize(plan, doc, plan.State is "awaiting_approval" or "approved" ? "valid" : "stale"), StepInfos(doc, false)));
    }

    public sealed record Eligibility(List<PlanCheck> Checks, string? FirstError, bool NewPlanRequired, DateTimeOffset? WindowCloses);

    /// <summary>Re-evaluates everything a plan depends on. It never edits the plan and never extends an expiry.</summary>
    public async Task<Eligibility> EvaluateAsync(PlanRow plan, PlanDocument doc, Resource? resource, Func<string, Resource, ChildFacts?, bool> allowed, bool includeLive, CancellationToken ct)
    {
        var checks = new List<PlanCheck>();
        string? firstError = null; var newPlan = false; DateTimeOffset? closes = null;
        void Add(string name, bool ok, string code, bool replan = false, bool unknown = false)
        {
            checks.Add(new PlanCheck(name, ok ? "passed" : unknown ? "unknown" : "failed", ok ? null : code));
            if (!ok) { firstError ??= code; newPlan |= replan; }
        }

        var now = rt.Clock.GetUtcNow();
        Add("clock", clockGuard.IsTrustworthy(), ErrorCodes.PreconditionFailed);
        Add("emergency_stop", !store.EmergencyStopEngaged, ErrorCodes.PolicyDenied);
        Add("plan_not_expired", plan.State != "expired" && plan.ExpiresAt > now, ErrorCodes.PlanExpired, replan: true);
        Add("risk_level", plan.Risk < 3, ErrorCodes.PolicyDenied, replan: true);

        if (resource is null || !resource.Enabled) { Add("resource_available", false, ErrorCodes.StateDrift, replan: true); return new Eligibility(checks, firstError, newPlan, closes); }
        Add("resource_available", true, "");
        Add("authorization", allowed(Permissions.PlanExecute, resource, null) && allowed(PlanActions.PermissionFor(doc.Action), resource, ChildOf(doc)), ErrorCodes.PolicyDenied);
        Add("inventory_generation", resource.Revision == doc.ResourceRevision, ErrorCodes.StateDrift, replan: true);

        var requiresCredential = rt.Providers.TryGetValue(doc.ProviderId, out var p) && p.RequiresCredential;
        Add("credential_generation", !requiresCredential || rt.Credentials.GenerationFor(doc.EndpointId, "operate") == doc.CredentialGeneration, ErrorCodes.StateDrift, replan: true);

        var open = windows.OpenById(doc.WindowId, resource, now);
        closes = open?.ClosesAt;
        Add("maintenance_window", open is not null && now.AddSeconds(plan.MaxDurationSeconds) <= open.Value.ClosesAt, ErrorCodes.MaintenanceWindowClosed);

        if (includeLive && executors.TryGetValue(doc.Steps[0].Action, out var executor))
        {
            try
            {
                // Identity, deployment fingerprint and expected state, as the step's own executor defines them.
                var state = await executor.ObserveAsync(resource, doc, doc.Steps[0], ct).ConfigureAwait(false);
                Add("target_identity_and_state", executor.PreconditionMet(doc, doc.Steps[0], state), ErrorCodes.StateDrift, replan: true);
            }
            catch (Exception e) when (e is ToolException or ProviderException)
            {
                // An unreachable provider is unknown, which is not valid.
                Add("target_identity_and_state", false, ErrorCodes.TargetUnavailable, unknown: true);
            }
        }
        return new Eligibility(checks, firstError, newPlan, closes);
    }

    private async Task<object> PlanValidate(ToolCall call, CancellationToken ct)
    {
        var req = StrictJson.Read<PlanIdRequest>(call.Args);
        var (plan, doc, resource) = RequirePlan(call, req.PlanId, Permissions.PlanRead);
        var e = await EvaluateAsync(plan, doc, resource, call.Allowed, includeLive: plan.State is "awaiting_approval" or "approved", ct).ConfigureAwait(false);
        var approval = store.GetApproval(plan.Id);
        var approvalOk = plan.State == "approved" && approval is { Status: "granted" } && approval.ExpiresAt > rt.Clock.GetUtcNow();
        e.Checks.Add(new PlanCheck("approval", approvalOk ? "passed" : "failed", approvalOk ? null : plan.State switch
        {
            "awaiting_approval" => ErrorCodes.ApprovalRequired, "consumed" or "rejected" => ErrorCodes.ApprovalRevoked, _ => ErrorCodes.ApprovalExpired,
        }));
        var replan = e.NewPlanRequired || plan.State is "expired" or "rejected" or "consumed" or "drifted";
        return new PlanValidateData(plan.Id, e.FirstError is null && approvalOk, e.Checks, rt.Clock.GetUtcNow(), replan);
    }

    // ---------------------------------------------------------------- plan_execute

    private async Task<object> PlanExecute(ToolCall call, CancellationToken ct)
    {
        var req = StrictJson.Read<PlanExecuteRequest>(call.Args);
        var requestKey = Check.Uuid(req.RequestKey, "requestKey");
        var (plan, doc, resource) = RequirePlan(call, req.PlanId, Permissions.PlanExecute);
        call.Action = doc.Action;
        call.ChildId = doc.TargetId;
        if (!call.Allowed(PlanActions.PermissionFor(doc.Action), resource, ChildOf(doc))) { call.Denied = true; throw new ToolException(ErrorCodes.PolicyDenied); }

        var requestDigest = CanonicalJson.Digest(plan.Id + "\n" + plan.Digest);
        if (store.FindIdempotent(call.Principal.Id, "plan_execute", requestKey) is { } prior)
        {
            // A retry after a lost response returns the existing operation. A reused key for a different plan is a conflict.
            if (prior.Digest != requestDigest) throw new ToolException(ErrorCodes.IdempotencyConflict);
            call.OperationId = prior.Id;
            return new PlanExecuteData(Summarize(store.GetOperation(prior.Id)!));
        }

        // State errors are reported before any live observation, with the most specific code.
        switch (plan.State)
        {
            case "awaiting_approval": throw new ToolException(ErrorCodes.ApprovalRequired);
            case "rejected": throw new ToolException(ErrorCodes.ApprovalRevoked);
            case "consumed": throw new ToolException(ErrorCodes.ApprovalRevoked);
            case "expired": throw new ToolException(store.GetApproval(plan.Id) is { Status: "expired" } ? ErrorCodes.ApprovalExpired : ErrorCodes.PlanExpired);
            case "drifted": throw new ToolException(ErrorCodes.StateDrift);
        }

        var e = await EvaluateAsync(plan, doc, resource, call.Allowed, includeLive: true, ct).ConfigureAwait(false);
        if (e.FirstError is { } error)
        {
            if (error == ErrorCodes.StateDrift) store.SetPlanState(plan.Id, "drifted");
            if (error == ErrorCodes.PolicyDenied) call.Denied = true;
            throw new ToolException(error);
        }

        var now = rt.Clock.GetUtcNow();
        var approval = store.GetApproval(plan.Id);
        // The start deadline is persisted: the earliest of the plan's own, the approval's expiry, the latest start that
        // still finishes inside the window, and a short maximum queue delay. Nothing later can extend it.
        var startBy = Min(Min(plan.StartBy, approval?.ExpiresAt ?? now), Min(e.WindowCloses!.Value.AddSeconds(-plan.MaxDurationSeconds), now + options.MaxQueueDelay));

        var (outcome, operationId) = store.Accept(plan, call.Principal.Id, requestKey, requestDigest, startBy, rt.InstanceId,
            new AuditRecord(call.RequestId, "agent", call.Principal.Id, "plan_execute", doc.Action, resource.Id, doc.TargetId, null, call.PolicyVersion, "allowed", "accepted", null, null, null, $"plan {plan.Id} accepted"));

        switch (outcome)
        {
            case PlanStore.AcceptOutcome.Accepted:
            case PlanStore.AcceptOutcome.AlreadyAccepted:
                call.OperationId = operationId;
                clockGuard.Advance();
                wake();
                return new PlanExecuteData(Summarize(store.GetOperation(operationId!)!));
            case PlanStore.AcceptOutcome.IdempotencyConflict: throw new ToolException(ErrorCodes.IdempotencyConflict);
            case PlanStore.AcceptOutcome.ApprovalExpired: throw new ToolException(ErrorCodes.ApprovalExpired);
            case PlanStore.AcceptOutcome.ApprovalRevoked: throw new ToolException(ErrorCodes.ApprovalRevoked);
            case PlanStore.AcceptOutcome.PlanExpired: throw new ToolException(ErrorCodes.PlanExpired);
            case PlanStore.AcceptOutcome.OperationConflict: throw new ToolException(ErrorCodes.OperationConflict);
            default: throw new ToolException(ErrorCodes.ApprovalRequired);
        }
    }

    // ---------------------------------------------------------------- operation_get

    private OperationSummary Summarize(OperationRow op)
    {
        var steps = store.GetSteps(op.Id);
        return new OperationSummary(op.Id, op.PlanId, op.State, op.AcceptedAt, op.UpdatedAt, steps.Count, steps.Count(s => s.State == "succeeded"), op.VerificationStatus, op.RollbackStatus);
    }

    private Task<object> OperationGet(ToolCall call, CancellationToken ct)
    {
        var req = StrictJson.Read<OperationGetRequest>(call.Args);
        var id = Check.Id(req.OperationId, "operationId");
        var op = store.GetOperation(id);
        var plan = op is null ? null : store.GetPlan(op.PlanId);
        var resource = plan is null ? null : rt.Inventory.GetResource(plan.ResourceId);
        if (op is null || resource is null || op.PrincipalId != call.Principal.Id || !call.Allowed(Permissions.InventoryRead, resource))
        {
            call.Denied = op is not null;
            throw new ToolException(ErrorCodes.NotFound);
        }
        call.ResourceId = resource.Id; call.OperationId = op.Id;
        if (!call.Allowed(Permissions.OperationRead, resource)) { call.Denied = true; throw new ToolException(ErrorCodes.Unauthorized); }

        var terminal = PlanVocab.TerminalOperationStates.Contains(op.State);
        var steps = req.IncludeSteps == true
            ? store.GetSteps(op.Id).Take(Limits.MaxPlanSteps).Select(s => new OperationStepInfo(s.StepId, s.State, s.Summary, s.StartedAt, s.FinishedAt)).ToList()
            : null;
        var manual = op.State switch
        {
            "needs_attention" => "The outcome of a dispatched action could not be determined. It was not repeated. A human administrator must inspect the target and record the outcome with the administrative utility.",
            "failed" when op.VerificationStatus == "failed" => "The action was delivered but verification failed. No automatic compensation is approved for this action; a human administrator should inspect the target.",
            _ => null,
        };
        return Task.FromResult<object>(new OperationGetData(Summarize(op), terminal ? 0 : 2, steps, manual));
    }

    // ---------------------------------------------------------------- administrative channel

    private sealed record ApproveParams(string PlanId, string? Digest = null);

    private object AdminShow(JsonElement p, IpcCaller caller)
    {
        var a = StrictJson.Read<PlanIdRequest>(p, "params");
        var plan = Expired().GetPlan(Check.Id(a.PlanId, "planId")) ?? throw new ToolException(ErrorCodes.NotFound);
        // The human sees the canonical document itself, not an agent-written summary of it.
        return new { planId = plan.Id, plan.State, digest = plan.Digest, plan.Risk, plan.ExpiresAt, requester = plan.RequesterPrincipalId, fixtureOnly = plan.InsecureFixtureOnly,
            document = JsonDocument.Parse(plan.CanonicalJson).RootElement.Clone(), canonical = plan.CanonicalJson, approval = store.GetApproval(plan.Id), operation = store.GetOperationByPlan(plan.Id) };
    }

    private object AdminDecide(JsonElement p, IpcCaller caller, bool approve)
    {
        var a = StrictJson.Read<ApproveParams>(p, "params");
        var plan = Expired().GetPlan(Check.Id(a.PlanId, "planId")) ?? throw new ToolException(ErrorCodes.NotFound);
        if (plan.State == "expired") throw new ToolException(ErrorCodes.PlanExpired);
        if (plan.State != "awaiting_approval") throw new ToolException(ErrorCodes.PreconditionFailed);

        var now = rt.Clock.GetUtcNow();
        var expires = plan.ExpiresAt;
        if (approve)
        {
            // The approver must name the digest of the document they reviewed. A plan id alone approves nothing.
            if (a.Digest is null || !CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(a.Digest), Encoding.ASCII.GetBytes(plan.Digest))) throw ToolException.Invalid("digest");
            if (!clockGuard.IsTrustworthy()) throw new ToolException(ErrorCodes.PreconditionFailed, "clock");
            if (store.EmergencyStopEngaged) throw new ToolException(ErrorCodes.PolicyDenied);
            if (plan.Risk >= 3) throw new ToolException(ErrorCodes.PolicyDenied);

            // Independence of the approver. In a separated installation an identity that is also an agent principal
            // can never approve. In single-account mode (ADR 026) the owner has accepted that the administrator
            // password, checked before this method is reached, is the only separation.
            var approverIsAgent = rt.Security.FindByIdentity(caller.Identity) is not null;
            if (approverIsAgent && !rt.Options.SingleAccountMode)
                throw new ToolException(ErrorCodes.PolicyDenied);

            var doc = plan.Document;
            var resource = rt.Inventory.GetResource(plan.ResourceId) ?? throw new ToolException(ErrorCodes.StateDrift);
            var open = windows.OpenById(doc.WindowId, resource, now) ?? throw new ToolException(ErrorCodes.MaintenanceWindowClosed);
            expires = Min(Min(now + options.ApprovalLifetime, plan.ExpiresAt), open.ClosesAt);
        }

        var ok = store.Decide(plan, approve, "admin:" + caller.Identity, expires,
            new AuditRecord(Guid.NewGuid().ToString("N"), "admin", "admin:" + caller.Identity, approve ? "admin.plan.approve" : "admin.plan.reject", plan.Action, plan.ResourceId, null, null, rt.Security.PolicyVersion,
                "allowed", approve ? "approved" : "rejected", null, null, null, $"plan {plan.Id} {(approve ? "approved" : "rejected")} digest {plan.Digest[..23]}"));
        if (!ok) throw new ToolException(ErrorCodes.PreconditionFailed);
        clockGuard.Advance();
        return new { planId = plan.Id, state = approve ? "approved" : "rejected", approvalExpiresAt = approve ? expires : (DateTimeOffset?)null, singleUse = true };
    }

    private sealed record EmergencyParams(bool Engaged);

    private object AdminEmergency(JsonElement p, IpcCaller caller)
    {
        var a = StrictJson.Read<EmergencyParams>(p, "params");
        store.EmergencyStopEngaged = a.Engaged;
        var revoked = a.Engaged ? store.RevokeAllPending() : 0;
        wake();
        // This stops new approvals, new acceptances and new steps. It cannot undo an action already sent to a target.
        return new { engaged = a.Engaged, approvalsRevoked = revoked, note = "Already dispatched actions are not undone; inspect running operations." };
    }

    private sealed record OperationIdParams(string OperationId);
    private sealed record ReconcileParams(string OperationId, string Outcome);

    private object AdminOperationShow(JsonElement p, IpcCaller caller)
    {
        var a = StrictJson.Read<OperationIdParams>(p, "params");
        var op = store.GetOperation(Check.Id(a.OperationId, "operationId")) ?? throw new ToolException(ErrorCodes.NotFound);
        return new { operation = op, steps = store.GetSteps(op.Id), attempts = store.GetAttempts(op.Id), locks = store.HeldLocks() };
    }

    private object AdminReconcile(JsonElement p, IpcCaller caller)
    {
        var a = StrictJson.Read<ReconcileParams>(p, "params");
        var outcome = Check.OneOf(a.Outcome, "outcome", new[] { "succeeded", "failed" });
        var op = store.GetOperation(Check.Id(a.OperationId, "operationId")) ?? throw new ToolException(ErrorCodes.NotFound);
        // Only an operation that stopped for a human can be closed by one. The decision is recorded, not inferred.
        if (op.State != "needs_attention") throw new ToolException(ErrorCodes.PreconditionFailed);
        var plan = store.GetPlan(op.PlanId)!;
        var closed = store.Transition(op, outcome, reconciliation: "human", verification: outcome == "succeeded" ? "passed" : "failed",
            audit: new AuditRecord(Guid.NewGuid().ToString("N"), "admin", "admin:" + caller.Identity, "admin.operation.reconcile", plan.Action, plan.ResourceId, null, null, rt.Security.PolicyVersion,
                "allowed", outcome, null, null, op.Id, $"operation {op.Id} reconciled by administrator as {outcome}"));
        return new { operationId = closed.Id, state = closed.State };
    }

    private sealed record WindowParams(string Id, string ResourceSelector, string Timezone, IReadOnlyList<string> Days, string Start, string End);

    private object AdminWindowAdd(JsonElement p, IpcCaller caller)
    {
        var a = StrictJson.Read<WindowParams>(p, "params");
        static int Minutes(string s, string field)
        {
            if (s.Length != 5 || s[2] != ':' || !int.TryParse(s.AsSpan(0, 2), out var h) || !int.TryParse(s.AsSpan(3, 2), out var m) || h > 24 || m > 59 || (h == 24 && m != 0)) throw ToolException.Invalid(field);
            return h * 60 + m;
        }
        var w = new MaintenanceWindow(a.Id, a.ResourceSelector, a.Timezone, a.Days, Minutes(a.Start, "start"), Minutes(a.End, "end"), true);
        if (MaintenanceWindows.Validate(w) is { } bad) throw ToolException.Invalid(bad);
        windows.Add(w);
        return new { w.Id };
    }
}
