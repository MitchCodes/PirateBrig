using PirateBrig.Broker.Persistence;
using PirateBrig.Core;
using Microsoft.Extensions.Logging;

namespace PirateBrig.Broker.Maintenance;

/// <summary>Executes one kind of plan step. Implementations are compiled in; there is no generic or passthrough executor.</summary>
public interface IStepExecutor
{
    Task<SubjectState> ObserveAsync(Resource resource, PlanDocument doc, PlanStepDocument step, CancellationToken ct);
    bool PreconditionMet(PlanDocument doc, PlanStepDocument step, SubjectState state);
    bool PostconditionMet(PlanDocument doc, PlanStepDocument step, SubjectState before, SubjectState after);

    /// <summary>
    /// Throws <see cref="ProviderException"/> or <see cref="ToolException"/> only when the action certainly did not run.
    /// Returns Delivered=false when it may have run and the outcome is unknown.
    /// </summary>
    Task<StepDispatch> DispatchAsync(Resource resource, PlanDocument doc, PlanStepDocument step, CancellationToken ct);

    /// <summary>Records broker-side facts after a step has been independently verified. Never called for an unverified step.</summary>
    void OnVerified(PlanDocument doc, PlanStepDocument step, SubjectState after) { }
}

/// <summary>Thrown only by test fault injection to model the broker process dying at an exact point.</summary>
public sealed class SimulatedCrashException(string point) : Exception("simulated crash at " + point);

public sealed class LifecycleExecutor(BrokerRuntime rt, SubjectObserver observer) : IStepExecutor
{
    public Task<SubjectState> ObserveAsync(Resource resource, PlanDocument doc, PlanStepDocument step, CancellationToken ct) =>
        observer.ObserveAsync(resource, doc.TargetKind, doc.NativeSubject, ct);

    public bool PreconditionMet(PlanDocument doc, PlanStepDocument step, SubjectState state) =>
        state.Exists && state.Fingerprint == doc.ExpectedFingerprint && SubjectObserver.PreconditionMet(step.Action, state);

    public bool PostconditionMet(PlanDocument doc, PlanStepDocument step, SubjectState before, SubjectState after) =>
        SubjectObserver.PostconditionMet(step.Action, before, after);

    public async Task<StepDispatch> DispatchAsync(Resource resource, PlanDocument doc, PlanStepDocument step, CancellationToken ct)
    {
        if (!rt.ActionProviders.TryGetValue(doc.ProviderId, out var provider) || !provider.SupportedActions.Contains(step.Action))
            throw new ProviderException(ErrorCodes.PlanNotSupported);
        var endpoint = rt.Inventory.GetEndpoints(resource.Id).FirstOrDefault(e => e.Id == doc.EndpointId) ?? throw new ProviderException(ErrorCodes.StateDrift);
        var target = new ProviderTarget(resource.Id, endpoint.Id, endpoint.Protocol, endpoint.Hostname, endpoint.ApprovedAddresses, endpoint.Port, rt.Inventory.GetTrust(endpoint.TrustProfileId));

        // The write credential is resolved here, after every check, for the "operate" purpose only. It is never the observe credential.
        using var lease = rt.Providers[doc.ProviderId].RequiresCredential ? rt.Credentials.Resolve(endpoint.Id, "operate") : null;
        if (lease is not null && lease.Generation != doc.CredentialGeneration) throw new ProviderException(ErrorCodes.StateDrift);
        return await provider.ExecuteAsync(target, lease, new ProviderStep(step.Action, doc.NativeSubject, doc.GraceSeconds > 0 ? doc.GraceSeconds : null), ct).ConfigureAwait(false);
    }
}

/// <summary>
/// The single durable worker. It is independent of any client connection: an accepted operation runs to a recorded
/// outcome whether or not the agent is still there.
///
/// Rules it never breaks:
///  - intent is durably recorded before anything is sent;
///  - a step whose delivery is uncertain is never sent again. Its effect is looked for; if it cannot be shown, the
///    operation stops in needs_attention for a human;
///  - deadlines and approvals are never extended, including across a restart;
///  - policy, revocation, emergency stop and the maintenance window are checked again before every step.
/// </summary>
public sealed class OperationWorker(BrokerRuntime rt, PlanStore store, MaintenanceWindows windows, ClockGuard clockGuard, MaintenanceOptions options) : IAsyncDisposable
{
    private readonly SemaphoreSlim _signal = new(0, int.MaxValue);
    private readonly CancellationTokenSource _stop = new();
    private readonly ILogger _log = rt.Logs.CreateLogger("PirateBrig.Broker.Worker");
    private Task? _loop;

    public Dictionary<string, IStepExecutor> Executors { get; } = new(StringComparer.Ordinal);

    /// <summary>Test hook. Called at named points; throwing <see cref="SimulatedCrashException"/> abandons the worker as a process death would.</summary>
    public Func<string, OperationRow, Task>? Fault { get; set; }

    public bool Crashed { get; private set; }
    public Task Recovered => _recovered.Task;
    private readonly TaskCompletionSource _recovered = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public void Start() => _loop = Task.Run(LoopAsync);

    public void Wake()
    {
        try { _signal.Release(); } catch (ObjectDisposedException) { }
    }

    private async Task LoopAsync()
    {
        var ct = _stop.Token;
        try
        {
            // Unfinished work from a previous run is reconciled before anything new is accepted for execution.
            await RecoverAsync(ct).ConfigureAwait(false);
            _recovered.TrySetResult();
            while (!ct.IsCancellationRequested)
            {
                foreach (var op in store.ListOperations(onlyNonTerminal: true).Where(o => o.State == "queued"))
                {
                    if (ct.IsCancellationRequested) break;
                    await RunGuardedAsync(op, startIndex: 0, ct).ConfigureAwait(false);
                }
                await _signal.WaitAsync(options.WorkerIdleInterval, ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) { }
        catch (SimulatedCrashException)
        {
            Crashed = true;
            _recovered.TrySetResult();
        }
    }

    private async Task RunGuardedAsync(OperationRow op, int startIndex, CancellationToken ct)
    {
        try
        {
            await ProcessAsync(op, startIndex, ct).ConfigureAwait(false);
        }
        catch (SimulatedCrashException) { throw; }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception e)
        {
            // An unexpected failure mid-operation is treated exactly like a restart: look for the effect, never resend.
            _log.LogError("operation {Operation} hit {Type}; reconciling", op.Id, e.GetType().Name);
            try { await ReconcileAsync(store.GetOperation(op.Id)!, ct).ConfigureAwait(false); }
            catch (Exception inner) when (inner is not SimulatedCrashException and not OperationCanceledException)
            {
                _log.LogError("reconciliation of {Operation} failed with {Type}", op.Id, inner.GetType().Name);
            }
        }
    }

    private AuditRecord Audit(OperationRow op, PlanRow plan, string outcome, string? error, string summary) =>
        new(Guid.NewGuid().ToString("N"), "worker", op.PrincipalId, "operation", plan.Action, plan.ResourceId, null, null, rt.Security.PolicyVersion, "allowed", outcome, error, null, op.Id, summary);

    private OperationRow Finish(OperationRow op, PlanRow plan, string state, string? error, string? verification = null, string? reconciliation = null) =>
        store.Transition(op, state, error, verification, reconciliation, audit: Audit(op, plan, state, error, $"operation {op.Id} {state}"));

    /// <summary>Checks made before the first step and again before every later one.</summary>
    private string? Gate(OperationRow op, PlanRow plan, PlanDocument doc, Resource? resource, out DateTimeOffset? windowCloses)
    {
        windowCloses = null;
        if (store.EmergencyStopEngaged) return ErrorCodes.PolicyDenied;
        if (!clockGuard.IsTrustworthy()) return ErrorCodes.PreconditionFailed;
        if (resource is null || !resource.Enabled) return ErrorCodes.StateDrift;

        // Revocation and policy are evaluated against current state, not the state at approval time.
        var principal = rt.Security.Get(op.PrincipalId);
        var rules = rt.Security.ListRules(op.PrincipalId);
        var facts = new ResourceFacts(resource.Id, resource.Tags);
        if (!PolicyEvaluator.Evaluate(principal, rules, Permissions.PlanExecute, facts).Allowed ||
            !PolicyEvaluator.Evaluate(principal, rules, PlanActions.PermissionFor(doc.Action), facts, new ChildFacts(doc.TargetId, doc.TargetName)).Allowed)
            return ErrorCodes.PolicyDenied;

        if (resource.Revision != doc.ResourceRevision) return ErrorCodes.StateDrift;
        if (rt.Providers.TryGetValue(doc.ProviderId, out var p) && p.RequiresCredential && rt.Credentials.GenerationFor(doc.EndpointId, "operate") != doc.CredentialGeneration)
            return ErrorCodes.StateDrift;

        var open = windows.OpenById(doc.WindowId, resource, rt.Clock.GetUtcNow());
        if (open is null) return ErrorCodes.MaintenanceWindowClosed;
        windowCloses = open.Value.ClosesAt;
        return null;
    }

    private async Task ProcessAsync(OperationRow op, int startIndex, CancellationToken ct)
    {
        var plan = store.GetPlan(op.PlanId)!;
        var doc = plan.Document;
        var resource = rt.Inventory.GetResource(plan.ResourceId);
        var now = rt.Clock.GetUtcNow();

        if (op.State == "queued")
        {
            // A queued operation that missed its start deadline is cancelled, including after host downtime. The
            // consumed approval stays consumed; a new plan and approval are required.
            if (now > op.StartBy) { Finish(op, plan, "cancelled", ErrorCodes.StartDeadlineExceeded); return; }
            if (Gate(op, plan, doc, resource, out var closes) is { } refuse)
            {
                Finish(op, plan, refuse == ErrorCodes.StateDrift ? "failed" : "cancelled", refuse);
                return;
            }
            // Do not begin something that could overrun the window.
            if (now.AddSeconds(plan.MaxDurationSeconds) > closes) { Finish(op, plan, "cancelled", ErrorCodes.MaintenanceWindowClosed); return; }
            var deadline = now.AddSeconds(plan.MaxDurationSeconds);
            op = store.Transition(op, "running", setStarted: true, deadline: deadline < closes ? deadline : closes, audit: Audit(op, plan, "started", null, $"operation {op.Id} started"));
            clockGuard.Advance();
        }

        for (var i = startIndex; i < doc.Steps.Count; i++)
        {
            var step = doc.Steps[i];
            if (!Executors.TryGetValue(step.Action, out var executor)) { Finish(op, plan, "failed", ErrorCodes.PlanNotSupported); return; }
            resource = rt.Inventory.GetResource(plan.ResourceId);

            // No new step starts after revocation, emergency stop, window close or the execution deadline.
            if (Gate(op, plan, doc, resource, out _) is { } refuse) { Finish(op, plan, i == 0 ? "failed" : "needs_attention", refuse); return; }
            if (op.DeadlineAt is { } dl && rt.Clock.GetUtcNow().AddSeconds(step.TimeoutSeconds) > dl) { Finish(op, plan, i == 0 ? "failed" : "needs_attention", ErrorCodes.Timeout); return; }

            SubjectState before;
            try { before = await executor.ObserveAsync(resource!, doc, step, ct).ConfigureAwait(false); }
            catch (Exception e) when (e is ToolException or ProviderException)
            {
                // Nothing has been sent, so this is a clean failure with no effect.
                Finish(op, plan, i == 0 ? "failed" : "needs_attention", ErrorCodes.TargetUnavailable);
                return;
            }
            // Rechecked under the operation's locks, immediately before the side effect.
            if (!executor.PreconditionMet(doc, step, before)) { Finish(op, plan, i == 0 ? "failed" : "needs_attention", ErrorCodes.StateDrift); return; }

            // Durable intent before dispatch. If this write fails, nothing is sent.
            var attempt = store.RecordIntent(op.Id, i, before.ToJson(), Audit(op, plan, "intent", null, $"intent recorded for {step.Action} on {step.TargetId}"));
            op = store.Transition(op, "running", currentStep: i);
            if (Fault is not null) await Fault("after_intent", op).ConfigureAwait(false);

            StepDispatch dispatch;
            using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                timeout.CancelAfter(TimeSpan.FromSeconds(step.TimeoutSeconds));
                try
                {
                    dispatch = await executor.DispatchAsync(resource!, doc, step, timeout.Token).ConfigureAwait(false);
                }
                catch (Exception e) when (e is ProviderException or ToolException)
                {
                    // The executor is certain nothing ran.
                    var code = e is ProviderException pe ? pe.Code : ((ToolException)e).Code;
                    store.RecordStepResult(op.Id, i, attempt, "failed", "not_dispatched");
                    Finish(op, plan, "failed", code, verification: "not_started");
                    return;
                }
                catch (SimulatedCrashException) { throw; }
                catch (Exception)
                {
                    // Anything else, including a timeout after sending, means the outcome is unknown.
                    dispatch = new StepDispatch(false, null);
                }
            }

            store.RecordDispatch(op.Id, i, attempt, dispatch.Delivered, dispatch.ProviderTaskId);
            if (Fault is not null) await Fault("after_dispatch", op).ConfigureAwait(false);
            op = store.Transition(op, "verifying", verification: "running");

            var verified = await VerifyAsync(executor, resource!, doc, step, before, ct).ConfigureAwait(false);
            if (Fault is not null) await Fault("after_verify", op).ConfigureAwait(false);

            if (verified)
            {
                store.RecordStepResult(op.Id, i, attempt, "succeeded", "passed");
                if (i < doc.Steps.Count - 1) op = store.Transition(op, "running", currentStep: i + 1);
                continue;
            }
            if (dispatch.Delivered)
            {
                // Delivered but the postcondition was not reached. No compensation is approved for these actions.
                store.RecordStepResult(op.Id, i, attempt, "failed", "failed");
                Finish(op, plan, "failed", ErrorCodes.PreconditionFailed, verification: "failed");
            }
            else
            {
                // Never resent. A human decides.
                store.RecordStepResult(op.Id, i, attempt, "needs_attention", "unknown");
                Finish(op, plan, "needs_attention", ErrorCodes.TargetUnavailable, verification: "unknown", reconciliation: "required");
            }
            return;
        }

        Finish(op, plan, "succeeded", null, verification: "passed");
    }

    private async Task<bool> VerifyAsync(IStepExecutor executor, Resource resource, PlanDocument doc, PlanStepDocument step, SubjectState before, CancellationToken ct)
    {
        var after = await VerifyCoreAsync(executor, resource, doc, step, before, ct).ConfigureAwait(false);
        if (after is null) return false;
        executor.OnVerified(doc, step, after);
        return true;
    }

    private async Task<SubjectState?> VerifyCoreAsync(IStepExecutor executor, Resource resource, PlanDocument doc, PlanStepDocument step, SubjectState before, CancellationToken ct)
    {
        var started = System.Diagnostics.Stopwatch.GetTimestamp();
        while (true)
        {
            try
            {
                var after = await executor.ObserveAsync(resource, doc, step, ct).ConfigureAwait(false);
                // Verification is an independent observation. A provider saying "accepted" is not treated as success.
                if (executor.PostconditionMet(doc, step, before, after)) return after;
            }
            catch (Exception e) when (e is ToolException or ProviderException) { }
            if (System.Diagnostics.Stopwatch.GetElapsedTime(started) >= options.VerifyTimeout) return null;
            await Task.Delay(options.VerifyPollInterval, ct).ConfigureAwait(false);
        }
    }

    private async Task RecoverAsync(CancellationToken ct)
    {
        foreach (var op in store.ListOperations(onlyNonTerminal: true))
        {
            if (op.State == "queued") continue; // handled by the normal loop, which applies the start deadline
            await ReconcileAsync(op, ct).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Settles an operation that was interrupted. A step with recorded intent may or may not have reached the target.
    /// It is never dispatched again: the target is observed, and only a demonstrated effect counts as success.
    /// </summary>
    private async Task ReconcileAsync(OperationRow op, CancellationToken ct)
    {
        if (PlanVocab.TerminalOperationStates.Contains(op.State) || op.State == "queued") return;
        var plan = store.GetPlan(op.PlanId)!;
        var doc = plan.Document;
        var resource = rt.Inventory.GetResource(plan.ResourceId);
        var steps = store.GetSteps(op.Id);
        var attempts = store.GetAttempts(op.Id);

        for (var i = 0; i < steps.Count; i++)
        {
            var s = steps[i];
            if (s.State == "succeeded") continue;

            if (s.State == "pending")
            {
                // No intent was recorded for this step, so nothing was sent for it. Resuming is safe only inside the
                // original deadline; the deadline is never extended by a restart.
                if (op.DeadlineAt is { } dl && rt.Clock.GetUtcNow() > dl) { Finish(op, plan, i == 0 ? "failed" : "needs_attention", ErrorCodes.Timeout, reconciliation: "expired"); return; }
                await ProcessAsync(op, i, ct).ConfigureAwait(false);
                return;
            }

            if (s.State is "failed" or "needs_attention")
            {
                Finish(op, plan, s.State == "failed" ? "failed" : "needs_attention", ErrorCodes.TargetUnavailable, reconciliation: "required");
                return;
            }

            // intent_recorded, dispatched or verifying: the action may have run.
            var attempt = attempts.LastOrDefault(a => a.StepIndex == i);
            var before = SubjectState.FromJson(attempt?.ObservedResult);
            var effect = false;
            if (resource is not null && before is not null && attempt is not null && Executors.TryGetValue(s.Action, out var executor))
                effect = await VerifyAsync(executor, resource, doc, doc.Steps[i], before, ct).ConfigureAwait(false);

            if (!effect)
            {
                if (attempt is not null) store.RecordStepResult(op.Id, i, attempt.Attempt, "needs_attention", "unknown");
                Finish(op, plan, "needs_attention", ErrorCodes.TargetUnavailable, verification: "unknown", reconciliation: "required");
                return;
            }
            store.RecordStepResult(op.Id, i, attempt!.Attempt, "succeeded", "passed_reconciled");
            op = store.Transition(op, "running", currentStep: Math.Min(i + 1, steps.Count - 1), reconciliation: "reconciled");
        }
        Finish(op, plan, "succeeded", null, verification: "passed", reconciliation: op.ReconciliationStatus == "none" ? null : "reconciled");
    }

    private int _disposed;

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        await _stop.CancelAsync().ConfigureAwait(false);
        if (_loop is not null) await _loop.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        _stop.Dispose();
        _signal.Dispose();
    }
}
