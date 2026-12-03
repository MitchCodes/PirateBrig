using System.Text.Json;
using PirateBrig.Broker.Persistence;
using PirateBrig.Core;
using Microsoft.Data.Sqlite;

namespace PirateBrig.Broker.Maintenance;

public sealed record PlanStepDocument(string Id, string Action, string TargetId, int TimeoutSeconds, IReadOnlyList<string> Preconditions, string Postcondition);

/// <summary>
/// The exact, immutable content a human approves. Its canonical JSON is what the digest covers: schema and handler
/// version, requester, immutable target identity, arguments, expected state, generations, lock domains, risk,
/// steps, verification, compensation, window and deadlines. Credentials are not part of it; their binding generation is.
/// </summary>
public sealed record PlanDocument(
    int SchemaVersion, string HandlerVersion, string PlanId, int Revision, string RequesterPrincipalId, string Action, string ResourceId, string ResourceCriticality,
    string TargetKind, string TargetId, string TargetName, string NativeSubject, string ProviderId, string EndpointId,
    int GraceSeconds, string ExpectedFingerprint, long ResourceRevision, long CredentialGeneration, long PolicyVersionAtCreation,
    IReadOnlyList<string> LockDomains, int Risk, IReadOnlyList<PlanStepDocument> Steps, IReadOnlyList<string> Impact, string Verification, string Compensation,
    string WindowId, string CreatedAt, string ExpiresAt, string StartBy, int MaxDurationSeconds,
    IReadOnlyDictionary<string, string>? Extra = null);

public sealed record PlanRow(string Id, int Revision, string RequesterPrincipalId, string Action, string ResourceId, string CanonicalJson, string Digest, int Risk, string State,
    DateTimeOffset CreatedAt, DateTimeOffset ExpiresAt, DateTimeOffset StartBy, int MaxDurationSeconds, bool InsecureFixtureOnly)
{
    public PlanDocument Document => JsonSerializer.Deserialize<PlanDocument>(CanonicalJson, StrictJson.Output)!;
}

public sealed record ApprovalRow(string Id, string PlanId, int PlanRevision, string PlanDigest, string ApproverIdentity, string RequesterPrincipalId, DateTimeOffset IssuedAt, DateTimeOffset ExpiresAt, string Status, string? ConsumedByOperationId);

public sealed record OperationRow(string Id, string PlanId, string PrincipalId, string ApprovalId, string State, DateTimeOffset AcceptedAt, DateTimeOffset StartBy, DateTimeOffset? StartedAt,
    DateTimeOffset? DeadlineAt, DateTimeOffset? CompletedAt, DateTimeOffset UpdatedAt, int CurrentStep, string ReconciliationStatus, string VerificationStatus, string RollbackStatus, string? LastErrorCode, long Version);

public sealed record StepRow(string OperationId, int Index, string StepId, string Action, string TargetId, string Summary, string State, DateTimeOffset? StartedAt, DateTimeOffset? FinishedAt);

public sealed record AttemptRow(string OperationId, int StepIndex, int Attempt, DateTimeOffset IntentAt, DateTimeOffset? DispatchedAt, string? ProviderTaskId, bool? Delivered, string? ObservedResult, string? Verification);

public sealed class ConcurrencyException() : Exception("operation changed concurrently");

/// <summary>Durable plan, approval, idempotency, operation, step journal and lock records. Every multi-row change is one transaction.</summary>
public sealed class PlanStore(Database database, TimeProvider clock)
{
    public Database Database => database;

    private const string PlanColumns = "id, revision, requester_principal_id, action, resource_id, canonical_json, digest, risk, state, created_at, expires_at, start_by, max_duration_seconds, insecure_fixture_only";

    private static PlanRow MapPlan(SqliteDataReader r) => new(r.GetString(0), r.GetInt32(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetString(5), r.GetString(6), r.GetInt32(7), r.GetString(8),
        r.Time(9), r.Time(10), r.Time(11), r.GetInt32(12), r.GetInt64(13) != 0);

    private const string ApprovalColumns = "id, plan_id, plan_revision, plan_digest, approver_identity, requester_principal_id, issued_at, expires_at, status, consumed_by_operation_id";

    private static ApprovalRow MapApproval(SqliteDataReader r) => new(r.GetString(0), r.GetString(1), r.GetInt32(2), r.GetString(3), r.GetString(4), r.GetString(5), r.Time(6), r.Time(7), r.GetString(8), r.Str(9));

    private const string OperationColumns = "id, plan_id, principal_id, approval_id, state, accepted_at, start_by, started_at, deadline_at, completed_at, updated_at, current_step, reconciliation_status, verification_status, rollback_status, last_error_code, version";

    private static OperationRow MapOperation(SqliteDataReader r) => new(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), r.Time(5), r.Time(6), r.TimeOrNull(7), r.TimeOrNull(8), r.TimeOrNull(9),
        r.Time(10), r.GetInt32(11), r.GetString(12), r.GetString(13), r.GetString(14), r.Str(15), r.GetInt64(16));

    private static StepRow MapStep(SqliteDataReader r) => new(r.GetString(0), r.GetInt32(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetString(5), r.GetString(6), r.TimeOrNull(7), r.TimeOrNull(8));

    // ---------- plans ----------

    public PlanRow? GetPlan(string id) => database.Read(db => GetPlan(db, id));

    internal static PlanRow? GetPlan(Db db, string id) => db.One($"SELECT {PlanColumns} FROM plans WHERE id=$i", MapPlan, ("$i", id));

    public IReadOnlyList<PlanRow> ListPlans(int limit = 100) =>
        database.Read(db => db.Query($"SELECT {PlanColumns} FROM plans ORDER BY created_at DESC LIMIT $l", MapPlan, ("$l", limit)));

    public ApprovalRow? GetApproval(string planId) => database.Read(db => GetApproval(db, planId));

    internal static ApprovalRow? GetApproval(Db db, string planId) => db.One($"SELECT {ApprovalColumns} FROM approvals WHERE plan_id=$p", MapApproval, ("$p", planId));

    public (string Kind, string Id, string Digest)? FindIdempotent(string principalId, string tool, string requestKey) =>
        database.Read(db => FindIdempotent(db, principalId, tool, requestKey));

    internal static (string Kind, string Id, string Digest)? FindIdempotent(Db db, string principalId, string tool, string requestKey)
    {
        var row = db.One("SELECT result_kind, result_id, request_digest FROM idempotency WHERE principal_id=$p AND tool=$t AND request_key=$k",
            r => new[] { r.GetString(0), r.GetString(1), r.GetString(2) }, ("$p", principalId), ("$t", tool), ("$k", requestKey));
        return row is null ? null : (row[0], row[1], row[2]);
    }

    private void InsertIdempotent(Db db, string principalId, string tool, string requestKey, string requestDigest, string kind, string id)
    {
        var now = clock.GetUtcNow();
        db.Exec("INSERT INTO idempotency(principal_id, tool, request_key, request_digest, result_kind, result_id, created_at, retain_until) VALUES ($p,$t,$k,$d,$kind,$id,$c,$r)",
            ("$p", principalId), ("$t", tool), ("$k", requestKey), ("$d", requestDigest), ("$kind", kind), ("$id", id), ("$c", now.Iso()), ("$r", now.AddDays(90).Iso()));
    }

    /// <summary>The plan, its idempotency record and its audit row are committed together or not at all.</summary>
    public void InsertPlan(PlanRow plan, string requestKey, string requestDigest, AuditRecord audit) => database.Write(db =>
    {
        db.Exec($"INSERT INTO plans({PlanColumns}, schema_version) VALUES ($i,$rev,$req,$a,$res,$c,$d,$risk,$s,$ca,$ea,$sb,$md,$fx,1)",
            ("$i", plan.Id), ("$rev", plan.Revision), ("$req", plan.RequesterPrincipalId), ("$a", plan.Action), ("$res", plan.ResourceId), ("$c", plan.CanonicalJson), ("$d", plan.Digest),
            ("$risk", plan.Risk), ("$s", plan.State), ("$ca", plan.CreatedAt.Iso()), ("$ea", plan.ExpiresAt.Iso()), ("$sb", plan.StartBy.Iso()), ("$md", plan.MaxDurationSeconds), ("$fx", plan.InsecureFixtureOnly ? 1 : 0));
        InsertIdempotent(db, plan.RequesterPrincipalId, "plan_create", requestKey, requestDigest, "plan", plan.Id);
        AuditStore.Append(db, audit, clock);
    });

    /// <summary>Lazily expires plans and unconsumed approvals whose time has passed. Nothing extends an expiry.</summary>
    public void ExpireDue() => database.Write(db =>
    {
        var now = clock.GetUtcNow().Iso();
        db.Exec("UPDATE approvals SET status='expired' WHERE status='granted' AND expires_at <= $n", ("$n", now));
        db.Exec("UPDATE plans SET state='expired' WHERE state IN ('awaiting_approval','approved') AND expires_at <= $n", ("$n", now));
        db.Exec("UPDATE plans SET state='expired' WHERE state='approved' AND id IN (SELECT plan_id FROM approvals WHERE status='expired')");
    });

    public void SetPlanState(string planId, string state) => database.Write(db => db.Exec("UPDATE plans SET state=$s WHERE id=$i", ("$s", state), ("$i", planId)));

    /// <summary>Records a human decision. Returns false if the plan was not awaiting a decision at commit time.</summary>
    public bool Decide(PlanRow plan, bool approve, string approverIdentity, DateTimeOffset expiresAt, AuditRecord audit) => database.Write(db =>
    {
        var current = GetPlan(db, plan.Id);
        if (current is null || current.State != "awaiting_approval" || current.Digest != plan.Digest) return false;
        var now = clock.GetUtcNow();
        // The nonce makes each approval record unique even for identical plans. It is never shown to the agent.
        db.Exec("INSERT INTO approvals(id, plan_id, plan_revision, plan_digest, approver_identity, requester_principal_id, nonce, issued_at, expires_at, status) VALUES ($i,$p,$rev,$d,$a,$req,$n,$iss,$exp,$s)",
            ("$i", "ap_" + Guid.NewGuid().ToString("N")), ("$p", plan.Id), ("$rev", plan.Revision), ("$d", plan.Digest), ("$a", approverIdentity), ("$req", plan.RequesterPrincipalId),
            ("$n", Convert.ToHexStringLower(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16))), ("$iss", now.Iso()), ("$exp", expiresAt.Iso()), ("$s", approve ? "granted" : "rejected"));
        db.Exec("UPDATE plans SET state=$s WHERE id=$i", ("$s", approve ? "approved" : "rejected"), ("$i", plan.Id));
        AuditStore.Append(db, audit, clock);
        return true;
    });

    public int RevokeApproval(string planId) => database.Write(db =>
    {
        var n = db.Exec("UPDATE approvals SET status='revoked' WHERE plan_id=$p AND status='granted'", ("$p", planId));
        if (n > 0) db.Exec("UPDATE plans SET state='rejected' WHERE id=$p AND state='approved'", ("$p", planId));
        return n;
    });

    public int RevokeAllPending() => database.Write(db =>
    {
        var n = db.Exec("UPDATE approvals SET status='revoked' WHERE status='granted'");
        db.Exec("UPDATE plans SET state='rejected' WHERE state='approved'");
        return n;
    });

    // ---------- acceptance ----------

    public enum AcceptOutcome { Accepted, AlreadyAccepted, IdempotencyConflict, ApprovalRequired, ApprovalExpired, ApprovalRevoked, PlanExpired, OperationConflict }

    /// <summary>
    /// One transaction: check the idempotency record, verify the approval is still granted and unexpired, take every
    /// lock, consume the approval, create the queued operation and its steps, and write the audit row. Either all of
    /// it commits or none of it does, so an approval can never be consumed twice or consumed without an operation.
    /// </summary>
    public (AcceptOutcome Outcome, string? OperationId) Accept(PlanRow plan, string principalId, string requestKey, string requestDigest, DateTimeOffset startBy, string ownerInstance, AuditRecord audit)
    {
        try
        {
            return database.Write<(AcceptOutcome, string?)>(db =>
            {
                var existing = FindIdempotent(db, principalId, "plan_execute", requestKey);
                if (existing is { } e)
                    return e.Digest == requestDigest ? (AcceptOutcome.AlreadyAccepted, e.Id) : (AcceptOutcome.IdempotencyConflict, null);

                var now = clock.GetUtcNow();
                var current = GetPlan(db, plan.Id);
                if (current is null || current.Digest != plan.Digest) return (AcceptOutcome.ApprovalRequired, null);
                var approval = GetApproval(db, plan.Id);
                if (current.State == "consumed" || approval?.Status == "consumed") return (AcceptOutcome.ApprovalRevoked, null);
                if (current.State == "expired" || current.ExpiresAt <= now) return (AcceptOutcome.PlanExpired, null);
                if (approval is null || current.State == "awaiting_approval") return (AcceptOutcome.ApprovalRequired, null);
                if (approval.Status is "revoked" or "rejected" || current.State == "rejected") return (AcceptOutcome.ApprovalRevoked, null);
                if (approval.Status == "expired" || approval.ExpiresAt <= now) return (AcceptOutcome.ApprovalExpired, null);
                if (approval.Status != "granted" || current.State != "approved" || approval.PlanDigest != current.Digest || approval.RequesterPrincipalId != principalId)
                    return (AcceptOutcome.ApprovalRequired, null);

                var doc = current.Document;
                var operationId = "op_" + Guid.NewGuid().ToString("N")[..20];

                if (db.Exec("UPDATE approvals SET status='consumed', consumed_by_operation_id=$o WHERE id=$a AND status='granted'", ("$o", operationId), ("$a", approval.Id)) != 1)
                    return (AcceptOutcome.ApprovalRevoked, null);
                db.Exec("UPDATE plans SET state='consumed' WHERE id=$p", ("$p", current.Id));

                db.Exec("INSERT INTO operations(id, plan_id, plan_revision, principal_id, approval_id, state, accepted_at, start_by, updated_at) VALUES ($i,$p,$rev,$pr,$a,'queued',$n,$sb,$n)",
                    ("$i", operationId), ("$p", current.Id), ("$rev", current.Revision), ("$pr", principalId), ("$a", approval.Id), ("$n", now.Iso()), ("$sb", startBy.Iso()));

                // Locks are inserted in a stable order after the operation row. A conflicting holder aborts the whole transaction.
                foreach (var domain in doc.LockDomains.Order(StringComparer.Ordinal))
                    db.Exec("INSERT INTO resource_locks(lock_domain, operation_id, owner_instance, acquired_at) VALUES ($d,$o,$w,$n)", ("$d", domain), ("$o", operationId), ("$w", ownerInstance), ("$n", now.Iso()));

                for (var i = 0; i < doc.Steps.Count; i++)
                    db.Exec("INSERT INTO operation_steps(operation_id, step_index, step_id, action, target_id, summary, state) VALUES ($o,$i,$s,$a,$t,$sum,'pending')",
                        ("$o", operationId), ("$i", i), ("$s", doc.Steps[i].Id), ("$a", doc.Steps[i].Action), ("$t", doc.Steps[i].TargetId), ("$sum", $"{doc.Steps[i].Action} on {doc.Steps[i].TargetId}"));

                InsertIdempotent(db, principalId, "plan_execute", requestKey, requestDigest, "operation", operationId);
                AuditStore.Append(db, audit with { OperationId = operationId }, clock);
                return (AcceptOutcome.Accepted, operationId);
            });
        }
        catch (SqliteException e) when (e.SqliteErrorCode == 19)
        {
            // A lock domain is already held (primary key conflict). The transaction rolled back: the approval is untouched.
            return (AcceptOutcome.OperationConflict, null);
        }
    }

    // ---------- operations ----------

    public OperationRow? GetOperation(string id) => database.Read(db => db.One($"SELECT {OperationColumns} FROM operations WHERE id=$i", MapOperation, ("$i", id)));

    public OperationRow? GetOperationByPlan(string planId) => database.Read(db => db.One($"SELECT {OperationColumns} FROM operations WHERE plan_id=$i", MapOperation, ("$i", planId)));

    public IReadOnlyList<OperationRow> ListOperations(bool onlyNonTerminal, int limit = 100) =>
        database.Read(db => db.Query($"SELECT {OperationColumns} FROM operations WHERE ($nt = 0 OR state IN ('queued','running','verifying','rolling_back')) ORDER BY accepted_at LIMIT $l", MapOperation, ("$nt", onlyNonTerminal ? 1 : 0), ("$l", limit)));

    public IReadOnlyList<StepRow> GetSteps(string operationId) =>
        database.Read(db => db.Query("SELECT operation_id, step_index, step_id, action, target_id, summary, state, started_at, finished_at FROM operation_steps WHERE operation_id=$o ORDER BY step_index", MapStep, ("$o", operationId)));

    public IReadOnlyList<AttemptRow> GetAttempts(string operationId) =>
        database.Read(db => db.Query("SELECT operation_id, step_index, attempt, intent_at, dispatched_at, provider_task_id, delivered, observed_result, verification FROM step_attempts WHERE operation_id=$o ORDER BY step_index, attempt",
            r => new AttemptRow(r.GetString(0), r.GetInt32(1), r.GetInt32(2), r.Time(3), r.TimeOrNull(4), r.Str(5), r.IsDBNull(6) ? null : r.GetInt64(6) != 0, r.Str(7), r.Str(8)), ("$o", operationId)));

    /// <summary>Optimistic state transition. Terminal states release the operation's locks in the same transaction.</summary>
    public OperationRow Transition(OperationRow op, string state, string? errorCode = null, string? verification = null, string? reconciliation = null, bool setStarted = false, DateTimeOffset? deadline = null, int? currentStep = null, AuditRecord? audit = null) =>
        database.Write(db =>
        {
            var now = clock.GetUtcNow();
            var terminal = PlanVocab.TerminalOperationStates.Contains(state);
            var n = db.Exec("""
                UPDATE operations SET state=$s, updated_at=$n, version=version+1,
                    last_error_code=COALESCE($e, last_error_code), verification_status=COALESCE($v, verification_status), reconciliation_status=COALESCE($r, reconciliation_status),
                    started_at=CASE WHEN $st=1 THEN $n ELSE started_at END, deadline_at=COALESCE($d, deadline_at), current_step=COALESCE($cs, current_step),
                    completed_at=CASE WHEN $t=1 THEN $n ELSE completed_at END
                WHERE id=$i AND version=$ver
                """,
                ("$s", state), ("$n", now.Iso()), ("$e", errorCode), ("$v", verification), ("$r", reconciliation), ("$st", setStarted ? 1 : 0), ("$d", deadline?.Iso()),
                ("$cs", currentStep), ("$t", terminal ? 1 : 0), ("$i", op.Id), ("$ver", op.Version));
            if (n != 1) throw new ConcurrencyException();
            if (terminal) db.Exec("DELETE FROM resource_locks WHERE operation_id=$o", ("$o", op.Id));
            if (audit is not null) AuditStore.Append(db, audit, clock);
            return db.One($"SELECT {OperationColumns} FROM operations WHERE id=$i", MapOperation, ("$i", op.Id))!;
        });

    /// <summary>Durable intent: the step and a new attempt row are recorded, with the pre-action observation, before anything is sent.</summary>
    public int RecordIntent(string operationId, int stepIndex, string preState, AuditRecord audit) => database.Write(db =>
    {
        var now = clock.GetUtcNow().Iso();
        var attempt = (int)(db.Scalar<long?>("SELECT MAX(attempt) FROM step_attempts WHERE operation_id=$o AND step_index=$i", ("$o", operationId), ("$i", stepIndex)) ?? 0) + 1;
        db.Exec("UPDATE operation_steps SET state='intent_recorded', started_at=COALESCE(started_at,$n) WHERE operation_id=$o AND step_index=$i", ("$n", now), ("$o", operationId), ("$i", stepIndex));
        db.Exec("INSERT INTO step_attempts(operation_id, step_index, attempt, intent_at, observed_result) VALUES ($o,$i,$a,$n,$pre)", ("$o", operationId), ("$i", stepIndex), ("$a", attempt), ("$n", now), ("$pre", preState));
        AuditStore.Append(db, audit, clock);
        return attempt;
    });

    public void RecordDispatch(string operationId, int stepIndex, int attempt, bool delivered, string? providerTaskId) => database.Write(db =>
    {
        var now = clock.GetUtcNow().Iso();
        db.Exec("UPDATE step_attempts SET dispatched_at=$n, delivered=$d, provider_task_id=$t WHERE operation_id=$o AND step_index=$i AND attempt=$a",
            ("$n", now), ("$d", delivered ? 1 : 0), ("$t", providerTaskId), ("$o", operationId), ("$i", stepIndex), ("$a", attempt));
        db.Exec("UPDATE operation_steps SET state=$s WHERE operation_id=$o AND step_index=$i", ("$s", delivered ? "verifying" : "dispatched"), ("$o", operationId), ("$i", stepIndex));
    });

    public void RecordStepResult(string operationId, int stepIndex, int attempt, string stepState, string verification) => database.Write(db =>
    {
        var now = clock.GetUtcNow().Iso();
        db.Exec("UPDATE step_attempts SET verification=$v WHERE operation_id=$o AND step_index=$i AND attempt=$a", ("$v", verification), ("$o", operationId), ("$i", stepIndex), ("$a", attempt));
        db.Exec("UPDATE operation_steps SET state=$s, finished_at=$n WHERE operation_id=$o AND step_index=$i", ("$s", stepState), ("$n", now), ("$o", operationId), ("$i", stepIndex));
    });

    public IReadOnlyList<string> HeldLocks() => database.Read(db => db.Query("SELECT lock_domain FROM resource_locks ORDER BY lock_domain", r => r.GetString(0)));

    public bool EmergencyStopEngaged
    {
        get => database.Read(db => db.Scalar<string>("SELECT value FROM meta WHERE key='emergency_stop'")) == "engaged";
        set => database.Write(db =>
        {
            if (value) db.Exec("INSERT INTO meta(key,value) VALUES ('emergency_stop','engaged') ON CONFLICT(key) DO UPDATE SET value='engaged'");
            else db.Exec("DELETE FROM meta WHERE key='emergency_stop'");
        });
    }
}
