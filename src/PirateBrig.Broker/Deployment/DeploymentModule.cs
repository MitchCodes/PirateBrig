using System.Text;
using System.Text.Json;
using PirateBrig.Broker.Dispatch;
using PirateBrig.Broker.Ipc;
using PirateBrig.Broker.Maintenance;
using PirateBrig.Broker.Persistence;
using PirateBrig.Core;

namespace PirateBrig.Broker.Deployment;

public sealed record ComposeProject(string Id, string ResourceId, string Name, bool Stateful, string? CurrentRevisionId, string? PreviousRevisionId);
public sealed record ComposeRevision(string ProjectId, string Id, string Digest, DateTimeOffset StagedAt, ComposeModel Model, IReadOnlyList<ComposeIssue> Issues, bool Valid, string Migration);
public sealed record BackupRepository(string Id, string ResourceId, string Provider, bool IsolatedRestoreTarget, int FreshnessHours);
public sealed record BackupRecord(string Id, string ResourceId, string RepositoryId, DateTimeOffset CreatedAt, string Status, long? SizeBytes, string VerificationMethod, string VerificationOutcome, DateTimeOffset? VerifiedAt, string ScopeSummary, DateTimeOffset? RetentionUntil, string Provenance);
public sealed record UpdateCandidate(string SubjectId, string ResourceId, string Scope, string CurrentVersion, string? CandidateVersion, string? CurrentDigest, string? CandidateDigest, string Status, string EvidenceSource, DateTimeOffset CheckedAt);

// Tool contracts
public sealed record ComposeValidateRequest(string ResourceId, string ProjectId, string RevisionId);
public sealed record ComposeValidateData(bool Valid, string RevisionDigest, IReadOnlyList<ComposeIssue> Issues, IReadOnlyList<string> ChangeSummary);
public sealed record UpdatesCheckRequest(string ResourceId, string Scope, string? SubjectId = null, int? Limit = null, string? Cursor = null);
public sealed record UpdateInfo(string SubjectId, string CurrentVersion, string Status, string EvidenceSource, DateTimeOffset CheckedAt, string? CandidateVersion = null, string? CurrentDigest = null, string? CandidateDigest = null);
public sealed record UpdatesCheckData(IReadOnlyList<UpdateInfo> Updates);
public sealed record BackupsListRequest(string ResourceId, string? RepositoryId = null, string? Since = null, string? Status = null, int? Limit = null, string? Cursor = null);
public sealed record BackupSummary(string Id, string ResourceId, string RepositoryId, DateTimeOffset CreatedAt, string Status, string VerificationStatus, long? SizeBytes = null);
public sealed record BackupsListData(IReadOnlyList<BackupSummary> Backups);
public sealed record BackupGetRequest(string ResourceId, string BackupId);
public sealed record BackupVerification(string Method, string Outcome, string ScopeSummary, DateTimeOffset? CompletedAt = null);
public sealed record BackupGetData(BackupSummary Backup, BackupVerification Verification, DateTimeOffset? RetentionUntil = null);
public sealed record MaintenanceReportRequest(string ResourceId, IReadOnlyList<string>? Sections = null, int? Limit = null);
public sealed record Finding(string Id, string Category, string Severity, string Summary, IReadOnlyList<string> EvidenceIds, string? SuggestedAction = null);
public sealed record MaintenanceReportData(IReadOnlyList<Finding> Findings, DateTimeOffset AsOf);

/// <summary>
/// Phase 4: staged immutable Compose revisions, backup evidence, update records, and their plan actions.
///
/// Scope note. Execution of compose.update, compose.rollback, backup.create and backup.verify exists only for
/// providers that implement <see cref="IDeploymentProvider"/>. In this build that is the synthetic fixture provider.
/// There is no real Compose or backup executor yet, so these actions cannot be planned against a real host.
/// </summary>
public sealed class DeploymentModule(BrokerRuntime rt, MaintenanceModule maintenance)
{
    private Database Db => rt.Database;

    public static void Attach(BrokerRuntime runtime, MaintenanceModule maintenance)
    {
        var module = new DeploymentModule(runtime, maintenance);
        runtime.Extensions[typeof(DeploymentModule)] = module;
        module.Register();
        runtime.EnabledPhase = Math.Max(runtime.EnabledPhase, 4);
        PirateBrig.Broker.Network.NetworkModule.Attach(runtime, maintenance);
        PirateBrig.Broker.Automation.ScheduleModule.Attach(runtime, module);
    }

    private void Register()
    {
        rt.Handlers["compose_validate"] = ComposeValidate;
        rt.Handlers["updates_check"] = UpdatesCheck;
        rt.Handlers["backups_list"] = BackupsList;
        rt.Handlers["backup_get"] = BackupGet;
        rt.Handlers["maintenance_report"] = MaintenanceReport;

        // Backup health exists only where backup evidence is recorded and the caller may read it. It reports what the
        // evidence proves: a backup that has not passed a checksum or restore test is never "healthy".
        rt.ReadTools.ExtraComponents["backup"] = (
            (call, resource) => call.Allowed(Permissions.BackupRead, resource) && ListBackups(resource.Id).Count > 0,
            (call, resource, _) =>
            {
                var latest = ListBackups(resource.Id).First();
                var status = latest.Status is "failed" or "partial" ? "unhealthy" : FreshVerifiedBackup(resource.Id) is not null ? "healthy" : "degraded";
                var summary = status switch { "healthy" => "a fresh backup has passed integrity verification", "unhealthy" => "the most recent backup did not complete successfully", _ => "no backup inside the freshness window has passed a checksum or restore test" };
                return Task.FromResult(new Health(status, [new HealthCheck("backup-evidence", status, summary, rt.Clock.GetUtcNow())], 0, false));
            });

        rt.Admin.Register("admin.compose.stage", AdminStage);
        rt.Admin.Unguarded.Add("admin.compose.stage");
        rt.Admin.Register("admin.backup.repository.add", AdminRepositoryAdd);
        rt.Admin.Register("admin.backup.record", AdminBackupRecord);
        rt.Admin.Register("admin.update.record", AdminUpdateRecord);

        var plans = maintenance.Plans;
        plans.Resolvers["compose.update"] = ResolveComposeUpdateAsync;
        plans.Resolvers["compose.rollback"] = ResolveComposeRollbackAsync;
        plans.Resolvers["backup.create"] = ResolveBackupCreateAsync;
        plans.Resolvers["backup.verify"] = ResolveBackupVerifyAsync;

        var compose = new ComposeExecutor(this, rt);
        maintenance.Worker.Executors["compose.update"] = compose;
        maintenance.Worker.Executors["compose.rollback"] = compose;
        var backup = new BackupExecutor(this, rt);
        maintenance.Worker.Executors["backup.create"] = backup;
        maintenance.Worker.Executors["backup.verify"] = backup;
    }

    // ---------------------------------------------------------------- storage

    public ComposeProject? GetProject(string id) => Db.Read(db => db.One("SELECT id, resource_id, name, stateful, current_revision_id, previous_revision_id FROM compose_projects WHERE id=$i",
        r => new ComposeProject(r.GetString(0), r.GetString(1), r.GetString(2), r.GetInt64(3) != 0, r.Str(4), r.Str(5)), ("$i", id)));

    public ComposeRevision? GetRevision(string projectId, string? id) => id is null ? null : Db.Read(db => db.One(
        "SELECT project_id, id, digest, staged_at, model_json, issues_json, valid, migration FROM compose_revisions WHERE project_id=$p AND id=$i",
        r => new ComposeRevision(r.GetString(0), r.GetString(1), r.GetString(2), r.Time(3), JsonSerializer.Deserialize<ComposeModel>(r.GetString(4), StrictJson.Output)!,
            JsonSerializer.Deserialize<List<ComposeIssue>>(r.GetString(5), StrictJson.Output)!, r.GetInt64(6) != 0, r.GetString(7)), ("$p", projectId), ("$i", id)));

    public void SetProjectRevision(string projectId, string current, string? previous) => Db.Write(db =>
        db.Exec("UPDATE compose_projects SET current_revision_id=$c, previous_revision_id=$p WHERE id=$i", ("$c", current), ("$p", previous), ("$i", projectId)));

    public BackupRepository? GetRepository(string id) => Db.Read(db => db.One("SELECT id, resource_id, provider, isolated_restore_target, freshness_hours FROM backup_repositories WHERE id=$i",
        r => new BackupRepository(r.GetString(0), r.GetString(1), r.GetString(2), r.GetInt64(3) != 0, r.GetInt32(4)), ("$i", id)));

    private const string BackupColumns = "id, resource_id, repository_id, created_at, status, size_bytes, verification_method, verification_outcome, verified_at, scope_summary, retention_until, provenance";

    private static BackupRecord MapBackup(Microsoft.Data.Sqlite.SqliteDataReader r) => new(r.GetString(0), r.GetString(1), r.GetString(2), r.Time(3), r.GetString(4), r.Long(5), r.GetString(6), r.GetString(7), r.TimeOrNull(8), r.GetString(9), r.TimeOrNull(10), r.GetString(11));

    public IReadOnlyList<BackupRecord> ListBackups(string resourceId) =>
        Db.Read(db => db.Query($"SELECT {BackupColumns} FROM backups WHERE resource_id=$r ORDER BY created_at DESC, id LIMIT 1000", MapBackup, ("$r", resourceId)));

    public BackupRecord? GetBackup(string id) => Db.Read(db => db.One($"SELECT {BackupColumns} FROM backups WHERE id=$i", MapBackup, ("$i", id)));

    public void UpsertBackup(BackupRecord b) => Db.Write(db => db.Exec($"""
        INSERT INTO backups({BackupColumns}) VALUES ($i,$r,$repo,$c,$s,$size,$vm,$vo,$va,$scope,$ret,$prov)
        ON CONFLICT(id) DO UPDATE SET status=$s, size_bytes=$size, verification_method=$vm, verification_outcome=$vo, verified_at=$va, scope_summary=$scope
        """, ("$i", b.Id), ("$r", b.ResourceId), ("$repo", b.RepositoryId), ("$c", b.CreatedAt.Iso()), ("$s", b.Status), ("$size", b.SizeBytes), ("$vm", b.VerificationMethod), ("$vo", b.VerificationOutcome),
        ("$va", b.VerifiedAt?.Iso()), ("$scope", b.ScopeSummary), ("$ret", b.RetentionUntil?.Iso()), ("$prov", b.Provenance)));

    public IReadOnlyList<UpdateCandidate> ListUpdates(string resourceId, string scope) =>
        Db.Read(db => db.Query("SELECT subject_id, resource_id, scope, current_version, candidate_version, current_digest, candidate_digest, status, evidence_source, checked_at FROM update_candidates WHERE resource_id=$r AND scope=$s ORDER BY subject_id",
            r => new UpdateCandidate(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.Str(4), r.Str(5), r.Str(6), r.GetString(7), r.GetString(8), r.Time(9)), ("$r", resourceId), ("$s", scope)));

    /// <summary>What a backup record proves. Each level is distinct; none is inferred from another.</summary>
    public static string VerificationStatus(BackupRecord b) => b.VerificationMethod == "none" ? "not_checked" : b.VerificationOutcome switch { "passed" => "verified", "failed" => "failed", _ => "unknown" };

    /// <summary>Newest successful backup inside the repository's freshness window whose integrity was actually checked and passed.</summary>
    public BackupRecord? FreshVerifiedBackup(string resourceId)
    {
        var now = rt.Clock.GetUtcNow();
        foreach (var b in ListBackups(resourceId))
        {
            var repo = GetRepository(b.RepositoryId);
            if (repo is null || b.Status != "successful") continue;
            if (now - b.CreatedAt > TimeSpan.FromHours(repo.FreshnessHours)) continue;
            // Creation succeeding, or metadata looking right, is not enough: a checksum or a restore test must have passed.
            if (b.VerificationMethod is "checksum" or "restore-test" && b.VerificationOutcome == "passed") return b;
        }
        return null;
    }

    // ---------------------------------------------------------------- administrative staging and records

    private sealed record StageParams(string ResourceId, string ProjectId, string RevisionId, string ComposeYaml, string Migration = "none", bool Stateful = true, IReadOnlyList<string>? AllowedPublicPorts = null);

    private object AdminStage(JsonElement p, IpcCaller caller)
    {
        // Deliberately not passed through the generic structure guard: the file is large and is validated by its own parser.
        var a = StrictJson.Read<StageParams>(p, "params");
        var resource = rt.Inventory.GetResource(Check.Id(a.ResourceId, "resourceId")) ?? throw new ToolException(ErrorCodes.NotFound);
        var projectId = Check.Id(a.ProjectId, "projectId"); var revisionId = Check.Id(a.RevisionId, "revisionId");
        var migration = Check.OneOf(a.Migration, "migration", new[] { "none", "reversible", "irreversible" });
        var allowed = (a.AllowedPublicPorts ?? []).ToHashSet(StringComparer.Ordinal);
        if (allowed.Any(x => !System.Text.RegularExpressions.Regex.IsMatch(x, "^[0-9]{1,5}/(tcp|udp)\\z"))) throw ToolException.Invalid("allowedPublicPorts");
        if (a.ComposeYaml is null || Encoding.UTF8.GetByteCount(a.ComposeYaml) > ComposeValidator.MaxBytes) throw ToolException.Invalid("composeYaml");

        var validation = ComposeValidator.Validate(a.ComposeYaml, allowed);
        var existing = GetProject(projectId);
        if (existing is not null && existing.ResourceId != resource.Id) throw ToolException.Invalid("projectId");
        // Revisions are immutable: the same id can only be staged again with identical content.
        if (GetRevision(projectId, revisionId) is { } prior)
        {
            if (prior.Digest != validation.Digest) throw ToolException.Invalid("revisionId");
            return new { projectId, revisionId, prior.Digest, prior.Valid, issues = prior.Issues, unchanged = true };
        }

        // The file can contain secrets, so it is kept encrypted under the broker identity and never returned.
        var dir = Path.Combine(rt.Options.DataDirectory, "compose");
        Directory.CreateDirectory(dir);
        File.WriteAllBytes(Path.Combine(dir, $"{projectId}.{revisionId}.bin"), rt.Protector.Protect(Encoding.UTF8.GetBytes(a.ComposeYaml)));

        Db.Write(db =>
        {
            if (existing is null)
                db.Exec("INSERT INTO compose_projects(id, resource_id, name, stateful) VALUES ($i,$r,$n,$s)", ("$i", projectId), ("$r", resource.Id), ("$n", projectId), ("$s", a.Stateful ? 1 : 0));
            db.Exec("INSERT INTO compose_revisions(project_id, id, digest, staged_at, staged_by, model_json, issues_json, valid, migration) VALUES ($p,$i,$d,$t,$by,$m,$iss,$v,$mig)",
                ("$p", projectId), ("$i", revisionId), ("$d", validation.Digest), ("$t", rt.Clock.GetUtcNow().Iso()), ("$by", caller.Identity),
                ("$m", JsonSerializer.Serialize(validation.Model, StrictJson.Output)), ("$iss", JsonSerializer.Serialize(validation.Issues, StrictJson.Output)), ("$v", validation.Valid ? 1 : 0), ("$mig", migration));
        });
        return new { projectId, revisionId, validation.Digest, validation.Valid, issues = validation.Issues, unchanged = false };
    }

    private sealed record RepositoryParams(string Id, string ResourceId, string Provider, bool IsolatedRestoreTarget = false, int FreshnessHours = 24);

    private object AdminRepositoryAdd(JsonElement p, IpcCaller caller)
    {
        var a = StrictJson.Read<RepositoryParams>(p, "params");
        if (rt.Inventory.GetResource(Check.Id(a.ResourceId, "resourceId")) is null) throw new ToolException(ErrorCodes.NotFound);
        if (a.FreshnessHours is < 1 or > 24 * 90) throw ToolException.Invalid("freshnessHours");
        Db.Write(db => db.Exec("INSERT INTO backup_repositories(id, resource_id, provider, isolated_restore_target, freshness_hours) VALUES ($i,$r,$p,$iso,$f)",
            ("$i", Check.Id(a.Id, "id")), ("$r", a.ResourceId), ("$p", Check.Id(a.Provider, "provider")), ("$iso", a.IsolatedRestoreTarget ? 1 : 0), ("$f", a.FreshnessHours)));
        return new { a.Id };
    }

    private sealed record BackupRecordParams(string Id, string ResourceId, string RepositoryId, string CreatedAt, string Status, string VerificationMethod = "none", string VerificationOutcome = "unknown",
        string? VerifiedAt = null, string ScopeSummary = "administrator-recorded evidence", long? SizeBytes = null, string? RetentionUntil = null);

    private object AdminBackupRecord(JsonElement p, IpcCaller caller)
    {
        var a = StrictJson.Read<BackupRecordParams>(p, "params");
        var repo = GetRepository(Check.Id(a.RepositoryId, "repositoryId")) ?? throw new ToolException(ErrorCodes.NotFound);
        if (repo.ResourceId != Check.Id(a.ResourceId, "resourceId")) throw ToolException.Invalid("repositoryId");
        UpsertBackup(new BackupRecord(Check.Id(a.Id, "id"), a.ResourceId, repo.Id, Check.Timestamp(a.CreatedAt, "createdAt"),
            Check.OneOf(a.Status, "status", new[] { "successful", "failed", "partial", "running", "unknown" }), a.SizeBytes is < 0 ? throw ToolException.Invalid("sizeBytes") : a.SizeBytes,
            Check.OneOf(a.VerificationMethod, "verificationMethod", new[] { "none", "metadata", "checksum", "restore-test" }),
            Check.OneOf(a.VerificationOutcome, "verificationOutcome", new[] { "passed", "failed", "unknown" }),
            a.VerifiedAt is null ? null : Check.Timestamp(a.VerifiedAt, "verifiedAt"), Check.Text(a.ScopeSummary, "scopeSummary", 512),
            a.RetentionUntil is null ? null : Check.Timestamp(a.RetentionUntil, "retentionUntil"), "admin"));
        return new { a.Id };
    }

    private sealed record UpdateRecordParams(string SubjectId, string ResourceId, string Scope, string CurrentVersion, string Status, string EvidenceSource, string? CandidateVersion = null, string? CurrentDigest = null, string? CandidateDigest = null);

    private static string? Digest(string? d, string field) =>
        d is null ? null : d.Length == 71 && d.StartsWith("sha256:", StringComparison.Ordinal) && d.AsSpan(7).ToString().All(char.IsAsciiHexDigitLower) ? d : throw ToolException.Invalid(field);

    private object AdminUpdateRecord(JsonElement p, IpcCaller caller)
    {
        var a = StrictJson.Read<UpdateRecordParams>(p, "params");
        if (rt.Inventory.GetResource(Check.Id(a.ResourceId, "resourceId")) is null) throw new ToolException(ErrorCodes.NotFound);
        Db.Write(db => db.Exec("""
            INSERT INTO update_candidates(subject_id, resource_id, scope, current_version, candidate_version, current_digest, candidate_digest, status, evidence_source, checked_at)
            VALUES ($s,$r,$sc,$cv,$nv,$cd,$nd,$st,$ev,$t)
            ON CONFLICT(subject_id) DO UPDATE SET current_version=$cv, candidate_version=$nv, current_digest=$cd, candidate_digest=$nd, status=$st, evidence_source=$ev, checked_at=$t
            """, ("$s", Check.Id(a.SubjectId, "subjectId")), ("$r", a.ResourceId), ("$sc", Check.OneOf(a.Scope, "scope", new[] { "container", "compose-project" })),
            ("$cv", Check.Text(a.CurrentVersion, "currentVersion", 128)), ("$nv", a.CandidateVersion is null ? null : Check.Text(a.CandidateVersion, "candidateVersion", 128)),
            ("$cd", Digest(a.CurrentDigest, "currentDigest")), ("$nd", Digest(a.CandidateDigest, "candidateDigest")),
            ("$st", Check.OneOf(a.Status, "status", new[] { "available", "current", "unknown" })), ("$ev", Check.Id(a.EvidenceSource, "evidenceSource")), ("$t", rt.Clock.GetUtcNow().Iso())));
        return new { a.SubjectId };
    }

    // ---------------------------------------------------------------- read tools

    private ComposeProject RequireProject(ToolCall call, Resource resource, string? projectId)
    {
        var project = GetProject(Check.Id(projectId, "projectId"));
        if (project is null || project.ResourceId != resource.Id || !call.Allowed(Permissions.WorkloadRead, resource, new ChildFacts(project.Id, project.Name)))
        {
            call.Denied = project is not null;
            throw new ToolException(ErrorCodes.NotFound);
        }
        call.ChildId = project.Id;
        return project;
    }

    private Task<object> ComposeValidate(ToolCall call, CancellationToken ct)
    {
        var req = StrictJson.Read<ComposeValidateRequest>(call.Args);
        var revisionId = Check.Id(req.RevisionId, "revisionId");
        var resource = rt.ReadTools.RequireResource(call, req.ResourceId, Permissions.ComposeValidate);
        var project = RequireProject(call, resource, req.ProjectId);
        var revision = GetRevision(project.Id, revisionId) ?? throw new ToolException(ErrorCodes.NotFound);
        var current = GetRevision(project.Id, project.CurrentRevisionId);
        // The stored result of the offline validation. Nothing is deployed, pulled or executed, and no file text is returned.
        return Task.FromResult<object>(new ComposeValidateData(revision.Valid, revision.Digest, revision.Issues, ComposeValidator.Diff(current?.Model, revision.Model)));
    }

    private Task<object> UpdatesCheck(ToolCall call, CancellationToken ct)
    {
        var req = StrictJson.Read<UpdatesCheckRequest>(call.Args);
        var scope = Check.OneOf(req.Scope, "scope", new[] { "container", "compose-project" });
        var subject = Check.OptionalId(req.SubjectId, "subjectId");
        var limit = Check.Range(req.Limit, "limit", 1, Limits.MaxPage, Limits.DefaultPage);
        var resource = rt.ReadTools.RequireResource(call, req.ResourceId, Permissions.UpdatesRead);

        var all = ListUpdates(resource.Id, scope)
            .Where(u => subject is null || u.SubjectId == subject)
            .Where(u => call.Allowed(Permissions.WorkloadRead, resource, new ChildFacts(u.SubjectId, null)))
            // A changed digest is reported as a candidate only. It says nothing about compatibility or security.
            .Select(u => new UpdateInfo(u.SubjectId, u.CurrentVersion, u.Status, u.EvidenceSource, u.CheckedAt, u.CandidateVersion, u.CurrentDigest, u.CandidateDigest)).ToList();
        if (subject is not null && all.Count == 0) throw new ToolException(ErrorCodes.NotFound);
        if (all.Count == 0) call.Warn("no_evidence", "No update evidence is recorded for this scope. Absence of a record does not mean the software is current.");
        var page = rt.ReadTools.Page(call, all, limit, req.Cursor, CursorCodec.FilterDigest(resource.Id, scope, subject, limit), 0, p => new UpdatesCheckData(p));
        return Task.FromResult<object>(new UpdatesCheckData(page));
    }

    private static BackupSummary Summarize(BackupRecord b) => new(b.Id, b.ResourceId, b.RepositoryId, b.CreatedAt, b.Status, VerificationStatus(b), b.SizeBytes);

    private Task<object> BackupsList(ToolCall call, CancellationToken ct)
    {
        var req = StrictJson.Read<BackupsListRequest>(call.Args);
        var repositoryId = Check.OptionalId(req.RepositoryId, "repositoryId");
        var status = Check.OptionalOneOf(req.Status, "status", new[] { "successful", "failed", "partial", "running" });
        var limit = Check.Range(req.Limit, "limit", 1, Limits.MaxPage, Limits.DefaultPage);
        var now = rt.Clock.GetUtcNow();
        var since = req.Since is null ? now.AddDays(-90) : Check.Timestamp(req.Since, "since");
        if (now - since > TimeSpan.FromDays(90)) throw ToolException.Invalid("since");
        var resource = rt.ReadTools.RequireResource(call, req.ResourceId, Permissions.BackupRead);
        if (repositoryId is not null && GetRepository(repositoryId)?.ResourceId != resource.Id) throw new ToolException(ErrorCodes.NotFound);

        var all = ListBackups(resource.Id).Where(b => b.CreatedAt >= since && (repositoryId is null || b.RepositoryId == repositoryId) && (status is null || b.Status == status)).Select(Summarize).ToList();
        var page = rt.ReadTools.Page(call, all, limit, req.Cursor, CursorCodec.FilterDigest(resource.Id, repositoryId, since.ToUnixTimeSeconds() / 60, status, limit), 0, p => new BackupsListData(p));
        return Task.FromResult<object>(new BackupsListData(page));
    }

    private Task<object> BackupGet(ToolCall call, CancellationToken ct)
    {
        var req = StrictJson.Read<BackupGetRequest>(call.Args);
        var backupId = Check.Id(req.BackupId, "backupId");
        var resource = rt.ReadTools.RequireResource(call, req.ResourceId, Permissions.BackupRead);
        var b = GetBackup(backupId);
        if (b is null || b.ResourceId != resource.Id) throw new ToolException(ErrorCodes.NotFound);
        if (b.VerificationMethod is "none" or "metadata") call.Warn("not_restore_tested", "This backup has not passed a checksum or restore test. A successful backup job does not establish that it can be restored.");
        return Task.FromResult<object>(new BackupGetData(Summarize(b), new BackupVerification(b.VerificationMethod, b.VerificationOutcome, b.ScopeSummary, b.VerifiedAt), b.RetentionUntil));
    }

    private Task<object> MaintenanceReport(ToolCall call, CancellationToken ct)
    {
        var req = StrictJson.Read<MaintenanceReportRequest>(call.Args);
        var all = new[] { "health", "updates", "backups", "known-issues" };
        var sections = Check.DistinctSet(req.Sections, "sections", all, 1, 4, all);
        var limit = Check.Range(req.Limit, "limit", 1, 50, 20);
        var resource = rt.ReadTools.RequireResource(call, req.ResourceId, Permissions.MaintenanceRead);
        var now = rt.Clock.GetUtcNow();
        var findings = new List<Finding>();
        var skipped = 0;

        // Each section needs its own underlying read permission. The report never widens scope.
        if (sections.Contains("health"))
        {
            if (!call.Allowed(Permissions.HealthRead, resource)) skipped++;
            else
            {
                var open = Db.Read(db => db.Query("SELECT id, category, severity, summary FROM findings WHERE resource_id=$r AND state='open' ORDER BY id DESC LIMIT 50",
                    r => new Finding("f_" + r.GetInt64(0), r.GetString(1), r.GetString(2), r.GetString(3), ["f_" + r.GetInt64(0)]), ("$r", resource.Id)));
                findings.AddRange(open);
                if (open.Count == 0) findings.Add(new Finding("health-none", "health", "info", "No open scheduled-observation findings are recorded. This is not a current health check; use health_get.", []));
            }
        }
        if (sections.Contains("updates"))
        {
            if (!call.Allowed(Permissions.UpdatesRead, resource)) skipped++;
            else
            {
                var updates = ListUpdates(resource.Id, "container").Concat(ListUpdates(resource.Id, "compose-project")).Where(u => call.Allowed(Permissions.WorkloadRead, resource, new ChildFacts(u.SubjectId, null))).ToList();
                foreach (var u in updates.Where(u => u.Status == "available"))
                    findings.Add(new Finding("upd-" + u.SubjectId, "updates", "warning", $"An update candidate is recorded for {u.SubjectId} (checked {u.CheckedAt:yyyy-MM-dd}).", [u.SubjectId], u.Scope == "compose-project" ? "compose.update" : null));
                foreach (var u in updates.Where(u => u.Status == "unknown"))
                    findings.Add(new Finding("upd-" + u.SubjectId, "updates", "info", $"Update status for {u.SubjectId} is unknown.", [u.SubjectId]));
                if (updates.Count == 0) findings.Add(new Finding("upd-none", "updates", "info", "No update evidence is recorded. Missing evidence is unknown, not current.", []));
            }
        }
        if (sections.Contains("backups"))
        {
            if (!call.Allowed(Permissions.BackupRead, resource)) skipped++;
            else
            {
                var backups = ListBackups(resource.Id);
                var latest = backups.FirstOrDefault();
                if (latest is null) findings.Add(new Finding("bak-none", "backups", "warning", "No backup evidence is recorded for this resource.", []));
                else
                {
                    if (latest.Status != "successful") findings.Add(new Finding("bak-" + latest.Id, "backups", "critical", $"The most recent backup {latest.Id} is {latest.Status}.", [latest.Id]));
                    if (FreshVerifiedBackup(resource.Id) is null) findings.Add(new Finding("bak-unverified", "backups", "warning", "No backup inside the freshness window has passed a checksum or restore test.", [latest.Id], "backup.verify"));
                    if (!backups.Any(b => b.VerificationMethod == "restore-test" && b.VerificationOutcome == "passed"))
                        findings.Add(new Finding("bak-norestore", "backups", "info", "No recorded backup has passed an isolated restore test.", []));
                }
            }
        }
        if (sections.Contains("known-issues"))
        {
            if (!call.Allowed(Permissions.ContextRead, resource)) skipped++;
            else
                foreach (var d in rt.Context.List("known-issues", null).Where(d => d.RelatedResourceIds.Contains(resource.Id)).Take(20))
                    findings.Add(new Finding(d.Id, "known-issues", "info", TextSanitizer.Clean(rt.Redactor.Redact(d.Title).Text, 256), [d.Id]));
        }
        if (skipped > 0) call.Warn("scope_limited", "Some sections were omitted because the caller lacks the underlying read permission.");
        if (findings.Count > limit) call.Truncated = true;
        // A report proposes nothing by itself: no plan is created and nothing is changed.
        return Task.FromResult<object>(new MaintenanceReportData(findings.Take(limit).ToList(), now));
    }

    // ---------------------------------------------------------------- plan resolvers

    private static void OnlyParameters(PlanParameters p, params string[] allowed)
    {
        var present = new Dictionary<string, object?>
        {
            ["workloadId"] = p.WorkloadId, ["serviceId"] = p.ServiceId, ["graceSeconds"] = p.GraceSeconds, ["projectId"] = p.ProjectId, ["revisionId"] = p.RevisionId,
            ["candidateDigest"] = p.CandidateDigest, ["repositoryId"] = p.RepositoryId, ["policyId"] = p.PolicyId, ["backupId"] = p.BackupId, ["method"] = p.Method, ["sourceOperationId"] = p.SourceOperationId,
            ["networkId"] = p.NetworkId, ["address"] = p.Address, ["mac"] = p.Mac, ["hostname"] = p.Hostname, ["reservationId"] = p.ReservationId, ["expectedRevision"] = p.ExpectedRevision,
        };
        foreach (var (name, value) in present)
            if (value is not null && !allowed.Contains(name)) throw ToolException.Invalid(name);
        foreach (var name in allowed)
            if (present[name] is null && name is not ("graceSeconds" or "hostname" or "address" or "mac")) throw ToolException.Invalid(name);
    }

    internal static void RequireOnly(PlanParameters p, params string[] allowed) => OnlyParameters(p, allowed);

    private IDeploymentProvider RequireDeploymentProvider(Resource resource, string capability)
    {
        var binding = rt.Observations.Find(resource, capability) ?? throw new ToolException(ErrorCodes.PlanNotSupported);
        return rt.DeploymentProviders.TryGetValue(binding.Provider.ProviderId, out var p) ? p : throw new ToolException(ErrorCodes.PlanNotSupported);
    }

    private async Task<ResolvedAction> ComposePlanAsync(ToolCall call, Resource resource, ComposeProject project, ComposeRevision target, string action, string reason, CancellationToken ct)
    {
        var provider = RequireDeploymentProvider(resource, "compose.control");
        // A revision that failed validation, or whose data migration cannot be undone, is never deployable through this path.
        if (!target.Valid) throw new ToolException(ErrorCodes.PreconditionFailed, "revision");
        if (action == "compose.update" && target.Migration == "irreversible") throw new ToolException(ErrorCodes.PreconditionFailed, "migration");

        var deployed = await provider.GetDeployedDigestAsync(resource.Id, project.Name, ct).ConfigureAwait(false);
        var current = GetRevision(project.Id, project.CurrentRevisionId);
        // The broker's record and the target must agree before a change is planned on top of them.
        if (current is not null && deployed != current.Digest) throw new ToolException(ErrorCodes.StateDrift);
        if (deployed == target.Digest) throw new ToolException(ErrorCodes.PreconditionFailed, "revision");

        var requirements = new List<string>();
        if (project.Stateful)
        {
            requirements.Add("a successful backup inside the repository freshness window that has passed a checksum or restore test");
            if (FreshVerifiedBackup(resource.Id) is null) throw new ToolException(ErrorCodes.PreconditionFailed, "backup");
        }

        var impact = new List<string> { $"{reason} of Compose project {project.Name} on {resource.Id} to revision {target.Id}; resource criticality is {resource.Criticality}" };
        impact.AddRange(ComposeValidator.Diff(current?.Model, target.Model));
        impact.Add("services in the project are recreated and are unavailable while that happens");
        impact.Add("application data and database schema are not changed back by any later revision change; restoring data is a separate reviewed workflow");

        var step = new PlanStepDocument("s1", action, project.Id, 300,
            ["the deployed revision is the one this plan was built on", "the target revision passed offline validation"], "the deployed revision digest equals the target revision digest");
        var extra = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["fromRevision"] = current?.Id ?? "", ["toRevision"] = target.Id, ["toDigest"] = target.Digest, ["projectId"] = project.Id,
        };
        return new ResolvedAction("compose-project", project.Id, project.Name, project.Name, new ChildFacts(project.Id, project.Name), "compose.control", 0, [step], [], impact,
            "re-read the deployed revision digest and require it to equal the target", "none automatic: a failed or partial rollout stops for human review; a separate approved rollback plan can return to the previous revision",
            deployed ?? "none", extra, requirements);
    }

    private async Task<ResolvedAction> ResolveComposeUpdateAsync(ToolCall call, Resource resource, PlanParameters p, CancellationToken ct)
    {
        OnlyParameters(p, "projectId", "revisionId");
        var project = RequireProject(call, resource, p.ProjectId);
        var revision = GetRevision(project.Id, Check.Id(p.RevisionId, "revisionId")) ?? throw new ToolException(ErrorCodes.NotFound);
        return await ComposePlanAsync(call, resource, project, revision, "compose.update", "update", ct).ConfigureAwait(false);
    }

    private async Task<ResolvedAction> ResolveComposeRollbackAsync(ToolCall call, Resource resource, PlanParameters p, CancellationToken ct)
    {
        OnlyParameters(p, "projectId", "sourceOperationId");
        var project = RequireProject(call, resource, p.ProjectId);
        // The rollback target comes from the broker's own record of a previous update, never from the caller.
        var source = maintenance.Store.GetOperation(Check.Id(p.SourceOperationId, "sourceOperationId"));
        var sourcePlan = source is null ? null : maintenance.Store.GetPlan(source.PlanId);
        var extra = sourcePlan?.Document.Extra;
        if (source is null || sourcePlan is null || sourcePlan.Action != "compose.update" || source.PrincipalId != call.Principal.Id || extra is null || extra.GetValueOrDefault("projectId") != project.Id)
            throw new ToolException(ErrorCodes.NotFound);
        var previous = GetRevision(project.Id, extra.GetValueOrDefault("fromRevision") is { Length: > 0 } from ? from : null) ?? throw new ToolException(ErrorCodes.PreconditionFailed, "sourceOperationId");
        return await ComposePlanAsync(call, resource, project, previous, "compose.rollback", "rollback", ct).ConfigureAwait(false);
    }

    private async Task<ResolvedAction> ResolveBackupCreateAsync(ToolCall call, Resource resource, PlanParameters p, CancellationToken ct)
    {
        OnlyParameters(p, "repositoryId", "policyId");
        var policy = Check.Id(p.PolicyId, "policyId");
        var repo = GetRepository(Check.Id(p.RepositoryId, "repositoryId"));
        if (repo is null || repo.ResourceId != resource.Id) throw new ToolException(ErrorCodes.NotFound);
        RequireDeploymentProvider(resource, "backup.control");
        await Task.CompletedTask.ConfigureAwait(false);
        var backupId = "b_" + Guid.NewGuid().ToString("N")[..16];
        var step = new PlanStepDocument("s1", "backup.create", backupId, 600, ["no backup with this id exists yet"], "a backup with this id exists and reports successful");
        return new ResolvedAction("backup", backupId, repo.Id, repo.Id, new ChildFacts(repo.Id, null), "backup.control", 0, [step], [$"resource:{resource.Id}/repository:{repo.Id}"],
            [$"run the registered backup job for repository {repo.Id} under policy {policy}", "the job reads application data and may hold a repository lock while it runs", "a successful job is not proof that the backup can be restored"],
            "the backup exists in the repository and reports successful", "none", "none", new Dictionary<string, string> { ["repositoryId"] = repo.Id, ["policyId"] = policy, ["backupId"] = backupId });
    }

    private async Task<ResolvedAction> ResolveBackupVerifyAsync(ToolCall call, Resource resource, PlanParameters p, CancellationToken ct)
    {
        OnlyParameters(p, "backupId", "method");
        var method = Check.OneOf(p.Method, "method", new[] { "checksum", "restore-test" });
        var backup = GetBackup(Check.Id(p.BackupId, "backupId"));
        if (backup is null || backup.ResourceId != resource.Id) throw new ToolException(ErrorCodes.NotFound);
        var repo = GetRepository(backup.RepositoryId)!;
        // A restore test needs an administrator-designated isolated destination. It never restores over production.
        if (method == "restore-test" && !repo.IsolatedRestoreTarget) throw new ToolException(ErrorCodes.PreconditionFailed, "method");
        var provider = RequireDeploymentProvider(resource, "backup.control");
        var facts = await provider.GetBackupAsync(resource.Id, backup.Id, ct).ConfigureAwait(false) ?? throw new ToolException(ErrorCodes.NotFound);
        var step = new PlanStepDocument("s1", "backup.verify", backup.Id, 1800, ["the backup exists in the repository"], $"a {method} result newer than this plan is recorded for the backup");
        return new ResolvedAction("backup", backup.Id, repo.Id, repo.Id, new ChildFacts(repo.Id, null), "backup.control", 0, [step], [$"resource:{resource.Id}/repository:{repo.Id}"],
            [$"run a {method} verification of backup {backup.Id}", "verification reads backup data, uses I/O and may hold a repository lock",
             method == "restore-test" ? "data is restored only to the isolated destination registered for this repository" : "a checksum verifies stored data, not that an application can start from it"],
            "a new verification result for the requested method is recorded", "none", facts.Status, new Dictionary<string, string> { ["repositoryId"] = repo.Id, ["backupId"] = backup.Id, ["method"] = method });
    }

    // ---------------------------------------------------------------- executors

    private sealed class ComposeExecutor(DeploymentModule module, BrokerRuntime rt) : IStepExecutor
    {
        private IDeploymentProvider Provider(PlanDocument doc) => rt.DeploymentProviders.TryGetValue(doc.ProviderId, out var p) ? p : throw new ProviderException(ErrorCodes.PlanNotSupported);

        public async Task<SubjectState> ObserveAsync(Resource resource, PlanDocument doc, PlanStepDocument step, CancellationToken ct) =>
            new(true, "deployed", await Provider(doc).GetDeployedDigestAsync(resource.Id, doc.NativeSubject, ct).ConfigureAwait(false) ?? "none", null, null);

        public bool PreconditionMet(PlanDocument doc, PlanStepDocument step, SubjectState state) => state.Fingerprint == doc.ExpectedFingerprint;

        public bool PostconditionMet(PlanDocument doc, PlanStepDocument step, SubjectState before, SubjectState after) => after.Fingerprint == doc.Extra!["toDigest"];

        public Task<StepDispatch> DispatchAsync(Resource resource, PlanDocument doc, PlanStepDocument step, CancellationToken ct)
        {
            // The revision is re-read from broker storage and must still carry the approved digest.
            var revision = module.GetRevision(doc.Extra!["projectId"], doc.Extra["toRevision"]);
            if (revision is null || !revision.Valid || revision.Digest != doc.Extra["toDigest"]) throw new ProviderException(ErrorCodes.StateDrift);
            return Provider(doc).ApplyRevisionAsync(resource.Id, doc.NativeSubject, revision.Digest, ct);
        }

        public void OnVerified(PlanDocument doc, PlanStepDocument step, SubjectState after) =>
            module.SetProjectRevision(doc.Extra!["projectId"], doc.Extra["toRevision"], doc.Extra["fromRevision"] is { Length: > 0 } f ? f : null);
    }

    private sealed class BackupExecutor(DeploymentModule module, BrokerRuntime rt) : IStepExecutor
    {
        private IDeploymentProvider Provider(PlanDocument doc) => rt.DeploymentProviders.TryGetValue(doc.ProviderId, out var p) ? p : throw new ProviderException(ErrorCodes.PlanNotSupported);

        public async Task<SubjectState> ObserveAsync(Resource resource, PlanDocument doc, PlanStepDocument step, CancellationToken ct)
        {
            var f = await Provider(doc).GetBackupAsync(resource.Id, doc.Extra!["backupId"], ct).ConfigureAwait(false);
            return f is null ? new SubjectState(false, "absent", "", null, null) : new SubjectState(true, f.Status, $"{f.VerificationMethod}:{f.VerificationOutcome}", null, f.VerifiedAt);
        }

        public bool PreconditionMet(PlanDocument doc, PlanStepDocument step, SubjectState state) => step.Action == "backup.create" ? !state.Exists : state.Exists;

        public bool PostconditionMet(PlanDocument doc, PlanStepDocument step, SubjectState before, SubjectState after)
        {
            if (step.Action == "backup.create") return after.Exists && after.State == "successful";
            // The verification job counts as done when a result for the requested method, newer than before, is recorded.
            // Whether the result is "passed" or "failed" is evidence about the backup, kept separately from job completion.
            return after.Exists && after.Fingerprint.StartsWith(doc.Extra!["method"] + ":", StringComparison.Ordinal) && !after.Fingerprint.EndsWith(":unknown", StringComparison.Ordinal)
                && after.Since is { } a && (before.Since is not { } b || a > b);
        }

        public Task<StepDispatch> DispatchAsync(Resource resource, PlanDocument doc, PlanStepDocument step, CancellationToken ct) => step.Action == "backup.create"
            ? Provider(doc).CreateBackupAsync(resource.Id, doc.Extra!["repositoryId"], doc.Extra["backupId"], ct)
            : Provider(doc).VerifyBackupAsync(resource.Id, doc.Extra!["backupId"], doc.Extra["method"], ct);

        public void OnVerified(PlanDocument doc, PlanStepDocument step, SubjectState after)
        {
            var id = doc.Extra!["backupId"];
            var parts = after.Fingerprint.Split(':');
            var existing = module.GetBackup(id);
            module.UpsertBackup(existing is null
                ? new BackupRecord(id, doc.ResourceId, doc.Extra["repositoryId"], rt.Clock.GetUtcNow(), after.State, null, "none", "unknown", null, "created by approved backup.create plan", null, "broker")
                : existing with { VerificationMethod = parts[0], VerificationOutcome = parts.Length > 1 ? parts[1] : "unknown", VerifiedAt = after.Since, ScopeSummary = $"{parts[0]} verification run by approved plan" });
        }
    }
}
