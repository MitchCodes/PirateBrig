using System.Diagnostics;
using System.Text.Json;
using PirateBrig.Broker.Dispatch;
using PirateBrig.Broker.Ipc;
using PirateBrig.Broker.Persistence;
using PirateBrig.Broker.Secrets;
using PirateBrig.Core;
using Microsoft.Extensions.Logging;

namespace PirateBrig.Broker.Admin;

public static class AdminMethods
{
    public const string Status = "admin.status";
    public const string InventoryImport = "admin.inventory.import";
    public const string InventoryExport = "admin.inventory.export";
    public const string ResourceSetEnabled = "admin.resource.set_enabled";
    public const string TrustRotate = "admin.trust.rotate";
    public const string PrincipalAdd = "admin.principal.add";
    public const string PrincipalList = "admin.principal.list";
    public const string PrincipalSetStatus = "admin.principal.set_status";
    public const string PolicyAdd = "admin.policy.add";
    public const string PolicyRemove = "admin.policy.remove";
    public const string PolicyList = "admin.policy.list";
    public const string PolicyGrantRole = "admin.policy.grant_role";
    public const string CredentialRegister = "admin.credential.register";
    public const string CredentialRevoke = "admin.credential.revoke";
    public const string CredentialList = "admin.credential.list";
    public const string LogPolicySet = "admin.logpolicy.set";
    public const string ContextPut = "admin.context.put";
    public const string AuditExport = "admin.audit.export";
    public const string AuditPurge = "admin.audit.purge";
    public const string StateBackup = "admin.state.backup";
    public const string EmergencyStop = "admin.emergency.stop";
}

public sealed record InventoryImportParams(InventoryDocument Document, long? ExpectedRevision = null, bool DryRun = false);
public sealed record InventoryExportParams(string Profile = "full");
public sealed record SetEnabledParams(string ResourceId, bool Enabled);
public sealed record TrustRotateParams(string TrustProfileId, IReadOnlyList<string> Fingerprints, string Provenance);
public sealed record PrincipalAddParams(string Id, string Sid);
public sealed record PrincipalStatusParams(string Id, string Status);
public sealed record PolicyAddParams(PolicyRule Rule);
public sealed record PolicyRemoveParams(string Id);
public sealed record PolicyListParams(string? PrincipalId = null);
public sealed record GrantRoleParams(string PrincipalId, string Role, string ResourceSelector, bool IncludeLogs = false);
public sealed record CredentialRegisterParams(string Reference, string Kind, string Username, string SecretBase64, string? ExpiresAt = null);
public sealed record CredentialRefParams(string Reference);
public sealed record LogPolicyParams(string ResourceId, string Source, bool Enabled);
public sealed record ContextPutParams(string Id, string Kind, string Title, string Summary, IReadOnlyList<string>? RelatedResourceIds = null, string Provenance = "admin");
public sealed record AuditExportParams(string Since, string? Until = null, int Limit = 1000);
public sealed record AuditPurgeParams(int OlderThanDays);
public sealed record EmptyParams();

public static class RoleBundles
{
    public static readonly IReadOnlyList<string> Observer =
    [
        Permissions.InventoryRead, Permissions.TopologyRead, Permissions.PolicySummaryRead, Permissions.HealthRead, Permissions.ConnectivityTest,
        Permissions.MetricsRead, Permissions.WorkloadRead, Permissions.ServiceRead, Permissions.AuditRead, Permissions.ContextRead,
        Permissions.BackupRead, Permissions.UpdatesRead, Permissions.MaintenanceRead, Permissions.ComposeValidate, Permissions.BackupPolicyRead,
    ];

    /// <summary>Operators may plan and submit the restart family. Every submission still needs an independent human approval.</summary>
    public static readonly IReadOnlyList<string> OperatorExtra =
    [
        Permissions.PlanCreate, Permissions.PlanRead, Permissions.PlanExecute, Permissions.OperationRead,
        Permissions.ContainerRestart, Permissions.ContainerStart, Permissions.ContainerStop,
        Permissions.ServiceRestart, Permissions.ServiceStart, Permissions.ServiceStop,
    ];
}

/// <summary>
/// The human administrative channel. Reachable only through the admin pipe, whose ACL and SID check exclude agent
/// identities in a secure installation. Nothing here is exposed as an MCP tool.
/// </summary>
public sealed class AdminDispatcher(
    BrokerOptions options, Database database, InventoryStore inventory, SecurityStore security, AuditStore audit, CredentialStore credentials,
    ContextStore context, LogPolicy logPolicy, IReadOnlyDictionary<string, IObservationProvider> providers, TimeProvider clock, ILogger log,
    Func<object> status, AdminAuth auth)
{
    public delegate object AdminHandler(JsonElement p, IpcCaller caller);
    private readonly Dictionary<string, AdminHandler> _extra = new(StringComparer.Ordinal);
    private readonly Lock _sealGate = new();

    /// <summary>Methods whose payload is a document or secret validated by its own parser instead of the generic structure guard.</summary>
    public HashSet<string> Unguarded { get; } = new(StringComparer.Ordinal) { AdminMethods.InventoryImport, AdminMethods.CredentialRegister };

    public void Register(string method, AdminHandler handler) => _extra[method] = handler;

    /// <summary>A handler that waits on a provider. It must not change sealed configuration: it runs outside the seal lock.</summary>
    public delegate Task<object> AsyncAdminHandler(JsonElement p, IpcCaller caller, CancellationToken ct);
    private readonly Dictionary<string, AsyncAdminHandler> _async = new(StringComparer.Ordinal);
    public void RegisterAsync(string method, AsyncAdminHandler handler) => _async[method] = handler;

    private async Task<IpcResponse> HandleReadOnlyAsync(string rid, IpcCaller caller, string method, AsyncAdminHandler handler, IpcRequest request, long started, CancellationToken ct)
    {
        try
        {
            StrictJson.Guard(request.Params);
            var result = await handler(request.Params, caller, ct).ConfigureAwait(false);
            Audit(rid, caller, method, "allowed", "success", null, started, null);
            return new IpcResponse(rid, true, StrictJson.Write(result));
        }
        catch (ToolException e)
        {
            Audit(rid, caller, method, "allowed", "failure", e.Code, started, null);
            return Fail(rid, e);
        }
        catch (OperationCanceledException)
        {
            Audit(rid, caller, method, "allowed", "failure", ErrorCodes.Timeout, started, null);
            return Fail(rid, new ToolException(ErrorCodes.Timeout));
        }
        catch (Exception e)
        {
            log.LogError("admin method {Method} failed with {Type}", method, e.GetType().Name);
            Audit(rid, caller, method, "allowed", "failure", ErrorCodes.InternalError, started, null);
            return Fail(rid, new ToolException(ErrorCodes.InternalError));
        }
    }

    public Task<IpcResponse> HandleAsync(IpcCaller caller, IpcRequest request, CancellationToken ct)
    {
        var started = Stopwatch.GetTimestamp();
        var rid = request.RequestId;
        var method = request.Method.Length <= 64 ? TextSanitizer.Clean(request.Method, 64) : "invalid";

        // The pipe ACL already excludes other identities. This second check keeps authority tied to configuration.
        if (!options.AdminSids.Contains(caller.Identity, StringComparer.OrdinalIgnoreCase))
        {
            Audit(rid, caller, method, "denied", "denied", ErrorCodes.Unauthorized, started, null);
            return Task.FromResult(Fail(rid, new ToolException(ErrorCodes.Unauthorized)));
        }

        // A remote client's token is not an administrative credential.
        if (request.ClientToken is not null) return Task.FromResult(Fail(rid, ToolException.Invalid("clientToken")));

        // Password authentication (ADR 025). Only these three methods work without a session.
        if (request.Method is "admin.auth.state" or "admin.auth.initialize" or "admin.auth.login")
            return Task.FromResult(HandleAuth(rid, caller, method, request, started));
        if (!auth.Validate(request.Session))
        {
            Audit(rid, caller, method, "denied", "denied", ErrorCodes.Unauthorized, started, null);
            return Task.FromResult(Fail(rid, new ToolException(ErrorCodes.Unauthorized)));
        }

        if (_async.TryGetValue(request.Method, out var waiting)) return HandleReadOnlyAsync(rid, caller, method, waiting, request, started, ct);

        try
        {
            if (!Unguarded.Contains(request.Method))
                StrictJson.Guard(request.Params);
            string? resourceId = null;
            object result;
            // One administrative call at a time: the seal is compared before the call and rewritten after it, so a
            // change made outside this channel during a session is reported instead of being sealed over.
            lock (_sealGate)
            {
            auth.CheckSeal(request.Session!);
            result = request.Method switch
            {
                "admin.auth.logout" => Do(() => auth.Logout(request.Session!)),
                "admin.auth.change_password" => Do(() => { var a = StrictJson.Read<ChangePasswordParams>(request.Params, "params"); auth.ChangePassword(request.Session!, a.CurrentPassword, a.NewPassword); }),
                "admin.auth.reseal" => Do(() => auth.Reseal(request.Session!)),
                "admin.auth.session" => new { authenticated = true, idleTimeoutSeconds = (int)AdminAuth.IdleTimeout.TotalSeconds, sealStatus = auth.ModifiedGroups.Count == 0 ? "intact" : "modified", modifiedGroups = auth.ModifiedGroups },
                "admin.settings.get" => SettingsStore.Get(database, options),
                "admin.settings.set" => Do(() => SettingsStore.Set(database, StrictJson.Read<SettingsParams>(request.Params, "params").Values)),
                _ => Dispatch(request.Method, request.Params, caller, out resourceId),
            };
            // Refresh the tamper seal so only changes made outside this channel show up as modifications.
            if (request.Method is not ("admin.auth.logout" or "admin.auth.change_password")) auth.SealAfterChange(request.Session!);
            }
            Audit(rid, caller, method, "allowed", "success", null, started, resourceId);
            return Task.FromResult(new IpcResponse(rid, true, StrictJson.Write(result)));
        }
        catch (InventoryImportException e)
        {
            Audit(rid, caller, method, "allowed", "failure", ErrorCodes.InvalidArgument, started, null);
            // Validation paths contain only field paths and fixed reasons, so they are safe to return to the administrator.
            return Task.FromResult(new IpcResponse(rid, false, StrictJson.Write(new { errors = e.Errors.Take(100) }), new ToolException(ErrorCodes.InvalidArgument).ToError(rid)));
        }
        catch (ToolException e)
        {
            Audit(rid, caller, method, "allowed", "failure", e.Code, started, null);
            return Task.FromResult(Fail(rid, e));
        }
        catch (Microsoft.Data.Sqlite.SqliteException e) when (e.SqliteErrorCode == 19)
        {
            Audit(rid, caller, method, "allowed", "failure", ErrorCodes.InvalidArgument, started, null);
            return Task.FromResult(Fail(rid, ToolException.Invalid("conflict")));
        }
        catch (Exception e)
        {
            log.LogError("admin method {Method} failed with {Type}", method, e.GetType().Name);
            Audit(rid, caller, method, "allowed", "failure", ErrorCodes.InternalError, started, null);
            return Task.FromResult(Fail(rid, new ToolException(ErrorCodes.InternalError)));
        }
    }

    private sealed record PasswordParams(string Password);
    private sealed record ChangePasswordParams(string CurrentPassword, string NewPassword);
    private sealed record SettingsParams(IReadOnlyDictionary<string, int> Values);

    private static object Do(Action action) { action(); return new { ok = true }; }

    /// <summary>Every method this channel serves, for tests that prove none works without a session.</summary>
    public IReadOnlyCollection<string> KnownMethods => typeof(AdminMethods).GetFields().Select(f => (string)f.GetRawConstantValue()!)
        .Concat(_extra.Keys).Concat(_async.Keys).Concat(["admin.auth.session", "admin.auth.logout", "admin.auth.change_password", "admin.auth.reseal", "admin.settings.get", "admin.settings.set"]).Distinct().Order(StringComparer.Ordinal).ToList();

    private IpcResponse HandleAuth(string rid, IpcCaller caller, string method, IpcRequest request, long started)
    {
        try
        {
            object result;
            switch (request.Method)
            {
                case "admin.auth.state":
                    result = new { initialized = auth.Initialized, retryAfterSeconds = auth.RetryAfterSeconds };
                    return new IpcResponse(rid, true, StrictJson.Write(result));
                case "admin.auth.initialize":
                    auth.Initialize(StrictJson.Read<PasswordParams>(request.Params, "params").Password);
                    result = new { initialized = true };
                    break;
                default:
                    result = auth.Login(StrictJson.Read<PasswordParams>(request.Params, "params").Password);
                    break;
            }
            Audit(rid, caller, method, "allowed", "success", null, started, null);
            return new IpcResponse(rid, true, StrictJson.Write(result));
        }
        catch (ToolException e)
        {
            // Failed and delayed logins are recorded. The password itself never is.
            Audit(rid, caller, method, e.Code == ErrorCodes.Unauthorized ? "denied" : "allowed", e.Code == ErrorCodes.Unauthorized ? "denied" : "failure", e.Code, started, null);
            return Fail(rid, e);
        }
    }

    private object Dispatch(string method, JsonElement p, IpcCaller caller, out string? resourceId)
    {
        resourceId = null;
        switch (method)
        {
            case AdminMethods.Status:
                return status();

            case AdminMethods.InventoryImport:
            {
                var a = StrictJson.Read<InventoryImportParams>(p, "params");
                return inventory.Import(a.Document, caller.Identity, a.ExpectedRevision, a.DryRun, credentials.References(), providers.Keys.ToHashSet(StringComparer.Ordinal));
            }
            case AdminMethods.InventoryExport:
            {
                var a = StrictJson.Read<InventoryExportParams>(p, "params");
                var profile = Check.OneOf(a.Profile, "profile", new[] { "full", "agent" });
                return new { schemaVersion = 1, revision = inventory.Revision, generatedAt = clock.GetUtcNow(), profile, document = inventory.Export(profile == "agent") };
            }
            case AdminMethods.ResourceSetEnabled:
            {
                var a = StrictJson.Read<SetEnabledParams>(p, "params");
                resourceId = Check.Id(a.ResourceId, "resourceId");
                inventory.SetEnabled(resourceId, a.Enabled);
                return new { resourceId, a.Enabled, revision = inventory.Revision };
            }
            case AdminMethods.TrustRotate:
            {
                var a = StrictJson.Read<TrustRotateParams>(p, "params");
                var doc = new InventoryDocument(1, null, [new ImportTrustProfile(a.TrustProfileId, inventory.GetTrust(Check.Id(a.TrustProfileId, "trustProfileId"))?.Kind ?? throw new ToolException(ErrorCodes.NotFound), a.Fingerprints, a.Provenance)]);
                var errors = InventoryValidator.Validate(doc, new HashSet<string>(), new HashSet<string>());
                if (errors.Count > 0) throw new InventoryImportException(errors);
                inventory.RotateTrust(a.TrustProfileId, a.Fingerprints, a.Provenance);
                return new { a.TrustProfileId, revision = inventory.Revision };
            }
            case AdminMethods.PrincipalAdd:
            {
                var a = StrictJson.Read<PrincipalAddParams>(p, "params");
                Check.Id(a.Id, "id");
                if (!LocalIdentity.IsValid(a.Sid)) throw ToolException.Invalid("sid");
                // An identity that can approve must never also be an agent principal, outside explicit development mode.
                if (!options.SingleAccountMode && options.AdminSids.Contains(a.Sid, StringComparer.OrdinalIgnoreCase)) throw ToolException.Invalid("sid");
                if (!options.AgentSids.Contains(a.Sid, StringComparer.OrdinalIgnoreCase)) throw ToolException.Invalid("sid");
                security.AddPrincipal(a.Id, a.Sid);
                return new { a.Id, policyVersion = security.PolicyVersion };
            }
            case AdminMethods.PrincipalList:
                return new { principals = security.ListPrincipals() };
            case AdminMethods.PrincipalSetStatus:
            {
                var a = StrictJson.Read<PrincipalStatusParams>(p, "params");
                security.SetStatus(Check.Id(a.Id, "id"), Check.OneOf(a.Status, "status", new[] { "active", "disabled" }));
                return new { a.Id, a.Status, policyVersion = security.PolicyVersion };
            }
            case AdminMethods.PolicyAdd:
            {
                var a = StrictJson.Read<PolicyAddParams>(p, "params");
                if (PolicyEvaluator.ValidateRule(a.Rule) is { } bad) throw ToolException.Invalid(bad);
                if (security.Get(a.Rule.PrincipalId) is null) throw ToolException.Invalid("principalId");
                security.AddRule(a.Rule);
                return new { a.Rule.Id, policyVersion = security.PolicyVersion };
            }
            case AdminMethods.PolicyRemove:
            {
                var a = StrictJson.Read<PolicyRemoveParams>(p, "params");
                if (!security.RemoveRule(Check.Id(a.Id, "id"))) throw new ToolException(ErrorCodes.NotFound);
                return new { a.Id, policyVersion = security.PolicyVersion };
            }
            case AdminMethods.PolicyList:
            {
                var a = StrictJson.Read<PolicyListParams>(p, "params");
                return new { rules = security.ListRules(Check.OptionalId(a.PrincipalId, "principalId")), policyVersion = security.PolicyVersion };
            }
            case AdminMethods.PolicyGrantRole:
            {
                var a = StrictJson.Read<GrantRoleParams>(p, "params");
                var role = Check.OneOf(a.Role, "role", new[] { "observer", "operator" });
                if (security.Get(Check.Id(a.PrincipalId, "principalId")) is null) throw ToolException.Invalid("principalId");
                var actions = RoleBundles.Observer.ToList();
                if (a.IncludeLogs) actions.Add(Permissions.LogsRead);
                if (role == "operator") actions.AddRange(RoleBundles.OperatorExtra);
                var created = new List<string>();
                var suffix = Guid.NewGuid().ToString("N")[..8];
                foreach (var action in actions)
                {
                    var rule = new PolicyRule($"{a.PrincipalId}.{action}.{suffix}"[..Math.Min(128, a.PrincipalId.Length + action.Length + 10)], a.PrincipalId, "allow", action, a.ResourceSelector, "*", true);
                    if (PolicyEvaluator.ValidateRule(rule) is { } bad) throw ToolException.Invalid(bad);
                    security.AddRule(rule);
                    created.Add(rule.Id);
                }
                return new { created, policyVersion = security.PolicyVersion };
            }
            case AdminMethods.CredentialRegister:
            {
                var a = StrictJson.Read<CredentialRegisterParams>(p, "params");
                byte[] secret;
                try { secret = Convert.FromBase64String(a.SecretBase64); }
                catch (FormatException) { throw ToolException.Invalid("secretBase64"); }
                var expires = a.ExpiresAt is null ? (DateTimeOffset?)null : Check.Timestamp(a.ExpiresAt, "expiresAt");
                credentials.Register(a.Reference, a.Kind, a.Username, secret, expires);
                // Only the opaque reference and status are returned. The secret is never echoed.
                return new { a.Reference, status = "active" };
            }
            case AdminMethods.CredentialRevoke:
            {
                var a = StrictJson.Read<CredentialRefParams>(p, "params");
                credentials.Revoke(Check.Id(a.Reference, "reference"));
                return new { a.Reference, status = "revoked" };
            }
            case AdminMethods.CredentialList:
                return new { credentials = credentials.List() };
            case AdminMethods.LogPolicySet:
            {
                var a = StrictJson.Read<LogPolicyParams>(p, "params");
                resourceId = Check.Id(a.ResourceId, "resourceId");
                if (inventory.GetResource(resourceId) is null) throw new ToolException(ErrorCodes.NotFound);
                logPolicy.Set(resourceId, Check.OneOf(a.Source, "source", Vocab.LogSources), a.Enabled);
                return new { resourceId, a.Source, a.Enabled };
            }
            case AdminMethods.ContextPut:
            {
                var a = StrictJson.Read<ContextPutParams>(p, "params");
                var kind = Check.OneOf(a.Kind, "kind", new[] { "runbooks", "backup-policy", "maintenance-policy", "incidents", "known-issues" });
                var provenance = Check.OneOf(a.Provenance, "provenance", new[] { "admin", "verified-observation", "unreviewed-external" });
                var related = a.RelatedResourceIds ?? [];
                if (related.Count > 50 || related.Any(r => inventory.GetResource(Check.Id(r, "relatedResourceIds")) is null)) throw ToolException.Invalid("relatedResourceIds");
                context.Put(Check.Id(a.Id, "id"), kind, Check.Text(a.Title, "title", 256), provenance, Check.Text(a.Summary, "summary", 4096), related);
                return new { a.Id };
            }
            case AdminMethods.AuditExport:
            {
                var a = StrictJson.Read<AuditExportParams>(p, "params");
                var now = clock.GetUtcNow();
                var (since, until) = Check.TimeRange(a.Since, a.Until, now, TimeSpan.FromDays(366));
                var limit = Check.Range(a.Limit, "limit", 1, 5000, 1000);
                var rows = audit.Query(since, until, null, null, null, audit.MaxSeq(), 0, limit);
                return new { generatedAt = now, count = rows.Count, events = rows };
            }
            case AdminMethods.AuditPurge:
            {
                var a = StrictJson.Read<AuditPurgeParams>(p, "params");
                if (a.OlderThanDays < 30) throw ToolException.Invalid("olderThanDays");
                return new { purged = audit.Purge(clock.GetUtcNow().AddDays(-a.OlderThanDays)) };
            }
            case AdminMethods.StateBackup:
            {
                var dir = Path.Combine(options.DataDirectory, "backups");
                Directory.CreateDirectory(dir);
                var file = Path.Combine(dir, $"state-{clock.GetUtcNow():yyyyMMdd'T'HHmmss'Z'}.db");
                database.BackupTo(file);
                // Credential blobs are deliberately not part of this backup; they are protected and recovered separately.
                return new { file = Path.GetFileName(file), integrity = database.IntegrityCheck(), includesCredentialMaterial = false };
            }
            default:
                if (_extra.TryGetValue(method, out var handler)) return handler(p, caller);
                throw ToolException.Invalid("method");
        }
    }

    private void Audit(string rid, IpcCaller caller, string method, string authorization, string outcome, string? error, long started, string? resourceId)
    {
        try
        {
            // The administrator's SID is recorded as the actor. Parameters are never stored for admin calls: they can hold secrets.
            audit.Append(new AuditRecord(rid, "admin", "admin:" + caller.Identity, method, null, resourceId, null, null, security.PolicyVersion, authorization, outcome, error,
                Stopwatch.GetElapsedTime(started).TotalMilliseconds, null, $"{method} {outcome}"));
        }
        catch (Exception e)
        {
            log.LogError("admin audit write failed with {Type}", e.GetType().Name);
        }
    }

    private static IpcResponse Fail(string requestId, ToolException e) => new(requestId, false, null, e.ToError(requestId));
}
