using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using PirateBrig.Broker.Ipc;
using PirateBrig.Broker.Persistence;
using PirateBrig.Core;
using Microsoft.Extensions.Logging;

namespace PirateBrig.Broker.Dispatch;

/// <summary>Per-call state. Handlers record what they touched so the audit row reflects the authorized target, not caller text.</summary>
public sealed class ToolCall
{
    public required Principal Principal { get; init; }
    public required IReadOnlyList<PolicyRule> Rules { get; init; }
    public required string RequestId { get; init; }
    public required string Tool { get; init; }
    public required JsonElement Args { get; init; }
    public required long PolicyVersion { get; init; }

    public List<Warning> Warnings { get; } = [];
    public bool Truncated { get; set; }
    public string? NextCursor { get; set; }
    public string? Action { get; set; }
    public string? ResourceId { get; set; }
    public string? ChildId { get; set; }
    public string? OperationId { get; set; }
    public bool Denied { get; set; }

    public bool Allowed(string action, Resource? resource, ChildFacts? child = null) =>
        PolicyEvaluator.Evaluate(Principal, Rules, action, resource is null ? null : new ResourceFacts(resource.Id, resource.Tags), child).Allowed;

    public bool AllowedForSomeChild(string action, Resource resource) =>
        PolicyEvaluator.AllowedForSomeChild(Principal, Rules, action, new ResourceFacts(resource.Id, resource.Tags));

    public void Warn(string code, string message) => Warnings.Add(new Warning(code, message));
}

public delegate Task<object> ToolHandler(ToolCall call, CancellationToken ct);

/// <summary>A tool generated for one caller from the operations they hold grants for. It exists only in that caller's discovery.</summary>
public sealed record DynamicTool(string Name, string Title, string Description, JsonElement InputSchema, bool ReadOnly, bool Idempotent, ToolHandler Handler);

/// <summary>
/// The agent channel. Order is fixed: authenticate the OS caller, validate structure, authorize inside each handler
/// for every resource and child, resolve credentials last, then project, bound and audit. This channel has no
/// administrative, approval or credential methods.
/// </summary>
public sealed class AgentDispatcher(
    SecurityStore security, IAuditStore audit, DenialLimiter denials, TimeProvider clock, ILogger log,
    IReadOnlyDictionary<string, ToolHandler> handlers, Func<int> enabledPhase)
{
    /// <summary>Verifies agent tokens on the local channel. Set by the runtime once the token store exists.</summary>
    public Func<string?, (Principal Principal, string TokenId)?>? VerifyAgentToken { get; set; }

    /// <summary>Whether the local channel demands an enrolled token.</summary>
    public bool RequireEnrollment { get; set; } = true;

    /// <summary>Connector tools for a caller, from their active grants. Set by the connections module.</summary>
    public Func<Principal, IReadOnlyList<DynamicTool>>? DynamicTools { get; set; }

    public async Task<IpcResponse> HandleAsync(IpcCaller caller, IpcRequest request, CancellationToken ct)
    {
        var started = Stopwatch.GetTimestamp();
        var rid = request.RequestId;

        // Administrative sessions and client tokens have no meaning here. A request that carries one is malformed:
        // on this channel the caller is whoever the operating system says is connected.
        if (request.Session is not null) return Fail(rid, ToolException.Invalid("session"));

        // Being the right operating-system account is not enough: the agent must also be enrolled and present its token (ADR 030).
        // The pipe already admitted only listed accounts; the token says which agent this is.
        if (RequireEnrollment || request.ClientToken is not null)
        {
            var key = "agent:" + caller.Identity + ":" + (request.ClientToken is { Length: > 12 } t ? t[..16] : "none");
            if (denials.IsLimited(key)) return Fail(rid, new ToolException(ErrorCodes.RateLimited));
            if (VerifyAgentToken?.Invoke(request.ClientToken) is not (var enrolled, var tokenId))
            {
                denials.Record(key);
                TryAudit(new AuditRecord(rid, "agent", null, request.Method.Length <= 64 ? TextSanitizer.Clean(request.Method, 64) : "invalid", null, null, null, null, security.PolicyVersion, "denied", "denied", ErrorCodes.Unauthorized, Elapsed(started), null, "agent is not enrolled or its token was not accepted"));
                return Fail(rid, new ToolException(ErrorCodes.Unauthorized));
            }
            return await HandleForPrincipalAsync(enrolled, "token:" + tokenId, request, started, ct).ConfigureAwait(false);
        }
        return await HandleForPrincipalAsync(security.FindByIdentity(caller.Identity), caller.Identity, request, started, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Everything after the caller has been identified. Used by the local agent channel (identity from the operating
    /// system) and by the gateway endpoint (identity from a verified client token). Authorization is the same for both.
    /// </summary>
    /// <param name="limiterKey">What repeated refusals are counted against.</param>
    public async Task<IpcResponse> HandleForPrincipalAsync(Principal? principal, string limiterKey, IpcRequest request, long started, CancellationToken ct)
    {
        var rid = request.RequestId;
        var policyVersion = security.PolicyVersion;

        if (denials.IsLimited(limiterKey))
            return Fail(rid, new ToolException(ErrorCodes.RateLimited));

        if (principal is null || !principal.IsActive)
        {
            denials.Record(limiterKey);
            TryAudit(new AuditRecord(rid, "agent", principal?.Id, request.Method.Length <= 64 ? TextSanitizer.Clean(request.Method, 64) : "invalid", null, null, null, null, policyVersion, "denied", "denied", ErrorCodes.Unauthorized, Elapsed(started), null, "caller has no active principal"));
            return Fail(rid, new ToolException(ErrorCodes.Unauthorized));
        }

        var rules = security.ListRules(principal.Id);

        switch (request.Method)
        {
            case IpcMethods.Ping:
                return new IpcResponse(rid, true, StrictJson.Write(new { ok = true }));

            case IpcMethods.ToolsList:
                // Discovery is filtered by scope for presentation only. Every call is authorized again.
                var visible = ToolCatalog.All
                    .Where(t => t.Phase <= enabledPhase() && handlers.ContainsKey(t.Name) && PolicyEvaluator.HasAnyAllow(principal, rules, t.Permission))
                    .Select(t => new { t.Name, t.Title, t.Description, t.InputSchema, t.ReadOnly, t.Idempotent })
                    .ToList();
                var generated = (DynamicTools?.Invoke(principal) ?? []).Select(t => new { t.Name, t.Title, t.Description, t.InputSchema, t.ReadOnly, t.Idempotent });
                return new IpcResponse(rid, true, StrictJson.Write(new { tools = visible.Concat(generated).ToList() }));

            case IpcMethods.ToolsCall:
                return await CallAsync(principal, rules, request, policyVersion, started, limiterKey, ct).ConfigureAwait(false);

            default:
                denials.Record(limiterKey);
                return Fail(rid, ToolException.Invalid("method"));
        }
    }

    private sealed record CallParams(string Name, JsonElement Arguments);

    private async Task<IpcResponse> CallAsync(Principal principal, IReadOnlyList<PolicyRule> rules, IpcRequest request, long policyVersion, long started, string limiterKey, CancellationToken ct)
    {
        var rid = request.RequestId;
        var toolName = "invalid";
        ToolCall? call = null;
        string outcome; string? errorCode = null; IpcResponse response;
        try
        {
            var p = StrictJson.Read<CallParams>(request.Params, "params");
            var def = ToolCatalog.Find(p.Name);
            ToolHandler? handler = null;
            string? action = null;
            var isConnectorTool = false;
            if (def is not null && def.Phase <= enabledPhase() && handlers.TryGetValue(p.Name, out var h)) { handler = h; action = def.Permission; toolName = def.Name; }
            else if (DynamicTools?.Invoke(principal).FirstOrDefault(t => t.Name == p.Name) is { } dynamic) { handler = dynamic.Handler; toolName = dynamic.Name; isConnectorTool = true; }
            // An unknown tool and one the caller holds no grant for are indistinguishable.
            if (handler is null) throw ToolException.Invalid("name");
            // Homelab-style tools take short identifiers and keep the strict default. Connector tools carry content (file text, SQL,
            // a message body, a command word), so they may be longer and may contain newlines and tabs; each connector validates
            // the exact shape, and NUL and other control characters are still refused here.
            if (isConnectorTool) StrictJson.Guard(request.Params, maxString: 64 * 1024, maxArray: 500, maxProperties: 64, maxNodes: 5000, allowTextControls: true);
            else StrictJson.Guard(request.Params);
            if (p.Arguments.ValueKind != JsonValueKind.Object) throw ToolException.Invalid("arguments");

            call = new ToolCall { Principal = principal, Rules = rules, RequestId = rid, Tool = toolName, Args = p.Arguments, PolicyVersion = policyVersion, Action = action };
            var data = await handler(call, ct).ConfigureAwait(false);

            var result = StrictJson.Write(new ToolResult<object>("1", rid, clock.GetUtcNow(), data, call.Warnings, call.Truncated, call.NextCursor));
            if (Encoding.UTF8.GetByteCount(result.GetRawText()) > Limits.ResultBytes)
                throw new ToolException(ErrorCodes.ResponseRejected);
            response = new IpcResponse(rid, true, result);
            outcome = "success";
        }
        catch (ToolException e)
        {
            errorCode = e.Code;
            outcome = e.Code is ErrorCodes.Unauthorized or ErrorCodes.PolicyDenied || call?.Denied == true ? "denied" : "failure";
            response = Fail(rid, e);
        }
        catch (OperationCanceledException)
        {
            errorCode = "cancelled";
            outcome = "failure";
            response = Fail(rid, new ToolException(ErrorCodes.Timeout));
        }
        catch (Exception e)
        {
            log.LogError("tool {Tool} failed with {Type}", toolName, e.GetType().Name);
            errorCode = ErrorCodes.InternalError;
            outcome = "failure";
            response = Fail(rid, new ToolException(ErrorCodes.InternalError));
        }

        var denied = outcome == "denied";
        if (denied || errorCode is ErrorCodes.NotFound or ErrorCodes.InvalidArgument or ErrorCodes.InvalidCursor) denials.Record(limiterKey);

        var record = new AuditRecord(rid, "agent", principal.Id, toolName, call?.Action, call?.ResourceId, call?.ChildId,
            ArgsDigest(request.Params), policyVersion, denied ? "denied" : "allowed", outcome, errorCode, Elapsed(started), call?.OperationId,
            $"{toolName} {outcome}");

        // A read whose audit record cannot be written is refused: the data is not released.
        if (!TryAudit(record))
            return Fail(rid, new ToolException(ErrorCodes.AuditUnavailable));
        return response;
    }

    private bool TryAudit(AuditRecord record)
    {
        try
        {
            audit.Append(record);
            return true;
        }
        catch (Exception e)
        {
            log.LogError("audit write failed with {Type}", e.GetType().Name);
            return false;
        }
    }

    private static double Elapsed(long started) => Stopwatch.GetElapsedTime(started).TotalMilliseconds;

    private static string ArgsDigest(JsonElement args) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(args.ValueKind == JsonValueKind.Undefined ? "" : args.GetRawText())))[..32];

    private static IpcResponse Fail(string requestId, ToolException e) => new(requestId, false, null, e.ToError(requestId));
}
