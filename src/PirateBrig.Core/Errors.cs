using System.Text.RegularExpressions;

namespace PirateBrig.Core;

/// <summary>Closed outward error vocabulary. Messages are fixed templates; nothing from a target or exception is ever placed in them.</summary>
public static partial class ErrorCodes
{
    public const string InvalidArgument = "invalid_argument";
    public const string Unauthorized = "unauthorized";
    public const string NotFound = "not_found";
    public const string CapabilityUnavailable = "capability_unavailable";
    public const string UnsupportedVersion = "unsupported_version";
    public const string CredentialUnavailable = "credential_unavailable";
    public const string CredentialExpired = "credential_expired";
    public const string TrustFailure = "trust_failure";
    public const string Timeout = "timeout";
    public const string RateLimited = "rate_limited";
    public const string TargetUnavailable = "target_unavailable";
    public const string ResponseRejected = "response_rejected";
    public const string InternalError = "internal_error";
    public const string InvalidCursor = "invalid_cursor";
    public const string AuditUnavailable = "audit_unavailable";
    public const string PlanNotSupported = "plan_not_supported";
    public const string PreconditionFailed = "precondition_failed";
    public const string PolicyDenied = "policy_denied";
    public const string IdempotencyConflict = "idempotency_conflict";
    public const string PlanExpired = "plan_expired";
    public const string StateDrift = "state_drift";
    public const string ApprovalRequired = "approval_required";
    public const string ApprovalExpired = "approval_expired";
    public const string ApprovalRevoked = "approval_revoked";
    public const string MaintenanceWindowClosed = "maintenance_window_closed";
    public const string OperationConflict = "operation_conflict";
    public const string StartDeadlineExceeded = "start_deadline_exceeded";
    public const string PlanTooLarge = "plan_too_large";
    public const string OutcomeUnknown = "outcome_unknown";

    private static readonly Dictionary<string, (string Message, bool Retryable)> Table = new(StringComparer.Ordinal)
    {
        [InvalidArgument] = ("The request is not valid.", false),
        [Unauthorized] = ("The caller is not authorized.", false),
        [NotFound] = ("The requested item was not found.", false),
        [CapabilityUnavailable] = ("The capability is not available for this resource.", false),
        [UnsupportedVersion] = ("The target version is not supported.", false),
        [CredentialUnavailable] = ("No usable credential is configured.", false),
        [CredentialExpired] = ("The configured credential has expired.", false),
        [TrustFailure] = ("The target identity could not be verified.", false),
        [Timeout] = ("The operation timed out.", true),
        [RateLimited] = ("Too many requests. Try again later.", true),
        [TargetUnavailable] = ("The target is unavailable.", true),
        [ResponseRejected] = ("The target response was rejected as unsafe or malformed.", false),
        [InternalError] = ("An internal error occurred.", false),
        [InvalidCursor] = ("The cursor is invalid or has expired.", false),
        [AuditUnavailable] = ("The audit store is unavailable; the request was refused.", true),
        [PlanNotSupported] = ("This action cannot be planned for the resource.", false),
        [PreconditionFailed] = ("A precondition for the action is not met.", false),
        [PolicyDenied] = ("Policy does not permit this action.", false),
        [IdempotencyConflict] = ("The request key was already used with a different request.", false),
        [PlanExpired] = ("The plan has expired.", false),
        [StateDrift] = ("The target state changed; a new plan is required.", false),
        [ApprovalRequired] = ("The plan requires human approval through the administrative channel.", false),
        [ApprovalExpired] = ("The approval has expired.", false),
        [ApprovalRevoked] = ("The approval was revoked or already consumed.", false),
        [MaintenanceWindowClosed] = ("The maintenance window is closed.", false),
        [OperationConflict] = ("A conflicting operation holds a required lock.", true),
        [StartDeadlineExceeded] = ("The operation missed its start deadline and was cancelled.", false),
        [PlanTooLarge] = ("The plan is too large to review within response limits.", false),
        [OutcomeUnknown] = ("The request was sent, but whether it took effect is not known. Check the current state with the matching read before doing anything again.", false),
    };

    public static bool IsKnown(string code) => Table.ContainsKey(code);
    public static string SafeMessage(string code) => Table.TryGetValue(code, out var v) ? v.Message : Table[InternalError].Message;
    public static bool IsRetryable(string code) => Table.TryGetValue(code, out var v) && v.Retryable;
    public static IReadOnlyCollection<string> All => Table.Keys;

    [GeneratedRegex("^[A-Za-z][A-Za-z0-9_.]{0,63}\\z")]
    internal static partial Regex SafeFieldName();
}

public sealed record ToolError(string Code, string Message, bool Retryable, string RequestId, string? OperationId = null);

/// <summary>The only exception type whose content may cross a trust boundary. It carries a code and, optionally, the name of a request field.</summary>
public sealed class ToolException : Exception
{
    public string Code { get; }
    public string? Field { get; }
    public string? OperationId { get; init; }

    public ToolException(string code, string? field = null)
        : base(Compose(code, field))
    {
        Code = ErrorCodes.IsKnown(code) ? code : ErrorCodes.InternalError;
        Field = field is not null && ErrorCodes.SafeFieldName().IsMatch(field) ? field : null;
    }

    public static ToolException Invalid(string field) => new(ErrorCodes.InvalidArgument, field);

    public ToolError ToError(string requestId) =>
        new(Code, Message, ErrorCodes.IsRetryable(Code), requestId, OperationId);

    private static string Compose(string code, string? field)
    {
        var known = ErrorCodes.IsKnown(code) ? code : ErrorCodes.InternalError;
        var msg = ErrorCodes.SafeMessage(known);
        return field is not null && ErrorCodes.SafeFieldName().IsMatch(field) ? $"{msg} Field: {field}." : msg;
    }
}
