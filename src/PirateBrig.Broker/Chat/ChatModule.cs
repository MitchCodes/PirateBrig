using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using PirateBrig.Broker.Connections;
using PirateBrig.Broker.Persistence;
using PirateBrig.Core;

namespace PirateBrig.Broker.Chat;

/// <summary>
/// Approvals in Slack or Discord (ADR 031). It announces new approval requests in one channel and honours a button press
/// only when every one of these holds:
///  - the channel is switched on and the press came from the configured channel;
///  - the person's chat user id is on that channel's approver list (an empty list means nobody may approve from chat);
///  - the button's request id, nonce and digest prefix match the stored request, which is still pending;
///  - the request's risk is within the channel's cap. The cap is "write" unless the owner raised it for this channel (ADR 049); above
///    "write" a request is only given buttons when the message shows the whole request, exactly, and the button stands for that digest;
///  - the decision is "approve once" or "deny". Only a Discord channel the owner switched to "lasting choices" also offers
///    "always allow exactly this" and "allow anything on this connection for 1, 4 or 24 hours", under the same limits as the portal
///    (never for a connection set to Review). A pattern rule needs the portal's word editor and is never offered in chat.
/// The decision then goes through the same <see cref="ConnectionsModule.Decide(string, bool, string, int?, string?, string, string?)"/>
/// as the portal, so single use, expiry, revision drift and the emergency stop apply unchanged. Nothing an agent sends reaches
/// this class: the only input is a press arriving on a socket the broker opened with its own bot token.
/// </summary>
public sealed class ChatModule : IApprovalNotifier, IAsyncDisposable
{
    internal ChatStore Store { get; }
    private readonly BrokerRuntime _rt;
    private readonly ConnectionsModule _connections;
    private readonly ILogger _log;
    private readonly ChatEndpoints _endpoints;
    private readonly Dictionary<string, IChatTransport> _transports = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim _changing = new(1, 1);
    private readonly ConcurrentDictionary<string, string> _posted = new(StringComparer.Ordinal);
    private readonly Queue<DateTimeOffset> _refusals = new();
    private readonly object _refusalLock = new();
    private bool _started;
    private bool _disposed;

    public const int MaxRefusalsPerMinute = 20;

    private ChatModule(BrokerRuntime rt, ConnectionsModule connections)
    {
        _rt = rt;
        _connections = connections;
        _log = rt.Logs.CreateLogger("PirateBrig.Chat");
        _endpoints = rt.Options.ChatEndpointsOverride ?? new ChatEndpoints();
        Store = new ChatStore(rt.Database, rt.Protector, rt.Redactor, rt.Clock);
    }

    public static ChatModule Attach(BrokerRuntime rt, ConnectionsModule connections)
    {
        var module = new ChatModule(rt, connections);
        module.Store.RegisterAllForRedaction();
        rt.Extensions[typeof(ChatModule)] = module;
        connections.Notifiers.Add(module);
        rt.AddDisposable(module);
        module.RegisterAdmin();
        rt.AddStatus(() => new { module = "chat", channels = module.Store.List().Select(s => new { s.Kind, s.Enabled, state = module.StateOf(s.Kind) }).ToList() });
        return module;
    }

    /// <summary>Starts the connection loops of every switched-on channel. Called once the broker is up.</summary>
    public void Start()
    {
        _changing.Wait();
        try
        {
            if (_started || _disposed) return;
            _started = true;
            foreach (var s in Store.List().Where(s => s.Enabled)) StartLocked(s.Kind);
        }
        finally { _changing.Release(); }
    }

    private void StartLocked(string kind)
    {
        var config = Store.LoadConfig(kind);
        if (config is null) return;
        var transport = CreateTransport(kind, config);
        lock (_transports) { _transports[kind] = transport; }
        transport.Start();
    }

    private IChatTransport? Running(string kind)
    {
        lock (_transports) { return _transports.GetValueOrDefault(kind); }
    }

    private IChatTransport CreateTransport(string kind, ChatConfig config) => kind switch
    {
        "slack" => new SlackTransport(config, _endpoints, p => HandlePressAsync("slack", p), _log),
        "discord" => new DiscordTransport(config, _endpoints, p => HandlePressAsync("discord", p), _log),
        _ => throw ToolException.Invalid("kind"),
    };

    /// <summary>True when this text contains the bot token or app token of an approval channel. A connection secret must never do (ADR 031).</summary>
    public bool UsesToken(string text)
    {
        foreach (var kind in ChatStore.Kinds)
        {
            try
            {
                var c = Store.LoadConfig(kind);
                if (c is null) continue;
                if (c.BotToken.Length > 0 && text.Contains(c.BotToken, StringComparison.Ordinal)) return true;
                if (!string.IsNullOrEmpty(c.AppToken) && text.Contains(c.AppToken, StringComparison.Ordinal)) return true;
            }
            catch (Exception e) when (e is System.Security.Cryptography.CryptographicException or ToolException) { }
        }
        return false;
    }

    private string StateOf(string kind) => Running(kind)?.State ?? "off";

    private async Task ReconfigureAsync(string kind)
    {
        IChatTransport? old;
        await _changing.WaitAsync().ConfigureAwait(false);
        try
        {
            lock (_transports) { _transports.Remove(kind, out old); }
            if (_started && !_disposed && Store.Get(kind) is { Enabled: true }) StartLocked(kind);
        }
        finally { _changing.Release(); }
        if (old is not null) await old.DisposeAsync().ConfigureAwait(false);
    }

    // ---------------------------------------------------------------- announcing requests

    private static int Cap(ChatSettings s) => s.MaxRisk switch { "read" => (int)Risk.Read, "destructive" => (int)Risk.Destructive, "unbounded" => (int)Risk.Unbounded, _ => (int)Risk.Write };

    public async Task NotifyAsync(ApprovalRecord request, ConnectionRecord connection, CancellationToken ct)
    {
        foreach (var settings in Store.List().Where(s => s.Enabled))
        {
            var transport = Running(settings.Kind);
            if (transport is null) continue;
            // A request that is reused is announced once. The set is only a memory of this run, so it is kept small.
            if (_posted.Count > 5000) _posted.Clear();
            var key = settings.Kind + ":" + request.Id;
            if (!_posted.TryAdd(key, "")) continue;
            try
            {
                var nonce = _connections.Approvals.Nonce(request.Id);
                var message = Compose(settings, request, connection, nonce);
                var reference = await transport.PostAsync(message, ct).ConfigureAwait(false);
                _posted[key] = reference ?? "";
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                _posted.TryRemove(key, out _);
                _log.LogWarning("announcing a request in {Kind} failed with {Exception} ({Code})", settings.Kind, e.GetType().Name, e is ChatTransportException c ? c.Code : "error");
            }
        }
    }

    private static string DigestPrefix(string digest) => digest.StartsWith("sha256:", StringComparison.Ordinal) ? digest[7..Math.Min(digest.Length, 23)] : digest[..Math.Min(digest.Length, 16)];

    /// <summary>
    /// What is posted for a request: its description and the buttons that fit. Above "write" the buttons are only there when the exact
    /// request is part of the text; a request that is too long, or that is not plain text, is left for the portal.
    /// </summary>
    private ChatMessage Compose(ChatSettings settings, ApprovalRecord request, ConnectionRecord connection, string? nonce)
    {
        var limit = settings.Kind == "discord" ? 1900 : 2900;
        var canDecide = settings.Approvers.Count > 0 && nonce is not null && request.Risk <= Cap(settings);
        string? exact = null;
        var note = canDecide ? "Only people on the approver list can use the buttons." : "Decide this one in the PirateBrig portal.";
        if (canDecide && request.Risk >= (int)Risk.Destructive)
        {
            // Room for the rest of the text is worked out from a draft without the request; the margin covers the heading and fences around it and the note about lasting buttons, because the service cuts the text at the limit.
            var draft = Describe(settings.Kind, request, connection, null, note);
            exact = ExactRequest(request, limit - draft.Length - 340);
            if (exact is null) { canDecide = false; note = "This request is too long to show in full here, so it has to be decided in the PirateBrig portal."; }
        }
        var text = Describe(settings.Kind, request, connection, exact, note);
        if (!canDecide) return new ChatMessage(text, "", []);

        var buttons = new List<ChatButton> { new("Approve once", ChatActions.Once, false), new("Deny", ChatActions.Deny, true) };
        if (settings.Kind == "discord" && settings.Standing)
        {
            var (review, remember) = _connections.StandingOptionsFor(request);
            if (remember) buttons.Add(new("Always allow exactly this", ChatActions.Remember, false, Quiet: true));
            if (!review)
            {
                buttons.Add(new("Allow anything on this connection for 1 h", ChatActions.Hours1, false, Quiet: true, Row: 1));
                buttons.Add(new("4 h", ChatActions.Hours4, false, Quiet: true, Row: 1));
                buttons.Add(new("24 h", ChatActions.Hours24, false, Quiet: true, Row: 1));
                text += "\nThe grey buttons last: \"always allow exactly this\" adds a rule to the connection, and the hour buttons let this agent do anything on this connection for that long.";
            }
        }
        return new ChatMessage(text, $"pb1:{request.Id}:{nonce}:{DigestPrefix(request.Digest)}", buttons);
    }

    /// <summary>
    /// The stored arguments as one line of JSON in which every character that is not plain printable ASCII is written as an escape, so
    /// nothing hides in what is shown and nothing can close the code block around it. Null when it does not fit, holds something the
    /// redactor would mask, or cannot be read: the person then decides in the portal.
    /// </summary>
    private string? ExactRequest(ApprovalRecord request, int room)
    {
        try { return ExactText(_connections.Approvals.LoadArgs(request.Id).GetRawText(), room, _rt.Redactor); }
        catch (Exception e) when (e is ToolException or CryptographicException) { return null; }
    }

    internal static string? ExactText(string json, int room, Redactor redactor)
    {
        if (room < 200) return null;
        try
        {
            var text = System.Text.Json.Nodes.JsonNode.Parse(json)?.ToJsonString() ?? "";
            if (text.Length == 0 || text.Length > room || text.Any(ch => ch < ' ' || ch > '~' || ch == '`')) return null;
            return redactor.Redact(text).Count == 0 ? text : null;
        }
        catch (System.Text.Json.JsonException) { return null; }
    }

    /// <summary>The text people decide on. The summary and the reason are agent-influenced, so they are cleaned, and on Discord (which renders markdown) shown as code.</summary>
    private static string Describe(string kind, ApprovalRecord r, ConnectionRecord connection, string? exact, string note)
    {
        static string Safe(string s, int max) => TextSanitizer.Clean(s, max).Replace('`', '\'');
        var quoted = kind == "discord";
        string Show(string s) => quoted ? "```\n" + s + "\n```" : s;
        var sb = new StringBuilder();
        sb.Append("Approval requested by agent ").Append(Safe(r.PrincipalId, 64)).Append(" (").Append(((Risk)r.Risk).ToString().ToLowerInvariant()).Append(" risk)\n");
        sb.Append(Show(Safe(r.Summary, 600))).Append('\n');
        sb.Append("Connection: ").Append(Safe(connection.Name, 80)).Append(" (").Append(Safe(connection.Id, 80)).Append(")\n");
        sb.Append("Reason given: ").Append(Show(Safe(r.Reason, 300))).Append('\n');
        if (exact is not null) sb.Append("The exact request that will run (not shortened, non-ASCII characters shown as \\u escapes):\n").Append(Show(exact)).Append('\n');
        sb.Append("Request ").Append(r.Id).Append(" · digest ").Append(DigestPrefix(r.Digest)).Append(" · expires ").Append(r.ExpiresAt.UtcDateTime.ToString("yyyy-MM-dd HH:mm", System.Globalization.CultureInfo.InvariantCulture)).Append(" UTC\n");
        sb.Append(note);
        return sb.ToString();
    }

    // ---------------------------------------------------------------- presses

    private bool TooManyRefusals()
    {
        lock (_refusalLock)
        {
            var now = _rt.Clock.GetUtcNow();
            while (_refusals.Count > 0 && now - _refusals.Peek() > TimeSpan.FromMinutes(1)) _refusals.Dequeue();
            return _refusals.Count >= MaxRefusalsPerMinute;
        }
    }

    private PressResult Refuse(string kind, ChatPress press, ApprovalRecord? request, string code, string text)
    {
        lock (_refusalLock) { _refusals.Enqueue(_rt.Clock.GetUtcNow()); }
        Audit("chat.approval.refused", "denied", "refused", code, request, $"{kind} user {TextSanitizer.Clean(press.UserId, 40)}: {code}");
        return new PressResult(text, false);
    }

    private void Audit(string tool, string authorization, string outcome, string? code, ApprovalRecord? request, string summary)
    {
        try
        {
            _rt.Audit.Append(new AuditRecord(Guid.NewGuid().ToString("N"), "chat", null, tool, null, request?.ConnectionId, null, request?.Digest, _rt.Security.PolicyVersion, authorization, outcome, code, null, request?.Id, TextSanitizer.Clean(summary, 300)));
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            _log.LogWarning("auditing a chat decision failed with {Exception}", e.GetType().Name);
        }
    }

    internal Task<PressResult> HandlePressAsync(string kind, ChatPress press) => Task.FromResult(HandlePress(kind, press));

    private PressResult HandlePress(string kind, ChatPress press)
    {
        if (TooManyRefusals()) return new PressResult("Too many refused attempts. Try again in a minute.", false);
        var settings = Store.Get(kind);
        if (settings is not { Enabled: true }) return Refuse(kind, press, null, "channel_off", "This channel is not accepting approvals.");
        if (!string.Equals(press.ChannelId, settings.Channel, StringComparison.Ordinal)) return Refuse(kind, press, null, "wrong_channel", "Approvals are only accepted in the configured channel.");
        if (!settings.Approvers.Contains(press.UserId, StringComparer.Ordinal)) return Refuse(kind, press, null, "not_an_approver", "You are not on the approver list for this channel.");

        // pb1:<request id>:<nonce>:<digest prefix>
        var parts = press.Value.Split(':');
        if (parts.Length != 4 || parts[0] != "pb1" || !ChatActions.All.Contains(press.Action)) return Refuse(kind, press, null, "bad_button", "This button is not valid.");
        var request = _connections.Approvals.Get(parts[1]);
        var nonce = request is null ? null : _connections.Approvals.Nonce(request.Id);
        if (request is null || nonce is null
            || !CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(parts[2]), Encoding.ASCII.GetBytes(nonce))
            || !CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(parts[3]), Encoding.ASCII.GetBytes(DigestPrefix(request.Digest))))
            return Refuse(kind, press, request is not null && nonce is not null ? request : null, "bad_button", "This request is no longer valid.");
        if (request.State != "pending") return Refuse(kind, press, request, "not_pending", request.State == "expired" ? "This request has expired." : "This request has already been decided.");
        if (request.Risk > Cap(settings)) return Refuse(kind, press, request, "risk_too_high", "This one has to be decided in the PirateBrig portal.");

        var approve = press.Action != ChatActions.Deny;
        var standing = press.Action is ChatActions.Remember or ChatActions.Hours1 or ChatActions.Hours4 or ChatActions.Hours24;
        if (standing && !(kind == "discord" && settings.Standing)) return Refuse(kind, press, request, "standing_off", "This channel only approves once or denies. Use the portal for the other choices.");
        var scope = press.Action == ChatActions.Remember ? "remember" : ChatActions.HoursOf(press.Action) is not null ? "hours" : "once";
        var hours = ChatActions.HoursOf(press.Action);
        var by = kind + ":" + TextSanitizer.Clean(press.UserId, 40);
        try
        {
            // The button was posted for this stored request, and for a destructive or unbounded one only after the whole request was shown, so the stored digest stands for what the person read.
            _connections.Decide(request.Id, approve, scope, hours, approve && request.Risk >= (int)Risk.Destructive ? request.Digest : null, by, approverIdentity: null);
        }
        catch (ToolException e)
        {
            return Refuse(kind, press, request, e.Code, e.Code switch
            {
                ErrorCodes.ApprovalExpired => "This request has expired.",
                ErrorCodes.StateDrift => "The connection changed after the request, so it was cancelled. The agent has to ask again.",
                ErrorCodes.PolicyDenied => "Approvals are paused right now.",
                ErrorCodes.PreconditionFailed => "This request has already been decided.",
                ErrorCodes.InvalidArgument => "That choice is not available for this request any more (the connection may be set to Review). Use Approve once or the portal.",
                _ => "The decision could not be recorded.",
            });
        }
        var done = !approve ? "denied" : scope == "remember" ? "approved and remembered" : scope == "hours" ? $"approved for {hours} h" : "approved once";
        Audit(approve ? "chat.approval.approve" : "chat.approval.deny", "allowed", approve ? "approved" : "denied", null, request, $"{done} by {by}");
        var when = _rt.Clock.GetUtcNow().UtcDateTime.ToString("HH:mm", System.Globalization.CultureInfo.InvariantCulture);
        return new PressResult($"{char.ToUpperInvariant(done[0])}{done[1..]} by {by} at {when} UTC: {TextSanitizer.Clean(request.Summary, 300).Replace('`', '\'')}", true);
    }

    // ---------------------------------------------------------------- administration

    private sealed record KindArg(string Kind);
    // Tokens, approvers and the risk cap may be left out when editing an existing channel: what is stored is kept.
    private sealed record SetArgs(string Kind, bool Enabled, string Channel, string? BotToken = null, string? AppToken = null, IReadOnlyList<string>? Approvers = null, string? MaxRisk = null, bool? Standing = null);

    private object View(string kind)
    {
        var s = Store.Get(kind);
        if (s is null) return new { kind, configured = false, enabled = false, state = "off", approvers = Array.Empty<string>(), maxRisk = "write", standing = false };
        var t = Running(kind);
        return new { kind, configured = true, s.Enabled, s.Channel, s.Approvers, s.MaxRisk, s.Standing, s.HasBotToken, s.HasAppToken, s.Revision, s.UpdatedAt, state = t?.State ?? "off", lastError = t?.LastError };
    }

    private void RegisterAdmin()
    {
        _rt.Admin.Register("admin.chat.get", (_, _) => new { channels = ChatStore.Kinds.Select(View).ToList() });
        _rt.Admin.RegisterAsync("admin.chat.set", async (p, _, _) =>
        {
            var a = StrictJson.Read<SetArgs>(p, "params");
            Check.OneOf(a.Kind, "kind", ChatStore.Kinds);
            Store.Save(a.Kind, new ChatStore.Input(a.Enabled, a.BotToken, a.AppToken, a.Channel, a.Approvers, a.MaxRisk, a.Standing), _connections.Connections.AnySecretContains);
            await ReconfigureAsync(a.Kind).ConfigureAwait(false);
            return new { channel = View(a.Kind) };
        });
        _rt.Admin.RegisterAsync("admin.chat.remove", async (p, _, _) =>
        {
            var kind = Check.OneOf(StrictJson.Read<KindArg>(p, "params").Kind, "kind", ChatStore.Kinds);
            var removed = Store.Remove(kind);
            await ReconfigureAsync(kind).ConfigureAwait(false);
            return new { kind, removed };
        });
        _rt.Admin.RegisterAsync("admin.chat.test", async (p, _, ct) =>
        {
            var kind = Check.OneOf(StrictJson.Read<KindArg>(p, "params").Kind, "kind", ChatStore.Kinds);
            var config = Store.LoadConfig(kind) ?? throw new ToolException(ErrorCodes.NotFound);
            await using var transport = CreateTransport(kind, config);
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
            deadline.CancelAfter(TimeSpan.FromSeconds(30));
            var r = await transport.TestAsync(deadline.Token).ConfigureAwait(false);
            return new { kind, ok = r.Ok, detail = r.Detail };
        });
    }

    public async ValueTask DisposeAsync()
    {
        List<IChatTransport> all;
        await _changing.WaitAsync().ConfigureAwait(false);
        try
        {
            _disposed = true;
            lock (_transports) { all = _transports.Values.ToList(); _transports.Clear(); }
        }
        finally { _changing.Release(); }
        foreach (var t in all) await t.DisposeAsync().ConfigureAwait(false);
    }
}
