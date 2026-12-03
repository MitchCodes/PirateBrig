using System.Collections.Concurrent;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using MailKit;
using MailKit.Net.Smtp;
using MailKit.Security;
using MimeKit;
using PirateBrig.Core;

namespace PirateBrig.Broker.Connections;

/// <summary>
/// Sends plain-text mail through one SMTP server (ADR 029). The agent chooses recipients, a subject and a body. It cannot
/// choose the sender, add headers or attachments, or pick the server. The connection fixes:
///  - the From address (and its display name) and the server, with the server's certificate checked normally;
///  - which recipients are allowed (addresses or "*@domain"): all recipients allowed runs, any other asks, any denied is refused;
///  - how many recipients and how many messages per hour (counted per connection, in memory, so a restart resets the count).
/// Sending mail cannot be undone, so the operation is high risk: it is decided in the portal, never from chat.
///
/// Plain SMTP without encryption is accepted only for a server on this machine (for testing). A failure after the message
/// was handed to the server is reported as "unavailable", because whether it was delivered cannot be known; nothing retries.
/// </summary>
public sealed class SmtpConnector : IConnector, IRememberable, IDescribable
{
    public string Type => "smtp";
    public string Title => "Email (SMTP)";
    public string Description => "Send plain-text email from one fixed address through one SMTP server, with recipient rules and a rate limit.";
    public bool RequiresSecret => false;
    public bool AcceptsSecret => true;

    public const int MaxRecipientsHardLimit = 50;
    public const int MaxSubjectChars = 200;
    public const int MaxBodyChars = 50_000;
    private static readonly TimeSpan MatchTimeout = TimeSpan.FromMilliseconds(50);
    private static readonly Regex Address = new(@"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+\z", RegexOptions.CultureInvariant, MatchTimeout);
    private static readonly Regex Rule = new(@"^(\*|[A-Za-z0-9._%+-]{1,64})@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+\z", RegexOptions.CultureInvariant, MatchTimeout);
    private static readonly Regex Host = new(@"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\z", RegexOptions.CultureInvariant, MatchTimeout);
    private static readonly Regex Person = new(@"^[^\x00-\x1f\x7f<>""]{1,100}\z", RegexOptions.CultureInvariant, MatchTimeout);

    private readonly ConcurrentDictionary<string, Queue<DateTimeOffset>> _sent = new(StringComparer.Ordinal);

    public IReadOnlyList<OperationDef> Operations { get; } =
    [
        new("send", "Send an email", "Send a plain-text email from the connection's fixed address.",
            Schema.Element(Schema.Obj(["to", "subject", "body"],
                ("to", Schema.Arr(Schema.Str(254), MaxRecipientsHardLimit, 1)), ("cc", Schema.Arr(Schema.Str(254), MaxRecipientsHardLimit)), ("bcc", Schema.Arr(Schema.Str(254), MaxRecipientsHardLimit)),
                ("subject", Schema.Str(MaxSubjectChars)), ("body", Schema.Str(MaxBodyChars)))), Risk.Destructive, false),
    ];

    private sealed record Config(string? Host = null, int Port = 587, string Security = "starttls", string? Username = null, string? From = null, string? FromName = null,
        IReadOnlyList<string>? AllowRecipients = null, IReadOnlyList<string>? DenyRecipients = null, int MaxRecipients = 10, int MaxPerHour = 20, int TimeoutSeconds = 30);
    private sealed record SendArgs(IReadOnlyList<string> To, string Subject, string Body, IReadOnlyList<string>? Cc = null, IReadOnlyList<string>? Bcc = null);

    private static Config Read(JsonElement config) => StrictJson.Read<Config>(config, "config");

    // ---------------------------------------------------------------- configuration

    public JsonElement NormalizeConfig(JsonElement config)
    {
        Config c;
        try { c = Read(config); } catch (ToolException) { throw new ConnectionConfigException(["config: invalid"]); }
        var errors = new List<string>();
        if (c.Host is null || !Matches(Host, c.Host)) errors.Add("host: a host name or IP address");
        if (c.Port is < 1 or > 65535) errors.Add("port: 1 to 65535");
        if (c.Security is not ("starttls" or "tls" or "none")) errors.Add("security: starttls, tls or none");
        // Plain SMTP would send the password and the mail in the clear.
        else if (c.Security == "none" && !(c.Host is not null && (c.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase) || (IPAddress.TryParse(c.Host, out var ip) && IPAddress.IsLoopback(ip))))) errors.Add("security: 'none' is only for a server on this machine");
        if (c.Username is not null && (c.Username.Length is 0 or > 200 || c.Username.Any(ch => ch < ' ' || ch == 0x7f))) errors.Add("username: printable text");
        if (c.From is null || !Matches(Address, c.From)) errors.Add("from: an email address");
        if (c.FromName is not null && !Matches(Person, c.FromName)) errors.Add("fromName: printable text without < > or quotes");
        var allow = Rules(c.AllowRecipients, "allowRecipients", errors);
        var deny = Rules(c.DenyRecipients, "denyRecipients", errors);
        if (c.MaxRecipients is < 1 or > MaxRecipientsHardLimit) errors.Add($"maxRecipients: 1 to {MaxRecipientsHardLimit}");
        if (c.MaxPerHour is < 1 or > 1000) errors.Add("maxPerHour: 1 to 1000");
        if (c.TimeoutSeconds is < 1 or > 120) errors.Add("timeoutSeconds: 1 to 120");
        if (errors.Count > 0) throw new ConnectionConfigException(errors.Distinct().ToList());
        return JsonSerializer.SerializeToElement(new { host = c.Host!.ToLowerInvariant(), port = c.Port, security = c.Security, username = c.Username, from = c.From!.ToLowerInvariant(), fromName = c.FromName, allowRecipients = allow, denyRecipients = deny, maxRecipients = c.MaxRecipients, maxPerHour = c.MaxPerHour, timeoutSeconds = c.TimeoutSeconds });
    }

    private static bool Matches(Regex pattern, string value)
    {
        try { return value.Length <= 300 && pattern.IsMatch(value); }
        catch (RegexMatchTimeoutException) { return false; }
    }

    private static List<string> Rules(IReadOnlyList<string>? list, string field, List<string> errors)
    {
        var result = new List<string>();
        foreach (var r in list ?? [])
        {
            if (r is not null && Matches(Rule, r)) result.Add(r.ToLowerInvariant());
            else errors.Add($"{field}: an address, or *@domain");
        }
        if (result.Count > 200) errors.Add($"{field}: at most 200 entries");
        return result.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
    }

    // ---------------------------------------------------------------- arguments and rules

    private sealed record Message(IReadOnlyList<string> To, IReadOnlyList<string> Cc, IReadOnlyList<string> Bcc, string Subject, string Body)
    {
        public IReadOnlyList<string> All => [.. To, .. Cc, .. Bcc];
    }

    private static Message Validate(JsonElement args, Config c)
    {
        var a = StrictJson.Read<SendArgs>(args);
        IReadOnlyList<string> Clean(IReadOnlyList<string>? list, string field)
        {
            var result = new List<string>();
            foreach (var x in list ?? [])
            {
                if (x is null || !Matches(Address, x)) throw ToolException.Invalid(field);
                result.Add(x.ToLowerInvariant());
            }
            return result;
        }
        var to = Clean(a.To, "to");
        var cc = Clean(a.Cc, "cc");
        var bcc = Clean(a.Bcc, "bcc");
        var all = to.Concat(cc).Concat(bcc).Distinct(StringComparer.Ordinal).ToList();
        if (to.Count == 0 || all.Count > Math.Min(c.MaxRecipients, MaxRecipientsHardLimit)) throw ToolException.Invalid("to");
        // One line, no control characters: a subject can never carry another header.
        if (string.IsNullOrWhiteSpace(a.Subject) || a.Subject.Length > MaxSubjectChars || a.Subject.Any(ch => ch < ' ' || ch == 0x7f)) throw ToolException.Invalid("subject");
        if (string.IsNullOrWhiteSpace(a.Body) || a.Body.Length > MaxBodyChars || a.Body.Contains('\0', StringComparison.Ordinal) || a.Body.Any(ch => (ch < ' ' && ch is not ('\n' or '\r' or '\t')) || ch == 0x7f)) throw ToolException.Invalid("body");
        foreach (var text in new[] { a.Subject, a.Body })
            for (var i = 0; i < text.Length; i++)
            {
                if (char.IsHighSurrogate(text[i])) { if (i + 1 >= text.Length || !char.IsLowSurrogate(text[i + 1])) throw ToolException.Invalid("body"); i++; }
                else if (char.IsLowSurrogate(text[i])) throw ToolException.Invalid("body");
            }
        return new Message(to, cc, bcc, a.Subject, a.Body);
    }

    private static bool RuleMatches(IReadOnlyList<string>? rules, string address)
    {
        var at = address.LastIndexOf('@');
        var domain = address[(at + 1)..];
        foreach (var r in rules ?? [])
            if (r == address || (r.StartsWith("*@", StringComparison.Ordinal) && r[2..] == domain)) return true;
        return false;
    }

    private int SentInLastHour(string connectionId, TimeProvider clock)
    {
        var q = _sent.GetOrAdd(connectionId, _ => new Queue<DateTimeOffset>());
        lock (q)
        {
            var cutoff = clock.GetUtcNow() - TimeSpan.FromHours(1);
            while (q.Count > 0 && q.Peek() < cutoff) q.Dequeue();
            return q.Count;
        }
    }

    private void CountSend(string connectionId, TimeProvider clock)
    {
        var q = _sent.GetOrAdd(connectionId, _ => new Queue<DateTimeOffset>());
        lock (q) { q.Enqueue(clock.GetUtcNow()); }
    }

    public RuleCheck Check(string operation, JsonElement args, ConnectorContext ctx)
    {
        if (operation != "send") throw ToolException.Invalid("operation");
        var c = Read(ctx.Config);
        var m = Validate(args, c);
        var all = m.All.Distinct(StringComparer.Ordinal).ToList();
        var shown = string.Join(", ", all.Take(5)) + (all.Count > 5 ? $" and {all.Count - 5} more" : "");
        var summary = $"send an email from {c.From} to {shown} with subject '{TextSanitizer.Clean(m.Subject, 80)}' ({m.Body.Length} characters)";
        if (all.Any(a => RuleMatches(c.DenyRecipients, a))) return RuleCheck.Blocked(summary, "denied recipient");
        if (SentInLastHour(ctx.Connection.Id, ctx.Clock) >= c.MaxPerHour) return RuleCheck.Blocked(summary, "hourly send limit reached");
        if (all.All(a => RuleMatches(c.AllowRecipients, a))) return RuleCheck.Listed(summary);
        return RuleCheck.Unlisted(summary, "a recipient is not on the allow list");
    }

    // ---------------------------------------------------------------- sending

    private static SecureSocketOptions Options(string security) => security switch
    {
        "tls" => SecureSocketOptions.SslOnConnect,
        "none" => SecureSocketOptions.None,
        _ => SecureSocketOptions.StartTls,   // required: if the server does not offer it, the connection fails rather than falling back to plain text
    };

    private static async Task<SmtpClient> ConnectAsync(Config c, byte[]? secret, CancellationToken ct)
    {
        var client = new SmtpClient { Timeout = c.TimeoutSeconds * 1000 };
        try
        {
            // The server's certificate is validated with the system's trust store (MailKit's default); there is no switch to turn that off.
            await client.ConnectAsync(c.Host!, c.Port, Options(c.Security), ct).ConfigureAwait(false);
            if (!string.IsNullOrEmpty(c.Username) && secret is { Length: > 0 })
                await client.AuthenticateAsync(c.Username, Encoding.UTF8.GetString(secret), ct).ConfigureAwait(false);
            return client;
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    private static ToolException Map(Exception e) => e switch
    {
        OperationCanceledException => new ToolException(ErrorCodes.Timeout),
        TimeoutException => new ToolException(ErrorCodes.Timeout),
        AuthenticationException => new ToolException(ErrorCodes.CredentialUnavailable),
        SslHandshakeException => new ToolException(ErrorCodes.TrustFailure),
        System.Security.Authentication.AuthenticationException => new ToolException(ErrorCodes.TrustFailure),
        _ => new ToolException(ErrorCodes.TargetUnavailable),
    };

    public async Task<object> ExecuteAsync(string operation, JsonElement args, ConnectorContext ctx, CancellationToken ct)
    {
        var c = Read(ctx.Config);
        // Judged again here from the same arguments, so what is sent is what was checked.
        var m = Validate(args, c);
        if (Check(operation, args, ctx).Verdict == RuleVerdict.Blocked) throw new ToolException(ErrorCodes.PolicyDenied);

        var message = new MimeMessage();
        message.From.Add(new MailboxAddress(c.FromName ?? "", c.From!));
        foreach (var a in m.To) message.To.Add(MailboxAddress.Parse(a));
        foreach (var a in m.Cc) message.Cc.Add(MailboxAddress.Parse(a));
        foreach (var a in m.Bcc) message.Bcc.Add(MailboxAddress.Parse(a));
        message.Subject = m.Subject;
        message.Date = ctx.Clock.GetUtcNow();
        message.MessageId = MimeKit.Utils.MimeUtils.GenerateMessageId(c.From!.Split('@')[1]);
        message.Body = new TextPart("plain") { Text = m.Body };

        // Counted before the attempt: a send whose outcome is unknown still counts, and is never repeated.
        CountSend(ctx.Connection.Id, ctx.Clock);
        try
        {
            using var client = await ConnectAsync(c, ctx.Secret, ct).ConfigureAwait(false);
            var response = await client.SendAsync(message, ct).ConfigureAwait(false);
            await client.DisconnectAsync(true, CancellationToken.None).ConfigureAwait(false);
            return new { sent = true, messageId = message.MessageId, recipients = m.All.Distinct(StringComparer.Ordinal).Count(), from = c.From };
        }
        catch (Exception e) when (e is not ToolException)
        {
            throw Map(e);
        }
    }

    public async Task<object> TestAsync(ConnectorContext ctx, CancellationToken ct)
    {
        var c = Read(ctx.Config);
        try
        {
            using var client = await ConnectAsync(c, ctx.Secret, ct).ConfigureAwait(false);
            var secure = client.IsSecure;
            var authenticated = client.IsAuthenticated;
            await client.DisconnectAsync(true, CancellationToken.None).ConfigureAwait(false);
            return new { ok = true, reachable = true, encrypted = secure, authenticated, note = authenticated ? null : "No password was given or the server did not ask for one." };
        }
        catch (Exception e) when (e is not ToolException)
        {
            var t = Map(e);
            return new { ok = false, reachable = t.Code != ErrorCodes.TargetUnavailable, encrypted = (bool?)null, authenticated = (bool?)null, reason = t.Code };
        }
    }

    // ---------------------------------------------------------------- remember and describe

    public JsonElement Remember(JsonElement config, string operation, JsonElement args)
    {
        var c = Read(config);
        var m = Validate(args, c);
        var all = m.All.Distinct(StringComparer.Ordinal).ToList();
        // Only these exact addresses, and never one a deny rule covers.
        if (all.Any(a => RuleMatches(c.DenyRecipients, a))) throw ToolException.Invalid("scope");
        try
        {
            return NormalizeConfig(JsonSerializer.SerializeToElement(new
            {
                host = c.Host, port = c.Port, security = c.Security, username = c.Username, from = c.From, fromName = c.FromName, allowRecipients = (c.AllowRecipients ?? []).Concat(all),
                denyRecipients = c.DenyRecipients ?? [], maxRecipients = c.MaxRecipients, maxPerHour = c.MaxPerHour, timeoutSeconds = c.TimeoutSeconds,
            }));
        }
        catch (ConnectionConfigException) { throw ToolException.Invalid("scope"); }
    }

    public object DescribeForAgent(JsonElement config)
    {
        var c = Read(config);
        return new
        {
            from = c.From, maxRecipients = c.MaxRecipients, maxPerHour = c.MaxPerHour, allowedRecipients = c.AllowRecipients ?? [], deniedRecipients = c.DenyRecipients ?? [],
            howToSend = "Plain text only: recipients (to, cc, bcc), a one-line subject and a body. The sender is fixed. No attachments or custom headers.",
            note = "Mail to allowed recipients is sent at once; any other recipient needs a human approval in the portal. A denied recipient is always refused.",
        };
    }
}
