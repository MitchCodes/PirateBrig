using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using PirateBrig.Broker.Persistence;
using PirateBrig.Broker.Secrets;
using PirateBrig.Core;

namespace PirateBrig.Broker.Chat;

/// <summary>What the portal may see about a chat channel: never a token.</summary>
public sealed record ChatSettings(string Kind, bool Enabled, long Revision, string Channel, IReadOnlyList<string> Approvers, string MaxRisk, bool HasBotToken, bool HasAppToken, DateTimeOffset UpdatedAt, bool Standing = false);

/// <summary>The sealed content of a channel's row, including tokens. Never leaves the broker. <c>Standing</c> lets the channel also offer the portal's lasting choices (Discord only); a row stored before it existed reads as false.</summary>
internal sealed record ChatConfig(string BotToken, string? AppToken, string Channel, IReadOnlyList<string> Approvers, string MaxRisk, bool Standing = false);

/// <summary>
/// Slack and Discord approval channels (ADR 031). Like a connection, the bot tokens, the channel and the approver list are
/// sealed by the broker's protector, with the channel's name prefixed so a blob copied onto the other row is refused.
/// </summary>
public sealed class ChatStore(Database database, ISecretProtector protector, Redactor redactor, TimeProvider clock)
{
    public static readonly IReadOnlyList<string> Kinds = ["slack", "discord"];
    /// <summary>The highest risk a chat decision may cover (ADR 049). "write" is the default; "destructive" and "unbounded" are the owner's choice per channel, and then the message must show the whole request.</summary>
    public static readonly IReadOnlyList<string> Risks = ["read", "write", "destructive", "unbounded"];
    public const int MaxApprovers = 50;

    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(50);
    private static readonly Regex SlackBot = new("^xoxb-[A-Za-z0-9-]{10,200}\\z", RegexOptions.CultureInvariant, RegexTimeout);
    private static readonly Regex SlackApp = new("^xapp-[A-Za-z0-9-]{10,200}\\z", RegexOptions.CultureInvariant, RegexTimeout);
    private static readonly Regex SlackChannel = new("^[CGD][A-Z0-9]{6,20}\\z", RegexOptions.CultureInvariant, RegexTimeout);
    private static readonly Regex SlackUser = new("^[UW][A-Z0-9]{6,20}\\z", RegexOptions.CultureInvariant, RegexTimeout);
    private static readonly Regex DiscordBot = new("^[A-Za-z0-9._-]{30,120}\\z", RegexOptions.CultureInvariant, RegexTimeout);
    private static readonly Regex Snowflake = new("^[0-9]{15,25}\\z", RegexOptions.CultureInvariant, RegexTimeout);

    private byte[] Seal(string kind, byte[] payload)
    {
        var prefix = Encoding.UTF8.GetBytes("chat:" + kind + "\n");
        var plain = new byte[prefix.Length + payload.Length];
        prefix.CopyTo(plain, 0);
        payload.CopyTo(plain, prefix.Length);
        try { return protector.Protect(plain); }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    private byte[] Open(string kind, byte[] blob)
    {
        var plain = protector.Unprotect(blob);
        var prefix = Encoding.UTF8.GetBytes("chat:" + kind + "\n");
        if (plain.Length < prefix.Length || !plain.AsSpan(0, prefix.Length).SequenceEqual(prefix))
        {
            CryptographicOperations.ZeroMemory(plain);
            throw new ToolException(ErrorCodes.CredentialUnavailable);
        }
        var payload = plain[prefix.Length..];
        CryptographicOperations.ZeroMemory(plain);
        return payload;
    }

    private sealed record Row(string Kind, bool Enabled, long Revision, byte[] Blob, DateTimeOffset UpdatedAt);

    private Row? ReadRow(string kind) => database.Read(db => db.One("SELECT kind, enabled, revision, config_blob, updated_at FROM chat_channels WHERE kind=$k",
        r => new Row(r.GetString(0), r.GetInt64(1) != 0, r.GetInt64(2), (byte[])r.GetValue(3), r.Time(4)), ("$k", kind)));

    internal ChatConfig? LoadConfig(string kind)
    {
        var row = ReadRow(kind);
        if (row is null) return null;
        var payload = Open(kind, row.Blob);
        try { return JsonSerializer.Deserialize<ChatConfig>(payload, StrictJson.Output); }
        finally { CryptographicOperations.ZeroMemory(payload); }
    }

    public ChatSettings? Get(string kind)
    {
        var row = ReadRow(kind);
        if (row is null) return null;
        var c = LoadConfig(kind) ?? throw new ToolException(ErrorCodes.CredentialUnavailable);
        return new ChatSettings(kind, row.Enabled, row.Revision, c.Channel, c.Approvers, c.MaxRisk, c.BotToken.Length > 0, !string.IsNullOrEmpty(c.AppToken), row.UpdatedAt, c.Standing);
    }

    public IReadOnlyList<ChatSettings> List()
    {
        var result = new List<ChatSettings>();
        foreach (var kind in Kinds)
        {
            try { if (Get(kind) is { } s) result.Add(s); }
            catch (Exception e) when (e is CryptographicException or ToolException) { }
        }
        return result;
    }

    public void RegisterAllForRedaction()
    {
        foreach (var kind in Kinds)
        {
            try
            {
                var c = LoadConfig(kind);
                if (c is null) continue;
                redactor.RegisterSecret(c.BotToken);
                if (!string.IsNullOrEmpty(c.AppToken)) redactor.RegisterSecret(c.AppToken);
            }
            catch (Exception e) when (e is CryptographicException or ToolException or ArgumentException) { }
        }
    }

    /// <summary>Input from the administrator. A null token on an existing channel keeps the stored one.</summary>
    internal sealed record Input(bool Enabled, string? BotToken, string? AppToken, string Channel, IReadOnlyList<string>? Approvers, string? MaxRisk, bool? Standing = null);

    /// <summary>Validates and stores a channel. <paramref name="isAnotherSecret"/> refuses a token that a connection already holds.</summary>
    internal ChatSettings Save(string kind, Input input, Func<string, bool> isAnotherSecret)
    {
        Check.OneOf(kind, "kind", Kinds);
        var existing = LoadConfig(kind);
        var bot = string.IsNullOrEmpty(input.BotToken) ? existing?.BotToken : input.BotToken;
        var app = string.IsNullOrEmpty(input.AppToken) ? existing?.AppToken : input.AppToken;
        var errors = new List<string>();
        var slack = kind == "slack";
        if (bot is null || !Matches(slack ? SlackBot : DiscordBot, bot)) errors.Add("botToken");
        if (slack && (app is null || !Matches(SlackApp, app))) errors.Add("appToken");
        if (!slack && !string.IsNullOrEmpty(input.AppToken)) errors.Add("appToken");
        if (!Matches(slack ? SlackChannel : Snowflake, input.Channel ?? "")) errors.Add("channel");
        var approvers = (input.Approvers ?? []).Select(a => a.Trim()).Where(a => a.Length > 0).Distinct(StringComparer.Ordinal).ToList();
        if (approvers.Count > MaxApprovers || approvers.Any(a => !Matches(slack ? SlackUser : Snowflake, a))) errors.Add("approvers");
        var risk = input.MaxRisk ?? existing?.MaxRisk ?? "write";
        if (!Risks.Contains(risk)) errors.Add("maxRisk");
        if (errors.Count > 0) throw ToolException.Invalid(errors[0]);
        // One token must not both decide approvals and be usable by an agent through a connection.
        if (isAnotherSecret(bot!) || (app is not null && isAnotherSecret(app))) throw ToolException.Invalid("botToken");

        // Lasting choices (always allow this, allow for some hours) are offered in Discord only; Slack keeps approve once and deny.
        var standing = !slack && (input.Standing ?? existing?.Standing ?? false);
        var config = new ChatConfig(bot!, slack ? app : null, input.Channel!, approvers, risk, standing);
        var payload = JsonSerializer.SerializeToUtf8Bytes(config, StrictJson.Output);
        var now = clock.GetUtcNow().Iso();
        database.Write(db => db.Exec(
            "INSERT INTO chat_channels(kind, enabled, config_blob, revision, updated_at) VALUES ($k,$e,$b,1,$t) " +
            "ON CONFLICT(kind) DO UPDATE SET enabled=$e, config_blob=$b, revision=revision+1, updated_at=$t",
            ("$k", kind), ("$e", input.Enabled ? 1 : 0), ("$b", Seal(kind, payload)), ("$t", now)));
        CryptographicOperations.ZeroMemory(payload);
        redactor.RegisterSecret(bot!);
        if (slack && app is not null) redactor.RegisterSecret(app);
        return Get(kind)!;
    }

    public bool Remove(string kind) => database.Write(db => db.Exec("DELETE FROM chat_channels WHERE kind=$k", ("$k", kind))) > 0;

    private static bool Matches(Regex pattern, string value)
    {
        try { return value.Length <= 300 && pattern.IsMatch(value); }
        catch (RegexMatchTimeoutException) { return false; }
    }
}
