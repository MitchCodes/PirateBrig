using System.Net.WebSockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace PirateBrig.Broker.Chat;

/// <summary>Where the chat services live. The defaults are the real services; only tests change them.</summary>
public sealed record ChatEndpoints(string SlackApi = "https://slack.com/api", string DiscordApi = "https://discord.com/api/v10", bool AllowLocalWebSockets = false);

/// <param name="Value">Opaque text the broker put on the button: request id, nonce and digest prefix.</param>
/// <param name="Action">One of <see cref="ChatActions.All"/>.</param>
internal sealed record ChatPress(string UserId, string ChannelId, string Action, string Value);

/// <summary>The decisions a button can carry. Slack only ever carries "a" and "d"; the others are Discord's.</summary>
internal static class ChatActions
{
    public const string Once = "a", Deny = "d", Remember = "r", Hours1 = "h1", Hours4 = "h4", Hours24 = "h24";
    public static readonly IReadOnlyList<string> All = [Once, Deny, Remember, Hours1, Hours4, Hours24];
    public static int? HoursOf(string action) => action switch { Hours1 => 1, Hours4 => 4, Hours24 => 24, _ => null };
}

/// <param name="Text">Shown to the person who pressed.</param>
/// <param name="Final">True when a decision was recorded: the original message is rewritten without buttons. False is a private refusal.</param>
internal sealed record PressResult(string Text, bool Final);

internal delegate Task<PressResult> PressHandler(ChatPress press);

/// <param name="Quiet">A lasting choice, drawn plain so it is not mistaken for the ordinary approval.</param>
/// <param name="Row">Which line of buttons it sits on (Discord).</param>
internal sealed record ChatButton(string Label, string Action, bool Danger, bool Quiet = false, int Row = 0);

/// <param name="Value">The button value (no meaning to the chat service); empty when there are no buttons.</param>
internal sealed record ChatMessage(string Text, string Value, IReadOnlyList<ChatButton> Buttons);

internal sealed record ChatTestResult(bool Ok, string Detail);

/// <summary>A failure that carries only a short code from a fixed alphabet, never text from the chat service.</summary>
internal sealed class ChatTransportException(string code) : Exception(code)
{
    public string Code { get; } = code;
}

internal interface IChatTransport : IAsyncDisposable
{
    string Kind { get; }
    /// <summary>"connecting", "connected" or "failed".</summary>
    string State { get; }
    string? LastError { get; }
    void Start();
    /// <summary>Posts a request. Returns a reference to the message, or null if the service gave none.</summary>
    Task<string?> PostAsync(ChatMessage message, CancellationToken ct);
    Task EditAsync(string reference, string text, CancellationToken ct);
    Task<ChatTestResult> TestAsync(CancellationToken ct);
}

internal static class ChatWire
{
    public const int MaxMessageBytes = 1 << 20;
    public const int MaxResponseBytes = 256 * 1024;
    private static readonly Regex Code = new("^[a-z][a-z0-9_]{0,39}\\z", RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(50));

    /// <summary>A service's error text is untrusted. Only a short lower-case code survives; anything else becomes "error".</summary>
    public static string SafeCode(string? text) => text is not null && Code.IsMatch(text) ? text : "error";

    public static async Task<string?> ReceiveTextAsync(ClientWebSocket socket, CancellationToken ct)
    {
        var buffer = new byte[8192];
        using var stream = new MemoryStream();
        while (true)
        {
            var r = await socket.ReceiveAsync(buffer, ct).ConfigureAwait(false);
            if (r.MessageType == WebSocketMessageType.Close) return null;
            if (r.MessageType == WebSocketMessageType.Text) stream.Write(buffer, 0, r.Count);
            if (stream.Length > MaxMessageBytes) throw new ChatTransportException("message_too_large");
            if (r.EndOfMessage) break;
        }
        return Encoding.UTF8.GetString(stream.ToArray());
    }

    public static JsonDocument? TryParse(string text)
    {
        try { return JsonDocument.Parse(text); }
        catch (JsonException) { return null; }
    }

    public static string? Str(JsonElement e, params string[] path)
    {
        foreach (var p in path)
        {
            if (e.ValueKind != JsonValueKind.Object || !e.TryGetProperty(p, out var next)) return null;
            e = next;
        }
        return e.ValueKind == JsonValueKind.String ? e.GetString() : null;
    }

    public static async Task<JsonDocument> ReadBoundedAsync(HttpResponseMessage response, CancellationToken ct)
    {
        await using var body = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var stream = new MemoryStream();
        var buffer = new byte[8192];
        int n;
        while ((n = await body.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
        {
            stream.Write(buffer, 0, n);
            if (stream.Length > MaxResponseBytes) throw new ChatTransportException("response_too_large");
        }
        try { return JsonDocument.Parse(stream.ToArray()); }
        catch (JsonException) { throw new ChatTransportException("bad_response"); }
    }

    /// <summary>The next reconnect delay: one second, doubling, never more than a minute.</summary>
    public static TimeSpan Backoff(int failures) => TimeSpan.FromSeconds(Math.Min(60, Math.Pow(2, Math.Min(failures, 6))));
}
