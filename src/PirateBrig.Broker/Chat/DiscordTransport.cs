using System.Net.Http.Headers;
using System.Net.WebSockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;

namespace PirateBrig.Broker.Chat;

/// <summary>
/// Discord through its gateway (ADR 031): an outbound websocket authenticated with the bot token, so no port is opened. Button
/// presses arrive as INTERACTION_CREATE events and must be answered within three seconds through the interaction callback.
/// Only the broker's own messages carry buttons the broker will honour, because every button value is checked against the
/// stored request by <see cref="ChatModule"/>; this class only carries them.
/// </summary>
internal sealed class DiscordTransport(ChatConfig config, ChatEndpoints endpoints, PressHandler onPress, ILogger log) : IChatTransport
{
    private static readonly Regex Snowflake = new("^[0-9]{15,25}\\z", RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(50));
    private static readonly Regex InteractionToken = new("^[A-Za-z0-9._-]{20,300}\\z", RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(50));

    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(15) };
    private readonly CancellationTokenSource _stop = new();
    private Task? _loop;
    private volatile string _state = "connecting";
    private volatile string? _lastError;

    public string Kind => "discord";
    public string State => _state;
    public string? LastError => _lastError;

    public void Start() => _loop ??= Task.Run(RunAsync);

    // ---------------------------------------------------------------- REST

    private async Task<JsonDocument> CallAsync(HttpMethod method, string path, object? body, CancellationToken ct, bool bot = true)
    {
        using var request = new HttpRequestMessage(method, endpoints.DiscordApi.TrimEnd('/') + path);
        if (bot) request.Headers.Authorization = new AuthenticationHeaderValue("Bot", config.BotToken);
        if (body is not null) request.Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json");
        try
        {
            using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            if (response.StatusCode == System.Net.HttpStatusCode.NoContent) return JsonDocument.Parse("{}");
            if (!response.IsSuccessStatusCode)
            {
                // Only the status class is kept; Discord's message text is untrusted.
                throw new ChatTransportException(response.StatusCode switch
                {
                    System.Net.HttpStatusCode.Unauthorized => "not_authenticated",
                    System.Net.HttpStatusCode.Forbidden => "forbidden",
                    System.Net.HttpStatusCode.NotFound => "not_found",
                    System.Net.HttpStatusCode.TooManyRequests => "rate_limited",
                    _ => "error",
                });
            }
            return await ChatWire.ReadBoundedAsync(response, ct).ConfigureAwait(false);
        }
        catch (HttpRequestException) { throw new ChatTransportException("unreachable"); }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested) { throw new ChatTransportException("timeout"); }
    }

    private static string Truncate(string text, int max) => text.Length <= max ? text : text[..(max - 1)] + "…";

    public async Task<string?> PostAsync(ChatMessage message, CancellationToken ct)
    {
        var payload = new JsonObject
        {
            ["content"] = Truncate(message.Text, 1900),
            // Nothing in a request's text may ping a role, @everyone or a person.
            ["allowed_mentions"] = new JsonObject { ["parse"] = new JsonArray() },
        };
        if (message.Buttons.Count > 0)
        {
            // Discord allows five buttons on a line and five lines; the broker never posts more than two lines of four.
            var lines = new JsonArray();
            foreach (var group in message.Buttons.GroupBy(b => b.Row).OrderBy(g => g.Key).Take(5))
            {
                var row = new JsonArray();
                foreach (var b in group.Take(5))
                    row.Add(new JsonObject { ["type"] = 2, ["style"] = b.Danger ? 4 : b.Quiet ? 2 : 3, ["label"] = Truncate(b.Label, 80), ["custom_id"] = message.Value + ":" + b.Action });
                lines.Add(new JsonObject { ["type"] = 1, ["components"] = row });
            }
            payload["components"] = lines;
        }
        using var doc = await CallAsync(HttpMethod.Post, "/channels/" + config.Channel + "/messages", payload, ct).ConfigureAwait(false);
        var id = ChatWire.Str(doc.RootElement, "id");
        return id is not null && Snowflake.IsMatch(id) ? config.Channel + "|" + id : null;
    }

    public async Task EditAsync(string reference, string text, CancellationToken ct)
    {
        var parts = reference.Split('|');
        if (parts.Length != 2 || !Snowflake.IsMatch(parts[0]) || !Snowflake.IsMatch(parts[1])) return;
        using var _ = await CallAsync(HttpMethod.Patch, "/channels/" + parts[0] + "/messages/" + parts[1],
            new { content = Truncate(text, 1900), components = Array.Empty<object>(), allowed_mentions = new { parse = Array.Empty<string>() } }, ct).ConfigureAwait(false);
    }

    public async Task<ChatTestResult> TestAsync(CancellationToken ct)
    {
        try
        {
            using var me = await CallAsync(HttpMethod.Get, "/users/@me", null, ct).ConfigureAwait(false);
            using var channel = await CallAsync(HttpMethod.Get, "/channels/" + config.Channel, null, ct).ConfigureAwait(false);
            using var gateway = await CallAsync(HttpMethod.Get, "/gateway/bot", null, ct).ConfigureAwait(false);
            return new ChatTestResult(true, "Bot token, channel and gateway all accepted.");
        }
        catch (ChatTransportException e) { return new ChatTestResult(false, e.Code); }
    }

    // ---------------------------------------------------------------- gateway

    private async Task RunAsync()
    {
        var failures = 0;
        while (!_stop.IsCancellationRequested)
        {
            try
            {
                _state = "connecting";
                var url = await GatewayAddressAsync(_stop.Token).ConfigureAwait(false);
                await ListenAsync(url, () => failures = 0, _stop.Token).ConfigureAwait(false);
                _lastError = null;
            }
            catch (OperationCanceledException) when (_stop.IsCancellationRequested) { return; }
            catch (Exception e)
            {
                failures++;
                _state = "failed";
                _lastError = e is ChatTransportException c ? c.Code : "error";
                log.LogWarning("discord gateway failed with {Exception} ({Code})", e.GetType().Name, _lastError);
            }
            try { await Task.Delay(ChatWire.Backoff(failures), _stop.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
        }
    }

    private async Task<Uri> GatewayAddressAsync(CancellationToken ct)
    {
        using var doc = await CallAsync(HttpMethod.Get, "/gateway/bot", null, ct).ConfigureAwait(false);
        var text = ChatWire.Str(doc.RootElement, "url") ?? throw new ChatTransportException("bad_response");
        if (!Uri.TryCreate(text, UriKind.Absolute, out var uri)) throw new ChatTransportException("bad_response");
        var local = endpoints.AllowLocalWebSockets && uri.Scheme == "ws" && uri.IsLoopback;
        var discord = uri.Scheme == "wss" && (uri.Host is "gateway.discord.gg" || uri.Host.EndsWith(".discord.gg", StringComparison.OrdinalIgnoreCase) || uri.Host.EndsWith(".discord.media", StringComparison.OrdinalIgnoreCase) || uri.Host.EndsWith(".discord.com", StringComparison.OrdinalIgnoreCase));
        if (!local && !discord) throw new ChatTransportException("bad_socket_address");
        return new UriBuilder(uri) { Query = "v=10&encoding=json" }.Uri;
    }

    private async Task ListenAsync(Uri url, Action connected, CancellationToken ct)
    {
        using var socket = new ClientWebSocket();
        await socket.ConnectAsync(url, ct).ConfigureAwait(false);
        using var session = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var sendLock = new SemaphoreSlim(1, 1);
        long sequence = -1;
        long lastAck = Environment.TickCount64;
        async Task SendAsync(object payload)
        {
            var bytes = JsonSerializer.SerializeToUtf8Bytes(payload);
            await sendLock.WaitAsync(session.Token).ConfigureAwait(false);
            try { await socket.SendAsync(bytes, WebSocketMessageType.Text, true, session.Token).ConfigureAwait(false); }
            finally { sendLock.Release(); }
        }

        Task? heartbeat = null;
        try
        {
            while (socket.State == WebSocketState.Open && !session.IsCancellationRequested)
            {
                var text = await ChatWire.ReceiveTextAsync(socket, session.Token).ConfigureAwait(false);
                if (text is null) return;
                using var doc = ChatWire.TryParse(text);
                if (doc is null || doc.RootElement.ValueKind != JsonValueKind.Object) continue;
                var root = doc.RootElement;
                if (root.TryGetProperty("s", out var s) && s.ValueKind == JsonValueKind.Number && s.TryGetInt64(out var seq)) sequence = seq;
                var op = root.TryGetProperty("op", out var o) && o.ValueKind == JsonValueKind.Number ? o.GetInt32() : -1;
                switch (op)
                {
                    case 10: // Hello: heartbeat interval, then identify
                        var interval = root.TryGetProperty("d", out var d) && d.TryGetProperty("heartbeat_interval", out var hi) && hi.TryGetInt32(out var ms) ? Math.Clamp(ms, 500, 120_000) : 41_250;
                        heartbeat = Task.Run(async () =>
                        {
                            while (!session.IsCancellationRequested)
                            {
                                await Task.Delay(interval, session.Token).ConfigureAwait(false);
                                // Two missed acknowledgements mean the connection is dead without having said so.
                                if (Environment.TickCount64 - Volatile.Read(ref lastAck) > interval * 2.5) { await session.CancelAsync().ConfigureAwait(false); return; }
                                await SendAsync(new { op = 1, d = sequence < 0 ? (long?)null : sequence }).ConfigureAwait(false);
                            }
                        }, CancellationToken.None);
                        // Interactions are delivered without any privileged intent.
                        await SendAsync(new { op = 2, d = new { token = config.BotToken, intents = 0, properties = new { os = "piratebrig", browser = "piratebrig", device = "piratebrig" } } }).ConfigureAwait(false);
                        break;
                    case 11:
                        Volatile.Write(ref lastAck, Environment.TickCount64);
                        break;
                    case 1:
                        await SendAsync(new { op = 1, d = sequence < 0 ? (long?)null : sequence }).ConfigureAwait(false);
                        break;
                    case 7: // reconnect requested
                    case 9: // invalid session
                        return;
                    case 0:
                        var t = ChatWire.Str(root, "t");
                        if (t == "READY") { _state = "connected"; _lastError = null; connected(); Volatile.Write(ref lastAck, Environment.TickCount64); }
                        else if (t == "INTERACTION_CREATE" && root.TryGetProperty("d", out var data))
                        {
                            // Answered inside this loop: the three-second window is short and the work is a database read.
                            await HandleInteractionAsync(data.Clone(), session.Token).ConfigureAwait(false);
                        }
                        break;
                }
            }
        }
        catch (OperationCanceledException) when (session.IsCancellationRequested && !ct.IsCancellationRequested)
        {
            throw new ChatTransportException("heartbeat_lost");
        }
        finally
        {
            await session.CancelAsync().ConfigureAwait(false);
            if (heartbeat is not null) { try { await heartbeat.ConfigureAwait(false); } catch (Exception) { } }
        }
    }

    private async Task HandleInteractionAsync(JsonElement d, CancellationToken ct)
    {
        try
        {
            var id = ChatWire.Str(d, "id");
            var token = ChatWire.Str(d, "token");
            // Both go into a URL, and both came from a message, so both are checked first.
            if (id is null || token is null || !Snowflake.IsMatch(id) || !InteractionToken.IsMatch(token)) return;
            if (!d.TryGetProperty("type", out var type) || type.ValueKind != JsonValueKind.Number || type.GetInt32() != 3) return;
            var customId = ChatWire.Str(d, "data", "custom_id");
            var user = ChatWire.Str(d, "member", "user", "id") ?? ChatWire.Str(d, "user", "id");
            var channel = ChatWire.Str(d, "channel_id");
            if (customId is null || user is null || channel is null || customId.Length > 100) return;
            var cut = customId.LastIndexOf(':');
            if (cut < 0) return;
            var action = customId[(cut + 1)..];
            if (!ChatActions.All.Contains(action)) return;

            var result = await onPress(new ChatPress(user, channel, action, customId[..cut])).ConfigureAwait(false);
            // Type 7 rewrites the message and drops the buttons; type 4 with flag 64 is a reply only the presser sees.
            object body = result.Final
                ? new { type = 7, data = new { content = Truncate(result.Text, 1900), components = Array.Empty<object>(), allowed_mentions = new { parse = Array.Empty<string>() } } }
                : new { type = 4, data = new { content = Truncate(result.Text, 500), flags = 64, allowed_mentions = new { parse = Array.Empty<string>() } } };
            using var _ = await CallAsync(HttpMethod.Post, "/interactions/" + id + "/" + token + "/callback", body, ct, bot: false).ConfigureAwait(false);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            log.LogWarning("discord interaction failed with {Exception}", e.GetType().Name);
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync().ConfigureAwait(false);
        if (_loop is not null) { try { await _loop.ConfigureAwait(false); } catch (Exception) { } }
        _http.Dispose();
        _stop.Dispose();
    }
}
