using System.Net.Http.Headers;
using System.Net.WebSockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;

namespace PirateBrig.Broker.Chat;

/// <summary>
/// Slack through Socket Mode (ADR 031): the broker opens an outbound websocket with an app-level token, so no port is opened
/// and Slack needs no way to reach this machine. Button presses arrive as "interactive" envelopes on that socket, which only
/// Slack can write to because the connection was authenticated with our token. Each envelope is acknowledged first and then
/// handled; what a press means is decided by <see cref="ChatModule"/>, never here.
/// </summary>
internal sealed class SlackTransport(ChatConfig config, ChatEndpoints endpoints, PressHandler onPress, ILogger log) : IChatTransport
{
    public const string ApproveAction = "pb_approve";
    public const string DenyAction = "pb_deny";

    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(15) };
    private readonly CancellationTokenSource _stop = new();
    private Task? _loop;
    private volatile string _state = "connecting";
    private volatile string? _lastError;

    public string Kind => "slack";
    public string State => _state;
    public string? LastError => _lastError;

    public void Start() => _loop ??= Task.Run(RunAsync);

    // ---------------------------------------------------------------- Web API

    private async Task<JsonDocument> CallAsync(string method, string token, object? body, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, endpoints.SlackApi.TrimEnd('/') + "/" + method);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Content = new StringContent(JsonSerializer.Serialize(body ?? new { }), Encoding.UTF8, "application/json");
        try
        {
            using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            var doc = await ChatWire.ReadBoundedAsync(response, ct).ConfigureAwait(false);
            if (!doc.RootElement.TryGetProperty("ok", out var ok) || ok.ValueKind != JsonValueKind.True)
            {
                var code = ChatWire.SafeCode(ChatWire.Str(doc.RootElement, "error"));
                doc.Dispose();
                throw new ChatTransportException(code);
            }
            return doc;
        }
        catch (HttpRequestException) { throw new ChatTransportException("unreachable"); }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested) { throw new ChatTransportException("timeout"); }
    }

    private static JsonObject Section(string text) => new() { ["type"] = "section", ["text"] = new JsonObject { ["type"] = "plain_text", ["text"] = Truncate(text, 2900), ["emoji"] = false } };

    private static string Truncate(string text, int max) => text.Length <= max ? text : text[..(max - 1)] + "…";

    public async Task<string?> PostAsync(ChatMessage message, CancellationToken ct)
    {
        var blocks = new JsonArray { Section(message.Text) };
        if (message.Buttons.Count > 0)
        {
            var elements = new JsonArray();
            foreach (var b in message.Buttons)
            {
                var button = new JsonObject
                {
                    ["type"] = "button", ["text"] = new JsonObject { ["type"] = "plain_text", ["text"] = b.Label, ["emoji"] = false },
                    ["action_id"] = b.Action == "a" ? ApproveAction : DenyAction, ["value"] = message.Value,
                };
                if (b.Danger) button["style"] = "danger"; else button["style"] = "primary";
                elements.Add(button);
            }
            blocks.Add(new JsonObject { ["type"] = "actions", ["elements"] = elements });
        }
        using var doc = await CallAsync("chat.postMessage", config.BotToken, new { channel = config.Channel, text = Truncate(message.Text, 3000), blocks, unfurl_links = false, unfurl_media = false }, ct).ConfigureAwait(false);
        var channel = ChatWire.Str(doc.RootElement, "channel");
        var ts = ChatWire.Str(doc.RootElement, "ts");
        return channel is not null && ts is not null ? channel + "|" + ts : null;
    }

    public async Task EditAsync(string reference, string text, CancellationToken ct)
    {
        var parts = reference.Split('|');
        if (parts.Length != 2) return;
        using var _ = await CallAsync("chat.update", config.BotToken, new { channel = parts[0], ts = parts[1], text = Truncate(text, 3000), blocks = new JsonArray { Section(text) } }, ct).ConfigureAwait(false);
    }

    public async Task<ChatTestResult> TestAsync(CancellationToken ct)
    {
        try
        {
            using var who = await CallAsync("auth.test", config.BotToken, null, ct).ConfigureAwait(false);
            using var channel = await CallAsync("conversations.info", config.BotToken, new { channel = config.Channel }, ct).ConfigureAwait(false);
            // The app-level token is checked the way it will be used: by asking for a socket address.
            using var socket = await CallAsync("apps.connections.open", config.AppToken ?? "", null, ct).ConfigureAwait(false);
            return new ChatTestResult(true, "Bot token, channel and Socket Mode token all accepted.");
        }
        catch (ChatTransportException e) { return new ChatTestResult(false, e.Code); }
    }

    // ---------------------------------------------------------------- Socket Mode

    private async Task RunAsync()
    {
        var failures = 0;
        while (!_stop.IsCancellationRequested)
        {
            try
            {
                _state = "connecting";
                var url = await OpenSocketAsync(_stop.Token).ConfigureAwait(false);
                await ListenAsync(url, () => failures = 0, _stop.Token).ConfigureAwait(false);
                _lastError = null;
            }
            catch (OperationCanceledException) when (_stop.IsCancellationRequested) { return; }
            catch (Exception e)
            {
                failures++;
                _state = "failed";
                _lastError = e is ChatTransportException c ? c.Code : "error";
                log.LogWarning("slack socket failed with {Exception} ({Code})", e.GetType().Name, _lastError);
            }
            try { await Task.Delay(ChatWire.Backoff(failures), _stop.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
        }
    }

    private async Task<Uri> OpenSocketAsync(CancellationToken ct)
    {
        using var doc = await CallAsync("apps.connections.open", config.AppToken ?? "", null, ct).ConfigureAwait(false);
        var text = ChatWire.Str(doc.RootElement, "url") ?? throw new ChatTransportException("bad_response");
        // The address comes from a response, so it is checked: encrypted, and a Slack host.
        if (!Uri.TryCreate(text, UriKind.Absolute, out var uri)) throw new ChatTransportException("bad_response");
        var local = endpoints.AllowLocalWebSockets && uri.Scheme == "ws" && uri.IsLoopback;
        var slack = uri.Scheme == "wss" && (uri.Host == "slack.com" || uri.Host.EndsWith(".slack.com", StringComparison.OrdinalIgnoreCase));
        if (!local && !slack) throw new ChatTransportException("bad_socket_address");
        return uri;
    }

    private async Task ListenAsync(Uri url, Action connected, CancellationToken ct)
    {
        using var socket = new ClientWebSocket();
        await socket.ConnectAsync(url, ct).ConfigureAwait(false);
        var sendLock = new SemaphoreSlim(1, 1);
        async Task SendAsync(object payload)
        {
            var bytes = JsonSerializer.SerializeToUtf8Bytes(payload);
            await sendLock.WaitAsync(ct).ConfigureAwait(false);
            try { await socket.SendAsync(bytes, WebSocketMessageType.Text, true, ct).ConfigureAwait(false); }
            finally { sendLock.Release(); }
        }

        while (socket.State == WebSocketState.Open && !ct.IsCancellationRequested)
        {
            var text = await ChatWire.ReceiveTextAsync(socket, ct).ConfigureAwait(false);
            if (text is null) return;
            using var doc = ChatWire.TryParse(text);
            if (doc is null) continue;
            var root = doc.RootElement;
            var type = ChatWire.Str(root, "type");
            switch (type)
            {
                case "hello":
                    _state = "connected";
                    _lastError = null;
                    connected();
                    break;
                case "disconnect":
                    // Slack asks for a fresh connection now and then; that is routine.
                    return;
                default:
                    var envelope = ChatWire.Str(root, "envelope_id");
                    if (envelope is null || envelope.Length > 100) break;
                    // Acknowledged first: Slack gives a few seconds, and what follows reads the database.
                    await SendAsync(new { envelope_id = envelope }).ConfigureAwait(false);
                    if (type == "interactive" && root.TryGetProperty("payload", out var payload))
                    {
                        var clone = payload.Clone();
                        _ = Task.Run(() => HandleInteractiveAsync(clone, ct), CancellationToken.None);
                    }
                    break;
            }
        }
    }

    private async Task HandleInteractiveAsync(JsonElement payload, CancellationToken ct)
    {
        try
        {
            if (ChatWire.Str(payload, "type") != "block_actions") return;
            var user = ChatWire.Str(payload, "user", "id");
            var channel = ChatWire.Str(payload, "channel", "id") ?? ChatWire.Str(payload, "container", "channel_id");
            var ts = ChatWire.Str(payload, "message", "ts");
            if (user is null || channel is null || !payload.TryGetProperty("actions", out var actions) || actions.ValueKind != JsonValueKind.Array || actions.GetArrayLength() == 0) return;
            var first = actions[0];
            var actionId = ChatWire.Str(first, "action_id");
            var value = ChatWire.Str(first, "value");
            var action = actionId == ApproveAction ? "a" : actionId == DenyAction ? "d" : null;
            if (action is null || value is null || value.Length > 300) return;

            var result = await onPress(new ChatPress(user, channel, action, value)).ConfigureAwait(false);
            if (result.Final && ts is not null) await EditAsync(channel + "|" + ts, result.Text, ct).ConfigureAwait(false);
            else using (await CallAsync("chat.postEphemeral", config.BotToken, new { channel, user, text = Truncate(result.Text, 500) }, ct).ConfigureAwait(false)) { }
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            log.LogWarning("slack interaction failed with {Exception}", e.GetType().Name);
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
