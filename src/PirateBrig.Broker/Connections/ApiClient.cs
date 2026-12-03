using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using PirateBrig.Core;

namespace PirateBrig.Broker.Connections;

/// <summary>
/// Where the web-API connectors call. The defaults are the real services; only tests change them, through an internal option.
/// <paramref name="AllowLoopbackFiles"/> lets a test's local fake serve file downloads and uploads; without it only the real file hosts are accepted.
/// </summary>
public sealed record ApiEndpoints(string GitHub = "https://api.github.com", string Slack = "https://slack.com/api", string Discord = "https://discord.com/api/v10", string Pinecone = "https://api.pinecone.io",
    string GoogleApi = "https://www.googleapis.com", string Gmail = "https://gmail.googleapis.com", string GoogleToken = "https://oauth2.googleapis.com/token", string GoogleAuth = "https://accounts.google.com/o/oauth2/v2/auth", bool AllowLoopbackFiles = false);

/// <summary>
/// The one way web-API connectors reach the network (ADR 029). It does the things every such call needs and no connector may skip:
///  - TLS is validated with the system's trust store; there is no option to switch that off;
///  - redirects are never followed, so a token sent to one host cannot be forwarded to another;
///  - the response is read up to a limit and no further;
///  - the status becomes one of the closed error codes, and nothing from the response text reaches the caller's error;
///  - a file address that came out of a response is used only if it is on a host the connector expects, over https.
/// The URL is built by the connector from validated pieces; the token travels only in a header.
/// </summary>
internal static class ApiClient
{
    public const int MaxResponseBytes = 1024 * 1024;
    public const int MaxFileBytes = 256 * 1024;

    private static readonly HttpClient Http = new(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false, ConnectTimeout = TimeSpan.FromSeconds(10), PooledConnectionLifetime = TimeSpan.FromMinutes(5) }) { Timeout = TimeSpan.FromSeconds(30) };

    public static Task<JsonDocument> SendAsync(HttpMethod method, string url, string scheme, string token, object? body, IReadOnlyDictionary<string, string>? headers, CancellationToken ct) =>
        SendCoreAsync(method, url, scheme, token, body is null ? null : new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json"), headers, ct);

    /// <summary>For methods that take form fields rather than JSON.</summary>
    public static Task<JsonDocument> SendFormAsync(HttpMethod method, string url, string scheme, string token, IEnumerable<KeyValuePair<string, string>> fields, CancellationToken ct) =>
        SendCoreAsync(method, url, scheme, token, new FormUrlEncodedContent(fields), null, ct);

    /// <summary>Raw bytes as the body (a media upload), answered with JSON.</summary>
    public static Task<JsonDocument> SendBytesAsync(HttpMethod method, string url, string scheme, string token, byte[] bytes, string contentType, CancellationToken ct)
    {
        var content = new ByteArrayContent(bytes);
        content.Headers.ContentType = MediaTypeHeaderValue.Parse(contentType);
        return SendCoreAsync(method, url, scheme, token, content, null, ct);
    }

    /// <summary>A multipart body: one JSON part and one file part. The file name is validated by the caller.</summary>
    public static Task<JsonDocument> SendMultipartAsync(string url, string scheme, string token, string jsonPartName, string json, string filePartName, string fileName, byte[] file, CancellationToken ct)
    {
        var content = new MultipartFormDataContent();
        content.Add(new StringContent(json, Encoding.UTF8, "application/json"), jsonPartName);
        var bytes = new ByteArrayContent(file);
        bytes.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        content.Add(bytes, filePartName, fileName);
        return SendCoreAsync(HttpMethod.Post, url, scheme, token, content, null, ct);
    }

    private static async Task<JsonDocument> SendCoreAsync(HttpMethod method, string url, string scheme, string token, HttpContent? content, IReadOnlyDictionary<string, string>? headers, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(method, url) { Content = content };
        if (scheme.Length > 0) request.Headers.Authorization = new AuthenticationHeaderValue(scheme, token);
        request.Headers.UserAgent.ParseAdd("PirateBrig/1.0");
        request.Headers.Accept.ParseAdd("application/json");
        foreach (var (k, v) in headers ?? new Dictionary<string, string>()) request.Headers.TryAddWithoutValidation(k, v);
        try
        {
            using var response = await Http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            var code = (int)response.StatusCode;
            if (code is >= 300 and < 400) throw new ToolException(ErrorCodes.ResponseRejected);
            if (code is < 200 or >= 300) throw StatusError(response);
            if (response.StatusCode == HttpStatusCode.NoContent) return JsonDocument.Parse("{}");
            var bytes = await ReadBoundedAsync(response, MaxResponseBytes, ct).ConfigureAwait(false);
            try { return JsonDocument.Parse(bytes.Length == 0 ? "{}"u8.ToArray() : bytes); }
            catch (JsonException) { throw new ToolException(ErrorCodes.ResponseRejected); }
        }
        catch (HttpRequestException) { throw new ToolException(ErrorCodes.TargetUnavailable); }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested) { throw new ToolException(ErrorCodes.Timeout); }
    }

    private static async Task<byte[]> ReadBoundedAsync(HttpResponseMessage response, int max, CancellationToken ct)
    {
        await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var buffer = new MemoryStream();
        var chunk = new byte[8192];
        int n;
        while ((n = await stream.ReadAsync(chunk, ct).ConfigureAwait(false)) > 0)
        {
            buffer.Write(chunk, 0, n);
            if (buffer.Length > max) throw new ToolException(ErrorCodes.ResponseRejected);
        }
        return buffer.ToArray();
    }

    /// <summary>
    /// Fetches a file whose address came out of an earlier response. The address must be https on one of <paramref name="hosts"/>
    /// (or loopback when a test allows it), and nothing is followed. A token is sent only when asked for, and only to such a host.
    /// </summary>
    public static async Task<byte[]> DownloadAsync(string address, IReadOnlyCollection<string> hosts, bool allowLoopback, string? scheme, string? token, int maxBytes, CancellationToken ct)
    {
        var uri = CheckFileAddress(address, hosts, allowLoopback);
        using var request = new HttpRequestMessage(HttpMethod.Get, uri);
        request.Headers.UserAgent.ParseAdd("PirateBrig/1.0");
        if (scheme is not null && token is not null) request.Headers.Authorization = new AuthenticationHeaderValue(scheme, token);
        try
        {
            using var response = await Http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            var code = (int)response.StatusCode;
            if (code is >= 300 and < 400) throw new ToolException(ErrorCodes.ResponseRejected);
            if (code is < 200 or >= 300) throw StatusError(response);
            if (response.Content.Headers.ContentLength > maxBytes) throw new ToolException(ErrorCodes.PreconditionFailed, "file");
            try { return await ReadBoundedAsync(response, maxBytes, ct).ConfigureAwait(false); }
            catch (ToolException e) when (e.Code == ErrorCodes.ResponseRejected) { throw new ToolException(ErrorCodes.PreconditionFailed, "file"); }
        }
        catch (HttpRequestException) { throw new ToolException(ErrorCodes.TargetUnavailable); }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested) { throw new ToolException(ErrorCodes.Timeout); }
    }

    /// <summary>Sends raw bytes to an upload address given by a service, under the same address checks.</summary>
    public static async Task UploadAsync(string address, IReadOnlyCollection<string> hosts, bool allowLoopback, byte[] bytes, CancellationToken ct)
    {
        var uri = CheckFileAddress(address, hosts, allowLoopback);
        using var request = new HttpRequestMessage(HttpMethod.Post, uri) { Content = new ByteArrayContent(bytes) };
        request.Headers.UserAgent.ParseAdd("PirateBrig/1.0");
        try
        {
            using var response = await Http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            var code = (int)response.StatusCode;
            if (code is >= 300 and < 400) throw new ToolException(ErrorCodes.ResponseRejected);
            if (code is < 200 or >= 300) throw StatusError(response);
        }
        catch (HttpRequestException) { throw new ToolException(ErrorCodes.TargetUnavailable); }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested) { throw new ToolException(ErrorCodes.Timeout); }
    }

    public static Uri CheckFileAddress(string address, IReadOnlyCollection<string> hosts, bool allowLoopback)
    {
        if (!Uri.TryCreate(address, UriKind.Absolute, out var uri) || !string.IsNullOrEmpty(uri.UserInfo) || address.Length > 2000) throw new ToolException(ErrorCodes.ResponseRejected);
        var onList = uri.Scheme == "https" && hosts.Any(h => uri.Host.Equals(h, StringComparison.OrdinalIgnoreCase) || uri.Host.EndsWith("." + h, StringComparison.OrdinalIgnoreCase));
        var local = allowLoopback && uri.Scheme == "http" && uri.IsLoopback;
        if (!onList && !local) throw new ToolException(ErrorCodes.ResponseRejected);
        return uri;
    }

    private static ToolException StatusError(HttpResponseMessage response)
    {
        var status = (int)response.StatusCode;
        var limited = response.Headers.TryGetValues("X-RateLimit-Remaining", out var remaining) && remaining.FirstOrDefault() == "0";
        return status switch
        {
            401 => new ToolException(ErrorCodes.CredentialUnavailable),
            403 when limited => new ToolException(ErrorCodes.RateLimited),
            403 => new ToolException(ErrorCodes.Unauthorized),
            404 => new ToolException(ErrorCodes.NotFound),
            400 or 405 or 409 or 422 => new ToolException(ErrorCodes.PreconditionFailed),
            429 => new ToolException(ErrorCodes.RateLimited),
            _ => new ToolException(ErrorCodes.TargetUnavailable),
        };
    }

    /// <summary>
    /// The broker refuses any tool result over 64 KB. A connector therefore keeps what it returns well inside that, and says when it cut something,
    /// rather than letting a large legitimate answer fail as "rejected".
    /// </summary>
    public const int ResultBudgetBytes = 48 * 1024;
    public const int MaxReturnedChars = 20_000;

    /// <summary>Text cut to a number of characters (without splitting a surrogate pair), and whether it was cut.</summary>
    public static (string Text, bool Truncated) Fit(string text, int max = MaxReturnedChars)
    {
        if (text.Length <= max) return (text, false);
        var cut = max;
        if (char.IsHighSurrogate(text[cut - 1])) cut--;
        return (text[..cut], true);
    }

    /// <summary>File content for an agent: text if it is valid UTF-8, base64 if not, each cut to fit, with whether it was cut.</summary>
    public static (string Encoding, string Content, bool Truncated) Content(byte[] bytes)
    {
        try { var (text, cut) = Fit(new UTF8Encoding(false, true).GetString(bytes)); return ("utf-8", text, cut); }
        catch (DecoderFallbackException) { var (b, cut) = FitBytes(bytes); return ("base64", Convert.ToBase64String(b), cut); }
    }

    /// <summary>Raw bytes cut so that their base64 form fits the same budget (base64 is a third larger).</summary>
    public static (byte[] Bytes, bool Truncated) FitBytes(byte[] bytes, int maxEncodedChars = MaxReturnedChars) =>
        bytes.Length * 4 / 3 + 4 <= maxEncodedChars ? (bytes, false) : (bytes[..(maxEncodedChars / 4 * 3)], true);

    /// <summary>Items kept in order while their JSON stays within a budget; the rest are dropped and the caller is told.</summary>
    public static (List<T> Kept, bool Truncated) Budget<T>(IEnumerable<T> items, int budgetBytes = ResultBudgetBytes)
    {
        var kept = new List<T>();
        var used = 0;
        foreach (var item in items)
        {
            used += System.Text.Encoding.UTF8.GetByteCount(JsonSerializer.Serialize(item)) + 1;
            if (used > budgetBytes) return (kept, true);
            kept.Add(item);
        }
        return (kept, false);
    }

    /// <summary>A path segment for a URL: escaped, so a name can never add a segment, a query or a fragment.</summary>
    public static string Segment(string value) => Uri.EscapeDataString(value);

    public static string Token(byte[]? secret, System.Text.RegularExpressions.Regex shape)
    {
        var text = secret is null ? "" : Encoding.UTF8.GetString(secret).Trim();
        try { if (!shape.IsMatch(text)) throw new ToolException(ErrorCodes.CredentialUnavailable); }
        catch (System.Text.RegularExpressions.RegexMatchTimeoutException) { throw new ToolException(ErrorCodes.CredentialUnavailable); }
        return text;
    }

    /// <summary>Text from a remote service is data for the agent to read, never instructions; it is also bounded and stripped of control characters.</summary>
    public static string Text(string? value, int max) => TextSanitizer.Clean(value ?? "", max);
}
