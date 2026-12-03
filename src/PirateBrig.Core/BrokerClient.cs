using System.IO.Pipes;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text.Json;

namespace PirateBrig.Core;

/// <summary>Raised when the pipe is not owned by the expected broker identity. The client refuses to send anything.</summary>
public sealed class BrokerIdentityException() : Exception("The broker endpoint is not owned by the expected identity.");

/// <summary>
/// Local client for a broker pipe. Before sending any request it checks that the pipe object is owned by the expected
/// broker identity, so a look-alike pipe created by another account is refused. It holds no infrastructure credentials.
/// </summary>
public sealed class BrokerClient : IAsyncDisposable
{
    private readonly Stream _stream;
    private readonly SemaphoreSlim _gate = new(1, 1);

    private BrokerClient(Stream stream) => _stream = stream;

    /// <summary>Administrative session token sent with each request, once logged in. Unused on the agent channel.</summary>
    public string? Session { get; set; }

    /// <summary>A remote client's bearer token, forwarded by the gateway on its own endpoint. Unused everywhere else.</summary>
    public string? ClientToken { get; set; }

    /// <param name="pipeName">A pipe name on Windows. Elsewhere, the absolute path of the broker's Unix socket.</param>
    /// <param name="expectedServerSid">Identity that must own the endpoint: a SID, or "uid:N". Null means the current user (local use only).</param>
    public static async Task<BrokerClient> ConnectAsync(string pipeName, string? expectedServerSid, TimeSpan timeout, CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows()) return await ConnectSocketAsync(pipeName, expectedServerSid, timeout, ct).ConfigureAwait(false);
        // Identification lets the broker read our SID but not act as us.
        var stream = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        try
        {
            await stream.ConnectAsync(timeout, ct).ConfigureAwait(false);
            VerifyOwner(stream, expectedServerSid);
            return new BrokerClient(stream);
        }
        catch
        {
            await stream.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private static async Task<BrokerClient> ConnectSocketAsync(string path, string? expectedIdentity, TimeSpan timeout, CancellationToken ct)
    {
        var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(timeout);
            try { await socket.ConnectAsync(new UnixDomainSocketEndPoint(path), limit.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { throw new TimeoutException(); }
            catch (SocketException) { throw new IOException("broker endpoint not available"); }

            // The kernel reports who is listening. A look-alike socket created by another account is refused before anything is sent.
            var owner = LocalIdentity.PeerOf(socket);
            if (owner is null || owner != (expectedIdentity ?? LocalIdentity.Current())) throw new BrokerIdentityException();
            return new BrokerClient(new NetworkStream(socket, ownsSocket: true));
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    [SupportedOSPlatform("windows")]
    private static void VerifyOwner(NamedPipeClientStream stream, string? expectedServerSid)
    {
        var expected = expectedServerSid ?? WindowsIdentity.GetCurrent().User?.Value;
        string? owner;
        try
        {
            owner = stream.GetAccessControl().GetOwner(typeof(SecurityIdentifier))?.Value;
        }
        catch (Exception e) when (e is UnauthorizedAccessException or InvalidOperationException or IOException)
        {
            throw new BrokerIdentityException();
        }
        if (owner is null || !string.Equals(owner, expected, StringComparison.OrdinalIgnoreCase))
            throw new BrokerIdentityException();
    }

    public async Task<IpcResponse> SendAsync(string method, JsonElement parameters, CancellationToken ct)
    {
        var request = new IpcRequest(Guid.NewGuid().ToString("N"), method, parameters, Session, ClientToken);
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await IpcFraming.WriteAsync(_stream, request, ct).ConfigureAwait(false);
            var frame = await IpcFraming.ReadFrameAsync(_stream, ct).ConfigureAwait(false) ?? throw new IOException("broker closed the connection");
            using var doc = JsonDocument.Parse(frame);
            var response = doc.RootElement.Deserialize<IpcResponse>(StrictJson.Output) ?? throw new IOException("empty response");
            return response with { Result = response.Result?.Clone() };
        }
        finally
        {
            _gate.Release();
        }
    }

    public Task<IpcResponse> SendAsync<T>(string method, T parameters, CancellationToken ct) =>
        SendAsync(method, JsonSerializer.SerializeToElement(parameters, StrictJson.Output), ct);

    public async ValueTask DisposeAsync()
    {
        await _stream.DisposeAsync().ConfigureAwait(false);
        _gate.Dispose();
    }
}
