using System.IO.Pipes;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using PirateBrig.Core;
using Microsoft.Extensions.Logging;

namespace PirateBrig.Broker.Ipc;

/// <summary>
/// The OS-authenticated identity of a local client: a Windows SID or "uid:N". Derived from the connection by the
/// operating system, never from request content.
/// </summary>
public sealed record IpcCaller(string Identity);

/// <summary>
/// One local broker endpoint.
///
/// On Windows it is a named pipe with an explicit ACL: only listed SIDs may connect, network logons are denied unless
/// explicitly allowed, clients cannot create pipe instances, and the first instance is created exclusively so an
/// existing squatter pipe makes startup fail.
///
/// On Linux it is a Unix domain socket in a directory that group and others cannot write to. The kernel reports the
/// connecting user id (SO_PEERCRED); a connection from an unlisted user is closed before anything is read from it.
/// </summary>
public sealed class IpcServer : IAsyncDisposable
{
    private const int IdleTimeoutSeconds = 300;
    private readonly string _name;
    private readonly HashSet<string> _allowed;
    private readonly Func<IpcCaller, IpcRequest, CancellationToken, Task<IpcResponse>> _handler;
    private readonly ILogger _log;
    private readonly int _maxInstances;
    private readonly string? _socketPath;
    private readonly bool _allowNetworkLogon;
    private readonly CancellationTokenSource _cts = new();
    private readonly List<Task> _connections = [];
    private Task? _acceptLoop;
    private NamedPipeServerStream? _pending;
    private Socket? _listener;

    /// <param name="socketDirectory">Linux only: directory in which the socket "&lt;name&gt;.sock" is created.</param>
    /// <param name="allowNetworkLogon">Windows only: do not deny network logons. Needed when clients arrive through an SSH server on the same machine.</param>
    public IpcServer(string name, IEnumerable<string> allowedClientIdentities, Func<IpcCaller, IpcRequest, CancellationToken, Task<IpcResponse>> handler, ILogger log,
        int maxInstances = 16, string? socketDirectory = null, bool allowNetworkLogon = false)
    {
        _name = name; _handler = handler; _log = log; _maxInstances = maxInstances; _allowNetworkLogon = allowNetworkLogon;
        _allowed = new HashSet<string>(allowedClientIdentities, StringComparer.OrdinalIgnoreCase);
        if (!OperatingSystem.IsWindows())
            _socketPath = SocketPath(socketDirectory ?? throw new InvalidOperationException("a socket directory is required"), name);
    }

    public static string SocketPath(string directory, string name) => Path.Combine(directory, name + ".sock");

    [SupportedOSPlatform("windows")]
    public static PipeSecurity BuildSecurity(IEnumerable<string> allowedClientSids, bool allowNetworkLogon = false)
    {
        var self = WindowsIdentity.GetCurrent().User ?? throw new InvalidOperationException("no process identity");
        var security = new PipeSecurity();
        security.SetOwner(self);
        // Deny entries are evaluated first: no remote (network logon) or anonymous client, whatever else matches.
        if (!allowNetworkLogon)
            security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.AnonymousSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
        security.AddAccessRule(new PipeAccessRule(self, PipeAccessRights.FullControl, AccessControlType.Allow));
        foreach (var sid in allowedClientSids.Where(LocalIdentity.IsSid).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var s = new SecurityIdentifier(sid);
            if (s.Equals(self)) continue;
            // Read and write data only. No CreateNewInstance, no ChangePermissions, no TakeOwnership.
            security.AddAccessRule(new PipeAccessRule(s, PipeAccessRights.ReadWrite, AccessControlType.Allow));
        }
        return security;
    }

    public void Start()
    {
        if (OperatingSystem.IsWindows())
        {
            var security = BuildSecurity(_allowed, _allowNetworkLogon);
            _pending = CreatePipe(security, first: true);
            _acceptLoop = Task.Run(() => AcceptPipesAsync(security));
        }
        else
        {
            _listener = BindSocket(_socketPath!);
            _acceptLoop = Task.Run(AcceptSocketsAsync);
        }
    }

    // ---------------------------------------------------------------- Windows named pipe

    [SupportedOSPlatform("windows")]
    private NamedPipeServerStream CreatePipe(PipeSecurity security, bool first) =>
        NamedPipeServerStreamAcl.Create(_name, PipeDirection.InOut, _maxInstances, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | (first ? PipeOptions.FirstPipeInstance : PipeOptions.None), 0, 0, security);

    /// <summary>
    /// Bounded connections with backpressure: at capacity no new connection is taken, so further clients wait in
    /// their own connect timeout instead of being accepted and dropped. Returns false when the server is stopping.
    /// </summary>
    private async Task<bool> WaitForCapacityAsync(CancellationToken ct)
    {
        while (true)
        {
            Task[] active;
            lock (_connections)
            {
                _connections.RemoveAll(t => t.IsCompleted);
                active = [.. _connections];
            }
            if (active.Length < _maxInstances - 1) return true;
            try { await Task.WhenAny(active).WaitAsync(ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return false; }
        }
    }

    private async Task AcceptPipesAsync(PipeSecurity security)
    {
        if (!OperatingSystem.IsWindows()) return;
        var ct = _cts.Token;
        while (!ct.IsCancellationRequested)
        {
            if (!await WaitForCapacityAsync(ct).ConfigureAwait(false)) break;

            var stream = _pending ?? CreatePipe(security, first: false);
            _pending = null;
            try
            {
                await stream.WaitForConnectionAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { await stream.DisposeAsync().ConfigureAwait(false); break; }
            catch (IOException) { await stream.DisposeAsync().ConfigureAwait(false); continue; }

            // Impersonation is only possible after data has been read from the pipe, so identification is deferred to the first frame.
            lock (_connections) _connections.Add(Task.Run(() => ServeAsync(stream, () => IdentifyPipe(stream), ct), CancellationToken.None));
        }
    }

    private IpcCaller? IdentifyPipe(NamedPipeServerStream stream)
    {
        if (!OperatingSystem.IsWindows()) return null;
        try
        {
            string? sid = null;
            stream.RunAsClient(() => { if (OperatingSystem.IsWindows()) sid = WindowsIdentity.GetCurrent(TokenAccessLevels.Query).User?.Value; });
            if (sid is null || !LocalIdentity.IsSid(sid) || sid == "S-1-5-7") return null;
            return new IpcCaller(sid);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException or System.Security.SecurityException)
        {
            _log.LogWarning("endpoint {Endpoint}: caller identity could not be established ({Type})", _name, e.GetType().Name);
            return null;
        }
    }

    // ---------------------------------------------------------------- Linux Unix domain socket

    [UnsupportedOSPlatform("windows")]
    private static Socket BindSocket(string path)
    {
        var directory = Path.GetDirectoryName(path) ?? throw new InvalidOperationException("socket path has no directory");
        if (!Directory.Exists(directory))
            Directory.CreateDirectory(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute | UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute);

        // Nobody but the owner may create or replace entries here; otherwise another account could plant a look-alike socket.
        if ((File.GetUnixFileMode(directory) & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0)
            throw new InvalidOperationException("the socket directory is writable by group or others");

        if (File.Exists(path))
        {
            // A socket that still answers belongs to a running broker: fail instead of taking it over.
            using (var probe = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified))
            {
                try { probe.Connect(new UnixDomainSocketEndPoint(path)); throw new IOException("the broker endpoint is already in use"); }
                catch (SocketException) { }
            }
            File.Delete(path);
        }

        var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            listener.Bind(new UnixDomainSocketEndPoint(path));
            // Any local account may reach the socket; the kernel-reported user id decides who is served. An installer can
            // narrow this further with directory group permissions.
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.OtherRead | UnixFileMode.OtherWrite);
            listener.Listen(16);
            return listener;
        }
        catch
        {
            listener.Dispose();
            throw;
        }
    }

    private async Task AcceptSocketsAsync()
    {
        var ct = _cts.Token;
        while (!ct.IsCancellationRequested)
        {
            if (!await WaitForCapacityAsync(ct).ConfigureAwait(false)) break;

            Socket socket;
            try { socket = await _listener!.AcceptAsync(ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
            catch (SocketException) { continue; }
            catch (ObjectDisposedException) { break; }

            // Identified before anything is read. An unlisted account is disconnected without being served.
            var identity = LocalIdentity.PeerOf(socket);
            if (identity is null || !_allowed.Contains(identity))
            {
                socket.Dispose();
                continue;
            }
            var caller = new IpcCaller(identity);
            var stream = new NetworkStream(socket, ownsSocket: true);
            lock (_connections) _connections.Add(Task.Run(() => ServeAsync(stream, () => caller, ct), CancellationToken.None));
        }
    }

    // ---------------------------------------------------------------- shared request loop

    private async Task ServeAsync(Stream stream, Func<IpcCaller?> identify, CancellationToken ct)
    {
        await using var _ = stream.ConfigureAwait(false);
        IpcCaller? caller = null;
        try
        {
            Task<byte[]?>? pendingRead = null;
            while (!ct.IsCancellationRequested)
            {
                pendingRead ??= IpcFraming.ReadFrameAsync(stream, ct);
                var frame = await pendingRead.WaitAsync(TimeSpan.FromSeconds(IdleTimeoutSeconds), ct).ConfigureAwait(false);
                pendingRead = null;
                if (frame is null) return;

                caller ??= identify();
                if (caller is null) return;

                IpcRequest? request;
                try
                {
                    using var doc = StrictJson.ParseDocument(frame);
                    request = doc.RootElement.Deserialize<IpcRequest>(StrictJson.Input);
                    if (request is not null) request = request with { Params = request.Params.Clone() };
                }
                catch (JsonException) { request = null; }

                IpcResponse response;
                if (request is null || request.RequestId is not { Length: > 0 and <= 64 } || request.Method is not { Length: > 0 and <= 64 })
                    response = new IpcResponse("invalid", false, null, new ToolException(ErrorCodes.InvalidArgument).ToError("invalid"));
                else
                {
                    // A client cancels an in-flight read by closing its connection. Watching the connection while the handler
                    // runs turns that into cancellation. Accepted maintenance runs in the worker and is not tied to this token.
                    using var requestCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    var handlerTask = _handler(caller, request, requestCts.Token);
                    pendingRead = IpcFraming.ReadFrameAsync(stream, ct);
                    if (await Task.WhenAny(handlerTask, pendingRead).ConfigureAwait(false) != handlerTask)
                    {
                        // Disconnect, or a second request sent before the first was answered: stop and close.
                        await requestCts.CancelAsync().ConfigureAwait(false);
                        await ((Task)handlerTask).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
                        return;
                    }
                    response = await handlerTask.ConfigureAwait(false);
                }

                await IpcFraming.WriteAsync(stream, response, ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) { }
        catch (TimeoutException) { }
        catch (IOException) { }
        catch (InvalidDataException) { }
        catch (Exception e)
        {
            // Type name only: exception text can carry request or target content.
            _log.LogWarning("endpoint {Endpoint} connection ended: {Type}", _name, e.GetType().Name);
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _cts.CancelAsync().ConfigureAwait(false);
        _listener?.Dispose();
        if (_acceptLoop is not null) await _acceptLoop.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        _pending?.Dispose();
        if (_listener is not null && _socketPath is not null)
        {
            try { File.Delete(_socketPath); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
        Task[] open;
        lock (_connections) open = [.. _connections];
        await Task.WhenAll(open).WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        _cts.Dispose();
    }
}
