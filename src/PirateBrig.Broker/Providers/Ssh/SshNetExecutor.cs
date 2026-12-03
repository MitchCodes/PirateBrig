using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using PirateBrig.Core;
using Renci.SshNet;
using Renci.SshNet.Common;

namespace PirateBrig.Broker.Providers.Ssh;

public sealed record SshExec(int ExitStatus, byte[] Stdout);

/// <summary>Raised only when the executor is certain the command was never sent to the target.</summary>
public sealed class SshNotSentException(string code) : Exception(code)
{
    public string Code { get; } = code;
}

/// <summary>Raised when the command may have reached the target but its outcome is unknown.</summary>
public sealed class SshOutcomeUnknownException() : Exception("outcome unknown");

public interface ISshExecutor
{
    /// <param name="verb">A single fixed word from the provider's closed verb table. Never caller text.</param>
    Task<SshExec> RunAsync(ProviderTarget target, CredentialLease lease, string verb, byte[]? stdin, int maxOutputBytes, CancellationToken ct);
    Task<ConnectivityObservation> ProbeAsync(ProviderTarget target, CredentialLease? lease, CancellationToken ct);

    /// <summary>
    /// Reads the host key a server presents and disconnects before any login is attempted. The result is shown to the
    /// administrator for confirmation; this method pins nothing and trusts nothing. Null when the address does not answer as SSH.
    /// </summary>
    Task<PresentedHostKey?> FetchHostKeyAsync(IPAddress address, int port, CancellationToken ct);
}

/// <param name="Fingerprint">In the form used for pins: "SHA256:" followed by the unpadded base64 digest.</param>
public sealed record PresentedHostKey(string Algorithm, string Fingerprint);

/// <summary>
/// SSH transport with fail-closed identity checks:
///  - connects only to an administrator-approved IP literal, after checking that DNS does not point anywhere else;
///  - accepts only a host key whose SHA-256 fingerprint is pinned in the trust profile. There is no trust-on-first-use
///    and no option to skip the check;
///  - never forwards an agent, never requests a terminal, never uses a proxy from the environment;
///  - bounds output and discards stderr unread.
/// </summary>
public sealed class SshNetExecutor(BrokerOptions options, Func<string, CancellationToken, Task<IPAddress[]>>? resolver = null) : ISshExecutor
{
    private readonly Func<string, CancellationToken, Task<IPAddress[]>> _resolve = resolver ?? DefaultResolveAsync;

    private static async Task<IPAddress[]> DefaultResolveAsync(string host, CancellationToken ct)
    {
        try { return await Dns.GetHostAddressesAsync(host, ct).ConfigureAwait(false); }
        catch (SocketException) { return []; }
    }

    /// <summary>
    /// Every address the name resolves to must be approved. A name that resolves anywhere else is treated as a
    /// possible DNS manipulation and refused. If the name does not resolve, the first approved address is used;
    /// identity still rests on the pinned host key, not on the address.
    /// </summary>
    public async Task<IPAddress> ResolveApprovedAsync(ProviderTarget target, CancellationToken ct)
    {
        var resolved = await _resolve(target.Hostname, ct).ConfigureAwait(false);
        if (resolved.Length > 0)
        {
            if (resolved.Any(a => !AddressPolicy.IsApproved(a, target.ApprovedAddresses)))
                throw new SshNotSentException(ErrorCodes.TrustFailure);
            var chosen = resolved[0];
            return chosen.IsIPv4MappedToIPv6 ? chosen.MapToIPv4() : chosen;
        }
        foreach (var a in target.ApprovedAddresses)
            if (IPAddress.TryParse(a, out var ip) && !AddressPolicy.IsForbidden(ip)) return ip;
        throw new SshNotSentException(ErrorCodes.TrustFailure);
    }

    private static string[] Pins(ProviderTarget target)
    {
        // No pin, no connection. An endpoint without an SSH host key profile is never contacted.
        if (target.Trust is not { Kind: "ssh-host-key" } trust || trust.Fingerprints.Count == 0)
            throw new SshNotSentException(ErrorCodes.TrustFailure);
        return [.. trust.Fingerprints];
    }

    private static bool PinMatches(string[] pins, string sha256Fingerprint)
    {
        var presented = Encoding.ASCII.GetBytes("SHA256:" + sha256Fingerprint.TrimEnd('='));
        var match = false;
        foreach (var pin in pins)
            match |= CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(pin.TrimEnd('=')), presented);
        return match;
    }

    private static AuthenticationMethod Authentication(CredentialLease lease)
    {
        switch (lease.Kind)
        {
            case "ssh-private-key":
                using (var ms = new MemoryStream(lease.Material.ToArray(), writable: false))
                    return new PrivateKeyAuthenticationMethod(lease.Username, new PrivateKeyFile(ms));
            case "password":
                return new PasswordAuthenticationMethod(lease.Username, lease.Material.ToArray());
            default:
                throw new SshNotSentException(ErrorCodes.CredentialUnavailable);
        }
    }

    private async Task<(SshClient Client, Func<bool> HostKeyRejected)> ConnectAsync(ProviderTarget target, CredentialLease lease, CancellationToken ct)
    {
        if (target.Protocol != "ssh" || lease.EndpointId != target.EndpointId) throw new SshNotSentException(ErrorCodes.CredentialUnavailable);
        var pins = Pins(target);
        var address = await ResolveApprovedAsync(target, ct).ConfigureAwait(false);

        AuthenticationMethod auth;
        try { auth = Authentication(lease); }
        catch (Exception e) when (e is SshException or InvalidOperationException or ArgumentException or FormatException)
        {
            throw new SshNotSentException(ErrorCodes.CredentialUnavailable);
        }

        var info = new ConnectionInfo(address.ToString(), target.Port, lease.Username, auth) { Timeout = TimeSpan.FromSeconds(options.ConnectDeadlineSeconds), RetryAttempts = 1 };
        var client = new SshClient(info) { KeepAliveInterval = Timeout.InfiniteTimeSpan };
        var rejected = false;
        client.HostKeyReceived += (_, e) =>
        {
            e.CanTrust = PinMatches(pins, e.FingerPrintSHA256);
            if (!e.CanTrust) rejected = true;
        };
        try
        {
            await client.ConnectAsync(ct).ConfigureAwait(false);
            return (client, () => rejected);
        }
        catch (Exception e)
        {
            client.Dispose();
            if (e is OperationCanceledException) throw;
            // Nothing in the exception is surfaced: it can contain banner text or other target-controlled content.
            if (rejected) throw new SshNotSentException(ErrorCodes.TrustFailure);
            if (e is SshAuthenticationException) throw new SshNotSentException(ErrorCodes.CredentialUnavailable);
            if (e is SshOperationTimeoutException or TimeoutException) throw new SshNotSentException(ErrorCodes.Timeout);
            throw new SshNotSentException(ErrorCodes.TargetUnavailable);
        }
    }

    public async Task<SshExec> RunAsync(ProviderTarget target, CredentialLease lease, string verb, byte[]? stdin, int maxOutputBytes, CancellationToken ct)
    {
        if (verb.Length is 0 or > 32 || !verb.All(c => char.IsAsciiLetterLower(c) || c == '-')) throw new SshNotSentException(ErrorCodes.InternalError);
        var (client, _) = await ConnectAsync(target, lease, ct).ConfigureAwait(false);
        using (client)
        {
            using var command = client.CreateCommand(verb);
            Task execution;
            try
            {
                execution = command.ExecuteAsync(ct);
            }
            catch (Exception e) when (e is SshException or InvalidOperationException)
            {
                throw new SshNotSentException(ErrorCodes.TargetUnavailable);
            }

            try
            {
                // SSH.NET reads can block without observing the token. Dropping the connection on cancellation is what
                // actually releases them, so a deadline or a client disconnect always ends the request.
                await using var abort = ct.Register(() => { try { client.Disconnect(); } catch (Exception) { } });

                // Arguments travel as data on stdin, never on the command line: exactly one JSON line. The helper reads
                // one line and does not depend on the stream being closed.
                await using (var input = command.CreateInputStream())
                {
                    var line = stdin is { Length: > 0 } ? stdin : "{}"u8.ToArray();
                    if (line.AsSpan().IndexOfAny((byte)'\n', (byte)'\r') >= 0) throw new ProviderException(ErrorCodes.InternalError);
                    await input.WriteAsync(line, ct).ConfigureAwait(false);
                    await input.WriteAsync("\n"u8.ToArray(), ct).ConfigureAwait(false);
                    await input.FlushAsync(ct).ConfigureAwait(false);
                }

                using var output = new MemoryStream();
                var buffer = new byte[8192];
                int n;
                while ((n = await command.OutputStream.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
                {
                    if (output.Length + n > maxOutputBytes)
                    {
                        // Oversized output is rejected outright; nothing partial is parsed or retained. Dropping the
                        // connection stops the target from streaming more into memory. The drop is time-boxed so a
                        // misbehaving peer cannot stall this request.
                        await Task.Run(client.Disconnect, CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(2), CancellationToken.None)
                            .ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
                        throw new ProviderException(ErrorCodes.ResponseRejected);
                    }
                    output.Write(buffer, 0, n);
                }
                await execution.ConfigureAwait(false);
                return new SshExec(command.ExitStatus ?? -1, output.ToArray());
            }
            catch (ProviderException) { throw; }
            catch (OperationCanceledException) { throw; }
            catch (Exception e) when (e is SshException or IOException or SocketException or ObjectDisposedException or InvalidOperationException)
            {
                throw new SshOutcomeUnknownException();
            }
        }
    }

    public async Task<PresentedHostKey?> FetchHostKeyAsync(IPAddress address, int port, CancellationToken ct)
    {
        if (AddressPolicy.IsForbidden(address) || port is < 1 or > 65535) throw new SshNotSentException(ErrorCodes.InvalidArgument);
        const string user = "piratebrig-key-probe";
        var info = new ConnectionInfo(address.ToString(), port, user, new NoneAuthenticationMethod(user)) { Timeout = TimeSpan.FromSeconds(options.ConnectDeadlineSeconds), RetryAttempts = 1 };
        using var client = new SshClient(info) { KeepAliveInterval = Timeout.InfiniteTimeSpan };
        PresentedHostKey? presented = null;
        client.HostKeyReceived += (_, e) =>
        {
            // The key is recorded and then refused, which ends the handshake before authentication begins.
            if (e.FingerPrintSHA256 is { Length: > 0 and <= 64 } fp && e.HostKeyName is { Length: > 0 and <= 64 } name && name.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '@' or '.'))
                presented = new PresentedHostKey(name, "SHA256:" + fp.TrimEnd('='));
            e.CanTrust = false;
        };
        try { await client.ConnectAsync(ct).ConfigureAwait(false); }
        catch (OperationCanceledException) { throw; }
        catch (Exception) { /* expected: the key was refused, or the address did not answer. Nothing from the exception is used. */ }
        return presented;
    }

    public async Task<ConnectivityObservation> ProbeAsync(ProviderTarget target, CredentialLease? lease, CancellationToken ct)
    {
        var started = Stopwatch.GetTimestamp();
        if (lease is null)
        {
            // Transport mode: a TCP connection and the protocol banner only. No key exchange, no login attempt,
            // so nothing is added to the target's authentication counters.
            IPAddress address;
            try { address = await ResolveApprovedAsync(target, ct).ConfigureAwait(false); }
            catch (SshNotSentException) { return new ConnectivityObservation(false, "failed", null, null); }
            try
            {
                using var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeout.CancelAfter(TimeSpan.FromSeconds(options.ConnectDeadlineSeconds));
                await socket.ConnectAsync(new IPEndPoint(address, target.Port), timeout.Token).ConfigureAwait(false);
                var banner = new byte[8];
                var read = await socket.ReceiveAsync(banner, timeout.Token).ConfigureAwait(false);
                var isSsh = read >= 4 && Encoding.ASCII.GetString(banner, 0, 4) == "SSH-";
                return new ConnectivityObservation(isSsh, "not_applicable", null, isSsh ? Stopwatch.GetElapsedTime(started).TotalMilliseconds : null);
            }
            catch (Exception e) when (e is SocketException or OperationCanceledException && !ct.IsCancellationRequested)
            {
                return new ConnectivityObservation(false, "not_applicable", null, null);
            }
        }

        try
        {
            var (client, _) = await ConnectAsync(target, lease, ct).ConfigureAwait(false);
            client.Dispose();
            return new ConnectivityObservation(true, "verified", true, Stopwatch.GetElapsedTime(started).TotalMilliseconds);
        }
        catch (SshNotSentException e)
        {
            return e.Code switch
            {
                ErrorCodes.TrustFailure => new ConnectivityObservation(true, "failed", null, null),
                // The host key was verified before authentication was attempted and refused.
                ErrorCodes.CredentialUnavailable => new ConnectivityObservation(true, "verified", false, null),
                _ => new ConnectivityObservation(false, "not_applicable", null, null),
            };
        }
    }
}
