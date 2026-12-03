using System.Buffers.Binary;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace PirateBrig.Core;

/// <summary>
/// Operating-system identities as the broker names them: a Windows SID ("S-1-5-21-…") or a Unix user id ("uid:1000").
/// An identity is always obtained from the operating system for a connection, never from the content of a request.
/// </summary>
public static class LocalIdentity
{
    public const string WindowsSidKind = "windows-sid";
    public const string UnixUidKind = "unix-uid";

    [DllImport("libc", EntryPoint = "geteuid")]
    private static extern uint GetEffectiveUserId();

    /// <summary>The identity this process runs as.</summary>
    public static string Current() =>
        OperatingSystem.IsWindows() ? WindowsIdentity.GetCurrent().User?.Value ?? throw new InvalidOperationException("no process identity")
        : Uid(GetEffectiveUserId());

    public static string Uid(uint uid) => "uid:" + uid.ToString(System.Globalization.CultureInfo.InvariantCulture);

    public static bool IsSid(string? s) =>
        !string.IsNullOrEmpty(s) && s.StartsWith("S-1-", StringComparison.Ordinal) && s.Length <= 184 && s.All(c => char.IsAsciiDigit(c) || c is 'S' or '-');

    public static bool IsUid(string? s) =>
        s is { Length: > 4 and <= 14 } && s.StartsWith("uid:", StringComparison.Ordinal) && s.AsSpan(4).IndexOfAnyExceptInRange('0', '9') < 0
        && uint.TryParse(s.AsSpan(4), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out _)
        && (s.Length == 5 || s[4] != '0');

    public static bool IsValid(string? s) => IsSid(s) || IsUid(s);

    /// <summary>The root account. Never acceptable as an agent identity.</summary>
    public static bool IsRoot(string? s) => s == "uid:0";

    /// <summary>How an identity is stored: a binding kind and the value within that kind.</summary>
    public static (string Kind, string Value) Split(string identity) =>
        IsUid(identity) ? (UnixUidKind, identity[4..]) : (WindowsSidKind, identity);

    public static string Join(string kind, string value) => kind == UnixUidKind ? "uid:" + value : value;

    /// <summary>
    /// The user id of the process at the other end of a connected Unix domain socket, as recorded by the kernel when
    /// the connection was made. Linux only: SO_PEERCRED with struct ucred { pid, uid, gid }. Null when unavailable.
    /// </summary>
    public static string? PeerOf(Socket socket)
    {
        if (!OperatingSystem.IsLinux()) return null;
        try
        {
            const int SolSocket = 1, SoPeerCred = 17;
            Span<byte> credentials = stackalloc byte[12];
            if (socket.GetRawSocketOption(SolSocket, SoPeerCred, credentials) != 12) return null;
            return Uid(BinaryPrimitives.ReadUInt32LittleEndian(credentials[4..]));
        }
        catch (SocketException)
        {
            return null;
        }
    }
}
