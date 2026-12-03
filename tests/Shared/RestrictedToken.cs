using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace PirateBrig.Tests;

/// <summary>
/// Runs code under a restricted copy of the current token in which the user's own SID is deny-only and all
/// privileges are removed. Such a token can only match allow entries through its groups, so it stands in for
/// "an identity not named in the ACL" without needing a second account or elevation. It is weaker evidence than a
/// genuinely separate account, which remains an owner-run test.
/// </summary>
public static class RestrictedToken
{
    private const uint DisableMaxPrivilege = 0x1;
    private const uint TokenAllAccess = 0xF01FF;

    [StructLayout(LayoutKind.Sequential)]
    private struct SidAndAttributes { public IntPtr Sid; public uint Attributes; }

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateRestrictedToken(IntPtr existing, uint flags, uint disableSidCount, [In] SidAndAttributes[] sidsToDisable,
        uint deletePrivilegeCount, IntPtr privilegesToDelete, uint restrictedSidCount, IntPtr sidsToRestrict, out IntPtr newToken);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);

    public static void Run(Action action)
    {
        var user = WindowsIdentity.GetCurrent().User ?? throw new InvalidOperationException("no user SID");
        var sidBytes = new byte[user.BinaryLength];
        user.GetBinaryForm(sidBytes, 0);
        var pinned = GCHandle.Alloc(sidBytes, GCHandleType.Pinned);
        if (!OpenProcessToken(GetCurrentProcess(), TokenAllAccess, out var process)) throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            var disable = new[] { new SidAndAttributes { Sid = pinned.AddrOfPinnedObject(), Attributes = 0 } };
            if (!CreateRestrictedToken(process, DisableMaxPrivilege, 1, disable, 0, IntPtr.Zero, 0, IntPtr.Zero, out var restricted))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            using var handle = new SafeAccessTokenHandle(restricted);
            WindowsIdentity.RunImpersonated(handle, action);
        }
        finally
        {
            CloseHandle(process);
            pinned.Free();
        }
    }
}
