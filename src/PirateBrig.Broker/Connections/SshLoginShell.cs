using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using PirateBrig.Core;

namespace PirateBrig.Broker.Connections;

/// <summary>The family of the login shell of an SSH account, as far as it matters for quoting.</summary>
public enum LoginShell
{
    /// <summary>sh, dash, bash, zsh, ksh, busybox ash: the command line is sent as it always was.</summary>
    Posix,
    /// <summary>csh and tcsh (FreeBSD, pfSense): the command line is handed to <c>/bin/sh</c> in a form csh cannot misread.</summary>
    Csh,
}

/// <summary>
/// Which shell reads the command line on the host, and how the same command reaches a POSIX shell whichever it is (ADR 050).
///
/// The broker quotes for a POSIX shell (<see cref="SshCommandRules"/>). A csh-family login shell reads the same text differently: inside single quotes it
/// still acts on <c>!</c> and on a line break. So the broker does not quote for csh. It asks the host once which family the login shell is, and on a
/// csh host it sends a line that only starts <c>/bin/sh</c> and gives it the POSIX text, spelled in characters that mean the same to both shells.
/// What <c>/bin/sh</c> then runs is the exact text the rules were matched against.
/// </summary>
public static class SshLoginShell
{
    private static readonly Regex ProbeLine = new(@"\Aecho (pb[0-9a-f]{32})-\$\?shell-\1\z", RegexOptions.CultureInvariant);

    /// <summary>A fresh marker for one probe. It tells the answer from what start-up files print; it is not a secret.</summary>
    public static string NewNonce() => "pb" + Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();

    /// <summary>
    /// The one line that asks. It has no quotes and no character that needs one, so there is nothing to misquote. A POSIX shell reads <c>$?</c> as the last
    /// exit status and prints <c>N-0shell-N</c>; csh and tcsh read <c>$?shell</c> as "is the variable shell set" and print <c>N-1-N</c>. Any other shell
    /// (fish refuses <c>$?</c>) prints neither.
    /// </summary>
    public static string Probe(string nonce) => "echo " + nonce + "-$?shell-" + nonce;

    /// <summary>True for a line made by <see cref="Probe"/>. For test doubles, which have to answer it.</summary>
    public static bool IsProbe(string commandText) => ProbeLine.IsMatch(commandText);

    /// <summary>What a POSIX shell prints for a probe line. For test doubles.</summary>
    public static string PosixAnswer(string commandText) => ProbeLine.Match(commandText) is { Success: true } m ? m.Groups[1].Value + "-0shell-" + m.Groups[1].Value + "\n" : "";

    /// <summary>Reads the answer to a probe: a whole line of the output, whatever came before it. Null when the output holds neither answer, or both.</summary>
    public static LoginShell? Read(string stdout, string nonce)
    {
        var posix = false; var csh = false;
        foreach (var raw in stdout.Split('\n'))
        {
            var line = raw.TrimEnd('\r');
            if (line.Length < 2 * nonce.Length + 3 || !line.StartsWith(nonce + "-", StringComparison.Ordinal) || !line.EndsWith("-" + nonce, StringComparison.Ordinal)) continue;
            var middle = line[(nonce.Length + 1)..^(nonce.Length + 1)];
            if (middle is "0" or "1") csh = true;
            else if (middle.Length is >= 6 and <= 8 && middle.EndsWith("shell", StringComparison.Ordinal) && middle[..^5].All(char.IsAsciiDigit)) posix = true;
        }
        return posix == csh ? null : posix ? LoginShell.Posix : LoginShell.Csh;
    }

    /// <summary>The line to send for a command quoted for a POSIX shell. For a POSIX login shell it is the command itself, unchanged.</summary>
    public static string Wrap(LoginShell shell, string posixText) => shell == LoginShell.Csh ? ForCsh(posixText) : posixText;

    /// <summary>
    /// The command, for a csh-family login shell: <c>exec /bin/sh -c 'eval "$(printf "FORMAT")"'</c>, where FORMAT is the command with every byte that is
    /// not a letter or a digit written as a backslash and three octal digits.
    ///
    /// The line holds only letters, digits, spaces, <c>/</c>, <c>-</c>, one pair of single quotes and, inside it, <c>$ ( ) "</c> and backslashes that are
    /// each followed by a digit. Inside single quotes csh gives a meaning only to <c>!</c> and to a backslash before <c>!</c>, a line break or (with
    /// backslash_quote) a quote or another backslash; none of those is there. A POSIX shell reads the same line the same way, so a wrong guess about the
    /// shell still runs the right command. <c>/bin/sh</c> then lets printf turn the digits back into the bytes and runs them as its own command text.
    /// The format begins with a backslash or a letter or digit, never with "-", so printf cannot take it for an option.
    /// </summary>
    internal static string ForCsh(string posixText)
    {
        var bytes = Encoding.UTF8.GetBytes(posixText);
        var sb = new StringBuilder("exec /bin/sh -c 'eval \"$(printf \"", bytes.Length * 2 + 48);
        foreach (var b in bytes)
        {
            if (b == 0) throw ToolException.Invalid("argv");
            if (char.IsAsciiLetterOrDigit((char)b)) sb.Append((char)b);
            else sb.Append('\\').Append((char)('0' + (b >> 6))).Append((char)('0' + ((b >> 3) & 7))).Append((char)('0' + (b & 7)));
        }
        return sb.Append("\")\"'").ToString();
    }
}

public sealed partial class SshConnector
{
    // Kept per connector, as the home folders are. An answer is kept for a few minutes, so a changed login shell is noticed without asking before every command.
    private readonly ConcurrentDictionary<string, (LoginShell Shell, DateTimeOffset Until)> Shells = new(StringComparer.Ordinal);
    private static readonly TimeSpan ShellLife = TimeSpan.FromMinutes(10);

    private static string ShellKey(SshEndpoint e) => e.Address + "\n" + e.Port + "\n" + e.Username + "\n" + e.Fingerprint;

    /// <summary>Asks the host which family its login shell is, with one fixed line that changes nothing. Null when the answer is neither; that is never kept.</summary>
    private async Task<LoginShell?> ProbeShellAsync(SshEndpoint endpoint, ConnectorContext ctx, CancellationToken ct)
    {
        var nonce = SshLoginShell.NewNonce();
        var r = await runner.RunAsync(endpoint, ctx.Secret ?? throw new ToolException(ErrorCodes.CredentialUnavailable), SshLoginShell.Probe(nonce), TimeSpan.FromSeconds(15), 65536, ct).ConfigureAwait(false);
        var shell = SshLoginShell.Read(r.Stdout, nonce);
        var key = ShellKey(endpoint);
        if (shell is LoginShell known) Shells[key] = (known, ctx.Clock.GetUtcNow() + ShellLife);
        else Shells.TryRemove(key, out _);
        return shell;
    }

    /// <summary>The login shell's family, asked for when it is not known. A shell that is neither family is refused before anything is sent to it.</summary>
    private async Task<LoginShell> ShellOfAsync(SshEndpoint endpoint, ConnectorContext ctx, CancellationToken ct)
    {
        if (Shells.TryGetValue(ShellKey(endpoint), out var known) && known.Until > ctx.Clock.GetUtcNow()) return known.Shell;
        return await ProbeShellAsync(endpoint, ctx, ct).ConfigureAwait(false) ?? throw new ToolException(ErrorCodes.PreconditionFailed, "shell");
    }

    private static string ShellName(LoginShell? shell) => shell switch { LoginShell.Posix => "posix", LoginShell.Csh => "csh", _ => "unknown" };

    private const string UnknownShellReason = "the login shell answered a test line neither as a POSIX shell (sh, bash, zsh) nor as csh or tcsh would (fish?). PirateBrig cannot quote for it. Do not switch this connection on.";
}
