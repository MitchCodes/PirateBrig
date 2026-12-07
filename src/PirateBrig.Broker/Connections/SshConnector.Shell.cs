using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using PirateBrig.Core;

namespace PirateBrig.Broker.Connections;

/// <summary>
/// The typed operations through the account's login shell, with no helper on the host (ADR 048). The broker builds the same fixed argument lists as for the
/// helper and sends them as one exactly-quoted command line; no word an agent chose is ever read as shell text. Because a login shell prints whatever its
/// start-up files print, every call is wrapped so that the answer can be told from that noise: see <see cref="ShellFrame"/>.
/// </summary>
internal static class ShellFrame
{
    /// <summary>
    /// The one fixed script every shell call runs, as <c>/bin/sh -c SCRIPT NONCE command...</c>. The words after the script are positional parameters of the
    /// script and are never read as script text. The script marks where the answer begins, runs the command with no input in the root directory, and marks
    /// where it ends, with the exit status. It holds no single quote, so quoting it is the plain case.
    /// </summary>
    internal const string Script =
        "printf \"%s B\\n\" \"$0\"; printf \"%s B\\n\" \"$0\" >&2; cd / 2>/dev/null; \"$@\" </dev/null; rc=$?; " +
        "printf \"\\n%s E %s\\n\" \"$0\" \"$rc\"; printf \"\\n%s E %s\\n\" \"$0\" \"$rc\" >&2";

    /// <summary>A fresh 128-bit marker for one call. It keeps an answer apart from noise; it is not a secret from the host, which can see the command line.</summary>
    internal static string NewNonce() => Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();

    /// <summary>
    /// Quotes a word for the command line sent to the login shell. Like <see cref="SshCommandRules.Quote"/>, and also a word that starts with <c>=</c> or <c>%</c>,
    /// which some shells read as a command lookup or a job, so every word is plain to every shell.
    /// </summary>
    internal static string Quote(string word) =>
        word.Length > 0 && (word[0] is '=' or '%') ? "'" + word.Replace("'", "'\\''", StringComparison.Ordinal) + "'" : SshCommandRules.Quote(word);

    /// <summary>The command line for one framed call. Words are checked as <see cref="SshCommandRules.Render"/> checks them, and the whole line is as short.</summary>
    internal static string Render(string nonce, IReadOnlyList<string> inner)
    {
        // Rendering the words once through the ordinary renderer applies its limits (count, length, NUL, well-formed text) before anything is joined.
        _ = SshCommandRules.Render(inner);
        var sb = new StringBuilder("/bin/sh -c ").Append(SshCommandRules.Quote(Script)).Append(' ').Append(nonce);
        foreach (var w in inner) sb.Append(' ').Append(Quote(w));
        if (sb.Length > SshCommandRules.MaxRenderedLength) throw ToolException.Invalid("arguments");
        return sb.ToString();
    }

    internal sealed record Parsed(int Status, string Stdout, string Stderr, bool Truncated);

    /// <summary>
    /// Reads the answer out of what the login shell printed. Everything before the begin marker is the host's own noise and is dropped; the end marker has to
    /// close the output, with a number. When the output was cut short the end marker is gone: that is reported as truncated, with no status.
    /// </summary>
    internal static Parsed? Read(SshCommandResult r, string nonce)
    {
        var (so, endedOut) = Strip(r.Stdout, nonce, out var status);
        if (so is null) return null;
        // The end marker of the error stream is not needed for the status, but the same rule keeps noise out of it.
        var (se, _) = Strip(r.Stderr, nonce, out _);
        if (!endedOut)
            return r.Truncated ? new Parsed(0, so, se ?? "", true) : null;
        return new Parsed(status, so, se ?? "", r.Truncated);
    }

    private static (string? Body, bool Ended) Strip(string text, string nonce, out int status)
    {
        status = 0;
        var begin = nonce + " B\n";
        var at = -1;
        for (var from = 0; from <= text.Length - begin.Length;)
        {
            var i = text.IndexOf(begin, from, StringComparison.Ordinal);
            if (i < 0) break;
            if (i == 0 || text[i - 1] == '\n') { at = i; break; }
            from = i + 1;
        }
        if (at < 0) return (null, false);
        var rest = text[(at + begin.Length)..];
        // A line "NONCE E DIGITS" has to close the output. The newline in front of it is the one the script adds, so output that does not end in a newline is returned as it was.
        var tag = "\n" + nonce + " E ";
        var e = rest.LastIndexOf(tag, StringComparison.Ordinal);
        if (e < 0 || !rest.EndsWith('\n')) return (rest, false);
        var digits = rest[(e + tag.Length)..^1];
        if (digits.Length is < 1 or > 3 || !digits.All(char.IsAsciiDigit)) return (rest, false);
        status = int.Parse(digits, CultureInfo.InvariantCulture);
        return (rest[..e], true);
    }
}

public sealed partial class SshConnector
{
    private static readonly Regex HomePath = new("^/[A-Za-z0-9_./-]{0,200}\\z", RegexOptions.CultureInvariant);
    // Kept per connector, not per process: a connector belongs to one broker, so a stale answer cannot reach another one.
    private readonly ConcurrentDictionary<string, (string Home, DateTimeOffset Until)> Homes = new(StringComparer.Ordinal);
    private static readonly TimeSpan HomeLife = TimeSpan.FromMinutes(10);

    /// <summary>
    /// Runs one fixed command through the login shell and returns what it printed. After the command has been sent a failure of a change is
    /// "outcome unknown", never a retry, as on the helper path. <paramref name="inner"/> is the whole command, program first.
    /// </summary>
    private async Task<CommandOutput> RunFramedAsync(Config c, SshEndpoint endpoint, ConnectorContext ctx, IReadOnlyList<string> inner, TimeSpan timeout, bool mutation, CancellationToken ct)
    {
        var nonce = ShellFrame.NewNonce();
        // Asked before anything is sent, so a failure here is known to have changed nothing.
        var text = SshLoginShell.Wrap(await ShellOfAsync(endpoint, ctx, ct).ConfigureAwait(false), ShellFrame.Render(nonce, inner));
        SshCommandResult r;
        try { r = await runner.RunAsync(endpoint, ctx.Secret ?? throw new ToolException(ErrorCodes.CredentialUnavailable), text, timeout + TimeSpan.FromSeconds(5), c.MaxOutputBytes + 4096, ct).ConfigureAwait(false); }
        catch (ToolException e) when (mutation && e.Code is ErrorCodes.Timeout or ErrorCodes.TargetUnavailable) { throw new ToolException(ErrorCodes.OutcomeUnknown); }
        var parsed = ShellFrame.Read(r, nonce);
        // No usable answer: nothing was recognised. For a change that means it is not known whether it ran.
        if (parsed is null) throw new ToolException(mutation ? ErrorCodes.OutcomeUnknown : ErrorCodes.ResponseRejected);
        // A change that was cut off may have run to its end; a read that was cut off is returned as far as it got.
        if (mutation && parsed.Truncated) throw new ToolException(ErrorCodes.OutcomeUnknown);
        // timeout(1) answers 124 when it ended the command.
        if (parsed.Status == 124) throw new ToolException(mutation ? ErrorCodes.OutcomeUnknown : ErrorCodes.Timeout);
        // The shell answers 126 or 127 when the program could not be run at all.
        if (parsed.Status is 126 or 127 && string.IsNullOrWhiteSpace(parsed.Stdout)) throw new ToolException(ErrorCodes.PreconditionFailed, "program");
        // sudo -n fails at once when the account would be asked for a password: the host has no matching sudoers line. Older sudo says "a password is
        // required", sudo 1.9.16 and later say "interactive authentication is required"; without a terminal it can also say it has none to ask on.
        if (parsed.Status != 0 && inner.Count > 1 && inner.Contains("-n") && SudoWantsPassword(parsed.Stderr)) throw new ToolException(ErrorCodes.PreconditionFailed, "sudo");
        return new CommandOutput(parsed.Status, parsed.Stdout, parsed.Stderr, parsed.Truncated);
    }

    private static bool SudoWantsPassword(string stderr) =>
        stderr.Contains("a password is required", StringComparison.Ordinal)
        || stderr.Contains("interactive authentication is required", StringComparison.Ordinal)
        || stderr.Contains("a terminal is required", StringComparison.Ordinal)
        || stderr.Contains("no tty present", StringComparison.Ordinal);

    /// <summary>One argument list of a typed plan, through the login shell: a clean environment, the connection's time limit, and the account's own kubeconfig for kubectl.</summary>
    private async Task<CommandOutput> RunShellArgvAsync(Config c, SshEndpoint endpoint, ConnectorContext ctx, ArgvPlan plan, TimeSpan timeout, bool mutation, CancellationToken ct)
    {
        var seconds = (int)Math.Max(1, Math.Min(600, timeout.TotalSeconds - 1));
        var inner = new List<string>
        {
            "/usr/bin/timeout", "-k", "5", seconds.ToString(CultureInfo.InvariantCulture),
            "/usr/bin/env", "-i", "PATH=/usr/bin:/bin", "LANG=C.UTF-8", "LC_ALL=C.UTF-8",
        };
        if (plan.Kube)
        {
            var home = await HomeOfAsync(c, endpoint, ctx, ct).ConfigureAwait(false);
            inner.Add("HOME=" + home);
            inner.Add("KUBECONFIG=" + home.TrimEnd('/') + "/.kube/config");
        }
        inner.AddRange(plan.Full);
        return await RunFramedAsync(c, endpoint, ctx, inner, timeout, mutation, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// The home folder of the SSH account, from the host's own account database, asked for with one fixed command and kept for a few minutes per connection.
    /// The answer is a path of plain names or the call is refused.
    /// </summary>
    private async Task<string> HomeOfAsync(Config c, SshEndpoint endpoint, ConnectorContext ctx, CancellationToken ct)
    {
        var key = ctx.Connection.Id + "\n" + ctx.Connection.Revision + "\n" + c.Username;
        var now = ctx.Clock.GetUtcNow();
        if (Homes.TryGetValue(key, out var known) && known.Until > now) return known.Home;
        var o = await RunFramedAsync(c, endpoint, ctx, ["/usr/bin/getent", "passwd", c.Username], TimeSpan.FromSeconds(15), false, ct).ConfigureAwait(false);
        var line = o.Stdout.Split('\n', 2)[0];
        var fields = line.Split(':');
        if (o.Status != 0 || fields.Length < 7 || fields[0] != c.Username || !HomePath.IsMatch(fields[5]) || fields[5].Contains("//", StringComparison.Ordinal) || fields[5].Contains("/../", StringComparison.Ordinal) || fields[5].EndsWith("/..", StringComparison.Ordinal))
            throw new ToolException(ErrorCodes.PreconditionFailed, "home");
        Homes[key] = (fields[5], now + HomeLife);
        return fields[5];
    }
}
