using System.Net;
using PirateBrig.Core;

namespace PirateBrig.Broker.Connections;

/// <summary>What the connection test checks for a connection whose typed operations go through the login shell (ADR 048): that the framing works, and that the programs the owner's settings need are there.</summary>
public sealed partial class SshConnector
{
    /// <summary>Prints each program from the arguments that cannot be found: a path that is not executable, or a name that is not on the fixed search path. Fixed text, no single quote.</summary>
    internal const string ShellToolsScript =
        """PATH=/usr/bin:/bin; for x in "$@"; do case $x in /*) [ -x "$x" ] || printf "%s\n" "$x";; *) command -v "$x" >/dev/null 2>&1 || printf "%s\n" "$x";; esac; done""";

    private static readonly string[] FileTools = ["find", "dd", "base64", "stat", "mktemp", "ln", "mv", "rm", "rmdir", "chmod", "id", "sha256sum", "cut", "ls", "head", "realpath"];

    /// <summary>The programs the settings of the classes that go through the login shell need, each once: the absolute paths the broker runs, and the names the file scripts look up.</summary>
    internal static IReadOnlyList<string> ShellPrograms(Config c)
    {
        var via = c.ViaShell ?? [];
        var all = c.AllowEverything;
        var list = new List<string> { "/bin/sh", "/usr/bin/timeout", "/usr/bin/env" };
        if (via.Contains("resources")) list.AddRange(["/usr/bin/head", "/usr/bin/df"]);
        var sudo = false;
        if (via.Contains("systemd"))
        {
            list.AddRange([SshAccessRules.Program_(c.Programs, "systemctl"), SshAccessRules.Program_(c.Programs, "journalctl")]);
            sudo |= all || c.Systemd?.Update is not null || c.Systemd?.Write is not null;
        }
        if (via.Contains("docker"))
        {
            list.Add(SshAccessRules.Program_(c.Programs, "docker"));
            // Every Docker command, reads included, runs as "sudo -n docker ...": the account is not in the docker group.
            sudo = true;
        }
        if (via.Contains("kubernetes")) list.AddRange(["/usr/bin/getent", SshAccessRules.Program_(c.Programs, "kubectl")]);
        if (via.Contains("files")) list.AddRange(["/usr/bin/getent", "/usr/bin/realpath", .. FileTools]);
        if (sudo) list.Add(SshAccessRules.Program_(c.Programs, "sudo"));
        return list.Distinct(StringComparer.Ordinal).ToList();
    }

    /// <summary>The login-shell part of the test: the marker framing returns a test word unchanged, and the programs are there. Reports what it found and never repeats what the host printed.</summary>
    private async Task<object> TestShellAsync(Config c, SshEndpoint endpoint, string probe, ConnectorContext ctx, CancellationToken ct)
    {
        var secret = ctx.Secret ?? throw new ToolException(ErrorCodes.CredentialUnavailable);
        // Which family the login shell is, asked afresh for every test (ADR 050). One that is neither is not sent anything else.
        if (await ProbeShellAsync(endpoint, ctx, ct).ConfigureAwait(false) is not LoginShell shell)
            return new
            {
                ok = false, reachable = true, hostKey = "verified", authenticated = true, quoting = "failed", shell = ShellName(null),
                framing = "failed", shellNoise = (bool?)null, shellTools = (object?)null, typedOperations = "not_ready", reason = (string?)UnknownShellReason,
            };
        // The plain probe first, as for a connection without typed operations: it shows that a word reaches a program exactly.
        var plain = await runner.RunAsync(endpoint, secret, SshLoginShell.Wrap(shell, SshCommandRules.Render(["printf", "%s", probe])), TimeSpan.FromSeconds(15), 4096, ct).ConfigureAwait(false);
        var quoting = plain.ExitStatus == 0 && plain.Stdout == probe;

        // Then the same word through the frame every typed operation uses.
        var nonce = ShellFrame.NewNonce();
        var framed = await runner.RunAsync(endpoint, secret, SshLoginShell.Wrap(shell, ShellFrame.Render(nonce, ["/usr/bin/printf", "%s", probe])), TimeSpan.FromSeconds(15), 16384, ct).ConfigureAwait(false);
        var parsed = ShellFrame.Read(framed, nonce);
        var framing = parsed is { Status: 0 } && parsed.Stdout == probe;
        // Anything the account's start-up files print ahead of the answer is dropped by the frame; the owner may want to know it is there.
        var noise = framed.Stdout.IndexOf(nonce + " B", StringComparison.Ordinal) > 0;

        var missing = new List<string>();
        if (framing)
        {
            var programs = ShellPrograms(c);
            var n2 = ShellFrame.NewNonce();
            var o = await runner.RunAsync(endpoint, secret, SshLoginShell.Wrap(shell, ShellFrame.Render(n2, ["/bin/sh", "-c", ShellToolsScript, "tools", .. programs])), TimeSpan.FromSeconds(15), 16384, ct).ConfigureAwait(false);
            var p2 = ShellFrame.Read(o, n2);
            if (p2 is { Status: 0 })
            {
                var asked = programs.ToHashSet(StringComparer.Ordinal);
                // Only names that were asked about are reported, however many lines the host printed.
                missing = p2.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries).Where(asked.Contains).Distinct(StringComparer.Ordinal).Take(40).ToList();
            }
            else framing = false;
        }

        var ready = framing && missing.Count == 0;
        var ok = quoting && ready;
        return new
        {
            ok, reachable = true, hostKey = "verified", authenticated = true, quoting = quoting ? "exact" : "failed", shell = ShellName(shell),
            framing = framing ? "ok" : "failed", shellNoise = framing ? noise : (bool?)null,
            shellTools = framing ? (object)new { missing } : null,
            typedOperations = ready ? "ready" : "not_ready",
            reason = !quoting ? QuotingFailedReason
                : !framing ? "the login shell returned the answer of a test command in a form that could not be read, so typed operations cannot be relied on (output that is cut off?)."
                : missing.Count > 0 ? "these programs were not found on the host: " + string.Join(", ", missing) + ". Install them, or point the connection at where they are." : null,
        };
    }
}
