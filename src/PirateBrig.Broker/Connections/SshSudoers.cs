using System.Text;

namespace PirateBrig.Broker.Connections;

/// <summary>
/// The sudoers lines a host needs for the typed operations the owner switched on, and for nothing else (ADR 046). They are generated from the same
/// argument lists the broker sends (<see cref="SshArgv"/>), so what the broker runs and what the host permits cannot drift apart. They are text for the
/// owner, or the owner's own agent, to review and install; the broker never installs them. A sudoers pattern is looser than the broker's rules (a "*"
/// stands for any text, spaces included), which is why the broker's own checks come first and why the owner reviews these lines.
/// </summary>
public static class SshSudoers
{
    /// <summary>A name that may stand in a sudoers command without any escaping. Container and unit names are already limited to these characters.</summary>
    private static bool Plain(string text) => text.All(ch => char.IsAsciiLetterOrDigit(ch) || ch is '_' or '.' or '-' or '@' or ':');

    /// <summary>Backslash-escapes the characters sudoers reads as syntax inside a command line: comma, colon, equals, backslash and space.</summary>
    internal static string Escape(string text)
    {
        var sb = new StringBuilder(text.Length + 4);
        foreach (var ch in text)
        {
            if (ch is ',' or ':' or '=' or '\\' or ' ') sb.Append('\\');
            sb.Append(ch);
        }
        return sb.ToString();
    }

    private static string Line(string program, params string[] words) => string.Join(" ", new[] { Escape(program) }.Concat(words.Select(Escape)));

    /// <summary>The permitted commands, one per entry, for the classes that are on. A class that is off contributes nothing.</summary>
    public static IReadOnlyList<string> Commands(SshConnector.Config c)
    {
        var lines = new List<string>();
        var ctl = SshAccessRules.Program_(c.Programs, "systemctl");
        var docker = SshAccessRules.Program_(c.Programs, "docker");
        var everything = c.AllowEverything;

        void Units(string verb) { foreach (var kind in new[] { "service", "timer", "socket" }) lines.Add(Line(ctl, "--no-ask-password", verb, "--", "*." + kind)); }

        if (everything || c.Systemd?.Update is not null)
            foreach (var verb in new[] { "start", "stop", "restart", "reload", "try-restart" }) Units(verb);
        if (everything || c.Systemd?.Write is not null)
        {
            foreach (var verb in new[] { "enable", "disable", "mask", "unmask" }) Units(verb);
            lines.Add(Line(ctl, "--no-ask-password", "daemon-reload"));
        }

        var scoped = !everything && c.Docker is { OnlyContainers: true, Containers: { Count: > 0 } } ? c.Docker.Containers : null;
        IEnumerable<string> Targets() => scoped?.Where(Plain) ?? ["*"];

        if (everything || c.Docker?.Read is not null)
        {
            lines.Add(Line(docker, "ps", "-a", "--no-trunc", "--format", SshArgv.PsFormat));
            lines.Add(Line(docker, "stats", "--no-stream", "--format", SshArgv.StatsFormat));
            lines.Add(Line(docker, "images", "--format", SshArgv.ImagesFormat));
            // Reading one container is limited to the listed names where the owner listed some; logs take a line count, which is digits only.
            foreach (var t in Targets())
            {
                lines.Add(Line(docker, "inspect", "--format", SshArgv.InspectFormat, "--", t));
                lines.Add(Line(docker, "logs", "--tail", "[0-9]*", "--timestamps", "--", t));
            }
        }
        if (everything || c.Docker?.Update is not null)
            foreach (var t in Targets())
            {
                lines.Add(Line(docker, "start", "--", t));
                lines.Add(Line(docker, "stop", "--time", "10", "--", t));
                lines.Add(Line(docker, "restart", "--time", "10", "--", t));
                lines.Add(Line(docker, "pause", "--", t));
                lines.Add(Line(docker, "unpause", "--", t));
            }
        if (everything || c.Docker?.Write is not null)
        {
            lines.Add(Line(docker, "pull", "--", "*"));
            foreach (var t in Targets())
            {
                // A rename may only end at another listed name, so the new name is also listed instead of "*".
                foreach (var n in Targets()) lines.Add(Line(docker, "rename", "--", t, n));
                foreach (var policy in new[] { "no", "on-failure", "unless-stopped", "always" }) lines.Add(Line(docker, "update", "--restart", policy, "--", t));
            }
        }
        if (everything || c.Docker?.Delete is not null)
        {
            foreach (var t in Targets()) lines.Add(Line(docker, "rm", "--", t));
            lines.Add(Line(docker, "rmi", "--", "*"));
        }
        return lines.Distinct(StringComparer.Ordinal).ToList();
    }

    /// <summary>
    /// The text of a sudoers drop-in for the account. Every line is a command of the account that runs as root without a password and does nothing
    /// else; <c>visudo -cf</c> must accept it before it is put in place.
    /// </summary>
    public static string File(SshConnector.Config c)
    {
        var commands = Commands(c);
        var sb = new StringBuilder();
        sb.Append("# PirateBrig: what the broker's typed operations may run as root for this account. Generated; review it before installing.\n");
        sb.Append("# Check it with: visudo -cf <this file>.  Remove the file to take every one of these permissions away.\n");
        if (commands.Count == 0)
        {
            sb.Append("# Nothing is enabled that needs root, so there is nothing to install.\n");
            return sb.ToString();
        }
        sb.Append("Defaults:").Append(c.Username).Append(" !requiretty\n");
        sb.Append(c.Username).Append(" ALL=(root) NOPASSWD: \\\n    ").Append(string.Join(", \\\n    ", commands)).Append('\n');
        return sb.ToString();
    }
}
