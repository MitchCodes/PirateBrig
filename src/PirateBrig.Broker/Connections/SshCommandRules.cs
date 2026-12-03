using System.Text;
using System.Text.RegularExpressions;
using PirateBrig.Core;

namespace PirateBrig.Broker.Connections;

/// <summary>
/// Turns an agent's argv array into the one string the remote shell will run, and matches administrator rules
/// against that exact string (ADR 029).
///
/// Why this resists circumvention:
///  - The agent never supplies shell text. It supplies words. Every word that contains anything with a meaning to a
///    POSIX shell is wrapped in single quotes, inside which nothing is special, so a word can never become a pipe,
///    a second command, a substitution or a redirection.
///  - A rule is matched against the rendered string, which is exactly what executes. There is no second,
///    different "parsed" form for a rule and the shell to disagree about.
///  - A rule must match the whole string (anchors are added), so a prefix match cannot be extended with more words.
///  - '.' matches newlines too, so a deny rule cannot be stepped around by putting a line break in a word.
///  - Rules run on the non-backtracking engine with a time limit, so a rule cannot be made to hang the broker.
///
/// What it does not do: make a program that itself runs other programs safe. See <see cref="EscapeHatches"/>.
/// </summary>
public static class SshCommandRules
{
    public const int MaxWords = 64;
    public const int MaxWordLength = 4096;
    public const int MaxRenderedLength = 16 * 1024;
    public const int MaxRules = 200;
    public const int MaxPatternLength = 500;
    public static readonly TimeSpan MatchTimeout = TimeSpan.FromMilliseconds(100);

    /// <summary>Characters that mean nothing to a POSIX shell, so a word made only of them needs no quotes. Leaves out every glob, expansion, quote, redirection and separator character.</summary>
    private static bool Plain(char c) => char.IsAsciiLetterOrDigit(c) || c is '_' or '-' or '.' or '/' or ':' or ',' or '@' or '%' or '+' or '=';

    public static string Quote(string word)
    {
        if (word.Length > 0 && word.All(Plain)) return word;
        return "'" + word.Replace("'", "'\\''", StringComparison.Ordinal) + "'";
    }

    /// <summary>The command text for an argv array. Throws <see cref="ToolException"/> for a word that cannot be sent safely.</summary>
    public static string Render(IReadOnlyList<string> argv)
    {
        if (argv.Count is < 1 or > MaxWords) throw ToolException.Invalid("argv");
        var sb = new StringBuilder();
        for (var i = 0; i < argv.Count; i++)
        {
            var word = argv[i];
            if (word is null || word.Length > MaxWordLength) throw ToolException.Invalid("argv");
            // A NUL ends a C string: the remote side would see a different, shorter word than the one that was matched.
            if (word.Contains('\0', StringComparison.Ordinal)) throw ToolException.Invalid("argv");
            // Unpaired surrogates do not survive UTF-8, so what was matched would differ from what is sent.
            if (!IsWellFormedUtf16(word)) throw ToolException.Invalid("argv");
            if (i == 0 && word.Length == 0) throw ToolException.Invalid("argv");
            if (i > 0) sb.Append(' ');
            sb.Append(Quote(word));
            if (sb.Length > MaxRenderedLength) throw ToolException.Invalid("argv");
        }
        return sb.ToString();
    }

    public static string RenderRaw(string shell)
    {
        if (shell.Length is 0 or > MaxRenderedLength || shell.Contains('\0', StringComparison.Ordinal) || !IsWellFormedUtf16(shell)) throw ToolException.Invalid("shell");
        return shell;
    }

    private static bool IsWellFormedUtf16(string s)
    {
        for (var i = 0; i < s.Length; i++)
        {
            if (char.IsHighSurrogate(s[i])) { if (i + 1 >= s.Length || !char.IsLowSurrogate(s[i + 1])) return false; i++; }
            else if (char.IsLowSurrogate(s[i])) return false;
        }
        return true;
    }

    /// <summary>Compiles a rule so that it must match the whole string, on the non-backtracking engine. Throws <see cref="ArgumentException"/> for a bad rule.</summary>
    public static Regex Compile(string pattern) => Build(@"\A(?:" + CheckPattern(pattern) + @")\z");

    /// <summary>
    /// For raw shell text only: the rule is looked for anywhere in the text instead of having to match all of it, so a deny
    /// rule such as "rm .*" also catches "echo hi; rm -rf /". Still best effort: a shell can assemble a command in ways no
    /// pattern sees, which is why raw shell is not a boundary.
    /// </summary>
    public static Regex CompileSearch(string pattern) => Build("(?:" + CheckPattern(pattern) + ")");

    private static string CheckPattern(string pattern)
    {
        if (string.IsNullOrWhiteSpace(pattern) || pattern.Length > MaxPatternLength) throw new ArgumentException("length");
        return pattern;
    }

    private static Regex Build(string full)
    {
        try
        {
            // RegexOptions.Singleline: '.' also matches a line break, so a deny rule such as "rm .*" cannot be stepped around.
            return new Regex(full, RegexOptions.NonBacktracking | RegexOptions.Singleline | RegexOptions.CultureInvariant, MatchTimeout);
        }
        catch (NotSupportedException e)
        {
            // Lookaround, back-references and the like are not available on this engine. That is a bad rule, not a broker fault.
            throw new ArgumentException("unsupported construct", e);
        }
    }

    /// <summary>True when the rule matches. A rule that runs out of time counts as a match for a deny rule and as no match for an allow rule: failing safe both ways.</summary>
    public static bool Matches(Regex rule, string text, bool failureCountsAsMatch)
    {
        try { return rule.IsMatch(text); }
        catch (RegexMatchTimeoutException) { return failureCountsAsMatch; }
    }

    /// <summary>
    /// Programs that run other programs, so a rule that allows them allows whatever they are told to run. A regular
    /// expression cannot fix that; it can only be made visible. The names are checked against what an allow rule matches.
    /// </summary>
    public static readonly IReadOnlyList<string> EscapeHatches =
    [
        "sh", "bash", "dash", "zsh", "ksh", "csh", "tcsh", "fish", "env", "xargs", "find", "awk", "gawk", "mawk", "sed", "perl", "python", "python3", "ruby", "node",
        "php", "lua", "vi", "vim", "nvim", "nano", "emacs", "less", "more", "man", "git", "tar", "zip", "unzip", "rsync", "scp", "ssh", "sudo", "su", "doas", "nice",
        "nohup", "timeout", "watch", "time", "strace", "gdb", "busybox", "docker", "kubectl", "make", "ed", "ex", "script", "screen", "tmux", "mount", "cp", "mv", "tee",
        "dd", "ln", "chmod", "chown", "curl", "wget", "nc", "ncat", "socat", "openssl", "systemd-run", "at", "crontab", "eval", "exec", "source",
    ];

    /// <summary>Names of programs that an allow rule also permits, for the warning shown when a rule is saved.</summary>
    public static IReadOnlyList<string> RiskyMatches(Regex allowRule)
    {
        var hits = new List<string>();
        foreach (var program in EscapeHatches)
        {
            foreach (var probe in new[] { program, program + " a", program + " -c a", program + " -e a", "/bin/" + program + " a", "/usr/bin/" + program + " a", "/usr/local/bin/" + program + " a", "/usr/sbin/" + program + " a", "/sbin/" + program + " a" })
            {
                if (Matches(allowRule, probe, failureCountsAsMatch: true)) { hits.Add(program); break; }
            }
        }
        return hits;
    }
}
