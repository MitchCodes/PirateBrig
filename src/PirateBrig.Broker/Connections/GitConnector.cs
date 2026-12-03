using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using PirateBrig.Core;

namespace PirateBrig.Broker.Connections;

/// <summary>
/// One local git repository (ADR 029). The agent names branches, remotes and relative paths; it never supplies a URL, a
/// flag or a command line. Every call is the git program with a fixed argument list (no shell), with:
///  - a cleared environment and a private, empty home folder, so no outside configuration, credential helper, agent or
///    external diff program is inherited;
///  - the repository's own hooks, filesystem monitor, pager, editor, signing and credential helper overridden off, and every
///    transport other than local files and HTTPS switched off;
///  - remotes taken only from the connection's configuration (name and URL together), never from the repository's own config;
///  - literal path specs, refs checked against a strict pattern, and "--" before paths.
/// Branch rules: a denied branch is never committed to, pulled into, pushed, created or switched to, whatever the grant;
/// a branch on the allow list runs at once; any other branch asks.
///
/// What it does not do: authenticate to a remote. There is no credential here, so only local-file remotes and remotes that
/// need none work. It also trusts the repository's own .git/config as much as the folder it lives in: the Directory
/// connector refuses any ".git" path so a file connection cannot be used to plant one.
/// </summary>
public sealed class GitConnector : IConnector, IRememberable, IDescribable
{
    public string Type => "git";
    public string Title => "Git repository";
    public string Description => "Status, log, diff, fetch, pull, commit, branch, switch and push in one local repository, with branch rules and fixed git arguments.";
    public bool RequiresSecret => false;

    public const int MaxPaths = 50;
    public const int MaxMessageChars = 2000;
    public const int DefaultMaxOutputBytes = 64 * 1024;
    public const int HardMaxOutputBytes = 512 * 1024;
    private static readonly TimeSpan MatchTimeout = TimeSpan.FromMilliseconds(50);
    private static readonly Regex RefName = new(@"^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}\z", RegexOptions.CultureInvariant, MatchTimeout);
    private static readonly Regex RemoteName = new(@"^[a-z0-9][a-z0-9._-]{0,31}\z", RegexOptions.CultureInvariant, MatchTimeout);
    private static readonly Regex Person = new(@"^[^\x00-\x1f\x7f<>]{1,100}\z", RegexOptions.CultureInvariant, MatchTimeout);

    private static JsonElement NoArgs() => Schema.Element(Schema.Obj([]));
    public IReadOnlyList<OperationDef> Operations { get; } =
    [
        new("status", "Show status", "Branch and changed files (porcelain v2).", NoArgs(), Risk.Read, true),
        new("log", "Show history", "Recent commits: hash, author, date, subject.", Schema.Element(Schema.Obj([], ("limit", Schema.Int(1, 100)), ("ref", Schema.Str(100)))), Risk.Read, true),
        new("diff", "Show changes", "Changes in the working tree, the index (staged), or against a ref. Output is cut at a size limit.",
            Schema.Element(Schema.Obj([], ("ref", Schema.Str(100)), ("staged", Schema.Bool()), ("path", Schema.Str(512)))), Risk.Read, true),
        new("fetch", "Fetch from a remote", "Update remote-tracking branches from a configured remote.", Schema.Element(Schema.Obj(["remote"], ("remote", Schema.Str(32)))), Risk.Write, false),
        new("pull", "Pull a branch (fast-forward only)", "Fast-forward the current branch from a branch of a configured remote.", Schema.Element(Schema.Obj(["remote", "branch"], ("remote", Schema.Str(32)), ("branch", Schema.Str(100)))), Risk.Write, false),
        new("commit", "Commit files", "Stage the named files and commit only them.", Schema.Element(Schema.Obj(["paths", "message"], ("paths", Schema.Arr(Schema.Str(512), MaxPaths, 1)), ("message", Schema.Str(MaxMessageChars)))), Risk.Write, false),
        new("branch", "Create a branch", "Create a branch (optionally from another ref) and switch to it.", Schema.Element(Schema.Obj(["name"], ("name", Schema.Str(100)), ("from", Schema.Str(100)))), Risk.Write, false),
        new("switch", "Switch branch", "Switch to an existing branch.", Schema.Element(Schema.Obj(["name"], ("name", Schema.Str(100)))), Risk.Write, false),
        new("push", "Push a branch", "Push a branch to a configured remote. Never forced.", Schema.Element(Schema.Obj(["remote", "branch"], ("remote", Schema.Str(32)), ("branch", Schema.Str(100)))), Risk.Destructive, false),
        new("push_force", "Force-push a branch", "Overwrite a remote branch. Refused unless the connection allows force pushes.", Schema.Element(Schema.Obj(["remote", "branch"], ("remote", Schema.Str(32)), ("branch", Schema.Str(100)))), Risk.Unbounded, false),
    ];

    private sealed record RemoteDef(string Name, string Url);
    private sealed record Config(string? Path = null, IReadOnlyList<RemoteDef>? Remotes = null, IReadOnlyList<string>? AllowBranches = null, IReadOnlyList<string>? DenyBranches = null,
        bool AllowForcePush = false, string? AuthorName = null, string? AuthorEmail = null, int TimeoutSeconds = 60, int MaxOutputBytes = DefaultMaxOutputBytes);
    private sealed record Empty();
    private sealed record LogArgs(int? Limit = null, string? Ref = null);
    private sealed record DiffArgs(string? Ref = null, bool Staged = false, string? Path = null);
    private sealed record RemoteArgs(string Remote);
    private sealed record RemoteBranchArgs(string Remote, string Branch);
    private sealed record CommitArgs(IReadOnlyList<string> Paths, string Message);
    private sealed record BranchArgs(string Name, string? From = null);
    private sealed record NameArgs(string Name);

    private static Config Read(JsonElement config) => StrictJson.Read<Config>(config, "config");

    // ---------------------------------------------------------------- configuration

    public JsonElement NormalizeConfig(JsonElement config)
    {
        Config c;
        try { c = Read(config); } catch (ToolException) { throw new ConnectionConfigException(["config: invalid"]); }
        var errors = new List<string>();
        string? path = null;
        if (string.IsNullOrWhiteSpace(c.Path) || c.Path.Length > 1024 || c.Path.Contains('\0', StringComparison.Ordinal) || !System.IO.Path.IsPathFullyQualified(c.Path)) errors.Add("path: an absolute path to the repository folder");
        else
        {
            path = System.IO.Path.GetFullPath(c.Path).TrimEnd(System.IO.Path.DirectorySeparatorChar, System.IO.Path.AltDirectorySeparatorChar);
            var dotGit = System.IO.Path.Combine(path, ".git");
            // A ".git" file points somewhere else (worktrees, submodules); only a real .git folder is accepted.
            if (!Directory.Exists(path)) errors.Add("path: the folder does not exist");
            else if (!Directory.Exists(dotGit)) errors.Add("path: not a git repository (no .git folder)");
            else if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0 || (File.GetAttributes(dotGit) & FileAttributes.ReparsePoint) != 0) errors.Add("path: must not be a link");
        }

        var remotes = new List<RemoteDef>();
        foreach (var r in c.Remotes ?? [])
        {
            if (r is null || !Matches(RemoteName, r.Name ?? "")) { errors.Add("remotes: names are lower-case letters, digits, '.', '_' or '-'"); continue; }
            if (remotes.Any(x => x.Name == r.Name)) { errors.Add("remotes: a name is used twice"); continue; }
            var url = CheckRemoteUrl(r.Url);
            if (url is null) { errors.Add("remotes: a URL must be an absolute local path, file:// or https:// with no user name or password"); continue; }
            remotes.Add(new RemoteDef(r.Name!, url));
        }
        if (remotes.Count > 20) errors.Add("remotes: at most 20");

        var allow = Branches(c.AllowBranches, "allowBranches", errors);
        var deny = Branches(c.DenyBranches, "denyBranches", errors);
        if (c.AuthorName is not null && !Matches(Person, c.AuthorName)) errors.Add("authorName: printable text without < or >");
        if (c.AuthorEmail is not null && !Regex.IsMatch(c.AuthorEmail, @"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,200}\z", RegexOptions.CultureInvariant, MatchTimeout)) errors.Add("authorEmail: an email address");
        if (c.TimeoutSeconds is < 1 or > 300) errors.Add("timeoutSeconds: 1 to 300");
        if (c.MaxOutputBytes is < 1024 or > HardMaxOutputBytes) errors.Add($"maxOutputBytes: 1024 to {HardMaxOutputBytes}");
        if (errors.Count > 0) throw new ConnectionConfigException(errors.Distinct().ToList());
        return JsonSerializer.SerializeToElement(new
        {
            path, remotes = remotes.Select(r => new { name = r.Name, url = r.Url }), allowBranches = allow, denyBranches = deny, allowForcePush = c.AllowForcePush,
            authorName = c.AuthorName, authorEmail = c.AuthorEmail, timeoutSeconds = c.TimeoutSeconds, maxOutputBytes = c.MaxOutputBytes,
        });
    }

    private static bool Matches(Regex pattern, string value)
    {
        try { return value.Length <= 300 && pattern.IsMatch(value); }
        catch (RegexMatchTimeoutException) { return false; }
    }

    private static List<string> Branches(IReadOnlyList<string>? list, string field, List<string> errors)
    {
        var result = new List<string>();
        foreach (var p in list ?? [])
        {
            try { DirectoryConnector.Glob(p); result.Add(p); }
            catch (ArgumentException) { errors.Add($"{field}: a pattern is not valid (names, *, ** and ?)"); }
        }
        if (result.Count > 100) errors.Add($"{field}: at most 100 patterns");
        return result.Distinct(StringComparer.Ordinal).ToList();
    }

    /// <summary>Only a local path, file:// or https:// without credentials. No ssh, git, ext:: or any other transport, and nothing starting with a dash.</summary>
    private static string? CheckRemoteUrl(string? url)
    {
        if (string.IsNullOrWhiteSpace(url) || url.Length > 500 || url.StartsWith('-') || url.Any(ch => ch < ' ' || ch == 0x7f) || url.Contains("::", StringComparison.Ordinal)) return null;
        if (url.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || u.Scheme != "https" || !string.IsNullOrEmpty(u.UserInfo) || url[8..].Split('/')[0].Contains('@', StringComparison.Ordinal) || string.IsNullOrEmpty(u.Host)) return null;
            return u.AbsoluteUri;
        }
        if (url.StartsWith("file://", StringComparison.OrdinalIgnoreCase))
        {
            if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || !u.IsFile || !string.IsNullOrEmpty(u.Host)) return null;
            return u.AbsoluteUri;
        }
        // Anything else with a scheme or a host:path form (scp-style ssh) is refused.
        if (Regex.IsMatch(url, @"^[A-Za-z][A-Za-z0-9+.-]*:", RegexOptions.CultureInvariant, MatchTimeout) && !Regex.IsMatch(url, @"^[A-Za-z]:[\\/]", RegexOptions.CultureInvariant, MatchTimeout)) return null;
        return System.IO.Path.IsPathFullyQualified(url) ? System.IO.Path.GetFullPath(url) : null;
    }

    // ---------------------------------------------------------------- argument checks

    /// <summary>The same strict branch and ref name check, for other connectors that name branches.</summary>
    internal static string ValidRef(string? value, string field) => Ref(value, field);

    private static string Ref(string? value, string field)
    {
        if (value is null || !Matches(RefName, value) || value.Contains("..", StringComparison.Ordinal) || value.Contains("//", StringComparison.Ordinal) || value.EndsWith('/') || value.EndsWith('.') || value.EndsWith(".lock", StringComparison.Ordinal) || value.Contains("/.", StringComparison.Ordinal) || value.Contains("@{", StringComparison.Ordinal))
            throw ToolException.Invalid(field);
        return value;
    }

    private static RemoteDef Remote(Config c, string? name, string field) =>
        (c.Remotes ?? []).FirstOrDefault(r => r.Name == name) ?? throw ToolException.Invalid(field);

    private static bool BranchMatches(IReadOnlyList<string>? patterns, string branch)
    {
        foreach (var p in patterns ?? [])
        {
            try { if (DirectoryConnector.Glob(p).IsMatch(branch)) return true; }
            catch (RegexMatchTimeoutException) { return true; }
        }
        return false;
    }

    private static string CleanMessage(string? message)
    {
        if (string.IsNullOrWhiteSpace(message) || message.Length > MaxMessageChars || message.Contains('\0', StringComparison.Ordinal)) throw ToolException.Invalid("message");
        foreach (var ch in message) if ((ch < ' ' && ch is not ('\n' or '\r' or '\t')) || ch == 0x7f) throw ToolException.Invalid("message");
        for (var i = 0; i < message.Length; i++)
        {
            if (char.IsHighSurrogate(message[i])) { if (i + 1 >= message.Length || !char.IsLowSurrogate(message[i + 1])) throw ToolException.Invalid("message"); i++; }
            else if (char.IsLowSurrogate(message[i])) throw ToolException.Invalid("message");
        }
        return message;
    }

    private sealed record Plan(string Summary, IReadOnlyList<string> Branches, bool CurrentBranchMatters, bool NeedsForce);

    /// <summary>Validates the arguments and says what the call would do. Throws <see cref="ToolException"/> for a bad argument.</summary>
    private static Plan Describe(string operation, JsonElement args, Config c, string name)
    {
        switch (operation)
        {
            case "status": StrictJson.Read<Empty>(args); return new($"show status of {name}", [], false, false);
            case "log": var l = StrictJson.Read<LogArgs>(args); if (l.Limit is < 1 or > 100) throw ToolException.Invalid("limit"); if (l.Ref is not null) Ref(l.Ref, "ref"); return new($"show history of {name}", [], false, false);
            case "diff":
                var d = StrictJson.Read<DiffArgs>(args);
                if (d.Ref is not null) Ref(d.Ref, "ref");
                if (d.Path is not null) DirectoryConnector.CleanRelative(d.Path, "path", false);
                return new($"show changes in {name}", [], false, false);
            case "fetch": var f = StrictJson.Read<RemoteArgs>(args); Remote(c, f.Remote, "remote"); return new($"fetch from remote '{f.Remote}' in {name}", [], false, false);
            case "pull":
                var p = StrictJson.Read<RemoteBranchArgs>(args);
                Remote(c, p.Remote, "remote");
                return new($"pull branch '{Ref(p.Branch, "branch")}' from remote '{p.Remote}' (fast-forward only) in {name}", [p.Branch], true, false);
            case "commit":
                var m = StrictJson.Read<CommitArgs>(args);
                if (m.Paths is null || m.Paths.Count is < 1 or > MaxPaths) throw ToolException.Invalid("paths");
                var paths = m.Paths.Select(x => DirectoryConnector.CleanRelative(x, "paths", false)).Distinct(StringComparer.Ordinal).ToList();
                CleanMessage(m.Message);
                return new($"commit {paths.Count} file(s) ({string.Join(", ", paths.Take(5).Select(x => "'" + x + "'"))}{(paths.Count > 5 ? ", ..." : "")}) in {name}", [], true, false);
            case "branch":
                var b = StrictJson.Read<BranchArgs>(args);
                if (b.From is not null) Ref(b.From, "from");
                return new($"create branch '{Ref(b.Name, "name")}'{(b.From is null ? "" : $" from '{b.From}'")} in {name}", [b.Name], false, false);
            case "switch": var s = StrictJson.Read<NameArgs>(args); return new($"switch to branch '{Ref(s.Name, "name")}' in {name}", [s.Name], false, false);
            case "push" or "push_force":
                var u = StrictJson.Read<RemoteBranchArgs>(args);
                Remote(c, u.Remote, "remote");
                var force = operation == "push_force";
                return new($"{(force ? "FORCE-push" : "push")} branch '{Ref(u.Branch, "branch")}' to remote '{u.Remote}' in {name}", [u.Branch], false, force);
            default: throw ToolException.Invalid("operation");
        }
    }

    // ---------------------------------------------------------------- rules

    public RuleCheck Check(string operation, JsonElement args, ConnectorContext ctx)
    {
        var c = Read(ctx.Config);
        var plan = Describe(operation, args, c, ctx.Connection.Name);
        if (UnderBrokerFolder(c.Path, ctx.Options)) return RuleCheck.Blocked(plan.Summary, "broker folder");
        if (plan.NeedsForce && !c.AllowForcePush) return RuleCheck.Blocked(plan.Summary, "force pushes are not allowed on this connection");
        var branches = plan.Branches.ToList();
        if (plan.CurrentBranchMatters)
        {
            var current = CurrentBranch(c, ctx);
            if (current is null) return RuleCheck.Blocked(plan.Summary, "no current branch (detached HEAD)");
            branches.Add(current);
        }
        if (branches.Any(x => BranchMatches(c.DenyBranches, x))) return RuleCheck.Blocked(plan.Summary, "denied branch");
        if (branches.Count == 0 || branches.All(x => BranchMatches(c.AllowBranches, x))) return RuleCheck.Listed(plan.Summary);
        return RuleCheck.Unlisted(plan.Summary, "branch not on the allow list");
    }

    private static bool UnderBrokerFolder(string? path, BrokerOptions o)
    {
        if (path is null || string.IsNullOrWhiteSpace(o.DataDirectory) || !System.IO.Path.IsPathFullyQualified(o.DataDirectory)) return false;
        var folder = System.IO.Path.GetFullPath(o.DataDirectory).TrimEnd(System.IO.Path.DirectorySeparatorChar) + System.IO.Path.DirectorySeparatorChar;
        return (System.IO.Path.GetFullPath(path).TrimEnd(System.IO.Path.DirectorySeparatorChar) + System.IO.Path.DirectorySeparatorChar).StartsWith(folder, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
    }

    private static string? CurrentBranch(Config c, ConnectorContext ctx)
    {
        try
        {
            var r = GitRunner.Run(ctx.Options, c.Path!, ["symbolic-ref", "--short", "-q", "HEAD"], TimeSpan.FromSeconds(10), 4096, CancellationToken.None);
            var text = r.Stdout.Trim();
            return r.ExitCode == 0 && Matches(RefName, text) ? text : null;
        }
        catch (ToolException) { return null; }
    }

    // ---------------------------------------------------------------- execution

    public Task<object> ExecuteAsync(string operation, JsonElement args, ConnectorContext ctx, CancellationToken ct)
    {
        var c = Read(ctx.Config);
        // Judged again here from the same arguments, so what runs is what was checked.
        if (Check(operation, args, ctx).Verdict == RuleVerdict.Blocked) throw new ToolException(ErrorCodes.PolicyDenied);
        var path = c.Path!;
        var timeout = TimeSpan.FromSeconds(c.TimeoutSeconds);
        var max = c.MaxOutputBytes;
        GitResult Run(params string[] a) => GitRunner.Run(ctx.Options, path, a, timeout, max, ct);

        GitResult result;
        object? extra = null;
        switch (operation)
        {
            case "status": result = Run("status", "--porcelain=v2", "--branch", "--untracked-files=normal", "--no-renames"); break;
            case "log":
                var l = StrictJson.Read<LogArgs>(args);
                result = Run(["log", "-n", (l.Limit ?? 20).ToString(System.Globalization.CultureInfo.InvariantCulture), "--no-color", "--no-ext-diff", "--date=iso-strict", "--format=%H%x09%an%x09%ad%x09%s", .. (l.Ref is null ? Array.Empty<string>() : [l.Ref]), "--"]);
                break;
            case "diff":
                var d = StrictJson.Read<DiffArgs>(args);
                var diff = new List<string> { "diff", "--no-color", "--no-ext-diff", "--no-textconv" };
                if (d.Staged) diff.Add("--cached");
                if (d.Ref is not null) diff.Add(d.Ref);
                diff.Add("--");
                if (d.Path is not null) diff.Add(d.Path);
                result = Run(diff.ToArray());
                break;
            case "fetch":
                var f = StrictJson.Read<RemoteArgs>(args);
                var fr = Remote(c, f.Remote, "remote");
                result = Run("fetch", "--no-tags", "--no-recurse-submodules", fr.Url, $"+refs/heads/*:refs/remotes/{fr.Name}/*");
                break;
            case "pull":
                var p = StrictJson.Read<RemoteBranchArgs>(args);
                result = Run("pull", "--ff-only", "--no-rebase", "--no-recurse-submodules", "--no-edit", Remote(c, p.Remote, "remote").Url, "refs/heads/" + p.Branch);
                break;
            case "commit":
                var m = StrictJson.Read<CommitArgs>(args);
                if (string.IsNullOrWhiteSpace(c.AuthorName) || string.IsNullOrWhiteSpace(c.AuthorEmail)) throw new ToolException(ErrorCodes.PreconditionFailed, "config");
                var paths = m.Paths.Select(x => DirectoryConnector.CleanRelative(x, "paths", false)).Distinct(StringComparer.Ordinal).ToArray();
                var add = GitRunner.Run(ctx.Options, path, ["add", "--", .. paths], timeout, max, ct);
                if (add.ExitCode != 0) { result = add; break; }
                result = GitRunner.Run(ctx.Options, path, ["-c", "user.name=" + c.AuthorName, "-c", "user.email=" + c.AuthorEmail, "-c", "commit.gpgsign=false", "commit", "--no-verify", "--no-edit", "-m", CleanMessage(m.Message), "--", .. paths], timeout, max, ct);
                if (result.ExitCode == 0) extra = new { commit = GitRunner.Run(ctx.Options, path, ["rev-parse", "HEAD"], TimeSpan.FromSeconds(10), 1024, ct).Stdout.Trim() };
                break;
            case "branch":
                var b = StrictJson.Read<BranchArgs>(args);
                result = Run(b.From is null ? ["switch", "--no-guess", "-c", b.Name] : ["switch", "--no-guess", "-c", b.Name, b.From]);
                break;
            case "switch":
                result = Run("switch", "--no-guess", StrictJson.Read<NameArgs>(args).Name);
                break;
            case "push" or "push_force":
                var u = StrictJson.Read<RemoteBranchArgs>(args);
                var refspec = $"refs/heads/{u.Branch}:refs/heads/{u.Branch}";
                result = Run(operation == "push_force" ? ["push", "--porcelain", "--force", Remote(c, u.Remote, "remote").Url, refspec] : ["push", "--porcelain", Remote(c, u.Remote, "remote").Url, refspec]);
                break;
            default: throw ToolException.Invalid("operation");
        }
        var (so, cutOut) = ApiClient.Fit(result.Stdout); var (se, cutErr) = ApiClient.Fit(result.Stderr); return Task.FromResult<object>(new { exitCode = result.ExitCode, stdout = so, stderr = se, truncated = result.Truncated || cutOut || cutErr, details = extra });
    }

    public Task<object> TestAsync(ConnectorContext ctx, CancellationToken ct)
    {
        var c = Read(ctx.Config);
        try
        {
            var r = GitRunner.Run(ctx.Options, c.Path!, ["rev-parse", "--is-inside-work-tree"], TimeSpan.FromSeconds(15), 4096, ct);
            var ok = r.ExitCode == 0 && r.Stdout.Trim() == "true";
            return Task.FromResult<object>(new { ok, reachable = ok, branch = CurrentBranch(c, ctx), canCommit = !string.IsNullOrWhiteSpace(c.AuthorName) && !string.IsNullOrWhiteSpace(c.AuthorEmail), reason = ok ? null : "git could not read the repository" });
        }
        catch (ToolException e) { return Task.FromResult<object>(new { ok = false, reachable = false, reason = e.Code }); }
    }

    // ---------------------------------------------------------------- remember and describe

    public JsonElement Remember(JsonElement config, string operation, JsonElement args)
    {
        var c = Read(config);
        var plan = Describe(operation, args, c, "x");
        // Only a branch can be remembered, and never one a deny pattern covers; an operation without a branch has nothing to remember.
        if (plan.Branches.Count == 0 || plan.NeedsForce) throw ToolException.Invalid("scope");
        if (plan.Branches.Any(b => BranchMatches(c.DenyBranches, b))) throw ToolException.Invalid("scope");
        try
        {
            return NormalizeConfig(JsonSerializer.SerializeToElement(new
            {
                path = c.Path, remotes = (c.Remotes ?? []).Select(r => new { name = r.Name, url = r.Url }), allowBranches = (c.AllowBranches ?? []).Concat(plan.Branches), denyBranches = c.DenyBranches ?? [],
                allowForcePush = c.AllowForcePush, authorName = c.AuthorName, authorEmail = c.AuthorEmail, timeoutSeconds = c.TimeoutSeconds, maxOutputBytes = c.MaxOutputBytes,
            }));
        }
        catch (ConnectionConfigException) { throw ToolException.Invalid("scope"); }
    }

    public object DescribeForAgent(JsonElement config)
    {
        var c = Read(config);
        return new
        {
            howToSend = "Name branches and configured remotes (never URLs or flags) and send file paths relative to the repository. Nothing is shelled out.",
            remotes = (c.Remotes ?? []).Select(r => r.Name), allowedBranches = c.AllowBranches ?? [], deniedBranches = c.DenyBranches ?? [], forcePushAllowed = c.AllowForcePush,
            note = "A branch on the allowed list runs at once; any other branch needs a human approval; a denied branch is always refused. There are no credentials: only remotes that need none work.",
        };
    }
}

internal sealed record GitResult(int ExitCode, string Stdout, string Stderr, bool Truncated);

/// <summary>Runs the git program with fixed, safe arguments in a cleared environment. No shell is involved.</summary>
internal static class GitRunner
{
    private static readonly Lazy<string?> Found = new(Locate);

    private static string? Locate()
    {
        var name = OperatingSystem.IsWindows() ? "git.exe" : "git";
        var candidates = new List<string>();
        if (OperatingSystem.IsWindows())
        {
            foreach (var root in new[] { Environment.GetEnvironmentVariable("ProgramFiles"), Environment.GetEnvironmentVariable("ProgramFiles(x86)") })
                if (!string.IsNullOrEmpty(root)) candidates.Add(Path.Combine(root, "Git", "cmd", name));
        }
        else candidates.AddRange(["/usr/bin/git", "/usr/local/bin/git", "/bin/git"]);
        foreach (var dir in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
            if (Path.IsPathFullyQualified(dir)) candidates.Add(Path.Combine(dir, name));
        return candidates.FirstOrDefault(File.Exists);
    }

    public static GitResult Run(BrokerOptions options, string workDirectory, IReadOnlyList<string> args, TimeSpan timeout, int maxBytes, CancellationToken ct)
    {
        var git = Found.Value ?? throw new ToolException(ErrorCodes.CapabilityUnavailable);
        var scratch = Path.Combine(string.IsNullOrWhiteSpace(options.DataDirectory) ? Path.GetTempPath() : options.DataDirectory, "git");
        var home = Path.Combine(scratch, "home");
        var empty = Path.Combine(scratch, "empty");
        Directory.CreateDirectory(home);
        Directory.CreateDirectory(empty);

        var psi = new ProcessStartInfo(git) { WorkingDirectory = workDirectory, UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, RedirectStandardInput = true, CreateNoWindow = true, StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8 };
        // Global options first, then the operation's own arguments. Each -c overrides what the repository's own config says.
        foreach (var a in new[]
        {
            "--no-pager", "--no-optional-locks", "--literal-pathspecs",
            "-c", "core.hooksPath=" + empty, "-c", "core.fsmonitor=false", "-c", "core.pager=cat", "-c", "core.editor=true", "-c", "core.askPass=", "-c", "credential.helper=",
            "-c", "core.sshCommand=false", "-c", "gpg.program=false", "-c", "commit.gpgsign=false", "-c", "protocol.allow=never", "-c", "protocol.file.allow=always", "-c", "protocol.https.allow=always",
            "-c", "diff.external=", "-c", "submodule.recurse=false", "-c", "fetch.recurseSubmodules=false", "-c", "core.autocrlf=false", "-c", "color.ui=never",
        }) psi.ArgumentList.Add(a);
        foreach (var a in args) psi.ArgumentList.Add(a);

        // Nothing from the broker's environment is passed on: no PATH entries, agent sockets, proxy or credential variables.
        psi.Environment.Clear();
        psi.Environment["HOME"] = home;
        psi.Environment["USERPROFILE"] = home;
        psi.Environment["XDG_CONFIG_HOME"] = home;
        psi.Environment["GIT_CONFIG_NOSYSTEM"] = "1";
        psi.Environment["GIT_TERMINAL_PROMPT"] = "0";
        psi.Environment["GIT_OPTIONAL_LOCKS"] = "0";
        psi.Environment["GIT_PAGER"] = "cat";
        psi.Environment["LC_ALL"] = "C";
        psi.Environment["PATH"] = OperatingSystem.IsWindows() ? Path.GetDirectoryName(git)! : "/usr/bin:/bin";
        if (OperatingSystem.IsWindows())
        {
            psi.Environment["SystemRoot"] = Environment.GetEnvironmentVariable("SystemRoot") ?? @"C:\Windows";
            psi.Environment["TEMP"] = home;
            psi.Environment["TMP"] = home;
        }

        using var process = new Process { StartInfo = psi };
        try { process.Start(); }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException) { throw new ToolException(ErrorCodes.CapabilityUnavailable); }
        try { process.StandardInput.Close(); } catch (IOException) { }

        var truncated = false;
        string Drain(StreamReader reader)
        {
            var sb = new StringBuilder();
            var buffer = new char[4096];
            int n;
            while ((n = reader.Read(buffer, 0, buffer.Length)) > 0)
            {
                // Keep reading after the limit so the process never blocks on a full pipe, but keep no more than the limit.
                var room = maxBytes - sb.Length;
                if (room > 0) sb.Append(buffer, 0, Math.Min(n, room));
                if (n > room) truncated = true;
            }
            return sb.ToString();
        }
        var stdout = Task.Run(() => Drain(process.StandardOutput));
        var stderr = Task.Run(() => Drain(process.StandardError));
        using var registration = ct.Register(() => { try { process.Kill(entireProcessTree: true); } catch (InvalidOperationException) { } });
        if (!process.WaitForExit(timeout))
        {
            try { process.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
            process.WaitForExit(2000);
            throw new ToolException(ErrorCodes.Timeout);
        }
        if (ct.IsCancellationRequested) throw new OperationCanceledException(ct);
        var outText = stdout.Result;
        var errText = stderr.Result;
        return new GitResult(process.ExitCode, outText, errText, truncated);
    }
}
