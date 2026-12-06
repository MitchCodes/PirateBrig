using PirateBrig.Core;

namespace PirateBrig.Broker.Connections;

/// <summary>
/// What the owner's file settings say about a path, worked out from its spelling alone (ADR 044). The broker never learns the home directory or what a
/// link points to, so this can only be an early and cautious answer; the helper on the host walks the real path, checks it against the same floors and
/// the never-touch list again, and is the one that refuses. A path spelled one way here and reached another way on the host is therefore still safe:
/// it is judged as "anywhere" (the general setting), which is the narrower reading, and the helper enforces whichever scope this says.
/// </summary>
internal static class FsPolicy
{
    /// <summary>The five things an agent can do to a file. The names are the keys of the settings and the endings of the tool names.</summary>
    public static readonly string[] Verbs = ["read", "create", "write", "modify", "delete"];

    /// <summary>The most a request may carry or return: a request travels in one command line, which the host limits to 128 KiB.</summary>
    public const int MaxContentBytes = 48 * 1024;
    public const int MaxReplaceOld = 2048;
    public const int MaxReplaceNew = 8192;
    /// <summary>The most the finished request may take as the helper's one base64 word (its JSON is three quarters of this).</summary>
    public const int MaxWord = 120_000;

    // Nothing at or under these can be changed, whatever the settings say. "~" is the home directory of the SSH account.
    // These lists are copied from the helper (WRITE_FLOOR and READ_FLOOR in target/piratebrig-exec); a test compares the two.
    public static readonly string[] WriteFloor =
    [
        "/proc", "/sys", "/dev", "/boot", "/etc/sudoers", "/etc/sudoers.d", "/etc/ssh", "/etc/pam.d", "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow",
        "/etc/ld.so.preload", "/usr/local/sbin",
        "~/.ssh", "~/.kube", "~/.docker", "~/.gnupg", "~/.aws", "~/.netrc", "~/.git-credentials", "~/.bashrc", "~/.bash_profile", "~/.bash_login", "~/.bash_logout",
        "~/.profile", "~/.zshrc", "~/.zprofile", "~/.zshenv", "~/.zlogin", "~/.config/fish",
    ];

    // Nothing at or under these can be read. A path that is protected from change is not necessarily protected from reading, so a change is judged against both lists.
    public static readonly string[] ReadFloor =
    [
        "/proc", "/sys", "/dev", "/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d",
        "~/.ssh", "~/.kube", "~/.docker", "~/.gnupg", "~/.aws", "~/.netrc", "~/.git-credentials", "~/.pgpass", "~/.bash_history", "~/.zsh_history", "~/.python_history",
        "~/.config/gcloud", "~/.local/share/keyrings",
    ];

    public static int Rank(string? mode) => mode switch { AccessMode.Allow => 2, AccessMode.Review => 1, _ => 0 };

    public static string? Of(FsVerbs? v, string verb) => verb switch
    {
        "read" => v?.Read, "create" => v?.Create, "write" => v?.Write, "modify" => v?.Modify, "delete" => v?.Delete, _ => null,
    };

    private static string? Of(FsEntry e, string verb) => Of(new FsVerbs(e.Read, e.Create, e.Write, e.Modify, e.Delete), verb);

    /// <summary>True when <paramref name="path"/> is <paramref name="root"/> or lies below it, compared as spelled.</summary>
    public static bool Under(string path, string root) =>
        path == root || (root == "/" ? path.StartsWith('/') : path.StartsWith(root + "/", StringComparison.Ordinal));

    /// <summary>How a request is judged: the owner's setting for it ("allow", "review" or null for off), where it comes from, and for an entry the root it is confined to.</summary>
    public sealed record Grant(string? Mode, string Source, string? Root);

    /// <summary>
    /// The setting that covers a verb on a path: the general one, or the most specific entry that covers the path, whichever is more permissive. When the
    /// general setting is at least as permissive the request may go anywhere the account can; otherwise it is confined to the entry's own root.
    /// "Allow everything" makes it general and allowing; the floors and the never-touch list are not part of this and still apply.
    /// </summary>
    public static Grant Resolve(FilesAccess? files, string verb, string path, bool everything)
    {
        if (everything) return new(AccessMode.Allow, "general", null);
        var general = Of(files?.General, verb);
        string? entryMode = null, root = null;
        foreach (var e in files?.Entries ?? [])
        {
            if (!Under(path, e.Path)) continue;
            var m = Of(e, verb);
            var better = Rank(m) > Rank(entryMode) || (Rank(m) == Rank(entryMode) && Rank(m) > 0 && root is not null && e.Path.Length > root.Length);
            if (better) { entryMode = m; root = e.Path; }
        }
        return Rank(general) >= Rank(entryMode) ? new(Rank(general) == 0 ? null : general, "general", null) : new(entryMode, "entry", root);
    }

    /// <summary>The best setting the owner gave a verb anywhere (general or any entry), or null when it is off everywhere. It decides whether the tool is offered at all.</summary>
    public static string? Best(FilesAccess? files, string verb)
    {
        var best = Of(files?.General, verb);
        foreach (var e in files?.Entries ?? [])
            if (Rank(Of(e, verb)) > Rank(best)) best = Of(e, verb);
        return Rank(best) == 0 ? null : best;
    }

    /// <summary>The path with a leading "~" replaced by the home folder, which the broker only knows on the login-shell path (it asks the host's own account database).</summary>
    public static string Expand(string path, string home) =>
        path == "~" ? home : path.StartsWith("~/", StringComparison.Ordinal) ? home.TrimEnd('/') + "/" + path[2..] : path;

    /// <summary>The protected roots for a verb, as written or, when the home folder is known, with "~" expanded. A change is judged against the read list as well.</summary>
    public static IReadOnlyList<string> FloorRoots(string verb, string? home) =>
        (verb == "read" ? ReadFloor : [.. ReadFloor, .. WriteFloor]).Select(r => home is null ? r : Expand(r, home)).Distinct(StringComparer.Ordinal).ToList();

    /// <summary>The owner's file settings with "~" in every entry and never-touch path replaced by the home folder.</summary>
    public static FilesAccess? ExpandFiles(FilesAccess? files, string home) =>
        files is null ? null : files with { Entries = files.Entries?.Select(e => e with { Path = Expand(e.Path, home) }).ToList(), Deny = files.Deny?.Select(d => Expand(d, home)).ToList() };

    /// <summary>
    /// Why the path is protected, or null. By default it is judged by spelling, as the helper's caller does; the login-shell path passes the home folder, so that "~"
    /// in the floors means the real home, and the floors as the host really resolves them (a link in front of a floor does not hide it).
    /// </summary>
    public static string? Floor(string path, string verb, string helper, string? home = null, IReadOnlyList<string>? realRoots = null)
    {
        foreach (var root in FloorRoots(verb, home).Concat(realRoots ?? []))
            if (Under(path, root)) return "this path holds credentials, keys, start-up files or the system's own settings and is never reached through the broker";
        if (verb != "read" && Under(path, home is null ? helper : Expand(helper, home))) return "this is the helper itself and is never changed through the broker";
        if (Under(path, "/etc/ssh"))
        {
            var name = path[(path.LastIndexOf('/') + 1)..];
            if (name.StartsWith("ssh_host_", StringComparison.Ordinal) && !name.EndsWith(".pub", StringComparison.Ordinal))
                return "this path holds credentials, keys, start-up files or the system's own settings and is never reached through the broker";
        }
        return null;
    }

    /// <summary>True when the owner's never-touch list covers the path as spelled.</summary>
    public static bool Denied(FilesAccess? files, string path) => (files?.Deny ?? []).Any(d => Under(path, d));

    /// <summary>The helper's reply codes, as the closed set of errors a client may see. Nothing from the host's own wording ever passes through.</summary>
    public static ToolException Map(string? code, bool mutation) => code switch
    {
        "bad_path" => ToolException.Invalid("path"),
        "bad_mode" => new ToolException(ErrorCodes.PreconditionFailed, "mode"),
        "outside_scope" or "protected" or "denied" or "is_link" or "hard_link" => new ToolException(ErrorCodes.PolicyDenied, "path"),
        "not_found" => new ToolException(ErrorCodes.NotFound, "path"),
        "exists" or "not_empty" or "not_file" or "not_dir" => new ToolException(ErrorCodes.PreconditionFailed, "path"),
        "count_mismatch" => new ToolException(ErrorCodes.PreconditionFailed, "expectedCount"),
        "not_text" => new ToolException(ErrorCodes.PreconditionFailed, "path"),
        // Login-shell path only: the file changed between the moment it was read and the moment the new content was to replace it.
        "changed" => new ToolException(ErrorCodes.PreconditionFailed, "path"),
        "too_large" => new ToolException(ErrorCodes.PreconditionFailed, "size"),
        "permission" => new ToolException(ErrorCodes.PolicyDenied, "host"),
        // The host could not finish. After a change was sent that may be half done, so it is reported as unknown, never retried.
        "io_error" => new ToolException(mutation ? ErrorCodes.OutcomeUnknown : ErrorCodes.TargetUnavailable),
        "unsupported" => new ToolException(ErrorCodes.CapabilityUnavailable),
        _ => new ToolException(ErrorCodes.ResponseRejected),
    };
}
