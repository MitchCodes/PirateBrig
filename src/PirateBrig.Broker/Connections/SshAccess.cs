using System.Text;
using System.Text.RegularExpressions;

namespace PirateBrig.Broker.Connections;

// The typed part of an SSH connection's configuration (ADR 043): what the broker may look at and change on a Linux host, a class at a time.
// Every setting is "off" (the default; also a missing value), "allow" (runs at once for an agent that holds a permission) or "review" (a person
// decides every single request, whatever the agent's permission says). These records are read strictly: an unknown key is refused.

/// <summary>The three settings of a class of action.</summary>
public static class AccessMode
{
    public const string Off = "off";
    public const string Allow = "allow";
    public const string Review = "review";

    public static bool IsValid(string? mode) => mode is null or Off or Allow or Review;

    /// <summary>"off" when nothing is set.</summary>
    public static string Of(string? mode) => mode ?? Off;
}

/// <param name="Read">Status, listings and logs.</param>
/// <param name="Update">Start, stop, restart, reload.</param>
/// <param name="Write">Enable, disable, mask, unmask, daemon-reload.</param>
public sealed record SystemdAccess(string? Read = null, string? Update = null, string? Write = null);

/// <param name="OnlyContainers">When true, only the containers named in <paramref name="Containers"/> can be named by an agent.</param>
public sealed record DockerAccess(string? Read = null, string? Update = null, string? Write = null, string? Delete = null, bool OnlyContainers = false, IReadOnlyList<string>? Containers = null);

/// <param name="OnlyNamespaces">When true, only the namespaces in <paramref name="Namespaces"/> can be used, and nothing cluster-wide.</param>
public sealed record KubernetesAccess(string? Read = null, string? Update = null, string? Write = null, string? Delete = null, bool OnlyNamespaces = false, IReadOnlyList<string>? Namespaces = null);

/// <summary>The five things that can be done to a file or directory.</summary>
public sealed record FsVerbs(string? Read = null, string? Create = null, string? Write = null, string? Modify = null, string? Delete = null);

/// <summary>A path of its own with its own settings. It covers the path and everything under it; an entry for a file covers only that file.</summary>
public sealed record FsEntry(string Path, string? Read = null, string? Create = null, string? Write = null, string? Modify = null, string? Delete = null);

/// <param name="General">Applies to any file or directory the SSH account can reach.</param>
/// <param name="Entries">Specific paths, written absolute or with ~/ for the home directory of the SSH account.</param>
/// <param name="Deny">Paths that are never touched, whatever the other settings say.</param>
public sealed record FilesAccess(FsVerbs? General = null, IReadOnlyList<FsEntry>? Entries = null, IReadOnlyList<string>? Deny = null);

/// <summary>Where the programs the typed operations run are on the host. A missing value means the usual place.</summary>
public sealed record ProgramPaths(string? Systemctl = null, string? Journalctl = null, string? Docker = null, string? Kubectl = null, string? Sudo = null);

/// <summary>The validation of the typed settings. Everything here only checks and normalises; nothing talks to a host.</summary>
internal static class SshAccessRules
{
    public const int MaxContainers = 100;
    public const int MaxNamespaces = 50;
    public const int MaxEntries = 50;
    public const int MaxDeny = 50;
    public const int MaxDenyCharacters = 8192;

    public const string DefaultSystemctl = "/usr/bin/systemctl";
    public const string DefaultJournalctl = "/usr/bin/journalctl";
    public const string DefaultDocker = "/usr/bin/docker";
    public const string DefaultKubectl = "/usr/local/bin/kubectl";
    public const string DefaultSudo = "/usr/bin/sudo";

    private static readonly Regex ContainerName = new(@"\A[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\z", RegexOptions.CultureInvariant);
    // Docker falls back to an id prefix when no container has the name, so a name made only of hex digits could reach another container.
    private static readonly Regex HexOnly = new(@"\A[0-9a-f]{1,64}\z", RegexOptions.CultureInvariant);
    private static readonly Regex Namespace = new(@"\A[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?\z", RegexOptions.CultureInvariant);
    private static readonly Regex Program = new(@"\A/[A-Za-z0-9_./-]{1,200}\z", RegexOptions.CultureInvariant);

    public static bool IsContainerName(string? name) => name is not null && ContainerName.IsMatch(name) && !HexOnly.IsMatch(name);
    public static bool IsNamespace(string? name) => name is not null && Namespace.IsMatch(name);

    private static bool SafeProgram(string path) => Program.IsMatch(path) && !path.Contains("//", StringComparison.Ordinal) && !path.Contains("/../", StringComparison.Ordinal) && !path.EndsWith("/..", StringComparison.Ordinal);

    /// <summary>A mode that is not one of the three is an error; a missing one is "off".</summary>
    private static string? Mode(string? mode, string field, List<string> errors)
    {
        if (AccessMode.IsValid(mode)) return mode is null or AccessMode.Off ? null : mode;
        errors.Add($"{field}: off, allow or review");
        return null;
    }

    public static SystemdAccess? Systemd(SystemdAccess? a, List<string> errors)
    {
        if (a is null) return null;
        var r = new SystemdAccess(Mode(a.Read, "systemd.read", errors), Mode(a.Update, "systemd.update", errors), Mode(a.Write, "systemd.write", errors));
        return r == new SystemdAccess() ? null : r;
    }

    public static DockerAccess? Docker(DockerAccess? a, List<string> errors)
    {
        if (a is null) return null;
        var containers = new List<string>();
        foreach (var name in a.Containers ?? [])
        {
            if (!IsContainerName(name)) errors.Add("docker.containers: a container name is letters, digits, _ . and -, up to 128 characters, starts with a letter or digit and is not only hex digits");
            else if (!containers.Contains(name, StringComparer.Ordinal)) containers.Add(name);
        }
        if (containers.Count > MaxContainers) errors.Add($"docker.containers: at most {MaxContainers}");
        if (a.OnlyContainers && containers.Count == 0) errors.Add("docker.containers: name at least one container, or switch off 'only certain containers'");
        var r = new DockerAccess(Mode(a.Read, "docker.read", errors), Mode(a.Update, "docker.update", errors), Mode(a.Write, "docker.write", errors), Mode(a.Delete, "docker.delete", errors),
            a.OnlyContainers, containers.Count == 0 ? null : containers);
        return r == new DockerAccess() ? null : r;
    }

    public static KubernetesAccess? Kubernetes(KubernetesAccess? a, List<string> errors)
    {
        if (a is null) return null;
        var spaces = new List<string>();
        foreach (var name in a.Namespaces ?? [])
        {
            if (!IsNamespace(name)) errors.Add("kubernetes.namespaces: a namespace is lower-case letters, digits and -, up to 63 characters, starting and ending with a letter or digit");
            else if (!spaces.Contains(name, StringComparer.Ordinal)) spaces.Add(name);
        }
        if (spaces.Count > MaxNamespaces) errors.Add($"kubernetes.namespaces: at most {MaxNamespaces}");
        if (a.OnlyNamespaces && spaces.Count == 0) errors.Add("kubernetes.namespaces: name at least one namespace, or switch off 'only certain namespaces'");
        var r = new KubernetesAccess(Mode(a.Read, "kubernetes.read", errors), Mode(a.Update, "kubernetes.update", errors), Mode(a.Write, "kubernetes.write", errors), Mode(a.Delete, "kubernetes.delete", errors),
            a.OnlyNamespaces, spaces.Count == 0 ? null : spaces);
        return r == new KubernetesAccess() ? null : r;
    }

    private static FsVerbs Verbs(string? read, string? create, string? write, string? modify, string? delete, string field, List<string> errors) =>
        new(Mode(read, field + ".read", errors), Mode(create, field + ".create", errors), Mode(write, field + ".write", errors), Mode(modify, field + ".modify", errors), Mode(delete, field + ".delete", errors));

    public static FilesAccess? Files(FilesAccess? a, List<string> errors)
    {
        if (a is null) return null;
        FsVerbs? general = null;
        if (a.General is { } g)
        {
            var v = Verbs(g.Read, g.Create, g.Write, g.Modify, g.Delete, "files.general", errors);
            general = v == new FsVerbs() ? null : v;
        }

        var entries = new List<FsEntry>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        if ((a.Entries?.Count ?? 0) > MaxEntries) errors.Add($"files.entries: at most {MaxEntries}");
        var index = 0;
        foreach (var e in a.Entries ?? [])
        {
            var field = $"files.entries[{index++}]";
            if (FsPath.Problem(e.Path, allowRoot: false) is { } problem) { errors.Add($"{field}.path: {problem}"); continue; }
            if (!seen.Add(e.Path)) { errors.Add($"{field}.path: listed twice"); continue; }
            var v = Verbs(e.Read, e.Create, e.Write, e.Modify, e.Delete, field, errors);
            entries.Add(new FsEntry(e.Path, v.Read, v.Create, v.Write, v.Modify, v.Delete));
        }

        var deny = new List<string>();
        if ((a.Deny?.Count ?? 0) > MaxDeny) errors.Add($"files.deny: at most {MaxDeny}");
        foreach (var d in a.Deny ?? [])
        {
            if (FsPath.Problem(d, allowRoot: false) is { } problem) errors.Add($"files.deny: {problem}");
            else if (!deny.Contains(d, StringComparer.Ordinal)) deny.Add(d);
        }
        // The list travels with every file request, which has to fit in one command line.
        if (deny.Sum(d => d.Length) > MaxDenyCharacters) errors.Add($"files.deny: at most {MaxDenyCharacters} characters in all");

        if (general is null && entries.Count == 0 && deny.Count == 0) return null;
        return new FilesAccess(general, entries.Count == 0 ? null : entries, deny.Count == 0 ? null : deny);
    }

    public static ProgramPaths? Programs(ProgramPaths? a, List<string> errors)
    {
        if (a is null) return null;
        string? One(string? path, string name, string usual)
        {
            if (path is null || path == usual) return null;
            if (!SafeProgram(path)) { errors.Add($"programs.{name}: an absolute path of letters, digits and _ . / - only"); return null; }
            return path;
        }
        var r = new ProgramPaths(One(a.Systemctl, "systemctl", DefaultSystemctl), One(a.Journalctl, "journalctl", DefaultJournalctl), One(a.Docker, "docker", DefaultDocker),
            One(a.Kubectl, "kubectl", DefaultKubectl), One(a.Sudo, "sudo", DefaultSudo));
        return r == new ProgramPaths() ? null : r;
    }

    /// <summary>True when any typed setting is on, which needs the strict helper and a key.</summary>
    public static bool AnyTyped(string? resources, SystemdAccess? s, DockerAccess? d, KubernetesAccess? k, FilesAccess? f) =>
        resources is not null
        || s is { } && (s.Read is not null || s.Update is not null || s.Write is not null)
        || d is { } && (d.Read is not null || d.Update is not null || d.Write is not null || d.Delete is not null)
        || k is { } && (k.Read is not null || k.Update is not null || k.Write is not null || k.Delete is not null)
        || f is { } && (f.General is not null || f.Entries is { Count: > 0 });

    /// <summary>The classes of typed settings that name an operation of the connection, by the names <c>ssh_permissions</c> uses.</summary>
    public static readonly IReadOnlyList<string> Classes = ["resources", "systemd", "docker", "kubernetes", "files"];

    /// <summary>The classes that have something switched on. A class with only a limit (a list of containers, never-touch paths) has nothing on.</summary>
    public static HashSet<string> ClassesSet(string? resources, SystemdAccess? s, DockerAccess? d, KubernetesAccess? k, FilesAccess? f)
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        if (resources is not null) set.Add("resources");
        if (AnyTyped(null, s, null, null, null)) set.Add("systemd");
        if (AnyTyped(null, null, d, null, null)) set.Add("docker");
        if (AnyTyped(null, null, null, k, null)) set.Add("kubernetes");
        if (AnyTyped(null, null, null, null, f)) set.Add("files");
        return set;
    }

    /// <summary>The classes the owner has allowed through the login shell: known names only, each once, in one fixed order. Null when there are none.</summary>
    public static List<string>? ViaShell(IReadOnlyList<string>? listed, List<string> errors)
    {
        if (listed is null or { Count: 0 }) return null;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var name in listed)
        {
            if (!Classes.Contains(name, StringComparer.Ordinal)) { errors.Add("viaShell: resources, systemd, docker, kubernetes or files"); continue; }
            if (!seen.Add(name)) errors.Add($"viaShell: {name} is listed twice");
        }
        return Classes.Where(seen.Contains).ToList();
    }

    public static string Program_(ProgramPaths? p, string which) => which switch
    {
        "systemctl" => p?.Systemctl ?? DefaultSystemctl,
        "journalctl" => p?.Journalctl ?? DefaultJournalctl,
        "docker" => p?.Docker ?? DefaultDocker,
        "kubectl" => p?.Kubectl ?? DefaultKubectl,
        "sudo" => p?.Sudo ?? DefaultSudo,
        _ => throw new ArgumentOutOfRangeException(nameof(which)),
    };
}

/// <summary>
/// The syntax of a path in the file settings. A path is absolute, or "~" for the home directory of the SSH account, or "~/" and a relative part.
/// It is plain names between single slashes: no ".", no "..", no empty part, nothing a shell or a glob would read, nothing but well-formed text.
/// The home directory is worked out on the host, by the helper, from the account's own entry; the broker only ever compares spellings.
/// </summary>
internal static class FsPath
{
    public const int MaxLength = 1024;
    public const int MaxParts = 40;
    public const int MaxPart = 255;

    /// <summary>Why the path is not acceptable, or null when it is.</summary>
    public static string? Problem(string? path, bool allowRoot)
    {
        if (string.IsNullOrEmpty(path)) return "a path is needed";
        if (path.Length > MaxLength) return $"at most {MaxLength} characters";
        if (!IsWellFormed(path)) return "must be plain text";
        if (path == "/") return allowRoot ? null : "the whole file system cannot be named here; use the general settings";
        string rest;
        if (path == "~") return null;
        if (path.StartsWith("~/", StringComparison.Ordinal)) rest = path[2..];
        else if (path.StartsWith('/')) rest = path[1..];
        else return path.StartsWith('~') ? "only ~ or ~/ for the home directory; another account's home is not available" : "must start with / or ~/";
        if (rest.EndsWith('/')) return "must not end with /";
        var parts = rest.Split('/');
        if (parts.Length > MaxParts) return $"at most {MaxParts} parts";
        foreach (var part in parts)
        {
            if (part.Length == 0) return "no empty parts (//)";
            if (part is "." or "..") return "no . or .. parts";
            if (part.Length > MaxPart) return $"a part is at most {MaxPart} characters";
            foreach (var ch in part)
                if (ch < 0x20 || ch == 0x7f || ch is '\\' or '$' or '%' or '*' or '?' or '[' or ']' or '{' or '}' or '`' or '"' or '\'' or '<' or '>' or '|' or ';' or '&' or '!' or '#') return "contains a character that is not allowed in a path here";
        }
        return null;
    }

    private static bool IsWellFormed(string text)
    {
        try { _ = new UTF8Encoding(false, true).GetBytes(text); return true; }
        catch (EncoderFallbackException) { return false; }
    }
}
