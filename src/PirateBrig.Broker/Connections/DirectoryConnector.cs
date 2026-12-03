using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using PirateBrig.Core;

namespace PirateBrig.Broker.Connections;

/// <summary>
/// Lists, reads, creates, overwrites, renames and deletes files under one root folder (ADR 029).
///
/// What it enforces itself, whatever grants say (each is a hard boundary, shown to the human as "blocked"):
///  - A path is relative to the root and made of plain names. No "..", no drive letters, no backslashes, no stream
///    suffixes ("name:stream"), no wildcard characters, no 8.3 short names ("PROGRA~1"), no device names ("NUL"),
///    no trailing dot or space. What was checked is the string that is then combined with the root.
///  - The combined path must still be inside the root after normalisation.
///  - A symbolic link, junction or other reparse point on any existing part of the path is refused, so a link that
///    someone placed in the folder cannot lead outside it. Listings leave links out.
///  - The broker's own data folder, key file and socket folder, and any file named "*.token", are always refused.
///  - Deny patterns refuse a path; they also hide matching names from listings.
///
/// What it cannot do: stop another program from swapping a folder for a link between the check and the use (the
/// window is small, and the connector offers no way to create a link, but it exists), or notice a hard link made
/// outside this connector. A root that holds nothing sensitive is the real protection.
/// </summary>
public sealed class DirectoryConnector : IConnector, IRememberable, IDescribable
{
    public string Type => "directory";
    public string Title => "Directory";
    public string Description => "List, read, create, overwrite, rename and delete files under one folder, with allow and deny patterns.";
    public bool RequiresSecret => false;

    public const int MaxPathLength = 512;
    public const int MaxDepth = 32;
    public const int MaxListEntries = 1000;
    public const int MaxContentChars = 60_000; // below the agent channel's 64 KB string limit
    public const int DefaultMaxReadBytes = 1_048_576;
    public const int HardMaxReadBytes = 10_485_760;
    public const int MaxPatterns = 200;
    private static readonly TimeSpan MatchTimeout = TimeSpan.FromMilliseconds(100);

    private static readonly bool CaseInsensitive = OperatingSystem.IsWindows() || OperatingSystem.IsMacOS();
    private static StringComparison PathComparison => CaseInsensitive ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

    public IReadOnlyList<OperationDef> Operations { get; } =
    [
        new("list", "List a folder", "List the names, kinds and sizes in a folder. Leave the path empty for the root.", Schema.Element(Schema.Obj([], ("path", Schema.Str(MaxPathLength, "Folder, relative to the root, using / between names.", min: 0)))), Risk.Read, true),
        new("read", "Read a file", "Read a file as text (or base64 if it is not valid UTF-8).", Schema.Element(Schema.Obj(["path"], ("path", Schema.Str(MaxPathLength, "File, relative to the root.")))), Risk.Read, true),
        new("create", "Create a file", "Create a new file. Fails if the name already exists.", Schema.Element(Schema.Obj(["path", "content"], ("path", Schema.Str(MaxPathLength)), ("content", Schema.Str(MaxContentChars, min: 0)))), Risk.Write, false),
        new("overwrite", "Overwrite a file", "Replace the contents of an existing file.", Schema.Element(Schema.Obj(["path", "content"], ("path", Schema.Str(MaxPathLength)), ("content", Schema.Str(MaxContentChars, min: 0)))), Risk.Destructive, false),
        new("rename", "Rename or move", "Rename a file or folder inside the root. Fails if the new name exists.", Schema.Element(Schema.Obj(["from", "to"], ("from", Schema.Str(MaxPathLength)), ("to", Schema.Str(MaxPathLength)))), Risk.Destructive, false),
        new("delete", "Delete a file", "Delete one file or one empty folder. Nothing is deleted recursively.", Schema.Element(Schema.Obj(["path"], ("path", Schema.Str(MaxPathLength)))), Risk.Destructive, false),
    ];

    private sealed record Config(string? Root = null, IReadOnlyList<string>? Allow = null, IReadOnlyList<string>? Deny = null, int MaxReadBytes = DefaultMaxReadBytes);
    private sealed record PathArgs(string Path);
    private sealed record ListArgs(string? Path = null);
    private sealed record WriteArgs(string Path, string Content);
    private sealed record RenameArgs(string From, string To);

    private static Config Read(JsonElement config) => StrictJson.Read<Config>(config, "config");

    // ---------- configuration ----------

    public JsonElement NormalizeConfig(JsonElement config)
    {
        Config c;
        try { c = Read(config); } catch (ToolException) { throw new ConnectionConfigException(["config: invalid"]); }
        var errors = new List<string>();
        string? root = null;
        if (string.IsNullOrWhiteSpace(c.Root) || c.Root.Length > 1024 || c.Root.Contains('\0', StringComparison.Ordinal) || !Path.IsPathFullyQualified(c.Root)) errors.Add("root: an absolute folder path");
        else
        {
            root = TrimRoot(Path.GetFullPath(c.Root));
            if (root.Equals(Path.GetPathRoot(root), StringComparison.Ordinal)) errors.Add("root: a drive or filesystem root is too broad; choose a folder");
            else if (!Directory.Exists(root)) errors.Add("root: the folder does not exist");
            else if (IsLink(new DirectoryInfo(root))) errors.Add("root: must not be a link");
        }
        var allow = Patterns(c.Allow, "allow", errors);
        var deny = Patterns(c.Deny, "deny", errors);
        if (c.MaxReadBytes is < 1 or > HardMaxReadBytes) errors.Add($"maxReadBytes: 1 to {HardMaxReadBytes}");
        if (errors.Count > 0) throw new ConnectionConfigException(errors.Distinct().ToList());
        return JsonSerializer.SerializeToElement(new { root, allow, deny, maxReadBytes = c.MaxReadBytes });
    }

    private static List<string> Patterns(IReadOnlyList<string>? list, string field, List<string> errors)
    {
        var result = new List<string>();
        if (list is null) return result;
        if (list.Count > MaxPatterns) { errors.Add($"{field}: at most {MaxPatterns} patterns"); return result; }
        foreach (var p in list)
        {
            try { Glob(p); result.Add(p); }
            catch (ArgumentException) { errors.Add($"{field}: a pattern is not valid (use names, *, ** and ?, with / between names)"); }
        }
        return result.Distinct(StringComparer.Ordinal).ToList();
    }

    private static string TrimRoot(string full)
    {
        var top = Path.GetPathRoot(full) ?? full;
        var trimmed = full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        return trimmed.Length < top.Length ? top : trimmed;
    }

    // ---------- patterns ----------

    /// <summary>
    /// A path pattern: names, "*" (inside one name), "?" (one character), "**" (any depth). "dir/**" also matches "dir".
    /// Built into an escaped regular expression, so a pattern can contain nothing but those wildcards.
    /// </summary>
    public static Regex Glob(string pattern)
    {
        if (string.IsNullOrWhiteSpace(pattern) || pattern.Length > 300 || pattern.StartsWith('/') || pattern.Contains('\\', StringComparison.Ordinal) || pattern.Contains('\0', StringComparison.Ordinal) || pattern.Contains("..", StringComparison.Ordinal) && pattern.Split('/').Contains(".."))
            throw new ArgumentException("pattern");
        var sb = new StringBuilder(@"\A");
        var p = pattern;
        var tail = "";
        if (p.EndsWith("/**", StringComparison.Ordinal)) { p = p[..^3]; tail = "(?:/.*)?"; if (p.Length == 0) return Build(@"\A.*\z"); }
        for (var i = 0; i < p.Length; i++)
        {
            var ch = p[i];
            if (ch == '*') { if (i + 1 < p.Length && p[i + 1] == '*') { sb.Append(".*"); i++; } else sb.Append("[^/]*"); }
            else if (ch == '?') sb.Append("[^/]");
            else sb.Append(Regex.Escape(ch.ToString()));
        }
        sb.Append(tail).Append(@"\z");
        return Build(sb.ToString());
    }

    private static Regex Build(string full) =>
        new(full, RegexOptions.NonBacktracking | RegexOptions.Singleline | RegexOptions.CultureInvariant | (CaseInsensitive ? RegexOptions.IgnoreCase : RegexOptions.None), MatchTimeout);

    private static bool Matches(IReadOnlyList<string>? patterns, string rel, bool failureCountsAsMatch)
    {
        foreach (var p in patterns ?? [])
        {
            try { if (Glob(p).IsMatch(rel)) return true; }
            catch (RegexMatchTimeoutException) { if (failureCountsAsMatch) return true; }
        }
        return false;
    }

    // ---------- path resolution ----------

    private static readonly HashSet<string> Reserved = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL", "CLOCK$", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    };

    private sealed record Resolved(string Relative, string Full, string? BlockReason);

    /// <summary>Validates the text of a path. Throws <see cref="ToolException"/> (invalid_argument) for anything that is not a plain relative path.</summary>
    public static string CleanRelative(string? path, string field, bool allowEmpty)
    {
        path ??= "";
        if (path.Length == 0) return allowEmpty ? "" : throw ToolException.Invalid(field);
        if (path.Length > MaxPathLength || path.Contains('\0', StringComparison.Ordinal) || path.StartsWith('/') || path.EndsWith('/')) throw ToolException.Invalid(field);
        var parts = path.Split('/');
        if (parts.Length > MaxDepth) throw ToolException.Invalid(field);
        foreach (var part in parts)
        {
            if (part.Length is 0 or > 255 || part is "." or "..") throw ToolException.Invalid(field);
            if (part.EndsWith('.') || part.EndsWith(' ') || part.StartsWith(' ')) throw ToolException.Invalid(field);
            // A repository's hooks and configuration run programs. Nothing may be read or planted there through a file connection.
            if (part.Equals(".git", StringComparison.OrdinalIgnoreCase)) throw ToolException.Invalid(field);
            foreach (var ch in part) if (ch < ' ' || ch == 0x7f || "\\:*?\"<>|".Contains(ch, StringComparison.Ordinal)) throw ToolException.Invalid(field);
            if (!IsWellFormed(part)) throw ToolException.Invalid(field);
            // 8.3 short names ("PROGRA~1") reach a different file than the name suggests.
            if (Regex.IsMatch(part, "~[0-9]", RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(50))) throw ToolException.Invalid(field);
            var stem = part.Contains('.', StringComparison.Ordinal) ? part[..part.IndexOf('.', StringComparison.Ordinal)] : part;
            if (Reserved.Contains(stem.TrimEnd(' '))) throw ToolException.Invalid(field);
        }
        return path;
    }

    private static bool IsWellFormed(string s)
    {
        for (var i = 0; i < s.Length; i++)
        {
            if (char.IsHighSurrogate(s[i])) { if (i + 1 >= s.Length || !char.IsLowSurrogate(s[i + 1])) return false; i++; }
            else if (char.IsLowSurrogate(s[i])) return false;
        }
        return true;
    }

    private static bool IsLink(FileSystemInfo info) => info.Exists && ((info.Attributes & FileAttributes.ReparsePoint) != 0 || info.LinkTarget is not null);

    private static bool Under(string path, string folder) =>
        path.Equals(folder, PathComparison) || path.StartsWith(folder.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar, PathComparison);

    private static Resolved Resolve(string? path, string field, bool allowEmpty, Config c, ConnectorContext ctx)
    {
        var rel = CleanRelative(path, field, allowEmpty);
        var root = c.Root ?? throw new ToolException(ErrorCodes.PreconditionFailed, "config");
        var full = rel.Length == 0 ? root : Path.GetFullPath(Path.Combine(root, rel.Replace('/', Path.DirectorySeparatorChar)));
        if (!Under(full, root)) return new(rel, full, "outside the root");
        if (rel.Length > 0 && Path.GetFileName(full).EndsWith(".token", StringComparison.OrdinalIgnoreCase)) return new(rel, full, "protected file");
        foreach (var protectedPath in ProtectedPaths(ctx.Options))
            if (Under(full, protectedPath)) return new(rel, full, "broker folder");
        if (Matches(c.Deny, rel, failureCountsAsMatch: true)) return new(rel, full, "denied pattern");
        // Walk the existing parts below the root: a link anywhere on the way could lead somewhere else.
        var current = root;
        foreach (var part in rel.Length == 0 ? [] : rel.Split('/'))
        {
            current = Path.Combine(current, part);
            if (File.Exists(current)) { if (IsLink(new FileInfo(current))) return new(rel, full, "link"); }
            else if (Directory.Exists(current)) { if (IsLink(new DirectoryInfo(current))) return new(rel, full, "link"); }
            else break;
        }
        return new(rel, full, null);
    }

    private static IEnumerable<string> ProtectedPaths(BrokerOptions o)
    {
        foreach (var p in new[] { o.DataDirectory, o.KeyFile, OperatingSystem.IsWindows() ? "" : o.SocketDirectory })
        {
            if (string.IsNullOrWhiteSpace(p) || !Path.IsPathFullyQualified(p)) continue;
            yield return Path.GetFullPath(p).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        }
    }

    // ---------- rules ----------

    public RuleCheck Check(string operation, JsonElement args, ConnectorContext ctx)
    {
        var c = Read(ctx.Config);
        var paths = ParsePaths(operation, args, c, ctx, out var summary);
        summary = $"{summary} in {ctx.Connection.Name}";
        foreach (var r in paths) if (r.BlockReason is not null) return RuleCheck.Blocked(summary, r.BlockReason);
        if (paths.All(r => Matches(c.Allow, r.Relative, failureCountsAsMatch: false))) return RuleCheck.Listed(summary);
        return RuleCheck.Unlisted(summary, "path not on the allow list");
    }

    private static List<Resolved> ParsePaths(string operation, JsonElement args, Config c, ConnectorContext ctx, out string summary)
    {
        switch (operation)
        {
            case "list":
                var l = StrictJson.Read<ListArgs>(args);
                var lr = Resolve(l.Path, "path", true, c, ctx);
                summary = lr.Relative.Length == 0 ? "list the root folder" : $"list folder '{lr.Relative}'";
                return [lr];
            case "read" or "delete":
                var p = StrictJson.Read<PathArgs>(args);
                var pr = Resolve(p.Path, "path", false, c, ctx);
                summary = $"{operation} '{pr.Relative}'";
                return [pr];
            case "create" or "overwrite":
                var w = StrictJson.Read<WriteArgs>(args);
                if (w.Content is null || w.Content.Length > MaxContentChars || !IsWellFormed(w.Content)) throw ToolException.Invalid("content");
                var wr = Resolve(w.Path, "path", false, c, ctx);
                summary = $"{operation} '{wr.Relative}' ({Encoding.UTF8.GetByteCount(w.Content)} bytes)";
                return [wr];
            case "rename":
                var m = StrictJson.Read<RenameArgs>(args);
                var from = Resolve(m.From, "from", false, c, ctx);
                var to = Resolve(m.To, "to", false, c, ctx);
                summary = $"rename '{from.Relative}' to '{to.Relative}'";
                return [from, to];
            default:
                throw ToolException.Invalid("operation");
        }
    }

    // ---------- execution ----------

    public Task<object> ExecuteAsync(string operation, JsonElement args, ConnectorContext ctx, CancellationToken ct)
    {
        var c = Read(ctx.Config);
        // Resolved again here, from the same arguments, so what runs is what was checked.
        var paths = ParsePaths(operation, args, c, ctx, out _);
        if (paths.Any(r => r.BlockReason is not null)) throw new ToolException(ErrorCodes.PolicyDenied);
        try
        {
            return Task.FromResult(Run(operation, args, c, ctx, paths));
        }
        catch (FileNotFoundException) { throw new ToolException(ErrorCodes.NotFound); }
        catch (DirectoryNotFoundException) { throw new ToolException(ErrorCodes.NotFound); }
        catch (IOException) { throw new ToolException(ErrorCodes.PreconditionFailed); }
        catch (UnauthorizedAccessException) { throw new ToolException(ErrorCodes.PreconditionFailed); }
    }

    private static object Run(string operation, JsonElement args, Config c, ConnectorContext ctx, List<Resolved> paths)
    {
        var target = paths[0];
        switch (operation)
        {
            case "list":
            {
                if (!Directory.Exists(target.Full)) throw new ToolException(ErrorCodes.NotFound);
                var entries = new List<object>();
                var truncated = false;
                foreach (var info in new DirectoryInfo(target.Full).EnumerateFileSystemInfos().OrderBy(i => i.Name, StringComparer.Ordinal))
                {
                    if (IsLink(info)) continue;
                    var childRel = target.Relative.Length == 0 ? info.Name : target.Relative + "/" + info.Name;
                    if (info.Name.EndsWith(".token", StringComparison.OrdinalIgnoreCase) || Matches(c.Deny, childRel, failureCountsAsMatch: true)) continue;
                    if (ProtectedPaths(ctx.Options).Any(pp => Under(info.FullName, pp))) continue;
                    if (entries.Count >= MaxListEntries) { truncated = true; break; }
                    var isDir = info is DirectoryInfo;
                    entries.Add(new { name = info.Name, kind = isDir ? "folder" : "file", size = isDir ? (long?)null : ((FileInfo)info).Length });
                }
                var (kept, cut) = ApiClient.Budget(entries); return new { path = target.Relative, entries = kept, truncated = truncated || cut };
            }
            case "read":
            {
                var file = new FileInfo(target.Full);
                if (!file.Exists) throw new ToolException(ErrorCodes.NotFound);
                if (file.Length > c.MaxReadBytes) throw new ToolException(ErrorCodes.PreconditionFailed, "path");
                using var stream = new FileStream(target.Full, FileMode.Open, FileAccess.Read, FileShare.Read);
                var buffer = new byte[Math.Min(file.Length, c.MaxReadBytes)];
                var read = 0;
                while (read < buffer.Length) { var n = stream.Read(buffer, read, buffer.Length - read); if (n == 0) break; read += n; }
                var bytes = buffer.AsSpan(0, read).ToArray();
                var (enc, content, cut) = ApiClient.Content(bytes); return new { path = target.Relative, encoding = enc, content, size = read, truncated = cut };
            }
            case "create":
            {
                var w = StrictJson.Read<WriteArgs>(args);
                var parent = Path.GetDirectoryName(target.Full)!;
                if (!Directory.Exists(parent)) throw new ToolException(ErrorCodes.NotFound);
                using (var stream = new FileStream(target.Full, FileMode.CreateNew, FileAccess.Write, FileShare.None)) stream.Write(new UTF8Encoding(false).GetBytes(w.Content));
                return new { path = target.Relative, created = true };
            }
            case "overwrite":
            {
                var w = StrictJson.Read<WriteArgs>(args);
                if (!File.Exists(target.Full)) throw new ToolException(ErrorCodes.NotFound);
                // Written beside the file first, then swapped in, so a failure never leaves half a file.
                var temp = Path.Combine(Path.GetDirectoryName(target.Full)!, ".pb-" + Guid.NewGuid().ToString("N") + ".tmp");
                try
                {
                    using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None)) stream.Write(new UTF8Encoding(false).GetBytes(w.Content));
                    File.Move(temp, target.Full, overwrite: true);
                }
                finally { if (File.Exists(temp)) File.Delete(temp); }
                return new { path = target.Relative, overwritten = true };
            }
            case "rename":
            {
                var to = paths[1];
                if (to.Relative.Equals(target.Relative, PathComparison) ) throw ToolException.Invalid("to");
                if (Under(to.Full, target.Full)) throw ToolException.Invalid("to");
                if (File.Exists(to.Full) || Directory.Exists(to.Full)) throw new ToolException(ErrorCodes.PreconditionFailed, "to");
                if (!Directory.Exists(Path.GetDirectoryName(to.Full)!)) throw new ToolException(ErrorCodes.NotFound, "to");
                if (File.Exists(target.Full)) File.Move(target.Full, to.Full);
                else if (Directory.Exists(target.Full)) Directory.Move(target.Full, to.Full);
                else throw new ToolException(ErrorCodes.NotFound);
                return new { from = target.Relative, to = to.Relative, renamed = true };
            }
            case "delete":
            {
                if (File.Exists(target.Full)) File.Delete(target.Full);
                else if (Directory.Exists(target.Full))
                {
                    if (new DirectoryInfo(target.Full).EnumerateFileSystemInfos().Any()) throw new ToolException(ErrorCodes.PreconditionFailed, "path");
                    Directory.Delete(target.Full, recursive: false);
                }
                else throw new ToolException(ErrorCodes.NotFound);
                return new { path = target.Relative, deleted = true };
            }
            default:
                throw ToolException.Invalid("operation");
        }
    }

    public Task<object> TestAsync(ConnectorContext ctx, CancellationToken ct)
    {
        var c = Read(ctx.Config);
        var ok = c.Root is not null && Directory.Exists(c.Root) && !IsLink(new DirectoryInfo(c.Root));
        var overlaps = c.Root is not null && ProtectedPaths(ctx.Options).Any(p => Under(c.Root, p));
        return Task.FromResult<object>(new { ok = ok && !overlaps, reachable = ok, detail = overlaps ? "the folder is inside the broker's own data; every path is refused" : ok ? "folder found" : "folder not found or is a link" });
    }

    // ---------- remember and describe ----------

    public JsonElement Remember(JsonElement config, string operation, JsonElement args)
    {
        var c = Read(config);
        var rels = new List<string>();
        switch (operation)
        {
            case "list": var l = StrictJson.Read<ListArgs>(args); rels.Add(CleanRelative(l.Path, "path", true)); break;
            case "read" or "delete": rels.Add(CleanRelative(StrictJson.Read<PathArgs>(args).Path, "path", false)); break;
            case "create" or "overwrite": rels.Add(CleanRelative(StrictJson.Read<WriteArgs>(args).Path, "path", false)); break;
            case "rename": var m = StrictJson.Read<RenameArgs>(args); rels.Add(CleanRelative(m.From, "from", false)); rels.Add(CleanRelative(m.To, "to", false)); break;
            default: throw ToolException.Invalid("operation");
        }
        // The root itself cannot be written as a pattern that means only the root, and a name is never a wildcard here.
        if (rels.Any(r => r.Length == 0)) throw ToolException.Invalid("scope");
        try
        {
            return NormalizeConfig(JsonSerializer.SerializeToElement(new { root = c.Root, allow = (c.Allow ?? []).Concat(rels).Distinct(StringComparer.Ordinal), deny = c.Deny ?? [], maxReadBytes = c.MaxReadBytes }));
        }
        catch (ConnectionConfigException) { throw ToolException.Invalid("scope"); }
    }

    public object DescribeForAgent(JsonElement config)
    {
        var c = Read(config);
        return new
        {
            howToSend = "Paths are relative to the connection's folder and use / between plain names. No .., no absolute paths, no links.",
            allowed = c.Allow ?? [], denied = c.Deny ?? [], maxReadBytes = c.MaxReadBytes, maxWriteChars = MaxContentChars,
            note = "A path that matches an allowed pattern runs at once. Any other path needs a human approval. A denied path is always refused and hidden from listings.",
        };
    }
}
