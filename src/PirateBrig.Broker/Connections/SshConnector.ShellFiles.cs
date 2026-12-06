using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using PirateBrig.Core;

namespace PirateBrig.Broker.Connections;

/// <summary>
/// The five file verbs without the helper (ADR 048). The broker works out what the owner's settings allow for the real home folder, asks the host where the
/// protected places really are, and then runs one constant script per verb through the login shell. The script holds no agent text: the path, the mode and the
/// content (as base64) arrive as positional parameters, which a shell never reads as script. The script refuses a path that goes through a link, works on a
/// temporary file next to the target and finishes with one rename or link, and does not delete anything but one file or one empty directory.
/// What it cannot do is hold a file open from the check to the action, as the helper does: a person on the host who can rearrange the folders on the path
/// in that moment can redirect an action. That is the reason this path is offered only after the owner has accepted it for files.
/// </summary>
public sealed partial class SshConnector
{
    /// <summary>The most one write may carry on this path. A request travels in one command line of at most 16 KiB, and a word of it at most 4096 characters.</summary>
    internal const int ShellMaxContent = 6144;
    private const int ChunkChars = 2048;
    private const int RealBatch = 48;

    private static readonly ConcurrentDictionary<string, (string Real, DateTimeOffset Until)> Reals = new(StringComparer.Ordinal);
    /// <summary>How long where a protected place really is may be remembered. Short, because a link made on the host changes the answer.</summary>
    private static readonly TimeSpan RealLife = TimeSpan.FromSeconds(30);

    /// <summary>Forgets what was learned about the host's folders (home, real paths). For tests that rebuild the host's tree.</summary>
    internal static void ForgetHostPaths() { Reals.Clear(); Homes.Clear(); }

    // ---------------------------------------------------------------- the scripts (constant text; frozen by tests)
    // No single quote may appear in any of them: the command line then carries each as one plain quoted word.
    // Parameters: $1 scope (general|entry), $2 the entry's root or "-", $3 the path, $4 and on as each script says. $0 is "fs".
    // They answer "OK" and then lines, or "ERR code" with a code from the helper's own closed list.

    internal const string FsCommon =
        """err() { printf "ERR %s\n" "$1"; exit 0; }; """ +
        """fail() { if [ -n "$t" ]; then rm -f -- "$t"; fi; err "$1"; }; """ +
        """need() { for x in "$@"; do command -v "$x" >/dev/null 2>&1 || err unsupported; done; }; """ +
        """dv() { stat -c %d -- "$1" 2>/dev/null; }; """ +
        """inside() { if [ "$sc" = entry ]; then [ "$(dv "$1")" = "$(dv "$rt")" ] || err outside_scope; fi; }; """ +
        """single() { if [ "$sc" = entry ] && [ -f "$1" ]; then n=$(stat -c %h -- "$1" 2>/dev/null); if [ "${n:-1}" -gt 1 ] 2>/dev/null; then err hard_link; fi; fi; }; """ +
        """pcheck() { [ -d "$par" ] || err not_found; [ -w "$par" ] && [ -x "$par" ] || err permission; inside "$par"; }; """ +
        """sc=$1; rt=$2; p=$3; t=; par=${p%/*}; if [ -z "$par" ]; then par=/; fi; need realpath stat; """ +
        """[ "$(realpath -m -- "$p" 2>/dev/null)" = "$p" ] || err is_link; """;

    internal const string FsReadScript = FsCommon +
        """need find dd base64 head; op=$4; [ -e "$p" ] || err not_found; """ +
        """case $op in """ +
        """list) [ -d "$p" ] || err not_dir; [ -r "$p" ] && [ -x "$p" ] || err permission; inside "$p"; nl=$(printf "\nx"); nl=${nl%x}; """ +
        """printf "OK\n"; find "$p" -mindepth 1 -maxdepth 1 ! -name "*$nl*" -printf "%y\t%s\t%m\t%T@\t%f\n" 2>/dev/null | head -n 501;; """ +
        """stat) inside "$p"; printf "OK\n"; find "$p" -maxdepth 0 -printf "%y\t%s\t%m\t%T@\t%f\n" 2>/dev/null;; """ +
        """read) [ -f "$p" ] || err not_file; [ -r "$p" ] || err permission; inside "$p"; single "$p"; """ +
        """a=$(stat -c "%d:%i %s" -- "$p" 2>/dev/null) || err io_error; printf "OK\n%s\n" "$a"; """ +
        """dd if="$p" iflag=nofollow,count_bytes,skip_bytes skip="$5" count="$6" bs=65536 2>/dev/null | base64 -w0; printf "\n"; stat -c "%d:%i" -- "$p" 2>/dev/null;; """ +
        """*) err bad_path;; esac""";

    internal const string FsCreateDirectoryScript = FsCommon +
        """need mkdir; pcheck; if [ -e "$p" ] || [ -L "$p" ]; then err exists; fi; """ +
        """if mkdir -m "$4" -- "$p" 2>/dev/null; then :; elif [ -e "$p" ]; then err exists; else err io_error; fi; printf "OK\n" """;

    internal const string FsCreateFileScript = FsCommon +
        """need mktemp base64 chmod ln rm; m=$4; shift 4; pcheck; if [ -e "$p" ] || [ -L "$p" ]; then err exists; fi; umask 077; """ +
        """t=$(mktemp -- "$par/.piratebrig-XXXXXXXX" 2>/dev/null) || err permission; """ +
        """printf %s "$@" | base64 -d > "$t" 2>/dev/null || fail io_error; chmod "$m" -- "$t" 2>/dev/null || fail io_error; """ +
        """if ln -T -- "$t" "$p" 2>/dev/null; then :; elif [ -e "$p" ] || [ -L "$p" ]; then fail exists; else fail io_error; fi; """ +
        """rm -f -- "$t"; t=; printf "OK\n%s\n" "$(stat -c %s -- "$p")" """;

    internal const string FsWriteScript = FsCommon +
        """need mktemp base64 chmod rm mv id sha256sum cut; g=$4; shift 4; pcheck; """ +
        """[ -f "$p" ] || { if [ -e "$p" ]; then err not_file; fi; err not_found; }; inside "$p"; single "$p"; """ +
        """[ "$(stat -c %u -- "$p")" = "$(id -u)" ] || err permission; umask 077; """ +
        """t=$(mktemp -- "$par/.piratebrig-XXXXXXXX" 2>/dev/null) || err permission; """ +
        """printf %s "$@" | base64 -d > "$t" 2>/dev/null || fail io_error; chmod --reference="$p" -- "$t" 2>/dev/null || fail io_error; """ +
        """if [ "$g" != - ]; then s=$(sha256sum < "$p" 2>/dev/null | cut -d" " -f1); [ "$s" = "$g" ] || fail changed; fi; """ +
        """mv -T -- "$t" "$p" 2>/dev/null || fail io_error; t=; printf "OK\n%s\n" "$(stat -c %s -- "$p")" """;

    internal const string FsAppendScript = FsCommon +
        """need base64 dd; shift 4; [ -f "$p" ] || { if [ -e "$p" ]; then err not_file; fi; err not_found; }; [ -w "$p" ] || err permission; inside "$p"; single "$p"; """ +
        """printf %s "$@" | base64 -d | dd of="$p" oflag=append,nofollow conv=notrunc bs=65536 2>/dev/null || err io_error; printf "OK\n%s\n" "$(stat -c %s -- "$p")" """;

    internal const string FsChmodScript = FsCommon +
        """need chmod; m=$4; [ -f "$p" ] || [ -d "$p" ] || { if [ -e "$p" ]; then err not_file; fi; err not_found; }; inside "$p"; single "$p"; """ +
        """chmod -- "$m" "$p" 2>/dev/null || err permission; printf "OK\n%s\n" "$(stat -c %a -- "$p")" """;

    internal const string FsRenameScript = FsCommon +
        """need ln mv rm; q=$4; [ "$(realpath -m -- "$q" 2>/dev/null)" = "$q" ] || err is_link; qp=${q%/*}; if [ -z "$qp" ]; then qp=/; fi; """ +
        """[ -f "$p" ] || [ -d "$p" ] || { if [ -e "$p" ]; then err not_file; fi; err not_found; }; pcheck; inside "$p"; single "$p"; """ +
        """[ -d "$qp" ] || err not_found; [ -w "$qp" ] && [ -x "$qp" ] || err permission; inside "$qp"; if [ -e "$q" ] || [ -L "$q" ]; then err exists; fi; """ +
        """if [ -d "$p" ]; then mv -T -n -- "$p" "$q" 2>/dev/null || err io_error; if [ -e "$p" ]; then err exists; fi; """ +
        """else ln -T -- "$p" "$q" 2>/dev/null || err io_error; rm -- "$p" 2>/dev/null || err io_error; fi; printf "OK\n" """;

    internal const string FsDeleteScript = FsCommon +
        """need rm rmdir ls; pcheck; [ -e "$p" ] || err not_found; """ +
        """if [ -f "$p" ]; then rm -- "$p" 2>/dev/null || err permission; printf "OK\nfile\n"; """ +
        """elif [ -d "$p" ]; then inside "$p"; if rmdir -- "$p" 2>/dev/null; then printf "OK\ndirectory\n"; """ +
        """elif [ -n "$(ls -A -- "$p" 2>/dev/null)" ]; then err not_empty; else err permission; fi; else err not_file; fi""";

    // ---------------------------------------------------------------- the real paths of the protected places

    /// <summary>
    /// Where the host really keeps each of these absolute paths (links followed, nothing required to exist), one answer per word. Kept for a few minutes per
    /// connection for a few seconds, so requests that follow each other do not ask again.
    /// </summary>
    private async Task<IReadOnlyList<string>> RealPathsAsync(Config c, SshEndpoint endpoint, ConnectorContext ctx, IReadOnlyList<string> words, CancellationToken ct)
    {
        var prefix = ctx.Connection.Id + "\n" + ctx.Connection.Revision + "\n" + c.Username + "\n";
        var now = ctx.Clock.GetUtcNow();
        var result = new string[words.Count];
        var missing = new List<int>();
        for (var i = 0; i < words.Count; i++)
        {
            if (Reals.TryGetValue(prefix + words[i], out var known) && known.Until > now) result[i] = known.Real;
            else missing.Add(i);
        }
        for (var from = 0; from < missing.Count; from += RealBatch)
        {
            var batch = missing.Skip(from).Take(RealBatch).ToList();
            var inner = new List<string> { "/usr/bin/timeout", "-k", "5", "20", "/usr/bin/env", "-i", "PATH=/usr/bin:/bin", "LANG=C.UTF-8", "LC_ALL=C.UTF-8", "/usr/bin/realpath", "-m", "--" };
            inner.AddRange(batch.Select(i => words[i]));
            var o = await RunFramedAsync(c, endpoint, ctx, inner, TimeSpan.FromSeconds(25), false, ct).ConfigureAwait(false);
            var lines = o.Stdout.Split('\n').ToList();
            if (lines.Count > 0 && lines[^1].Length == 0) lines.RemoveAt(lines.Count - 1);
            if (o.Status != 0 || lines.Count != batch.Count || lines.Any(l => l.Length == 0 || l.Length > 4096 || l[0] != '/' || l.Any(char.IsControl)))
                throw new ToolException(ErrorCodes.ResponseRejected);
            for (var k = 0; k < batch.Count; k++)
            {
                result[batch[k]] = lines[k];
                Reals[prefix + words[batch[k]]] = (lines[k], now + RealLife);
            }
        }
        return result;
    }

    // ---------------------------------------------------------------- one request

    private static ToolException Refused() => new(ErrorCodes.PolicyDenied, "path");

    private async Task<object> ExecuteFilesThroughShellAsync(string operation, JsonElement args, Config c, TypedCall call, SshEndpoint endpoint, ConnectorContext ctx, CancellationToken ct)
    {
        var a = StrictJson.Read<FileArgs>(args);
        var verb = operation[3..];
        var home = await HomeOfAsync(c, endpoint, ctx, ct).ConfigureAwait(false);
        var files = FsPolicy.ExpandFiles(c.Files, home);
        var path = FsPolicy.Expand(a.Path!, home);
        var to = a.To is null ? null : FsPolicy.Expand(a.To, home);

        // The settings are applied again now that "~" means something. The earlier verdict, from the spelling alone, can only have been the stricter or an equal one.
        var grant = FsPolicy.Resolve(files, verb, path, c.AllowEverything);
        if (FsPolicy.Rank(grant.Mode) == 0 || (!c.AllowEverything && FsPolicy.Rank(grant.Mode) < FsPolicy.Rank(call.Mode))) throw Refused();
        if (to is not null)
        {
            var other = FsPolicy.Resolve(files, verb, to, c.AllowEverything);
            if (FsPolicy.Rank(other.Mode) == 0 || other.Source != grant.Source || other.Root != grant.Root) throw Refused();
        }

        // The protected places and the owner's never-touch list, as spelled and as the host really has them.
        var roots = FsPolicy.FloorRoots(verb, home).ToList();
        if (verb != "read") roots.Add(FsPolicy.Expand(c.Helper, home));
        var deny = files?.Deny ?? [];
        var reals = await RealPathsAsync(c, endpoint, ctx, [.. roots, .. deny], ct).ConfigureAwait(false);
        var realFloors = reals.Take(roots.Count).ToList();
        var realDeny = reals.Skip(roots.Count).ToList();
        foreach (var p in to is null ? new[] { path } : [path, to])
        {
            if (FsPolicy.Floor(p, verb, c.Helper, home, realFloors) is not null) throw Refused();
            if (deny.Any(d => FsPolicy.Under(p, d)) || realDeny.Any(d => FsPolicy.Under(p, d))) throw Refused();
        }

        var scope = new[] { grant.Source == "entry" ? "entry" : "general", grant.Source == "entry" ? grant.Root! : "-", path };
        var timeout = call.Timeout;
        switch (operation)
        {
            case "fs_read":
                return a.Action switch
                {
                    "list" => ProjectFsRead("list", a.Path!, await ShellListAsync(c, endpoint, ctx, scope, timeout, ct).ConfigureAwait(false)),
                    "stat" => ProjectFsRead("stat", a.Path!, await ShellStatAsync(c, endpoint, ctx, scope, timeout, ct).ConfigureAwait(false)),
                    _ => ProjectFsRead("read", a.Path!, await ShellReadAsync(c, endpoint, ctx, scope, a.Offset ?? 0, a.Length ?? FsPolicy.MaxContentBytes, timeout, ct).ConfigureAwait(false)),
                };

            case "fs_create" when a.Action == "create_directory":
            {
                await RunFsScriptAsync(FsCreateDirectoryScript, c, endpoint, ctx, [.. scope, a.Mode ?? "0755"], timeout, true, ct).ConfigureAwait(false);
                return ProjectFsChange("create", a.Path!, Json(new FsChangeResult(Created: "directory")));
            }
            case "fs_create":
            {
                var raw = a.Content is null && a.Encoding is null ? Array.Empty<byte>() : ContentBytes(a.Content, a.Encoding, ShellMaxContent);
                var lines = await RunFsScriptAsync(FsCreateFileScript, c, endpoint, ctx, [.. scope, a.Mode ?? "0600", .. Chunks(raw)], timeout, true, ct).ConfigureAwait(false);
                CheckSize(lines, raw.Length);
                return ProjectFsChange("create", a.Path!, Json(new FsChangeResult(Created: "file", Size: raw.Length)));
            }
            case "fs_write":
            {
                var raw = ContentBytes(a.Content, a.Encoding, ShellMaxContent);
                var lines = await RunFsScriptAsync(FsWriteScript, c, endpoint, ctx, [.. scope, "-", .. Chunks(raw)], timeout, true, ct).ConfigureAwait(false);
                CheckSize(lines, raw.Length);
                return ProjectFsChange("write", a.Path!, Json(new FsChangeResult(Written: raw.Length)));
            }
            case "fs_modify":
                return await ShellModifyAsync(a, c, endpoint, ctx, scope, to, timeout, ct).ConfigureAwait(false);

            case "fs_delete":
            {
                var lines = await RunFsScriptAsync(FsDeleteScript, c, endpoint, ctx, scope, timeout, true, ct).ConfigureAwait(false);
                if (lines.Count != 1 || lines[0] is not ("file" or "directory")) throw new ToolException(ErrorCodes.OutcomeUnknown);
                return ProjectFsChange("delete", a.Path!, Json(new FsChangeResult(Deleted: lines[0])));
            }
            default:
                throw new ToolException(ErrorCodes.CapabilityUnavailable);
        }
    }

    private static JsonElement Json(object value) => JsonSerializer.SerializeToElement(value, HelperOptions);

    /// <summary>The content as base64 words of at most 2048 characters each, so that no word of the command line is long.</summary>
    private static IEnumerable<string> Chunks(byte[] raw)
    {
        var b64 = Convert.ToBase64String(raw);
        for (var i = 0; i < b64.Length; i += ChunkChars) yield return b64.Substring(i, Math.Min(ChunkChars, b64.Length - i));
    }

    /// <summary>The size the host says the file has after the change has to be the size of what was sent; anything else is reported as unknown, never as done.</summary>
    private static void CheckSize(IReadOnlyList<string> lines, long expected)
    {
        if (lines.Count != 1 || !long.TryParse(lines[0], NumberStyles.None, CultureInfo.InvariantCulture, out var size) || size != expected) throw new ToolException(ErrorCodes.OutcomeUnknown);
    }

    /// <summary>
    /// Runs one script and returns the lines after "OK". "ERR code" becomes the same closed error the helper's answer would have become. Anything else is "not
    /// understood": for a change that means it is not known whether it happened.
    /// </summary>
    private async Task<IReadOnlyList<string>> RunFsScriptAsync(string script, Config c, SshEndpoint endpoint, ConnectorContext ctx, IEnumerable<string> parameters, TimeSpan timeout, bool mutation, CancellationToken ct)
    {
        var argv = new List<string> { "/bin/sh", "-c", script, "fs" };
        argv.AddRange(parameters);
        var o = await RunShellArgvAsync(c, endpoint, ctx, new ArgvPlan(argv, false, ""), timeout, mutation, ct).ConfigureAwait(false);
        var lines = o.Stdout.Split('\n').ToList();
        if (lines.Count > 0 && lines[^1].Length == 0) lines.RemoveAt(lines.Count - 1);
        if (lines.Count == 0) throw new ToolException(mutation ? ErrorCodes.OutcomeUnknown : ErrorCodes.ResponseRejected);
        if (lines[0].StartsWith("ERR ", StringComparison.Ordinal)) throw FsPolicy.Map(lines[0][4..].Trim(), mutation);
        if (lines[0] != "OK" || o.Status != 0) throw new ToolException(mutation ? ErrorCodes.OutcomeUnknown : ErrorCodes.ResponseRejected);
        lines.RemoveAt(0);
        return lines;
    }

    // ---------------------------------------------------------------- reading

    private static readonly Regex ModeText = new(@"\A[0-7]{3,4}\z", RegexOptions.CultureInvariant);
    private static readonly Regex IdText = new(@"\A[0-9]{1,20}:[0-9]{1,20}\z", RegexOptions.CultureInvariant);

    /// <summary>One line of the find output: kind letter, size, mode, modification time and name, separated by tabs. A line that is not that is left out.</summary>
    private static FsRow? ParseEntry(string line)
    {
        var f = line.Split('\t', 5);
        if (f.Length != 5 || f[0].Length != 1 || f[4].Length == 0) return null;
        var type = f[0] switch { "f" => "file", "d" => "directory", "l" => "symlink", _ => "other" };
        long? size = type == "file" && long.TryParse(f[1], NumberStyles.None, CultureInfo.InvariantCulture, out var s) ? s : null;
        var mode = ModeText.IsMatch(f[2]) ? f[2].PadLeft(4, '0') : null;
        var seconds = f[3].Split('.')[0];
        long? mtime = long.TryParse(seconds, NumberStyles.None, CultureInfo.InvariantCulture, out var t) ? t : null;
        return new FsRow(f[4], type, size, mode, mtime);
    }

    private async Task<JsonElement> ShellListAsync(Config c, SshEndpoint endpoint, ConnectorContext ctx, string[] scope, TimeSpan timeout, CancellationToken ct)
    {
        var lines = await RunFsScriptAsync(FsReadScript, c, endpoint, ctx, [.. scope, "list"], timeout, false, ct).ConfigureAwait(false);
        var rows = lines.Select(ParseEntry).Where(r => r is not null).Select(r => r!).OrderBy(r => r.Name, StringComparer.Ordinal).ToList();
        // The script asks for one more than the limit, which is how a cut-off listing is told from a complete one.
        var cut = lines.Count > 500;
        return Json(new FsListResult(rows.Take(500).ToList(), cut));
    }

    private async Task<JsonElement> ShellStatAsync(Config c, SshEndpoint endpoint, ConnectorContext ctx, string[] scope, TimeSpan timeout, CancellationToken ct)
    {
        var lines = await RunFsScriptAsync(FsReadScript, c, endpoint, ctx, [.. scope, "stat"], timeout, false, ct).ConfigureAwait(false);
        var row = lines.Count == 1 ? ParseEntry(lines[0]) : null;
        return row is null ? throw new ToolException(ErrorCodes.ResponseRejected) : Json(new FsStatResult(row, null));
    }

    /// <summary>A piece of a file as the helper would have returned it: text when it is whole UTF-8 without a NUL, otherwise base64.</summary>
    private async Task<JsonElement> ShellReadAsync(Config c, SshEndpoint endpoint, ConnectorContext ctx, string[] scope, int offset, int length, TimeSpan timeout, CancellationToken ct)
    {
        var (size, bytes) = await ShellReadBytesAsync(c, endpoint, ctx, scope, offset, length, timeout, ct).ConfigureAwait(false);
        string text, encoding;
        try
        {
            text = new UTF8Encoding(false, true).GetString(bytes);
            if (text.Contains('\0', StringComparison.Ordinal)) throw new DecoderFallbackException();
            encoding = "utf8";
        }
        catch (DecoderFallbackException)
        {
            text = Convert.ToBase64String(bytes);
            encoding = "base64";
        }
        return Json(new FsReadResult(size, offset, bytes.Length, offset + bytes.Length >= size, encoding, text));
    }

    /// <summary>
    /// Reads at most <paramref name="length"/> bytes from <paramref name="offset"/>. The file's device and inode are looked at before and after, and a different
    /// file at the end is refused. The host is asked for no more than the output limit allows once it is in base64.
    /// </summary>
    private async Task<(long Size, byte[] Bytes)> ShellReadBytesAsync(Config c, SshEndpoint endpoint, ConnectorContext ctx, string[] scope, int offset, int length, TimeSpan timeout, CancellationToken ct)
    {
        var fit = Math.Max(1, (c.MaxOutputBytes - 4096) / 4 * 3);
        var ask = Math.Min(length, fit);
        var lines = await RunFsScriptAsync(FsReadScript, c, endpoint, ctx, [.. scope, "read", offset.ToString(CultureInfo.InvariantCulture), ask.ToString(CultureInfo.InvariantCulture)], timeout, false, ct).ConfigureAwait(false);
        if (lines.Count != 3) throw new ToolException(ErrorCodes.ResponseRejected);
        var head = lines[0].Split(' ');
        if (head.Length != 2 || !IdText.IsMatch(head[0]) || !long.TryParse(head[1], NumberStyles.None, CultureInfo.InvariantCulture, out var size)) throw new ToolException(ErrorCodes.ResponseRejected);
        byte[] bytes;
        try { bytes = Convert.FromBase64String(lines[1]); }
        catch (FormatException) { throw new ToolException(ErrorCodes.ResponseRejected); }
        if (bytes.Length > ask) throw new ToolException(ErrorCodes.ResponseRejected);
        // Not the same file as at the start: something on the way was swapped while it was read.
        if (lines[2] != head[0]) throw FsPolicy.Map("is_link", false);
        // Nothing came out of a file that has something at that place: the read did not work.
        if (bytes.Length == 0 && size > offset) throw FsPolicy.Map("io_error", false);
        return (size, bytes);
    }

    // ---------------------------------------------------------------- changing: append, replace text, rename, chmod

    private async Task<object> ShellModifyAsync(FileArgs a, Config c, SshEndpoint endpoint, ConnectorContext ctx, string[] scope, string? to, TimeSpan timeout, CancellationToken ct)
    {
        var path = a.Path!;
        switch (a.Action)
        {
            case "append":
            {
                var raw = ContentBytes(a.Content, a.Encoding, ShellMaxContent);
                var lines = await RunFsScriptAsync(FsAppendScript, c, endpoint, ctx, [.. scope, "-", .. Chunks(raw)], timeout, true, ct).ConfigureAwait(false);
                // The file cannot be smaller than what was added to it.
                if (lines.Count != 1 || !long.TryParse(lines[0], NumberStyles.None, CultureInfo.InvariantCulture, out var now) || now < raw.Length) throw new ToolException(ErrorCodes.OutcomeUnknown);
                return ProjectFsChange("append", path, Json(new FsChangeResult(Appended: raw.Length)));
            }
            case "rename":
            {
                await RunFsScriptAsync(FsRenameScript, c, endpoint, ctx, [.. scope, to!], timeout, true, ct).ConfigureAwait(false);
                return ProjectFsChange("rename", path, Json(new FsChangeResult(Renamed: true)));
            }
            case "chmod":
            {
                var lines = await RunFsScriptAsync(FsChmodScript, c, endpoint, ctx, [.. scope, a.Mode!], timeout, true, ct).ConfigureAwait(false);
                var wanted = Convert.ToString(Convert.ToInt32(a.Mode, 8), 8).PadLeft(4, '0');
                if (lines.Count != 1 || !ModeText.IsMatch(lines[0]) || lines[0].PadLeft(4, '0') != wanted) throw new ToolException(ErrorCodes.OutcomeUnknown);
                return ProjectFsChange("chmod", path, Json(new FsChangeResult(Mode: wanted)));
            }
            case "replace_text":
            {
                // Read the file, change it here, and put it back only if it is still exactly what was read. The file has to fit in one command line, like any content.
                var (size, original) = await ShellReadBytesAsync(c, endpoint, ctx, scope, 0, ShellMaxContent + 1, timeout, ct).ConfigureAwait(false);
                if (size > ShellMaxContent || original.Length > ShellMaxContent) throw FsPolicy.Map("too_large", false);
                string text;
                try { text = new UTF8Encoding(false, true).GetString(original); }
                catch (DecoderFallbackException) { throw FsPolicy.Map("not_text", false); }
                var found = 0;
                for (var i = text.IndexOf(a.Old!, StringComparison.Ordinal); i >= 0; i = text.IndexOf(a.Old!, i + a.Old!.Length, StringComparison.Ordinal)) found++;
                if (found != a.ExpectedCount) throw FsPolicy.Map("count_mismatch", false);
                var raw = Encoding.UTF8.GetBytes(text.Replace(a.Old!, a.New!, StringComparison.Ordinal));
                if (raw.Length > ShellMaxContent) throw FsPolicy.Map("too_large", false);
                var guard = Convert.ToHexStringLower(SHA256.HashData(original));
                var lines = await RunFsScriptAsync(FsWriteScript, c, endpoint, ctx, [.. scope, guard, .. Chunks(raw)], timeout, true, ct).ConfigureAwait(false);
                CheckSize(lines, raw.Length);
                return ProjectFsChange("replace_text", path, Json(new FsChangeResult(Replaced: found, Size: raw.Length)));
            }
            default:
                throw ToolException.Invalid("action");
        }
    }
}
