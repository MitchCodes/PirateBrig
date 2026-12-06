using System.Globalization;
using System.Net;
using PirateBrig.Core;

namespace PirateBrig.Broker.Connections;

/// <summary>
/// System resources without the helper: two fixed read-only commands, whose output is read here. Nothing the host prints is passed on as it arrived; the
/// numbers and short names that were found are the answer, and every part that cannot be read is left out.
/// </summary>
public sealed partial class SshConnector
{
    private static readonly string[] ProcFiles = ["/proc/stat", "/proc/meminfo", "/proc/loadavg", "/proc/uptime", "/proc/net/dev", "/proc/sys/kernel/osrelease"];
    private static readonly HashSet<string> RealFilesystems = new(StringComparer.Ordinal) { "ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "vfat", "exfat", "ntfs", "ntfs3" };

    private async Task<ResourcesRow> ReadResourcesThroughShellAsync(Config c, SshEndpoint endpoint, ConnectorContext ctx, TimeSpan timeout, CancellationToken ct)
    {
        var head = new ArgvPlan(["/usr/bin/head", "-v", "-c", "65536", "--", .. ProcFiles], false, "");
        var proc = await RunShellArgvAsync(c, endpoint, ctx, head, timeout, false, ct).ConfigureAwait(false);
        if (proc.Status != 0) throw new ToolException(ErrorCodes.ResponseRejected);
        var parts = SplitHeadOutput(proc.Stdout);
        // Every file has to be there exactly once: an answer that is missing one, or has one twice, is not an answer.
        if (ProcFiles.Any(f => !parts.ContainsKey(f))) throw new ToolException(ErrorCodes.ResponseRejected);

        var disks = new List<DiskRow>();
        // A host whose df does not know these options simply has no disk figures; the rest of the answer stands.
        try
        {
            var df = await RunShellArgvAsync(c, endpoint, ctx, new ArgvPlan(["/usr/bin/df", "-P", "-k", "-T"], false, ""), timeout, false, ct).ConfigureAwait(false);
            if (df.Status == 0) disks = ParseDf(df.Stdout);
        }
        catch (ToolException e) when (e.Code is ErrorCodes.PreconditionFailed or ErrorCodes.ResponseRejected) { }

        var mem = ParseMemory(parts["/proc/meminfo"]);
        long? Pick(string key) => mem.TryGetValue(key, out var v) ? v : null;
        var total = Pick("MemTotal"); var available = Pick("MemAvailable");
        var swapTotal = Pick("SwapTotal"); var swapFree = Pick("SwapFree");
        return new ResourcesRow(
            // A percentage of processor time needs two readings a moment apart. A login-shell answer is one reading, so it says nothing rather than something wrong.
            CpuPercent: null,
            CpuCount: CountCpus(parts["/proc/stat"]),
            LoadAverage: ParseLoad(parts["/proc/loadavg"]),
            MemoryTotalBytes: total, MemoryAvailableBytes: available, MemoryUsedBytes: total is not null && available is not null ? total - available : null,
            SwapTotalBytes: swapTotal, SwapUsedBytes: swapTotal is not null && swapFree is not null ? swapTotal - swapFree : null,
            Disks: disks, Network: ParseNetwork(parts["/proc/net/dev"]),
            UptimeSeconds: ParseUptime(parts["/proc/uptime"]), Kernel: parts["/proc/sys/kernel/osrelease"].Split('\n')[0].Trim(),
            SampledAt: ctx.Clock.GetUtcNow().ToUnixTimeSeconds());
    }

    /// <summary>The output of <c>head -v</c> over several files: a header line "==> NAME <==" before each. A name that appears twice makes the whole answer unusable.</summary>
    internal static Dictionary<string, string> SplitHeadOutput(string text)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        string? name = null;
        var body = new System.Text.StringBuilder();
        void Close() { if (name is not null) { if (!result.TryAdd(name, body.ToString())) throw new ToolException(ErrorCodes.ResponseRejected); } body.Clear(); }
        foreach (var line in text.Split('\n'))
        {
            if (line.StartsWith("==> ", StringComparison.Ordinal) && line.EndsWith(" <==", StringComparison.Ordinal) && ProcFiles.Contains(line[4..^4], StringComparer.Ordinal))
            {
                Close();
                name = line[4..^4];
                continue;
            }
            if (name is not null) body.Append(line).Append('\n');
        }
        Close();
        return result;
    }

    private static Dictionary<string, long> ParseMemory(string text)
    {
        var map = new Dictionary<string, long>(StringComparer.Ordinal);
        foreach (var line in text.Split('\n'))
        {
            var colon = line.IndexOf(':', StringComparison.Ordinal);
            if (colon < 1) continue;
            var key = line[..colon];
            if (key is not ("MemTotal" or "MemAvailable" or "SwapTotal" or "SwapFree")) continue;
            var fields = line[(colon + 1)..].Split(' ', StringSplitOptions.RemoveEmptyEntries);
            // The figures are in kibibytes; a figure that is not a plain number, or that is too large to count, is not used.
            if (fields.Length >= 1 && long.TryParse(fields[0], NumberStyles.None, CultureInfo.InvariantCulture, out var kib) && kib <= long.MaxValue / 1024) map[key] = kib * 1024;
        }
        return map;
    }

    private static int? CountCpus(string text)
    {
        var n = 0;
        foreach (var line in text.Split('\n'))
        {
            var word = line.Split(' ', 2)[0];
            if (word.Length > 3 && word.StartsWith("cpu", StringComparison.Ordinal) && word[3..].All(char.IsAsciiDigit)) n++;
        }
        return n > 0 ? n : null;
    }

    private static IReadOnlyList<double>? ParseLoad(string text)
    {
        var fields = text.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (fields.Length < 3) return null;
        var load = new double[3];
        for (var i = 0; i < 3; i++)
            if (!double.TryParse(fields[i], NumberStyles.Float, CultureInfo.InvariantCulture, out load[i]) || !double.IsFinite(load[i])) return null;
        return load;
    }

    private static long? ParseUptime(string text)
    {
        var first = text.Split([' ', '\n'], StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
        return first is not null && double.TryParse(first, NumberStyles.Float, CultureInfo.InvariantCulture, out var s) && double.IsFinite(s) && s is >= 0 and < 1e12 ? (long)s : null;
    }

    private static List<NetRow> ParseNetwork(string text)
    {
        var rows = new List<NetRow>();
        foreach (var line in text.Split('\n'))
        {
            var colon = line.IndexOf(':', StringComparison.Ordinal);
            if (colon < 1) continue;
            var name = line[..colon].Trim();
            // The two heading lines have a bar in them rather than a name followed by figures.
            if (name.Length == 0 || name == "lo" || name.Contains('|', StringComparison.Ordinal) || rows.Count >= 16) continue;
            var cols = line[(colon + 1)..].Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (cols.Length < 9) continue;
            if (long.TryParse(cols[0], NumberStyles.None, CultureInfo.InvariantCulture, out var rx) && long.TryParse(cols[8], NumberStyles.None, CultureInfo.InvariantCulture, out var tx))
                rows.Add(new NetRow(name, rx, tx));
        }
        return rows;
    }

    /// <summary>The lines of <c>df -P -k -T</c>: name, type, size, used, free, percent, then the mount point, which may hold spaces. Only real file systems, each mount once.</summary>
    private static List<DiskRow> ParseDf(string text)
    {
        var rows = new List<DiskRow>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var line in text.Split('\n').Skip(1))
        {
            var f = line.Split(' ', 7, StringSplitOptions.RemoveEmptyEntries);
            if (f.Length < 7 || !RealFilesystems.Contains(f[1]) || rows.Count >= 32) continue;
            if (!long.TryParse(f[2], NumberStyles.None, CultureInfo.InvariantCulture, out var size) || !long.TryParse(f[3], NumberStyles.None, CultureInfo.InvariantCulture, out var used)) continue;
            var mount = f[6].Trim();
            if (size <= 0 || size > long.MaxValue / 1024 || used > long.MaxValue / 1024 || !seen.Add(mount)) continue;
            rows.Add(new DiskRow(mount, used * 1024, size * 1024));
        }
        return rows;
    }
}
