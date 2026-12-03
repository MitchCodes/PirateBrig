using System.Text.Json;
using PirateBrig.Broker.Persistence;
using PirateBrig.Core;

namespace PirateBrig.Broker.Maintenance;

/// <param name="Days">Lower-case three-letter day names in the window's own time zone.</param>
/// <param name="StartMinute">Minutes after local midnight, inclusive.</param>
/// <param name="EndMinute">Minutes after local midnight, exclusive. Windows do not cross midnight.</param>
public sealed record MaintenanceWindow(string Id, string ResourceSelector, string TimeZone, IReadOnlyList<string> Days, int StartMinute, int EndMinute, bool Enabled);

/// <summary>
/// There is no implicit always-open window: a resource with no registered window accepts no writes.
/// Daylight-saving transitions resolve conservatively. A local time that is ambiguous or does not exist never
/// counts as inside a window, and a window's closing instant uses the earliest matching moment, so a clock change
/// can shorten a window but can never extend one.
/// </summary>
public sealed class MaintenanceWindows(Database database)
{
    private static readonly string[] DayNames = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

    public static string? Validate(MaintenanceWindow w)
    {
        if (!Check.IsId(w.Id)) return "id";
        if (w.ResourceSelector != "*" && !(w.ResourceSelector.StartsWith("id:", StringComparison.Ordinal) && Check.IsId(w.ResourceSelector[3..])) &&
            !(w.ResourceSelector.StartsWith("tag:", StringComparison.Ordinal) && Check.IsId(w.ResourceSelector[4..]))) return "resourceSelector";
        if (w.TimeZone is not { Length: > 0 and <= 64 } || !TimeZoneInfo.TryFindSystemTimeZoneById(w.TimeZone, out _)) return "timezone";
        if (w.Days.Count is 0 or > 7 || w.Days.Distinct().Count() != w.Days.Count || w.Days.Any(d => !DayNames.Contains(d))) return "days";
        if (w.StartMinute is < 0 or >= 1440 || w.EndMinute is <= 0 or > 1440 || w.EndMinute <= w.StartMinute) return "range";
        return null;
    }

    public void Add(MaintenanceWindow w) => database.Write(db =>
        db.Exec("INSERT INTO maintenance_windows(id, resource_selector, timezone, days_json, start_minute, end_minute, enabled) VALUES ($i,$r,$t,$d,$s,$e,$en)",
            ("$i", w.Id), ("$r", w.ResourceSelector), ("$t", w.TimeZone), ("$d", JsonSerializer.Serialize(w.Days)), ("$s", w.StartMinute), ("$e", w.EndMinute), ("$en", w.Enabled ? 1 : 0)));

    public bool Remove(string id) => database.Write(db => db.Exec("DELETE FROM maintenance_windows WHERE id=$i", ("$i", id)) > 0);

    public IReadOnlyList<MaintenanceWindow> List() =>
        database.Read(db => db.Query("SELECT id, resource_selector, timezone, days_json, start_minute, end_minute, enabled FROM maintenance_windows ORDER BY id",
            r => new MaintenanceWindow(r.GetString(0), r.GetString(1), r.GetString(2), JsonSerializer.Deserialize<List<string>>(r.GetString(3)) ?? [], r.GetInt32(4), r.GetInt32(5), r.GetInt64(6) != 0)));

    private static bool Matches(MaintenanceWindow w, Resource resource) =>
        w.ResourceSelector == "*" ||
        (w.ResourceSelector.StartsWith("id:", StringComparison.Ordinal) && w.ResourceSelector.AsSpan(3).SequenceEqual(resource.Id)) ||
        (w.ResourceSelector.StartsWith("tag:", StringComparison.Ordinal) && resource.Tags.Contains(w.ResourceSelector[4..]));

    /// <summary>The currently open window that closes latest, with its closing instant in UTC. Null when none is open.</summary>
    public (MaintenanceWindow Window, DateTimeOffset ClosesAt)? OpenFor(Resource resource, DateTimeOffset utcNow)
    {
        (MaintenanceWindow, DateTimeOffset)? best = null;
        foreach (var w in List())
        {
            if (!w.Enabled || !Matches(w, resource)) continue;
            if (ClosesAt(w, utcNow) is { } closes && (best is null || closes > best.Value.Item2)) best = (w, closes);
        }
        return best;
    }

    public (MaintenanceWindow Window, DateTimeOffset ClosesAt)? OpenById(string windowId, Resource resource, DateTimeOffset utcNow)
    {
        var w = List().FirstOrDefault(x => x.Id == windowId);
        if (w is null || !w.Enabled || !Matches(w, resource)) return null;
        return ClosesAt(w, utcNow) is { } closes ? (w, closes) : null;
    }

    /// <summary>Returns the UTC instant the window closes if it is open at <paramref name="utcNow"/>, otherwise null.</summary>
    public static DateTimeOffset? ClosesAt(MaintenanceWindow w, DateTimeOffset utcNow)
    {
        if (!TimeZoneInfo.TryFindSystemTimeZoneById(w.TimeZone, out var tz)) return null;
        var local = TimeZoneInfo.ConvertTime(utcNow, tz);
        var wall = DateTime.SpecifyKind(local.DateTime, DateTimeKind.Unspecified);

        // During the repeated hour of a fall-back the wall clock cannot say which pass this is. Treat it as closed.
        if (tz.IsAmbiguousTime(wall) || tz.IsInvalidTime(wall)) return null;
        if (!w.Days.Contains(DayNames[(int)wall.DayOfWeek])) return null;
        var minute = wall.Hour * 60 + wall.Minute;
        if (minute < w.StartMinute || minute >= w.EndMinute) return null;

        var endWall = wall.Date.AddMinutes(w.EndMinute);
        if (tz.IsInvalidTime(endWall)) return null;
        DateTimeOffset closes;
        if (tz.IsAmbiguousTime(endWall))
        {
            // Two instants share this wall time; the earlier one is the larger UTC offset.
            var offset = tz.GetAmbiguousTimeOffsets(endWall).Max();
            closes = new DateTimeOffset(endWall, offset).ToUniversalTime();
        }
        else closes = new DateTimeOffset(endWall, tz.GetUtcOffset(endWall)).ToUniversalTime();

        // A transition inside the window can make the computed end earlier than "now"; that is simply closed.
        return closes > utcNow ? closes : null;
    }
}

/// <summary>
/// Detects a clock that moved backwards. Approvals and writes are refused while time is uncertain, because every
/// expiry and window decision depends on it.
/// </summary>
public sealed class ClockGuard(Database database, TimeProvider clock)
{
    public static readonly TimeSpan Tolerance = TimeSpan.FromMinutes(2);

    /// <summary>True when the current time is not behind the highest time this broker has durably seen.</summary>
    public bool IsTrustworthy()
    {
        var now = clock.GetUtcNow();
        var high = database.Read(db => db.Scalar<string>("SELECT value FROM meta WHERE key='clock_high_water'"));
        if (high is not null && DateTimeOffset.Parse(high, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.RoundtripKind) - now > Tolerance)
            return false;
        return true;
    }

    public void Advance() => database.Write(db =>
    {
        var now = clock.GetUtcNow();
        var high = db.Scalar<string>("SELECT value FROM meta WHERE key='clock_high_water'");
        if (high is null || DateTimeOffset.Parse(high, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.RoundtripKind) < now)
            db.Exec("INSERT INTO meta(key,value) VALUES ('clock_high_water',$v) ON CONFLICT(key) DO UPDATE SET value=$v", ("$v", now.Iso()));
    });

    /// <summary>Administrative acknowledgement after the host clock has been corrected.</summary>
    public void Reset() => database.Write(db => db.Exec("DELETE FROM meta WHERE key='clock_high_water'"));
}
