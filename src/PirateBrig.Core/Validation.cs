using System.Globalization;
using System.Text.RegularExpressions;

namespace PirateBrig.Core;

/// <summary>Field-level checks. Every failure names only the request field, never the offending value.</summary>
public static partial class Check
{
    [GeneratedRegex("^[a-z0-9][a-z0-9_.-]{0,127}\\z")]
    private static partial Regex IdPattern();

    [GeneratedRegex("^[a-z0-9][a-z0-9_.-]{0,63}\\z")]
    private static partial Regex TagPattern();

    [GeneratedRegex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\z")]
    private static partial Regex UuidPattern();

    public static bool IsId(string? value) => value is not null && IdPattern().IsMatch(value);

    public static string Id(string? value, string field) =>
        value is not null && IdPattern().IsMatch(value) ? value : throw ToolException.Invalid(field);

    public static string? OptionalId(string? value, string field) => value is null ? null : Id(value, field);

    public static string Tag(string? value, string field) =>
        value is not null && TagPattern().IsMatch(value) ? value : throw ToolException.Invalid(field);

    public static string Uuid(string? value, string field) =>
        value is not null && UuidPattern().IsMatch(value) ? value : throw ToolException.Invalid(field);

    public static string OneOf(string? value, string field, IReadOnlyCollection<string> allowed) =>
        value is not null && allowed.Contains(value) ? value : throw ToolException.Invalid(field);

    public static string? OptionalOneOf(string? value, string field, IReadOnlyCollection<string> allowed) =>
        value is null ? null : OneOf(value, field, allowed);

    public static int Range(int? value, string field, int min, int max, int defaultValue)
    {
        var v = value ?? defaultValue;
        return v >= min && v <= max ? v : throw ToolException.Invalid(field);
    }

    public static string Text(string? value, string field, int max)
    {
        if (value is null || value.Length == 0 || value.Length > max) throw ToolException.Invalid(field);
        foreach (var c in value)
            if (char.IsControl(c)) throw ToolException.Invalid(field);
        return value;
    }

    /// <summary>RFC 3339 UTC timestamps only ("Z" or "+00:00").</summary>
    public static DateTimeOffset Timestamp(string? value, string field)
    {
        if (value is null || value.Length is < 20 or > 35) throw ToolException.Invalid(field);
        if (!DateTimeOffset.TryParseExact(value,
                ["yyyy-MM-dd'T'HH:mm:ssK", "yyyy-MM-dd'T'HH:mm:ss.FFFFFFFK"],
                CultureInfo.InvariantCulture, DateTimeStyles.None, out var ts) || ts.Offset != TimeSpan.Zero)
            throw ToolException.Invalid(field);
        return ts;
    }

    public static (DateTimeOffset Since, DateTimeOffset Until) TimeRange(string? since, string? until, DateTimeOffset now, TimeSpan maxSpan)
    {
        var s = Timestamp(since, "since");
        var u = until is null ? now : Timestamp(until, "until");
        if (u < s) throw ToolException.Invalid("until");
        if (u - s > maxSpan) throw ToolException.Invalid("since");
        return (s, u);
    }

    public static IReadOnlyList<string> DistinctSet(IReadOnlyList<string>? values, string field, IReadOnlyCollection<string> allowed, int min, int max, IReadOnlyList<string>? defaults = null)
    {
        if (values is null)
            return defaults ?? throw ToolException.Invalid(field);
        if (values.Count < min || values.Count > max) throw ToolException.Invalid(field);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var v in values)
            if (v is null || !allowed.Contains(v) || !seen.Add(v)) throw ToolException.Invalid(field);
        return values;
    }
}
