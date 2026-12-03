using System.Text;
using System.Text.RegularExpressions;

namespace PirateBrig.Core;

/// <summary>
/// Secondary safeguard behind allowlisted DTOs. Removes known managed secret values (and common encodings of them)
/// and common credential shapes. It cannot prove that arbitrary text holds no unknown secret.
/// </summary>
public sealed partial class Redactor
{
    public const string Marker = "[REDACTED]";
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(250);

    private readonly Lock _gate = new();
    private string[] _known = [];

    [GeneratedRegex(@"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)", RegexOptions.None, 250)]
    private static partial Regex PemBlock();

    [GeneratedRegex(@"(?i)\b(?:proxy-)?authorization\s*[:=]\s*[^\r\n]*", RegexOptions.None, 250)]
    private static partial Regex AuthHeader();

    [GeneratedRegex(@"(?i)\b(?:set-)?cookie\s*[:=]\s*[^\r\n]*", RegexOptions.None, 250)]
    private static partial Regex CookieHeader();

    [GeneratedRegex(@"(?i)\bx-(?:api|auth)-(?:key|token)\s*[:=]\s*[^\r\n]*", RegexOptions.None, 250)]
    private static partial Regex ApiKeyHeader();

    [GeneratedRegex(@"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]{8,}=*", RegexOptions.None, 250)]
    private static partial Regex Bearer();

    [GeneratedRegex(@"(?i)\b(pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret)\b(\s*[""']?\s*[:=]\s*)(""[^""\r\n]*""|'[^'\r\n]*'|[^\s,;&]+)", RegexOptions.None, 250)]
    private static partial Regex KeyValue();

    [GeneratedRegex(@"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}", RegexOptions.None, 250)]
    private static partial Regex Jwt();

    [GeneratedRegex(@"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bxox[abprs]-[A-Za-z0-9-]{10,}\b", RegexOptions.None, 250)]
    private static partial Regex VendorTokens();

    [GeneratedRegex(@"(?<=://)[^/\s:@]+:[^/\s@]+(?=@)", RegexOptions.None, 250)]
    private static partial Regex UrlUserInfo();

    /// <summary>Registers a managed secret so its raw and encoded forms are removed from any later output.</summary>
    public void RegisterSecret(string value)
    {
        if (string.IsNullOrEmpty(value) || value.Length < 6) return;
        var bytes = Encoding.UTF8.GetBytes(value);
        var variants = new HashSet<string>(StringComparer.Ordinal)
        {
            value,
            Convert.ToBase64String(bytes),
            Convert.ToBase64String(bytes).TrimEnd('='),
            Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_'),
            Uri.EscapeDataString(value),
            Convert.ToHexString(bytes),
            Convert.ToHexStringLower(bytes),
            System.Text.Json.JsonEncodedText.Encode(value).ToString(),
        };
        // Multi-line secrets (for example PEM keys) also register each substantial line.
        foreach (var line in value.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            if (line.Length >= 16 && !line.StartsWith("-----", StringComparison.Ordinal)) variants.Add(line);

        lock (_gate)
        {
            _known = _known.Concat(variants).Where(v => v.Length >= 6).Distinct(StringComparer.Ordinal)
                .OrderByDescending(v => v.Length).ToArray();
        }
    }

    public int KnownVariantCount { get { lock (_gate) return _known.Length; } }

    public (string Text, int Count) Redact(string? input)
    {
        if (string.IsNullOrEmpty(input)) return (input ?? "", 0);
        var count = 0;
        var text = input;

        string[] known;
        lock (_gate) known = _known;
        foreach (var k in known)
        {
            var idx = text.IndexOf(k, StringComparison.Ordinal);
            if (idx < 0) continue;
            var n = CountOccurrences(text, k);
            text = text.Replace(k, Marker, StringComparison.Ordinal);
            count += n;
        }

        try
        {
            text = Apply(PemBlock(), text, ref count);
            text = Apply(AuthHeader(), text, ref count);
            text = Apply(CookieHeader(), text, ref count);
            text = Apply(ApiKeyHeader(), text, ref count);
            text = Apply(Bearer(), text, ref count);
            text = Apply(Jwt(), text, ref count);
            text = Apply(VendorTokens(), text, ref count);
            text = Apply(UrlUserInfo(), text, ref count);
            var kv = 0;
            text = KeyValue().Replace(text, m =>
            {
                if (m.Groups[3].Value.Contains(Marker, StringComparison.Ordinal)) return m.Value;
                kv++;
                return m.Groups[1].Value + m.Groups[2].Value + Marker;
            });
            count += kv;
        }
        catch (RegexMatchTimeoutException)
        {
            // Uncertain content is suppressed rather than returned raw.
            return (Marker, count + 1);
        }
        return (text, count);
    }

    private static string Apply(Regex regex, string text, ref int count)
    {
        var n = 0;
        var result = regex.Replace(text, _ => { n++; return Marker; });
        count += n;
        return result;
    }

    private static int CountOccurrences(string text, string value)
    {
        int n = 0, i = 0;
        while ((i = text.IndexOf(value, i, StringComparison.Ordinal)) >= 0) { n++; i += value.Length; }
        return n;
    }
}

public static class TextSanitizer
{
    /// <summary>Removes control and bidirectional-override characters, collapses line breaks to spaces and truncates by UTF-16 length.</summary>
    public static string Clean(string? input, int maxChars)
    {
        if (string.IsNullOrEmpty(input)) return "";
        var sb = new StringBuilder(Math.Min(input.Length, maxChars));
        foreach (var c in input)
        {
            if (sb.Length >= maxChars) break;
            if (c is '\r' or '\n' or '\t') { sb.Append(' '); continue; }
            if (char.IsControl(c) || (int)c is (>= 0x202A and <= 0x202E) or (>= 0x2066 and <= 0x2069) or 0x2028 or 0x2029 or 0xFEFF) continue;
            if (char.IsSurrogate(c)) { sb.Append('?'); continue; }
            sb.Append(c);
        }
        return sb.ToString();
    }

    public static int Utf8Bytes(string s) => Encoding.UTF8.GetByteCount(s);
}
