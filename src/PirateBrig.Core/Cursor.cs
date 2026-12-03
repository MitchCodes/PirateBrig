using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace PirateBrig.Core;

/// <summary>
/// Authenticated, expiring pagination cursors bound to principal, tool, effective filters and a snapshot marker.
/// The key lives only in broker memory, so cursors do not survive a broker restart.
/// </summary>
public sealed class CursorCodec(byte[] key, TimeProvider clock)
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(15);

    private sealed record Payload(string P, string T, string F, long O, long S, long X);

    public string Encode(string principalId, string tool, string filterDigest, long offset, long snapshot)
    {
        var payload = new Payload(principalId, tool, filterDigest, offset, snapshot, clock.GetUtcNow().Add(Lifetime).ToUnixTimeSeconds());
        var body = JsonSerializer.SerializeToUtf8Bytes(payload);
        var mac = HMACSHA256.HashData(key, body);
        return Base64Url.EncodeToString(body) + "." + Base64Url.EncodeToString(mac);
    }

    public (long Offset, long Snapshot) Decode(string? cursor, string principalId, string tool, string filterDigest)
    {
        try
        {
            if (cursor is null || cursor.Length > 2048) throw new ToolException(ErrorCodes.InvalidCursor);
            var dot = cursor.IndexOf('.');
            if (dot <= 0) throw new ToolException(ErrorCodes.InvalidCursor);
            var body = Base64Url.DecodeFromChars(cursor.AsSpan(0, dot));
            var mac = Base64Url.DecodeFromChars(cursor.AsSpan(dot + 1));
            if (!CryptographicOperations.FixedTimeEquals(mac, HMACSHA256.HashData(key, body)))
                throw new ToolException(ErrorCodes.InvalidCursor);
            var p = JsonSerializer.Deserialize<Payload>(body) ?? throw new ToolException(ErrorCodes.InvalidCursor);
            if (p.P != principalId || p.T != tool || p.F != filterDigest || p.O < 0 ||
                clock.GetUtcNow().ToUnixTimeSeconds() > p.X)
                throw new ToolException(ErrorCodes.InvalidCursor);
            return (p.O, p.S);
        }
        catch (Exception e) when (e is FormatException or JsonException or ArgumentException)
        {
            throw new ToolException(ErrorCodes.InvalidCursor);
        }
    }

    public static string FilterDigest(params object?[] parts)
    {
        var text = string.Join("\u001f", parts.Select(p => p switch
        {
            null => "\u0000",
            IEnumerable<string> list => string.Join(",", list),
            _ => Convert.ToString(p, System.Globalization.CultureInfo.InvariantCulture),
        }));
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)))[..16];
    }
}
