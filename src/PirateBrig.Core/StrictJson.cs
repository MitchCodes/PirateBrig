using System.Text.Json;
using System.Text.Json.Serialization;

namespace PirateBrig.Core;

/// <summary>JSON handling for untrusted input: closed objects, no duplicate keys, no numeric strings, bounded depth and sizes.</summary>
public static class StrictJson
{
    public const int MaxDepth = 12;

    /// <summary>For reading untrusted requests into DTOs.</summary>
    public static readonly JsonSerializerOptions Input = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        AllowDuplicateProperties = false,
        NumberHandling = JsonNumberHandling.Strict,
        MaxDepth = MaxDepth,
        RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true,
        AllowTrailingCommas = false,
        ReadCommentHandling = JsonCommentHandling.Disallow,
    };

    /// <summary>For writing broker-produced DTOs.</summary>
    public static readonly JsonSerializerOptions Output = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        MaxDepth = 32,
    };

    private static readonly JsonDocumentOptions DocOptions = new()
    {
        MaxDepth = MaxDepth,
        AllowTrailingCommas = false,
        CommentHandling = JsonCommentHandling.Disallow,
        AllowDuplicateProperties = false,
    };

    public static JsonDocument ParseDocument(ReadOnlyMemory<byte> utf8) => JsonDocument.Parse(utf8, DocOptions);

    public static T Read<T>(JsonElement element, string fieldForErrors = "arguments")
    {
        try
        {
            var value = element.Deserialize<T>(Input);
            return value is null ? throw ToolException.Invalid(fieldForErrors) : value;
        }
        catch (JsonException)
        {
            throw ToolException.Invalid(fieldForErrors);
        }
        catch (NotSupportedException)
        {
            throw ToolException.Invalid(fieldForErrors);
        }
    }

    public static JsonElement Write<T>(T value) => JsonSerializer.SerializeToElement(value, Output);

    /// <summary>
    /// Structural limits applied before any typed binding: depth, property and array counts, string length, and control characters.
    /// Per-field limits are tighter and applied by each request's validator.
    /// </summary>
    /// <param name="allowTextControls">Permit newline, carriage return and tab inside string values (connector content such as file text, SQL or a message body). NUL and every other control character stay refused, and property names never get this.</param>
    public static void Guard(JsonElement element, int maxString = 2048, int maxArray = 100, int maxProperties = 32, int maxNodes = 2000, bool allowTextControls = false)
    {
        var nodes = 0;
        Walk(element, 0);

        void Walk(JsonElement e, int depth)
        {
            if (++nodes > maxNodes || depth > MaxDepth) throw ToolException.Invalid("arguments");
            switch (e.ValueKind)
            {
                case JsonValueKind.Object:
                    var props = 0;
                    foreach (var p in e.EnumerateObject())
                    {
                        if (++props > maxProperties) throw ToolException.Invalid("arguments");
                        CheckString(p.Name, 64, false);
                        Walk(p.Value, depth + 1);
                    }
                    break;
                case JsonValueKind.Array:
                    if (e.GetArrayLength() > maxArray) throw ToolException.Invalid("arguments");
                    foreach (var item in e.EnumerateArray()) Walk(item, depth + 1);
                    break;
                case JsonValueKind.String:
                    CheckString(e.GetString()!, maxString, allowTextControls);
                    break;
                case JsonValueKind.Number:
                    if (!e.TryGetDouble(out var d) || !double.IsFinite(d)) throw ToolException.Invalid("arguments");
                    break;
            }
        }

        static void CheckString(string s, int max, bool textControls)
        {
            if (s.Length > max) throw ToolException.Invalid("arguments");
            foreach (var c in s)
            {
                if (textControls && c is '\n' or '\r' or '\t') continue;
                if (char.IsControl(c) || (int)c is 0x2028 or 0x2029 or 0xFEFF || char.IsSurrogate(c) && !IsPaired(s))
                    throw ToolException.Invalid("arguments");
            }
        }

        static bool IsPaired(string s)
        {
            for (var i = 0; i < s.Length; i++)
            {
                if (char.IsHighSurrogate(s[i]))
                {
                    if (i + 1 >= s.Length || !char.IsLowSurrogate(s[i + 1])) return false;
                    i++;
                }
                else if (char.IsLowSurrogate(s[i])) return false;
            }
            return true;
        }
    }
}
