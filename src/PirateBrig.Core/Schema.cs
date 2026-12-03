using System.Text.Json;
using System.Text.Json.Nodes;

namespace PirateBrig.Core;

/// <summary>
/// Builders for the closed JSON Schemas that connector operations publish. Every object sets
/// additionalProperties:false; the broker still validates again with typed records.
/// </summary>
public static class Schema
{
    public static JsonObject Obj(string[] required, params (string Name, JsonObject Schema)[] props)
    {
        var p = new JsonObject();
        foreach (var (n, s) in props) p[n] = s;
        var o = new JsonObject { ["type"] = "object", ["properties"] = p, ["additionalProperties"] = false };
        if (required.Length > 0) o["required"] = new JsonArray(required.Select(r => (JsonNode)r).ToArray());
        return o;
    }

    public static JsonObject Str(int max, string? description = null, int min = 1) => Describe(new() { ["type"] = "string", ["minLength"] = min, ["maxLength"] = max }, description);
    public static JsonObject Id(string? description = null) => Describe(new() { ["type"] = "string", ["pattern"] = "^[a-z0-9][a-z0-9_.-]{0,127}$" }, description);
    public static JsonObject Int(int min, int max, string? description = null) => Describe(new() { ["type"] = "integer", ["minimum"] = min, ["maximum"] = max }, description);
    public static JsonObject Bool(string? description = null) => Describe(new() { ["type"] = "boolean" }, description);
    public static JsonObject Enum(IEnumerable<string> values, string? description = null) =>
        Describe(new() { ["type"] = "string", ["enum"] = new JsonArray(values.Select(v => (JsonNode)v).ToArray()) }, description);

    public static JsonObject Arr(JsonObject items, int max, int min = 0, bool unique = false, string? description = null)
    {
        var a = new JsonObject { ["type"] = "array", ["items"] = items, ["maxItems"] = max };
        if (min > 0) a["minItems"] = min;
        if (unique) a["uniqueItems"] = true;
        return Describe(a, description);
    }

    /// <summary>A free-form JSON object, for documents and filters whose shape the connector validates itself.</summary>
    public static JsonObject AnyObject(string? description = null) => Describe(new() { ["type"] = "object" }, description);

    public static JsonElement Element(JsonObject schema) => JsonSerializer.SerializeToElement(schema);

    private static JsonObject Describe(JsonObject o, string? description)
    {
        if (description is not null) o["description"] = description;
        return o;
    }
}
