using System.Collections.Concurrent;
using System.Text.Json;
using System.Text.Json.Nodes;
using PirateBrig.Core;

namespace PirateBrig.Broker.Connections;

/// <summary>
/// A synthetic key-value store that never touches the network. It exists so the permission model can be tried and
/// tested without a real system: keys can be allowed, blocked, or left unlisted, exactly like commands or paths.
/// Registered only when the synthetic provider is enabled.
/// </summary>
public sealed class DemoConnector : IConnector, IRememberable, IDescribable
{
    public string Type => "demo";
    public string Title => "Demo store";
    public string Description => "A synthetic key-value store for trying permissions. Never touches the network.";
    public bool RequiresSecret => false;

    private readonly ConcurrentDictionary<string, ConcurrentDictionary<string, string>> _data = new(StringComparer.Ordinal);

    public IReadOnlyList<OperationDef> Operations { get; } =
    [
        new("read", "Read a value", "Read the value stored under a key.", Schema.Element(Schema.Obj(["key"], ("key", Schema.Str(64)))), Risk.Read, true),
        new("write", "Write a value", "Store a value under a key.", Schema.Element(Schema.Obj(["key", "value"], ("key", Schema.Str(64)), ("value", Schema.Str(1000, min: 0)))), Risk.Write, false),
        new("delete", "Delete a value", "Delete the value stored under a key.", Schema.Element(Schema.Obj(["key"], ("key", Schema.Str(64)))), Risk.Destructive, false),
    ];

    private sealed record Config(IReadOnlyList<string>? AllowedKeys = null, IReadOnlyList<string>? BlockedKeys = null);
    private sealed record KeyArgs(string Key);
    private sealed record WriteArgs(string Key, string Value);

    private static Config Read(JsonElement config) => StrictJson.Read<Config>(config, "config");

    public JsonElement NormalizeConfig(JsonElement config)
    {
        Config c;
        try { c = Read(config); } catch (ToolException) { throw new ConnectionConfigException(["config: invalid"]); }
        var errors = new List<string>();
        foreach (var k in (c.AllowedKeys ?? []).Concat(c.BlockedKeys ?? []))
            if (!PirateBrig.Core.Check.IsId(k)) errors.Add("keys: each key is lower-case letters, digits, '.', '_' or '-'");
        if (errors.Count > 0) throw new ConnectionConfigException(errors.Distinct().ToList());
        return JsonSerializer.SerializeToElement(new { allowedKeys = (c.AllowedKeys ?? []).Distinct().Order(StringComparer.Ordinal), blockedKeys = (c.BlockedKeys ?? []).Distinct().Order(StringComparer.Ordinal) });
    }

    public RuleCheck Check(string operation, JsonElement args, ConnectorContext ctx)
    {
        var key = PirateBrig.Core.Check.Id(StrictJson.Read<KeyArgs>(KeyOnly(args)).Key, "key");
        if (operation == "write") StrictJson.Read<WriteArgs>(args);
        var c = Read(ctx.Config);
        var summary = $"{operation} key '{key}' in {ctx.Connection.Name}";
        if ((c.BlockedKeys ?? []).Contains(key)) return RuleCheck.Blocked(summary, "blocked key");
        if ((c.AllowedKeys ?? []).Contains(key)) return RuleCheck.Listed(summary);
        return RuleCheck.Unlisted(summary, "key not on the allow list");
    }

    private static JsonElement KeyOnly(JsonElement args)
    {
        var o = new JsonObject();
        if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("key", out var k)) o["key"] = JsonNode.Parse(k.GetRawText());
        foreach (var p in args.ValueKind == JsonValueKind.Object ? args.EnumerateObject() : default)
            if (p.Name is not ("key" or "value")) throw ToolException.Invalid(p.Name.Length <= 32 && p.Name.All(char.IsAsciiLetterOrDigit) ? p.Name : "arguments");
        return JsonSerializer.SerializeToElement(o);
    }

    public Task<object> ExecuteAsync(string operation, JsonElement args, ConnectorContext ctx, CancellationToken ct)
    {
        var store = _data.GetOrAdd(ctx.Connection.Id, _ => new(StringComparer.Ordinal));
        switch (operation)
        {
            case "read":
                var key = StrictJson.Read<KeyArgs>(args).Key;
                return Task.FromResult<object>(new { key, found = store.TryGetValue(key, out var v), value = v });
            case "write":
                var w = StrictJson.Read<WriteArgs>(args);
                store[w.Key] = w.Value;
                return Task.FromResult<object>(new { key = w.Key, written = true });
            case "delete":
                var d = StrictJson.Read<KeyArgs>(args).Key;
                return Task.FromResult<object>(new { key = d, deleted = store.TryRemove(d, out _) });
            default:
                throw ToolException.Invalid("operation");
        }
    }

    public Task<object> TestAsync(ConnectorContext ctx, CancellationToken ct) => Task.FromResult<object>(new { ok = true, reachable = true, detail = "synthetic store" });

    public JsonElement Remember(JsonElement config, string operation, JsonElement args)
    {
        var c = Read(config);
        var key = StrictJson.Read<KeyArgs>(KeyOnly(args)).Key;
        return NormalizeConfig(JsonSerializer.SerializeToElement(new { allowedKeys = (c.AllowedKeys ?? []).Append(key), blockedKeys = c.BlockedKeys ?? [] }));
    }

    public object DescribeForAgent(JsonElement config)
    {
        var c = Read(config);
        return new { allowedKeys = c.AllowedKeys ?? [], blockedKeys = c.BlockedKeys ?? [], note = "Keys not on either list need a human approval." };
    }
}
