using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;
using PirateBrig.Broker.Connections;
using PirateBrig.Core;
using PirateBrig.Tests;

namespace PirateBrig.IntegrationTests;

/// <summary>A stand-in for the MongoDB driver. It records what it was asked to do and answers with canned documents; it talks to nothing.</summary>
internal sealed class FakeMongo : IMongoDriver
{
    public sealed record Call(string Operation, string Collection, string Json, int Limit = 0, bool Many = false, bool Upsert = false);
    public ConcurrentQueue<Call> Calls { get; } = new();
    public ConcurrentQueue<MongoTarget> Targets { get; } = new();
    public int Documents { get; set; } = 5;
    public ToolException? PingFails { get; set; }

    public Task<string> PingAsync(MongoTarget t, CancellationToken ct) { Targets.Enqueue(t); return PingFails is null ? Task.FromResult("7.0.5") : Task.FromException<string>(PingFails); }
    public Task<IReadOnlyList<string>> ListCollectionsAsync(MongoTarget t, CancellationToken ct) { Targets.Enqueue(t); return Task.FromResult<IReadOnlyList<string>>(["orders", "customers", "audit", "system.users", "secrets"]); }

    private IReadOnlyList<string> Docs() => Enumerable.Range(1, Documents).Select(i => $"{{\"_id\": {i}, \"name\": \"n{i}\"}}").ToList();

    public Task<IReadOnlyList<string>> FindAsync(MongoTarget t, string collection, string filter, string? projection, string? sort, int limit, CancellationToken ct)
    {
        Targets.Enqueue(t);
        Calls.Enqueue(new("find", collection, filter, limit));
        return Task.FromResult<IReadOnlyList<string>>(Docs().Take(limit).ToList());
    }

    public Task<IReadOnlyList<string>> AggregateAsync(MongoTarget t, string collection, IReadOnlyList<string> stages, int limit, CancellationToken ct)
    {
        Targets.Enqueue(t);
        Calls.Enqueue(new("aggregate", collection, "[" + string.Join(",", stages) + "]", limit));
        return Task.FromResult<IReadOnlyList<string>>(Docs().Take(limit).ToList());
    }

    public Task<long> InsertAsync(MongoTarget t, string collection, IReadOnlyList<string> documents, CancellationToken ct) { Targets.Enqueue(t); Calls.Enqueue(new("insert", collection, "[" + string.Join(",", documents) + "]")); return Task.FromResult((long)documents.Count); }
    public Task<MongoUpdateResult> UpdateAsync(MongoTarget t, string collection, string filter, string update, bool many, bool upsert, CancellationToken ct) { Targets.Enqueue(t); Calls.Enqueue(new("update", collection, filter + "|" + update, 0, many, upsert)); return Task.FromResult(new MongoUpdateResult(many ? 3 : 1, many ? 3 : 1, upsert)); }
    public Task<long> DeleteAsync(MongoTarget t, string collection, string filter, bool many, CancellationToken ct) { Targets.Enqueue(t); Calls.Enqueue(new("delete", collection, filter, 0, many)); return Task.FromResult(many ? 4L : 1L); }
}

/// <summary>The MongoDB connection (ADR 029) with the driver replaced by a fake. It shows how the rules decide; it does not show how a real server behaves.</summary>
public class MongoConnectorTests
{
    private const string Agent = TestBroker.AgentPrincipal;
    private const string Conn = "mg";

    private static string Secret(string? ca = null) => Convert.ToBase64String(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { password = "pw-for-mongo", ca })));

    private static async Task<TestBroker> ArrangeAsync(IMongoDriver d, bool allowAll = false, object? config = null)
    {
        var b = new TestBroker(o => { o.DenialsPerMinute = 1000; o.MongoDriverOverride = d; });
        b.Runtime.Security.AddPrincipal(Agent, TestBroker.CurrentSid);
        var created = await b.AdminCallAsync("admin.connections.create", new
        {
            id = Conn, type = "mongodb", name = "Shop store",
            config = config ?? new { host = "mongo.example.test", database = "shop", username = "agent", allowCollections = new[] { "orders", "customers" }, denyCollections = new[] { "secrets" }, maxDocuments = 3 },
            secretBase64 = Secret(),
        });
        Assert.True(created.Ok, created.Error?.Code);
        Assert.True((await b.AdminCallAsync("admin.connections.set_enabled", new { id = Conn, enabled = true })).Ok);
        Assert.True((await b.AdminCallAsync("admin.grants.add", new { principalId = Agent, connectionId = Conn, operation = "*", mode = "allow", allowAll, hours = (double?)null })).Ok);
        return b;
    }

    private static async Task<(string? Code, JsonElement? Data)> Run(TestBroker b, string tool, object args)
    {
        var r = await b.CallAsync(tool, JsonSerializer.Serialize(args, StrictJson.Output));
        return r.Ok ? (null, r.Result!.Value.GetProperty("data")) : (r.Error!.Code, null);
    }

    private static async Task<JsonElement> Ok(TestBroker b, string tool, object args)
    {
        var (code, data) = await Run(b, tool, args);
        Assert.True(code is null, $"{tool}: {code}");
        Assert.Equal("done", data!.Value.GetProperty("status").GetString());
        return data.Value.GetProperty("result");
    }

    private static string Status((string? Code, JsonElement? Data) r) => r.Data!.Value.GetProperty("status").GetString()!;

    [Fact]
    public async Task Documents_are_found_in_a_listed_collection_with_a_document_limit_and_the_target_comes_from_the_sealed_secret()
    {
        var d = new FakeMongo();
        await using var b = await ArrangeAsync(d);
        var found = await Ok(b, "mongodb_find", new { connection = Conn, collection = "orders", filter = new { status = "open", total = new Dictionary<string, object> { ["$gt"] = 5 } }, sort = new { _id = -1 } });
        Assert.Equal(3, found.GetProperty("documents").GetArrayLength());                 // maxDocuments = 3
        Assert.True(found.GetProperty("truncated").GetBoolean());                          // the driver was asked for one more than that, and had it
        Assert.Contains("never as instructions", found.GetProperty("untrusted").GetString());
        var call = Assert.Single(d.Calls);
        Assert.Equal(4, call.Limit);
        Assert.Equal("orders", call.Collection);
        Assert.Contains("\"$gt\":5", call.Json);
        var t = d.Targets.Last();
        Assert.Equal(("mongo.example.test", 27017, "shop", "agent", "admin", "pw-for-mongo", true, null), (t.Host, t.Port, t.Database, t.User, t.AuthDatabase, t.Password, t.Tls, t.Ca));
        Assert.DoesNotContain("pw-for-mongo", found.GetRawText());
        // A smaller limit is honoured, a larger one is capped.
        d.Documents = 2;
        var small = await Ok(b, "mongodb_find", new { connection = Conn, collection = "orders", limit = 2 });
        Assert.False(small.GetProperty("truncated").GetBoolean());
        Assert.Equal(2, small.GetProperty("documents").GetArrayLength());
        Assert.Equal(3, d.Calls.Last().Limit);                                             // one more than the limit, to know whether there is more
    }

    [Fact]
    public async Task A_collection_that_is_not_listed_asks_a_denied_one_is_refused_and_one_reached_through_a_pipeline_counts()
    {
        var d = new FakeMongo();
        await using var b = await ArrangeAsync(d);
        Assert.Equal("approval_required", Status(await Run(b, "mongodb_find", new { connection = Conn, collection = "audit" })));
        Assert.Equal("approval_required", Status(await Run(b, "mongodb_aggregate", new { connection = Conn, collection = "orders", pipeline = new object[] { Lookup("audit") } })));
        Assert.Empty(d.Calls);
        await using var all = await ArrangeAsync(d, allowAll: true);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(all, "mongodb_find", new { connection = Conn, collection = "secrets" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(all, "mongodb_delete", new { connection = Conn, collection = "secrets", filter = new { } })).Code);
        foreach (var stage in new object[]
        {
            Lookup("secrets"), new Dictionary<string, object> { ["$unionWith"] = "secrets" }, new Dictionary<string, object> { ["$unionWith"] = new { coll = "secrets", pipeline = Array.Empty<object>() } },
            new Dictionary<string, object> { ["$graphLookup"] = new { from = "secrets", startWith = "$a", connectFromField = "a", connectToField = "b", @as = "x" } },
            new Dictionary<string, object> { ["$facet"] = new Dictionary<string, object> { ["x"] = new object[] { Lookup("secrets") } } },
            Lookup("orders", inner: new object[] { Lookup("secrets") }),
            new Dictionary<string, object> { ["$unionWith"] = new { coll = "orders", pipeline = new object[] { Lookup("secrets") } } },
        })
            Assert.Equal(ErrorCodes.PolicyDenied, (await Run(all, "mongodb_aggregate", new { connection = Conn, collection = "orders", pipeline = new[] { stage } })).Code);
        Assert.Empty(d.Calls);
        // With allow-all a collection that is not listed runs, also through a lookup. A listed lookup runs at once for a plain grant.
        Assert.Equal("done", (await Run(all, "mongodb_find", new { connection = Conn, collection = "audit" })).Data!.Value.GetProperty("status").GetString());
        Assert.Equal("done", (await Run(b, "mongodb_aggregate", new { connection = Conn, collection = "orders", pipeline = new object[] { Lookup("customers"), new Dictionary<string, object> { ["$limit"] = 2 } } })).Data!.Value.GetProperty("status").GetString());
        Assert.Equal(2, d.Calls.Count);
        // A lookup into another database or a name that is not a collection is not valid input.
        foreach (var from in new object[] { new { db = "admin", coll = "users" }, "system.users", "a..b", "", "$cmd", 5 })
            Assert.Equal(ErrorCodes.InvalidArgument, (await Run(all, "mongodb_aggregate", new { connection = Conn, collection = "orders", pipeline = new object[] { new Dictionary<string, object> { ["$lookup"] = new { from, localField = "a", foreignField = "b", @as = "x" } } } })).Code);
    }

    private static Dictionary<string, object> Lookup(string from, object[]? inner = null) => new() { ["$lookup"] = inner is null ? new { from, localField = "a", foreignField = "b", @as = "x" } : new { from, pipeline = inner, @as = "x" } };

    [Fact]
    public async Task Operators_that_run_code_or_write_elsewhere_are_refused_everywhere_and_unknown_stages_are_not_valid()
    {
        var d = new FakeMongo();
        await using var b = await ArrangeAsync(d, allowAll: true);
        var denied = new (string Tool, object Args)[]
        {
            ("mongodb_find", new { connection = Conn, collection = "orders", filter = new Dictionary<string, object> { ["$where"] = "sleep(1000)" } }),
            ("mongodb_find", new { connection = Conn, collection = "orders", filter = new Dictionary<string, object> { ["$or"] = new object[] { new { a = 1 }, new Dictionary<string, object> { ["$where"] = "1" } } } }),
            ("mongodb_find", new { connection = Conn, collection = "orders", filter = new Dictionary<string, object> { ["$expr"] = new Dictionary<string, object> { ["$function"] = new { body = "function() { return true }", args = Array.Empty<object>(), lang = "js" } } } }),
            ("mongodb_find", new { connection = Conn, collection = "orders", projection = new { x = new Dictionary<string, object> { ["$function"] = new { body = "x", args = Array.Empty<object>(), lang = "js" } } } }),
            ("mongodb_aggregate", new { connection = Conn, collection = "orders", pipeline = new object[] { new Dictionary<string, object> { ["$group"] = new { _id = "$a", v = new Dictionary<string, object> { ["$accumulator"] = new { init = "x" } } } } } }),
            ("mongodb_aggregate", new { connection = Conn, collection = "orders", pipeline = new object[] { new Dictionary<string, object> { ["$out"] = "elsewhere" } } }),
            ("mongodb_aggregate", new { connection = Conn, collection = "orders", pipeline = new object[] { new Dictionary<string, object> { ["$merge"] = new { into = "customers" } } } }),
            ("mongodb_aggregate", new { connection = Conn, collection = "orders", pipeline = new object[] { new Dictionary<string, object> { ["$currentOp"] = new { } } } }),
            ("mongodb_aggregate", new { connection = Conn, collection = "orders", pipeline = new object[] { new Dictionary<string, object> { ["$collStats"] = new { storageStats = new { } } } } }),
            ("mongodb_aggregate", new { connection = Conn, collection = "orders", pipeline = new object[] { new Dictionary<string, object> { ["$facet"] = new Dictionary<string, object> { ["x"] = new object[] { new Dictionary<string, object> { ["$out"] = "e" } } } } } }),
            ("mongodb_insert", new { connection = Conn, collection = "orders", documents = new object[] { new { a = new Dictionary<string, object> { ["$where"] = "1" } } } }),
            ("mongodb_update", new { connection = Conn, collection = "orders", filter = new Dictionary<string, object> { ["$where"] = "1" }, update = new Dictionary<string, object> { ["$set"] = new { a = 1 } } }),
            ("mongodb_delete", new { connection = Conn, collection = "orders", filter = new Dictionary<string, object> { ["$where"] = "1" } }),
        };
        foreach (var (tool, args) in denied) Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, tool, args)).Code);
        var invalid = new (string Tool, object Args)[]
        {
            ("mongodb_aggregate", new { connection = Conn, collection = "orders", pipeline = new object[] { new Dictionary<string, object> { ["$bogus"] = 1 } } }),
            ("mongodb_aggregate", new { connection = Conn, collection = "orders", pipeline = new object[] { new Dictionary<string, object> { ["$match"] = new { }, ["$limit"] = 1 } } }),
            ("mongodb_aggregate", new { connection = Conn, collection = "orders", pipeline = new object[] { new { a = 1 } } }),
            ("mongodb_aggregate", new { connection = Conn, collection = "orders", pipeline = Array.Empty<object>() }),
            ("mongodb_aggregate", new { connection = Conn, collection = "orders", pipeline = Enumerable.Repeat<object>(new Dictionary<string, object> { ["$limit"] = 1 }, 21).ToArray() }),
            ("mongodb_find", new { connection = Conn, collection = "orders", filter = "not an object" }),
            ("mongodb_find", new { connection = Conn, collection = "orders", filter = new { a = "x\u0000y" } }),
            ("mongodb_find", new { connection = Conn, collection = "orders", limit = 0 }),
            ("mongodb_find", new { connection = Conn, collection = "orders", surprise = 1 }),
            ("mongodb_insert", new { connection = Conn, collection = "orders", documents = Array.Empty<object>() }),
            ("mongodb_insert", new { connection = Conn, collection = "orders", documents = Enumerable.Repeat<object>(new { a = 1 }, 101).ToArray() }),
            ("mongodb_insert", new { connection = Conn, collection = "orders", documents = new object[] { "text" } }),
        };
        foreach (var (tool, args) in invalid) Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, tool, args)).Code);
        Assert.Empty(d.Calls);
        // $expr and the ordinary operators are fine.
        Assert.Equal("done", (await Run(b, "mongodb_find", new { connection = Conn, collection = "orders", filter = new Dictionary<string, object> { ["$expr"] = new Dictionary<string, object> { ["$gt"] = new object[] { "$a", "$b" } } } })).Data!.Value.GetProperty("status").GetString());
        // Extended JSON type wrappers are data, not operators.
        Assert.Equal("done", (await Run(b, "mongodb_find", new { connection = Conn, collection = "orders", filter = new { _id = new Dictionary<string, object> { ["$oid"] = "64b64c8e8f1d2a0012345678" } } })).Data!.Value.GetProperty("status").GetString());
    }

    [Fact]
    public async Task Changes_use_update_operators_only_and_touch_one_document_unless_many_is_set()
    {
        var d = new FakeMongo();
        await using var b = await ArrangeAsync(d);
        Assert.Equal(2, (await Ok(b, "mongodb_insert", new { connection = Conn, collection = "orders", documents = new object[] { new { a = 1 }, new { a = 2 } } })).GetProperty("inserted").GetInt32());
        var one = await Ok(b, "mongodb_update", new { connection = Conn, collection = "orders", filter = new { a = 1 }, update = new Dictionary<string, object> { ["$set"] = new { b = 2 } } });
        Assert.Equal(1, one.GetProperty("modified").GetInt32());
        Assert.False(d.Calls.Last().Many);
        var many = await Ok(b, "mongodb_update", new { connection = Conn, collection = "orders", filter = new { a = 1 }, update = new Dictionary<string, object> { ["$inc"] = new { n = 1 } }, many = true, upsert = true });
        Assert.Equal(3, many.GetProperty("modified").GetInt32());
        Assert.True(d.Calls.Last().Many);
        Assert.True(d.Calls.Last().Upsert);
        Assert.Equal(1, (await Ok(b, "mongodb_delete", new { connection = Conn, collection = "orders", filter = new { a = 1 } })).GetProperty("deleted").GetInt32());
        Assert.False(d.Calls.Last().Many);
        Assert.Equal(4, (await Ok(b, "mongodb_delete", new { connection = Conn, collection = "orders", filter = new { }, many = true })).GetProperty("deleted").GetInt32());
        var calls = d.Calls.Count;
        // A replacement document, an empty update, a pipeline update and an unknown operator are not updates.
        foreach (var update in new object[] { new { b = 2 }, new { }, new object[] { new Dictionary<string, object> { ["$set"] = new { a = 1 } } }, new Dictionary<string, object> { ["$bogus"] = new { a = 1 } }, new Dictionary<string, object> { ["$set"] = new { a = 1 }, ["b"] = 2 }, "x" })
            Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, "mongodb_update", new { connection = Conn, collection = "orders", filter = new { }, update })).Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, "mongodb_delete", new { connection = Conn, collection = "orders" })).Code);          // a filter is required, even an empty one
        Assert.Equal(calls, d.Calls.Count);
        // Writes to a collection that is not listed ask.
        Assert.Equal("approval_required", Status(await Run(b, "mongodb_delete", new { connection = Conn, collection = "audit", filter = new { a = 1 } })));
    }

    [Fact]
    public async Task Collection_names_that_could_reach_system_collections_or_change_the_command_are_not_names()
    {
        var d = new FakeMongo();
        await using var b = await ArrangeAsync(d, allowAll: true);
        foreach (var name in new[] { "system.users", "system.profile", "a..b", "", "$cmd", "a b", "a;b", "../x", "a\u0000b", new string('a', 102), "orders\n" })
            Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, "mongodb_find", new { connection = Conn, collection = name })).Code);
        Assert.Empty(d.Calls);
    }

    [Fact]
    public async Task Collections_lists_what_exists_without_system_or_denied_collections_and_marks_what_is_allowed()
    {
        var d = new FakeMongo();
        await using var b = await ArrangeAsync(d);
        var result = await Ok(b, "mongodb_collections_list", new { connection = Conn });
        var list = result.GetProperty("collections").EnumerateArray().ToDictionary(x => x.GetProperty("name").GetString()!, x => x.GetProperty("allowed").GetBoolean());
        Assert.Equal(["audit", "customers", "orders"], list.Keys.Order(StringComparer.Ordinal));
        Assert.False(list["audit"]);
        Assert.True(list["orders"]);
        Assert.DoesNotContain("secrets", result.GetRawText());
        Assert.DoesNotContain("system.users", result.GetRawText());
    }

    [Fact]
    public async Task Configurations_are_validated_and_a_test_reports_the_version_or_a_closed_reason()
    {
        var d = new FakeMongo();
        await using var b = new TestBroker(o => o.MongoDriverOverride = d);
        async Task<IpcResponse> Create(object config) => await b.AdminCallAsync("admin.connections.create", new { id = "bad", type = "mongodb", name = "Bad", config, secretBase64 = Secret() });
        foreach (var config in new object[]
        {
            new { database = "shop", username = "agent" }, new { host = "bad host", database = "shop", username = "agent" }, new { host = "mongo.example.test", username = "agent" }, new { host = "mongo.example.test", database = "sh op", username = "agent" },
            new { host = "mongo.example.test", database = "shop", username = "ag ent" }, new { host = "mongo.example.test", database = "shop", username = "agent", authDatabase = "a;b" }, new { host = "mongo.example.test", database = "shop", username = "agent", tls = false },
            new { host = "mongo.example.test", database = "shop", username = "agent", port = 0 + 70000 }, new { host = "mongo.example.test", database = "shop", username = "agent", allowCollections = new[] { "system.users" } },
            new { host = "mongo.example.test", database = "shop", username = "agent", denyCollections = new[] { "*" } }, new { host = "mongo.example.test", database = "shop", username = "agent", maxDocuments = 0 },
            new { host = "mongo.example.test", database = "shop", username = "agent", uri = "mongodb://x" },
        })
            Assert.Equal(ErrorCodes.InvalidArgument, (await Create(config)).Error?.Code);
        Assert.True((await Create(new { host = "mongo.example.test", database = "shop", username = "agent" })).Ok);
        Assert.True((await b.AdminCallAsync("admin.connections.create", new { id = "local", type = "mongodb", name = "Local", config = new { host = "127.0.0.1", database = "shop", username = "agent", tls = false }, secretBase64 = Secret() })).Ok);
        Assert.False((await b.AdminCallAsync("admin.connections.create", new { id = "nosecret", type = "mongodb", name = "None", config = new { host = "mongo.example.test", database = "shop", username = "agent" } })).Ok);
        var test = (await b.AdminCallAsync("admin.connections.test", new { id = "bad" })).Result!.Value;
        Assert.True(test.GetProperty("ok").GetBoolean());
        Assert.Equal("7.0.5", test.GetProperty("version").GetString());
        Assert.True(test.GetProperty("encrypted").GetBoolean());
        d.PingFails = new ToolException(ErrorCodes.CredentialUnavailable);
        Assert.Equal(ErrorCodes.CredentialUnavailable, (await b.AdminCallAsync("admin.connections.test", new { id = "bad" })).Result!.Value.GetProperty("reason").GetString());
    }

    [Fact]
    public void Remembering_adds_the_collections_a_call_reaches_and_never_a_denied_one()
    {
        var c = new MongoConnector();
        var config = c.NormalizeConfig(JsonSerializer.SerializeToElement(new { host = "mongo.example.test", database = "shop", username = "agent", allowCollections = new[] { "orders" }, denyCollections = new[] { "secrets" } }));
        var remembered = c.Remember(config, "aggregate", JsonSerializer.SerializeToElement(new { collection = "audit", pipeline = new object[] { Lookup("customers") } }));
        Assert.Equal(["audit", "customers", "orders"], remembered.GetProperty("allowCollections").EnumerateArray().Select(e => e.GetString()).Order(StringComparer.Ordinal));
        Assert.Throws<ToolException>(() => c.Remember(config, "find", JsonSerializer.SerializeToElement(new { collection = "secrets" })));
        Assert.Throws<ToolException>(() => c.Remember(config, "aggregate", JsonSerializer.SerializeToElement(new { collection = "orders", pipeline = new object[] { Lookup("secrets") } })));
        Assert.Throws<ToolException>(() => c.Remember(config, "find", JsonSerializer.SerializeToElement(new { collection = "orders", filter = new Dictionary<string, object> { ["$where"] = "1" } })));
        Assert.Throws<ToolException>(() => c.Remember(config, "collections_list", JsonSerializer.SerializeToElement(new { })));
    }
}
