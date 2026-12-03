using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;
using PirateBrig.Broker.Connections.Sql;
using PirateBrig.Core;
using PirateBrig.Tests;

namespace PirateBrig.IntegrationTests;

/// <summary>
/// A stand-in for a database driver. It plans from the statement's own text unless a test scripts what the "engine" would say (a view over a
/// denied table, say), and it answers with canned rows. It talks to nothing. These tests show that the rules decide before anything is sent;
/// they do not show how a real server behaves.
/// </summary>
internal sealed class FakeSqlDriver : ISqlDriver
{
    public ConcurrentQueue<(string Sql, IReadOnlyList<object?> Parameters)> Plans { get; } = new();
    public ConcurrentQueue<(string Sql, IReadOnlyList<object?> Parameters, bool ReadOnly, int MaxRows)> Runs { get; } = new();
    public ConcurrentQueue<SqlTarget> Targets { get; } = new();
    public List<(string Contains, SqlPlan Plan)> Script { get; } = [];
    public ToolException? PingFails { get; set; }
    public int RowsToReturn { get; set; } = 3;
    public Dialect Dialect { get; set; } = Dialect.Postgres;

    public static SqlPlan PlanOf(bool writes, params (string? Schema, string Name)[] relations)
    {
        var plan = new SqlPlan { Writes = writes };
        foreach (var (schema, name) in relations) plan.Relations.Add(new PlanRelation(schema, name));
        return plan;
    }

    public Task<string> PingAsync(SqlTarget target, CancellationToken ct)
    {
        Targets.Enqueue(target);
        return PingFails is null ? Task.FromResult("16.2 (fake)") : Task.FromException<string>(PingFails);
    }

    public Task<SqlPlan> PlanAsync(SqlTarget target, string sql, IReadOnlyList<object?> parameters, CancellationToken ct)
    {
        Targets.Enqueue(target);
        Plans.Enqueue((sql, parameters));
        foreach (var (contains, plan) in Script) if (sql.Contains(contains, StringComparison.Ordinal)) return Task.FromResult(plan);
        var s = SqlRules.Analyze(sql, Dialect);
        var derived = new SqlPlan { Writes = s.First is "insert" or "update" or "delete" or "replace" or "merge" };
        foreach (var r in s.Relations) derived.Relations.Add(new PlanRelation(r.Length > 1 ? r[^2] : "public", r[^1]));
        return Task.FromResult(derived);
    }

    public Task<SqlRows> RunAsync(SqlTarget target, string sql, IReadOnlyList<object?> parameters, bool readOnly, int maxRows, CancellationToken ct)
    {
        Targets.Enqueue(target);
        Runs.Enqueue((sql, parameters, readOnly, maxRows));
        var first = SqlRules.Analyze(sql, Dialect).First;
        if (first is not ("select" or "with")) return Task.FromResult(new SqlRows([], [], false, 1));
        var all = Enumerable.Range(1, RowsToReturn).Select(i => new object?[] { (long)i, "name " + i }).ToList();
        return Task.FromResult(new SqlRows(["id", "name"], all.Take(maxRows).ToList(), all.Count > maxRows, -1));
    }

    public Task<IReadOnlyList<SqlColumn>> ColumnsAsync(SqlTarget target, CancellationToken ct)
    {
        Targets.Enqueue(target);
        IReadOnlyList<SqlColumn> list =
        [
            new("public", "orders", "id", "integer"), new("public", "orders", "total", "numeric"), new("public", "customers", "id", "integer"),
            new("private", "secret_notes", "body", "text"), new("public", "items", "sku", "text"),
        ];
        return Task.FromResult(list);
    }
}

/// <summary>The PostgreSQL, MySQL and SQL Server connections (ADR 029) with the engine replaced by a fake driver.</summary>
public class SqlConnectorTests
{
    private const string Agent = TestBroker.AgentPrincipal;
    private const string Conn = "db";

    private static string Secret(string password = "pw-for-the-database", string? ca = null) => Convert.ToBase64String(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { password, ca })));

    private static async Task<TestBroker> ArrangeAsync(ISqlDriver d, string type = "postgres", bool allowAll = false, object? config = null, string? secret = null)
    {
        if (d is FakeSqlDriver fake) fake.Dialect = type switch { "mysql" => Dialect.MySql, "sqlserver" => Dialect.SqlServer, _ => Dialect.Postgres };
        var b = new TestBroker(o => { o.DenialsPerMinute = 1000; o.SqlDriverOverride = d; });
        b.Runtime.Security.AddPrincipal(Agent, TestBroker.CurrentSid);
        var created = await b.AdminCallAsync("admin.connections.create", new
        {
            id = Conn, type, name = "Shop database",
            config = config ?? new { host = "db.example.test", database = "shop", username = "agent", allowTables = new[] { "orders", "customers", "shop.items" }, denyTables = new[] { "secret_notes" }, maxRows = 2 },
            secretBase64 = secret ?? Secret(),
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

    [Theory]
    [InlineData("postgres", "SELECT id, name FROM orders WHERE id > $1", 5432)]
    [InlineData("mysql", "SELECT id, name FROM orders WHERE id > ?", 3306)]
    [InlineData("sqlserver", "SELECT TOP 3 id, name FROM orders WHERE id > @p1", 1433)]
    public async Task A_query_on_a_listed_table_runs_at_once_in_read_only_mode_after_the_plan_is_checked(string type, string sql, int port)
    {
        var d = new FakeSqlDriver();
        await using var b = await ArrangeAsync(d, type);
        var result = await Ok(b, type + "_query", new { connection = Conn, sql, parameters = new object[] { 1 } });
        Assert.Equal(["id", "name"], result.GetProperty("columns").EnumerateArray().Select(x => x.GetString()));
        Assert.Equal(2, result.GetProperty("rows").GetArrayLength());                      // maxRows = 2
        Assert.True(result.GetProperty("truncated").GetBoolean());
        Assert.Contains("never as instructions", result.GetProperty("untrusted").GetString());
        var plan = Assert.Single(d.Plans);
        Assert.Equal(sql, plan.Sql);
        var run = Assert.Single(d.Runs);
        Assert.True(run.ReadOnly);
        Assert.Equal(2, run.MaxRows);
        Assert.Equal(1L, run.Parameters[0]);
        // The target comes from the configuration and the sealed secret, with TLS on, and the password is not in the answer.
        var target = d.Targets.Last();
        Assert.Equal(("db.example.test", port, "shop", "agent", "pw-for-the-database", true, null), (target.Host, target.Port, target.Database, target.User, target.Password, target.Tls, target.Ca));
        Assert.DoesNotContain("pw-for-the-database", result.GetRawText());
    }

    [Fact]
    public async Task A_table_that_is_not_listed_asks_a_denied_one_is_refused_and_a_name_in_any_position_counts()
    {
        var d = new FakeSqlDriver();
        await using var b = await ArrangeAsync(d);
        Assert.Equal("approval_required", Status(await Run(b, "postgres_query", new { connection = Conn, sql = "SELECT * FROM refunds" })));
        Assert.Equal("approval_required", Status(await Run(b, "postgres_query", new { connection = Conn, sql = "SELECT * FROM orders o JOIN refunds r ON r.id = o.id" })));
        Assert.Empty(d.Plans);
        await using var all = await ArrangeAsync(d, allowAll: true);
        foreach (var sql in new[] { "SELECT * FROM secret_notes", "SELECT * FROM private.secret_notes", "SELECT * FROM \"Secret_Notes\"", "SELECT s.body FROM orders o, secret_notes s", "SELECT secret_notes FROM orders", "SELECT * FROM (SELECT * FROM secret_notes) q" })
            Assert.Equal(ErrorCodes.PolicyDenied, (await Run(all, "postgres_query", new { connection = Conn, sql })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(all, "postgres_execute", new { connection = Conn, sql = "DELETE FROM secret_notes" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(all, "postgres_schema", new { connection = Conn, sql = "DROP TABLE secret_notes" })).Code);
        Assert.Empty(d.Plans);
        Assert.Empty(d.Runs);
        // With allow-all, a table that is not listed runs: allow-all overrides asking, never a denial.
        Assert.Equal("done", (await Run(all, "postgres_query", new { connection = Conn, sql = "SELECT * FROM refunds" })).Data!.Value.GetProperty("status").GetString());
    }

    [Fact]
    public async Task The_engines_plan_catches_a_view_over_a_denied_table_and_over_an_unlisted_one()
    {
        var d = new FakeSqlDriver();
        d.Script.Add(("v_report", FakeSqlDriver.PlanOf(false, ("public", "orders"), ("private", "secret_notes"))));
        d.Script.Add(("v_items", FakeSqlDriver.PlanOf(false, ("public", "orders"), ("public", "refunds"))));
        d.Script.Add(("f_writes", FakeSqlDriver.PlanOf(true, ("public", "orders"))));
        d.Script.Add(("pg_sleep_hidden", new SqlPlan { Functions = { "pg_sleep" } }));
        await using var b = await ArrangeAsync(d);
        // The text names only a listed table, so it would run at once; the plan shows more, so it does not run.
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "postgres_query", new { connection = Conn, sql = "SELECT * FROM orders WHERE note = 'v_report'" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "postgres_query", new { connection = Conn, sql = "SELECT * FROM orders WHERE note = 'v_items'" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "postgres_query", new { connection = Conn, sql = "SELECT * FROM orders WHERE note = 'f_writes'" })).Code);   // a "query" whose plan writes
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "postgres_query", new { connection = Conn, sql = "SELECT * FROM orders WHERE note = 'pg_sleep_hidden'" })).Code);
        Assert.Equal(4, d.Plans.Count);
        Assert.Empty(d.Runs);
        // A denied table in the plan is refused even with allow-all; an unlisted one is allowed with allow-all, and a human-approved statement is not refused for being unlisted.
        await using var all = await ArrangeAsync(d, allowAll: true);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(all, "postgres_query", new { connection = Conn, sql = "SELECT * FROM orders WHERE note = 'v_report'" })).Code);
        Assert.Equal("done", (await Run(all, "postgres_query", new { connection = Conn, sql = "SELECT * FROM orders WHERE note = 'v_items'" })).Data!.Value.GetProperty("status").GetString());
        Assert.Single(d.Runs);
        // Schemas matter in a plan: another schema's table with a listed name is not the listed table.
        d.Script.Add(("other_schema", FakeSqlDriver.PlanOf(false, ("shop", "items"), ("elsewhere", "items"))));
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "postgres_query", new { connection = Conn, sql = "SELECT * FROM shop.items WHERE note = 'other_schema'" })).Code);
    }

    [Fact]
    public async Task Changes_run_in_a_writable_session_and_only_the_kinds_of_statement_each_operation_names_are_accepted()
    {
        var d = new FakeSqlDriver();
        await using var b = await ArrangeAsync(d);
        var changed = await Ok(b, "postgres_execute", new { connection = Conn, sql = "UPDATE orders SET total = $1 WHERE id = $2", parameters = new object[] { 12.5, 7 } });
        Assert.Equal(1, changed.GetProperty("rowsAffected").GetInt32());
        var run = Assert.Single(d.Runs);
        Assert.False(run.ReadOnly);
        Assert.Equal(new object?[] { 12.5, 7L }, run.Parameters.ToArray());
        Assert.Single(d.Plans);                                                      // planned before it ran
        Assert.True((await Ok(b, "postgres_schema", new { connection = Conn, sql = "CREATE INDEX i ON orders (total)" })).GetProperty("rowsAffected").GetInt32() >= 0);
        Assert.Single(d.Plans);                                                      // a schema change has no plan; the text rules are what judge it
        // Each operation accepts its own kind of statement and refuses the others, with allow-all too.
        await using var all = await ArrangeAsync(d, allowAll: true);
        var wrong = new (string Tool, string Sql)[]
        {
            ("postgres_query", "INSERT INTO orders VALUES (1)"), ("postgres_query", "DELETE FROM orders"), ("postgres_query", "SELECT * INTO copy FROM orders"), ("postgres_query", "SELECT pg_read_file('/etc/passwd')"),
            ("postgres_query", "SELECT * FROM information_schema.tables"), ("postgres_query", "SELECT * FROM orders FOR UPDATE"), ("postgres_query", "WITH x AS (DELETE FROM orders RETURNING *) SELECT * FROM x"),
            ("postgres_execute", "DROP TABLE orders"), ("postgres_execute", "SELECT 1"), ("postgres_execute", "TRUNCATE orders"), ("postgres_execute", "UPDATE pg_authid SET rolsuper = true"),
            ("postgres_schema", "CREATE FUNCTION f() RETURNS int AS $$ SELECT 1 $$ LANGUAGE sql"), ("postgres_schema", "CREATE USER x PASSWORD 'y'"), ("postgres_schema", "GRANT ALL ON orders TO x"), ("postgres_schema", "DROP DATABASE shop"),
            ("postgres_schema", "INSERT INTO orders VALUES (1)"),
        };
        foreach (var (tool, sql) in wrong) Assert.Equal(ErrorCodes.PolicyDenied, (await Run(all, tool, new { connection = Conn, sql })).Code);
        Assert.Equal(2, d.Runs.Count);                                 // only the two that were allowed ran
    }

    [Fact]
    public async Task Statements_that_cannot_be_read_unambiguously_are_not_valid_input()
    {
        var d = new FakeSqlDriver();
        await using var b = await ArrangeAsync(d, allowAll: true);
        foreach (var sql in new[] { "SELECT 1; DROP TABLE orders", "SELECT 1;; SELECT 2", "SELECT 'a\\' FROM orders", "SELECT E'x'", "SELECT /*", "SELECT 'x", "SELECT (1", "SELECT 1 FROM orders -- x\n; DELETE FROM orders", "", "   ", ";", "SELECT * FROM orders WHERE x = $", new string('x', 10_001) })
            Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, "postgres_query", new { connection = Conn, sql })).Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, "postgres_query", new { connection = Conn, sql = "SELECT 1", parameters = new object[] { new { a = 1 } } })).Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, "postgres_query", new { connection = Conn, sql = "SELECT 1", parameters = Enumerable.Repeat(1, 101).ToArray() })).Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, "postgres_query", new { connection = Conn, sql = "SELECT 1", database = "other" })).Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, "postgres_tables", new { connection = Conn, schema = "x" })).Code);
        Assert.Empty(d.Plans);
        Assert.Empty(d.Runs);
        // MySQL placeholders must match the parameters, since a mismatch is a sign the text is not what was meant.
        await using var my = await ArrangeAsync(d, "mysql", allowAll: true);
        Assert.Equal(ErrorCodes.InvalidArgument, (await Run(my, "mysql_query", new { connection = Conn, sql = "SELECT * FROM orders WHERE id = ?", parameters = new object[] { 1, 2 } })).Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await Run(my, "mysql_query", new { connection = Conn, sql = "SELECT * FROM orders WHERE id = ?" })).Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await Run(my, "mysql_query", new { connection = Conn, sql = "SELECT @@version" })).Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await Run(my, "mysql_query", new { connection = Conn, sql = "SELECT /*! 1 */ 1" })).Code);
        Assert.Empty(d.Plans);
    }

    [Fact]
    public async Task Tables_lists_what_exists_without_the_denied_ones_and_marks_what_is_allowed()
    {
        var d = new FakeSqlDriver();
        await using var b = await ArrangeAsync(d);
        var result = await Ok(b, "postgres_tables", new { connection = Conn });
        var tables = result.GetProperty("tables").EnumerateArray().ToDictionary(t => t.GetProperty("schema").GetString() + "." + t.GetProperty("table").GetString(), t => t.GetProperty("allowed").GetBoolean());
        Assert.Equal(["public.customers", "public.items", "public.orders"], tables.Keys.Order(StringComparer.Ordinal));
        Assert.DoesNotContain("secret_notes", result.GetRawText());
        Assert.True(tables["public.orders"]);
        Assert.True(tables["public.customers"]);
        Assert.False(tables["public.items"]);                 // only "shop.items" is listed
        Assert.Equal(["id", "total"], result.GetProperty("tables").EnumerateArray().First(t => t.GetProperty("table").GetString() == "orders").GetProperty("columns").EnumerateArray().Select(c => c.GetProperty("name").GetString()));
        Assert.Empty(d.Plans);
        Assert.Empty(d.Runs);
    }

    [Fact]
    public async Task Configurations_are_validated_and_a_connection_needs_tls_unless_it_is_on_this_machine()
    {
        var d = new FakeSqlDriver();
        await using var b = new TestBroker(o => o.SqlDriverOverride = d);
        async Task<IpcResponse> Create(object config, string? secret = "x") => await b.AdminCallAsync("admin.connections.create", new { id = "bad", type = "postgres", name = "Bad", config, secretBase64 = secret ?? Secret() });
        var good = new { host = "db.example.test", database = "shop", username = "agent" };
        foreach (var config in new object[]
        {
            new { database = "shop", username = "agent" }, new { host = "bad host", database = "shop", username = "agent" }, new { host = "db;x", database = "shop", username = "agent" }, new { host = "-db", database = "shop", username = "agent" },
            new { host = "db.example.test", database = "sh op", username = "agent" }, new { host = "db.example.test", database = "shop", username = "ag;ent" }, new { host = "db.example.test", database = "shop" },
            new { host = "db.example.test", database = "shop", username = "agent", port = 70000 }, new { host = "db.example.test", database = "shop", username = "agent", tls = false },
            new { host = "db.example.test", database = "shop", username = "agent", allowTables = new[] { "a b" } }, new { host = "db.example.test", database = "shop", username = "agent", allowTables = new[] { "a;drop" } },
            new { host = "db.example.test", database = "shop", username = "agent", denyTables = new[] { "*" } }, new { host = "db.example.test", database = "shop", username = "agent", maxRows = 0 },
            new { host = "db.example.test", database = "shop", username = "agent", timeoutSeconds = 500 }, new { host = "db.example.test", database = "shop", username = "agent", password = "inline" },
        })
            Assert.Equal(ErrorCodes.InvalidArgument, (await Create(config, Secret())).Error?.Code);
        Assert.True((await Create(good, Secret())).Ok);
        foreach (var local in new[] { "localhost", "127.0.0.1", "::1" })
            Assert.True((await b.AdminCallAsync("admin.connections.create", new { id = "l" + Array.IndexOf(new[] { "localhost", "127.0.0.1", "::1" }, local), type = "postgres", name = "Local " + local, config = new { host = local, database = "shop", username = "agent", tls = false }, secretBase64 = Secret() })).Ok, local);
        // The names are folded to lower case, which is how the reader sees every name.
        Assert.True((await b.AdminCallAsync("admin.connections.create", new { id = "mixed", type = "postgres", name = "Mixed", config = new { host = "db.example.test", database = "shop", username = "agent", allowTables = new[] { "Orders", "Shop.Items" }, denyTables = new[] { "Secret_Notes" } }, secretBase64 = Secret() })).Ok);
        var stored = (await b.AdminCallAsync("admin.connections.get", new { id = "mixed" })).Result!.Value.GetRawText();
        Assert.Contains("\"orders\"", stored);
        Assert.Contains("\"secret_notes\"", stored);
        Assert.DoesNotContain("pw-for-the-database", stored);
        // The secret is required, and a password of the wrong shape is no credential.
        Assert.False((await b.AdminCallAsync("admin.connections.create", new { id = "nosecret", type = "postgres", name = "None", config = good })).Ok);
        await using var noPassword = await ArrangeAsync(d, secret: Convert.ToBase64String(Encoding.UTF8.GetBytes("{\"password\":\"\"}")));
        Assert.Equal(ErrorCodes.CredentialUnavailable, (await Run(noPassword, "postgres_query", new { connection = Conn, sql = "SELECT 1" })).Code);
        await using var notJson = await ArrangeAsync(d, secret: Convert.ToBase64String(Encoding.UTF8.GetBytes("password")));
        Assert.Equal(ErrorCodes.CredentialUnavailable, (await Run(notJson, "postgres_query", new { connection = Conn, sql = "SELECT 1" })).Code);
        await using var extra = await ArrangeAsync(d, secret: Convert.ToBase64String(Encoding.UTF8.GetBytes("{\"password\":\"x\",\"surprise\":1}")));
        Assert.Equal(ErrorCodes.CredentialUnavailable, (await Run(extra, "postgres_query", new { connection = Conn, sql = "SELECT 1" })).Code);
        Assert.Empty(d.Runs);
    }

    [Fact]
    public async Task A_stored_authority_reaches_the_driver_and_a_test_reports_the_version_or_a_closed_reason()
    {
        var d = new FakeSqlDriver();
        await using var b = await ArrangeAsync(d, secret: Secret(ca: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"));
        var test = (await b.AdminCallAsync("admin.connections.test", new { id = Conn })).Result!.Value;
        Assert.True(test.GetProperty("ok").GetBoolean());
        Assert.Equal("16.2 (fake)", test.GetProperty("version").GetString());
        Assert.True(test.GetProperty("encrypted").GetBoolean());
        Assert.True(test.GetProperty("pinnedCa").GetBoolean());
        Assert.Contains("BEGIN CERTIFICATE", d.Targets.Last().Ca);
        Assert.DoesNotContain("pw-for-the-database", test.GetRawText());
        d.PingFails = new ToolException(ErrorCodes.CredentialUnavailable);
        var failed = (await b.AdminCallAsync("admin.connections.test", new { id = Conn })).Result!.Value;
        Assert.False(failed.GetProperty("ok").GetBoolean());
        Assert.Equal(ErrorCodes.CredentialUnavailable, failed.GetProperty("reason").GetString());
        // A driver's failure reaches the agent only as a closed code.
        await using var all = await ArrangeAsync(new ThrowingDriver(new ToolException(ErrorCodes.TrustFailure)), allowAll: true);
        Assert.Equal(ErrorCodes.TrustFailure, (await Run(all, "postgres_query", new { connection = Conn, sql = "SELECT 1" })).Code);
    }

    private sealed class ThrowingDriver(ToolException e) : ISqlDriver
    {
        public Task<string> PingAsync(SqlTarget target, CancellationToken ct) => Task.FromException<string>(e);
        public Task<SqlPlan> PlanAsync(SqlTarget target, string sql, IReadOnlyList<object?> parameters, CancellationToken ct) => Task.FromException<SqlPlan>(e);
        public Task<SqlRows> RunAsync(SqlTarget target, string sql, IReadOnlyList<object?> parameters, bool readOnly, int maxRows, CancellationToken ct) => Task.FromException<SqlRows>(e);
        public Task<IReadOnlyList<SqlColumn>> ColumnsAsync(SqlTarget target, CancellationToken ct) => Task.FromException<IReadOnlyList<SqlColumn>>(e);
    }

    [Fact]
    public void Remembering_adds_the_tables_a_statement_names_and_never_a_denied_one_or_nothing()
    {
        var c = new PostgresConnector();
        var config = c.NormalizeConfig(JsonSerializer.SerializeToElement(new { host = "db.example.test", database = "shop", username = "agent", allowTables = new[] { "orders" }, denyTables = new[] { "secret_notes" } }));
        var remembered = c.Remember(config, "query", JsonSerializer.SerializeToElement(new { sql = "SELECT * FROM public.refunds r JOIN orders o ON o.id = r.id" }));
        Assert.Equal(["orders", "public.refunds"], remembered.GetProperty("allowTables").EnumerateArray().Select(e => e.GetString()));
        Assert.Throws<ToolException>(() => c.Remember(config, "query", JsonSerializer.SerializeToElement(new { sql = "SELECT * FROM secret_notes" })));
        Assert.Throws<ToolException>(() => c.Remember(config, "query", JsonSerializer.SerializeToElement(new { sql = "SELECT 1" })));
        Assert.Throws<ToolException>(() => c.Remember(config, "query", JsonSerializer.SerializeToElement(new { sql = "DROP TABLE orders" })));
        Assert.Throws<ToolException>(() => c.Remember(config, "tables", JsonSerializer.SerializeToElement(new { })));
        Assert.Throws<ToolException>(() => c.Remember(config, "query", JsonSerializer.SerializeToElement(new { sql = "SELECT * FROM a; SELECT * FROM b" })));
    }
}
