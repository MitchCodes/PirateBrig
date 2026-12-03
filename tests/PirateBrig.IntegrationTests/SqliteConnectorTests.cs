using System.Text.Json;
using Microsoft.Data.Sqlite;
using PirateBrig.Broker.Connections;
using PirateBrig.Core;
using PirateBrig.Tests;

namespace PirateBrig.IntegrationTests;

/// <summary>The SQLite connector (ADR 029): what SQLite's authorizer says a statement touches decides the verdict.</summary>
public class SqliteConnectorTests : IDisposable
{
    private const string Agent = TestBroker.AgentPrincipal;
    private const string Conn = "db";
    private readonly string _work = Path.Combine(Path.GetTempPath(), "piratebrig-sqlitetests", Guid.NewGuid().ToString("N"));
    private string Db => Path.Combine(_work, "app.db");

    public SqliteConnectorTests()
    {
        Directory.CreateDirectory(_work);
        Exec("CREATE TABLE people (id INTEGER PRIMARY KEY, name TEXT NOT NULL);" +
             "INSERT INTO people (name) VALUES ('ada'), ('grace'), ('linus');" +
             "CREATE TABLE orders (id INTEGER PRIMARY KEY, item TEXT);" +
             "INSERT INTO orders (item) VALUES ('book');" +
             "CREATE TABLE secrets (id INTEGER PRIMARY KEY, token TEXT);" +
             "INSERT INTO secrets (token) VALUES ('hunter2');" +
             "CREATE VIEW v_secret AS SELECT token FROM secrets;" +
             "CREATE TABLE audit_log (id INTEGER PRIMARY KEY, note TEXT);" +
             "CREATE TRIGGER people_log AFTER INSERT ON people BEGIN INSERT INTO audit_log (note) VALUES (new.name); END;" +
             "CREATE TABLE blobs (id INTEGER PRIMARY KEY, data BLOB);" +
             "INSERT INTO blobs (data) VALUES (x'00ff10');");
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { Directory.Delete(_work, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private void Exec(string sql)
    {
        using var c = new SqliteConnection($"Data Source={Db};Pooling=False");
        c.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }

    private long Scalar(string sql)
    {
        using var c = new SqliteConnection($"Data Source={Db};Mode=ReadOnly;Pooling=False");
        c.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        return Convert.ToInt64(cmd.ExecuteScalar(), System.Globalization.CultureInfo.InvariantCulture);
    }

    private async Task<TestBroker> ArrangeAsync(string[]? allow = null, string[]? deny = null, bool allowAll = true, int maxRows = 200, int timeoutSeconds = 15)
    {
        var b = new TestBroker(o => o.DenialsPerMinute = 1000);
        b.Runtime.Security.AddPrincipal(Agent, TestBroker.CurrentSid);
        var created = await b.AdminCallAsync("admin.connections.create", new { id = Conn, type = "sqlite", name = "App db", config = new { path = Db, allowTables = allow ?? ["people", "orders"], denyTables = deny ?? ["secrets"], maxRows, timeoutSeconds } });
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
        return data!.Value;
    }

    [Fact]
    public async Task Listed_tables_run_other_tables_wait_for_a_human_and_denied_tables_are_refused_even_with_allow_all()
    {
        await using var b = await ArrangeAsync(allowAll: false);
        var ok = await Ok(b, "sqlite_query", new { connection = Conn, sql = "SELECT name FROM people WHERE id = ?1", parameters = new object[] { 2 } });
        Assert.Equal("done", ok.GetProperty("status").GetString());
        Assert.Equal("grace", ok.GetProperty("result").GetProperty("rows")[0][0].GetString());
        // A table that is neither allowed nor denied asks.
        Assert.Equal("approval_required", (await Ok(b, "sqlite_query", new { connection = Conn, sql = "SELECT item FROM orders JOIN blobs ON blobs.id = orders.id" })).GetProperty("status").GetString());
        // A denied table is refused, alone or joined to an allowed one.
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "sqlite_query", new { connection = Conn, sql = "SELECT token FROM secrets" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "sqlite_query", new { connection = Conn, sql = "SELECT p.name, s.token FROM people p, secrets s" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "approval_request", new { connection = Conn, operation = "query", arguments = new { sql = "SELECT token FROM secrets" }, reason = "please" })).Code);
    }

    [Fact]
    public async Task A_view_or_trigger_cannot_reach_a_denied_table_indirectly()
    {
        await using var b = await ArrangeAsync(deny: ["secrets", "audit_log"]);
        // A view over a denied table.
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "sqlite_query", new { connection = Conn, sql = "SELECT * FROM v_secret" })).Code);
        // An insert whose trigger writes to a denied table.
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "sqlite_execute", new { connection = Conn, sql = "INSERT INTO people (name) VALUES (?1)", parameters = new object[] { "mallory" } })).Code);
        Assert.Equal(3, Scalar("SELECT count(*) FROM people"));
        Assert.Equal(0, Scalar("SELECT count(*) FROM audit_log"));
        // Quoting and case do not change what is touched.
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "sqlite_query", new { connection = Conn, sql = "SELECT token FROM \"SECRETS\"" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "sqlite_query", new { connection = Conn, sql = "SELECT token FROM main.[Secrets]" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "sqlite_query", new { connection = Conn, sql = "WITH s AS (SELECT * FROM secrets) SELECT * FROM s" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "sqlite_query", new { connection = Conn, sql = "SELECT (SELECT token FROM secrets) AS t" })).Code);
    }

    [Fact]
    public async Task One_statement_per_call_however_the_second_is_hidden()
    {
        await using var b = await ArrangeAsync();
        string[] sql =
        [
            "SELECT 1; DROP TABLE people", "SELECT 1;DROP TABLE people;", "SELECT 1 /* x */; DROP TABLE people", "SELECT 1 -- x\n; DROP TABLE people", "SELECT 1;\n\nDELETE FROM people", ";SELECT 1", "", "   ", "-- only a comment", "SELEC 1",
        ];
        foreach (var s in sql)
        {
            var (code, _) = await Run(b, "sqlite_query", new { connection = Conn, sql = s.Length == 0 ? " " : s });
            // A leading semicolon is not a second statement, but the statement then does not begin with a keyword, so it is refused as well.
            Assert.True(code is ErrorCodes.InvalidArgument || (s == ";SELECT 1" && code == ErrorCodes.PolicyDenied), $"'{s}' gave {code ?? "success"}");
        }
        Assert.Equal(3, Scalar("SELECT count(*) FROM people"));
        // A trailing semicolon or comment is not a second statement.
        Assert.Equal("done", (await Ok(b, "sqlite_query", new { connection = Conn, sql = "SELECT count(*) FROM people; -- done" })).GetProperty("status").GetString());
    }

    [Fact]
    public async Task Each_operation_runs_only_its_own_kind_of_statement_and_never_pragma_attach_or_vacuum()
    {
        await using var b = await ArrangeAsync(allow: ["*"]);
        var other = Path.Combine(_work, "copy.db");
        (string Tool, string Sql)[] refused =
        [
            ("sqlite_query", "INSERT INTO people (name) VALUES ('x')"), ("sqlite_query", "DELETE FROM people"), ("sqlite_query", "DROP TABLE people"), ("sqlite_query", "CREATE TABLE t (a)"),
            ("sqlite_execute", "DROP TABLE people"), ("sqlite_execute", "CREATE TABLE t (a)"), ("sqlite_execute", "ALTER TABLE people ADD COLUMN x"),
            ("sqlite_query", "PRAGMA table_info(people)"), ("sqlite_schema", "PRAGMA writable_schema = 1"), ("sqlite_schema", "PRAGMA journal_mode = off"),
            ("sqlite_schema", $"ATTACH DATABASE '{other.Replace("'", "''", StringComparison.Ordinal)}' AS other"), ("sqlite_schema", "DETACH DATABASE other"),
            ("sqlite_query", $"VACUUM INTO '{other.Replace("'", "''", StringComparison.Ordinal)}'"), ("sqlite_schema", $"VACUUM INTO '{other.Replace("'", "''", StringComparison.Ordinal)}'"), ("sqlite_schema", "VACUUM"),
            ("sqlite_schema", "BEGIN"), ("sqlite_schema", "COMMIT"), ("sqlite_schema", "SAVEPOINT a"), ("sqlite_schema", "REINDEX"), ("sqlite_schema", "ANALYZE"),
            ("sqlite_query", "EXPLAIN SELECT 1"), ("sqlite_schema", "CREATE VIRTUAL TABLE v USING fts5(a)"),
            ("sqlite_query", "SELECT load_extension('x')"), ("sqlite_query", "SELECT readfile('/etc/passwd')"), ("sqlite_schema", "SELECT writefile('x', 'y')"),
        ];
        foreach (var (tool, sql) in refused)
        {
            var (code, _) = await Run(b, tool, new { connection = Conn, sql });
            Assert.True(code is ErrorCodes.PolicyDenied or ErrorCodes.InvalidArgument, $"{tool} '{sql}' gave {code ?? "success"}");
        }
        Assert.False(File.Exists(other));
        Assert.Equal(3, Scalar("SELECT count(*) FROM people"));
        Assert.Equal(0, Scalar("SELECT count(*) FROM sqlite_master WHERE name IN ('t', 'v', 'other')"));
    }

    [Fact]
    public async Task Values_travel_as_parameters_so_text_cannot_become_sql()
    {
        await using var b = await ArrangeAsync();
        const string attack = "x'); DROP TABLE people; --";
        var r = await Ok(b, "sqlite_execute", new { connection = Conn, sql = "INSERT INTO orders (item) VALUES (?1)", parameters = new object[] { attack } });
        Assert.Equal(1, r.GetProperty("result").GetProperty("rowsAffected").GetInt32());
        var read = await Ok(b, "sqlite_query", new { connection = Conn, sql = "SELECT item FROM orders WHERE id > 1" });
        Assert.Equal(attack, read.GetProperty("result").GetProperty("rows")[0][0].GetString());
        Assert.Equal(3, Scalar("SELECT count(*) FROM people"));
        // Wrong number or kind of parameters is refused before anything runs.
        Assert.Equal(ErrorCodes.InvalidArgument, (await Run(b, "sqlite_query", new { connection = Conn, sql = "SELECT 1", parameters = new object[] { new { a = 1 } } })).Code);
    }

    [Fact]
    public async Task Writes_and_schema_changes_work_inside_what_is_allowed()
    {
        await using var b = await ArrangeAsync(deny: ["secrets"], allow: ["*"]);
        Assert.Equal(1, (await Ok(b, "sqlite_execute", new { connection = Conn, sql = "UPDATE orders SET item = ?1 WHERE id = 1", parameters = new object[] { "pen" } })).GetProperty("result").GetProperty("rowsAffected").GetInt32());
        Assert.Equal(1, Scalar("SELECT count(*) FROM orders WHERE item = 'pen'"));
        Assert.Equal("done", (await Ok(b, "sqlite_schema", new { connection = Conn, sql = "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)" })).GetProperty("status").GetString());
        Assert.Equal(1, Scalar("SELECT count(*) FROM sqlite_master WHERE name = 'notes'"));
        // Dropping or altering a denied table is refused like any other use of it.
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "sqlite_schema", new { connection = Conn, sql = "DROP TABLE secrets" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "sqlite_schema", new { connection = Conn, sql = "ALTER TABLE secrets ADD COLUMN x TEXT" })).Code);
        Assert.Equal(ErrorCodes.PolicyDenied, (await Run(b, "sqlite_schema", new { connection = Conn, sql = "CREATE INDEX i ON secrets (token)" })).Code);
        Assert.Equal(1, Scalar("SELECT count(*) FROM secrets"));
        // A constraint failure is a refusal of the statement, with no text from the database.
        var r = await b.CallAsync("sqlite_execute", JsonSerializer.Serialize(new { connection = Conn, sql = "INSERT INTO people (name) VALUES (NULL)" }, StrictJson.Output));
        Assert.False(r.Ok);
        Assert.Equal(ErrorCodes.PreconditionFailed, r.Error!.Code);
        Assert.DoesNotContain("NOT NULL", r.Error.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Results_are_bounded_and_blobs_come_back_as_base64()
    {
        await using var b = await ArrangeAsync(maxRows: 2);
        var r = (await Ok(b, "sqlite_query", new { connection = Conn, sql = "SELECT id, name FROM people ORDER BY id" })).GetProperty("result");
        Assert.Equal(2, r.GetProperty("rows").GetArrayLength());
        Assert.True(r.GetProperty("truncated").GetBoolean());
        Assert.Equal(["id", "name"], r.GetProperty("columns").EnumerateArray().Select(e => e.GetString()));

        await using var b2 = await ArrangeAsync(allow: ["blobs", "people"]);
        var blob = (await Ok(b2, "sqlite_query", new { connection = Conn, sql = "SELECT data FROM blobs" })).GetProperty("result").GetProperty("rows")[0][0];
        Assert.Equal(Convert.ToBase64String([0x00, 0xff, 0x10]), blob.GetProperty("base64").GetString());
        var big = await Ok(b2, "sqlite_query", new { connection = Conn, sql = "SELECT hex(zeroblob(5000)) AS h" });
        Assert.EndsWith("[truncated]", big.GetProperty("result").GetProperty("rows")[0][0].GetString());
    }

    [Fact]
    public async Task A_runaway_query_is_stopped_by_the_time_limit()
    {
        await using var b = await ArrangeAsync(timeoutSeconds: 1);
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var (code, _) = await Run(b, "sqlite_query", new { connection = Conn, sql = "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT count(*) FROM c" });
        Assert.Equal(ErrorCodes.Timeout, code);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(20), $"took {sw.Elapsed}");
    }

    [Fact]
    public async Task Bad_configurations_are_rejected_and_the_database_is_never_created()
    {
        await using var b = new TestBroker();
        async Task<IpcResponse> Create(object config) => await b.AdminCallAsync("admin.connections.create", new { id = "bad", type = "sqlite", name = "Bad", config });
        var missing = Path.Combine(_work, "missing.db");
        foreach (var config in new object[]
        {
            new { path = "relative.db" }, new { path = missing }, new { path = Db, allowTables = new[] { "bad name" } }, new { path = Db, allowTables = new[] { "a;b" } },
            new { path = Db, denyTables = new[] { "*" } }, new { path = Db, maxRows = 0 }, new { path = Db, maxRows = SqliteConnector.HardMaxRows + 1 }, new { path = Db, timeoutSeconds = 0 }, new { path = Db, surprise = 1 },
        })
            Assert.Equal(ErrorCodes.InvalidArgument, (await Create(config)).Error?.Code);
        Assert.False(File.Exists(missing));
        Assert.True((await Create(new { path = Db, allowTables = new[] { "People", "orders" } })).Ok);
    }

    [Fact]
    public void Remembering_a_statement_allows_the_tables_it_touched()
    {
        var c = new SqliteConnector();
        var config = c.NormalizeConfig(JsonSerializer.SerializeToElement(new { path = Db, allowTables = new[] { "people" }, denyTables = new[] { "secrets" } }));
        var remembered = c.Remember(config, "query", JsonSerializer.SerializeToElement(new { sql = "SELECT * FROM orders" }));
        Assert.Equal(["orders", "people"], remembered.GetProperty("allowTables").EnumerateArray().Select(e => e.GetString()));
        Assert.Equal(["secrets"], remembered.GetProperty("denyTables").EnumerateArray().Select(e => e.GetString()));
        // A denied table is never turned into an allow rule.
        Assert.Throws<ToolException>(() => c.Remember(config, "query", JsonSerializer.SerializeToElement(new { sql = "SELECT * FROM secrets" })));
    }
}
