using PirateBrig.Broker.Connections.Sql;
using PirateBrig.Core;

namespace PirateBrig.UnitTests;

/// <summary>The SQL reader and the rules that judge a statement by its text (ADR 029). These are the first of several layers; the engine's plan and its own permissions are the others.</summary>
public class SqlRulesTests
{
    private static SqlStatement Parse(string sql, Dialect d = Dialect.Postgres) => SqlRules.Analyze(sql, d);
    private static string[] Tables(string sql, Dialect d = Dialect.Postgres) => Parse(sql, d).Relations.Select(r => string.Join('.', r)).Order(StringComparer.Ordinal).ToArray();
    private static void Rejects(string sql, Dialect d = Dialect.Postgres) => Assert.Equal(ErrorCodes.InvalidArgument, Assert.Throws<ToolException>(() => Parse(sql, d)).Code);

    [Theory]
    [InlineData("SELECT id, name FROM users WHERE id = $1")]
    [InlineData("select 1;")]
    [InlineData("SELECT 'a;b' AS x FROM t -- trailing comment")]
    [InlineData("SELECT $$x;y$$ AS v")]
    [InlineData("SELECT $tag$ ' ; $tag$")]
    [InlineData("/* leading */ SELECT 1 /* nested /* inner */ still comment */")]
    [InlineData("SELECT 1; -- nothing after the semicolon but a comment")]
    [InlineData("SELECT \"Mixed Case\" FROM \"Schema\".\"Table\"")]
    [InlineData("SELECT 'it''s' FROM t")]
    [InlineData("SELECT 1e10, 1.5, .5, 2 FROM t")]
    [InlineData("SELECT a[1] FROM t")]
    public void Ordinary_statements_are_read_in_postgres(string sql) => Assert.NotNull(Parse(sql));

    [Theory]
    [InlineData("SELECT 1; SELECT 2")]
    [InlineData("SELECT 1;;")]
    [InlineData("SELECT 1 -- c\n; SELECT 2")]
    [InlineData(";")]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("-- only a comment")]
    [InlineData("SELECT 'a\\' FROM t")]
    [InlineData("SELECT E'x' FROM t")]
    [InlineData("SELECT e'x' FROM t")]
    [InlineData("SELECT U&'x' FROM t")]
    [InlineData("SELECT 'unterminated")]
    [InlineData("SELECT \"unterminated")]
    [InlineData("SELECT /* open")]
    [InlineData("SELECT $$ open")]
    [InlineData("SELECT $x")]
    [InlineData("SELECT (1")]
    [InlineData("SELECT 1)")]
    [InlineData("SELECT ü FROM t")]
    [InlineData("SELECT 1\0")]
    [InlineData("SELECT 1 \U0000200b")]
    [InlineData("SELECT 1 \U0000202e")]
    [InlineData("SELECT 1 \U00002028 SELECT 2")]
    [InlineData("SELECT '\u0007'")]
    [InlineData("SELECT 1 {")]
    public void Statements_the_reader_will_not_read_are_refused_in_postgres(string sql) => Rejects(sql);

    [Fact]
    public void A_string_cannot_hide_a_second_statement_or_a_comment_cannot_hide_code()
    {
        Assert.Equal(["t"], Tables("SELECT 'x; DROP TABLE y' FROM t"));
        Assert.DoesNotContain("drop", Parse("SELECT 'x; DROP TABLE y' FROM t").Words);
        Assert.DoesNotContain("drop", Parse("SELECT 1 /* DROP TABLE y */ FROM t").Words);
        Assert.DoesNotContain("drop", Parse("SELECT 1 -- DROP TABLE y\nFROM t").Words);
        Assert.Contains("drop", Parse("SELECT 1 FROM t WHERE x = (SELECT 1 FROM (DROP TABLE y) q)").Words);
        // A word in a quoted name is still a name to the denied-table scan, and case does not hide it.
        Assert.Contains("secret", Parse("SELECT \"SeCrEt\" FROM t").Names);
    }

    [Fact]
    public void Mysql_quirks_are_resolved_by_refusing_what_depends_on_server_settings()
    {
        Assert.NotNull(Parse("SELECT `a``b` FROM `db`.`t` WHERE x = ? # note", Dialect.MySql));
        Assert.NotNull(Parse("SELECT 1 -- note\n", Dialect.MySql));
        // "--x" is two minus signs and a word to MySQL, not a comment: it is read as code.
        Assert.Contains("x", Parse("SELECT 1 --x", Dialect.MySql).Words);
        Rejects("SELECT /*! DROP TABLE t */ 1", Dialect.MySql);
        Rejects("SELECT /*+ SET_VAR(sql_mode='x') */ 1", Dialect.MySql);
        Rejects("SELECT /*M! x */ 1", Dialect.MySql);
        Rejects("SELECT @x", Dialect.MySql);
        Rejects("SELECT @@version", Dialect.MySql);
        Rejects("SELECT 'a\\' OR 1=1 -- ' FROM t", Dialect.MySql);
        Assert.Equal(1, Parse("SELECT ? FROM t", Dialect.MySql).Parameters);
        // # is a comment in MySQL and an operator in PostgreSQL.
        Assert.DoesNotContain("note", Parse("SELECT 1 # note", Dialect.MySql).Words);
    }

    [Fact]
    public void Sql_server_quoting_is_read_as_the_server_reads_it()
    {
        var s = Parse("SELECT [a]]b] FROM [dbo].[Orders] WHERE x = @p1", Dialect.SqlServer);
        Assert.Contains("a]b", s.Names);
        Assert.Equal(["dbo.orders"], s.Relations.Select(r => string.Join('.', r)));
        Assert.Equal(1, s.Parameters);
        Assert.Equal(["#tmp"], Tables("SELECT * FROM #tmp", Dialect.SqlServer));
        Assert.NotNull(Parse("SELECT 1 /* a /* nested */ b */", Dialect.SqlServer));
        Rejects("SELECT [unterminated", Dialect.SqlServer);
        Rejects("SELECT ]", Dialect.SqlServer);
        Rejects("SELECT 1 `x`", Dialect.SqlServer);
    }

    [Fact]
    public void The_tables_a_statement_names_are_found_after_from_join_into_update_and_in_lists()
    {
        Assert.Equal(["customers", "public.orders"], Tables("SELECT * FROM public.orders o JOIN customers c ON c.id = o.cid"));
        Assert.Equal(["a", "b"], Tables("SELECT * FROM a, b WHERE a.id = b.id"));
        Assert.Equal(["a", "b", "c"], Tables("SELECT * FROM a AS x, b y, c WHERE 1 = 1"));
        Assert.Equal(["t"], Tables("INSERT INTO t (a, b) VALUES (1, 2)"));
        Assert.Equal(["t", "u"], Tables("INSERT INTO t SELECT * FROM u"));
        Assert.Equal(["t"], Tables("UPDATE t SET a = 1 WHERE b = 2"));
        Assert.Equal(["t"], Tables("DELETE FROM t WHERE a = 1"));
        Assert.Equal(["t"], Tables("WITH x AS (SELECT * FROM t) SELECT * FROM x"));
        Assert.Equal(["t"], Tables("SELECT * FROM (SELECT * FROM t) s"));
        Assert.Empty(Tables("SELECT * FROM generate_series(1, 3) g"));
        Assert.Empty(Tables("SELECT 1"));
        Assert.Equal(["t"], Tables("SELECT * FROM t FOR UPDATE"));
        Assert.Equal(["t"], Tables("SELECT * FROM ONLY t"));
        Assert.Equal(["t", "y"], Tables("CREATE TABLE t (a int REFERENCES y(id))"));
        Assert.Equal(["t"], Tables("CREATE INDEX i ON t (a)"));
        Assert.Equal(["a", "b"], Tables("DROP TABLE IF EXISTS a, b"));
        Assert.Equal(["t"], Tables("TRUNCATE TABLE t"));
        Assert.Equal(["t"], Tables("ALTER TABLE t ADD COLUMN c int"));
        Assert.Equal(["db.t", "u"], Tables("SELECT * FROM `db`.`t` JOIN u USING (id)", Dialect.MySql));
        Assert.Equal(["a", "b"], Tables("UPDATE a, b SET a.x = b.x WHERE a.id = b.id", Dialect.MySql));
        // A quoted name is the name, case folded.
        Assert.Equal(["schema.table"], Tables("SELECT * FROM \"Schema\".\"Table\""));
    }

    [Theory]
    [InlineData("query", "INSERT INTO t VALUES (1)")]
    [InlineData("query", "DELETE FROM t")]
    [InlineData("query", "WITH x AS (DELETE FROM t RETURNING *) SELECT * FROM x")]
    [InlineData("query", "SELECT * INTO newtable FROM t")]
    [InlineData("query", "SELECT * FROM t FOR UPDATE")]
    [InlineData("query", "SELECT pg_read_file('/etc/passwd')")]
    [InlineData("query", "SELECT \"pg_read_file\"('/etc/passwd')")]
    [InlineData("query", "SELECT * FROM pg_catalog.pg_shadow")]
    [InlineData("query", "SELECT * FROM information_schema.tables")]
    [InlineData("query", "SELECT lo_import('/etc/passwd')")]
    [InlineData("query", "SELECT * FROM dblink('host=x', 'select 1') AS t(a int)")]
    [InlineData("query", "SELECT pg_sleep(100)")]
    [InlineData("query", "SELECT set_config('a', 'b', false)")]
    [InlineData("query", "SELECT nextval('s')")]
    [InlineData("query", "EXPLAIN SELECT 1")]
    [InlineData("query", "COPY t TO PROGRAM 'id'")]
    [InlineData("query", "CALL p()")]
    [InlineData("query", "DO $$ BEGIN END $$")]
    [InlineData("query", "SET ROLE postgres")]
    [InlineData("query", "GRANT ALL ON t TO x")]
    [InlineData("execute", "SELECT 1")]
    [InlineData("execute", "DROP TABLE t")]
    [InlineData("execute", "TRUNCATE t")]
    [InlineData("execute", "CREATE TABLE t (a int)")]
    [InlineData("execute", "INSERT INTO t SELECT pg_ls_dir('/')")]
    [InlineData("execute", "UPDATE pg_authid SET rolsuper = true")]
    [InlineData("schema", "CREATE FUNCTION f() RETURNS int AS $$ SELECT 1 $$ LANGUAGE sql")]
    [InlineData("schema", "CREATE USER x PASSWORD 'y'")]
    [InlineData("schema", "CREATE ROLE x")]
    [InlineData("schema", "CREATE EXTENSION dblink")]
    [InlineData("schema", "CREATE TRIGGER x BEFORE INSERT ON t EXECUTE FUNCTION f()")]
    [InlineData("schema", "DROP DATABASE d")]
    [InlineData("schema", "DROP SCHEMA s CASCADE")]
    [InlineData("schema", "ALTER SYSTEM SET x = 1")]
    [InlineData("schema", "ALTER USER x SUPERUSER")]
    [InlineData("schema", "GRANT ALL ON t TO x")]
    [InlineData("schema", "INSERT INTO t VALUES (1)")]
    [InlineData("schema", "SELECT 1")]
    public void A_statement_of_another_kind_or_with_a_forbidden_name_is_refused_outright(string operation, string sql)
    {
        var s = Parse(sql);
        Assert.NotNull(SqlRules.Refusal(s, operation, sql, Dialect.Postgres));
    }

    [Theory]
    [InlineData("query", "SELECT id, replace(name, 'a', 'b') FROM t WHERE x = $1 ORDER BY id LIMIT 10")]
    [InlineData("query", "WITH x AS (SELECT * FROM t) SELECT * FROM x")]
    [InlineData("query", "SELECT count(*), max(created_at) FROM orders GROUP BY status HAVING count(*) > 1")]
    [InlineData("query", "SELECT a FROM t UNION SELECT a FROM u")]
    [InlineData("execute", "INSERT INTO t (a) VALUES ($1) ON CONFLICT (a) DO UPDATE SET a = excluded.a RETURNING id")]
    [InlineData("execute", "UPDATE t SET a = $1 WHERE id = $2")]
    [InlineData("execute", "DELETE FROM t WHERE id = $1")]
    [InlineData("execute", "WITH x AS (SELECT 1) INSERT INTO t SELECT * FROM x")]
    [InlineData("schema", "CREATE TABLE IF NOT EXISTS t (a int PRIMARY KEY, b text)")]
    [InlineData("schema", "CREATE TEMP TABLE t (a int)")]
    [InlineData("schema", "CREATE UNIQUE INDEX CONCURRENTLY i ON t (a)")]
    [InlineData("schema", "CREATE OR REPLACE VIEW v AS SELECT * FROM t")]
    [InlineData("schema", "ALTER TABLE t ADD COLUMN c int")]
    [InlineData("schema", "ALTER TABLE t ADD FOREIGN KEY (a) REFERENCES u (id) ON DELETE CASCADE ON UPDATE CASCADE")]
    [InlineData("schema", "DROP TABLE IF EXISTS t")]
    [InlineData("schema", "DROP INDEX i")]
    [InlineData("schema", "DROP VIEW v")]
    [InlineData("schema", "CREATE SEQUENCE s")]
    [InlineData("schema", "TRUNCATE TABLE t")]
    public void Ordinary_statements_of_the_right_kind_pass_the_text_rules(string operation, string sql) => Assert.Null(SqlRules.Refusal(Parse(sql), operation, sql, Dialect.Postgres));

    [Fact]
    public void Mysql_and_sql_server_specific_dangers_are_refused()
    {
        foreach (var sql in new[] { "SELECT * FROM t INTO OUTFILE '/tmp/x'", "SELECT LOAD_FILE('/etc/passwd')", "SELECT SLEEP(10)", "SELECT BENCHMARK(1000000, MD5('a'))", "SELECT GET_LOCK('a', 10)", "SELECT * FROM mysql.user", "SELECT * FROM performance_schema.threads", "SELECT 1 INTO DUMPFILE '/tmp/x'" })
            Assert.NotNull(SqlRules.Refusal(Parse(sql, Dialect.MySql), "query", sql, Dialect.MySql));
        foreach (var sql in new[] { "SELECT * FROM OPENROWSET('SQLNCLI', 'x', 'select 1')", "SELECT * FROM sys.sql_logins", "SELECT * FROM master.dbo.sysdatabases", "SELECT * FROM msdb.dbo.sysjobs", "SELECT * FROM sysobjects", "SELECT 1 FROM OPENQUERY(srv, 'select 1')", "SELECT * INTO #t FROM u", "WAITFOR DELAY '00:01:00'", "SELECT xp_cmdshell('dir')", "SELECT sp_who()" })
            Assert.NotNull(SqlRules.Refusal(Parse(sql, Dialect.SqlServer), "query", sql, Dialect.SqlServer));
        Assert.Null(SqlRules.Refusal(Parse("SELECT TOP 5 * FROM [dbo].[Orders] WHERE id = @p1", Dialect.SqlServer), "query", "SELECT TOP 5 * FROM [dbo].[Orders] WHERE id = @p1", Dialect.SqlServer));
        // EXEC is not a first word for any operation.
        foreach (var op in new[] { "query", "execute", "schema" })
            Assert.NotNull(SqlRules.Refusal(Parse("EXEC sp_who", Dialect.SqlServer), op, "EXEC sp_who", Dialect.SqlServer));
    }

    [Fact]
    public void A_denied_table_is_found_wherever_the_name_appears_and_an_allowed_one_matches_by_name_or_schema()
    {
        string[] deny = ["secret_notes", "private.users"];
        Assert.True(SqlRules.NamesDenied(Parse("SELECT * FROM secret_notes"), deny));
        Assert.True(SqlRules.NamesDenied(Parse("SELECT * FROM \"Secret_Notes\""), deny));
        Assert.True(SqlRules.NamesDenied(Parse("SELECT * FROM public.secret_notes"), deny));
        Assert.True(SqlRules.NamesDenied(Parse("SELECT secret_notes.a FROM t, secret_notes"), deny));
        Assert.True(SqlRules.NamesDenied(Parse("SELECT * FROM users"), deny));                      // an unqualified name could be in the denied schema
        Assert.True(SqlRules.NamesDenied(Parse("SELECT [secret_notes] FROM t", Dialect.SqlServer), deny));
        Assert.False(SqlRules.NamesDenied(Parse("SELECT * FROM notes"), deny));
        Assert.False(SqlRules.NamesDenied(Parse("SELECT 'secret_notes' FROM t"), deny));            // a string is not a name

        string[] allow = ["orders", "shop.customers"];
        Assert.True(SqlRules.RelationListed(["orders"], allow));
        Assert.True(SqlRules.RelationListed(["public", "orders"], allow));
        Assert.True(SqlRules.RelationListed(["shop", "customers"], allow));
        Assert.True(SqlRules.RelationListed(["customers"], allow));           // text alone: the plan decides precisely
        Assert.False(SqlRules.RelationListed(["other", "customers"], allow));
        Assert.False(SqlRules.RelationListed(["items"], allow));
        Assert.True(SqlRules.RelationListed(["anything"], ["*"]));
        // The plan names the schema: a plan relation matches only precisely.
        Assert.True(SqlRules.PlanRelationListed("public", "orders", allow));
        Assert.True(SqlRules.PlanRelationListed("shop", "customers", allow));
        Assert.False(SqlRules.PlanRelationListed("other", "customers", allow));
        Assert.True(SqlRules.PlanRelationDenied("private", "users", deny));
        Assert.False(SqlRules.PlanRelationDenied("public", "users", deny));
        Assert.True(SqlRules.PlanRelationDenied("public", "secret_notes", deny));
    }
}
