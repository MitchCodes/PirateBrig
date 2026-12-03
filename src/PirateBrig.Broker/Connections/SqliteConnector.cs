using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Data.Sqlite;
using PirateBrig.Core;
using SQLitePCL;

namespace PirateBrig.Broker.Connections;

/// <summary>
/// One SQLite database file (ADR 029). Unlike a text-matching rule, the boundary here is SQLite's own authorizer: while a
/// statement is compiled, SQLite reports every table it reads or writes (including through views and triggers) and every
/// kind of action it performs. The connector decides from that report, not from the SQL text:
///  - exactly one statement per call;
///  - "query" is opened read-only and may only read; "execute" may also insert, update and delete; "schema" may also
///    create, alter and drop tables, indexes, views and triggers;
///  - ATTACH, DETACH, PRAGMA, transactions, virtual tables and file or extension functions are never allowed;
///  - a statement that touches a denied table is blocked; one that touches a table not on the allow list asks.
/// The SQL is checked when the call arrives and again, with the same authorizer enforcing, when it runs.
///
/// What it does not do: limit how much work a permitted query does beyond a row limit and a time limit, or protect data in
/// a table on the allow list from a permitted write. Use a separate, narrower database file where that matters.
/// </summary>
public sealed class SqliteConnector : IConnector, IRememberable, IDescribable
{
    public string Type => "sqlite";
    public string Title => "SQLite database";
    public string Description => "Run SQL against one SQLite file. The tables each statement touches are checked by SQLite itself.";
    public bool RequiresSecret => false;

    public const int MaxSqlChars = 10_000;
    public const int MaxParameters = 100;
    public const int DefaultMaxRows = 200;
    public const int HardMaxRows = 5000;
    public const int MaxCellChars = 4096;
    private static readonly Regex TableName = new("^[A-Za-z_][A-Za-z0-9_]{0,63}\\z", RegexOptions.CultureInvariant | RegexOptions.Compiled, TimeSpan.FromMilliseconds(50));

    // Authorizer action codes (sqlite3.h).
    private const int CreateIndex = 1, CreateTable = 2, CreateTempIndex = 3, CreateTempTable = 4, CreateTempTrigger = 5, CreateTempView = 6, CreateTrigger = 7, CreateView = 8, Delete = 9,
        DropIndex = 10, DropTable = 11, DropTempIndex = 12, DropTempTable = 13, DropTempTrigger = 14, DropTempView = 15, DropTrigger = 16, DropView = 17, Insert = 18,
        Pragma = 19, ReadColumn = 20, Select = 21, Update = 23, AlterTable = 26, Reindex = 27, FunctionCall = 31, Recursive = 33;

    private static readonly int[] ReadActions = [Select, ReadColumn, FunctionCall, Recursive];
    private static readonly int[] WriteActions = [Select, ReadColumn, FunctionCall, Recursive, Insert, Update, Delete];
    private static readonly int[] SchemaActions = [Select, ReadColumn, FunctionCall, Recursive, Insert, Update, Delete,
        CreateIndex, CreateTable, CreateTempIndex, CreateTempTable, CreateTempTrigger, CreateTempView, CreateTrigger, CreateView,
        DropIndex, DropTable, DropTempIndex, DropTempTable, DropTempTrigger, DropTempView, DropTrigger, DropView, AlterTable, Reindex];
    private static readonly HashSet<string> ForbiddenFunctions = new(StringComparer.OrdinalIgnoreCase) { "load_extension", "readfile", "writefile", "edit", "fts3_tokenizer", "zipfile" };

    public IReadOnlyList<OperationDef> Operations { get; } =
    [
        new("query", "Run a read-only query", "Run one SELECT statement. Use ?1, ?2, ... for values and pass them in parameters.", Args(), Risk.Read, true),
        new("execute", "Insert, update or delete rows", "Run one INSERT, UPDATE or DELETE statement.", Args(), Risk.Write, false),
        new("schema", "Change the schema", "Run one CREATE, ALTER or DROP statement for a table, index, view or trigger.", Args(), Risk.Destructive, false),
    ];

    private static JsonElement Args() => Schema.Element(Schema.Obj(["sql"],
        ("sql", Schema.Str(MaxSqlChars, "One SQL statement. Values go in parameters, referenced as ?1, ?2, ...")),
        ("parameters", Schema.Arr(new System.Text.Json.Nodes.JsonObject { ["type"] = new System.Text.Json.Nodes.JsonArray("string", "number", "boolean", "null") }, MaxParameters))));

    private sealed record Config(string? Path = null, IReadOnlyList<string>? AllowTables = null, IReadOnlyList<string>? DenyTables = null, int MaxRows = DefaultMaxRows, int TimeoutSeconds = 15);
    private sealed record SqlArgs(string Sql, IReadOnlyList<JsonElement>? Parameters = null);

    private static Config Read(JsonElement config) => StrictJson.Read<Config>(config, "config");

    // ---------- configuration ----------

    public JsonElement NormalizeConfig(JsonElement config)
    {
        Config c;
        try { c = Read(config); } catch (ToolException) { throw new ConnectionConfigException(["config: invalid"]); }
        var errors = new List<string>();
        string? path = null;
        if (string.IsNullOrWhiteSpace(c.Path) || c.Path.Length > 1024 || c.Path.Contains('\0', StringComparison.Ordinal) || !System.IO.Path.IsPathFullyQualified(c.Path)) errors.Add("path: an absolute path to the database file");
        else
        {
            path = System.IO.Path.GetFullPath(c.Path);
            if (!File.Exists(path)) errors.Add("path: the database file does not exist (it is never created)");
            else if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) errors.Add("path: must not be a link");
        }
        var allow = Tables(c.AllowTables, "allowTables", errors, allowStar: true);
        var deny = Tables(c.DenyTables, "denyTables", errors, allowStar: false);
        if (c.MaxRows is < 1 or > HardMaxRows) errors.Add($"maxRows: 1 to {HardMaxRows}");
        if (c.TimeoutSeconds is < 1 or > 120) errors.Add("timeoutSeconds: 1 to 120");
        if (errors.Count > 0) throw new ConnectionConfigException(errors.Distinct().ToList());
        return JsonSerializer.SerializeToElement(new { path, allowTables = allow, denyTables = deny, maxRows = c.MaxRows, timeoutSeconds = c.TimeoutSeconds });
    }

    private static List<string> Tables(IReadOnlyList<string>? list, string field, List<string> errors, bool allowStar)
    {
        var result = new List<string>();
        foreach (var t in list ?? [])
        {
            if ((allowStar && t == "*") || (t is not null && t.Length <= 64 && TableName.IsMatch(t))) result.Add(t.ToLowerInvariant());
            else errors.Add($"{field}: table names are letters, digits and _" + (allowStar ? ", or * for all" : ""));
        }
        if (result.Count > 500) errors.Add($"{field}: at most 500 names");
        return result.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
    }

    private static SqliteConnection Open(string path, bool writable)
    {
        var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Mode = writable ? SqliteOpenMode.ReadWrite : SqliteOpenMode.ReadOnly, Pooling = false }.ToString());
        conn.Open();
        return conn;
    }

    // ---------- analysis ----------

    private sealed record Analysis(HashSet<string> Tables, HashSet<int> Actions, HashSet<string> Functions);

    /// <summary>Compiles (never runs) the statement on a read-only connection and records what SQLite says it would touch.</summary>
    private static Analysis Analyze(string path, string sql)
    {
        var tables = new HashSet<string>(StringComparer.Ordinal);
        var actions = new HashSet<int>();
        var functions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using var conn = Open(path, writable: false);
        raw.sqlite3_set_authorizer(conn.Handle, (_, code, p0, p1, _, _) =>
        {
            actions.Add(code);
            var a = p0.utf8_to_string() ?? "";
            var b = p1.utf8_to_string() ?? "";
            switch (code)
            {
                case FunctionCall: if (b.Length > 0) functions.Add(b); break;
                case AlterTable: if (b.Length > 0) tables.Add(b.ToLowerInvariant()); break;
                case CreateIndex or CreateTempIndex or DropIndex or DropTempIndex or CreateTrigger or CreateTempTrigger or DropTrigger or DropTempTrigger:
                    if (b.Length > 0) tables.Add(b.ToLowerInvariant());
                    break;
                case Pragma: break;
                default: if (a.Length > 0 && code is not (Select or Recursive)) tables.Add(a.ToLowerInvariant()); break;
            }
            return raw.SQLITE_OK;
        }, null);

        var rc = raw.sqlite3_prepare_v2(conn.Handle, sql, out var stmt, out var tail);
        if (rc != raw.SQLITE_OK || stmt is null || stmt.IsInvalid) throw ToolException.Invalid("sql");
        raw.sqlite3_finalize(stmt);
        // Anything after the first statement that is more than whitespace, semicolons or comments is a second statement.
        var rest = tail ?? "";
        if (rest.Length > 0)
        {
            var rc2 = raw.sqlite3_prepare_v2(conn.Handle, rest, out var stmt2, out _);
            if (rc2 != raw.SQLITE_OK) throw ToolException.Invalid("sql");
            if (stmt2 is not null && !stmt2.IsInvalid) { raw.sqlite3_finalize(stmt2); throw ToolException.Invalid("sql"); }
        }
        return new Analysis(tables, actions, functions);
    }

    private static int[] AllowedActions(string operation) => operation switch
    {
        "query" => ReadActions,
        "execute" => WriteActions,
        "schema" => SchemaActions,
        _ => throw ToolException.Invalid("operation"),
    };

    private static string[] AllowedKeywords(string operation) => operation switch
    {
        "query" => ["select", "with"],
        "execute" => ["select", "with", "insert", "replace", "update", "delete"],
        "schema" => ["create", "drop", "alter", "select", "with", "insert", "replace", "update", "delete"],
        _ => [],
    };

    /// <summary>The first word of the statement, lower-cased, after whitespace and comments. Empty if there is none.</summary>
    private static string FirstKeyword(string sql)
    {
        var i = 0;
        while (i < sql.Length)
        {
            if (char.IsWhiteSpace(sql[i])) i++;
            else if (sql.AsSpan(i).StartsWith("--", StringComparison.Ordinal)) { var nl = sql.IndexOf('\n', i); i = nl < 0 ? sql.Length : nl + 1; }
            else if (sql.AsSpan(i).StartsWith("/*", StringComparison.Ordinal)) { var end = sql.IndexOf("*/", i + 2, StringComparison.Ordinal); i = end < 0 ? sql.Length : end + 2; }
            else break;
        }
        var start = i;
        while (i < sql.Length && char.IsAsciiLetter(sql[i])) i++;
        return sql[start..i].ToLowerInvariant();
    }

    private static void CheckArgs(SqlArgs a)
    {
        if (string.IsNullOrWhiteSpace(a.Sql) || a.Sql.Length > MaxSqlChars || a.Sql.Contains('\0', StringComparison.Ordinal)) throw ToolException.Invalid("sql");
        if ((a.Parameters?.Count ?? 0) > MaxParameters) throw ToolException.Invalid("parameters");
        foreach (var p in a.Parameters ?? [])
            if (p.ValueKind is not (JsonValueKind.String or JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False or JsonValueKind.Null)) throw ToolException.Invalid("parameters");
    }

    // ---------- rules ----------

    public RuleCheck Check(string operation, JsonElement args, ConnectorContext ctx)
    {
        var a = StrictJson.Read<SqlArgs>(args);
        CheckArgs(a);
        var c = Read(ctx.Config);
        var path = c.Path ?? throw new ToolException(ErrorCodes.PreconditionFailed, "config");
        if (Under(path, ctx.Options)) return RuleCheck.Blocked($"{operation} on {ctx.Connection.Name}", "broker folder");
        var analysis = Analyze(path, a.Sql);
        // Some statements (VACUUM INTO writes a file elsewhere) report nothing to the authorizer, so the statement must also begin as the operation says.
        var keyword = FirstKeyword(a.Sql);
        var tables = analysis.Tables.Count == 0 ? "no tables" : "table" + (analysis.Tables.Count == 1 ? " " : "s ") + string.Join(", ", analysis.Tables.Order(StringComparer.Ordinal).Take(12).Select(t => "'" + Printable(t) + "'"));
        var summary = $"{operation} on {ctx.Connection.Name}, touching {tables}";
        var allowed = AllowedActions(operation);
        if (!AllowedKeywords(operation).Contains(keyword)) return RuleCheck.Blocked(summary, "this kind of statement is not allowed for this operation");
        if (analysis.Actions.Any(x => !allowed.Contains(x))) return RuleCheck.Blocked(summary, "this kind of statement is not allowed for this operation");
        if (analysis.Functions.Any(ForbiddenFunctions.Contains)) return RuleCheck.Blocked(summary, "function not allowed");
        var deny = (c.DenyTables ?? []).ToHashSet(StringComparer.Ordinal);
        if (analysis.Tables.Any(deny.Contains)) return RuleCheck.Blocked(summary, "denied table");
        var allow = (c.AllowTables ?? []).ToHashSet(StringComparer.Ordinal);
        if (allow.Contains("*") || analysis.Tables.All(allow.Contains)) return RuleCheck.Listed(summary);
        return RuleCheck.Unlisted(summary, "a table is not on the allow list");
    }

    private static string Printable(string s) => new(s.Where(ch => ch >= ' ' && ch != 0x7f).Take(64).ToArray());

    private static bool Under(string path, BrokerOptions o)
    {
        if (string.IsNullOrWhiteSpace(o.DataDirectory) || !System.IO.Path.IsPathFullyQualified(o.DataDirectory)) return false;
        var folder = System.IO.Path.GetFullPath(o.DataDirectory).TrimEnd(System.IO.Path.DirectorySeparatorChar) + System.IO.Path.DirectorySeparatorChar;
        return System.IO.Path.GetFullPath(path).StartsWith(folder, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
    }

    // ---------- execution ----------

    public async Task<object> ExecuteAsync(string operation, JsonElement args, ConnectorContext ctx, CancellationToken ct)
    {
        var a = StrictJson.Read<SqlArgs>(args);
        CheckArgs(a);
        var c = Read(ctx.Config);
        var path = c.Path ?? throw new ToolException(ErrorCodes.PreconditionFailed, "config");
        if (Under(path, ctx.Options)) throw new ToolException(ErrorCodes.PolicyDenied);
        var verdict = Check(operation, args, ctx);
        if (verdict.Verdict == RuleVerdict.Blocked) throw new ToolException(ErrorCodes.PolicyDenied);
        var allowedActions = AllowedActions(operation);
        var deny = (c.DenyTables ?? []).ToHashSet(StringComparer.Ordinal);
        var timeout = TimeSpan.FromSeconds(c.TimeoutSeconds);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);
        return await Task.Run(() => RunStatement(operation, a, c, path, allowedActions, deny, cts.Token), CancellationToken.None).ConfigureAwait(false);
    }

    private static object RunStatement(string operation, SqlArgs a, Config c, string path, int[] allowedActions, HashSet<string> deny, CancellationToken ct)
    {
        try
        {
            using var conn = Open(path, writable: operation != "query");
            // The authorizer enforces while the statement is prepared: whatever it would touch has to pass again.
            raw.sqlite3_set_authorizer(conn.Handle, (_, code, p0, p1, _, _) =>
            {
                if (!allowedActions.Contains(code)) return raw.SQLITE_DENY;
                var a0 = p0.utf8_to_string() ?? "";
                var b0 = p1.utf8_to_string() ?? "";
                if (code == FunctionCall) return ForbiddenFunctions.Contains(b0) ? raw.SQLITE_DENY : raw.SQLITE_OK;
                var touched = code is AlterTable or CreateIndex or CreateTempIndex or DropIndex or DropTempIndex or CreateTrigger or CreateTempTrigger or DropTrigger or DropTempTrigger ? b0 : a0;
                if (code is not (Select or Recursive) && touched.Length > 0 && deny.Contains(touched.ToLowerInvariant())) return raw.SQLITE_DENY;
                return raw.SQLITE_OK;
            }, null);
            using var registration = ct.Register(() => { try { raw.sqlite3_interrupt(conn.Handle); } catch (ObjectDisposedException) { } });
            using var cmd = conn.CreateCommand();
            cmd.CommandText = a.Sql;
            var i = 1;
            foreach (var p in a.Parameters ?? [])
            {
                var parameter = cmd.CreateParameter();
                parameter.ParameterName = "?" + i++;
                parameter.Value = p.ValueKind switch
                {
                    JsonValueKind.String => p.GetString(),
                    JsonValueKind.True => 1L,
                    JsonValueKind.False => 0L,
                    JsonValueKind.Number => p.TryGetInt64(out var l) ? (object)l : p.GetDouble(),
                    _ => DBNull.Value,
                };
                cmd.Parameters.Add(parameter);
            }
            if (operation == "query")
            {
                using var reader = cmd.ExecuteReader();
                var columns = Enumerable.Range(0, reader.FieldCount).Select(reader.GetName).ToArray();
                var rows = new List<object?[]>();
                var truncated = false;
                while (reader.Read())
                {
                    if (rows.Count >= c.MaxRows) { truncated = true; break; }
                    var row = new object?[reader.FieldCount];
                    for (var k = 0; k < row.Length; k++) row[k] = Cell(reader.GetValue(k));
                    rows.Add(row);
                }
                var (kept, cut) = ApiClient.Budget(rows); return new { columns, rows = kept, truncated = truncated || cut };
            }
            var affected = cmd.ExecuteNonQuery();
            return new { rowsAffected = affected };
        }
        catch (SqliteException e) when (e.SqliteErrorCode == raw.SQLITE_INTERRUPT) { throw new ToolException(ErrorCodes.Timeout); }
        catch (SqliteException e) when (e.SqliteErrorCode is raw.SQLITE_AUTH) { throw new ToolException(ErrorCodes.PolicyDenied); }
        catch (SqliteException e) when (e.SqliteErrorCode is raw.SQLITE_CONSTRAINT or raw.SQLITE_ERROR or raw.SQLITE_MISMATCH or raw.SQLITE_RANGE) { throw new ToolException(ErrorCodes.PreconditionFailed, "sql"); }
        catch (SqliteException e) when (e.SqliteErrorCode is raw.SQLITE_BUSY or raw.SQLITE_LOCKED) { throw new ToolException(ErrorCodes.OperationConflict); }
        catch (SqliteException) { throw new ToolException(ErrorCodes.TargetUnavailable); }
    }

    private static object? Cell(object value) => value switch
    {
        DBNull => null,
        long or double => value,
        string s => s.Length > MaxCellChars ? s[..MaxCellChars] + "…[truncated]" : s,
        byte[] bytes => new { base64 = Convert.ToBase64String(bytes.AsSpan(0, Math.Min(bytes.Length, MaxCellChars))), truncated = bytes.Length > MaxCellChars },
        _ => Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture),
    };

    public Task<object> TestAsync(ConnectorContext ctx, CancellationToken ct)
    {
        var c = Read(ctx.Config);
        try
        {
            using var conn = Open(c.Path ?? "", writable: false);
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT count(*) FROM sqlite_master WHERE type = 'table'";
            var tables = Convert.ToInt64(cmd.ExecuteScalar(), System.Globalization.CultureInfo.InvariantCulture);
            return Task.FromResult<object>(new { ok = true, reachable = true, tables });
        }
        catch (SqliteException) { return Task.FromResult<object>(new { ok = false, reachable = false, reason = "the file could not be opened as a database" }); }
    }

    // ---------- remember and describe ----------

    public JsonElement Remember(JsonElement config, string operation, JsonElement args)
    {
        var c = Read(config);
        var a = StrictJson.Read<SqlArgs>(args);
        CheckArgs(a);
        var tables = Analyze(c.Path ?? throw ToolException.Invalid("scope"), a.Sql).Tables;
        if (tables.Any(t => (c.DenyTables ?? []).Contains(t))) throw ToolException.Invalid("scope");
        try
        {
            return NormalizeConfig(JsonSerializer.SerializeToElement(new { path = c.Path, allowTables = (c.AllowTables ?? []).Concat(tables), denyTables = c.DenyTables ?? [], maxRows = c.MaxRows, timeoutSeconds = c.TimeoutSeconds }));
        }
        catch (ConnectionConfigException) { throw ToolException.Invalid("scope"); }
    }

    public object DescribeForAgent(JsonElement config)
    {
        var c = Read(config);
        return new
        {
            howToSend = "Send one SQL statement. Pass values in parameters and refer to them as ?1, ?2, ... Do not put values into the SQL text.",
            allowedTables = c.AllowTables ?? [], deniedTables = c.DenyTables ?? [], maxRows = c.MaxRows,
            note = "A statement touching only allowed tables runs at once. One touching any other table needs a human approval. A denied table is always refused. PRAGMA, ATTACH and transactions are never allowed.",
        };
    }
}
