using System.Globalization;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Xml.Linq;
using Microsoft.Data.SqlClient;
using MySqlConnector;
using Npgsql;
using NpgsqlTypes;
using PirateBrig.Core;

namespace PirateBrig.Broker.Connections.Sql;

/// <summary>Where and as whom to connect. Built only from validated configuration and the sealed secret; never from request content.</summary>
internal sealed record SqlTarget(Dialect Dialect, string Host, int Port, string Database, string User, string Password, bool Tls, string? Ca, int TimeoutSeconds);

internal sealed record PlanRelation(string? Schema, string Name);

/// <summary>What the engine itself says a statement would touch, obtained without running it.</summary>
internal sealed class SqlPlan
{
    public List<PlanRelation> Relations { get; } = [];
    public List<string> Functions { get; } = [];
    public bool Writes { get; set; }
}

internal sealed record SqlRows(string[] Columns, List<object?[]> Rows, bool Truncated, long RowsAffected);

internal sealed record SqlColumn(string Schema, string Table, string Column, string Type);

/// <summary>
/// One database engine's driver, behind an interface so the rules can be tested without a server. Every method opens its own short-lived
/// connection and closes it; nothing is pooled or kept. A driver throws <see cref="ToolException"/> with a closed code and never passes on a
/// provider's message.
/// </summary>
internal interface ISqlDriver
{
    Task<string> PingAsync(SqlTarget target, CancellationToken ct);
    Task<SqlPlan> PlanAsync(SqlTarget target, string sql, IReadOnlyList<object?> parameters, CancellationToken ct);
    Task<SqlRows> RunAsync(SqlTarget target, string sql, IReadOnlyList<object?> parameters, bool readOnly, int maxRows, CancellationToken ct);
    Task<IReadOnlyList<SqlColumn>> ColumnsAsync(SqlTarget target, CancellationToken ct);
}

internal static class SqlDrivers
{
    public static ISqlDriver For(Dialect d) => d switch { Dialect.Postgres => new PostgresDriver(), Dialect.MySql => new MySqlDriver(), _ => new SqlServerDriver() };

    public static RemoteCertificateValidationCallback Pinned(string pem) => TlsPin.Callback(X509Certificate2.CreateFromPem(pem));

    public static object? Value(object? v) => v switch
    {
        null => DBNull.Value,
        string or long or double or bool => v,
        _ => throw ToolException.Invalid("parameters"),
    };

    public static List<object?> Parameters(IReadOnlyList<JsonElement>? list)
    {
        var result = new List<object?>();
        foreach (var p in list ?? [])
            result.Add(p.ValueKind switch
            {
                JsonValueKind.String => p.GetString(),
                JsonValueKind.True => true,
                JsonValueKind.False => false,
                JsonValueKind.Number => p.TryGetInt64(out var l) ? (object)l : p.GetDouble(),
                JsonValueKind.Null => null,
                _ => throw ToolException.Invalid("parameters"),
            });
        return result;
    }

    public const int MaxCellChars = 4096;

    public static object? Cell(object? value) => value switch
    {
        null or DBNull => null,
        bool or long or double => value,
        int or short or byte or sbyte or ushort or uint => Convert.ToInt64(value, CultureInfo.InvariantCulture),
        ulong u => u <= long.MaxValue ? (long)u : u.ToString(CultureInfo.InvariantCulture),
        float f => (double)f,
        decimal d => d.ToString(CultureInfo.InvariantCulture),
        string s => Clean(s),
        byte[] bytes => new { base64 = Convert.ToBase64String(bytes.AsSpan(0, Math.Min(bytes.Length, MaxCellChars))), truncated = bytes.Length > MaxCellChars },
        DateTime dt => dt.ToString("o", CultureInfo.InvariantCulture),
        DateTimeOffset dto => dto.ToString("o", CultureInfo.InvariantCulture),
        Guid g => g.ToString(),
        Array a => a.Length > 200 ? a.Cast<object?>().Take(200).Select(Cell).ToArray() : a.Cast<object?>().Select(Cell).ToArray(),
        _ => Clean(Convert.ToString(value, CultureInfo.InvariantCulture) ?? ""),
    };

    private static string Clean(string s)
    {
        var text = s.Length > MaxCellChars ? s[..MaxCellChars] + "…[truncated]" : s;
        return text.Any(ch => char.IsControl(ch) && ch is not ('\n' or '\t' or '\r')) ? new string(text.Where(ch => !char.IsControl(ch) || ch is '\n' or '\t' or '\r').ToArray()) : text;
    }

    /// <summary>Keeps looking for the parts of a JSON plan that name a table, wherever they are.</summary>
    public static void Walk(JsonElement e, Action<JsonElement> onObject)
    {
        if (e.ValueKind == JsonValueKind.Array) { foreach (var x in e.EnumerateArray()) Walk(x, onObject); }
        else if (e.ValueKind == JsonValueKind.Object) { onObject(e); foreach (var p in e.EnumerateObject()) Walk(p.Value, onObject); }
    }

    public static bool IsTlsFailure(Exception e)
    {
        for (var x = e; x is not null; x = x.InnerException)
            if (x is System.Security.Authentication.AuthenticationException) return true;
        return false;
    }
}

// ------------------------------------------------------------------------------------------------------------------------------------ PostgreSQL

internal sealed class PostgresDriver : ISqlDriver
{
    private static NpgsqlDataSource Build(SqlTarget t)
    {
        var b = new NpgsqlConnectionStringBuilder
        {
            Host = t.Host, Port = t.Port, Database = t.Database, Username = t.User, Password = t.Password, Pooling = false, Timeout = 10, CommandTimeout = t.TimeoutSeconds,
            SslMode = !t.Tls ? SslMode.Disable : t.Ca is null ? SslMode.VerifyFull : SslMode.Require, ApplicationName = "piratebrig",
        };
        var ds = new NpgsqlDataSourceBuilder(b.ConnectionString);
        // With a stored CA only that CA is trusted, and the name must match; without one the system's trust store applies and the name is verified.
        if (t.Tls && t.Ca is not null) { var pin = SqlDrivers.Pinned(t.Ca); ds.UseSslClientAuthenticationOptionsCallback(o => o.RemoteCertificateValidationCallback = pin); }
        return ds.Build();
    }

    private static ToolException Map(Exception e) => e switch
    {
        ToolException te => te,
        PostgresException p when p.SqlState is "28P01" or "28000" => new ToolException(ErrorCodes.CredentialUnavailable),
        PostgresException p when p.SqlState == "42501" => new ToolException(ErrorCodes.Unauthorized),
        PostgresException p when p.SqlState is "57014" or "55P03" => new ToolException(ErrorCodes.Timeout),
        PostgresException p when p.SqlState.StartsWith("08", StringComparison.Ordinal) || p.SqlState.StartsWith("53", StringComparison.Ordinal) || p.SqlState.StartsWith("57", StringComparison.Ordinal) => new ToolException(ErrorCodes.TargetUnavailable),
        PostgresException => new ToolException(ErrorCodes.PreconditionFailed, "sql"),
        OperationCanceledException => new ToolException(ErrorCodes.Timeout),
        _ when SqlDrivers.IsTlsFailure(e) => new ToolException(ErrorCodes.TrustFailure),
        NpgsqlException => new ToolException(ErrorCodes.TargetUnavailable),
        _ => new ToolException(ErrorCodes.TargetUnavailable),
    };

    private static NpgsqlParameter P(object? v) => v is string s ? new NpgsqlParameter { Value = s, NpgsqlDbType = NpgsqlDbType.Unknown } : new NpgsqlParameter { Value = SqlDrivers.Value(v) };

    public async Task<string> PingAsync(SqlTarget t, CancellationToken ct)
    {
        try
        {
            await using var ds = Build(t);
            await using var conn = await ds.OpenConnectionAsync(ct).ConfigureAwait(false);
            return conn.PostgreSqlVersion.ToString();
        }
        catch (Exception e) when (e is not ToolException) { throw Map(e); }
    }

    public async Task<SqlPlan> PlanAsync(SqlTarget t, string sql, IReadOnlyList<object?> parameters, CancellationToken ct)
    {
        try
        {
            await using var ds = Build(t);
            await using var conn = await ds.OpenConnectionAsync(ct).ConfigureAwait(false);
            await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
            // EXPLAIN without ANALYZE plans the statement and runs nothing; the transaction is rolled back regardless.
            await using var cmd = new NpgsqlCommand("EXPLAIN (FORMAT JSON) " + sql, conn, tx) { CommandTimeout = t.TimeoutSeconds };
            foreach (var p in parameters) cmd.Parameters.Add(P(p));
            var text = (string?)await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false) ?? "[]";
            await tx.RollbackAsync(ct).ConfigureAwait(false);
            var plan = new SqlPlan();
            using var doc = JsonDocument.Parse(text);
            SqlDrivers.Walk(doc.RootElement, o =>
            {
                if (o.TryGetProperty("Relation Name", out var rn) && rn.ValueKind == JsonValueKind.String)
                    plan.Relations.Add(new PlanRelation(o.TryGetProperty("Schema", out var sc) && sc.ValueKind == JsonValueKind.String ? sc.GetString()!.ToLowerInvariant() : null, rn.GetString()!.ToLowerInvariant()));
                if (o.TryGetProperty("Function Name", out var fn) && fn.ValueKind == JsonValueKind.String) plan.Functions.Add(fn.GetString()!.ToLowerInvariant());
                if (o.TryGetProperty("Node Type", out var nt) && nt.ValueKind == JsonValueKind.String && nt.GetString() is "ModifyTable" or "Insert" or "Update" or "Delete" or "Merge") plan.Writes = true;
            });
            return plan;
        }
        catch (Exception e) when (e is not ToolException) { throw Map(e); }
    }

    public async Task<SqlRows> RunAsync(SqlTarget t, string sql, IReadOnlyList<object?> parameters, bool readOnly, int maxRows, CancellationToken ct)
    {
        try
        {
            await using var ds = Build(t);
            await using var conn = await ds.OpenConnectionAsync(ct).ConfigureAwait(false);
            await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
            if (readOnly) await using (var ro = new NpgsqlCommand("SET TRANSACTION READ ONLY", conn, tx)) await ro.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            await using (var limits = new NpgsqlCommand($"SET LOCAL statement_timeout = {t.TimeoutSeconds * 1000}; SET LOCAL lock_timeout = 5000", conn, tx)) await limits.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            await using var cmd = new NpgsqlCommand(sql, conn, tx) { CommandTimeout = t.TimeoutSeconds };
            foreach (var p in parameters) cmd.Parameters.Add(P(p));
            var rows = new List<object?[]>();
            var truncated = false;
            string[] columns;
            long affected;
            await using (var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false))
            {
                columns = Enumerable.Range(0, reader.FieldCount).Select(reader.GetName).ToArray();
                while (await reader.ReadAsync(ct).ConfigureAwait(false))
                {
                    if (rows.Count >= maxRows) { truncated = true; if (readOnly) { try { cmd.Cancel(); } catch (Exception) { } break; } continue; }
                    var row = new object?[reader.FieldCount];
                    for (var i = 0; i < row.Length; i++) row[i] = SqlDrivers.Cell(reader.GetValue(i));
                    rows.Add(row);
                }
                affected = reader.RecordsAffected;
            }
            if (readOnly && truncated) await tx.RollbackAsync(CancellationToken.None).ConfigureAwait(false);
            else await tx.CommitAsync(ct).ConfigureAwait(false);
            return new SqlRows(columns, rows, truncated, affected);
        }
        catch (Exception e) when (e is not ToolException) { throw Map(e); }
    }

    public async Task<IReadOnlyList<SqlColumn>> ColumnsAsync(SqlTarget t, CancellationToken ct)
    {
        try
        {
            await using var ds = Build(t);
            await using var conn = await ds.OpenConnectionAsync(ct).ConfigureAwait(false);
            await using var cmd = new NpgsqlCommand("SELECT table_schema, table_name, column_name, data_type FROM information_schema.columns WHERE table_schema NOT IN ('pg_catalog', 'information_schema') ORDER BY table_schema, table_name, ordinal_position LIMIT 20000", conn) { CommandTimeout = t.TimeoutSeconds };
            var list = new List<SqlColumn>();
            await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await r.ReadAsync(ct).ConfigureAwait(false)) list.Add(new SqlColumn(r.GetString(0).ToLowerInvariant(), r.GetString(1).ToLowerInvariant(), r.GetString(2), r.GetString(3)));
            return list;
        }
        catch (Exception e) when (e is not ToolException) { throw Map(e); }
    }
}

// ------------------------------------------------------------------------------------------------------------------------------------ MySQL and MariaDB

internal sealed class MySqlDriver : ISqlDriver
{
    private static MySqlDataSource Build(SqlTarget t)
    {
        var b = new MySqlConnectionStringBuilder
        {
            Server = t.Host, Port = (uint)t.Port, Database = t.Database, UserID = t.User, Password = t.Password, Pooling = false, ConnectionTimeout = 10, DefaultCommandTimeout = (uint)t.TimeoutSeconds,
            SslMode = !t.Tls ? MySqlSslMode.None : t.Ca is null ? MySqlSslMode.VerifyFull : MySqlSslMode.Required, AllowUserVariables = false, AllowLoadLocalInfile = false, AllowPublicKeyRetrieval = false, ApplicationName = "piratebrig",
        };
        var ds = new MySqlDataSourceBuilder(b.ConnectionString);
        if (t.Tls && t.Ca is not null) ds.UseRemoteCertificateValidationCallback(SqlDrivers.Pinned(t.Ca));
        return ds.Build();
    }

    private static ToolException Map(Exception e) => e switch
    {
        ToolException te => te,
        MySqlException m when m.ErrorCode == MySqlErrorCode.AccessDenied => new ToolException(ErrorCodes.CredentialUnavailable),
        MySqlException m when m.ErrorCode is MySqlErrorCode.TableAccessDenied or MySqlErrorCode.ColumnAccessDenied or MySqlErrorCode.DatabaseAccessDenied => new ToolException(ErrorCodes.Unauthorized),
        MySqlException m when m.ErrorCode is MySqlErrorCode.QueryInterrupted or MySqlErrorCode.LockWaitTimeout or MySqlErrorCode.CommandTimeoutExpired => new ToolException(ErrorCodes.Timeout),
        MySqlException m when m.ErrorCode is MySqlErrorCode.UnableToConnectToHost or MySqlErrorCode.ConnectionCountError => new ToolException(ErrorCodes.TargetUnavailable),
        OperationCanceledException => new ToolException(ErrorCodes.Timeout),
        _ when SqlDrivers.IsTlsFailure(e) => new ToolException(ErrorCodes.TrustFailure),
        MySqlException => new ToolException(ErrorCodes.PreconditionFailed, "sql"),
        _ => new ToolException(ErrorCodes.TargetUnavailable),
    };

    private static async Task Exec(MySqlConnection c, string sql, CancellationToken ct) { await using var cmd = new MySqlCommand(sql, c); await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false); }

    private static MySqlCommand Command(MySqlConnection c, string sql, IReadOnlyList<object?> parameters, int timeout)
    {
        var cmd = new MySqlCommand(sql, c) { CommandTimeout = timeout };
        foreach (var p in parameters) cmd.Parameters.Add(new MySqlParameter { Value = SqlDrivers.Value(p) });
        return cmd;
    }

    public async Task<string> PingAsync(SqlTarget t, CancellationToken ct)
    {
        try
        {
            await using var ds = Build(t);
            await using var conn = ds.CreateConnection();
            await conn.OpenAsync(ct).ConfigureAwait(false);
            return conn.ServerVersion;
        }
        catch (Exception e) when (e is not ToolException) { throw Map(e); }
    }

    public async Task<SqlPlan> PlanAsync(SqlTarget t, string sql, IReadOnlyList<object?> parameters, CancellationToken ct)
    {
        try
        {
            await using var ds = Build(t);
            await using var conn = ds.CreateConnection();
            await conn.OpenAsync(ct).ConfigureAwait(false);
            await using var cmd = Command(conn, "EXPLAIN FORMAT=JSON " + sql, parameters, t.TimeoutSeconds);
            var text = Convert.ToString(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false), CultureInfo.InvariantCulture) ?? "{}";
            var plan = new SqlPlan();
            using var doc = JsonDocument.Parse(text);
            SqlDrivers.Walk(doc.RootElement, o =>
            {
                if (o.TryGetProperty("table_name", out var tn) && tn.ValueKind == JsonValueKind.String && !tn.GetString()!.StartsWith('<')) plan.Relations.Add(new PlanRelation(null, tn.GetString()!.ToLowerInvariant()));
                if (o.TryGetProperty("insert", out _) || o.TryGetProperty("update", out _) || o.TryGetProperty("delete", out _)) plan.Writes = true;
            });
            return plan;
        }
        catch (Exception e) when (e is not ToolException) { throw Map(e); }
    }

    public async Task<SqlRows> RunAsync(SqlTarget t, string sql, IReadOnlyList<object?> parameters, bool readOnly, int maxRows, CancellationToken ct)
    {
        try
        {
            await using var ds = Build(t);
            await using var conn = ds.CreateConnection();
            await conn.OpenAsync(ct).ConfigureAwait(false);
            await Exec(conn, "SET SESSION innodb_lock_wait_timeout = 5", ct).ConfigureAwait(false);
            await Exec(conn, readOnly ? "START TRANSACTION READ ONLY" : "START TRANSACTION", ct).ConfigureAwait(false);
            await using var cmd = Command(conn, sql, parameters, t.TimeoutSeconds);
            var rows = new List<object?[]>();
            var truncated = false;
            string[] columns;
            long affected;
            await using (var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false))
            {
                columns = Enumerable.Range(0, reader.FieldCount).Select(reader.GetName).ToArray();
                while (await reader.ReadAsync(ct).ConfigureAwait(false))
                {
                    if (rows.Count >= maxRows) { truncated = true; if (readOnly) { try { cmd.Cancel(); } catch (Exception) { } break; } continue; }
                    var row = new object?[reader.FieldCount];
                    for (var i = 0; i < row.Length; i++) row[i] = SqlDrivers.Cell(reader.GetValue(i));
                    rows.Add(row);
                }
                affected = reader.RecordsAffected;
            }
            await Exec(conn, readOnly && truncated ? "ROLLBACK" : "COMMIT", CancellationToken.None).ConfigureAwait(false);
            return new SqlRows(columns, rows, truncated, affected);
        }
        catch (Exception e) when (e is not ToolException) { throw Map(e); }
    }

    public async Task<IReadOnlyList<SqlColumn>> ColumnsAsync(SqlTarget t, CancellationToken ct)
    {
        try
        {
            await using var ds = Build(t);
            await using var conn = ds.CreateConnection();
            await conn.OpenAsync(ct).ConfigureAwait(false);
            await using var cmd = Command(conn, "SELECT table_schema, table_name, column_name, data_type FROM information_schema.columns WHERE table_schema = DATABASE() ORDER BY table_name, ordinal_position LIMIT 20000", [], t.TimeoutSeconds);
            var list = new List<SqlColumn>();
            await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await r.ReadAsync(ct).ConfigureAwait(false)) list.Add(new SqlColumn(r.GetString(0).ToLowerInvariant(), r.GetString(1).ToLowerInvariant(), r.GetString(2), r.GetString(3)));
            return list;
        }
        catch (Exception e) when (e is not ToolException) { throw Map(e); }
    }
}

// ------------------------------------------------------------------------------------------------------------------------------------ SQL Server

internal sealed class SqlServerDriver : ISqlDriver
{
    private static SqlConnection Build(SqlTarget t)
    {
        var b = new SqlConnectionStringBuilder
        {
            DataSource = $"tcp:{t.Host},{t.Port}", InitialCatalog = t.Database, UserID = t.User, Password = t.Password, Pooling = false, ConnectTimeout = 10, ApplicationName = "piratebrig",
            Encrypt = t.Tls ? SqlConnectionEncryptOption.Mandatory : SqlConnectionEncryptOption.Optional, TrustServerCertificate = false, MultipleActiveResultSets = false,
        };
        return new SqlConnection(b.ConnectionString);
    }

    private static ToolException Map(Exception e) => e switch
    {
        ToolException te => te,
        SqlException s when s.Number is 18456 or 18452 or 4060 => new ToolException(ErrorCodes.CredentialUnavailable),
        SqlException s when s.Number is 229 or 230 or 262 or 297 or 300 or 371 => new ToolException(ErrorCodes.Unauthorized),
        SqlException s when s.Number is -2 or 1222 => new ToolException(ErrorCodes.Timeout),
        SqlException s when s.Number is 0 or -1 or 2 or 53 or 10060 or 10061 or 11001 || s.Message.Contains("certificate", StringComparison.OrdinalIgnoreCase) && s.Message.Contains("trusted", StringComparison.OrdinalIgnoreCase)
            => SqlDrivers.IsTlsFailure(e) || s.Message.Contains("certificate", StringComparison.OrdinalIgnoreCase) ? new ToolException(ErrorCodes.TrustFailure) : new ToolException(ErrorCodes.TargetUnavailable),
        SqlException => new ToolException(ErrorCodes.PreconditionFailed, "sql"),
        OperationCanceledException => new ToolException(ErrorCodes.Timeout),
        _ when SqlDrivers.IsTlsFailure(e) => new ToolException(ErrorCodes.TrustFailure),
        _ => new ToolException(ErrorCodes.TargetUnavailable),
    };

    private static SqlCommand Command(SqlConnection c, string sql, IReadOnlyList<object?> parameters, int timeout)
    {
        var cmd = new SqlCommand(sql, c) { CommandTimeout = timeout };
        for (var i = 0; i < parameters.Count; i++) cmd.Parameters.Add(new SqlParameter("@p" + (i + 1), SqlDrivers.Value(parameters[i])));
        return cmd;
    }

    public async Task<string> PingAsync(SqlTarget t, CancellationToken ct)
    {
        try
        {
            await using var conn = Build(t);
            await conn.OpenAsync(ct).ConfigureAwait(false);
            return conn.ServerVersion;
        }
        catch (Exception e) when (e is not ToolException) { throw Map(e); }
    }

    public async Task<SqlPlan> PlanAsync(SqlTarget t, string sql, IReadOnlyList<object?> parameters, CancellationToken ct)
    {
        try
        {
            await using var conn = Build(t);
            await conn.OpenAsync(ct).ConfigureAwait(false);
            await using (var on = Command(conn, "SET SHOWPLAN_XML ON", [], t.TimeoutSeconds)) await on.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            string xml;
            // With SHOWPLAN on the statement is compiled and described, not run.
            await using (var cmd = Command(conn, sql, parameters, t.TimeoutSeconds)) xml = Convert.ToString(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false), CultureInfo.InvariantCulture) ?? "";
            await using (var off = Command(conn, "SET SHOWPLAN_XML OFF", [], t.TimeoutSeconds)) await off.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            var plan = new SqlPlan();
            if (xml.Length == 0) throw new ToolException(ErrorCodes.PreconditionFailed, "sql");
            var doc = XDocument.Parse(xml, LoadOptions.None);
            static string Strip(string? s) => (s ?? "").Trim().Trim('[', ']').ToLowerInvariant();
            foreach (var o in doc.Descendants().Where(x => x.Name.LocalName == "Object"))
                if (Strip((string?)o.Attribute("Table")) is { Length: > 0 } table) plan.Relations.Add(new PlanRelation(Strip((string?)o.Attribute("Schema")) is { Length: > 0 } s ? s : null, table));
            foreach (var s in doc.Descendants().Where(x => x.Attribute("StatementType") is not null))
                if (!string.Equals((string?)s.Attribute("StatementType"), "SELECT", StringComparison.OrdinalIgnoreCase)) plan.Writes = true;
            foreach (var f in doc.Descendants().Where(x => x.Name.LocalName is "UserDefinedFunction" or "TableValuedFunction"))
                if (Strip((string?)f.Attribute("FunctionName")) is { Length: > 0 } name) plan.Functions.Add(name);
            return plan;
        }
        catch (System.Xml.XmlException) { throw new ToolException(ErrorCodes.ResponseRejected); }
        catch (Exception e) when (e is not ToolException) { throw Map(e); }
    }

    public async Task<SqlRows> RunAsync(SqlTarget t, string sql, IReadOnlyList<object?> parameters, bool readOnly, int maxRows, CancellationToken ct)
    {
        try
        {
            await using var conn = Build(t);
            await conn.OpenAsync(ct).ConfigureAwait(false);
            await using (var limits = Command(conn, "SET LOCK_TIMEOUT 5000", [], t.TimeoutSeconds)) await limits.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            await using var cmd = Command(conn, sql, parameters, t.TimeoutSeconds);
            var rows = new List<object?[]>();
            var truncated = false;
            string[] columns;
            long affected;
            await using (var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false))
            {
                columns = Enumerable.Range(0, reader.FieldCount).Select(reader.GetName).ToArray();
                while (await reader.ReadAsync(ct).ConfigureAwait(false))
                {
                    if (rows.Count >= maxRows) { truncated = true; if (readOnly) { try { cmd.Cancel(); } catch (Exception) { } break; } continue; }
                    var row = new object?[reader.FieldCount];
                    for (var i = 0; i < row.Length; i++) row[i] = SqlDrivers.Cell(reader.GetValue(i));
                    rows.Add(row);
                }
                affected = reader.RecordsAffected;
            }
            return new SqlRows(columns, rows, truncated, affected);
        }
        catch (Exception e) when (e is not ToolException) { throw Map(e); }
    }

    public async Task<IReadOnlyList<SqlColumn>> ColumnsAsync(SqlTarget t, CancellationToken ct)
    {
        try
        {
            await using var conn = Build(t);
            await conn.OpenAsync(ct).ConfigureAwait(false);
            await using var cmd = Command(conn, "SELECT TOP 20000 TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME, DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS ORDER BY TABLE_SCHEMA, TABLE_NAME, ORDINAL_POSITION", [], t.TimeoutSeconds);
            var list = new List<SqlColumn>();
            await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await r.ReadAsync(ct).ConfigureAwait(false)) list.Add(new SqlColumn(r.GetString(0).ToLowerInvariant(), r.GetString(1).ToLowerInvariant(), r.GetString(2), r.GetString(3)));
            return list;
        }
        catch (Exception e) when (e is not ToolException) { throw Map(e); }
    }
}
