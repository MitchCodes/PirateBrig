using Microsoft.Data.Sqlite;

namespace PirateBrig.Broker.Persistence;

/// <summary>
/// One broker-owned SQLite connection used by a single writer. WAL on local storage, foreign keys on.
/// Infrastructure effects never run inside these transactions.
/// </summary>
public sealed class Database : IDisposable
{
    private readonly SqliteConnection _conn;
    private readonly Lock _gate = new();
    public string Path { get; }

    public Database(string path)
    {
        Path = path;
        var cs = new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadWriteCreate, Pooling = false, ForeignKeys = true }.ToString();
        _conn = new SqliteConnection(cs);
        _conn.Open();
        Pragma("journal_mode=WAL");
        Pragma("synchronous=FULL");
        Pragma("busy_timeout=5000");
        Pragma("foreign_keys=ON");
        Migrations.Apply(this);
    }

    private void Pragma(string p)
    {
        using var cmd = _conn.CreateCommand();
        cmd.CommandText = "PRAGMA " + p;
        cmd.ExecuteNonQuery();
    }

    public T Read<T>(Func<Db, T> f)
    {
        lock (_gate) return f(new Db(_conn, null));
    }

    public T Write<T>(Func<Db, T> f)
    {
        lock (_gate)
        {
            using var tx = _conn.BeginTransaction();
            var result = f(new Db(_conn, tx));
            tx.Commit();
            return result;
        }
    }

    public void Write(Action<Db> f) => Write<object?>(db => { f(db); return null; });

    /// <summary>Consistent online copy through the SQLite backup API. Copying the live file would ignore the WAL.</summary>
    public void BackupTo(string destination)
    {
        lock (_gate)
        {
            using var dest = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = destination, Pooling = false }.ToString());
            dest.Open();
            _conn.BackupDatabase(dest);
        }
    }

    public string IntegrityCheck() => Read(db => db.Scalar<string>("PRAGMA integrity_check") ?? "unknown");

    public void Dispose()
    {
        lock (_gate)
        {
            try { Pragma("wal_checkpoint(TRUNCATE)"); } catch (SqliteException) { }
            _conn.Dispose();
        }
    }
}

/// <summary>Thin parameterized-SQL helper bound to the current transaction. All values are parameters; SQL text is constant.</summary>
public readonly struct Db(SqliteConnection conn, SqliteTransaction? tx)
{
    private SqliteCommand Cmd(string sql, (string, object?)[] args)
    {
        var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = sql;
        foreach (var (name, value) in args)
            cmd.Parameters.AddWithValue(name, value ?? DBNull.Value);
        return cmd;
    }

    public int Exec(string sql, params (string, object?)[] args)
    {
        using var cmd = Cmd(sql, args);
        return cmd.ExecuteNonQuery();
    }

    public T? Scalar<T>(string sql, params (string, object?)[] args)
    {
        using var cmd = Cmd(sql, args);
        var v = cmd.ExecuteScalar();
        if (v is null or DBNull) return default;
        return (T)Convert.ChangeType(v, Nullable.GetUnderlyingType(typeof(T)) ?? typeof(T), System.Globalization.CultureInfo.InvariantCulture);
    }

    public List<T> Query<T>(string sql, Func<SqliteDataReader, T> map, params (string, object?)[] args)
    {
        using var cmd = Cmd(sql, args);
        using var reader = cmd.ExecuteReader();
        var list = new List<T>();
        while (reader.Read()) list.Add(map(reader));
        return list;
    }

    public T? One<T>(string sql, Func<SqliteDataReader, T> map, params (string, object?)[] args) where T : class
    {
        using var cmd = Cmd(sql, args);
        using var reader = cmd.ExecuteReader();
        return reader.Read() ? map(reader) : null;
    }

    public long LastInsertRowId() => Scalar<long>("SELECT last_insert_rowid()");
}

public static class ReaderExtensions
{
    public static string? Str(this SqliteDataReader r, int i) => r.IsDBNull(i) ? null : r.GetString(i);
    public static long? Long(this SqliteDataReader r, int i) => r.IsDBNull(i) ? null : r.GetInt64(i);
    public static DateTimeOffset Time(this SqliteDataReader r, int i) => DateTimeOffset.Parse(r.GetString(i), System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.RoundtripKind);
    public static DateTimeOffset? TimeOrNull(this SqliteDataReader r, int i) => r.IsDBNull(i) ? null : r.Time(i);
}

public static class TimeFormat
{
    public static string Iso(this DateTimeOffset t) => t.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", System.Globalization.CultureInfo.InvariantCulture);
}
