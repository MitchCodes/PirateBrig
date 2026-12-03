using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.Data.Sqlite;
using PirateBrig.Broker.Persistence;
using PirateBrig.Broker.Secrets;
using PirateBrig.Core;

namespace PirateBrig.Broker.Migration;

public sealed class MigrationException(string message) : Exception(message);

public sealed record MigrationArguments(string From, string To, string? OldStartupFile = null, string? NewStartupFile = null, string? NewKeyFile = null);

public sealed record MigratedPrincipal(string Id, string Binding, string Status, int ActiveTokens, int PolicyRules);

public sealed record MigrationReport(
    long SchemaBefore, long SchemaAfter, int CredentialsResealed, IReadOnlyList<string> CredentialsRevokedSkipped, int Resources, int Endpoints,
    IReadOnlyList<MigratedPrincipal> Principals, bool StartupFileWritten, IReadOnlyList<string> Notes);

/// <summary>
/// Offline copy of an installation made before the rename (ADR 032) into a new, empty PirateBrig data directory.
/// The old directory is only read. Stored credentials are unsealed with the old label and sealed again with the new one,
/// because the rename changed what the sealing is bound to; without this the new broker could not read a single old credential.
/// Nothing is sent anywhere, no secret is printed, and no agent is given any access to a connection.
/// </summary>
public static partial class HomelabMigration
{
    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}\.[0-9]{1,18}\.bin$")]
    private static partial Regex BlobName();

    private static readonly string[] NameProperties = ["AgentPipeName", "AdminPipeName", "GatewayPipeName", "SocketDirectory"];

    /// <param name="legacy">Opens blobs sealed before the rename.</param>
    /// <param name="current">Seals them again for the new installation.</param>
    public static MigrationReport Run(MigrationArguments a, ISecretProtector legacy, ISecretProtector current)
    {
        var from = Path.GetFullPath(a.From);
        var to = Path.GetFullPath(a.To);
        var fromDb = Path.Combine(from, "state.db");
        if (!File.Exists(fromDb)) throw new MigrationException("the old data directory has no state.db");
        var sep = Path.DirectorySeparatorChar.ToString();
        var f = from.TrimEnd(Path.DirectorySeparatorChar) + sep;
        var t = to.TrimEnd(Path.DirectorySeparatorChar) + sep;
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (f.StartsWith(t, comparison) || t.StartsWith(f, comparison)) throw new MigrationException("the new data directory must be a different folder, outside the old one");
        if (Directory.Exists(to) && Directory.EnumerateFileSystemEntries(to).Any()) throw new MigrationException("the new data directory is not empty; migration never merges into existing data");
        if (File.Exists(to)) throw new MigrationException("the new data directory is a file");
        if (a.NewStartupFile is not null && File.Exists(a.NewStartupFile)) throw new MigrationException("the new startup file already exists; it is never overwritten");
        if (a.OldStartupFile is not null != (a.NewStartupFile is not null)) throw new MigrationException("give both the old and the new startup file, or neither");
        if (a.OldStartupFile is not null && !File.Exists(a.OldStartupFile)) throw new MigrationException("the old startup file does not exist");

        var createdTo = !Directory.Exists(to);
        try
        {
            if (OperatingSystem.IsWindows()) Directory.CreateDirectory(to);
            else Directory.CreateDirectory(to, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            // The old broker must be stopped: the files are copied, and the copy replays the write-ahead log.
            foreach (var suffix in new[] { "", "-wal", "-shm" })
                if (File.Exists(fromDb + suffix)) File.Copy(fromDb + suffix, Path.Combine(to, "state.db" + suffix), overwrite: false);
            var schemaBefore = ReadSchemaVersion(Path.Combine(to, "state.db"));

            var report = Reseal(from, to, legacy, current, schemaBefore, a);
            return report;
        }
        catch
        {
            // Only what this run created is removed; the old directory is never touched.
            try { if (createdTo) Directory.Delete(to, recursive: true); else foreach (var e in Directory.EnumerateFileSystemEntries(to)) { if (Directory.Exists(e)) Directory.Delete(e, true); else File.Delete(e); } }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
            if (a.NewStartupFile is not null) { try { File.Delete(a.NewStartupFile); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { } }
            throw;
        }
    }

    private static long ReadSchemaVersion(string db)
    {
        using var c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = db, Mode = SqliteOpenMode.ReadWrite, Pooling = false }.ToString());
        c.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT MAX(version) FROM schema_version";
        try { return cmd.ExecuteScalar() is long v ? v : 0; }
        catch (SqliteException) { throw new MigrationException("state.db is not a broker database"); }
    }

    private static MigrationReport Reseal(string from, string to, ISecretProtector legacy, ISecretProtector current, long schemaBefore, MigrationArguments a)
    {
        var notes = new List<string>();
        var skipped = new List<string>();
        var resealed = 0;
        MigratedPrincipal[] principals;
        int resources, endpoints;
        long schemaAfter;

        Directory.CreateDirectory(Path.Combine(to, "credentials"));
        using (var db = new Database(Path.Combine(to, "state.db")))
        {
            schemaAfter = db.Read(x => x.Scalar<long?>("SELECT MAX(version) FROM schema_version") ?? 0);
            var rows = db.Read(x => x.Query("SELECT ref, generation, status FROM credentials ORDER BY ref", r => (Ref: r.GetString(0), Generation: r.GetInt64(1), Status: r.GetString(2))));
            foreach (var (reference, generation, status) in rows)
            {
                if (status != "active") { skipped.Add(reference); continue; }
                if (!Check.IsId(reference)) throw new MigrationException("a credential has a reference that is not valid");
                var name = $"{reference}.{generation.ToString(System.Globalization.CultureInfo.InvariantCulture)}.bin";
                if (!BlobName().IsMatch(name)) throw new MigrationException($"credential '{reference}' has an unexpected file name");
                var source = Path.Combine(from, "credentials", name);
                if (!File.Exists(source)) throw new MigrationException($"credential '{reference}' has no stored secret in the old folder");
                byte[] plain;
                try { plain = legacy.Unprotect(File.ReadAllBytes(source)); }
                catch (Exception e) when (e is System.Security.Cryptography.CryptographicException or IOException or UnauthorizedAccessException)
                {
                    throw new MigrationException($"credential '{reference}' could not be opened with the old key; run this as the account that ran the old broker, with its key file");
                }
                try
                {
                    var sealedBlob = current.Protect(plain);
                    var target = Path.Combine(to, "credentials", name);
                    File.WriteAllBytes(target + ".tmp", sealedBlob);
                    File.Move(target + ".tmp", target, overwrite: true);
                }
                finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(plain); }
                resealed++;
            }
            db.Write(x => x.Exec("UPDATE credentials SET backend=$b WHERE status='active'", ("$b", current.BackendName)));

            resources = (int)db.Read(x => x.Scalar<long>("SELECT COUNT(*) FROM resources"));
            endpoints = (int)db.Read(x => x.Scalar<long>("SELECT COUNT(*) FROM endpoints"));
            principals = db.Read(x => x.Query(
                "SELECT p.id, p.binding_kind, p.binding_value, p.status, (SELECT COUNT(*) FROM client_tokens t WHERE t.principal_id=p.id AND t.revoked_at IS NULL), (SELECT COUNT(*) FROM policy_rules r WHERE r.principal_id=p.id) FROM principals p ORDER BY p.id",
                r => new MigratedPrincipal(r.GetString(0), r.GetString(1) + ":" + r.GetString(2), r.GetString(3), (int)r.GetInt64(4), (int)r.GetInt64(5)))).ToArray();
        }

        var startupWritten = false;
        if (a.OldStartupFile is not null && a.NewStartupFile is not null)
        {
            WriteStartupFile(a.OldStartupFile, a.NewStartupFile, to, a.NewKeyFile);
            startupWritten = true;
        }

        notes.Add("The old data directory was only read and is unchanged. Keep it until you have checked the new installation.");
        notes.Add($"{resources} resource(s), {endpoints} endpoint(s) and their credentials and policy rules carry over and work as before. They appear on the Linux hosts page; they are not converted into connections.");
        notes.Add("Client tokens issued before the rename (prefix hlb_) still verify. No agent has been given any access to a connection: add grants in the portal.");
        var noToken = principals.Where(p => p.Status == "active" && p.ActiveTokens == 0).Select(p => p.Id).ToArray();
        if (noToken.Length > 0) notes.Add("These active principals have no client token and need one before they can connect where enrollment is required: " + string.Join(", ", noToken) + ".");
        notes.Add("The configuration seal will report 'modified' because the startup file and paths changed. Review it, then run: piratebrig-admin seal accept.");
        notes.Add("AI clients registered under the old name (homelab-management) must be registered again as 'piratebrig'.");
        if (!startupWritten) notes.Add("No startup file was written. Copy your old broker.json, set DataDirectory (and KeyFile on Linux) to the new locations, and rename any pipe names that begin with 'homelab'.");
        if (skipped.Count > 0) notes.Add("Revoked credentials were not carried over: " + string.Join(", ", skipped) + ".");
        return new MigrationReport(schemaBefore, schemaAfter, resealed, skipped, resources, endpoints, principals, startupWritten, notes);
    }

    /// <summary>Copies the startup file with the data directory, key file and the names that carried the old brand changed. Everything else is kept as written.</summary>
    private static void WriteStartupFile(string oldFile, string newFile, string newData, string? newKeyFile)
    {
        JsonObject root;
        try { root = JsonNode.Parse(File.ReadAllText(oldFile), documentOptions: new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true }) as JsonObject ?? throw new MigrationException("the old startup file is not a JSON object"); }
        catch (JsonException) { throw new MigrationException("the old startup file is not valid JSON"); }
        var broker = root["Broker"] as JsonObject ?? throw new MigrationException("the old startup file has no Broker section");
        broker["DataDirectory"] = newData;
        if (newKeyFile is not null) broker["KeyFile"] = Path.GetFullPath(newKeyFile);
        foreach (var name in NameProperties)
            if (broker[name] is JsonValue v && v.TryGetValue<string>(out var text) && text.Contains("homelab", StringComparison.OrdinalIgnoreCase))
                broker[name] = Regex.Replace(text, "homelab", "piratebrig", RegexOptions.IgnoreCase);
        var directory = Path.GetDirectoryName(Path.GetFullPath(newFile));
        if (directory is not null) Directory.CreateDirectory(directory);
        using var stream = new FileStream(newFile, FileMode.CreateNew, FileAccess.Write);
        using var writer = new Utf8JsonWriter(stream, new JsonWriterOptions { Indented = true });
        root.WriteTo(writer);
    }
}

/// <summary>The <c>piratebrig-broker migrate-from-homelab</c> subcommand. Paths only; nothing secret is read from the command line.</summary>
public static class HomelabMigrationCommand
{
    public const string Usage = """
        usage: piratebrig-broker migrate-from-homelab --from <old data folder> --to <new, empty data folder>
                   [--old-startup <old broker.json> --new-startup <new broker.json>]
                   [--old-key-file <old key file> --new-key-file <new key file>]     (Linux only; Windows uses the signed-in account's DPAPI)

        Run it as the account that ran the old broker, with the old broker stopped. The old folder is only read.
        """;

    public static int Run(string[] args, TextWriter output)
    {
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        for (var i = 0; i < args.Length; i++)
        {
            if (args[i] is not ("--from" or "--to" or "--old-startup" or "--new-startup" or "--old-key-file" or "--new-key-file") || i + 1 >= args.Length || !values.TryAdd(args[i], args[++i]))
            {
                output.WriteLine(Usage);
                return 2;
            }
        }
        if (!values.ContainsKey("--from") || !values.ContainsKey("--to")) { output.WriteLine(Usage); return 2; }
        try
        {
            ISecretProtector legacy, current;
            if (OperatingSystem.IsWindows())
            {
                if (values.ContainsKey("--old-key-file") || values.ContainsKey("--new-key-file")) throw new MigrationException("key files are not used on Windows");
                legacy = new DpapiProtector(DpapiProtector.LegacyEntropy);
                current = new DpapiProtector();
            }
            else
            {
                if (!values.TryGetValue("--old-key-file", out var oldKey) || !values.TryGetValue("--new-key-file", out var newKey)) throw new MigrationException("on Linux, give --old-key-file and --new-key-file");
                if (!File.Exists(oldKey)) throw new MigrationException("the old key file does not exist");
                try
                {
                    legacy = new AesGcmFileKeyProtector(oldKey, AesGcmFileKeyProtector.LegacyLabel, createIfMissing: false);
                    current = new AesGcmFileKeyProtector(newKey);
                }
                catch (InvalidOperationException e) { throw new MigrationException(e.Message); }
            }
            var report = HomelabMigration.Run(new MigrationArguments(values["--from"], values["--to"], values.GetValueOrDefault("--old-startup"), values.GetValueOrDefault("--new-startup"), values.GetValueOrDefault("--new-key-file")), legacy, current);
            Print(report, output);
            return 0;
        }
        catch (MigrationException e)
        {
            output.WriteLine("error: " + e.Message);
            output.WriteLine("nothing was left behind in the new location.");
            return 3;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException or SqliteException)
        {
            // The text of these can name paths or file contents; only the type is shown.
            output.WriteLine("error: migration failed (" + e.GetType().Name + "); nothing was left behind in the new location.");
            return 3;
        }
    }

    public static void Print(MigrationReport r, TextWriter output)
    {
        output.WriteLine($"migrated: schema {r.SchemaBefore} -> {r.SchemaAfter}, {r.CredentialsResealed} credential(s) sealed again, startup file {(r.StartupFileWritten ? "written" : "not written")}");
        output.WriteLine("principals:");
        foreach (var p in r.Principals) output.WriteLine($"  {p.Id}  {p.Binding}  {p.Status}  tokens={p.ActiveTokens}  rules={p.PolicyRules}");
        foreach (var n in r.Notes) output.WriteLine("- " + n);
    }
}
