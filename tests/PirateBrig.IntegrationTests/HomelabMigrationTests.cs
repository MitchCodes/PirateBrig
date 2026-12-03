using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using PirateBrig.Broker.Migration;
using PirateBrig.Broker.Persistence;
using PirateBrig.Broker.Secrets;
using PirateBrig.Tests;

namespace PirateBrig.IntegrationTests;

/// <summary>Seals under a tag, so a blob sealed for one installation cannot be opened by another, as with the real protectors.</summary>
internal sealed class TaggedProtector(string tag) : ISecretProtector
{
    public string BackendName => tag;
    public byte[] Protect(byte[] plaintext) => [.. Encoding.ASCII.GetBytes(tag + ":"), .. plaintext.Select(b => (byte)(b ^ 0x5A))];
    public byte[] Unprotect(byte[] protectedData)
    {
        var prefix = Encoding.ASCII.GetBytes(tag + ":");
        if (protectedData.Length < prefix.Length || !protectedData.AsSpan(0, prefix.Length).SequenceEqual(prefix)) throw new CryptographicException("sealed for another installation");
        return protectedData.Skip(prefix.Length).Select(b => (byte)(b ^ 0x5A)).ToArray();
    }
}

public sealed class HomelabMigrationTests : IDisposable
{
    private const string Secret = "synthetic-old-private-key-material-9f3a";
    private readonly string _root = Path.Combine(Path.GetTempPath(), "piratebrig-tests", "migrate-" + Guid.NewGuid().ToString("N"));
    private string Old => Path.Combine(_root, "old");
    private string New => Path.Combine(_root, "new");

    public void Dispose() { try { Directory.Delete(_root, true); } catch (IOException) { } catch (UnauthorizedAccessException) { } }

    /// <summary>A store as it was before connections existed: schema version 5, one agent with a token, one without, one resource, one active and one revoked credential.</summary>
    private void BuildOldStore(ISecretProtector sealer, bool missingBlob = false)
    {
        Directory.CreateDirectory(Path.Combine(Old, "credentials"));
        using (var db = new Database(Path.Combine(Old, "state.db")))
        {
            db.Write(x =>
            {
                x.Exec("INSERT INTO principals(id, binding_kind, binding_value, status, revocation_generation, created_at) VALUES ('agent-a','windows-sid','S-1-5-21-1-2-3-1001','active',0,'2026-11-01T00:00:00Z'),('agent-b','windows-sid','S-1-5-21-1-2-3-1002','active',0,'2026-11-01T00:00:00Z'),('agent-c','windows-sid','S-1-5-21-1-2-3-1003','disabled',0,'2026-11-01T00:00:00Z')");
                x.Exec("INSERT INTO policy_rules(id, principal_id, effect, action, resource_selector, child_selector, enabled, created_at) VALUES ('rule-1','agent-a','allow','observe','*','*',1,'2026-11-01T00:00:00Z')");
                x.Exec("INSERT INTO client_tokens(id, principal_id, sha256, label, created_at) VALUES ('t1','agent-a','0123456789abcdef','old laptop','2026-11-02T00:00:00Z')");
                x.Exec("INSERT INTO resources(id, display_name, kind, description, environment, criticality, enabled, revision, tags_json, capabilities_json, created_at, updated_at) VALUES ('r1','Old host','linux','','lab','normal',1,1,'[]','[]','2026-11-01T00:00:00Z','2026-11-01T00:00:00Z')");
                x.Exec("INSERT INTO endpoints(id, resource_id, protocol, hostname, approved_addresses_json, port, trust_profile_id, provider_id) VALUES ('e1','r1','ssh','old.example.invalid','[\"192.0.2.9\"]',22,NULL,'ssh-linux')");
                x.Exec("INSERT INTO credentials(ref, backend, kind, username, status, generation, created_at) VALUES ('cred-a','old-backend','ssh-private-key','svc','active',2,'2026-11-01T00:00:00Z'),('cred-old','old-backend','password','svc','revoked',1,'2026-11-01T00:00:00Z')");
                x.Exec("INSERT INTO credential_bindings(endpoint_id, purpose, resource_id, credential_ref) VALUES ('e1','observe','r1','cred-a')");
                x.Exec("INSERT INTO settings(key, value) VALUES ('observation_deadline_seconds','17')");
                // What a version-5 store did not have yet.
                x.Exec("DROP TABLE chat_channels; DROP TABLE connector_approvals; DROP TABLE grants; DROP TABLE connections; DELETE FROM schema_version WHERE version > 5");
            });
        }
        if (!missingBlob) File.WriteAllBytes(Path.Combine(Old, "credentials", "cred-a.2.bin"), sealer.Protect(Encoding.UTF8.GetBytes(Secret)));
    }

    private static string Fingerprint(string folder) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join("|",
        Directory.GetFiles(folder, "*", SearchOption.AllDirectories).Order(StringComparer.Ordinal).Select(f => Path.GetRelativePath(folder, f) + ":" + Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(f))))))));

    [Fact]
    public void An_old_store_is_copied_upgraded_and_every_credential_is_sealed_again_without_touching_the_old_folder()
    {
        var legacy = new TaggedProtector("old-seal");
        var current = new TaggedProtector("new-seal");
        BuildOldStore(legacy);
        var before = Fingerprint(Old);

        var report = HomelabMigration.Run(new MigrationArguments(Old, New), legacy, current);

        Assert.Equal(5, report.SchemaBefore);
        Assert.Equal(Migrations.LatestVersion, report.SchemaAfter);
        Assert.Equal(1, report.CredentialsResealed);
        Assert.Equal(["cred-old"], report.CredentialsRevokedSkipped);
        Assert.Equal(1, report.Resources);
        Assert.Equal(1, report.Endpoints);
        Assert.False(report.StartupFileWritten);
        Assert.Equal(before, Fingerprint(Old));

        var blob = File.ReadAllBytes(Path.Combine(New, "credentials", "cred-a.2.bin"));
        Assert.Equal(Secret, Encoding.UTF8.GetString(current.Unprotect(blob)));
        Assert.Throws<CryptographicException>(() => legacy.Unprotect(blob));
        Assert.DoesNotContain(Secret, Encoding.Latin1.GetString(blob));
        Assert.False(File.Exists(Path.Combine(New, "credentials", "cred-old.1.bin")));

        using var db = new Database(Path.Combine(New, "state.db"));
        Assert.Equal("new-seal", db.Read(x => x.Scalar<string>("SELECT backend FROM credentials WHERE ref='cred-a'")));
        Assert.Equal("17", db.Read(x => x.Scalar<string>("SELECT value FROM settings WHERE key='observation_deadline_seconds'")));
        Assert.Equal(3, db.Read(x => x.Scalar<long>("SELECT COUNT(*) FROM principals")));
        Assert.Equal(0, db.Read(x => x.Scalar<long>("SELECT COUNT(*) FROM grants")));

        Assert.Equal(1, report.Principals.Single(p => p.Id == "agent-a").ActiveTokens);
        Assert.Equal(1, report.Principals.Single(p => p.Id == "agent-a").PolicyRules);
        Assert.Equal(0, report.Principals.Single(p => p.Id == "agent-b").ActiveTokens);
        var text = new StringWriter();
        HomelabMigrationCommand.Print(report, text);
        Assert.Contains("agent-b", text.ToString());
        Assert.Contains("need one", text.ToString());
        Assert.DoesNotContain("agent-c", text.ToString().Split((char)10).Single(l => l.StartsWith("- These active")));
        Assert.DoesNotContain(Secret, text.ToString());
    }

    [Fact]
    public async Task The_new_broker_starts_on_the_migrated_folder_and_reads_the_old_credential_with_real_windows_sealing()
    {
        if (!OperatingSystem.IsWindows()) Assert.Skip("the DPAPI path is Windows only");
        var legacy = new DpapiProtector(DpapiProtector.LegacyEntropy);
        BuildOldStore(legacy);
        // The real thing: a blob sealed under the old entropy cannot be opened by the new protector, until it is migrated.
        Assert.ThrowsAny<CryptographicException>(() => new DpapiProtector().Unprotect(File.ReadAllBytes(Path.Combine(Old, "credentials", "cred-a.2.bin"))));

        HomelabMigration.Run(new MigrationArguments(Old, New), legacy, new DpapiProtector());

        await using var b = new TestBroker(dataDirectory: New);
        using var lease = b.Runtime.Credentials.Resolve("e1", "observe");
        Assert.Equal(Secret, Encoding.UTF8.GetString(lease.Material));
        Assert.Equal(Migrations.LatestVersion, b.Runtime.Database.Read(x => x.Scalar<long>("SELECT MAX(version) FROM schema_version")));
        Assert.Equal("agent-a", b.Runtime.Security.FindByIdentity("S-1-5-21-1-2-3-1001")?.Id);
    }

    [Fact]
    public void The_startup_file_is_copied_with_paths_and_names_that_carried_the_old_brand_changed_and_everything_else_kept()
    {
        var legacy = new TaggedProtector("old-seal");
        BuildOldStore(legacy);
        var oldFile = Path.Combine(_root, "old-broker.json");
        var newFile = Path.Combine(_root, "conf", "broker.json");
        File.WriteAllText(oldFile, """
            {
              // comments and trailing commas were allowed in the old file
              "Broker": {
                "DataDirectory": "C:\\ProgramData\\HomelabBroker",
                "KeyFile": "/var/lib/homelab/old.key",
                "AgentPipeName": "homelab-agent", "AdminPipeName": "homelab-admin", "GatewayPipeName": "homelab-gateway",
                "SocketDirectory": "/run/homelab",
                "AgentSids": ["S-1-5-21-1-2-3-1001"],
                "SingleAccountMode": false,
              },
              "Logging": { "LogLevel": { "Default": "Warning" } }
            }
            """);
        var report = HomelabMigration.Run(new MigrationArguments(Old, New, oldFile, newFile, "/var/lib/piratebrig/new.key"), legacy, new TaggedProtector("new-seal"));
        Assert.True(report.StartupFileWritten);

        var json = JsonNode.Parse(File.ReadAllText(newFile))!;
        var broker = json["Broker"]!;
        Assert.Equal(Path.GetFullPath(New), (string?)broker["DataDirectory"]);
        Assert.Equal(Path.GetFullPath("/var/lib/piratebrig/new.key"), (string?)broker["KeyFile"]);
        Assert.Equal("piratebrig-agent", (string?)broker["AgentPipeName"]);
        Assert.Equal("piratebrig-admin", (string?)broker["AdminPipeName"]);
        Assert.Equal("piratebrig-gateway", (string?)broker["GatewayPipeName"]);
        Assert.Equal("/run/piratebrig", (string?)broker["SocketDirectory"]);
        Assert.Equal("S-1-5-21-1-2-3-1001", (string?)broker["AgentSids"]![0]);
        Assert.False((bool)broker["SingleAccountMode"]!);
        Assert.Equal("Warning", (string?)json["Logging"]!["LogLevel"]!["Default"]);
        Assert.DoesNotContain("homelab", File.ReadAllText(newFile), StringComparison.OrdinalIgnoreCase);
        Assert.Contains("HomelabBroker", File.ReadAllText(oldFile));
    }

    [Fact]
    public void Migration_refuses_unsafe_targets_and_leaves_nothing_behind_when_it_fails()
    {
        var legacy = new TaggedProtector("old-seal");
        var current = new TaggedProtector("new-seal");
        BuildOldStore(legacy);

        // A folder that already holds anything is never merged into.
        Directory.CreateDirectory(New);
        File.WriteAllText(Path.Combine(New, "something.txt"), "x");
        Assert.Contains("not empty", Assert.Throws<MigrationException>(() => HomelabMigration.Run(new MigrationArguments(Old, New), legacy, current)).Message);
        Assert.Equal("x", File.ReadAllText(Path.Combine(New, "something.txt")));
        File.Delete(Path.Combine(New, "something.txt"));

        Assert.Throws<MigrationException>(() => HomelabMigration.Run(new MigrationArguments(Old, Old), legacy, current));
        Assert.Throws<MigrationException>(() => HomelabMigration.Run(new MigrationArguments(Old, Path.Combine(Old, "inside")), legacy, current));
        Assert.Throws<MigrationException>(() => HomelabMigration.Run(new MigrationArguments(Path.Combine(_root, "nothing-here"), New), legacy, current));
        Assert.Throws<MigrationException>(() => HomelabMigration.Run(new MigrationArguments(Old, New, Path.Combine(_root, "only-old.json"), null), legacy, current));

        // A key that cannot open the old blobs stops everything, says nothing about the contents, and removes what was created.
        var stray = Path.Combine(_root, "stray", "broker.json"); Directory.CreateDirectory(Path.GetDirectoryName(stray)!);
        var oldFile = Path.Combine(_root, "old-broker.json");
        File.WriteAllText(oldFile, """{"Broker":{"DataDirectory":"x"}}""");
        var error = Assert.Throws<MigrationException>(() => HomelabMigration.Run(new MigrationArguments(Old, Path.Combine(_root, "n2"), oldFile, stray), new TaggedProtector("some-other-seal"), current));
        Assert.Contains("cred-a", error.Message);
        Assert.DoesNotContain(Secret, error.Message);
        Assert.False(Directory.Exists(Path.Combine(_root, "n2")));
        Assert.False(File.Exists(stray));

        // A credential the database lists but whose file is gone.
        Directory.Delete(Old, true);
        BuildOldStore(legacy, missingBlob: true);
        Assert.Contains("no stored secret", Assert.Throws<MigrationException>(() => HomelabMigration.Run(new MigrationArguments(Old, Path.Combine(_root, "n3")), legacy, current)).Message);
        Assert.False(Directory.Exists(Path.Combine(_root, "n3")));

        // A new startup file is never overwritten.
        Directory.Delete(Old, true);
        BuildOldStore(legacy);
        File.WriteAllText(stray, "keep me");
        Assert.Throws<MigrationException>(() => HomelabMigration.Run(new MigrationArguments(Old, Path.Combine(_root, "n4"), oldFile, stray), legacy, current));
        Assert.Equal("keep me", File.ReadAllText(stray));
        Assert.False(Directory.Exists(Path.Combine(_root, "n4")));
    }

    [Fact]
    public void The_command_takes_paths_only_and_reports_usage_errors_and_failures_with_distinct_exit_codes()
    {
        string Run(out int code, params string[] args) { var w = new StringWriter(); code = HomelabMigrationCommand.Run(args, w); return w.ToString(); }

        Run(out var code, "--from", Old);
        Assert.Equal(2, code);
        Run(out code, "--from", Old, "--to", New, "--password", "x");
        Assert.Equal(2, code);
        Run(out code, "--from", Old, "--from", Old, "--to", New);
        Assert.Equal(2, code);
        Run(out code, "--from");
        Assert.Equal(2, code);

        var text = Run(out code, "--from", Path.Combine(_root, "missing"), "--to", New);
        if (OperatingSystem.IsWindows()) { Assert.Equal(3, code); Assert.Contains("no state.db", text); }
        else { Assert.Equal(3, code); Assert.Contains("--old-key-file", text); }
        Assert.False(Directory.Exists(New));

        if (OperatingSystem.IsWindows())
        {
            Run(out code, "--from", Old, "--to", New, "--old-key-file", "x", "--new-key-file", "y");
            Assert.Equal(3, code);
        }
    }
}
