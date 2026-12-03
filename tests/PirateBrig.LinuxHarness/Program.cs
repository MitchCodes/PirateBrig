// Linux harness. It runs the broker's own code on Linux, with the synthetic provider only, inside a directory it is
// given (the tests use a fresh directory under /tmp). It contacts nothing and installs nothing.
//
//   checks  <dir>                      run the in-process checks; one "PASS name" or "FAIL name: reason" line each
//   serve   <dir>                      run a broker until <dir>/stop exists (or 90 seconds pass)
//   connect <socket> <expected|->      connect as the current account and list tools; prints SERVED or REFUSED:<type>
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using PirateBrig.Broker;
using PirateBrig.Broker.Admin;
using PirateBrig.Broker.Secrets;
using PirateBrig.Core;

const string Password = "synthetic-test-passphrase-01";
const string Host = "lab-linux-01";
var me = LocalIdentity.Current();

BrokerOptions Options(string root, Action<BrokerOptions>? change = null)
{
    var o = new BrokerOptions
    {
        DataDirectory = root + "/data", SocketDirectory = root + "/run", KeyFile = root + "/keys/credential.key",
        AgentIdentities = [me], AdminIdentities = [me], SingleAccountMode = true, EnableFixtureProvider = true,
        AgentPipeName = "agent", AdminPipeName = "admin", ObservationDeadlineSeconds = 3,
    };
    change?.Invoke(o);
    return o;
}

BrokerRuntime Start(BrokerOptions o, bool seed = true)
{
    var runtime = new BrokerRuntime(o, passwordIterations: 1000);
    PirateBrig.Broker.Maintenance.MaintenanceModule.Attach(runtime);
    if (!runtime.Auth.Initialized) runtime.Auth.Initialize(Password);
    if (seed && runtime.Security.FindByIdentity(me) is null)
    {
        runtime.Inventory.Import(new InventoryDocument(1,
            [new ImportResource(Host, "Lab Linux 01", "linux", true, "normal", "lab", "Synthetic fixture host", ["lab"],
                [new ImportEndpoint(Host + "-ssh", "ssh", "host.example.invalid", ["192.0.2.10"], 22, "fixture", "pin-linux-01")], null,
                [new ImportService("s_web", "web", "nginx.service")], ["system.metrics", "connectivity"])],
            [new ImportTrustProfile("pin-linux-01", "ssh-host-key", ["SHA256:" + new string('A', 43)])], []),
            "harness", null, false, runtime.Credentials.References(), runtime.Providers.Keys.ToHashSet());
        runtime.Security.AddPrincipal("agent-test", me);
        foreach (var action in RoleBundles.Observer)
            runtime.Security.AddRule(new PolicyRule("r-" + Guid.NewGuid().ToString("N")[..16], "agent-test", "allow", action, "id:" + Host, "*", true));
    }
    runtime.Start();
    return runtime;
}

static Task<IpcResponse> Call(BrokerClient c, string tool) =>
    c.SendAsync(IpcMethods.ToolsCall, JsonSerializer.SerializeToElement(new { name = tool, arguments = new { } }), CancellationToken.None);

// The enrolled agent's token. Every agent must present one (ADR 030); the agent socket is the only one it is sent on.
string? agentToken = null;
async Task<BrokerClient> Connect(string socket, string? expected, string? token = null)
{
    var c = await BrokerClient.ConnectAsync(socket, expected, TimeSpan.FromSeconds(3), CancellationToken.None);
    c.ClientToken = token ?? (socket.EndsWith("agent.sock", StringComparison.Ordinal) ? agentToken : null);
    return c;
}

static UnixFileMode Mode(string path) => File.GetUnixFileMode(path);
const UnixFileMode Others = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;

if (args.Length >= 2 && args[0] == "serve")
{
    // The gateway endpoint is opened for this account too, and one token-only client exists, so the real adapter and
    // the real gateway programs can be pointed at this broker.
    await using var runtime = Start(Options(args[1], o => o.GatewayIdentities = [me]));
    var (token, _) = runtime.Tokens.Create("client-http", "harness", 1);
    Console.WriteLine("AGENT_TOKEN " + runtime.Tokens.Create("agent-test", "harness agent", 1).Secret);
    foreach (var action in RoleBundles.Observer)
        runtime.Security.AddRule(new PolicyRule("r-" + Guid.NewGuid().ToString("N")[..16], "client-http", "allow", action, "id:" + Host, "*", true));
    Console.WriteLine("TOKEN " + token);
    Console.WriteLine("READY " + me);
    for (var i = 0; i < 900 && !File.Exists(args[1] + "/stop"); i++) await Task.Delay(100);
    return 0;
}

if (args.Length >= 3 && args[0] == "connect")
{
    try
    {
        await using var client = await Connect(args[1], args[2] == "-" ? null : args[2], args.Length > 3 ? args[3] : null);
        var r = await client.SendAsync(IpcMethods.ToolsList, JsonSerializer.SerializeToElement(new { }), CancellationToken.None);
        Console.WriteLine(r.Ok ? "SERVED " + me : "REFUSED:" + r.Error?.Code);
    }
    catch (Exception e) { Console.WriteLine("REFUSED:" + e.GetType().Name); }
    return 0;
}

if (args.Length < 2 || args[0] != "checks") { Console.Error.WriteLine("usage: checks|serve <dir> | connect <socket> <expected>"); return 2; }

var dir = args[1];
var failed = 0;
async Task Check(string name, Func<Task> body)
{
    try { await body(); Console.WriteLine("PASS " + name); }
    catch (Exception e) { failed++; Console.WriteLine($"FAIL {name}: {e.GetType().Name} {e.Message}"); }
}
static void Expect(bool condition, string what) { if (!condition) throw new InvalidOperationException(what); }
async Task<Exception?> Throws(Func<Task> body) { try { await body(); return null; } catch (Exception e) { return e; } }

await Check("options-are-validated", () =>
{
    Expect(Options(dir + "/v").Validate().Count == 0, "valid options were rejected: " + string.Join("; ", Options(dir + "/v").Validate()));
    Expect(Options(dir + "/v", o => o.KeyFile = "credential.key").Validate().Count > 0, "a relative key file was accepted");
    Expect(Options(dir + "/v", o => o.KeyFile = o.DataDirectory + "/credential.key").Validate().Count > 0, "a key file inside the data directory was accepted");
    Expect(Options(dir + "/v", o => o.AgentIdentities = ["uid:0"]).Validate().Count > 0, "root was accepted as an agent identity");
    Expect(Options(dir + "/v", o => o.AdminIdentities = ["alice"]).Validate().Count > 0, "a name was accepted as an identity");
    return Task.CompletedTask;
});

var a = Options(dir + "/a");
var agentSocket = a.SocketDirectory + "/agent.sock";
var adminSocket = a.SocketDirectory + "/admin.sock";
var first = Start(a);
agentToken = first.Tokens.Create("agent-test", "harness agent", null).Secret;

await Check("starts-with-private-files", () =>
{
    Expect(File.Exists(agentSocket) && File.Exists(adminSocket), "sockets were not created");
    Expect((Mode(a.DataDirectory) & Others) == 0, "data directory is open to others: " + Mode(a.DataDirectory));
    Expect((Mode(a.KeyFile) & Others) == 0, "key file is open to others: " + Mode(a.KeyFile));
    Expect((Mode(a.SocketDirectory) & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) == 0, "socket directory is writable by others");
    return Task.CompletedTask;
});

await Check("agent-call-over-the-socket", async () =>
{
    await using var client = await Connect(agentSocket, null);
    var r = await Call(client, "inventory_list");
    Expect(r.Ok && r.Result!.Value.GetRawText().Contains(Host, StringComparison.Ordinal), "inventory_list failed: " + r.Error?.Code);
    client.Session = new string('A', 43);
    Expect((await Call(client, "inventory_list")).Error?.Code == ErrorCodes.InvalidArgument, "a session was accepted on the agent channel");
});

await Check("admin-needs-the-password-and-reports-the-backend", async () =>
{
    await using var client = await Connect(adminSocket, null);
    Expect((await client.SendAsync("admin.status", JsonSerializer.SerializeToElement(new { }), CancellationToken.None)).Error?.Code == ErrorCodes.Unauthorized, "admin.status worked without a session");
    var login = await client.SendAsync("admin.auth.login", JsonSerializer.SerializeToElement(new { password = Password }), CancellationToken.None);
    Expect(login.Ok, "login failed: " + login.Error?.Code);
    client.Session = login.Result!.Value.GetProperty("session").GetString();
    var status = (await client.SendAsync("admin.status", JsonSerializer.SerializeToElement(new { }), CancellationToken.None)).Result!.Value;
    Expect(status.GetProperty("credentialBackend").GetString() == "aes-gcm-key-file", "unexpected backend");
    Expect(status.GetProperty("platform").GetString() == "linux", "unexpected platform");
    Expect(status.GetProperty("isolation").GetString() == "single-account", "unexpected isolation");
});

await Check("client-refuses-a-socket-owned-by-another-account", async () =>
{
    var e = await Throws(async () => { await using var c = await Connect(agentSocket, "uid:4242"); });
    Expect(e is BrokerIdentityException, "expected BrokerIdentityException, got " + e?.GetType().Name);
});

await Check("second-broker-cannot-take-the-sockets", async () =>
{
    var e = await Throws(() => { var second = Start(Options(dir + "/a2", o => o.SocketDirectory = a.SocketDirectory)); return second.DisposeAsync().AsTask(); });
    Expect(e is IOException, "expected IOException, got " + e?.GetType().Name);
    await using var client = await Connect(agentSocket, null);
    Expect((await Call(client, "inventory_list")).Ok, "the first broker stopped serving");
});

await Check("credentials-are-sealed-and-tampering-is-detected", async () =>
{
    const string marker = "MARKER-secret-value-7f3a";
    first.Credentials.Register("cred-a", "password", "svc", Encoding.UTF8.GetBytes(marker), null);
    var blobs = Directory.GetFiles(a.DataDirectory, "*.bin", SearchOption.AllDirectories);
    Expect(blobs.Length == 1, "expected one credential blob");
    foreach (var file in Directory.GetFiles(a.DataDirectory, "*", SearchOption.AllDirectories))
    {
        using var s = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var m = new MemoryStream(); s.CopyTo(m);
        Expect(!Encoding.Latin1.GetString(m.ToArray()).Contains(marker, StringComparison.Ordinal), "the secret is stored in clear in " + Path.GetFileName(file));
    }
    var blob = File.ReadAllBytes(blobs[0]);
    var again = new AesGcmFileKeyProtector(a.KeyFile);
    Expect(Encoding.UTF8.GetString(again.Unprotect(blob)).Contains(marker, StringComparison.Ordinal), "a new protector could not open the blob");
    blob[^1] ^= 1;
    var e = await Throws(() => { again.Unprotect(blob); return Task.CompletedTask; });
    Expect(e is CryptographicException, "a tampered blob was accepted");
    File.WriteAllBytes(dir + "/other.key", RandomNumberGenerator.GetBytes(32));
    File.SetUnixFileMode(dir + "/other.key", UnixFileMode.UserRead | UnixFileMode.UserWrite);
    blob[^1] ^= 1;
    e = await Throws(() => { new AesGcmFileKeyProtector(dir + "/other.key").Unprotect(blob); return Task.CompletedTask; });
    Expect(e is CryptographicException, "a blob opened under a different key");
});

await first.DisposeAsync();

await Check("restart-keeps-state-and-removes-sockets", async () =>
{
    Expect(!File.Exists(agentSocket), "the socket was left behind after shutdown");
    await using var again = Start(a, seed: false);
    Expect(again.Auth.Initialized && again.Security.FindByIdentity(me)?.Id == "agent-test", "state was lost");
    Expect(again.Security.FindByIdentity(me)!.BindingKind == LocalIdentity.UnixUidKind, "principal is not bound to a unix uid");
    await using var client = await Connect(agentSocket, null);
    Expect((await Call(client, "inventory_list")).Ok, "not serving after restart");
});

await Check("leftover-socket-path-is-replaced", async () =>
{
    // What a crashed broker leaves behind: an entry at the socket path that nothing is listening on.
    File.WriteAllBytes(agentSocket, []);
    await using var again = Start(a, seed: false);
    await using var client = await Connect(agentSocket, null);
    Expect((await Call(client, "inventory_list")).Ok, "not serving after replacing a stale socket");
});

await Check("unlisted-account-is-not-served", async () =>
{
    var b = Options(dir + "/b", o => o.AgentIdentities = ["uid:4242"]);
    await using var runtime = Start(b);
    var e = await Throws(async () => { await using var c = await Connect(b.SocketDirectory + "/agent.sock", null); await Call(c, "inventory_list"); });
    Expect(e is IOException, "expected the connection to be closed, got " + (e?.GetType().Name ?? "an answer"));
    // The same account is listed on the admin channel and is served there.
    await using var admin = await Connect(b.SocketDirectory + "/admin.sock", null);
    Expect((await admin.SendAsync("admin.auth.state", JsonSerializer.SerializeToElement(new { }), CancellationToken.None)).Ok, "admin channel did not answer");
});

await Check("writable-socket-directory-is-refused", async () =>
{
    var c = Options(dir + "/c");
    Directory.CreateDirectory(c.SocketDirectory);
    File.SetUnixFileMode(c.SocketDirectory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute | UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute);
    var e = await Throws(() => { var r = Start(c); return r.DisposeAsync().AsTask(); });
    Expect(e is InvalidOperationException, "a group-writable socket directory was accepted");
});

await Check("open-data-directory-is-refused", async () =>
{
    var d = Options(dir + "/d");
    Directory.CreateDirectory(d.DataDirectory);
    File.SetUnixFileMode(d.DataDirectory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute | UnixFileMode.GroupRead | UnixFileMode.GroupExecute);
    var e = await Throws(() => { var r = Start(d); return r.DisposeAsync().AsTask(); });
    Expect(e is InvalidOperationException, "a group-readable data directory was accepted");
});

await Check("readable-key-file-is-refused", async () =>
{
    File.SetUnixFileMode(a.KeyFile, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead);
    var e = await Throws(() => { var r = Start(a, seed: false); return r.DisposeAsync().AsTask(); });
    Expect(e is InvalidOperationException, "a group-readable key file was accepted");
    File.SetUnixFileMode(a.KeyFile, UnixFileMode.UserRead | UnixFileMode.UserWrite);
});

await Check("migration-reseals-old-credentials-under-the-key-file", () =>
{
    // An installation from before the rename: its blob is sealed with the old label under the old key.
    var root = dir + "/migrate";
    var oldKey = root + "/old-keys/credential.key";
    Directory.CreateDirectory(root + "/old-keys", UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    File.WriteAllBytes(oldKey, RandomNumberGenerator.GetBytes(32));
    File.SetUnixFileMode(oldKey, UnixFileMode.UserRead | UnixFileMode.UserWrite);
    Directory.CreateDirectory(root + "/old/credentials", UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    using (var old = new PirateBrig.Broker.Persistence.Database(root + "/old/state.db"))
        old.Write(x => x.Exec("INSERT INTO credentials(ref, backend, kind, username, status, generation, created_at) VALUES ('cred-a','aes-gcm-key-file','password','svc','active',1,'2026-11-01T00:00:00Z')"));
    const string secret = "OLD-secret-value-31c9";
    var legacy = new AesGcmFileKeyProtector(oldKey, AesGcmFileKeyProtector.LegacyLabel, createIfMissing: false);
    File.WriteAllBytes(root + "/old/credentials/cred-a.1.bin", legacy.Protect(Encoding.UTF8.GetBytes(secret)));
    Expect(Throws(() => { new AesGcmFileKeyProtector(oldKey).Unprotect(File.ReadAllBytes(root + "/old/credentials/cred-a.1.bin")); return Task.CompletedTask; }).Result is CryptographicException, "the new label opened an old blob");

    var newKey = root + "/new-keys/credential.key";
    var output = new StringWriter();
    var code = PirateBrig.Broker.Migration.HomelabMigrationCommand.Run(["--from", root + "/old", "--to", root + "/new", "--old-key-file", oldKey, "--new-key-file", newKey], output);
    Expect(code == 0, "migration failed: " + output);
    var sealedBlob = File.ReadAllBytes(root + "/new/credentials/cred-a.1.bin");
    Expect(Encoding.UTF8.GetString(new AesGcmFileKeyProtector(newKey).Unprotect(sealedBlob)) == secret, "the migrated blob does not open with the new protector");
    Expect(Throws(() => { legacy.Unprotect(sealedBlob); return Task.CompletedTask; }).Result is CryptographicException, "the old label opened a migrated blob");
    Expect(!output.ToString().Contains(secret, StringComparison.Ordinal), "the report printed a secret");
    Expect((File.GetUnixFileMode(root + "/new") & (UnixFileMode.GroupRead | UnixFileMode.OtherRead | UnixFileMode.GroupExecute | UnixFileMode.OtherExecute)) == 0, "the new data directory is not private");

    // A missing old key file is refused and nothing is created.
    var again = new StringWriter();
    Expect(PirateBrig.Broker.Migration.HomelabMigrationCommand.Run(["--from", root + "/old", "--to", root + "/new2", "--old-key-file", root + "/absent.key", "--new-key-file", newKey], again) == 3, "a missing old key was accepted");
    Expect(!Directory.Exists(root + "/new2"), "a failed migration left a folder");
    return Task.CompletedTask;
});

Console.WriteLine(failed == 0 ? "DONE ok" : $"DONE {failed} failed");
return failed == 0 ? 0 : 1;
