using System.Text;
using System.Text.Json;
using PirateBrig.Broker.Connections;
using PirateBrig.Core;
using PirateBrig.Tests;

namespace PirateBrig.IntegrationTests;

/// <summary>Remembers the last secret a connection presented to the runner, so a test can look at the key the broker made. Nothing is sent anywhere.</summary>
internal sealed class SecretCapturingRunner : ISshCommandRunner
{
    public byte[] Secret { get; private set; } = [];

    public Task<SshCommandResult> RunAsync(SshEndpoint endpoint, byte[] secret, string commandText, TimeSpan timeout, int maxBytes, CancellationToken ct)
    {
        Secret = secret.ToArray();
        return Task.FromResult(new SshCommandResult(0, SshLoginShell.PosixAnswer(commandText), "", false));
    }
}

/// <summary>The key pair the broker makes and the setup text for the owner's own agent (ADR 046), with no host involved.</summary>
public class SshSetupTests
{
    private const string Fingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    private static Dictionary<string, object?> Config(string mode = "strict", string authentication = "key", Action<Dictionary<string, object?>>? more = null)
    {
        var c = new Dictionary<string, object?>
        {
            ["address"] = "192.0.2.50", ["port"] = 2222, ["username"] = "brig", ["fingerprint"] = Fingerprint, ["authentication"] = authentication, ["mode"] = mode, ["resources"] = "allow",
        };
        more?.Invoke(c);
        return c;
    }

    private static SshConnector.Config Parse(object config) => SshConnector.ReadConfig(JsonSerializer.SerializeToElement(config));

    private static async Task<(TestBroker Broker, SecretCapturingRunner Runner)> ArrangeAsync(object? config = null, bool generate = true)
    {
        var runner = new SecretCapturingRunner();
        var b = new TestBroker(sshCommands: runner);
        var created = await b.AdminCallAsync("admin.connections.create", generate
            ? new { id = "box", type = "ssh", name = "Box", config = config ?? Config(), generateKey = true }
            : (object)new { id = "box", type = "ssh", name = "Box", config = config ?? Config(), secretBase64 = Convert.ToBase64String("synthetic"u8.ToArray()) });
        Assert.True(created.Ok, created.Error?.Code + " " + created.Result?.GetRawText());
        return (b, runner);
    }

    private static async Task<byte[]> SecretOfAsync(TestBroker b, SecretCapturingRunner runner)
    {
        await b.AdminCallAsync("admin.connections.test", new { id = "box" });
        Assert.NotEmpty(runner.Secret);
        return runner.Secret;
    }

    // ---------------------------------------------------------------- the key

    [Fact]
    public async Task The_broker_makes_the_key_and_only_the_public_half_is_ever_shown()
    {
        var (b, runner) = await ArrangeAsync();
        await using var _b = b;
        var secret = await SecretOfAsync(b, runner);
        var pem = Encoding.ASCII.GetString(secret);
        Assert.StartsWith("-----BEGIN EC PRIVATE KEY-----", pem, StringComparison.Ordinal);

        // The stored secret is a key the SSH library can use, and it is the one the public half belongs to.
        var key = SshKeys.PublicKeyOf(secret);
        Assert.NotNull(key);
        Assert.Equal("ecdsa-sha2-nistp256", key.Algorithm);
        Assert.Matches("^SHA256:[A-Za-z0-9+/]{43}$", key.Fingerprint);

        var created = await b.AdminCallAsync("admin.connections.get", new { id = "box" });
        var shown = created.Result!.Value.GetProperty("publicKey");
        Assert.Equal(key.Fingerprint, shown.GetProperty("fingerprint").GetString());
        Assert.Equal("ecdsa-sha2-nistp256", shown.GetProperty("algorithm").GetString());
        Assert.StartsWith("ecdsa-sha2-nistp256 " + key.Body + " piratebrig-box", shown.GetProperty("authorizedKey").GetString(), StringComparison.Ordinal);

        // Nothing that leaves the broker holds the private half: not the replies, not the setup text, not the audit rows, not the logs.
        var inner = string.Concat(pem.Split('\n').Where(l => !l.StartsWith("-----", StringComparison.Ordinal))).Trim();
        var everything = new List<string>
        {
            created.Result.Value.GetRawText(),
            (await b.AdminCallAsync("admin.ssh.setup", new { id = "box" })).Result!.Value.GetRawText(),
            (await b.AdminCallAsync("admin.connections.list", new { })).Result!.Value.GetRawText(),
            JsonSerializer.Serialize(b.AuditRows()),
            string.Join("\n", b.Logs.Lines),
        };
        foreach (var text in everything)
        {
            Assert.DoesNotContain("PRIVATE KEY", text, StringComparison.Ordinal);
            Assert.DoesNotContain(inner[..40], text, StringComparison.Ordinal);
            Assert.DoesNotContain(Convert.ToBase64String(secret), text, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task A_new_key_replaces_the_old_one_and_the_revision_moves_on()
    {
        var (b, runner) = await ArrangeAsync();
        await using var _b = b;
        var before = (await b.AdminCallAsync("admin.connections.get", new { id = "box" })).Result!.Value;

        var rotated = await b.AdminCallAsync("admin.connections.update", new { id = "box", generateKey = true });
        Assert.True(rotated.Ok, rotated.Error?.Code);
        var after = (await b.AdminCallAsync("admin.connections.get", new { id = "box" })).Result!.Value;

        Assert.NotEqual(before.GetProperty("publicKey").GetProperty("fingerprint").GetString(), after.GetProperty("publicKey").GetProperty("fingerprint").GetString());
        Assert.True(after.GetProperty("connection").GetProperty("revision").GetInt32() > before.GetProperty("connection").GetProperty("revision").GetInt32());
        // The reply to the request that made it shows the public half, once, and the same one the page reads afterwards.
        Assert.Equal(after.GetProperty("publicKey").GetProperty("fingerprint").GetString(), rotated.Result!.Value.GetProperty("publicKey").GetProperty("fingerprint").GetString());
        Assert.NotEmpty(await SecretOfAsync(b, runner));
    }

    [Fact]
    public async Task A_key_made_by_the_broker_is_refused_whenever_it_would_be_meaningless_or_would_replace_a_pasted_one()
    {
        var (b, _) = await ArrangeAsync(generate: false);
        await using var _b = b;
        var pasted = Convert.ToBase64String("synthetic"u8.ToArray());

        // Together with a secret the administrator pasted.
        var both = await b.AdminCallAsync("admin.connections.create", new { id = "two", type = "ssh", name = "Two", config = Config(), secretBase64 = pasted, generateKey = true });
        Assert.False(both.Ok);
        Assert.Equal(ErrorCodes.InvalidArgument, both.Error!.Code);
        Assert.Equal(ErrorCodes.NotFound, (await b.AdminCallAsync("admin.connections.get", new { id = "two" })).Error!.Code);

        // With a password connection, which has no key.
        var password = await b.AdminCallAsync("admin.connections.create", new { id = "pw", type = "ssh", name = "Pw", config = Config(authentication: "password"), generateKey = true });
        Assert.False(password.Ok);
        Assert.Equal(ErrorCodes.InvalidArgument, password.Error!.Code);

        // In the same request that clears the secret.
        var clear = await b.AdminCallAsync("admin.connections.update", new { id = "box", generateKey = true, clearSecret = true });
        Assert.False(clear.Ok);

        // On a connection that is not SSH.
        var other = await b.AdminCallAsync("admin.connections.create", new { id = "d", type = "demo", name = "Demo", config = new { }, generateKey = true });
        Assert.False(other.Ok);
        Assert.Equal(ErrorCodes.InvalidArgument, other.Error!.Code);
    }

    // ---------------------------------------------------------------- the setup text

    [Fact]
    public async Task The_setup_is_read_only_needs_a_strict_ssh_connection_and_says_nothing_about_an_unknown_one()
    {
        var (b, _) = await ArrangeAsync();
        await using var _b = b;
        Assert.Equal(ErrorCodes.NotFound, (await b.AdminCallAsync("admin.ssh.setup", new { id = "nobody" })).Error!.Code);

        Assert.True((await b.AdminCallAsync("admin.connections.create", new { id = "std", type = "ssh", name = "S", config = Config(mode: "standard", more: c => c.Remove("resources")), secretBase64 = Convert.ToBase64String("x"u8.ToArray()) })).Ok);
        Assert.Equal(ErrorCodes.PreconditionFailed, (await b.AdminCallAsync("admin.ssh.setup", new { id = "std" })).Error!.Code);

        Assert.True((await b.AdminCallAsync("admin.connections.create", new { id = "d", type = "demo", name = "D", config = new { } })).Ok);
        Assert.Equal(ErrorCodes.CapabilityUnavailable, (await b.AdminCallAsync("admin.ssh.setup", new { id = "d" })).Error!.Code);

        // An agent has no way to ask: it is not an administrative method.
        var agent = await b.CallAsync("admin.ssh.setup", """{"id":"box"}""");
        Assert.False(agent.Ok);
    }

    [Fact]
    public async Task The_setup_text_gives_the_agent_its_rules_the_public_key_and_the_reviewed_helper_and_never_a_private_key()
    {
        var (b, _) = await ArrangeAsync(Config(more: c => { c["docker"] = new { read = "allow", update = "allow" }; c["systemd"] = new { read = "allow" }; }));
        await using var _b = b;
        var result = (await b.AdminCallAsync("admin.ssh.setup", new { id = "box" })).Result!.Value;
        var text = result.GetProperty("instructions").GetString()!;
        var key = result.GetProperty("publicKey");

        Assert.Equal(HelperAssets.Sha256, result.GetProperty("helper").GetProperty("sha256").GetString());
        Assert.Equal("brig", result.GetProperty("account").GetString());
        Assert.Contains("HARD RULES", text);
        Assert.Contains("Never ask for, look for, read, type or store the PirateBrig administrator password", text);
        Assert.Contains("wait for their clear yes", text);
        Assert.Contains("No private key is in this text", text);
        // The key file entry is the public line, restricted, and the fingerprint is what the owner compares with the portal.
        Assert.Contains("restrict " + key.GetProperty("authorizedKey").GetString(), text, StringComparison.Ordinal);
        Assert.Contains(key.GetProperty("fingerprint").GetString()!, text, StringComparison.Ordinal);
        Assert.Contains("ForceCommand /usr/local/sbin/piratebrig-exec", text);
        Assert.Contains("AuthenticationMethods publickey", text);
        Assert.Contains("sshd -t", text);
        Assert.Contains("192.0.2.50", text);
        // The helper itself is in the text, between markers, byte for byte.
        var begin = text.IndexOf("=== THE HELPER FILE", StringComparison.Ordinal);
        var end = text.IndexOf("=== END OF THE HELPER FILE ===", StringComparison.Ordinal);
        Assert.True(begin > 0 && end > begin);
        var body = text[(text.IndexOf('\n', begin) + 1)..end];
        Assert.Equal(HelperAssets.Text.TrimEnd('\n') + "\n", body);
        Assert.DoesNotContain("PRIVATE KEY", text);
        // The sudoers lines are exactly the generator's, and only because docker and systemd are on.
        Assert.True(result.GetProperty("sudoers").GetProperty("needed").GetBoolean());
        // (Each line is indented in the text, so they are compared one by one.)
        var sudoers = SshSudoers.File(Parse(Config(more: c => { c["docker"] = new { read = "allow", update = "allow" }; c["systemd"] = new { read = "allow" }; })));
        foreach (var line in sudoers.Split('\n', StringSplitOptions.RemoveEmptyEntries)) Assert.Contains(line, text, StringComparison.Ordinal);
        Assert.Contains("NOPASSWD", text);
        Assert.False(result.TryGetProperty("kubernetesRbac", out _));
    }

    [Fact]
    public async Task With_nothing_that_needs_root_there_is_no_sudoers_step_and_no_cluster_step()
    {
        var (b, _) = await ArrangeAsync();
        await using var _b = b;
        var result = (await b.AdminCallAsync("admin.ssh.setup", new { id = "box" })).Result!.Value;
        Assert.False(result.GetProperty("sudoers").GetProperty("needed").GetBoolean());
        var text = result.GetProperty("instructions").GetString()!;
        Assert.Contains("there is nothing to install here. Do NOT create a sudoers file", text, StringComparison.Ordinal);
        Assert.DoesNotContain("visudo", text);
        Assert.DoesNotContain("STEP 7. Kubernetes", text);
    }

    [Fact]
    public async Task The_kubernetes_rights_are_narrow_follow_the_namespace_list_and_never_include_secrets()
    {
        var scoped = Config(more: c => c["kubernetes"] = new { read = "allow", update = "review", onlyNamespaces = true, namespaces = new[] { "web", "jobs" } });
        var (b, _) = await ArrangeAsync(scoped);
        await using var _b = b;
        var result = (await b.AdminCallAsync("admin.ssh.setup", new { id = "box" })).Result!.Value;
        var rbac = result.GetProperty("kubernetesRbac").GetString()!;
        var text = result.GetProperty("instructions").GetString()!;

        Assert.Equal(2, CountOf(rbac, "kind: Role\n"));
        Assert.Equal(2, CountOf(rbac, "kind: RoleBinding"));
        Assert.DoesNotContain("ClusterRole", rbac);
        Assert.Contains("namespace: web", rbac);
        Assert.Contains("namespace: jobs", rbac);
        Assert.Contains("deployments", rbac);
        Assert.DoesNotContain("delete", rbac);
        Assert.DoesNotMatch(@"resources: \[[^\]]*(secrets|configmaps)", rbac);
        Assert.Contains("never copy the", text);
        Assert.Contains("auth can-i list secrets", text);

        // Without a namespace list the rights are cluster-wide, and nodes are in them only for what was switched on.
        var wide = Config(more: c => c["kubernetes"] = new { read = "allow", delete = "allow" });
        Assert.True((await b.AdminCallAsync("admin.connections.update", new { id = "box", config = wide })).Ok);
        var all = (await b.AdminCallAsync("admin.ssh.setup", new { id = "box" })).Result!.Value.GetProperty("kubernetesRbac").GetString()!;
        Assert.Contains("kind: ClusterRole\n", all);
        Assert.Contains("verbs: [delete]", all);
        Assert.DoesNotMatch(@"resources: \[[^\]]*(secrets|configmaps)", all);
    }

    private static int CountOf(string text, string part)
    {
        var n = 0;
        for (var i = text.IndexOf(part, StringComparison.Ordinal); i >= 0; i = text.IndexOf(part, i + part.Length, StringComparison.Ordinal)) n++;
        return n;
    }

    // ---------------------------------------------------------------- the generator on its own

    [Theory]
    [InlineData("a'; rm -rf /; '")]
    [InlineData("brig user")]
    [InlineData("$(id)")]
    [InlineData("a\nb")]
    [InlineData("")]
    public void Settings_that_could_become_a_command_are_refused_before_any_text_is_written(string username)
    {
        var good = Parse(Config());
        Assert.Throws<ArgumentException>(() => SshSetup.Build(new SshSetup.Input("box", "Box", good with { Username = username }, null)));
    }

    [Theory]
    [InlineData("/usr/local/sbin/x; id")]
    [InlineData("/usr/local/../x")]
    [InlineData("relative/x")]
    [InlineData("/a b")]
    public void A_helper_path_that_is_not_plain_is_refused(string helper)
    {
        Assert.Throws<ArgumentException>(() => SshSetup.Build(new SshSetup.Input("box", "Box", Parse(Config()) with { Helper = helper }, null)));
    }

    [Fact]
    public void Quoting_keeps_any_value_inside_one_word_and_names_are_reduced_to_plain_characters()
    {
        Assert.Equal("'a'\\''b'", SshSetup.Q("a'b"));
        Assert.Equal("'$(id) `x`'", SshSetup.Q("$(id) `x`"));
        Assert.Equal("box", SshSetup.Plain("b o\nx"));
        Assert.Equal("connection", SshSetup.Plain("$;'"));
        Assert.Equal(64, SshSetup.Plain(new string('a', 500)).Length);

        // A connection id or name with odd characters cannot reach the text in any form but the plain one.
        var text = SshSetup.Build(new SshSetup.Input("x';id", "Bo'x\n$(id)", Parse(Config()), null)).Instructions;
        Assert.DoesNotContain("$(id)", text);
        Assert.DoesNotContain("x';id", text);
        Assert.Contains("no key PirateBrig can read", text);
    }

    [Fact]
    public void The_sshd_block_confines_the_account_and_turns_off_everything_an_interactive_login_would_need()
    {
        var block = SshSetup.SshdBlock("brig", "/usr/local/sbin/piratebrig-exec", "/etc/ssh/piratebrig/brig.authorized_keys");
        foreach (var line in new[]
        {
            "Match User brig", "AuthenticationMethods publickey", "AuthorizedKeysFile /etc/ssh/piratebrig/brig.authorized_keys", "ForceCommand /usr/local/sbin/piratebrig-exec", "PermitTTY no",
            "AllowTcpForwarding no", "AllowAgentForwarding no", "AllowStreamLocalForwarding no", "X11Forwarding no", "PermitTunnel no", "GatewayPorts no", "PermitUserRC no",
        })
            Assert.Contains(line, block);
    }
}

/// <summary>The sshd settings the setup text writes, checked by a real sshd's own parser on the throwaway WSL machine (nothing is installed, no root).</summary>
[Collection("ssh-fixture")]
public sealed class SshSetupSshdTests(SshFixture fixture)
{
    [Fact]
    public async Task The_drop_in_applies_to_the_one_account_and_nothing_after_it_in_the_main_file()
    {
        if (fixture.Value is null) Assert.Skip(fixture.Unavailable ?? "SSH fixture unavailable");
        var work = Path.Combine(Path.GetTempPath(), "piratebrig-tests", "sshd-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(work);
        try
        {
            var user = "brig";
            await File.WriteAllTextAsync(Path.Combine(work, "drop-in.conf"), SshSetup.SshdBlock(user, "/usr/local/sbin/piratebrig-exec", "/etc/ssh/piratebrig/brig.authorized_keys") + "\n", new UTF8Encoding(false));
            // The setting after the Include is the proof that the account's block ends with its own file.
            await File.WriteAllTextAsync(Path.Combine(work, "main.conf"), "HostKey /tmp/piratebrig-sshd-check/hk\nInclude /tmp/piratebrig-sshd-check/conf.d/*.conf\nMaxAuthTries 3\n", new UTF8Encoding(false));
            await File.WriteAllTextAsync(Path.Combine(work, "check.sh"), """
                set -e
                D=/tmp/piratebrig-sshd-check
                rm -rf "$D"; mkdir -p "$D/conf.d"; chmod 700 "$D"
                cp "$1/main.conf" "$D/main.conf"; cp "$1/drop-in.conf" "$D/conf.d/50-piratebrig-brig.conf"
                ssh-keygen -q -t ed25519 -N '' -f "$D/hk"
                SSHD="$(command -v sshd || true)"
                if [ -z "$SSHD" ]; then
                  SSHD=/tmp/piratebrig-ssh-fixture/root/usr/sbin/sshd
                  export LD_LIBRARY_PATH=/tmp/piratebrig-ssh-fixture/root/usr/lib/x86_64-linux-gnu:/tmp/piratebrig-ssh-fixture/root/lib/x86_64-linux-gnu
                fi
                "$SSHD" -t -f "$D/main.conf" && echo CONFIG-OK
                for u in brig root other; do
                  echo "== $u"
                  "$SSHD" -T -f "$D/main.conf" -C "user=$u,host=localhost,addr=127.0.0.1" | grep -E '^(forcecommand|authorizedkeysfile|permittty|allowtcpforwarding|authenticationmethods|maxauthtries|x11forwarding|permituserrc) '
                done
                rm -rf "$D"
                """.Replace("\r\n", "\n"), new UTF8Encoding(false));

            var (code, output) = await SshFixture.WslAsync("-d", "Ubuntu", "--", "bash", SshFixture.ToWsl(Path.Combine(work, "check.sh")), SshFixture.ToWsl(work));
            Assert.True(code == 0, output);
            Assert.Contains("CONFIG-OK", output);

            string Section(string name)
            {
                var start = output.IndexOf("== " + name, StringComparison.Ordinal);
                Assert.True(start >= 0, output);
                var next = output.IndexOf("== ", start + 3, StringComparison.Ordinal);
                return next < 0 ? output[start..] : output[start..next];
            }

            var brig = Section("brig");
            Assert.Contains("forcecommand /usr/local/sbin/piratebrig-exec", brig);
            Assert.Contains("authorizedkeysfile /etc/ssh/piratebrig/brig.authorized_keys", brig);
            Assert.Contains("permittty no", brig);
            Assert.Contains("allowtcpforwarding no", brig);
            Assert.Contains("authenticationmethods publickey", brig);
            Assert.Contains("maxauthtries 3", brig);

            foreach (var other in new[] { "root", "other" })
            {
                var s = Section(other);
                Assert.DoesNotContain("forcecommand /usr/local", s);
                Assert.DoesNotContain("piratebrig", s);
                Assert.DoesNotContain("permittty no", s);
                Assert.DoesNotContain("authenticationmethods publickey", s);
                // The line after the Include still applies to them: the account's block did not swallow the rest of the main file.
                Assert.Contains("maxauthtries 3", s);
            }
        }
        finally { try { Directory.Delete(work, recursive: true); } catch (IOException) { } }
    }
}
