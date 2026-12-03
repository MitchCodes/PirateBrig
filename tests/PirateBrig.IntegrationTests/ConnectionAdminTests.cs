using System.Net;
using System.Text;
using PirateBrig.Broker;
using PirateBrig.Broker.Admin;
using PirateBrig.Broker.Providers.Ssh;
using PirateBrig.Core;
using PirateBrig.Tests;

namespace PirateBrig.IntegrationTests;

/// <summary>The administrative methods behind the portal's Connections pages, over the real admin pipe.</summary>
public class ConnectionAdminTests
{
    private const string R = "ssh-host-1";

    private static (TestBroker Broker, FakeSsh Ssh) Arrange(bool enabled = false, bool bindCredential = true)
    {
        var ssh = new FakeSsh();
        var b = Maint.Arrange(ssh: _ => ssh);
        b.Runtime.Credentials.Register("cred-observe", "ssh-private-key", "observer", "synthetic-observe-key"u8.ToArray(), null);
        b.Runtime.Inventory.Import(new InventoryDocument(1,
        [
            new ImportResource(R, "SSH host", "linux", enabled,
                Endpoints: [new ImportEndpoint(R + "-ssh", "ssh", "fixture.example.invalid", ["192.0.2.50"], 22, SshLinuxProvider.Id, "pin-ssh-1")],
                CredentialBindings: bindCredential ? [new ImportBinding(R + "-ssh", "observe", "cred-observe")] : [],
                Services: [new ImportService("s_web1", "web", "nginx.service")],
                RequestedCapabilities: ["system.metrics", "connectivity"]),
        ], [new ImportTrustProfile("pin-ssh-1", "ssh-host-key", ["SHA256:" + new string('B', 43)])]), "test", null, false, b.Runtime.Credentials.References(), b.Runtime.Providers.Keys.ToHashSet());
        b.Grant(RoleBundles.Observer, "id:" + R);
        return (b, ssh);
    }

    [Fact]
    public async Task Fetching_a_host_key_reports_it_for_confirmation_and_pins_nothing()
    {
        var (b, ssh) = Arrange();
        await using var _ = b;
        var revision = b.Runtime.Inventory.Revision;
        var pins = b.Runtime.Inventory.TrustProfileIds().Count;

        var r = await b.AdminCallAsync(ConnectionAdmin.ProbeHostKey, new { address = "192.0.2.77", port = 2222 });
        Assert.True(r.Ok, r.Error?.Code);
        var data = r.Result!.Value;
        Assert.True(data.GetProperty("reachable").GetBoolean());
        Assert.Equal("SHA256:" + new string('F', 43), data.GetProperty("fingerprint").GetString());
        Assert.Equal("ssh-ed25519", data.GetProperty("algorithm").GetString());
        Assert.False(data.GetProperty("pinned").GetBoolean());
        Assert.Equal((IPAddress.Parse("192.0.2.77"), 2222), Assert.Single(ssh.KeyFetches));

        // Nothing was stored, trusted or changed by looking.
        Assert.Equal(revision, b.Runtime.Inventory.Revision);
        Assert.Equal(pins, b.Runtime.Inventory.TrustProfileIds().Count);
        Assert.Equal(["SHA256:" + new string('B', 43)], b.Runtime.Inventory.GetTrust("pin-ssh-1")!.Fingerprints);

        ssh.HostKey = null;
        var silent = (await b.AdminCallAsync(ConnectionAdmin.ProbeHostKey, new { address = "192.0.2.78" })).Result!.Value;
        Assert.False(silent.GetProperty("reachable").GetBoolean());
        Assert.Equal(22, ssh.KeyFetches[^1].Port);
    }

    [Theory]
    [InlineData("host.example.invalid", 22)]   // a name: not resolved here
    [InlineData("127.0.0.1", 22)]              // this machine
    [InlineData("169.254.169.254", 22)]        // link-local and metadata
    [InlineData("224.0.0.1", 22)]
    [InlineData("192.0.2.77; reboot", 22)]
    [InlineData("192.0.2.0/24", 22)]           // a range: one address only
    [InlineData("192.0.2.77", 0)]
    [InlineData("192.0.2.77", 70000)]
    public async Task A_host_key_is_fetched_only_from_one_literal_permitted_address(string address, int port)
    {
        var (b, ssh) = Arrange();
        await using var _ = b;
        Assert.Equal(ErrorCodes.InvalidArgument, (await b.AdminCallAsync(ConnectionAdmin.ProbeHostKey, new { address, port })).Error!.Code);
        Assert.Empty(ssh.KeyFetches);
    }

    [Fact]
    public async Task The_connection_methods_need_a_session_like_every_other_admin_method()
    {
        var (b, ssh) = Arrange();
        await using var _ = b;
        await using var anonymous = await b.AdminRawAsync();
        foreach (var (method, body) in new (string, object)[]
        {
            (ConnectionAdmin.ProbeHostKey, new { address = "192.0.2.77" }), (ConnectionAdmin.Test, new { resourceId = R }),
            (ConnectionAdmin.LogPolicyGet, new { resourceId = R }), (ConnectionAdmin.ResourceRemove, new { resourceId = R }),
        })
        {
            Assert.Contains(method, b.Runtime.Admin.KnownMethods);
            Assert.Equal(ErrorCodes.Unauthorized, (await anonymous.SendAsync(method, body, CancellationToken.None)).Error!.Code);
        }
        Assert.Empty(ssh.KeyFetches);
        Assert.NotNull(b.Runtime.Inventory.GetResource(R));
        // And none of them exists on the agent channel.
        await using var agent = await b.AgentAsync();
        Assert.Equal(ErrorCodes.InvalidArgument, (await agent.SendAsync(ConnectionAdmin.ProbeHostKey, new { address = "192.0.2.77" }, CancellationToken.None)).Error!.Code);
    }

    [Fact]
    public async Task A_connection_can_be_tested_before_it_is_enabled()
    {
        var (b, ssh) = Arrange(enabled: false);
        await using var _ = b;

        var ok = (await b.AdminCallAsync(ConnectionAdmin.Test, new { resourceId = R })).Result!.Value;
        Assert.False(ok.GetProperty("enabled").GetBoolean());
        Assert.True(ok.GetProperty("reachable").GetBoolean());
        Assert.Equal("verified", ok.GetProperty("hostKey").GetString());
        Assert.True(ok.GetProperty("authenticated").GetBoolean());
        Assert.Equal("bound", ok.GetProperty("credential").GetString());
        Assert.Equal(SshLinuxProvider.Id, ok.GetProperty("providerId").GetString());

        // The agent still cannot use a connection that is switched off.
        Assert.False((await b.CallAsync("health_get", $$"""{"resourceId":"{{R}}"}""")).Ok);

        // A host that presents a different key is reported as such, not papered over.
        ssh.Probe = (_, _) => new ConnectivityObservation(true, "failed", null, null);
        var wrongKey = (await b.AdminCallAsync(ConnectionAdmin.Test, new { resourceId = R })).Result!.Value;
        Assert.Equal("failed", wrongKey.GetProperty("hostKey").GetString());
        Assert.False(wrongKey.TryGetProperty("authenticated", out var noAnswer), noAnswer.ToString()); // no login was attempted, so there is no answer to report

        ssh.Probe = (_, lease) => new ConnectivityObservation(true, lease is null ? "not_applicable" : "verified", lease is null ? null : false, 2);
        Assert.False((await b.AdminCallAsync(ConnectionAdmin.Test, new { resourceId = R })).Result!.Value.GetProperty("authenticated").GetBoolean());

        // A revoked credential is reported and no login is attempted with anything else.
        b.Runtime.Credentials.Revoke("cred-observe");
        var revoked = (await b.AdminCallAsync(ConnectionAdmin.Test, new { resourceId = R })).Result!.Value;
        Assert.Equal("unavailable", revoked.GetProperty("credential").GetString());
        Assert.Equal("not_applicable", revoked.GetProperty("hostKey").GetString());

        Assert.Equal(ErrorCodes.NotFound, (await b.AdminCallAsync(ConnectionAdmin.Test, new { resourceId = "no-such-host" })).Error!.Code);
        Assert.Equal(ErrorCodes.InvalidArgument, (await b.AdminCallAsync(ConnectionAdmin.Test, new { resourceId = "../etc" })).Error!.Code);
    }

    [Fact]
    public async Task A_connection_without_a_credential_says_so_and_a_synthetic_one_needs_none()
    {
        var (b, _) = Arrange(bindCredential: false);
        await using var __ = b;
        var missing = (await b.AdminCallAsync(ConnectionAdmin.Test, new { resourceId = R })).Result!.Value;
        Assert.Equal("missing", missing.GetProperty("credential").GetString());
        Assert.True(missing.GetProperty("reachable").GetBoolean());

        var synthetic = (await b.AdminCallAsync(ConnectionAdmin.Test, new { resourceId = TestBroker.Linux })).Result!.Value;
        Assert.Equal("not_needed", synthetic.GetProperty("credential").GetString());
        Assert.True(synthetic.GetProperty("reachable").GetBoolean());
    }

    [Fact]
    public async Task Log_source_state_can_be_read_back()
    {
        var (b, _) = Arrange();
        await using var __ = b;
        var before = (await b.AdminCallAsync(ConnectionAdmin.LogPolicyGet, new { resourceId = R })).Result!.Value.GetProperty("sources");
        Assert.All(ConnectionAdmin.LogSources, s => Assert.False(before.GetProperty(s).GetBoolean()));

        Assert.True((await b.AdminCallAsync(AdminMethods.LogPolicySet, new { resourceId = R, source = "service", enabled = true })).Ok);
        var after = (await b.AdminCallAsync(ConnectionAdmin.LogPolicyGet, new { resourceId = R })).Result!.Value.GetProperty("sources");
        Assert.True(after.GetProperty("service").GetBoolean());
        Assert.False(after.GetProperty("system").GetBoolean());
    }

    [Fact]
    public async Task Removing_a_connection_needs_it_disabled_and_idle_and_takes_its_rules_and_pin_with_it()
    {
        var (b, _) = Arrange(enabled: true);
        await using var __ = b;
        Assert.True((await b.AdminCallAsync(AdminMethods.LogPolicySet, new { resourceId = R, source = "system", enabled = true })).Ok);
        var otherRules = b.Runtime.Security.ListRules().Count(r => r.ResourceSelector == "id:" + TestBroker.Linux);
        Assert.Contains(b.Runtime.Security.ListRules(), r => r.ResourceSelector == "id:" + R);

        // Still enabled: refused.
        Assert.Equal(ErrorCodes.PreconditionFailed, (await b.AdminCallAsync(ConnectionAdmin.ResourceRemove, new { resourceId = R })).Error!.Code);
        Assert.NotNull(b.Runtime.Inventory.GetResource(R));

        // A synthetic connection with a plan waiting for a decision: refused until the plan is settled.
        var planId = await Maint.PlanAsync(b);
        Assert.True((await b.AdminCallAsync(AdminMethods.ResourceSetEnabled, new { resourceId = TestBroker.Linux, enabled = false })).Ok);
        Assert.Equal(ErrorCodes.PreconditionFailed, (await b.AdminCallAsync(ConnectionAdmin.ResourceRemove, new { resourceId = TestBroker.Linux })).Error!.Code);
        Assert.True((await b.AdminCallAsync("admin.plan.reject", new { planId })).Ok);
        Assert.True((await b.AdminCallAsync(AdminMethods.ResourceSetEnabled, new { resourceId = TestBroker.Linux, enabled = true })).Ok);

        Assert.True((await b.AdminCallAsync(AdminMethods.ResourceSetEnabled, new { resourceId = R, enabled = false })).Ok);
        var removed = await b.AdminCallAsync(ConnectionAdmin.ResourceRemove, new { resourceId = R });
        Assert.True(removed.Ok, removed.Error?.Code);

        Assert.Null(b.Runtime.Inventory.GetResource(R));
        Assert.Empty(b.Runtime.Inventory.GetEndpoints(R));
        Assert.Null(b.Runtime.Inventory.GetTrust("pin-ssh-1"));
        Assert.DoesNotContain(b.Runtime.Security.ListRules(), r => r.ResourceSelector == "id:" + R);
        Assert.False(b.Runtime.LogPolicy.IsEnabled(R, "system"));
        Assert.DoesNotContain(R, (await b.DataAsync("inventory_list")).GetRawText());

        // Other connections, their rules and their pins are untouched, and the store is still consistent.
        Assert.NotNull(b.Runtime.Inventory.GetResource(TestBroker.Linux));
        Assert.NotNull(b.Runtime.Inventory.GetTrust("pin-linux-01"));
        Assert.Equal(otherRules, b.Runtime.Security.ListRules().Count(r => r.ResourceSelector == "id:" + TestBroker.Linux));
        Assert.True((await b.CallAsync("health_get", $$"""{"resourceId":"{{TestBroker.Linux}}"}""")).Ok);
        Assert.Equal("ok", b.Runtime.Database.IntegrityCheck());
        Assert.Equal(ErrorCodes.NotFound, (await b.AdminCallAsync(ConnectionAdmin.ResourceRemove, new { resourceId = R })).Error!.Code);

        // The audit trail of the removed connection is kept.
        Assert.Contains(b.AuditRows(), a => a.Record.Tool == ConnectionAdmin.ResourceRemove && a.Record.Outcome == "success");
    }
}

/// <summary>Host key fetching through the real SSH.NET transport against the disposable WSL sshd.</summary>
[Collection("ssh-fixture")]
public sealed class HostKeyFetchFixtureTests(SshFixture fixture)
{
    [Fact]
    public async Task The_real_transport_reads_the_presented_host_key_without_logging_in()
    {
        if (fixture.Value is null) Assert.Skip(fixture.Unavailable ?? "SSH fixture unavailable");
        var f = fixture.Value;
        var executor = new SshNetExecutor(new BrokerOptions { ConnectDeadlineSeconds = 5 });

        var key = await executor.FetchHostKeyAsync(IPAddress.Parse(f.Address), f.Port, CancellationToken.None);
        Assert.NotNull(key);
        // The same value an administrator would have read on the host and pinned by hand.
        Assert.Equal(f.HostKeyFingerprint.TrimEnd('='), key.Fingerprint);
        Assert.StartsWith("ssh-", key.Algorithm, StringComparison.Ordinal);

        // A port where nothing speaks SSH yields no key, and a forbidden address is never contacted.
        Assert.Null(await executor.FetchHostKeyAsync(IPAddress.Parse(f.Address), f.Port == 1 ? 2 : 1, CancellationToken.None));
        await Assert.ThrowsAsync<SshNotSentException>(() => executor.FetchHostKeyAsync(IPAddress.Loopback, f.Port, CancellationToken.None));
    }
}
