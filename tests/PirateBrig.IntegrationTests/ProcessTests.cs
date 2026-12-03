using System.Text;
using System.Text.Json;
using PirateBrig.Broker;
using PirateBrig.Broker.Providers.Ssh;
using PirateBrig.Core;
using PirateBrig.Tests;

namespace PirateBrig.IntegrationTests;

public class ProcessListTests
{
    private const string L = TestBroker.Linux;

    [Fact]
    public async Task Processes_need_their_own_grant_and_return_only_identity_and_resource_use()
    {
        await using var b = new TestBroker().Seed();
        // The observer bundle does not include process visibility.
        Assert.Equal(ErrorCodes.Unauthorized, (await b.CallAsync("processes_list", $$"""{"resourceId":"{{L}}"}""")).Error!.Code);

        b.Grant([Permissions.ProcessRead], "id:" + L);
        var host = b.Runtime.Fixture!.Host(L);
        host.Processes.Add(new ProcessObservation(1500, "worker --password=hunter2-on-argv", 1.0, 1024));
        var data = await b.DataAsync("processes_list", $$"""{"resourceId":"{{L}}","limit":50}""");
        var rows = data.GetProperty("processes").EnumerateArray().ToList();
        Assert.Equal(4, rows.Count);
        Assert.All(rows, r => Assert.Equal(["cpuPercent", "memoryBytes", "name", "pid"], r.EnumerateObject().Select(p => p.Name).Order()));
        // Even if a target smuggles an argument into the name field, credential shapes are removed.
        Assert.DoesNotContain("hunter2-on-argv", data.GetRawText());

        var filtered = await b.DataAsync("processes_list", $$"""{"resourceId":"{{L}}","namePrefix":"ngin"}""");
        Assert.Equal("nginx", filtered.GetProperty("processes").EnumerateArray().Single().GetProperty("name").GetString());
    }

    [Theory]
    [InlineData("""{"resourceId":"lab-linux-01","namePrefix":".*"}""")]
    [InlineData("""{"resourceId":"lab-linux-01","namePrefix":"a b"}""")]
    [InlineData("""{"resourceId":"lab-linux-01","namePrefix":"nginx; id"}""")]
    [InlineData("""{"resourceId":"lab-linux-01","namePrefix":""}""")]
    [InlineData("""{"resourceId":"lab-linux-01","sort":"pid"}""")]
    [InlineData("""{"resourceId":"lab-linux-01","limit":500}""")]
    [InlineData("""{"resourceId":"lab-linux-01","includeArguments":true}""")]
    [InlineData("""{"resourceId":"lab-linux-01","signal":"KILL"}""")]
    public async Task Patterns_argument_requests_and_signals_are_rejected(string args)
    {
        await using var b = new TestBroker().Seed();
        b.Grant([Permissions.ProcessRead], "id:" + L);
        Assert.Equal(ErrorCodes.InvalidArgument, (await b.CallAsync("processes_list", args)).Error!.Code);
        Assert.Equal(0, b.Runtime.Fixture!.Host(L).ObservationCalls);
    }

    [Fact]
    public async Task Helper_output_is_mapped_defensively()
    {
        var ssh = new FakeSsh();
        ssh.Replies["version"] = _ => FakeSsh.Ok("""{"schema":1,"ok":true,"capabilities":["system.metrics","system.processes"]}""");
        ssh.Replies["processes"] = _ => FakeSsh.Ok("""{"processes":[{"pid":10,"name":"nginx","cpuPercent":1.5,"memoryBytes":1000,"cmdline":"nginx -g secret-argv","environ":"TOKEN=x"},{"pid":-5,"name":"bad"},{"pid":11,"name":""},{"pid":12,"name":"other"},"junk"],"schema":1,"ok":true}""");
        await using var b = new TestBroker(ssh: _ => ssh);
        b.Runtime.Credentials.Register("cred-o", "ssh-private-key", "observer", "synthetic-key"u8.ToArray(), null);
        b.Runtime.Inventory.Import(new InventoryDocument(1,
        [
            new ImportResource("ssh-p", "SSH host", "linux", true, Endpoints: [new ImportEndpoint("ssh-p-ssh", "ssh", "fixture.example.invalid", ["192.0.2.70"], 22, SshLinuxProvider.Id, "pin-p")],
                CredentialBindings: [new ImportBinding("ssh-p-ssh", "observe", "cred-o")], RequestedCapabilities: ["system.processes"]),
        ], [new ImportTrustProfile("pin-p", "ssh-host-key", ["SHA256:" + new string('A', 43)])]), "test", null, false, b.Runtime.Credentials.References(), b.Runtime.Providers.Keys.ToHashSet());
        b.Runtime.Security.AddPrincipal(TestBroker.AgentPrincipal, TestBroker.CurrentSid);
        b.Grant([Permissions.InventoryRead, Permissions.ProcessRead], "id:ssh-p");

        var data = await b.DataAsync("processes_list", """{"resourceId":"ssh-p","namePrefix":"ngi","sort":"memory","limit":10}""");
        Assert.Equal("nginx", data.GetProperty("processes").EnumerateArray().Single().GetProperty("name").GetString());
        Assert.DoesNotContain("secret-argv", data.GetRawText());
        Assert.DoesNotContain("TOKEN", data.GetRawText());
        Assert.Equal("""{"sort":"memory","max":100,"prefix":"ngi"}""", ssh.Sent.Single(s => s.Verb == "processes").Stdin);
    }
}

[Collection("ssh-fixture")]
public sealed class ProcessFixtureTests(SshFixture fixture)
{
    [Fact]
    public async Task The_real_helper_lists_processes_over_ssh_without_command_lines()
    {
        if (fixture.Value is null) Assert.Skip(fixture.Unavailable ?? "SSH fixture unavailable");
        var f = fixture.Value;
        var exec = new SshNetExecutor(new BrokerOptions { ConnectDeadlineSeconds = 5 });
        var target = new ProviderTarget("r", "e", "ssh", "fixture.example.invalid", [f.Address], f.Port, new TrustProfile("p", "ssh-host-key", [f.HostKeyFingerprint], "t", DateTimeOffset.UtcNow));
        using var lease = new CredentialLease("c", "ssh-private-key", f.Username, Encoding.ASCII.GetBytes(f.ObserveKey), "e", "observe", 1, DateTimeOffset.MaxValue);
        var provider = new SshLinuxProvider(exec, TimeProvider.System);

        var all = await provider.GetProcessesAsync(target, lease, null, "memory", 100, CancellationToken.None);
        Assert.NotEmpty(all);
        Assert.Contains(all, p => p.Name.StartsWith("systemd", StringComparison.Ordinal));
        Assert.All(all, p => Assert.True(p.Pid > 0 && p.Name.Length is > 0 and <= 64 && !p.Name.Contains(' ') || p.Name.Length <= 64));
        // The fixture's own sshd was started with a long command line containing its config path; names never include it.
        Assert.DoesNotContain(all, p => p.Name.Contains("sshd_config") || p.Name.Contains('/'));

        var sshd = await provider.GetProcessesAsync(target, lease, "sshd", "name", 100, CancellationToken.None);
        Assert.NotEmpty(sshd);
        Assert.All(sshd, p => Assert.StartsWith("sshd", p.Name));

        // Hostile arguments are refused by the helper itself.
        foreach (var bad in new[] { """{"prefix":".*"}""", """{"prefix":"a; id"}""", """{"max":100000}""", """{"sort":"pid"}""", """{"cmdline":true}""" })
            Assert.Equal(2, (await exec.RunAsync(target, lease, "processes", Encoding.UTF8.GetBytes(bad), 64 * 1024, CancellationToken.None)).ExitStatus);
    }
}
