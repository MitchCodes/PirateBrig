using System.Diagnostics;
using System.Text;
using System.Text.Json;
using PirateBrig.Broker;
using PirateBrig.Broker.Providers.Ssh;
using PirateBrig.Core;
using PirateBrig.Tests;

namespace PirateBrig.IntegrationTests;

/// <summary>
/// Docker observation against a real local daemon, through the real helper over real SSH. One throwaway container is
/// created from an image that is already present locally and removed afterwards. Other containers on the daemon are
/// never named, inspected by the test, or changed: the agent's grant is scoped to the throwaway container alone.
/// Nothing here writes to Docker through the broker.
/// </summary>
[Collection("ssh-fixture")]
public sealed class DockerFixtureTests(SshFixture fixture) : IAsyncLifetime
{
    private const string R = "wsl-docker";
    private const string Marker = "fixture-log-canary-77c1";
    private readonly string _name = "piratebrig-fx-" + Guid.NewGuid().ToString("N")[..8];
    private string? _skip;

    private static async Task<(int Code, string Output)> DockerAsync(params string[] args)
    {
        try
        {
            var psi = new ProcessStartInfo("docker") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
            foreach (var a in args) psi.ArgumentList.Add(a);
            using var p = Process.Start(psi)!;
            var stdout = p.StandardOutput.ReadToEndAsync();
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
            await p.WaitForExitAsync(cts.Token);
            return (p.ExitCode, await stdout);
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or OperationCanceledException) { return (-1, ""); }
    }

    public async ValueTask InitializeAsync()
    {
        if (fixture.Value is null) { _skip = fixture.Unavailable ?? "SSH fixture unavailable"; return; }
        var image = await DockerAsync("image", "inspect", "--format", "{{.Id}}", "alpine:latest");
        if (image.Code != 0) { _skip = "Docker daemon or a local alpine image is not available; no image is pulled by tests"; return; }
        var run = await DockerAsync("run", "--detach", "--name", _name, "--label", "piratebrig.fixture=1", "--network", "none", image.Output.Trim(),
            "sh", "-c", $"echo started; echo 'login ok password={Marker}'; sleep 600");
        if (run.Code != 0) _skip = "could not start the throwaway container";
    }

    public async ValueTask DisposeAsync() => await DockerAsync("rm", "--force", _name);

    private TestBroker Broker(SshFixture.Info f)
    {
        var b = new TestBroker(o => { o.ConnectDeadlineSeconds = 5; o.ObservationDeadlineSeconds = 30; }, now: DateTimeOffset.UtcNow);
        b.Runtime.Credentials.Register("cred-d", "ssh-private-key", f.Username, Encoding.ASCII.GetBytes(f.ObserveKey), null);
        b.Runtime.Inventory.Import(new InventoryDocument(1,
        [
            new ImportResource(R, "WSL Docker fixture", "docker-host", true,
                Endpoints: [new ImportEndpoint(R + "-ssh", "ssh", "fixture.example.invalid", [f.Address], f.Port, SshLinuxProvider.Id, "pin-d")],
                CredentialBindings: [new ImportBinding(R + "-ssh", "observe", "cred-d")],
                RequestedCapabilities: ["docker.observe", "docker.logs"]),
        ], [new ImportTrustProfile("pin-d", "ssh-host-key", [f.HostKeyFingerprint])]), "test", null, false, b.Runtime.Credentials.References(), b.Runtime.Providers.Keys.ToHashSet());
        b.Runtime.Security.AddPrincipal(TestBroker.AgentPrincipal, TestBroker.CurrentSid);
        b.Grant([Permissions.InventoryRead], "id:" + R);
        // Child-scoped: only the throwaway container is visible to the agent principal.
        b.Grant([Permissions.WorkloadRead, Permissions.MetricsRead, Permissions.LogsRead], "id:" + R, "name:" + _name);
        b.Runtime.LogPolicy.Set(R, "container", true);
        return b;
    }

    [Fact]
    public async Task Real_containers_are_listed_projected_and_scoped_to_what_policy_allows()
    {
        if (_skip is not null) Assert.Skip(_skip);
        await using var b = Broker(fixture.Value!);

        var list = await b.DataAsync("workloads_list", $$"""{"resourceId":"{{R}}","limit":100}""");
        // The daemon has other containers. The child-scoped grant means exactly one is returned.
        var w = Assert.Single(list.GetProperty("workloads").EnumerateArray());
        Assert.Equal(_name, w.GetProperty("name").GetString());
        Assert.Equal("running", w.GetProperty("state").GetString());
        Assert.Matches("^sha256:[0-9a-f]{64}$", w.GetProperty("imageDigest").GetString());
        var id = w.GetProperty("id").GetString()!;

        var detail = await b.DataAsync("workload_get", $$"""{"resourceId":"{{R}}","workloadId":"{{id}}"}""");
        Assert.Equal(0, detail.GetProperty("restartCount").GetInt32());
        // Nothing about the command line, environment, labels or mounts is present in any response.
        var raw = list.GetRawText() + detail.GetRawText();
        foreach (var leak in new[] { "sleep 600", Marker, "piratebrig.fixture", "PATH=", "\"env\"", "\"mounts\"", "\"labels\"" })
            Assert.DoesNotContain(leak, raw);

        var stats = await b.DataAsync("metrics_get", $$"""{"resourceId":"{{R}}","workloadId":"{{id}}","metrics":["cpu_percent","memory_used_bytes"]}""");
        var memory = stats.GetProperty("metrics").EnumerateArray().First(m => m.GetProperty("name").GetString() == "memory_used_bytes");
        Assert.Equal("ok", memory.GetProperty("status").GetString());
        Assert.True(memory.GetProperty("value").GetInt64() > 0);
    }

    [Fact]
    public async Task Real_container_logs_are_bounded_and_credential_shapes_are_redacted()
    {
        if (_skip is not null) Assert.Skip(_skip);
        await using var b = Broker(fixture.Value!);
        var list = await b.DataAsync("workloads_list", $$"""{"resourceId":"{{R}}","limit":100}""");
        var id = list.GetProperty("workloads")[0].GetProperty("id").GetString()!;

        // The test broker's clock is frozen at construction, which can be a moment before the container printed its
        // first line. Move it forward so the query window (which ends at the broker's "now") covers those lines.
        b.Clock.Advance(TimeSpan.FromMinutes(10));
        var since = DateTimeOffset.UtcNow.AddMinutes(-30).ToString("yyyy-MM-ddTHH:mm:ssZ");
        var logs = await b.CallAsync("logs_get", $$"""{"resourceId":"{{R}}","source":"container","subjectId":"{{id}}","since":"{{since}}"}""");
        Assert.True(logs.Ok, logs.Error?.Code);
        var data = logs.Result!.Value.GetProperty("data");
        var messages = data.GetProperty("events").EnumerateArray().Select(e => e.GetProperty("message").GetString()).ToList();
        Assert.Contains("started", messages);
        Assert.Contains(messages, m => m!.StartsWith("login ok password=", StringComparison.Ordinal));
        // The value after "password=" came from a real container log and was removed by pattern, not because it was registered.
        Assert.DoesNotContain(Marker, logs.Result.Value.GetRawText());
        Assert.True(data.GetProperty("redactedCount").GetInt32() >= 1);
        Assert.DoesNotContain(Marker, JsonSerializer.Serialize(b.AuditRows()) + string.Join("\n", b.Logs.Lines));
    }

    [Fact]
    public async Task The_observe_key_cannot_change_a_real_container()
    {
        if (_skip is not null) Assert.Skip(_skip);
        var f = fixture.Value!;
        var exec = new SshNetExecutor(new BrokerOptions { ConnectDeadlineSeconds = 5 });
        var target = new ProviderTarget(R, "e", "ssh", "fixture.example.invalid", [f.Address], f.Port, new TrustProfile("p", "ssh-host-key", [f.HostKeyFingerprint], "t", DateTimeOffset.UtcNow));
        using var observe = new CredentialLease("c", "ssh-private-key", f.Username, Encoding.ASCII.GetBytes(f.ObserveKey), "e", "observe", 1, DateTimeOffset.MaxValue);
        using var operate = new CredentialLease("c", "ssh-private-key", f.Username, Encoding.ASCII.GetBytes(f.OperateKey), "e", "operate", 1, DateTimeOffset.MaxValue);
        var fullId = (await DockerAsync("inspect", "--format", "{{.Id}}", _name)).Output.Trim();
        var started = (await DockerAsync("inspect", "--format", "{{.State.StartedAt}}", _name)).Output.Trim();

        foreach (var verb in new[] { "container-stop", "container-restart", "rm", "exec", "kill" })
            Assert.Equal(2, (await exec.RunAsync(target, observe, verb, Encoding.UTF8.GetBytes($$"""{"subject":"{{fullId}}"}"""), 4096, CancellationToken.None)).ExitStatus);
        // The operate key reaches the control helper, which refuses because no root-owned allowlist exists on this fixture.
        Assert.Equal(3, (await exec.RunAsync(target, operate, "container-stop", Encoding.UTF8.GetBytes($$"""{"subject":"{{fullId}}"}"""), 4096, CancellationToken.None)).ExitStatus);

        Assert.Equal("true", (await DockerAsync("inspect", "--format", "{{.State.Running}}", _name)).Output.Trim());
        Assert.Equal(started, (await DockerAsync("inspect", "--format", "{{.State.StartedAt}}", _name)).Output.Trim());
    }
    [Fact]
    public async Task A_real_container_is_restarted_stopped_and_started_only_when_the_target_allowlist_names_it()
    {
        if (_skip is not null) Assert.Skip(_skip);
        var f = fixture.Value!;
        var fullId = (await DockerAsync("inspect", "--format", "{{.Id}}", _name)).Output.Trim();

        // The operate helper requires a root-owned allowlist on the target. The test creates one that names only the
        // throwaway container and removes it afterwards. An allowlist that already exists is left alone and the test skips.
        var exists = await SshFixture.WslAsync("-d", "Ubuntu", "--", "test", "-e", "/etc/piratebrig/operate-allow.json");
        if (exists.Code == 0) Assert.Skip("an operate allowlist already exists on the fixture host; not overwriting it");
        var json = "{\"units\":[],\"containers\":[\"" + fullId + "\"]}";
        var created = await SshFixture.WslAsync("-d", "Ubuntu", "-u", "root", "--", "sh", "-c", $"mkdir -p /etc/piratebrig && printf '%s' '{json}' > /etc/piratebrig/operate-allow.json && chmod 644 /etc/piratebrig/operate-allow.json");
        if (created.Code != 0) Assert.Skip("could not create the root-owned allowlist on the fixture host");
        try
        {
            var exec = new SshNetExecutor(new BrokerOptions { ConnectDeadlineSeconds = 5 });
            var provider = new SshLinuxProvider(exec, TimeProvider.System);
            var target = new ProviderTarget(R, "e", "ssh", "fixture.example.invalid", [f.Address], f.Port, new TrustProfile("p", "ssh-host-key", [f.HostKeyFingerprint], "t", DateTimeOffset.UtcNow));
            using var observe = new CredentialLease("c", "ssh-private-key", f.Username, Encoding.ASCII.GetBytes(f.ObserveKey), "e", "observe", 1, DateTimeOffset.MaxValue);
            using var operate = new CredentialLease("c", "ssh-private-key", f.Username, Encoding.ASCII.GetBytes(f.OperateKey), "e", "operate", 1, DateTimeOffset.MaxValue);

            async Task<PirateBrig.Broker.Maintenance.SubjectState> ObserveAsync()
            {
                var c = (await provider.ListContainersAsync(target, observe, CancellationToken.None)).Single(x => x.NativeId == fullId);
                return new PirateBrig.Broker.Maintenance.SubjectState(true, PirateBrig.Broker.Dispatch.StateMap.Container(c.State),
                    PirateBrig.Broker.Maintenance.SubjectObserver.Fingerprint("container", c.NativeId, c.ImageDigest, c.ComposeProject, c.ComposeService), c.RestartCount, c.StartedAt);
            }

            // Restart: delivered, and independently verified by a newer start time on the same container identity.
            var before = await ObserveAsync();
            Assert.True(PirateBrig.Broker.Maintenance.SubjectObserver.PreconditionMet("container.restart", before));
            await Task.Delay(1100);
            Assert.True((await provider.ExecuteAsync(target, operate, new ProviderStep(ProviderActions.ContainerRestart, fullId, 5), CancellationToken.None)).Delivered);
            var after = await ObserveAsync();
            Assert.True(PirateBrig.Broker.Maintenance.SubjectObserver.PostconditionMet("container.restart", before, after));
            Assert.True(after.Since > before.Since);
            Assert.Equal(before.Fingerprint, after.Fingerprint);

            // Stop, then start.
            Assert.True((await provider.ExecuteAsync(target, operate, new ProviderStep(ProviderActions.ContainerStop, fullId, 5), CancellationToken.None)).Delivered);
            var stopped = await ObserveAsync();
            Assert.True(PirateBrig.Broker.Maintenance.SubjectObserver.PostconditionMet("container.stop", after, stopped));
            Assert.True((await provider.ExecuteAsync(target, operate, new ProviderStep(ProviderActions.ContainerStart, fullId, null), CancellationToken.None)).Delivered);
            Assert.True(PirateBrig.Broker.Maintenance.SubjectObserver.PostconditionMet("container.start", stopped, await ObserveAsync()));

            // A container the allowlist does not name is refused on the target, and the refusal is "certainly did not run".
            var other = new string('e', 64);
            var denied = await Assert.ThrowsAsync<ProviderException>(() => provider.ExecuteAsync(target, operate, new ProviderStep(ProviderActions.ContainerRestart, other, 5), CancellationToken.None));
            Assert.Equal(ErrorCodes.PolicyDenied, denied.Code);
            // The observe key still cannot act, even with the allowlist in place.
            await Assert.ThrowsAsync<ProviderException>(() => provider.ExecuteAsync(target, observe, new ProviderStep(ProviderActions.ContainerRestart, fullId, 5), CancellationToken.None));
            Assert.Equal(2, (await exec.RunAsync(target, observe, "container-restart", Encoding.UTF8.GetBytes("{\"subject\":\"" + fullId + "\"}"), 4096, CancellationToken.None)).ExitStatus);
        }
        finally
        {
            await SshFixture.WslAsync("-d", "Ubuntu", "-u", "root", "--", "sh", "-c", "rm -f /etc/piratebrig/operate-allow.json && rmdir /etc/piratebrig 2>/dev/null; true");
        }
    }
}