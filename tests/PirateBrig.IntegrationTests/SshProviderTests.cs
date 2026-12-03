using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.Json;
using PirateBrig.Broker;
using PirateBrig.Broker.Providers.Ssh;
using PirateBrig.Core;
using PirateBrig.Tests;

namespace PirateBrig.IntegrationTests;

/// <summary>Scripted transport: records exactly what the provider would send and returns canned helper output.</summary>
public sealed class FakeSsh : ISshExecutor
{
    public List<(string Verb, string? Stdin, string Purpose)> Sent { get; } = [];
    public Dictionary<string, Func<string?, SshExec>> Replies { get; } = new();
    public Exception? Throw { get; set; }

    public static SshExec Ok(string json) => new(0, Encoding.UTF8.GetBytes(json));

    public FakeSsh()
    {
        Replies["version"] = _ => Ok("""{"schema":1,"wrapperVersion":"1.0.0","ok":true,"capabilities":["system.metrics","systemd.services","system.logs","docker.observe","docker.logs"]}""");
    }

    public Task<SshExec> RunAsync(ProviderTarget target, CredentialLease lease, string verb, byte[]? stdin, int maxOutputBytes, CancellationToken ct)
    {
        var text = stdin is null ? null : Encoding.UTF8.GetString(stdin);
        lock (Sent) Sent.Add((verb, text, lease.Purpose));
        if (Throw is not null) throw Throw;
        var reply = Replies.TryGetValue(verb, out var f) ? f(text) : new SshExec(2, "{\"schema\":1,\"ok\":false,\"error\":\"unknown verb\"}"u8.ToArray());
        if (reply.Stdout.Length > maxOutputBytes) throw new ProviderException(ErrorCodes.ResponseRejected);
        return Task.FromResult(reply);
    }

    public Task<ConnectivityObservation> ProbeAsync(ProviderTarget target, CredentialLease? lease, CancellationToken ct) =>
        Task.FromResult(Probe?.Invoke(target, lease) ?? new ConnectivityObservation(true, lease is null ? "not_applicable" : "verified", lease is null ? null : true, 1));

    public Func<ProviderTarget, CredentialLease?, ConnectivityObservation>? Probe { get; set; }
    public List<(System.Net.IPAddress Address, int Port)> KeyFetches { get; } = [];
    public PresentedHostKey? HostKey { get; set; } = new("ssh-ed25519", "SHA256:" + new string('F', 43));

    public Task<PresentedHostKey?> FetchHostKeyAsync(System.Net.IPAddress address, int port, CancellationToken ct)
    {
        lock (KeyFetches) KeyFetches.Add((address, port));
        return Task.FromResult(HostKey);
    }
}

public class SshProviderParsingTests
{
    private const string R = "ssh-host-1";
    private static readonly string C1 = new('a', 64);

    private static (TestBroker Broker, FakeSsh Ssh) Arrange()
    {
        var ssh = new FakeSsh();
        var b = new TestBroker(ssh: _ => ssh);
        b.Runtime.Credentials.Register("cred-ssh-observe", "ssh-private-key", "observer", "synthetic-key-material-not-a-real-key"u8.ToArray(), null);
        b.Runtime.Inventory.Import(new InventoryDocument(1,
        [
            new ImportResource(R, "SSH host", "linux", true,
                Endpoints: [new ImportEndpoint(R + "-ssh", "ssh", "fixture.example.invalid", ["192.0.2.50"], 22, SshLinuxProvider.Id, "pin-ssh")],
                CredentialBindings: [new ImportBinding(R + "-ssh", "observe", "cred-ssh-observe")],
                Services: [new ImportService("s_cron", "cron", "cron.service")],
                RequestedCapabilities: ["system.metrics", "system.logs", "systemd.services", "docker.observe", "docker.logs", "connectivity"]),
        ], [new ImportTrustProfile("pin-ssh", "ssh-host-key", ["SHA256:" + new string('A', 43)])]), "test", null, false, b.Runtime.Credentials.References(), b.Runtime.Providers.Keys.ToHashSet());
        b.Runtime.Security.AddPrincipal(TestBroker.AgentPrincipal, TestBroker.CurrentSid);
        b.Grant(PirateBrig.Broker.Admin.RoleBundles.Observer.Append(Permissions.LogsRead), "id:" + R);
        foreach (var s in new[] { "system", "service", "container" }) b.Runtime.LogPolicy.Set(R, s, true);
        return (b, ssh);
    }

    [Fact]
    public async Task Metrics_are_mapped_from_helper_output_and_paths_are_replaced_by_ids()
    {
        var (b, ssh) = Arrange();
        await using var _ = b;
        ssh.Replies["metrics"] = _ => FakeSsh.Ok("""{"cpuPercent":6.52,"memoryUsedBytes":775823360,"memoryTotalBytes":16725159936,"disks":[{"mount":"/","usedBytes":34240180224,"totalBytes":1081101176832}],"networkRxBytes":12454,"networkTxBytes":3776,"uptimeSeconds":2,"sampleWindowSeconds":1,"sampledAt":1795605203,"schema":1,"wrapperVersion":"1.0.0","ok":true}""");
        var data = await b.DataAsync("metrics_get", $$"""{"resourceId":"{{R}}","metrics":["cpu_percent","memory_total_bytes","disk_total_bytes","uptime_seconds"]}""");
        var metrics = data.GetProperty("metrics").EnumerateArray().ToDictionary(m => m.GetProperty("name").GetString()!, m => m);
        Assert.Equal(6.52, metrics["cpu_percent"].GetProperty("value").GetDouble());
        Assert.Equal(16725159936, metrics["memory_total_bytes"].GetProperty("value").GetInt64());
        Assert.Equal(1081101176832, metrics["disk_total_bytes"].GetProperty("value").GetInt64());

        // Only fixed verbs were sent, with the observe credential, and nothing but the verb on the command line.
        Assert.Equal(["version", "metrics"], ssh.Sent.Select(s => s.Verb));
        Assert.All(ssh.Sent, s => Assert.Equal("observe", s.Purpose));
    }

    [Fact]
    public async Task Arguments_travel_as_json_on_stdin_never_in_the_command()
    {
        var (b, ssh) = Arrange();
        await using var _ = b;
        ssh.Replies["services"] = _ => FakeSsh.Ok("""{"services":[{"unit":"cron.service","state":"active","startMode":"enabled","lastTransitionAt":1795605202}],"schema":1,"ok":true}""");
        var data = await b.DataAsync("services_list", $$"""{"resourceId":"{{R}}"}""");
        Assert.Equal("running", data.GetProperty("services")[0].GetProperty("state").GetString());
        Assert.Equal("automatic", data.GetProperty("services")[0].GetProperty("startMode").GetString());
        var call = ssh.Sent.Single(s => s.Verb == "services");
        Assert.Equal("""{"units":["cron.service"]}""", call.Stdin);
        Assert.All(ssh.Sent, s => Assert.Matches("^[a-z-]+$", s.Verb));
    }

    [Fact]
    public async Task A_reply_about_a_unit_that_was_not_requested_is_ignored()
    {
        var (b, ssh) = Arrange();
        await using var _ = b;
        ssh.Replies["services"] = _ => FakeSsh.Ok("""{"services":[{"unit":"vault.service","state":"active"},{"unit":"cron.service","state":"failed"}],"schema":1,"ok":true}""");
        var data = await b.DataAsync("services_list", $$"""{"resourceId":"{{R}}"}""");
        Assert.Single(data.GetProperty("services").EnumerateArray());
        Assert.DoesNotContain("vault", data.GetRawText());
        Assert.Equal("failed", data.GetProperty("services")[0].GetProperty("state").GetString());
    }

    [Fact]
    public async Task Containers_are_projected_and_malformed_entries_dropped()
    {
        var (b, ssh) = Arrange();
        await using var _ = b;
        ssh.Replies["containers"] = _ => FakeSsh.Ok($$"""
            {"containers":[
              {"nativeId":"{{C1}}","name":"web","state":"running","healthStatus":"healthy","imageDigest":"sha256:{{new string('b', 64)}}","restartCount":2,
               "ports":[{"port":8080,"protocol":"tcp","exposure":"host"},{"port":99999,"protocol":"tcp","exposure":"host"}],"startedAt":"2026-11-25T08:00:00Z",
               "env":["DB_PASSWORD=should-never-appear"],"mounts":["/etc/shadow"],"labels":{"x":"y"} },
              {"nativeId":"not-a-container-id; reboot","name":"evil","state":"running"},
              "string-entry", 42
            ],"schema":1,"ok":true}
            """);
        var list = await b.DataAsync("workloads_list", $$"""{"resourceId":"{{R}}"}""");
        var w = list.GetProperty("workloads").EnumerateArray().Single();
        Assert.Equal("web", w.GetProperty("name").GetString());
        var wid = w.GetProperty("id").GetString();
        var detail = await b.DataAsync("workload_get", $$"""{"resourceId":"{{R}}","workloadId":"{{wid}}"}""");
        Assert.Single(detail.GetProperty("ports").EnumerateArray());
        Assert.Equal(2, detail.GetProperty("restartCount").GetInt32());
        foreach (var leak in new[] { "should-never-appear", "shadow", "reboot", "evil", C1 })
            Assert.DoesNotContain(leak, list.GetRawText() + detail.GetRawText());
    }

    [Fact]
    public async Task Log_events_outside_the_requested_window_or_without_text_are_dropped()
    {
        var (b, ssh) = Arrange();
        await using var _ = b;
        var now = b.Clock.GetUtcNow().ToUnixTimeSeconds();
        ssh.Replies["logs"] = _ => FakeSsh.Ok($$"""{"events":[{"timestamp":{{now - 60}},"severity":"3","message":"in window"},{"timestamp":{{now - 864000}},"severity":"6","message":"ten days old"},{"timestamp":{{now + 86400}},"severity":"6","message":"from the future"},{"timestamp":{{now - 30}},"severity":"6","message":[1,2,3]},{"timestamp":"x","message":"bad ts"}],"schema":1,"ok":true}""");
        var data = await b.DataAsync("logs_get", $$"""{"resourceId":"{{R}}","source":"system","since":"{{b.Clock.GetUtcNow().AddHours(-1):yyyy-MM-ddTHH:mm:ssZ}}"}""");
        var events = data.GetProperty("events").EnumerateArray().ToList();
        Assert.Single(events);
        Assert.Equal("in window", events[0].GetProperty("message").GetString());
        Assert.Equal("error", events[0].GetProperty("severity").GetString());

        var sent = JsonDocument.Parse(ssh.Sent.Single(s => s.Verb == "logs").Stdin!).RootElement;
        Assert.Equal("system", sent.GetProperty("source").GetString());
        Assert.False(sent.TryGetProperty("subject", out var _s));
    }

    public static TheoryData<string, int, string> BadReplies() => new()
    {
        { "", 0, ErrorCodes.ResponseRejected },
        { "not json at all", 0, ErrorCodes.ResponseRejected },
        { """{"cpuPercent":1""", 0, ErrorCodes.ResponseRejected },
        { "[1,2,3]", 0, ErrorCodes.ResponseRejected },
        { """{"ok":true}""", 0, ErrorCodes.ResponseRejected },
        { """{"schema":2,"ok":true,"disks":[]}""", 0, ErrorCodes.UnsupportedVersion },
        { """{"schema":1,"ok":false,"error":"internal"}""", 5, ErrorCodes.ResponseRejected },
        { """{"schema":1,"ok":false,"error":"unsupported"}""", 3, ErrorCodes.CapabilityUnavailable },
        { """{"schema":1,"ok":true}""", 0, ErrorCodes.ResponseRejected },
        { "\u0000\u0001\u0002binaryÿ", 0, ErrorCodes.ResponseRejected },
        { """{"schema":1,"ok":true,"disks":"root"}""", 0, ErrorCodes.ResponseRejected },
    };

    [Theory]
    [MemberData(nameof(BadReplies))]
    public async Task Malformed_truncated_or_unexpected_helper_output_is_rejected_with_a_closed_code(string stdout, int exit, string expected)
    {
        var (b, ssh) = Arrange();
        await using var _ = b;
        ssh.Replies["metrics"] = _ => new SshExec(exit, Encoding.UTF8.GetBytes(stdout));
        var r = await b.CallAsync("metrics_get", $$"""{"resourceId":"{{R}}","metrics":["cpu_percent"]}""");
        Assert.Equal(expected, r.Error!.Code);
        Assert.DoesNotContain("binary", JsonSerializer.Serialize(r));
    }

    [Fact]
    public async Task Wrong_typed_or_impossible_values_become_unavailable_not_zero()
    {
        var (b, ssh) = Arrange();
        await using var _ = b;
        ssh.Replies["metrics"] = _ => FakeSsh.Ok("""{"cpuPercent":"12","memoryUsedBytes":-5,"memoryTotalBytes":null,"disks":[{"mount":"/","usedBytes":200,"totalBytes":100}],"uptimeSeconds":1e999,"schema":1,"ok":true}""");
        var r = await b.CallAsync("metrics_get", $$"""{"resourceId":"{{R}}","metrics":["cpu_percent","memory_used_bytes","disk_used_bytes","uptime_seconds"]}""");
        if (!r.Ok) { Assert.Equal(ErrorCodes.ResponseRejected, r.Error!.Code); return; }
        foreach (var m in r.Result!.Value.GetProperty("data").GetProperty("metrics").EnumerateArray())
        {
            Assert.Equal("unavailable", m.GetProperty("status").GetString());
            Assert.Equal(JsonValueKind.Null, m.GetProperty("value").ValueKind);
        }
    }

    [Fact]
    public async Task Oversized_helper_output_is_rejected_whole()
    {
        var (b, ssh) = Arrange();
        await using var _ = b;
        ssh.Replies["metrics"] = _ => FakeSsh.Ok("{\"schema\":1,\"ok\":true,\"disks\":[],\"pad\":\"" + new string('x', 2 * 1024 * 1024) + "\"}");
        Assert.Equal(ErrorCodes.ResponseRejected, (await b.CallAsync("metrics_get", $$"""{"resourceId":"{{R}}","metrics":["cpu_percent"]}""")).Error!.Code);
    }

    [Fact]
    public async Task A_capability_the_host_does_not_report_is_unavailable_and_its_verb_is_never_sent()
    {
        var (b, ssh) = Arrange();
        await using var _ = b;
        ssh.Replies["version"] = _ => FakeSsh.Ok("""{"schema":1,"ok":true,"capabilities":["system.metrics","made.up.capability"]}""");
        Assert.Equal(ErrorCodes.CapabilityUnavailable, (await b.CallAsync("workloads_list", $$"""{"resourceId":"{{R}}"}""")).Error!.Code);
        Assert.DoesNotContain(ssh.Sent, s => s.Verb == "containers");
    }

    [Fact]
    public async Task A_helper_reporting_an_unknown_schema_disables_the_provider_for_that_host()
    {
        var (b, ssh) = Arrange();
        await using var _ = b;
        ssh.Replies["version"] = _ => FakeSsh.Ok("""{"schema":7,"ok":true,"capabilities":["system.metrics"]}""");
        Assert.Equal(ErrorCodes.UnsupportedVersion, (await b.CallAsync("metrics_get", $$"""{"resourceId":"{{R}}","metrics":["cpu_percent"]}""")).Error!.Code);
        Assert.DoesNotContain(ssh.Sent, s => s.Verb == "metrics");
    }

    [Fact]
    public async Task Transport_exception_text_is_not_surfaced_and_no_credential_means_no_connection()
    {
        var (b, ssh) = Arrange();
        await using var _ = b;
        ssh.Throw = new InvalidOperationException("banner: password=topsecret-banner-value");
        var r = await b.CallAsync("metrics_get", $$"""{"resourceId":"{{R}}","metrics":["cpu_percent"]}""");
        Assert.Equal(ErrorCodes.InternalError, r.Error!.Code);
        Assert.DoesNotContain("topsecret", JsonSerializer.Serialize(r) + string.Join("\n", b.Logs.Lines));

        ssh.Throw = null; ssh.Sent.Clear();
        b.Runtime.Credentials.Revoke("cred-ssh-observe");
        Assert.Equal(ErrorCodes.CredentialUnavailable, (await b.CallAsync("metrics_get", $$"""{"resourceId":"{{R}}","metrics":["cpu_percent"]}""")).Error!.Code);
        Assert.Empty(ssh.Sent);
    }

    [Theory]
    [InlineData(0, true, null)]
    [InlineData(2, null, ErrorCodes.PreconditionFailed)]
    [InlineData(3, null, ErrorCodes.CapabilityUnavailable)]
    [InlineData(4, null, ErrorCodes.PolicyDenied)]
    [InlineData(5, false, null)]
    [InlineData(255, false, null)]
    public async Task Action_results_separate_certainly_not_run_from_outcome_unknown(int exit, bool? delivered, string? error)
    {
        var ssh = new FakeSsh();
        ssh.Replies["service-restart"] = _ => new SshExec(exit, "{\"schema\":1}"u8.ToArray());
        var provider = new SshLinuxProvider(ssh, TimeProvider.System);
        var target = new ProviderTarget("r", "e", "ssh", "h.example.invalid", ["192.0.2.1"], 22, null);
        using var lease = new CredentialLease("c", "ssh-private-key", "op", [1, 2, 3], "e", "operate", 1, DateTimeOffset.MaxValue);
        var step = new ProviderStep(ProviderActions.ServiceRestart, "cron.service", null);
        if (error is not null)
            Assert.Equal(error, (await Assert.ThrowsAsync<ProviderException>(() => provider.ExecuteAsync(target, lease, step, CancellationToken.None))).Code);
        else
            Assert.Equal(delivered, (await provider.ExecuteAsync(target, lease, step, CancellationToken.None)).Delivered);
        Assert.Equal("""{"subject":"cron.service"}""", ssh.Sent.Single().Stdin);
    }

    [Fact]
    public async Task Actions_refuse_an_observe_credential_and_unvalidated_subjects_before_sending_anything()
    {
        var ssh = new FakeSsh();
        var provider = new SshLinuxProvider(ssh, TimeProvider.System);
        var target = new ProviderTarget("r", "e", "ssh", "h.example.invalid", ["192.0.2.1"], 22, null);
        using var observe = new CredentialLease("c", "ssh-private-key", "obs", [1], "e", "observe", 1, DateTimeOffset.MaxValue);
        using var operate = new CredentialLease("c", "ssh-private-key", "op", [1], "e", "operate", 1, DateTimeOffset.MaxValue);
        await Assert.ThrowsAsync<ProviderException>(() => provider.ExecuteAsync(target, observe, new ProviderStep(ProviderActions.ServiceRestart, "cron.service", null), CancellationToken.None));
        await Assert.ThrowsAsync<ProviderException>(() => provider.ExecuteAsync(target, operate, new ProviderStep(ProviderActions.ServiceRestart, "cron.service; reboot", null), CancellationToken.None));
        await Assert.ThrowsAsync<ProviderException>(() => provider.ExecuteAsync(target, operate, new ProviderStep(ProviderActions.ContainerRestart, "web", 30), CancellationToken.None));
        await Assert.ThrowsAsync<ProviderException>(() => provider.ExecuteAsync(target, operate, new ProviderStep("host.reboot", "x", null), CancellationToken.None));
        Assert.Empty(ssh.Sent);

        ssh.Throw = new SshOutcomeUnknownException();
        Assert.False((await provider.ExecuteAsync(target, operate, new ProviderStep(ProviderActions.ContainerStop, new string('c', 64), 30), CancellationToken.None)).Delivered);
        ssh.Throw = new SshNotSentException(ErrorCodes.TrustFailure);
        Assert.Equal(ErrorCodes.TrustFailure, (await Assert.ThrowsAsync<ProviderException>(() => provider.ExecuteAsync(target, operate, new ProviderStep(ProviderActions.ContainerStop, new string('c', 64), 30), CancellationToken.None))).Code);
    }
}

public class SshDestinationTests
{
    private static readonly BrokerOptions Options = new() { ConnectDeadlineSeconds = 1 };

    private static ProviderTarget Target(params string[] approved) =>
        new("r", "e", "ssh", "host.example.invalid", approved, 22, new TrustProfile("p", "ssh-host-key", ["SHA256:" + new string('A', 43)], "test", DateTimeOffset.UnixEpoch));

    private static SshNetExecutor With(params string[] resolved) =>
        new(Options, (_, _) => Task.FromResult(resolved.Select(IPAddress.Parse).ToArray()));

    [Fact]
    public async Task A_name_resolving_only_to_approved_addresses_is_accepted() =>
        Assert.Equal("192.0.2.10", (await With("192.0.2.10").ResolveApprovedAsync(Target("192.0.2.10"), CancellationToken.None)).ToString());

    [Theory]
    [InlineData("192.0.2.99")]                    // moved elsewhere
    [InlineData("192.0.2.10", "192.0.2.99")]      // one good answer, one injected
    [InlineData("192.0.2.10", "2001:db8::1")]     // extra AAAA record
    [InlineData("127.0.0.1")]                     // rebind to loopback
    [InlineData("169.254.169.254")]               // rebind to metadata
    [InlineData("::ffff:169.254.169.254")]
    [InlineData("::1")]
    public async Task A_name_resolving_anywhere_unapproved_is_refused_before_connecting(params string[] resolved)
    {
        var e = await Assert.ThrowsAsync<SshNotSentException>(() => With(resolved).ResolveApprovedAsync(Target("192.0.2.10"), CancellationToken.None));
        Assert.Equal(ErrorCodes.TrustFailure, e.Code);
    }

    [Fact]
    public async Task Loopback_and_metadata_are_refused_even_if_an_administrator_listed_them()
    {
        await Assert.ThrowsAsync<SshNotSentException>(() => With("127.0.0.1").ResolveApprovedAsync(Target("127.0.0.1"), CancellationToken.None));
        await Assert.ThrowsAsync<SshNotSentException>(() => With().ResolveApprovedAsync(Target("169.254.169.254"), CancellationToken.None));
    }

    [Fact]
    public async Task An_unresolvable_name_falls_back_to_the_approved_literal() =>
        Assert.Equal("192.0.2.10", (await With().ResolveApprovedAsync(Target("192.0.2.10"), CancellationToken.None)).ToString());

    [Fact]
    public async Task Without_a_pinned_host_key_nothing_is_contacted()
    {
        var resolved = 0;
        var exec = new SshNetExecutor(Options, (_, _) => { resolved++; return Task.FromResult(Array.Empty<IPAddress>()); });
        using var lease = new CredentialLease("c", "password", "u", "pw"u8.ToArray(), "e", "observe", 1, DateTimeOffset.MaxValue);
        foreach (var trust in new TrustProfile?[] { null, new TrustProfile("p", "ssh-host-key", [], "t", DateTimeOffset.UnixEpoch), new TrustProfile("p", "tls", ["x"], "t", DateTimeOffset.UnixEpoch) })
        {
            var target = new ProviderTarget("r", "e", "ssh", "host.example.invalid", ["192.0.2.10"], 22, trust);
            Assert.Equal(ErrorCodes.TrustFailure, (await Assert.ThrowsAsync<SshNotSentException>(() => exec.RunAsync(target, lease, "metrics", null, 1000, CancellationToken.None))).Code);
        }
        Assert.Equal(0, resolved);
    }

    [Theory]
    [InlineData("metrics; id")]
    [InlineData("bash -c id")]
    [InlineData("METRICS")]
    [InlineData("")]
    [InlineData("a/b")]
    public async Task Anything_other_than_a_single_lowercase_verb_is_refused_locally(string verb)
    {
        using var lease = new CredentialLease("c", "password", "u", "pw"u8.ToArray(), "e", "observe", 1, DateTimeOffset.MaxValue);
        await Assert.ThrowsAsync<SshNotSentException>(() => With("192.0.2.10").RunAsync(Target("192.0.2.10"), lease, verb, null, 1000, CancellationToken.None));
    }

    [Fact]
    public async Task A_lease_for_another_endpoint_is_refused()
    {
        using var lease = new CredentialLease("c", "password", "u", "pw"u8.ToArray(), "some-other-endpoint", "observe", 1, DateTimeOffset.MaxValue);
        await Assert.ThrowsAsync<SshNotSentException>(() => With("192.0.2.10").RunAsync(Target("192.0.2.10"), lease, "metrics", null, 1000, CancellationToken.None));
    }
}

/// <summary>Starts the disposable sshd in WSL once per test run. Tests are skipped, with the reason, when it cannot start.</summary>
public sealed class SshFixture : IAsyncLifetime
{
    public sealed record Info(string Address, int Port, string HostKeyFingerprint, string Username, string ObserveKey, string OperateKey, string StrayKey, string ShellKey, string ExecKey = "", string ExecHelper = "");

    public Info? Value { get; private set; }
    public string? Unavailable { get; private set; }
    private string _repoWsl = "";

    internal static string ToWsl(string windowsPath)
    {
        var full = Path.GetFullPath(windowsPath).Replace('\\', '/');
        return $"/mnt/{char.ToLowerInvariant(full[0])}{full[2..]}";
    }

    internal static async Task<(int Code, string Output)> WslAsync(params string[] args)
    {
        var psi = new ProcessStartInfo("wsl.exe") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
        // Never inherit the developer's SSH agent, Docker context or cloud credentials into a fixture process.
        foreach (var k in new[] { "SSH_AUTH_SOCK", "DOCKER_HOST", "DOCKER_CONTEXT", "KUBECONFIG", "AWS_PROFILE" }) psi.Environment.Remove(k);
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi)!;
        var stdout = p.StandardOutput.ReadToEndAsync();
        var stderr = p.StandardError.ReadToEndAsync();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(120));
        try { await p.WaitForExitAsync(cts.Token); }
        catch (OperationCanceledException) { p.Kill(true); return (-1, "timeout"); }
        // A daemon that inherited the pipes must not be able to stall the test run.
        var text = await Task.WhenAll(stdout, stderr).WaitAsync(TimeSpan.FromSeconds(5)).ContinueWith(t => t.IsCompletedSuccessfully ? string.Concat(t.Result) : "");
        return (p.ExitCode, text.Replace("\0", ""));
    }

    public async ValueTask InitializeAsync()
    {
        try
        {
            var root = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
            _repoWsl = ToWsl(root);
            var outFile = Path.Combine(Path.GetTempPath(), "piratebrig-tests", $"ssh-fixture-{Guid.NewGuid():N}.json");
            Directory.CreateDirectory(Path.GetDirectoryName(outFile)!);
            var (code, output) = await WslAsync("-d", "Ubuntu", "--", "bash", _repoWsl + "/tests/fixtures/ssh/start.sh", _repoWsl, ToWsl(outFile));
            if (code != 0 || !File.Exists(outFile)) { Unavailable = $"WSL SSH fixture did not start (exit {code})"; return; }
            Value = JsonSerializer.Deserialize<Info>(await File.ReadAllTextAsync(outFile), new JsonSerializerOptions(JsonSerializerDefaults.Web));
            File.Delete(outFile);
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or IOException)
        {
            Unavailable = "WSL is not available: " + e.GetType().Name;
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Value is not null) await WslAsync("-d", "Ubuntu", "--", "bash", _repoWsl + "/tests/fixtures/ssh/stop.sh");
    }
}

/// <summary>
/// The real SSH.NET transport and the real target-side helpers against a disposable, unprivileged sshd on a local
/// Ubuntu 22.04 WSL instance. Keys are generated per run. This is a fixture, not a production host.
/// </summary>
[CollectionDefinition("ssh-fixture")]
public sealed class SshFixtureCollection : ICollectionFixture<SshFixture>;

[Collection("ssh-fixture")]
public sealed class SshFixtureTests(SshFixture fixture)
{
    private const string R = "wsl-fixture";

    private SshFixture.Info Need()
    {
        if (fixture.Value is null) Assert.Skip(fixture.Unavailable ?? "SSH fixture unavailable");
        return fixture.Value;
    }

    private TestBroker Broker(SshFixture.Info f, string? pin = null, string? observeKey = null, int? port = null, Func<BrokerOptions, ISshExecutor>? ssh = null, string? operateKey = null)
    {
        var b = new TestBroker(o => { o.ConnectDeadlineSeconds = 5; o.ObservationDeadlineSeconds = 20; }, now: DateTimeOffset.UtcNow, ssh: ssh);
        b.Runtime.Credentials.Register("cred-fx-observe", "ssh-private-key", f.Username, Encoding.ASCII.GetBytes(observeKey ?? f.ObserveKey), null);
        b.Runtime.Credentials.Register("cred-fx-operate", "ssh-private-key", f.Username, Encoding.ASCII.GetBytes(operateKey ?? f.OperateKey), null);
        b.Runtime.Inventory.Import(new InventoryDocument(1,
        [
            new ImportResource(R, "WSL fixture", "linux", true,
                Endpoints: [new ImportEndpoint(R + "-ssh", "ssh", "fixture.example.invalid", [f.Address], port ?? f.Port, SshLinuxProvider.Id, "pin-fx")],
                CredentialBindings: [new ImportBinding(R + "-ssh", "observe", "cred-fx-observe"), new ImportBinding(R + "-ssh", "operate", "cred-fx-operate")],
                Services: [new ImportService("s_cron", "cron", "cron.service"), new ImportService("s_journal", "journald", "systemd-journald.service")],
                RequestedCapabilities: ["system.metrics", "system.logs", "systemd.services", "docker.observe", "connectivity"]),
        ], [new ImportTrustProfile("pin-fx", "ssh-host-key", [pin ?? f.HostKeyFingerprint])]), "test", null, false, b.Runtime.Credentials.References(), b.Runtime.Providers.Keys.ToHashSet());
        b.Runtime.Security.AddPrincipal(TestBroker.AgentPrincipal, TestBroker.CurrentSid);
        b.Grant(PirateBrig.Broker.Admin.RoleBundles.Observer.Concat([Permissions.LogsRead, Permissions.CredentialUseTest]), "id:" + R);
        b.Runtime.LogPolicy.Set(R, "system", true);
        b.Runtime.LogPolicy.Set(R, "service", true);
        return b;
    }

    [Fact]
    public async Task Metrics_services_and_logs_work_over_real_ssh_through_the_forced_command()
    {
        var f = Need();
        await using var b = Broker(f);

        var metrics = await b.DataAsync("metrics_get", $$"""{"resourceId":"{{R}}","metrics":["cpu_percent","memory_total_bytes","disk_total_bytes","uptime_seconds"]}""");
        var byName = metrics.GetProperty("metrics").EnumerateArray().GroupBy(m => m.GetProperty("name").GetString()!).ToDictionary(g => g.Key, g => g.First());
        Assert.True(byName["memory_total_bytes"].GetProperty("value").GetInt64() > 100_000_000);
        Assert.Equal("ok", byName["cpu_percent"].GetProperty("status").GetString());
        Assert.StartsWith("m_", byName["disk_total_bytes"].GetProperty("mountId").GetString());

        var services = await b.DataAsync("services_list", $$"""{"resourceId":"{{R}}"}""");
        Assert.Contains(services.GetProperty("services").EnumerateArray(), s => s.GetProperty("id").GetString() == "s_journal" && s.GetProperty("state").GetString() == "running");

        var since = DateTimeOffset.UtcNow.AddHours(-23).ToString("yyyy-MM-ddTHH:mm:ssZ");
        var logs = await b.CallAsync("logs_get", $$"""{"resourceId":"{{R}}","source":"system","since":"{{since}}","limit":5}""");
        Assert.True(logs.Ok, logs.Error?.Code);
        Assert.InRange(logs.Result!.Value.GetProperty("data").GetProperty("events").GetArrayLength(), 1, 5);

        var health = await b.DataAsync("health_get", $$"""{"resourceId":"{{R}}","components":["system","storage","network"]}""");
        Assert.NotEqual("unknown", health.GetProperty("health").GetProperty("status").GetString());
    }

    [Fact]
    public async Task Connectivity_reports_transport_and_authenticated_modes()
    {
        var f = Need();
        await using var b = Broker(f);
        var transport = await b.DataAsync("connectivity_check", $$"""{"resourceId":"{{R}}","protocol":"ssh"}""");
        Assert.True(transport.GetProperty("reachable").GetBoolean());
        Assert.Equal("not_applicable", transport.GetProperty("trustStatus").GetString());
        b.Clock.Advance(TimeSpan.FromSeconds(11));
        var auth = await b.DataAsync("connectivity_check", $$"""{"resourceId":"{{R}}","protocol":"ssh","mode":"authenticated"}""");
        Assert.Equal("verified", auth.GetProperty("trustStatus").GetString());
        Assert.True(auth.GetProperty("authenticated").GetBoolean());
    }

    [Fact]
    public async Task A_host_key_that_does_not_match_the_pin_is_refused_with_no_fallback()
    {
        var f = Need();
        await using var b = Broker(f, pin: "SHA256:" + new string('Z', 43));
        Assert.Equal(ErrorCodes.TrustFailure, (await b.CallAsync("metrics_get", $$"""{"resourceId":"{{R}}","metrics":["cpu_percent"]}""")).Error!.Code);
        var probe = await b.DataAsync("connectivity_check", $$"""{"resourceId":"{{R}}","protocol":"ssh","mode":"authenticated"}""");
        Assert.Equal("failed", probe.GetProperty("trustStatus").GetString());
        Assert.False(probe.TryGetProperty("authenticated", out _)); // the credential was never offered to an unverified host
    }

    [Fact]
    public async Task A_key_the_host_does_not_authorize_is_refused_without_retry()
    {
        var f = Need();
        await using var b = Broker(f, observeKey: f.StrayKey);
        Assert.Equal(ErrorCodes.CredentialUnavailable, (await b.CallAsync("metrics_get", $$"""{"resourceId":"{{R}}","metrics":["cpu_percent"]}""")).Error!.Code);
    }

    [Fact]
    public async Task A_closed_port_reports_the_target_as_unavailable()
    {
        var f = Need();
        await using var b = Broker(f, port: 22099);
        var r = await b.CallAsync("metrics_get", $$"""{"resourceId":"{{R}}","metrics":["cpu_percent"]}""");
        Assert.Contains(r.Error!.Code, new[] { ErrorCodes.TargetUnavailable, ErrorCodes.Timeout });
    }

    [Fact]
    public async Task Dns_pointing_somewhere_else_is_refused_before_any_connection()
    {
        var f = Need();
        await using var b = Broker(f, ssh: o => new SshNetExecutor(o, (_, _) => Task.FromResult(new[] { IPAddress.Parse("192.0.2.123") })));
        Assert.Equal(ErrorCodes.TrustFailure, (await b.CallAsync("metrics_get", $$"""{"resourceId":"{{R}}","metrics":["cpu_percent"]}""")).Error!.Code);
    }

    [Fact]
    public async Task The_forced_command_confines_each_key_to_its_helper()
    {
        var f = Need();
        var exec = new SshNetExecutor(new BrokerOptions { ConnectDeadlineSeconds = 5 });
        var target = new ProviderTarget(R, "e", "ssh", "fixture.example.invalid", [f.Address], f.Port, new TrustProfile("p", "ssh-host-key", [f.HostKeyFingerprint], "t", DateTimeOffset.UtcNow));
        using var observe = new CredentialLease("c", "ssh-private-key", f.Username, Encoding.ASCII.GetBytes(f.ObserveKey), "e", "observe", 1, DateTimeOffset.MaxValue);
        using var operate = new CredentialLease("c", "ssh-private-key", f.Username, Encoding.ASCII.GetBytes(f.OperateKey), "e", "operate", 1, DateTimeOffset.MaxValue);

        // The observe key cannot reach a control verb, and a general command name runs nothing.
        foreach (var verb in new[] { "service-restart", "id", "bash", "container-stop" })
        {
            var r = await exec.RunAsync(target, observe, verb, "{\"subject\":\"cron.service\"}"u8.ToArray(), 4096, CancellationToken.None);
            Assert.Equal(2, r.ExitStatus);
            var text = Encoding.UTF8.GetString(r.Stdout);
            Assert.Contains("unknown verb", text);
            Assert.DoesNotContain("uid=", text);
        }

        // The operate key reaches only the control helper, which refuses without an administrator-owned allowlist.
        var op = await exec.RunAsync(target, operate, "service-restart", "{\"subject\":\"cron.service\"}"u8.ToArray(), 4096, CancellationToken.None);
        Assert.Equal(3, op.ExitStatus);
        var read = await exec.RunAsync(target, operate, "metrics", null, 4096, CancellationToken.None);
        Assert.Equal(2, read.ExitStatus);

        var provider = new SshLinuxProvider(exec, TimeProvider.System);
        var e = await Assert.ThrowsAsync<ProviderException>(() => provider.ExecuteAsync(target, operate, new ProviderStep(ProviderActions.ServiceRestart, "cron.service", null), CancellationToken.None));
        Assert.Equal(ErrorCodes.CapabilityUnavailable, e.Code);
    }

    [Fact]
    public async Task Output_larger_than_the_bound_is_rejected_on_the_real_transport()
    {
        var f = Need();
        var exec = new SshNetExecutor(new BrokerOptions { ConnectDeadlineSeconds = 5 });
        var target = new ProviderTarget(R, "e", "ssh", "fixture.example.invalid", [f.Address], f.Port, new TrustProfile("p", "ssh-host-key", [f.HostKeyFingerprint], "t", DateTimeOffset.UtcNow));
        using var observe = new CredentialLease("c", "ssh-private-key", f.Username, Encoding.ASCII.GetBytes(f.ObserveKey), "e", "observe", 1, DateTimeOffset.MaxValue);
        var e = await Assert.ThrowsAsync<ProviderException>(() => exec.RunAsync(target, observe, "metrics", null, 40, CancellationToken.None));
        Assert.Equal(ErrorCodes.ResponseRejected, e.Code);
    }

    [Fact]
    public async Task The_private_key_does_not_appear_in_any_response_log_or_audit_row()
    {
        var f = Need();
        await using var b = Broker(f);
        var all = new StringBuilder();
        all.Append(JsonSerializer.Serialize(await b.CallAsync("metrics_get", $$"""{"resourceId":"{{R}}","metrics":["cpu_percent"]}""")));
        all.Append(JsonSerializer.Serialize(await b.CallAsync("services_list", $$"""{"resourceId":"{{R}}"}""")));
        all.Append(JsonSerializer.Serialize(b.AuditRows()));
        all.Append(string.Join("\n", b.Logs.Lines));
        foreach (var line in f.ObserveKey.Split('\n').Where(l => l.Length > 20 && !l.StartsWith("-----")))
            Assert.DoesNotContain(line, all.ToString());
    }
}

/// <summary>Runs the helpers' own test script on the local Ubuntu WSL instance: projection, validators and the real entry point.</summary>
public class TargetHelperTests
{
    [Fact]
    public async Task Helper_projection_validation_and_entry_point_tests_pass_on_linux()
    {
        var root = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        var repo = SshFixture.ToWsl(root);
        (int Code, string Output) result;
        try { result = await SshFixture.WslAsync("-d", "Ubuntu", "--", "python3", "-I", repo + "/tests/fixtures/helper_tests.py", repo); }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or IOException) { Assert.Skip("WSL is not available"); return; }
        if (result.Code is not (0 or 1)) Assert.Skip($"WSL helper tests could not run (exit {result.Code})");
        Assert.DoesNotContain("FAIL ", result.Output);
        Assert.Contains("RESULT: 0 failure(s)", result.Output);
    }
}