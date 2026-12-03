using System.Diagnostics;

namespace PirateBrig.IntegrationTests;

/// <summary>
/// Publishes the Linux harness once per run. The harness is the broker's own code built for Linux; it is copied to a
/// private directory under /tmp in the local WSL distribution and run there with the synthetic provider only.
/// Tests are skipped, with the reason, when WSL is absent or the publish fails.
/// </summary>
public sealed class LinuxHarnessFixture : IAsyncLifetime
{
    public string? PublishedWsl { get; private set; }
    public string RepoWsl { get; private set; } = "";
    public string? Unavailable { get; private set; }
    private string? _publishDirectory;

    public async ValueTask InitializeAsync()
    {
        try
        {
            if ((await SshFixture.WslAsync("-d", "Ubuntu", "--", "true")).Code != 0) { Unavailable = "WSL with an Ubuntu distribution is not available"; return; }
            var root = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
            RepoWsl = SshFixture.ToWsl(root);
            _publishDirectory = Path.Combine(Path.GetTempPath(), "piratebrig-tests", "linux-harness-" + Guid.NewGuid().ToString("N"));

            var psi = new ProcessStartInfo("dotnet") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
            foreach (var a in new[] { "publish", Path.Combine(root, "tests", "PirateBrig.LinuxHarness"), "-c", "Debug", "-r", "linux-x64", "--self-contained", "-o", _publishDirectory, "-nologo", "-v", "q" }) psi.ArgumentList.Add(a);
            using var p = Process.Start(psi)!;
            var output = p.StandardOutput.ReadToEndAsync();
            _ = p.StandardError.ReadToEndAsync();
            using var limit = new CancellationTokenSource(TimeSpan.FromMinutes(4));
            try { await p.WaitForExitAsync(limit.Token); }
            catch (OperationCanceledException) { p.Kill(true); Unavailable = "publishing the Linux harness timed out"; return; }
            if (p.ExitCode != 0 || !File.Exists(Path.Combine(_publishDirectory, "piratebrig-linux-harness"))) { Unavailable = "the Linux harness could not be published: " + (await output).Split('\n').FirstOrDefault(l => l.Contains("error", StringComparison.Ordinal)); return; }
            PublishedWsl = SshFixture.ToWsl(_publishDirectory);
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or IOException)
        {
            Unavailable = "WSL or the .NET SDK is not available: " + e.GetType().Name;
        }
    }

    public ValueTask DisposeAsync()
    {
        try
        {
            if (_publishDirectory is not null && Directory.Exists(_publishDirectory)) Directory.Delete(_publishDirectory, true);
            foreach (var d in _extra.Where(Directory.Exists)) Directory.Delete(d, true);
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
        return ValueTask.CompletedTask;
    }

    public string Script => RepoWsl + "/tests/fixtures/linux/run-harness.sh";

    /// <summary>Publishes one of the real programs for Linux. Null when it could not be published.</summary>
    public async Task<string?> PublishAsync(string project)
    {
        if (_publishDirectory is null) return null;
        var root = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        var target = _publishDirectory + "-" + project;
        var psi = new ProcessStartInfo("dotnet") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
        foreach (var a in new[] { "publish", Path.Combine(root, "src", project), "-c", "Debug", "-r", "linux-x64", "--self-contained", "-o", target, "-nologo", "-v", "q" }) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi)!;
        _ = p.StandardOutput.ReadToEndAsync(); _ = p.StandardError.ReadToEndAsync();
        using var limit = new CancellationTokenSource(TimeSpan.FromMinutes(4));
        try { await p.WaitForExitAsync(limit.Token); } catch (OperationCanceledException) { p.Kill(true); return null; }
        _extra.Add(target);
        return p.ExitCode == 0 ? SshFixture.ToWsl(target) : null;
    }

    private readonly List<string> _extra = [];
}

/// <summary>
/// The broker on Linux: Unix sockets with kernel-reported user ids in place of pipe ACLs, and a key file in place of
/// DPAPI. These run the real code, not a model of it.
/// </summary>
public sealed class LinuxBrokerTests(LinuxHarnessFixture fixture) : IClassFixture<LinuxHarnessFixture>
{
    private static readonly string[] ExpectedChecks =
    [
        "options-are-validated",
        "starts-with-private-files",
        "agent-call-over-the-socket",
        "admin-needs-the-password-and-reports-the-backend",
        "client-refuses-a-socket-owned-by-another-account",
        "second-broker-cannot-take-the-sockets",
        "credentials-are-sealed-and-tampering-is-detected",
        "restart-keeps-state-and-removes-sockets",
        "leftover-socket-path-is-replaced",
        "unlisted-account-is-not-served",
        "writable-socket-directory-is-refused",
        "open-data-directory-is-refused",
        "readable-key-file-is-refused",
        "migration-reseals-old-credentials-under-the-key-file",
    ];

    [Fact]
    public async Task The_broker_serves_over_unix_sockets_and_fails_closed_on_loose_permissions()
    {
        if (fixture.PublishedWsl is null) Assert.Skip(fixture.Unavailable ?? "Linux harness unavailable");
        var (_, output) = await SshFixture.WslAsync("-d", "Ubuntu", "--", "bash", fixture.Script, fixture.PublishedWsl, "checks");
        var lines = output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        Assert.DoesNotContain(lines, l => l.StartsWith("FAIL", StringComparison.Ordinal));
        // Named one by one, so a check that silently stops running is noticed.
        foreach (var check in ExpectedChecks) Assert.Contains("PASS " + check, lines);
        Assert.Contains("DONE ok", lines);
    }

    [Fact]
    public async Task A_different_linux_account_is_not_served_on_either_channel()
    {
        if (fixture.PublishedWsl is null) Assert.Skip(fixture.Unavailable ?? "Linux harness unavailable");
        if ((await SshFixture.WslAsync("-d", "Ubuntu", "-u", "root", "--", "true")).Code != 0) Assert.Skip("a second account (root) is not available in the WSL fixture");

        var marker = "/tmp/piratebrig-harness-marker-" + Guid.NewGuid().ToString("N");
        var psi = new ProcessStartInfo("wsl.exe") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
        foreach (var a in new[] { "-d", "Ubuntu", "--", "bash", fixture.Script, fixture.PublishedWsl, "serve-and-wait", marker }) psi.ArgumentList.Add(a);
        using var broker = Process.Start(psi)!;
        try
        {
            string? bin = null, sockets = null, same = null, unenrolled = null;
            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(60));
            while (unenrolled is null && await broker.StandardOutput.ReadLineAsync(limit.Token) is { } line)
            {
                line = line.Replace("\0", "").Trim();
                if (line.StartsWith("BIN ", StringComparison.Ordinal)) bin = line[4..];
                else if (line.StartsWith("SOCKETS ", StringComparison.Ordinal)) sockets = line[8..];
                else if (line.StartsWith("SAME ", StringComparison.Ordinal)) same = line[5..];
                else if (line.StartsWith("UNENROLLED ", StringComparison.Ordinal)) unenrolled = line[11..];
            }
            Assert.NotNull(bin); Assert.NotNull(sockets); Assert.NotNull(same); Assert.NotNull(unenrolled);

            // Positive control: the listed account, which also runs the broker, is served.
            Assert.StartsWith("SERVED uid:", same);
            // Running as the right account without an enrolled token is not enough.
            Assert.Equal("REFUSED:unauthorized", unenrolled);
            var brokerIdentity = same["SERVED ".Length..];
            Assert.NotEqual("uid:0", brokerIdentity);

            async Task<string> AsRoot(string socket, string expected) =>
                (await SshFixture.WslAsync("-d", "Ubuntu", "-u", "root", "--", bin!, "connect", sockets + "/" + socket, expected)).Output.Trim();

            // Root reaches the socket file but is not a listed identity: the broker closes the connection unserved.
            Assert.Equal("REFUSED:IOException", await AsRoot("agent.sock", brokerIdentity));
            Assert.Equal("REFUSED:IOException", await AsRoot("admin.sock", brokerIdentity));
            // A client that expects the broker to be itself refuses a socket owned by someone else, before sending anything.
            Assert.Equal("REFUSED:BrokerIdentityException", await AsRoot("agent.sock", "-"));
        }
        finally
        {
            await SshFixture.WslAsync("-d", "Ubuntu", "--", "rm", "-f", marker);
            using var exit = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            try { await broker.WaitForExitAsync(exit.Token); } catch (OperationCanceledException) { broker.Kill(true); }
        }
    }

    [Fact]
    public async Task The_real_adapter_and_https_gateway_built_for_linux_serve_a_client()
    {
        if (fixture.PublishedWsl is null) Assert.Skip(fixture.Unavailable ?? "Linux harness unavailable");
        var adapter = await fixture.PublishAsync("PirateBrig.Mcp");
        var gateway = await fixture.PublishAsync("PirateBrig.Gateway");
        if (adapter is null || gateway is null) Assert.Skip("the adapter or gateway could not be published for Linux");

        var (_, output) = await SshFixture.WslAsync("-d", "Ubuntu", "--", "bash", fixture.Script, fixture.PublishedWsl, "clients", adapter, gateway);
        var lines = output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToDictionary(l => l.Split(' ')[0], l => l[(l.IndexOf(' ') + 1)..], StringComparer.Ordinal);
        string Line(string key) => lines.TryGetValue(key, out var v) ? v : "missing (" + output.Trim() + ")";

        // The stdio adapter, as an SSH forced command would run it, over the Unix socket.
        Assert.Equal("1", Line("ADAPTER_SERVER"));
        Assert.Equal("1", Line("ADAPTER_TOOLS"));
        Assert.Equal("1", Line("ADAPTER_NO_TOKEN")); // an agent with no token file does not start

        if (lines.ContainsKey("GATEWAY_SKIPPED")) Assert.Skip("the WSL fixture has no openssl or curl: " + lines["GATEWAY_SKIPPED"]);
        // The gateway speaks TLS only, answers 401 without a good token, and serves a client that has one.
        Assert.NotEqual("200", Line("GATEWAY_PLAIN_HTTP"));
        Assert.Equal("401", Line("GATEWAY_NO_TOKEN"));
        Assert.Equal("401", Line("GATEWAY_BAD_TOKEN"));
        Assert.Equal("200", Line("GATEWAY_INITIALIZE"));
        Assert.Equal("1", Line("GATEWAY_TOOLS"));
    }
}