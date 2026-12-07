using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Renci.SshNet;
using Renci.SshNet.Common;
using PirateBrig.Broker.Providers;
using PirateBrig.Core;

namespace PirateBrig.Broker.Connections;

public sealed record SshEndpoint(IPAddress Address, int Port, string Username, string Fingerprint, string Authentication);
public sealed record SshCommandResult(int ExitStatus, string Stdout, string Stderr, bool Truncated);

/// <summary>Runs one command on a pinned host. Replaceable so rules can be tested without a host.</summary>
public interface ISshCommandRunner
{
    Task<SshCommandResult> RunAsync(SshEndpoint endpoint, byte[] secret, string commandText, TimeSpan timeout, int maxBytes, CancellationToken ct);
}

/// <summary>
/// SSH.NET command runner with the same identity rules as the rest of the broker: it connects only to the approved
/// address and accepts only the pinned host key. No terminal, no agent forwarding, no port forwarding, bounded output.
/// </summary>
public sealed class SshNetCommandRunner(BrokerOptions options) : ISshCommandRunner
{
    public async Task<SshCommandResult> RunAsync(SshEndpoint endpoint, byte[] secret, string commandText, TimeSpan timeout, int maxBytes, CancellationToken ct)
    {
        AuthenticationMethod auth;
        try
        {
            auth = endpoint.Authentication == "password"
                ? new PasswordAuthenticationMethod(endpoint.Username, secret.ToArray())
                : new PrivateKeyAuthenticationMethod(endpoint.Username, new PrivateKeyFile(new MemoryStream(secret.ToArray(), writable: false)));
        }
        catch (Exception e) when (e is SshException or InvalidOperationException or ArgumentException or FormatException)
        {
            throw new ToolException(ErrorCodes.CredentialUnavailable);
        }

        var info = new ConnectionInfo(endpoint.Address.ToString(), endpoint.Port, endpoint.Username, auth) { Timeout = TimeSpan.FromSeconds(options.ConnectDeadlineSeconds), RetryAttempts = 1 };
        using var client = new SshClient(info) { KeepAliveInterval = Timeout.InfiniteTimeSpan };
        var rejected = false;
        client.HostKeyReceived += (_, e) =>
        {
            var presented = Encoding.ASCII.GetBytes("SHA256:" + e.FingerPrintSHA256.TrimEnd('='));
            e.CanTrust = CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(endpoint.Fingerprint.TrimEnd('=')), presented);
            if (!e.CanTrust) rejected = true;
        };
        try { await client.ConnectAsync(ct).ConfigureAwait(false); }
        catch (OperationCanceledException) { throw; }
        catch (Exception e)
        {
            // Nothing from the exception is surfaced: it can contain banner text or other target-controlled content.
            if (rejected) throw new ToolException(ErrorCodes.TrustFailure);
            if (e is SshAuthenticationException) throw new ToolException(ErrorCodes.CredentialUnavailable);
            if (e is SshOperationTimeoutException or TimeoutException) throw new ToolException(ErrorCodes.Timeout);
            throw new ToolException(ErrorCodes.TargetUnavailable);
        }

        using var command = client.CreateCommand(commandText);
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(timeout);
        // SSH.NET reads can block without observing the token. Dropping the connection is what actually releases them.
        await using var abort = limit.Token.Register(() => { try { client.Disconnect(); } catch (Exception) { } });
        var truncated = false;

        async Task<string> Drain(Stream stream)
        {
            using var buffer = new MemoryStream();
            var chunk = new byte[8192];
            try
            {
                int n;
                while ((n = await stream.ReadAsync(chunk, limit.Token).ConfigureAwait(false)) > 0)
                {
                    if (buffer.Length + n > maxBytes)
                    {
                        buffer.Write(chunk, 0, (int)(maxBytes - buffer.Length));
                        truncated = true;
                        // Stop the remote side from streaming more into memory.
                        try { client.Disconnect(); } catch (Exception) { }
                        break;
                    }
                    buffer.Write(chunk, 0, n);
                }
            }
            catch (Exception e) when (e is IOException or ObjectDisposedException or SshException or OperationCanceledException or InvalidOperationException) { }
            return Encoding.UTF8.GetString(buffer.ToArray()).Replace("\0", "", StringComparison.Ordinal);
        }

        try
        {
            var execution = command.ExecuteAsync(limit.Token);
            var stdout = Drain(command.OutputStream);
            var stderr = Drain(command.ExtendedOutputStream);
            var texts = await Task.WhenAll(stdout, stderr).ConfigureAwait(false);
            try { await execution.ConfigureAwait(false); } catch (Exception e) when (e is SshException or OperationCanceledException or ObjectDisposedException or InvalidOperationException) { }
            if (ct.IsCancellationRequested) throw new OperationCanceledException(ct);
            if (limit.IsCancellationRequested && !truncated) throw new ToolException(ErrorCodes.Timeout);
            return new SshCommandResult(command.ExitStatus ?? -1, texts[0], texts[1], truncated);
        }
        catch (Exception e) when (e is SshException or IOException or ObjectDisposedException or InvalidOperationException)
        {
            // The command may have started. The outcome is unknown; nothing is retried.
            throw new ToolException(ErrorCodes.TargetUnavailable);
        }
    }
}

/// <summary>
/// Run commands on a host over SSH, under per-connection allow and deny rules. Commands are argv arrays rendered
/// into one exactly-quoted string (see <see cref="SshCommandRules"/>). Shell features need an explicit raw-shell grant.
/// </summary>
public sealed partial class SshConnector(ISshCommandRunner runner) : IConnector, IRememberable, IPatternRememberable, IDescribable, IOperationFilter
{
    public string Type => "ssh";
    public string Title => "SSH";
    public string Description => "Run commands on a host over SSH under allow and deny rules, with a pinned host key.";
    public bool RequiresSecret => true;

    public IReadOnlyList<OperationDef> Operations { get; } =
    [
        new("exec", "Run a command", "Run one command on the remote host of the SSH connection you name, over SSH. It never runs on the machine you are running on: for anything on your own machine, localhost or this computer, use your own shell tool instead. Use it only when the task is about that remote host. If a typed tool covers the task (ssh_docker_read, ssh_systemd_read, ssh_kubernetes_read, ssh_system_resources, the ssh_fs_ tools; ssh_permissions lists those you have), use it instead of a command: it needs no command and may run at once, while most commands wait for a person to approve. If you are unsure a command is allowed, call ssh_rules first. Send the command as argv: an array of words, the program first. Pipes, redirection and substitution are not available unless the connection grants raw shell, in which case send 'shell' with the text instead.",
            Schema.Element(Schema.Obj([], ("argv", Schema.Arr(Schema.Str(SshCommandRules.MaxWordLength, min: 0), SshCommandRules.MaxWords, 1, description: "The program and its arguments, one word per element.")),
                ("shell", Schema.Str(SshCommandRules.MaxRenderedLength, "Raw shell text. Only when raw shell is granted.")), ("timeoutSeconds", Schema.Int(1, 600)))), Risk.Unbounded, false),
        .. TypedOperations,
    ];

    public sealed record Config(string Address, string Username, string Fingerprint, int Port = 22, string Authentication = "key", string Mode = "standard",
        IReadOnlyList<string>? Allow = null, IReadOnlyList<string>? Deny = null, bool AcknowledgeRisky = false, int TimeoutSeconds = 30, int MaxOutputBytes = 262144, string Helper = DefaultHelper,
        bool AllowEverything = false, string? Resources = null, SystemdAccess? Systemd = null, DockerAccess? Docker = null, KubernetesAccess? Kubernetes = null, FilesAccess? Files = null, ProgramPaths? Programs = null,
        IReadOnlyList<string>? ViaShell = null);

    public const string DefaultHelper = "/usr/local/sbin/piratebrig-exec";
    private const int MaxRequestWord = 150_000;

    /// <summary>
    /// Which operations an agent is offered on this connection. <c>exec</c> is always there; a typed operation is there only while its class is
    /// not off (or "allow everything" is on), so an agent with a permission for everything does not see tools that can only be refused.
    /// </summary>
    public bool Offered(string operation, JsonElement config) => operation == "exec" || TypedOffered(operation, Read(config));

    private sealed record ExecArgs(IReadOnlyList<string>? Argv = null, string? Shell = null, int? TimeoutSeconds = null);

    private static Config Read(JsonElement config) => StrictJson.Read<Config>(config, "config");

    /// <summary>The saved settings of a connection, for the setup text and the key checks.</summary>
    internal static Config ReadConfig(JsonElement config) => Read(config);

    public JsonElement NormalizeConfig(JsonElement config)
    {
        Config c;
        try { c = Read(config); } catch (ToolException) { throw new ConnectionConfigException(["config: not valid"]); }
        var errors = new List<string>();
        if (!IPAddress.TryParse(c.Address, out var ip)) errors.Add("address: must be an IP address, not a name");
        else if (AddressPolicy.IsForbidden(ip)) errors.Add("address: this address is not allowed (loopback, link-local, multicast)");
        if (c.Port is < 1 or > 65535) errors.Add("port: out of range");
        if (!Regex.IsMatch(c.Username ?? "", "^[A-Za-z_][A-Za-z0-9_.-]{0,31}\\z")) errors.Add("username: not valid");
        if (!Regex.IsMatch(c.Fingerprint ?? "", "^SHA256:[A-Za-z0-9+/]{43}\\z")) errors.Add("fingerprint: must be SHA256: followed by 43 characters");
        if (c.Authentication is not ("key" or "password")) errors.Add("authentication: key or password");
        if (c.Mode is not ("standard" or "strict")) errors.Add("mode: standard or strict");
        if (!Regex.IsMatch(c.Helper ?? "", "^/[A-Za-z0-9_./-]{1,200}\\z") || (c.Helper ?? "").Contains("//") || (c.Helper ?? "").Contains("/../") || (c.Helper ?? "").EndsWith("/..", StringComparison.Ordinal)) errors.Add("helper: an absolute path of letters, digits and _ . / - only");
        if (c.TimeoutSeconds is < 1 or > 600) errors.Add("timeoutSeconds: 1 to 600");
        if (c.MaxOutputBytes is < 1024 or > 4 * 1024 * 1024) errors.Add("maxOutputBytes: 1024 to 4194304");

        var allow = (c.Allow ?? []).ToList();
        var deny = (c.Deny ?? []).ToList();
        if (allow.Count > SshCommandRules.MaxRules || deny.Count > SshCommandRules.MaxRules) errors.Add($"rules: at most {SshCommandRules.MaxRules} each");
        var risky = new SortedSet<string>(StringComparer.Ordinal);
        for (var i = 0; i < allow.Count; i++)
        {
            Regex rule;
            try { rule = SshCommandRules.Compile(allow[i]); }
            catch (ArgumentException) { errors.Add($"allow[{i}]: not a valid pattern for the non-backtracking engine (no lookaround or backreferences), at most {SshCommandRules.MaxPatternLength} characters"); continue; }
            foreach (var p in SshCommandRules.RiskyMatches(rule)) risky.Add(p);
        }
        for (var i = 0; i < deny.Count; i++)
        {
            try { SshCommandRules.Compile(deny[i]); }
            catch (ArgumentException) { errors.Add($"deny[{i}]: not a valid pattern for the non-backtracking engine (no lookaround or backreferences), at most {SshCommandRules.MaxPatternLength} characters"); }
        }
        // A rule that also lets through a program able to run anything is shown to the administrator, who must say they understand.
        if (risky.Count > 0 && !c.AcknowledgeRisky)
            errors.Add("allow: these rules also permit programs that can run other programs, so they allow anything: " + string.Join(", ", risky.Take(12)) + (risky.Count > 12 ? ", ..." : "") + ". Narrow the rules, or set acknowledgeRisky to accept this.");

        // The typed settings (ADR 043). A missing or "off" value is dropped, so a connection that does not use them is stored exactly as before.
        var resources = ModeOf(c.Resources, "resources", errors);
        var systemd = SshAccessRules.Systemd(c.Systemd, errors);
        var docker = SshAccessRules.Docker(c.Docker, errors);
        var kubernetes = SshAccessRules.Kubernetes(c.Kubernetes, errors);
        var files = SshAccessRules.Files(c.Files, errors);
        var programs = SshAccessRules.Programs(c.Programs, errors);
        // How the typed settings reach the host (ADR 048). Strict mode is the reviewed helper behind a forced command, which only a key can be confined to.
        // Standard mode has no helper: a class has to be switched on for the login shell, one by one, so that choice is always a recorded one.
        var viaShell = SshAccessRules.ViaShell(c.ViaShell, errors);
        var set = SshAccessRules.ClassesSet(resources, systemd, docker, kubernetes, files);
        if (c.Mode == "strict")
        {
            if (viaShell is not null) errors.Add("viaShell: only a connection that does not use the helper (mode standard) can use the login shell");
            if ((c.AllowEverything || set.Count > 0) && c.Authentication != "key") errors.Add("authentication: the helper needs key authentication");
        }
        else
        {
            foreach (var cls in set.Where(s => viaShell is null || !viaShell.Contains(s)))
                errors.Add($"{cls}: allow it through the login shell on this connection, or use the reviewed helper (strict mode)");
            // A class that is listed but has nothing switched on is dropped, unless Allow everything makes every listed class reachable.
            if (viaShell is not null && !c.AllowEverything) viaShell = viaShell.Where(set.Contains).ToList();
            if (viaShell is { Count: 0 }) viaShell = null;
        }
        if (c.AllowEverything && !c.AcknowledgeRisky) errors.Add("allowEverything: this gives the agent full control of the host; set acknowledgeRisky to confirm you understand");
        if (errors.Count > 0) throw new ConnectionConfigException(errors);

        var result = new Dictionary<string, object?>
        {
            ["address"] = ip!.ToString(), ["port"] = c.Port, ["username"] = c.Username, ["fingerprint"] = c.Fingerprint, ["authentication"] = c.Authentication, ["mode"] = c.Mode,
            ["allow"] = allow, ["deny"] = deny, ["acknowledgeRisky"] = c.AcknowledgeRisky, ["timeoutSeconds"] = c.TimeoutSeconds, ["maxOutputBytes"] = c.MaxOutputBytes, ["helper"] = c.Helper,
        };
        if (c.AllowEverything) result["allowEverything"] = true;
        if (resources is not null) result["resources"] = resources;
        if (systemd is not null) result["systemd"] = systemd;
        if (docker is not null) result["docker"] = docker;
        if (kubernetes is not null) result["kubernetes"] = kubernetes;
        if (files is not null) result["files"] = files;
        if (programs is not null) result["programs"] = programs;
        if (viaShell is not null) result["viaShell"] = viaShell;
        return JsonSerializer.SerializeToElement(result, StrictJson.Output);
    }

    private static string? ModeOf(string? mode, string field, List<string> errors)
    {
        if (AccessMode.IsValid(mode)) return mode is null or AccessMode.Off ? null : mode;
        errors.Add($"{field}: off, allow or review");
        return null;
    }

    private static string Printable(string text, int max)
    {
        var clean = TextSanitizer.Clean(text, max);
        return clean;
    }

    /// <summary>The exact text that would run, and the judgement of the rules about it. Never runs anything.</summary>
    public RuleCheck Check(string operation, JsonElement args, ConnectorContext ctx)
    {
        if (operation != "exec") return CheckTyped(operation, args, ctx);
        var a = StrictJson.Read<ExecArgs>(args);
        if ((a.Argv is null) == (a.Shell is null)) throw ToolException.Invalid("argv");
        if (a.TimeoutSeconds is < 1 or > 600) throw ToolException.Invalid("timeoutSeconds");
        var c = Read(ctx.Config);

        var raw = a.Shell is not null;
        var text = raw ? SshCommandRules.RenderRaw(a.Shell!) : SshCommandRules.Render(a.Argv!);
        var strict = c.Mode == "strict";
        var summary = $"run on {ctx.Connection.Name}: {Printable(text, 500)}" + (raw ? "  (raw shell)" : "") + (strict ? "  (strict)" : "");

        // Deny rules come first and nothing overrides them. A deny rule that cannot finish in time counts as a match.
        // For raw shell text a deny rule is searched for anywhere in it; for an argv command it must match the whole rendered string.
        foreach (var d in c.Deny ?? [])
            if (SshCommandRules.Matches(raw ? SshCommandRules.CompileSearch(d) : SshCommandRules.Compile(d), text, failureCountsAsMatch: true)) return RuleCheck.Blocked(summary, "matches a deny rule");
        // Strict mode has no shell on the host, so there is nothing for raw shell text to run in, and a program is always named by its full path.
        if (strict && raw) return RuleCheck.Blocked(summary, "raw shell is not available in strict mode");
        if (strict && !a.Argv![0].StartsWith("/", StringComparison.Ordinal)) return RuleCheck.Blocked(summary, "strict mode needs the full path of the program");
        if (raw && !ctx.RawShell) return RuleCheck.Blocked(summary, "raw shell is not granted");
        // "Allow everything" makes every command given as words a listed one. Deny rules, which were checked first, still win, and raw shell still needs its own grant.
        if (c.AllowEverything && !raw) return RuleCheck.Listed(summary);
        foreach (var r in c.Allow ?? [])
            if (!raw && SshCommandRules.Matches(SshCommandRules.Compile(r), text, failureCountsAsMatch: false)) return RuleCheck.Listed(summary);
        return RuleCheck.Unlisted(summary, raw ? "raw shell is not on the allow list" : "not on the allow list");
    }

    public async Task<object> ExecuteAsync(string operation, JsonElement args, ConnectorContext ctx, CancellationToken ct)
    {
        if (operation != "exec") return await ExecuteTypedAsync(operation, args, ctx, ct).ConfigureAwait(false);
        var a = StrictJson.Read<ExecArgs>(args);
        var c = Read(ctx.Config);
        // Rendered again here, from the same arguments, so what runs is what was checked.
        var endpoint = new SshEndpoint(IPAddress.Parse(c.Address), c.Port, c.Username, c.Fingerprint, c.Authentication);
        var timeout = TimeSpan.FromSeconds(Math.Min(a.TimeoutSeconds ?? c.TimeoutSeconds, 600));
        if (c.Mode == "strict") return await ExecuteStrictAsync(a, c, endpoint, timeout, ctx, ct).ConfigureAwait(false);
        var text = a.Shell is not null ? SshCommandRules.RenderRaw(a.Shell) : SshCommandRules.Render(a.Argv ?? throw ToolException.Invalid("argv"));
        // The text is quoted for a POSIX shell. On a host whose login shell is csh or tcsh it is handed to /bin/sh, so the same text is what runs (ADR 050).
        var shell = await ShellOfAsync(endpoint, ctx, ct).ConfigureAwait(false);
        var result = await runner.RunAsync(endpoint, ctx.Secret ?? throw new ToolException(ErrorCodes.CredentialUnavailable), SshLoginShell.Wrap(shell, text), timeout, c.MaxOutputBytes, ct).ConfigureAwait(false);
        var (so, cutOut) = ApiClient.Fit(result.Stdout); var (se, cutErr) = ApiClient.Fit(result.Stderr); return new { exitStatus = result.ExitStatus, stdout = so, stderr = se, truncated = result.Truncated || cutOut || cutErr };
    }

    private sealed record HelperAnswer(int V, string Helper, int? Status = null, int? Signal = null, string? Stdout = null, string? Stderr = null, bool Truncated = false, bool TimedOut = false, string? Error = null);

    /// <summary>The request the helper on the host receives: one base64 word of JSON, so the host never has to interpret agent text.</summary>
    internal static string HelperWord(IReadOnlyList<string> argv, int timeoutSeconds, int maxBytes)
    {
        var json = JsonSerializer.SerializeToUtf8Bytes(new { v = 1, argv, timeoutSeconds, maxBytes });
        return Convert.ToBase64String(json);
    }

    /// <summary>The one shape the helper's forced-command check accepts: both words always single-quoted. The word is base64 and the path was validated, so neither can contain a quote.</summary>
    internal static string HelperCommand(string helper, string word) => $"'{helper}' '{word}'";

    private async Task<object> ExecuteStrictAsync(ExecArgs a, Config c, SshEndpoint endpoint, TimeSpan timeout, ConnectorContext ctx, CancellationToken ct)
    {
        if (a.Shell is not null) throw ToolException.Invalid("shell");
        var argv = a.Argv ?? throw ToolException.Invalid("argv");
        if (argv.Count == 0 || !argv[0].StartsWith("/", StringComparison.Ordinal)) throw ToolException.Invalid("argv");
        foreach (var w in argv) if (w is null || w.Contains('\0', StringComparison.Ordinal)) throw ToolException.Invalid("argv");
        // The helper runs for the same time the broker waits, less a little, so that its own kill is what ends a runaway program.
        var seconds = (int)Math.Max(1, Math.Min(600, timeout.TotalSeconds - 1));
        var word = HelperWord(argv, seconds, c.MaxOutputBytes);
        if (word.Length > MaxRequestWord) throw ToolException.Invalid("argv");
        var text = HelperCommand(c.Helper, word);
        var r = await runner.RunAsync(endpoint, ctx.Secret ?? throw new ToolException(ErrorCodes.CredentialUnavailable), text, timeout + TimeSpan.FromSeconds(5), c.MaxOutputBytes + 4096, ct).ConfigureAwait(false);
        var h = ParseHelper(r);
        if (h.TimedOut) throw new ToolException(ErrorCodes.Timeout);
        var (so, cutOut) = ApiClient.Fit(h.Stdout ?? ""); var (se, cutErr) = ApiClient.Fit(h.Stderr ?? "");
        // A signal is reported as 128 plus its number, as a shell would.
        var status = h.Status ?? (h.Signal is int s ? 128 + s : -1);
        return new { exitStatus = status, stdout = so, stderr = se, truncated = h.Truncated || cutOut || cutErr };
    }

    /// <summary>Reads the helper's one JSON answer strictly. Anything else, including a missing helper, is refused without echoing it.</summary>
    private static HelperAnswer ParseHelper(SshCommandResult r)
    {
        if (r.Truncated) throw new ToolException(ErrorCodes.ResponseRejected);
        // The shell answers 126 or 127 when the named program cannot be run, and prints nothing on stdout.
        if (r.ExitStatus is 126 or 127 && string.IsNullOrWhiteSpace(r.Stdout)) throw new ToolException(ErrorCodes.PreconditionFailed, "helper");
        HelperAnswer? h;
        try { h = JsonSerializer.Deserialize<HelperAnswer>(r.Stdout, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase, UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow }); }
        catch (Exception e) when (e is JsonException or ArgumentException or NotSupportedException) { throw new ToolException(ErrorCodes.ResponseRejected); }
        if (h is null || h.V != 1 || h.Helper is not { Length: > 0 and <= 32 }) throw new ToolException(ErrorCodes.ResponseRejected);
        if (h.Error is not null) throw ToolException.Invalid("argv");
        if ((h.Status is null) == (h.Signal is null)) throw new ToolException(ErrorCodes.ResponseRejected);
        return h;
    }

    /// <summary>Connects with the pinned key and credential, then proves that a word full of shell characters comes back unchanged.</summary>
    public async Task<object> TestAsync(ConnectorContext ctx, CancellationToken ct)
    {
        var c = Read(ctx.Config);
        var endpoint = new SshEndpoint(IPAddress.Parse(c.Address), c.Port, c.Username, c.Fingerprint, c.Authentication);
        string[] probeWord = ["a b'c\"d$HOME`id`;|&*?\\(){}<>!#~ é "];
        try
        {
            if (c.Mode == "strict") return await TestStrictAsync(c, endpoint, probeWord[0], ctx, ct).ConfigureAwait(false);
            if (c.ViaShell is { Count: > 0 }) return await TestShellAsync(c, endpoint, probeWord[0], ctx, ct).ConfigureAwait(false);
            // Which family the login shell is, asked afresh for every test, then a hostile word sent the way a command would be.
            var shell = await ProbeShellAsync(endpoint, ctx, ct).ConfigureAwait(false);
            if (shell is not LoginShell family)
                return new { ok = false, reachable = true, hostKey = "verified", authenticated = true, quoting = "failed", shell = ShellName(null), reason = (string?)UnknownShellReason };
            var text = SshLoginShell.Wrap(family, SshCommandRules.Render(["printf", "%s", probeWord[0]]));
            var r = await runner.RunAsync(endpoint, ctx.Secret ?? throw new ToolException(ErrorCodes.CredentialUnavailable), text, TimeSpan.FromSeconds(15), 4096, ct).ConfigureAwait(false);
            var quoting = r.ExitStatus == 0 && r.Stdout == probeWord[0];
            return new
            {
                ok = quoting, reachable = true, hostKey = "verified", authenticated = true, quoting = quoting ? "exact" : "failed", shell = ShellName(family),
                reason = quoting ? null : QuotingFailedReason,
            };
        }
        catch (ToolException e) when (e.Code is ErrorCodes.TrustFailure or ErrorCodes.CredentialUnavailable or ErrorCodes.TargetUnavailable or ErrorCodes.Timeout)
        {
            return new { ok = false, reachable = e.Code != ErrorCodes.TargetUnavailable, hostKey = e.Code == ErrorCodes.TrustFailure ? "failed" : "unknown", authenticated = e.Code == ErrorCodes.CredentialUnavailable ? (bool?)false : null, quoting = "unknown", shell = (string?)null, reason = (string?)e.Code };
        }
    }

    private const string QuotingFailedReason = "the login shell did not return a test word unchanged, so quoting cannot be relied on (start-up files that print text, or no /bin/sh with printf on the host?). Do not switch this connection on.";

    private async Task<object> TestStrictAsync(Config c, SshEndpoint endpoint, string probe, ConnectorContext ctx, CancellationToken ct)
    {
        try
        {
            var text = HelperCommand(c.Helper, HelperWord(["/usr/bin/printf", "%s", probe], 10, 4096));
            var r = await runner.RunAsync(endpoint, ctx.Secret ?? throw new ToolException(ErrorCodes.CredentialUnavailable), text, TimeSpan.FromSeconds(15), 16384, ct).ConfigureAwait(false);
            var h = ParseHelper(r);
            var exact = h.Status == 0 && h.Stdout == probe;
            // Is this the helper the broker was built with? The pin is a comparison of what the host reports against the reviewed text.
            var pin = await HelperPinAsync(c, endpoint, ctx, ct).ConfigureAwait(false);
            var typed = AnyTypedConfigured(c);
            var typedReady = pin.Reviewed == "matches";
            var ok = exact && (!typed || typedReady);
            return new
            {
                ok, reachable = true, hostKey = "verified", authenticated = true, quoting = exact ? "exact" : "failed", helper = h.Helper,
                helperReviewed = pin.Reviewed, helperDigest = pin.Digest, expectedHelperDigest = HelperAssets.Sha256, expectedHelperVersion = HelperAssets.Version,
                typedOperations = typed ? (typedReady ? "ready" : "not_ready") : null,
                reason = !exact ? "the helper ran but /usr/bin/printf did not return a test word unchanged (is printf at that path?)"
                    : typed && !typedReady ? PinReason(pin.Reviewed) : null,
            };
        }
        catch (ToolException e) when (e.Code is ErrorCodes.TrustFailure or ErrorCodes.CredentialUnavailable or ErrorCodes.TargetUnavailable or ErrorCodes.Timeout or ErrorCodes.PreconditionFailed or ErrorCodes.ResponseRejected)
        {
            return new { ok = false, reachable = e.Code != ErrorCodes.TargetUnavailable, hostKey = e.Code == ErrorCodes.TrustFailure ? "failed" : "unknown", authenticated = e.Code == ErrorCodes.CredentialUnavailable ? (bool?)false : null, quoting = "unknown", helper = (string?)null,
                helperReviewed = "unknown", helperDigest = (string?)null, expectedHelperDigest = HelperAssets.Sha256, expectedHelperVersion = HelperAssets.Version, typedOperations = AnyTypedConfigured(c) ? "not_ready" : null,
                reason = e.Code == ErrorCodes.PreconditionFailed ? "the helper was not found or could not run at " + c.Helper + ". Install the helper on the host (the connection's Host setup tab has the text and the steps)." : e.Code };
        }
    }

    /// <summary>Adds this exact command, escaped so that it matches only itself.</summary>
    public bool CanRemember(string operation) => operation == "exec";

    public JsonElement Remember(JsonElement config, string operation, JsonElement args)
    {
        if (!CanRemember(operation)) throw ToolException.Invalid("scope");
        var a = StrictJson.Read<ExecArgs>(args);
        if (a.Shell is not null) throw ToolException.Invalid("scope");
        return AddAllowRule(config, Regex.Escape(SshCommandRules.Render(a.Argv ?? throw ToolException.Invalid("argv"))));
    }

    private JsonElement AddAllowRule(JsonElement config, string rule)
    {
        var c = Read(config);
        var list = (c.Allow ?? []).Append(rule).Distinct().ToList();
        try
        {
            // The acknowledgement is not touched: remembering a command that can run other programs is refused, not waved through.
            // The whole record goes round, so a setting this method does not know about is never dropped.
            return NormalizeConfig(JsonSerializer.SerializeToElement(c with { Allow = list }, StrictJson.Output));
        }
        catch (ConnectionConfigException) { throw ToolException.Invalid("scope"); }
    }

    // ---------------------------------------------------------------- allow a command with some words left open

    /// <summary>The most words that may be left open in one rule.</summary>
    public const int MaxOpenWords = 4;

    // What an open word may be. Both stay inside the characters that a shell reads as plain text, so the word is never quoted: it cannot hold a
    // space, a quote, a glob, a pipe or a separator, and so it cannot become a second word or a second command. A name cannot start with "-", so
    // it cannot be an option either, and it has no "/", so it cannot reach another directory.
    private const string NameRule = "[A-Za-z0-9_.@:,%+=][A-Za-z0-9_.@:,%+=-]{0,127}";
    private const string NumberRule = "[0-9]{1,9}";

    private static bool IsProgramThatRunsPrograms(string program)
    {
        var name = program[(program.LastIndexOf('/') + 1)..];
        return SshCommandRules.EscapeHatches.Contains(name, StringComparer.Ordinal);
    }

    /// <summary>True when the request is one command given as words (not raw shell) for a program that does not run other programs, with more than the program itself.</summary>
    public bool OffersPattern(JsonElement args)
    {
        try
        {
            var a = StrictJson.Read<ExecArgs>(args);
            return a.Shell is null && a.Argv is { Count: >= 2 } argv && !IsProgramThatRunsPrograms(argv[0]);
        }
        catch (ToolException) { return false; }
    }

    /// <summary>
    /// Allows this command with some of its words open. The administrator gives one choice per word: "exact" (this word, nothing else),
    /// "name" (any one name) or "number" (any one number). There is no choice that means "anything else", so the command cannot grow: it keeps
    /// the same number of words, the program and every exact word are fixed, and an open word is one plain word that cannot start with "-".
    /// The rule must also match the command that was asked for, so approving it approves that command too.
    /// </summary>
    public JsonElement RememberPattern(JsonElement config, string operation, JsonElement args, JsonElement pattern)
    {
        if (!CanRemember(operation)) throw ToolException.Invalid("scope");
        var a = StrictJson.Read<ExecArgs>(args);
        if (a.Shell is not null || a.Argv is not { Count: >= 2 } argv) throw ToolException.Invalid("scope");
        var rendered = SshCommandRules.Render(argv);
        if (IsProgramThatRunsPrograms(argv[0])) throw ToolException.Invalid("pattern");
        if (pattern.ValueKind != JsonValueKind.Array || pattern.GetArrayLength() != argv.Count) throw ToolException.Invalid("pattern");
        var kinds = pattern.EnumerateArray().Select(k => k.ValueKind == JsonValueKind.String ? k.GetString()! : throw ToolException.Invalid("pattern")).ToList();
        var open = kinds.Count(k => k != "exact");
        if (kinds[0] != "exact" || open is 0 || open > MaxOpenWords) throw ToolException.Invalid("pattern");

        var parts = new List<string>(argv.Count);
        for (var i = 0; i < argv.Count; i++)
            parts.Add(kinds[i] switch
            {
                "exact" => Regex.Escape(SshCommandRules.Quote(argv[i])),
                "name" => NameRule,
                "number" => NumberRule,
                _ => throw ToolException.Invalid("pattern"),
            });
        var rule = string.Join(" ", parts);
        try
        {
            // It has to cover the command that was asked for, or the approval would be for something else.
            if (!SshCommandRules.Matches(SshCommandRules.Compile(rule), rendered, failureCountsAsMatch: false)) throw ToolException.Invalid("pattern");
        }
        catch (ArgumentException) { throw ToolException.Invalid("pattern"); }
        return AddAllowRule(config, rule);
    }

    public object DescribeForAgent(JsonElement config)
    {
        var c = Read(config);
        return new
        {
            howToSend = c.Mode == "strict"
                ? "Send argv: the full path of the program first, then each argument as a separate word. No shell is involved, so pipes, redirection, globs and substitution do not exist."
                : "Send argv: the program and each argument as separate words. Words are quoted exactly, so pipes, redirection, globs and substitution do not work. On a host whose login shell is csh or tcsh the command is run by /bin/sh.",
            mode = c.Mode,
            typedOperationsVia = c.Mode == "strict" ? "the reviewed helper" : c.ViaShell is { Count: > 0 } ? "fixed commands through the login shell: " + string.Join(", ", c.ViaShell) : null,
            allowed = c.Allow ?? [], denied = c.Deny ?? [],
            note = "A command that matches an allowed pattern runs at once. One that matches nothing needs a human approval. A denied command is always refused.",
        };
    }
}
