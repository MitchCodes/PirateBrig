using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using PirateBrig.Core;

namespace PirateBrig.Cli;

public interface IAdminTransport
{
    Task<IpcResponse> SendAsync(string method, JsonElement parameters, CancellationToken ct);

    /// <summary>Administrative session sent with each request. Null until this program has logged in.</summary>
    string? Session { get; set; }
}

public interface ISecretPrompt
{
    /// <summary>Reads a secret without echo. Returns null when no interactive console is available.</summary>
    byte[]? ReadHidden(string label);
}

public sealed class ConsoleSecretPrompt : ISecretPrompt
{
    public byte[]? ReadHidden(string label)
    {
        // Piped or redirected input is refused: a secret must not arrive through a shell pipeline, history or an agent.
        if (Console.IsInputRedirected || Console.IsOutputRedirected) return null;
        Console.Error.Write(label + ": ");
        var sb = new StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter) break;
            if (key.Key == ConsoleKey.Backspace) { if (sb.Length > 0) sb.Length--; continue; }
            if (!char.IsControl(key.KeyChar)) sb.Append(key.KeyChar);
        }
        Console.Error.WriteLine();
        var bytes = Encoding.UTF8.GetBytes(sb.ToString());
        sb.Clear();
        return bytes;
    }
}

/// <summary>
/// Human administrative utility. It talks only to the broker's admin pipe and never opens the database.
/// Secrets are never accepted as command-line arguments or environment variables.
/// </summary>
public sealed class AdminCli(IAdminTransport transport, TextWriter output, ISecretPrompt prompt)
{
    private static readonly JsonSerializerOptions Pretty = new(StrictJson.Output) { WriteIndented = true };

    public const string Usage = """
        piratebrig-admin <command>

          status
          inventory import <file.json> [--dry-run] [--expected-revision N]
          inventory export [--agent-profile]
          resource enable|disable <resourceId>
          trust rotate <trustProfileId> <provenance> <SHA256:fingerprint>...
          principal add <principalId> <sid> | list | enable <principalId> | disable <principalId>
          policy grant <principalId> observer|operator <resourceSelector> [--logs]
          policy add <ruleId> <principalId> allow|deny <action> <resourceSelector> [childSelector]
          policy remove <ruleId> | list [principalId]
          credential register <ref> password|token|ssh-private-key <username> [--secret-file <path>]
          credential revoke <ref> | list
          logs enable|disable <resourceId> <source>
          context put <id> <kind> <title> <summary-file> [relatedResourceId...]
          audit export <sinceUtc> [untilUtc] | purge <olderThanDays>
          backup
          plan list | show <planId> | approve <planId> | reject <planId>
          operation list | show <operationId> | reconcile <operationId> succeeded|failed
          emergency stop | resume
          compose stage <resourceId> <projectId> <revisionId> <compose-file>
          backup-record add <file.json>
          update-record add <file.json>
          window add <id> <resourceSelector> <timezone> <days> <HH:MM> <HH:MM> | list | remove <id>
          schedule add <id> <resourceId> <intervalMinutes> | list | remove <id>
          report list
          settings get | set <name> <number>
          password init | change
          seal accept

        Every command asks for the administrator password at a hidden prompt. It is never taken from arguments,
        environment variables or piped input. Set the first one with: piratebrig-admin password init
        Secrets are read from a hidden prompt, or from --secret-file for key files. They are never taken from arguments.
        """;

    private static readonly HashSet<string> Commands = new(StringComparer.Ordinal)
    {
        "status", "inventory", "resource", "trust", "principal", "policy", "credential", "logs", "context", "audit", "backup", "plan", "operation",
        "emergency", "compose", "backup-record", "update-record", "window", "schedule", "report", "settings", "seal",
    };

    /// <summary>Logs in with a password read from the hidden prompt, runs one command and logs out. Nothing runs without a login.</summary>
    public async Task<int> RunAsync(string[] args, CancellationToken ct)
    {
        try
        {
            if (args.Length > 0 && args[0] == "password") return await Password(args, ct);
            if (args.Length == 0 || !Commands.Contains(args[0]))
            {
                await output.WriteLineAsync(Usage);
                return 2;
            }
            // A transport that already carries a session was logged in by its owner.
            if (transport.Session is not null) return await Dispatch(args, ct);

            var state = await transport.SendAsync("admin.auth.state", Empty, ct);
            if (!state.Ok) return await Print(state);
            if (!state.Result!.Value.GetProperty("initialized").GetBoolean())
            {
                await output.WriteLineAsync("error: no administrator password is set. Run: piratebrig-admin password init");
                return 1;
            }
            var code = await Login("Administrator password", ct);
            if (code != 0) return code;
            try
            {
                return await Dispatch(args, ct);
            }
            finally
            {
                await transport.SendAsync("admin.auth.logout", Empty, CancellationToken.None);
                transport.Session = null;
            }
        }
        catch (UsageException e)
        {
            await output.WriteLineAsync("error: " + e.Message);
            return 2;
        }
        catch (Exception e) when (e is IOException or JsonException or FormatException or UnauthorizedAccessException or TimeoutException)
        {
            await output.WriteLineAsync("error: " + e.GetType().Name);
            return 1;
        }
    }

    private static readonly JsonElement Empty = JsonSerializer.SerializeToElement(new { });

    private string ReadPassword(string label)
    {
        var bytes = prompt.ReadHidden(label) ?? throw new UsageException("the password needs an interactive console; it is never read from a pipe, a file or an argument");
        try { return Encoding.UTF8.GetString(bytes); }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes); }
    }

    private async Task<int> Login(string label, CancellationToken ct)
    {
        var login = await transport.SendAsync("admin.auth.login", JsonSerializer.SerializeToElement(new { password = ReadPassword(label) }), ct);
        if (!login.Ok || login.Result is not { } result)
        {
            await output.WriteLineAsync(login.Error?.Code == ErrorCodes.RateLimited
                ? "error: too many wrong passwords; wait and try again. Nothing was run."
                : "error: the password was not accepted. Nothing was run.");
            return 1;
        }
        transport.Session = result.GetProperty("session").GetString();
        if (result.GetProperty("sealStatus").GetString() != "intact")
        {
            var groups = string.Join(", ", result.GetProperty("modifiedGroups").EnumerateArray().Select(g => g.GetString()));
            await output.WriteLineAsync($"warning: configuration was changed outside the administrative channel since it was last sealed: {groups}.");
            await output.WriteLineAsync("warning: review it, then run: piratebrig-admin seal accept");
        }
        return 0;
    }

    private async Task<int> Password(string[] args, CancellationToken ct)
    {
        var verb = args.Length == 2 ? args[1] : null;
        if (verb is not ("init" or "change")) throw new UsageException("use: password init | password change (the password itself is never an argument)");
        if (verb == "change")
        {
            var current = ReadPassword("Current administrator password");
            var login = await transport.SendAsync("admin.auth.login", JsonSerializer.SerializeToElement(new { password = current }), ct);
            if (!login.Ok || login.Result is not { } result)
            {
                await output.WriteLineAsync("error: the password was not accepted. Nothing was changed.");
                return 1;
            }
            transport.Session = result.GetProperty("session").GetString();
            var replacement = ReadNewPassword();
            if (replacement is null) { await transport.SendAsync("admin.auth.logout", Empty, CancellationToken.None); transport.Session = null; return 1; }
            var changed = await transport.SendAsync("admin.auth.change_password", JsonSerializer.SerializeToElement(new { currentPassword = current, newPassword = replacement }), ct);
            // A successful change ends every session, including this one.
            if (!changed.Ok) await transport.SendAsync("admin.auth.logout", Empty, CancellationToken.None);
            transport.Session = null;
            return await PasswordResult(changed, "password changed; every session was ended");
        }
        var first = ReadNewPassword();
        if (first is null) return 1;
        return await PasswordResult(await transport.SendAsync("admin.auth.initialize", JsonSerializer.SerializeToElement(new { password = first }), ct), "administrator password set");
    }

    private string? ReadNewPassword()
    {
        var first = ReadPassword("New administrator password (12 characters or more)");
        var second = ReadPassword("Repeat the new password");
        if (string.Equals(first, second, StringComparison.Ordinal)) return first;
        output.WriteLine("error: the two entries did not match; nothing was changed");
        return null;
    }

    private async Task<int> PasswordResult(IpcResponse response, string success)
    {
        if (response.Ok) { await output.WriteLineAsync(success); return 0; }
        await output.WriteLineAsync(response.Error?.Code switch
        {
            ErrorCodes.InvalidArgument => "error: the new password is too weak; use 12 characters or more",
            ErrorCodes.PreconditionFailed => "error: a password is already set; use: piratebrig-admin password change",
            _ => $"error: {response.Error?.Code}",
        });
        return 1;
    }

    private async Task<int> Dispatch(string[] args, CancellationToken ct)
    {
        {
            var a = new Args(args);
            switch (a.Next())
            {
                case "settings":
                    switch (a.Next())
                    {
                        case "get": return await Call("admin.settings.get", new JsonObject(), ct);
                        case "set": return await Call("admin.settings.set", new JsonObject { ["values"] = new JsonObject { [a.Required("name")] = int.Parse(a.Required("number"), System.Globalization.CultureInfo.InvariantCulture) } }, ct);
                    }
                    break;
                case "seal":
                    if (a.Next() == "accept") return await Call("admin.auth.reseal", new JsonObject(), ct);
                    break;
                case "status": return await Call("admin.status", new JsonObject(), ct);
                case "inventory":
                    switch (a.Next())
                    {
                        case "import":
                        {
                            var file = a.Required("file");
                            var body = new JsonObject { ["document"] = JsonNode.Parse(await File.ReadAllTextAsync(file, ct)), ["dryRun"] = a.Flag("--dry-run") };
                            if (a.Option("--expected-revision") is { } rev) body["expectedRevision"] = long.Parse(rev, System.Globalization.CultureInfo.InvariantCulture);
                            return await Call("admin.inventory.import", body, ct);
                        }
                        case "export": return await Call("admin.inventory.export", new JsonObject { ["profile"] = a.Flag("--agent-profile") ? "agent" : "full" }, ct);
                    }
                    break;
                case "resource":
                {
                    var verb = a.Next();
                    if (verb is "enable" or "disable")
                        return await Call("admin.resource.set_enabled", new JsonObject { ["resourceId"] = a.Required("resourceId"), ["enabled"] = verb == "enable" }, ct);
                    break;
                }
                case "trust":
                    if (a.Next() == "rotate")
                    {
                        var id = a.Required("trustProfileId"); var prov = a.Required("provenance");
                        return await Call("admin.trust.rotate", new JsonObject { ["trustProfileId"] = id, ["provenance"] = prov, ["fingerprints"] = new JsonArray(a.Rest().Select(f => (JsonNode)f).ToArray()) }, ct);
                    }
                    break;
                case "principal":
                    switch (a.Next())
                    {
                        case "add": return await Call("admin.principal.add", new JsonObject { ["id"] = a.Required("principalId"), ["sid"] = a.Required("sid") }, ct);
                        case "list": return await Call("admin.principal.list", new JsonObject(), ct);
                        case "enable": return await Call("admin.principal.set_status", new JsonObject { ["id"] = a.Required("principalId"), ["status"] = "active" }, ct);
                        case "disable": return await Call("admin.principal.set_status", new JsonObject { ["id"] = a.Required("principalId"), ["status"] = "disabled" }, ct);
                    }
                    break;
                case "policy":
                    switch (a.Next())
                    {
                        case "grant":
                            return await Call("admin.policy.grant_role", new JsonObject { ["principalId"] = a.Required("principalId"), ["role"] = a.Required("role"), ["resourceSelector"] = a.Required("resourceSelector"), ["includeLogs"] = a.Flag("--logs") }, ct);
                        case "add":
                        {
                            var rule = new JsonObject { ["id"] = a.Required("ruleId"), ["principalId"] = a.Required("principalId"), ["effect"] = a.Required("effect"), ["action"] = a.Required("action"), ["resourceSelector"] = a.Required("resourceSelector"), ["childSelector"] = a.Next() ?? "*", ["enabled"] = true };
                            return await Call("admin.policy.add", new JsonObject { ["rule"] = rule }, ct);
                        }
                        case "remove": return await Call("admin.policy.remove", new JsonObject { ["id"] = a.Required("ruleId") }, ct);
                        case "list":
                        {
                            var body = new JsonObject();
                            if (a.Next() is { } pid) body["principalId"] = pid;
                            return await Call("admin.policy.list", body, ct);
                        }
                    }
                    break;
                case "credential":
                    switch (a.Next())
                    {
                        case "register": return await RegisterCredential(a, ct);
                        case "revoke": return await Call("admin.credential.revoke", new JsonObject { ["reference"] = a.Required("ref") }, ct);
                        case "list": return await Call("admin.credential.list", new JsonObject(), ct);
                    }
                    break;
                case "logs":
                {
                    var verb = a.Next();
                    if (verb is "enable" or "disable")
                        return await Call("admin.logpolicy.set", new JsonObject { ["resourceId"] = a.Required("resourceId"), ["source"] = a.Required("source"), ["enabled"] = verb == "enable" }, ct);
                    break;
                }
                case "context":
                    if (a.Next() == "put")
                    {
                        var body = new JsonObject { ["id"] = a.Required("id"), ["kind"] = a.Required("kind"), ["title"] = a.Required("title") };
                        body["summary"] = (await File.ReadAllTextAsync(a.Required("summary-file"), ct)).ReplaceLineEndings(" ").Trim();
                        body["relatedResourceIds"] = new JsonArray(a.Rest().Select(f => (JsonNode)f).ToArray());
                        return await Call("admin.context.put", body, ct);
                    }
                    break;
                case "audit":
                    switch (a.Next())
                    {
                        case "export":
                        {
                            var body = new JsonObject { ["since"] = a.Required("sinceUtc") };
                            if (a.Next() is { } until) body["until"] = until;
                            return await Call("admin.audit.export", body, ct);
                        }
                        case "purge": return await Call("admin.audit.purge", new JsonObject { ["olderThanDays"] = int.Parse(a.Required("olderThanDays"), System.Globalization.CultureInfo.InvariantCulture) }, ct);
                    }
                    break;
                case "backup": return await Call("admin.state.backup", new JsonObject(), ct);
                case "plan":
                    switch (a.Next())
                    {
                        case "list": return await Call("admin.plan.list", new JsonObject(), ct);
                        case "show": return await Call("admin.plan.show", new JsonObject { ["planId"] = a.Required("planId") }, ct);
                        case "approve": return await ApprovePlan(a.Required("planId"), ct);
                        case "reject": return await Call("admin.plan.reject", new JsonObject { ["planId"] = a.Required("planId") }, ct);
                    }
                    break;
                case "operation":
                    switch (a.Next())
                    {
                        case "list": return await Call("admin.operation.list", new JsonObject(), ct);
                        case "show": return await Call("admin.operation.show", new JsonObject { ["operationId"] = a.Required("operationId") }, ct);
                        case "reconcile": return await Call("admin.operation.reconcile", new JsonObject { ["operationId"] = a.Required("operationId"), ["outcome"] = a.Required("outcome") }, ct);
                    }
                    break;
                case "emergency":
                {
                    var verb = a.Next();
                    if (verb is "stop" or "resume") return await Call("admin.emergency.stop", new JsonObject { ["engaged"] = verb == "stop" }, ct);
                    break;
                }
                case "compose":
                    if (a.Next() == "stage")
                    {
                        var body = new JsonObject { ["resourceId"] = a.Required("resourceId"), ["projectId"] = a.Required("projectId"), ["revisionId"] = a.Required("revisionId") };
                        body["composeYaml"] = await File.ReadAllTextAsync(a.Required("compose-file"), ct);
                        return await Call("admin.compose.stage", body, ct);
                    }
                    break;
                case "backup-record":
                    if (a.Next() == "add") return await Call("admin.backup.record", JsonNode.Parse(await File.ReadAllTextAsync(a.Required("file"), ct))!.AsObject(), ct);
                    break;
                case "update-record":
                    if (a.Next() == "add") return await Call("admin.update.record", JsonNode.Parse(await File.ReadAllTextAsync(a.Required("file"), ct))!.AsObject(), ct);
                    break;
                case "window":
                    switch (a.Next())
                    {
                        case "add":
                            return await Call("admin.window.add", new JsonObject
                            {
                                ["id"] = a.Required("id"), ["resourceSelector"] = a.Required("resourceSelector"), ["timezone"] = a.Required("timezone"),
                                ["days"] = new JsonArray(a.Required("days").Split(',').Select(d => (JsonNode)d).ToArray()), ["start"] = a.Required("start"), ["end"] = a.Required("end"),
                            }, ct);
                        case "list": return await Call("admin.window.list", new JsonObject(), ct);
                        case "remove": return await Call("admin.window.remove", new JsonObject { ["id"] = a.Required("id") }, ct);
                    }
                    break;
                case "schedule":
                    switch (a.Next())
                    {
                        case "add": return await Call("admin.schedule.add", new JsonObject { ["id"] = a.Required("id"), ["resourceId"] = a.Required("resourceId"), ["intervalMinutes"] = int.Parse(a.Required("intervalMinutes"), System.Globalization.CultureInfo.InvariantCulture) }, ct);
                        case "list": return await Call("admin.schedule.list", new JsonObject(), ct);
                        case "remove": return await Call("admin.schedule.remove", new JsonObject { ["id"] = a.Required("id") }, ct);
                    }
                    break;
                case "report":
                    if (a.Next() == "list") return await Call("admin.report.list", new JsonObject(), ct);
                    break;
            }
            await output.WriteLineAsync(Usage);
            return 2;
        }
    }

    private async Task<int> RegisterCredential(Args a, CancellationToken ct)
    {
        var reference = a.Required("ref"); var kind = a.Required("kind"); var username = a.Required("username");
        byte[]? secret;
        if (a.Option("--secret-file") is { } path) secret = await File.ReadAllBytesAsync(path, ct);
        else secret = prompt.ReadHidden($"Secret for {reference}");
        if (a.Rest().Count > 0) throw new UsageException("unexpected arguments; secrets are never accepted on the command line");
        if (secret is null || secret.Length == 0) throw new UsageException("no interactive console; run this from a terminal or use --secret-file for a key file");
        try
        {
            var body = new JsonObject { ["reference"] = reference, ["kind"] = kind, ["username"] = username, ["secretBase64"] = Convert.ToBase64String(secret) };
            return await Call("admin.credential.register", body, ct);
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(secret);
        }
    }

    /// <summary>Shows the broker's canonical plan and requires the operator to type part of its digest before approving.</summary>
    private async Task<int> ApprovePlan(string planId, CancellationToken ct)
    {
        var shown = await transport.SendAsync("admin.plan.show", JsonSerializer.SerializeToElement(new { planId }), ct);
        if (!shown.Ok || shown.Result is not { } plan) return await Print(shown);
        await output.WriteLineAsync(JsonSerializer.Serialize(plan, Pretty));
        var digest = plan.GetProperty("digest").GetString() ?? "";
        // Twelve hexadecimal characters of the digest itself, not counting the fixed "sha256:" prefix.
        var hex = digest.StartsWith("sha256:", StringComparison.Ordinal) ? digest[7..] : digest;
        var expected = hex[..Math.Min(12, hex.Length)];
        var typed = prompt.ReadHidden($"Type the first 12 characters after \"sha256:\" to approve plan {planId}");
        if (typed is null) throw new UsageException("approval needs an interactive console");
        if (expected.Length < 12 || !string.Equals(Encoding.UTF8.GetString(typed), expected, StringComparison.Ordinal))
        {
            await output.WriteLineAsync("error: digest confirmation did not match; nothing was approved");
            return 1;
        }
        return await Call("admin.plan.approve", new JsonObject { ["planId"] = planId, ["digest"] = digest }, ct);
    }

    private async Task<int> Call(string method, JsonObject body, CancellationToken ct) =>
        await Print(await transport.SendAsync(method, JsonSerializer.SerializeToElement(body), ct));

    private async Task<int> Print(IpcResponse response)
    {
        if (response.Ok)
        {
            await output.WriteLineAsync(response.Result is { } r ? JsonSerializer.Serialize(r, Pretty) : "{}");
            return 0;
        }
        await output.WriteLineAsync($"error: {response.Error?.Code}: {response.Error?.Message}");
        if (response.Result is { } detail) await output.WriteLineAsync(JsonSerializer.Serialize(detail, Pretty));
        return 1;
    }

    private sealed class UsageException(string message) : Exception(message);

    private sealed class Args(string[] args)
    {
        private readonly List<string> _positional = args.Where((a, i) => !a.StartsWith("--", StringComparison.Ordinal) && !(i > 0 && args[i - 1] is "--expected-revision" or "--secret-file")).ToList();
        private int _index;

        public string? Next() => _index < _positional.Count ? _positional[_index++] : null;
        public string Required(string name) => Next() ?? throw new UsageException($"missing <{name}>");
        public IReadOnlyList<string> Rest() { var rest = _positional.Skip(_index).ToList(); _index = _positional.Count; return rest; }
        public bool Flag(string name) => args.Contains(name);
        public string? Option(string name) { var i = Array.IndexOf(args, name); return i >= 0 && i + 1 < args.Length ? args[i + 1] : null; }
    }
}
