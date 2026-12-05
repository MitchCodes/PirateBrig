using System.Text.Json;
using PirateBrig.Broker.Connections;
using PirateBrig.Core;
using PirateBrig.Tests;

namespace PirateBrig.IntegrationTests;

/// <summary>The exact kubectl commands behind the Kubernetes operations, the namespace list, and what is refused (ADR 043).</summary>
public class SshKubernetesTests
{
    private const string Fingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private const string Agent = TestBroker.AgentPrincipal;
    private const string Kubectl = "/usr/local/bin/kubectl";
    private const string Timeout = "--request-timeout=20s";

    private static Dictionary<string, object?> Config(object? kubernetes, string[]? deny = null, bool allowEverything = false) => new()
    {
        ["address"] = "192.0.2.50", ["port"] = 22, ["username"] = "brig", ["fingerprint"] = Fingerprint, ["authentication"] = "key", ["mode"] = "strict",
        ["kubernetes"] = kubernetes, ["deny"] = deny ?? [], ["allowEverything"] = allowEverything, ["acknowledgeRisky"] = allowEverything,
    };

    private static readonly object All = new { read = "allow", update = "allow", write = "allow", delete = "allow" };

    private static async Task<(TestBroker Broker, RecordingRunner Runner)> ArrangeAsync(object config, bool allowAll = false)
    {
        var runner = new RecordingRunner();
        var b = new TestBroker(sshCommands: runner);
        b.Runtime.Security.AddPrincipal(Agent, TestBroker.CurrentSid);
        var created = await b.AdminCallAsync("admin.connections.create", new { id = "box", type = "ssh", name = "Box", config, secretBase64 = Convert.ToBase64String("synthetic-private-key-material"u8.ToArray()) });
        Assert.True(created.Ok, created.Error?.Code + " " + created.Result?.GetRawText());
        Assert.True((await b.AdminCallAsync("admin.connections.set_enabled", new { id = "box", enabled = true })).Ok);
        Assert.True((await b.AdminCallAsync("admin.grants.add", new { principalId = Agent, connectionId = "box", operation = "*", mode = "allow", allowAll })).Ok);
        return (b, runner);
    }

    private static async Task<(string Verdict, string? Reason)> Verdict(TestBroker b, string operation, object arguments)
    {
        var r = await b.AdminCallAsync("admin.connections.check", new { id = "box", operation, arguments });
        Assert.True(r.Ok, r.Error?.Code + " " + JsonSerializer.Serialize(arguments));
        var v = r.Result!.Value;
        return (v.GetProperty("verdict").GetString()!, v.TryGetProperty("reason", out var reason) ? reason.GetString() : null);
    }

    private static string Answer(int status = 0, string stdout = "", string stderr = "", bool timedOut = false) =>
        JsonSerializer.Serialize(new { v = 2, helper = HelperAssets.Version, ok = true, result = new { status, signal = (int?)null, stdout, stderr, truncated = false, timedOut } });

    private static JsonElement Request(string command)
    {
        var parts = command.Split(' ').Select(x => x.Trim('\'')).ToArray();
        return JsonDocument.Parse(Convert.FromBase64String(parts[1])).RootElement.Clone();
    }

    // ---------------------------------------------------------------- argument lists

    [Fact]
    public void Kubectl_commands_are_fixed_name_the_namespace_and_never_carry_a_cluster_or_credential_option()
    {
        Assert.Equal([Kubectl, Timeout, "get", "pods", "-n", "apps", "-o", "wide"], SshArgv.KubeGet(Kubectl, "pods", "apps", false, null).Full);
        Assert.Equal([Kubectl, Timeout, "get", "pods", "-n", "apps", "-o", "wide", "web-1"], SshArgv.KubeGet(Kubectl, "pods", "apps", false, "web-1").Full);
        Assert.Equal([Kubectl, Timeout, "get", "nodes", "-o", "wide"], SshArgv.KubeGet(Kubectl, "nodes", null, false, null).Full);
        Assert.Equal([Kubectl, Timeout, "get", "pods", "--all-namespaces", "-o", "wide"], SshArgv.KubeGet(Kubectl, "pods", null, true, null).Full);
        Assert.Equal([Kubectl, Timeout, "logs", "-n", "apps", "web-1", "-c", "app", "--tail=50", "--timestamps"], SshArgv.KubeLogs(Kubectl, "apps", "web-1", "app", 50).Full);
        Assert.Equal([Kubectl, Timeout, "rollout", "restart", "-n", "apps", "deployment/web"], SshArgv.KubeRolloutRestart(Kubectl, "deployments", "apps", "web").Full);
        Assert.Equal([Kubectl, Timeout, "scale", "-n", "apps", "statefulset/db", "--replicas=3"], SshArgv.KubeScale(Kubectl, "statefulsets", "apps", "db", 3).Full);
        Assert.Equal([Kubectl, Timeout, "rollout", "undo", "-n", "apps", "deployment/web", "--to-revision=4"], SshArgv.KubeRolloutUndo(Kubectl, "deployments", "apps", "web", 4).Full);
        Assert.Equal([Kubectl, Timeout, "set", "image", "-n", "apps", "deployment/web", "app=nginx:1.27"], SshArgv.KubeSetImage(Kubectl, "deployments", "apps", "web", "app", "nginx:1.27").Full);
        Assert.Equal([Kubectl, Timeout, "delete", "pod", "-n", "apps", "web-1", "--wait=false"], SshArgv.KubeDelete(Kubectl, "pods", "apps", "web-1").Full);
        Assert.Equal([Kubectl, Timeout, "cordon", "node-1"], SshArgv.KubeCordon(Kubectl, true, "node-1").Full);

        var every = new[]
        {
            SshArgv.KubeGet(Kubectl, "pods", "a", false, null), SshArgv.KubeDescribe(Kubectl, "services", "a", "x"), SshArgv.KubeLogs(Kubectl, "a", "p", null, 10), SshArgv.KubeTop(Kubectl, "pods", "a"),
            SshArgv.KubeRolloutStatus(Kubectl, "deployments", "a", "x"), SshArgv.KubeRolloutRestart(Kubectl, "deployments", "a", "x"), SshArgv.KubeScale(Kubectl, "deployments", "a", "x", 1),
            SshArgv.KubeRolloutUndo(Kubectl, "deployments", "a", "x", null), SshArgv.KubeSetImage(Kubectl, "deployments", "a", "x", "c", "i"), SshArgv.KubeDelete(Kubectl, "jobs", "a", "x"),
        };
        foreach (var plan in every)
        {
            Assert.True(plan.Kube);
            Assert.False(plan.Privileged);
            Assert.Equal(Timeout, plan.Full[1]);
            foreach (var word in plan.Full)
                foreach (var banned in new[] { "--kubeconfig", "--context", "--server", "--token", "--insecure", "--as", "--user", "--cluster", "--force", "--grace-period", "--selector", "-l", "--all", "-A" })
                    Assert.False(word == banned || word.StartsWith(banned + "=", StringComparison.Ordinal), word);
        }
    }

    [Theory]
    [InlineData("web", true)]
    [InlineData("web-1.example", true)]
    [InlineData("-n", false)]
    [InlineData("--all", false)]
    [InlineData("Web", false)]
    [InlineData("web_1", false)]
    [InlineData("a b", false)]
    [InlineData("web-", false)]
    [InlineData("", false)]
    public void An_object_name_is_a_plain_lower_case_name_that_cannot_be_an_option(string name, bool valid) => Assert.Equal(valid, SshArgv.IsKubeName(name));

    // ---------------------------------------------------------------- verdicts

    [Fact]
    public async Task Each_kind_of_request_follows_its_own_setting()
    {
        var (b, _) = await ArrangeAsync(Config(new { read = "allow", update = "review", write = "allow" }));
        await using var _b = b;
        Assert.Equal("listed", (await Verdict(b, "kubernetes_read", new { action = "get", kind = "pods", @namespace = "apps" })).Verdict);
        Assert.Equal("review", (await Verdict(b, "kubernetes_update", new { action = "rollout_restart", kind = "deployments", @namespace = "apps", name = "web" })).Verdict);
        Assert.Equal("listed", (await Verdict(b, "kubernetes_write", new { action = "rollout_undo", kind = "deployments", @namespace = "apps", name = "web" })).Verdict);
        Assert.Equal("blocked", (await Verdict(b, "kubernetes_delete", new { action = "delete_pod", @namespace = "apps", name = "web-1" })).Verdict);
    }

    [Fact]
    public async Task With_a_list_of_namespaces_only_those_can_be_named_and_nothing_cluster_wide_is_allowed()
    {
        var (b, _) = await ArrangeAsync(Config(new { read = "allow", update = "allow", write = "allow", delete = "allow", onlyNamespaces = true, namespaces = new[] { "apps", "batch" } }));
        await using var _b = b;
        Assert.Equal("listed", (await Verdict(b, "kubernetes_read", new { action = "get", kind = "pods", @namespace = "apps" })).Verdict);
        Assert.Equal("listed", (await Verdict(b, "kubernetes_read", new { action = "logs", @namespace = "batch", name = "job-1" })).Verdict);
        Assert.Equal("listed", (await Verdict(b, "kubernetes_delete", new { action = "delete_job", @namespace = "batch", name = "job-1" })).Verdict);
        foreach (var other in new[] { "kube-system", "default", "apps2" })
            Assert.Equal("blocked", (await Verdict(b, "kubernetes_read", new { action = "get", kind = "pods", @namespace = other })).Verdict);
        // A name that is not a namespace at all is not a way round the list either.
        Assert.False((await b.AdminCallAsync("admin.connections.check", new { id = "box", operation = "kubernetes_read", arguments = new { action = "get", kind = "pods", @namespace = "App" } })).Ok);
        Assert.Equal("blocked", (await Verdict(b, "kubernetes_update", new { action = "scale", kind = "deployments", @namespace = "kube-system", name = "dns", replicas = 0 })).Verdict);
        // Anything that spans namespaces or belongs to none.
        Assert.Equal("blocked", (await Verdict(b, "kubernetes_read", new { action = "get", kind = "pods", allNamespaces = true })).Verdict);
        Assert.Equal("blocked", (await Verdict(b, "kubernetes_read", new { action = "get", kind = "nodes" })).Verdict);
        Assert.Equal("blocked", (await Verdict(b, "kubernetes_read", new { action = "get", kind = "namespaces" })).Verdict);
        Assert.Equal("blocked", (await Verdict(b, "kubernetes_read", new { action = "describe", kind = "nodes", name = "node-1" })).Verdict);
        Assert.Equal("blocked", (await Verdict(b, "kubernetes_read", new { action = "top", kind = "nodes" })).Verdict);
        Assert.Equal("blocked", (await Verdict(b, "kubernetes_update", new { action = "cordon", name = "node-1" })).Verdict);
        Assert.Equal("blocked", (await Verdict(b, "kubernetes_update", new { action = "uncordon", name = "node-1" })).Verdict);
    }

    [Fact]
    public async Task Without_a_list_cluster_wide_requests_follow_the_setting_and_allow_everything_lifts_the_list()
    {
        var (b, _) = await ArrangeAsync(Config(All));
        await using (b)
        {
            Assert.Equal("listed", (await Verdict(b, "kubernetes_read", new { action = "get", kind = "pods", allNamespaces = true })).Verdict);
            Assert.Equal("listed", (await Verdict(b, "kubernetes_read", new { action = "get", kind = "nodes" })).Verdict);
            Assert.Equal("listed", (await Verdict(b, "kubernetes_update", new { action = "cordon", name = "node-1" })).Verdict);
        }
        var (e, _) = await ArrangeAsync(Config(new { read = "allow", onlyNamespaces = true, namespaces = new[] { "apps" } }, deny: [@".*kubectl.* delete .*"], allowEverything: true));
        await using var _e = e;
        Assert.Equal("listed", (await Verdict(e, "kubernetes_update", new { action = "cordon", name = "node-1" })).Verdict);
        Assert.Equal("listed", (await Verdict(e, "kubernetes_read", new { action = "get", kind = "pods", @namespace = "kube-system" })).Verdict);
        var del = await Verdict(e, "kubernetes_delete", new { action = "delete_pod", @namespace = "apps", name = "web-1" });
        Assert.Equal(("blocked", "matches a deny rule"), del);
    }

    [Fact]
    public async Task What_could_leak_a_secret_or_widen_a_request_is_refused_before_anything_is_judged()
    {
        var (b, runner) = await ArrangeAsync(Config(All));
        await using var _b = b;
        (string Operation, object Args)[] bad =
        [
            ("kubernetes_read", new { action = "get", kind = "secrets", @namespace = "apps" }), ("kubernetes_read", new { action = "get", kind = "configmaps", @namespace = "apps" }),
            ("kubernetes_read", new { action = "get", kind = "pods" }), ("kubernetes_read", new { action = "get", kind = "pods", @namespace = "apps", allNamespaces = true }),
            ("kubernetes_read", new { action = "get", kind = "nodes", @namespace = "apps" }), ("kubernetes_read", new { action = "get", kind = "pods", allNamespaces = true, name = "x" }),
            ("kubernetes_read", new { action = "describe", kind = "pods", @namespace = "apps", name = "x" }), ("kubernetes_read", new { action = "describe", kind = "deployments", @namespace = "apps", name = "x" }),
            ("kubernetes_read", new { action = "describe", kind = "services", @namespace = "apps" }), ("kubernetes_read", new { action = "logs", @namespace = "apps" }),
            ("kubernetes_read", new { action = "logs", @namespace = "apps", name = "x", lines = 501 }), ("kubernetes_read", new { action = "logs", @namespace = "apps", name = "x", container = "-c" }),
            ("kubernetes_read", new { action = "get", kind = "pods", @namespace = "apps -A" }), ("kubernetes_read", new { action = "get", kind = "pods", @namespace = "apps", name = "--all" }),
            ("kubernetes_read", new { action = "exec", kind = "pods", @namespace = "apps", name = "x" }), ("kubernetes_read", new { action = "top", kind = "services", @namespace = "apps" }),
            ("kubernetes_update", new { action = "scale", kind = "deployments", @namespace = "apps", name = "web", replicas = 51 }), ("kubernetes_update", new { action = "scale", kind = "deployments", @namespace = "apps", name = "web", replicas = -1 }),
            ("kubernetes_update", new { action = "scale", kind = "daemonsets", @namespace = "apps", name = "web", replicas = 1 }), ("kubernetes_update", new { action = "scale", kind = "deployments", @namespace = "apps", name = "web" }),
            ("kubernetes_update", new { action = "rollout_restart", kind = "pods", @namespace = "apps", name = "web" }), ("kubernetes_update", new { action = "cordon", name = "node-1", @namespace = "apps" }),
            ("kubernetes_write", new { action = "set_image", kind = "deployments", @namespace = "apps", name = "web", container = "app", image = "-x" }), ("kubernetes_write", new { action = "set_image", kind = "deployments", @namespace = "apps", name = "web", container = "app" }),
            ("kubernetes_write", new { action = "rollout_undo", kind = "deployments", @namespace = "apps", name = "web", toRevision = 0 }), ("kubernetes_write", new { action = "apply", kind = "deployments", @namespace = "apps", name = "web" }),
            ("kubernetes_delete", new { action = "delete_pod", @namespace = "apps" }), ("kubernetes_delete", new { action = "delete_pod", @namespace = "apps", name = "web", kind = "deployments" }),
            ("kubernetes_delete", new { action = "delete_namespace", @namespace = "apps", name = "web" }), ("kubernetes_delete", new { action = "delete_pod", name = "web" }),
        ];
        foreach (var (operation, args) in bad)
        {
            var r = await b.AdminCallAsync("admin.connections.check", new { id = "box", operation, arguments = args });
            Assert.False(r.Ok, operation + " " + JsonSerializer.Serialize(args));
        }
        Assert.Empty(runner.Commands);
    }

    // ---------------------------------------------------------------- execution

    [Fact]
    public async Task A_kubectl_request_asks_the_helper_for_the_accounts_own_kubeconfig_and_returns_bounded_text()
    {
        var (b, runner) = await ArrangeAsync(Config(All));
        await using var _b = b;
        runner.Reply = _ => new SshCommandResult(0, Answer(stdout: "NAME   READY   STATUS\nweb-1  1/1     Running\u0007\n"), "", false);
        var r = await b.CallAsync("ssh_kubernetes_read", """{"connection":"box","action":"get","kind":"pods","namespace":"apps"}""");
        Assert.True(r.Ok, r.Error?.Code);
        var text = r.Result!.Value.GetProperty("data").GetProperty("result").GetProperty("text").GetString();
        Assert.Equal("NAME   READY   STATUS\nweb-1  1/1     Running\n", text);

        var sent = Request(Assert.Single(runner.Commands));
        Assert.Equal(2, sent.GetProperty("v").GetInt32());
        Assert.Equal("exec", sent.GetProperty("op").GetString());
        Assert.Equal("kube", sent.GetProperty("profile").GetString());
        Assert.Equal([Kubectl, Timeout, "get", "pods", "-n", "apps", "-o", "wide"], sent.GetProperty("argv").EnumerateArray().Select(x => x.GetString()).ToArray());
        // Nothing here carries a secret or a path of the owner's: the helper supplies the kubeconfig on the host.
        Assert.DoesNotContain("kubeconfig", sent.GetRawText());
    }

    [Fact]
    public async Task A_failed_change_is_reported_and_one_that_may_have_run_is_outcome_unknown_and_not_repeated()
    {
        var (b, runner) = await ArrangeAsync(Config(All));
        await using var _b = b;
        const string call = """{"connection":"box","action":"rollout_restart","kind":"deployments","namespace":"apps","name":"web"}""";
        runner.Reply = _ => new SshCommandResult(0, Answer(status: 1, stderr: "Error from server (Forbidden): deployments.apps \"web\" is forbidden"), "", false);
        var d = (await b.CallAsync("ssh_kubernetes_update", call)).Result!.Value.GetProperty("data").GetProperty("result");
        Assert.False(d.GetProperty("ok").GetBoolean());
        Assert.Contains("Forbidden", d.GetProperty("message").GetString());

        runner.Commands.Clear();
        runner.Reply = _ => throw new ToolException(ErrorCodes.TargetUnavailable);
        Assert.Equal(ErrorCodes.OutcomeUnknown, (await b.CallAsync("ssh_kubernetes_update", call)).Error!.Code);
        Assert.Single(runner.Commands);
        runner.Reply = _ => new SshCommandResult(0, Answer(timedOut: true), "", false);
        Assert.Equal(ErrorCodes.OutcomeUnknown, (await b.CallAsync("ssh_kubernetes_update", call)).Error!.Code);
        runner.Reply = _ => new SshCommandResult(0, """{"v":2,"helper":"2.0.0","ok":true,"result":{"status":0,"signal":0}}""", "", false);
        Assert.Equal(ErrorCodes.OutcomeUnknown, (await b.CallAsync("ssh_kubernetes_update", call)).Error!.Code);
        // An older helper refuses the request outright, so nothing ran, and that is said as it is.
        runner.Reply = _ => new SshCommandResult(2, """{"v":1,"helper":"1.0.0","error":"bad_request"}""", "", false);
        Assert.Equal(ErrorCodes.PreconditionFailed, (await b.CallAsync("ssh_kubernetes_update", call)).Error!.Code);
    }

    [Fact]
    public async Task The_permissions_tool_names_the_namespace_list()
    {
        var (b, _) = await ArrangeAsync(Config(new { read = "allow", delete = "review", onlyNamespaces = true, namespaces = new[] { "apps", "batch" } }));
        await using var _b = b;
        var d = (await b.CallAsync("ssh_permissions", "{}")).Result!.Value.GetProperty("data").GetProperty("connections").EnumerateArray().Single();
        Assert.Equal(["apps", "batch"], d.GetProperty("limits").GetProperty("kubernetesNamespaces").EnumerateArray().Select(x => x.GetString()).ToArray());
        var ops = d.GetProperty("operations").EnumerateArray().ToDictionary(o => o.GetProperty("tool").GetString()!, o => o.GetProperty("effective").GetString());
        Assert.Equal("runs_at_once", ops["ssh_kubernetes_read"]);
        Assert.Equal("needs_approval", ops["ssh_kubernetes_delete"]);
        Assert.False(ops.ContainsKey("ssh_kubernetes_update"));
    }
}
