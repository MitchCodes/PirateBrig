using System.Text.Json;
using PirateBrig.Broker;
using PirateBrig.Broker.Maintenance;
using PirateBrig.Core;

namespace PirateBrig.Tests;

/// <summary>Helpers for controlled-maintenance tests. Approvals here are made over the real admin pipe, never by writing rows.</summary>
public static class Maint
{
    public const string L = TestBroker.Linux;

    public static MaintenanceOptions Fast() => new()
    {
        VerifyTimeout = TimeSpan.FromMilliseconds(600),
        VerifyPollInterval = TimeSpan.FromMilliseconds(20),
        WorkerIdleInterval = TimeSpan.FromMilliseconds(20),
    };

    /// <summary>An operator-granted agent on the synthetic host, with a maintenance window that is open all day in UTC.</summary>
    public static TestBroker Arrange(Action<MaintenanceModule>? configure = null, bool startWorker = true, bool window = true, string? dataDirectory = null, Action<BrokerOptions>? options = null, Func<BrokerOptions, PirateBrig.Broker.Providers.Ssh.ISshExecutor>? ssh = null)
    {
        var b = new TestBroker(options, dataDirectory, attach: r =>
        {
            var m = MaintenanceModule.Attach(r, startWorker: false, Fast());
            configure?.Invoke(m);
            if (startWorker) m.Worker.Start();
        }, ssh: ssh);
        if (dataDirectory is null)
        {
            b.Seed();
            b.Grant(PirateBrig.Broker.Admin.RoleBundles.OperatorExtra, "id:" + L);
            if (window) Module(b).Windows.Add(new MaintenanceWindow("always", "*", "UTC", ["sun", "mon", "tue", "wed", "thu", "fri", "sat"], 0, 1440, true));
        }
        return b;
    }

    public static MaintenanceModule Module(TestBroker b) => (MaintenanceModule)b.Runtime.Extensions[typeof(MaintenanceModule)];

    public static async Task<string> WorkloadIdAsync(TestBroker b, string name = "web", string resource = L)
    {
        var list = await b.DataAsync("workloads_list", $$"""{"resourceId":"{{resource}}"}""");
        return list.GetProperty("workloads").EnumerateArray().First(w => w.GetProperty("name").GetString() == name).GetProperty("id").GetString()!;
    }

    public static string NewKey() => Guid.NewGuid().ToString();

    public static Task<IpcResponse> CreateAsync(TestBroker b, string action, string parametersJson, string? key = null, string resource = L) =>
        b.CallAsync("plan_create", $$"""{"requestKey":"{{key ?? NewKey()}}","action":"{{action}}","resourceId":"{{resource}}","parameters":{{parametersJson}}}""");

    public static async Task<string> PlanAsync(TestBroker b, string action = "container.restart", string? parametersJson = null, string name = "web")
    {
        parametersJson ??= $$"""{"workloadId":"{{await WorkloadIdAsync(b, name)}}"}""";
        var r = await CreateAsync(b, action, parametersJson);
        Assert.True(r.Ok, $"plan_create failed: {r.Error?.Code} {string.Join(" | ", b.Logs.Lines.TakeLast(3))}");
        return r.Result!.Value.GetProperty("data").GetProperty("plan").GetProperty("id").GetString()!;
    }

    public static async Task<IpcResponse> ApproveAsync(TestBroker b, string planId, string? digest = null)
    {
        if (digest is null)
        {
            var shown = await b.AdminCallAsync("admin.plan.show", new { planId });
            Assert.True(shown.Ok, $"plan show failed: {shown.Error?.Code}");
            digest = shown.Result!.Value.GetProperty("digest").GetString();
        }
        return await b.AdminCallAsync("admin.plan.approve", new { planId, digest });
    }

    public static Task<IpcResponse> ExecuteAsync(TestBroker b, string planId, string? key = null) =>
        b.CallAsync("plan_execute", $$"""{"planId":"{{planId}}","requestKey":"{{key ?? NewKey()}}"}""");

    public static string OperationId(IpcResponse r)
    {
        Assert.True(r.Ok, $"plan_execute failed: {r.Error?.Code}");
        return r.Result!.Value.GetProperty("data").GetProperty("operation").GetProperty("id").GetString()!;
    }

    /// <summary>Polls the agent-facing status tool until the operation reaches a terminal state.</summary>
    public static async Task<JsonElement> WaitAsync(TestBroker b, string operationId, int seconds = 10)
    {
        var deadline = DateTime.UtcNow.AddSeconds(seconds);
        JsonElement last = default;
        while (DateTime.UtcNow < deadline)
        {
            var r = await b.CallAsync("operation_get", $$"""{"operationId":"{{operationId}}","includeSteps":true}""");
            Assert.True(r.Ok, $"operation_get failed: {r.Error?.Code}");
            last = r.Result!.Value.GetProperty("data");
            if (PlanVocab.TerminalOperationStates.Contains(last.GetProperty("operation").GetProperty("state").GetString()!)) return last;
            await Task.Delay(25);
        }
        Assert.Fail("operation did not reach a terminal state: " + last.GetRawText());
        return last;
    }

    public static string State(JsonElement operationData) => operationData.GetProperty("operation").GetProperty("state").GetString()!;

    public static int Actions(TestBroker b, string resource = L)
    {
        var host = b.Runtime.Fixture!.Host(resource);
        lock (host.ActionLog) return host.ActionLog.Count;
    }

    public static async Task<string> ApprovedPlanAsync(TestBroker b, string action = "container.restart", string? parametersJson = null, string name = "web")
    {
        var planId = await PlanAsync(b, action, parametersJson, name);
        var approved = await ApproveAsync(b, planId);
        Assert.True(approved.Ok, $"approve failed: {approved.Error?.Code}");
        return planId;
    }
}
