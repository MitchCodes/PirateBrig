using System.Diagnostics;
using System.Text.Json;
using PirateBrig.Core;
using PirateBrig.Tests;

namespace PirateBrig.IntegrationTests;

/// <summary>
/// Measures the proposed service goals at the stated sizing (25 registered hosts, 250 child resources) on the
/// synthetic provider, over the real pipe and SQLite store. This says how the broker itself performs on this
/// machine. It says nothing about real provider latency.
/// </summary>
public class LoadTests
{
    private static double P95(List<double> samples)
    {
        samples.Sort();
        return samples[(int)Math.Ceiling(samples.Count * 0.95) - 1];
    }

    [Fact]
    public async Task Cached_inventory_and_health_meet_the_proposed_targets_at_25_hosts_and_250_children()
    {
        await using var b = new TestBroker(o => o.ObservationDeadlineSeconds = 5);
        var resources = Enumerable.Range(0, 25).Select(i => new ImportResource($"load-{i:00}", $"Load host {i}", "linux", true, Tags: ["load"],
            Endpoints: [new ImportEndpoint($"load-{i:00}-ssh", "ssh", $"load{i}.example.invalid", [$"192.0.2.{100 + i}"], 22, "fixture", "pin-load")],
            RequestedCapabilities: ["system.metrics", "docker.observe", "connectivity"])).ToList();
        b.Runtime.Inventory.Import(new InventoryDocument(1, resources, [new ImportTrustProfile("pin-load", "ssh-host-key", ["SHA256:" + new string('A', 43)])]),
            "test", null, false, new HashSet<string>(), b.Runtime.Providers.Keys.ToHashSet());
        b.Runtime.Security.AddPrincipal(TestBroker.AgentPrincipal, TestBroker.CurrentSid);
        b.Grant(PirateBrig.Broker.Admin.RoleBundles.Observer, "tag:load");

        foreach (var r in resources)
        {
            var host = b.Runtime.Fixture!.Host(r.Id);
            host.Containers.Clear();
            for (var c = 0; c < 10; c++)
            {
                var id = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(r.Id + c)));
                host.Containers[id] = new() { NativeId = id, Name = $"svc-{c}" };
            }
        }
        // One host is down. It must not slow the others.
        b.Runtime.Fixture!.Host("load-24").Reachable = false;

        await using var client = await b.AgentAsync();
        async Task<double> Time(string tool, string args)
        {
            var sw = Stopwatch.GetTimestamp();
            var r = await TestBroker.CallAsync(client, tool, args);
            Assert.True(r.Ok, $"{tool}: {r.Error?.Code}");
            return Stopwatch.GetElapsedTime(sw).TotalMilliseconds;
        }

        var inventory = new List<double>(); var health = new List<double>(); var workloads = new List<double>();
        for (var i = 0; i < 24; i++) await Time("health_get", $$"""{"resourceId":"load-{{i:00}}","components":["system","workloads"]}"""); // warm the cache
        for (var round = 0; round < 8; round++)
        {
            for (var i = 0; i < 24; i++)
            {
                inventory.Add(await Time("inventory_list", """{"limit":25}"""));
                health.Add(await Time("health_get", $$"""{"resourceId":"load-{{i:00}}","components":["system","workloads"]}"""));
            }
        }
        for (var i = 0; i < 24; i++) workloads.Add(await Time("workloads_list", $$"""{"resourceId":"load-{{i:00}}","limit":100}"""));

        var total = 0;
        for (var i = 0; i < 25; i++) total += b.Runtime.Fixture.Host($"load-{i:00}").Containers.Count;
        Assert.Equal(250, total);

        var result = new { hosts = 25, children = total, samples = inventory.Count, inventoryP95Ms = Math.Round(P95(inventory), 2), cachedHealthP95Ms = Math.Round(P95(health), 2), workloadsListP95Ms = Math.Round(P95(workloads), 2) };
        var path = Path.Combine(Path.GetTempPath(), "piratebrig-load-result.json");
        await File.WriteAllTextAsync(path, JsonSerializer.Serialize(result));

        // Proposed targets from REQUIREMENTS: cached inventory p95 under 250 ms, cached health p95 under 500 ms.
        Assert.True(result.inventoryP95Ms < 250, $"inventory p95 {result.inventoryP95Ms} ms");
        Assert.True(result.cachedHealthP95Ms < 500, $"cached health p95 {result.cachedHealthP95Ms} ms");

        // The unreachable host reports unknown quickly and the queue is empty afterwards.
        var down = Stopwatch.GetTimestamp();
        var bad = await TestBroker.CallAsync(client, "health_get", """{"resourceId":"load-24","components":["system"]}""");
        Assert.True(bad.Ok);
        Assert.Equal("unknown", bad.Result!.Value.GetProperty("data").GetProperty("health").GetProperty("status").GetString());
        Assert.True(Stopwatch.GetElapsedTime(down) < TimeSpan.FromSeconds(4));
        Assert.Equal(0, b.Runtime.Observations.Queued);
    }

    [Fact]
    public async Task Concurrent_callers_are_bounded_and_the_read_queue_drains()
    {
        await using var b = new TestBroker(o => { o.MaxGlobalReads = 4; o.MaxReadsPerResource = 2; o.MaxQueuedReads = 6; o.ObservationDeadlineSeconds = 10; }).Seed();
        b.Runtime.Fixture!.Host(TestBroker.Linux).Delay = TimeSpan.FromMilliseconds(100);
        var calls = Enumerable.Range(0, 40).Select(_ => b.CallAsync("metrics_get", $$"""{"resourceId":"{{TestBroker.Linux}}","metrics":["cpu_percent"]}""")).ToList();
        var results = await Task.WhenAll(calls);

        // Two bounds apply. The pipe offers a fixed number of connections, so extra callers wait in their own connect
        // timeout. Of the connected callers, only a bounded number may queue for a read; the rest are refused at once
        // with a retryable code. Nothing grows without limit.
        Assert.Contains(results, r => r.Ok);
        Assert.Contains(results, r => r.Error?.Code == ErrorCodes.RateLimited);
        Assert.All(results.Where(r => !r.Ok), r => Assert.Contains(r.Error!.Code, new[] { ErrorCodes.RateLimited, ErrorCodes.Timeout }));
        Assert.Equal(0, b.Runtime.Observations.Queued);
        Assert.True((await b.CallAsync("inventory_list")).Ok);
    }
}
