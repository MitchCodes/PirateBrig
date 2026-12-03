using System.Collections.Concurrent;
using PirateBrig.Broker.Persistence;
using PirateBrig.Broker.Secrets;
using PirateBrig.Core;
using Microsoft.Extensions.Logging;

namespace PirateBrig.Broker.Dispatch;

public sealed record ProviderBinding(IObservationProvider Provider, ProviderTarget Target);

/// <summary>
/// Runs bounded provider reads: endpoint resolution from inventory only, concurrency and queue caps, deadlines,
/// purpose-bound credential leases, limited retries for transient read failures, and closed error mapping.
/// </summary>
public sealed class ObservationService(
    BrokerOptions options, InventoryStore inventory, ICredentialProvider credentials,
    IReadOnlyDictionary<string, IObservationProvider> providers, TimeProvider clock, ILogger log)
{
    private readonly SemaphoreSlim _global = new(options.MaxGlobalReads, options.MaxGlobalReads);
    private readonly ConcurrentDictionary<string, SemaphoreSlim> _perResource = new(StringComparer.Ordinal);
    private int _queued;

    public int Queued => Volatile.Read(ref _queued);

    public ProviderBinding? Find(Resource resource, string capability, string? protocol = null)
    {
        foreach (var e in inventory.GetEndpoints(resource.Id))
        {
            if (protocol is not null && e.Protocol != protocol) continue;
            if (!providers.TryGetValue(e.ProviderId, out var p) || !p.Capabilities.Contains(capability)) continue;
            return new ProviderBinding(p, new ProviderTarget(resource.Id, e.Id, e.Protocol, e.Hostname, e.ApprovedAddresses, e.Port, inventory.GetTrust(e.TrustProfileId)));
        }
        return null;
    }

    public bool Supports(Resource resource, string capability) => resource.Enabled && Find(resource, capability) is not null;

    public async Task<T> RunAsync<T>(
        Resource resource, string capability,
        Func<IObservationProvider, ProviderTarget, CredentialLease?, CancellationToken, Task<T>> read,
        CancellationToken ct, string? protocol = null, bool withCredential = true)
    {
        if (!resource.Enabled) throw new ToolException(ErrorCodes.CapabilityUnavailable);
        var binding = Find(resource, capability, protocol) ?? throw new ToolException(ErrorCodes.CapabilityUnavailable);

        if (Interlocked.Increment(ref _queued) > options.MaxQueuedReads)
        {
            Interlocked.Decrement(ref _queued);
            throw new ToolException(ErrorCodes.RateLimited);
        }

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(options.ObservationDeadlineSeconds));
        var perResource = _perResource.GetOrAdd(resource.Id, _ => new SemaphoreSlim(options.MaxReadsPerResource, options.MaxReadsPerResource));
        var heldResource = false; var heldGlobal = false;
        try
        {
            await perResource.WaitAsync(deadline.Token).ConfigureAwait(false);
            heldResource = true;
            await _global.WaitAsync(deadline.Token).ConfigureAwait(false);
            heldGlobal = true;

            for (var attempt = 0; ; attempt++)
            {
                // A fresh lease per attempt; resolution is bound to this endpoint and the observe purpose only.
                using var lease = withCredential && binding.Provider.RequiresCredential ? credentials.Resolve(binding.Target.EndpointId, "observe") : null;
                try
                {
                    return await read(binding.Provider, binding.Target, lease, deadline.Token).ConfigureAwait(false);
                }
                catch (ProviderException e) when (e.Code == ErrorCodes.TargetUnavailable && attempt < 2)
                {
                    var backoff = TimeSpan.FromMilliseconds((200 << attempt) + Random.Shared.Next(0, 100));
                    await Task.Delay(backoff, clock, deadline.Token).ConfigureAwait(false);
                }
            }
        }
        catch (ProviderException e)
        {
            throw new ToolException(e.Code);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new ToolException(ErrorCodes.Timeout);
        }
        catch (ToolException) { throw; }
        catch (OperationCanceledException) { throw; }
        catch (Exception e)
        {
            // Provider and SDK exception text is untrusted and may carry target output. Record the type only.
            log.LogWarning("provider {Provider} failed with {Type}", binding.Provider.ProviderId, e.GetType().Name);
            throw new ToolException(ErrorCodes.InternalError);
        }
        finally
        {
            if (heldGlobal) _global.Release();
            if (heldResource) perResource.Release();
            Interlocked.Decrement(ref _queued);
        }
    }
}

/// <summary>Sliding one-minute window of denials per caller identity, to slow enumeration by repeated guessing.</summary>
public sealed class DenialLimiter(int perMinute, TimeProvider clock)
{
    private readonly ConcurrentDictionary<string, Queue<long>> _windows = new(StringComparer.Ordinal);

    public bool IsLimited(string key)
    {
        var q = _windows.GetOrAdd(key, _ => new Queue<long>());
        lock (q)
        {
            Trim(q);
            return q.Count >= perMinute;
        }
    }

    public void Record(string key)
    {
        var q = _windows.GetOrAdd(key, _ => new Queue<long>());
        lock (q)
        {
            Trim(q);
            if (q.Count < perMinute * 2) q.Enqueue(clock.GetUtcNow().ToUnixTimeMilliseconds());
        }
    }

    private void Trim(Queue<long> q)
    {
        var cutoff = clock.GetUtcNow().ToUnixTimeMilliseconds() - 60_000;
        while (q.Count > 0 && q.Peek() < cutoff) q.Dequeue();
    }
}

public static class StateMap
{
    /// <summary>Maps Docker-native container states into the stable outward vocabulary.</summary>
    public static string Container(string? native) => native?.ToLowerInvariant() switch
    {
        "created" => "created",
        "running" => "running",
        "paused" => "paused",
        "restarting" => "restarting",
        "exited" or "stopped" => "stopped",
        "dead" or "failed" => "failed",
        "removing" => "removing",
        _ => "unknown",
    };

    public static string Service(string? native) => native?.ToLowerInvariant() switch
    {
        "active" or "running" => "running",
        "inactive" or "stopped" or "dead" => "stopped",
        "activating" or "starting" => "starting",
        "deactivating" or "stopping" => "stopping",
        "failed" => "failed",
        _ => "unknown",
    };

    public static string? StartMode(string? native) => native?.ToLowerInvariant() switch
    {
        "enabled" or "automatic" or "static" => "automatic",
        "disabled" or "masked" => "disabled",
        "manual" => "manual",
        _ => null,
    };

    public static string Severity(string? native) => native?.ToLowerInvariant() switch
    {
        "error" or "err" or "crit" or "alert" or "emerg" or "3" or "2" or "1" or "0" => "error",
        "warning" or "warn" or "4" => "warning",
        _ => "info",
    };
}
