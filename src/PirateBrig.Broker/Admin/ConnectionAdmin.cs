using System.Net;
using System.Text.Json;
using PirateBrig.Broker.Ipc;
using PirateBrig.Broker.Providers.Ssh;
using PirateBrig.Core;

namespace PirateBrig.Broker.Admin;

/// <summary>
/// Administrative methods behind the portal's Connections pages. Like every admin method they need a password
/// session. Each is typed and narrow: none takes a command, a path or a URL.
/// </summary>
public static class ConnectionAdmin
{
    public const string ProbeHostKey = "admin.connection.probe_host_key";
    public const string Test = "admin.connection.test";
    public const string LogPolicyGet = "admin.logpolicy.get";
    public const string ResourceRemove = "admin.resource.remove";

    public static readonly IReadOnlyList<string> LogSources = ["system", "container", "service"];

    private sealed record ProbeParams(string Address, int Port = 22);
    private sealed record ResourceParams(string ResourceId);

    public static void Attach(BrokerRuntime rt)
    {
        // One key fetch at a time. The administrator names a single address; this is not a way to sweep a network.
        var probing = new SemaphoreSlim(1, 1);

        rt.Admin.RegisterAsync(ProbeHostKey, async (p, _, ct) =>
        {
            var a = StrictJson.Read<ProbeParams>(p, "params");
            // An address literal only. Names are not resolved here, so the answer is about the machine the administrator typed.
            if (a.Address is not { Length: > 0 and <= 45 } || !IPAddress.TryParse(a.Address, out var address) || AddressPolicy.IsForbidden(address)) throw ToolException.Invalid("address");
            if (a.Port is < 1 or > 65535) throw ToolException.Invalid("port");
            if (!await probing.WaitAsync(0, ct).ConfigureAwait(false)) throw new ToolException(ErrorCodes.RateLimited);
            try
            {
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
                deadline.CancelAfter(TimeSpan.FromSeconds(rt.Options.ConnectDeadlineSeconds + 2));
                PresentedHostKey? key;
                try { key = await rt.Ssh.FetchHostKeyAsync(address, a.Port, deadline.Token).ConfigureAwait(false); }
                catch (SshNotSentException) { throw ToolException.Invalid("address"); }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested) { key = null; }
                // Reported for a human to compare with what the host itself shows. Nothing is stored or trusted by this call.
                return new { address = address.ToString(), port = a.Port, reachable = key is not null, algorithm = key?.Algorithm, fingerprint = key?.Fingerprint, pinned = false };
            }
            finally
            {
                probing.Release();
            }
        });

        rt.Admin.RegisterAsync(Test, async (p, _, ct) =>
        {
            var a = StrictJson.Read<ResourceParams>(p, "params");
            var resource = rt.Inventory.GetResource(Check.Id(a.ResourceId, "resourceId")) ?? throw new ToolException(ErrorCodes.NotFound);
            // Works on a disabled connection too: a new connection is verified before it is switched on.
            var binding = rt.Observations.Find(resource, "connectivity") ?? throw new ToolException(ErrorCodes.CapabilityUnavailable);

            var credential = "not_needed";
            CredentialLease? lease = null;
            if (binding.Provider.RequiresCredential)
            {
                if (rt.Inventory.GetBindingRef(binding.Target.EndpointId, "observe") is null) credential = "missing";
                else
                {
                    try { lease = rt.Credentials.Resolve(binding.Target.EndpointId, "observe"); credential = "bound"; }
                    catch (ToolException) { credential = "unavailable"; }
                }
            }
            try
            {
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
                deadline.CancelAfter(TimeSpan.FromSeconds(rt.Options.ConnectDeadlineSeconds + 2));
                ConnectivityObservation o;
                try { o = await binding.Provider.CheckConnectivityAsync(binding.Target, lease, deadline.Token).ConfigureAwait(false); }
                catch (ProviderException e) { throw new ToolException(e.Code); }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested) { o = new ConnectivityObservation(false, "not_applicable", null, null); }
                return new
                {
                    resourceId = resource.Id, endpointId = binding.Target.EndpointId, providerId = binding.Provider.ProviderId, enabled = resource.Enabled,
                    reachable = o.Reachable, hostKey = o.TrustStatus, authenticated = o.Authenticated, latencyMs = o.LatencyMs, credential,
                };
            }
            finally
            {
                lease?.Dispose();
            }
        });

        rt.Admin.Register(LogPolicyGet, (p, _) =>
        {
            var a = StrictJson.Read<ResourceParams>(p, "params");
            var resource = rt.Inventory.GetResource(Check.Id(a.ResourceId, "resourceId")) ?? throw new ToolException(ErrorCodes.NotFound);
            return new { resourceId = resource.Id, sources = LogSources.ToDictionary(s => s, s => rt.LogPolicy.IsEnabled(resource.Id, s), StringComparer.Ordinal) };
        });

        rt.Admin.Register(ResourceRemove, (p, caller) =>
        {
            var a = StrictJson.Read<ResourceParams>(p, "params");
            rt.Inventory.Remove(Check.Id(a.ResourceId, "resourceId"), "admin:" + caller.Identity);
            return new { resourceId = a.ResourceId, removed = true, revision = rt.Inventory.Revision };
        });
    }
}
