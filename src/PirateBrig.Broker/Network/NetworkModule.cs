using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using PirateBrig.Broker.Dispatch;
using PirateBrig.Broker.Maintenance;
using PirateBrig.Core;

namespace PirateBrig.Broker.Network;

public sealed record NetworkGetRequest(string ResourceId, string View, int? Limit = null, string? Cursor = null);
public sealed record NetworkGetData(string View, IReadOnlyList<object> Items);
public sealed record ReservationItem(string Id, string Address, string Mac, long Revision, string? Hostname = null);
public sealed record LeaseItem(string Id, string Address, string Mac, string? Hostname = null, DateTimeOffset? ExpiresAt = null);
public sealed record FirewallItem(bool Enabled, string? RulesetRevision = null);

/// <summary>
/// Phase 5: typed network reads and approved DHCP reservation changes.
///
/// Scope note. This is the broker side only: contracts, validation, planning and verification against
/// <see cref="INetworkProvider"/>. The only implementation in this build is the synthetic fixture provider. No adapter
/// for a real appliance exists, because the product, edition and API have not been confirmed by the owner. Firewall
/// rules, NAT, authentication and interface configuration are not part of this module at all.
/// </summary>
public sealed partial class NetworkModule(BrokerRuntime rt)
{
    [GeneratedRegex("^[0-9a-f]{2}(:[0-9a-f]{2}){5}\\z")]
    private static partial Regex MacPattern();

    [GeneratedRegex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\z")]
    private static partial Regex LabelPattern();

    public static void Attach(BrokerRuntime runtime, MaintenanceModule maintenance)
    {
        var module = new NetworkModule(runtime);
        runtime.Handlers["network_get"] = module.NetworkGet;
        maintenance.Plans.Resolvers["dhcp.reservation.create"] = module.ResolveCreateAsync;
        maintenance.Plans.Resolvers["dhcp.reservation.update"] = module.ResolveUpdateAsync;
        var executor = new DhcpExecutor(module, runtime);
        maintenance.Worker.Executors["dhcp.reservation.create"] = executor;
        maintenance.Worker.Executors["dhcp.reservation.update"] = executor;
        runtime.EnabledPhase = Math.Max(runtime.EnabledPhase, 5);
    }

    private INetworkProvider RequireProvider(Resource resource, string capability = "network.observe")
    {
        if (!resource.Enabled) throw new ToolException(ErrorCodes.CapabilityUnavailable);
        var binding = rt.Observations.Find(resource, capability) ?? throw new ToolException(ErrorCodes.CapabilityUnavailable);
        return rt.NetworkProviders.TryGetValue(binding.Provider.ProviderId, out var p) ? p : throw new ToolException(ErrorCodes.CapabilityUnavailable);
    }

    private static readonly Dictionary<string, string> ViewPermission = new(StringComparer.Ordinal)
    {
        ["health"] = Permissions.NetworkHealthRead, ["interfaces"] = Permissions.NetworkInterfacesRead, ["dhcp-leases"] = Permissions.NetworkDhcpRead,
        ["dhcp-reservations"] = Permissions.NetworkDhcpRead, ["firewall-status"] = Permissions.NetworkFirewallRead, ["gateway-status"] = Permissions.NetworkGatewayRead,
    };

    private async Task<object> NetworkGet(ToolCall call, CancellationToken ct)
    {
        var req = StrictJson.Read<NetworkGetRequest>(call.Args);
        var view = Check.OneOf(req.View, "view", ViewPermission.Keys);
        var limit = Check.Range(req.Limit, "limit", 1, Limits.MaxPage, Limits.DefaultPage);
        // Each view has its own permission. DHCP data is topology and is scoped separately from general health.
        var resource = rt.ReadTools.RequireResource(call, req.ResourceId, ViewPermission[view]);
        call.Action = ViewPermission[view];
        var provider = RequireProvider(resource);
        var single = view is "health" or "firewall-status";
        if (single && req.Cursor is not null) throw ToolException.Invalid("cursor");

        List<object> items;
        try
        {
            switch (view)
            {
                case "interfaces":
                    items = (await provider.GetInterfacesAsync(resource.Id, ct).ConfigureAwait(false)).Take(256)
                        .Select(i => (object)new NetworkInterfaceInfo(SafeId(i.Id), TextSanitizer.Clean(i.Name, 64), TextSanitizer.Clean(i.State, 16), i.AddressSummaries.Take(8).Select(a => TextSanitizer.Clean(a, 64)).ToList())).ToList();
                    break;
                case "gateway-status":
                    items = (await provider.GetGatewaysAsync(resource.Id, ct).ConfigureAwait(false)).Take(64).Select(g => (object)new GatewayInfo(SafeId(g.Id), TextSanitizer.Clean(g.State, 16), g.LatencyMs)).ToList();
                    break;
                case "firewall-status":
                    var fw = await provider.GetFirewallStatusAsync(resource.Id, ct).ConfigureAwait(false);
                    // Status and a revision marker only. Rules are never exported.
                    items = [new FirewallItem(fw.Enabled, fw.RulesetRevision is null ? null : TextSanitizer.Clean(fw.RulesetRevision, 64))];
                    break;
                case "dhcp-leases":
                    items = (await provider.GetLeasesAsync(resource.Id, ct).ConfigureAwait(false)).Take(1000).Where(l => IsIp(l.Address) && IsMac(l.Mac))
                        .Select(l => (object)new LeaseItem(SafeId(l.Id), l.Address, l.Mac.ToLowerInvariant(), SafeLabel(l.Hostname), l.ExpiresAt)).ToList();
                    break;
                case "dhcp-reservations":
                    items = [];
                    foreach (var n in (await provider.GetNetworksAsync(resource.Id, ct).ConfigureAwait(false)).Take(32))
                        items.AddRange((await provider.GetReservationsAsync(resource.Id, n.NetworkId, ct).ConfigureAwait(false)).Take(1000).Where(r => IsIp(r.Address) && IsMac(r.Mac))
                            .Select(r => (object)new ReservationItem(SafeId(r.Id), r.Address, r.Mac.ToLowerInvariant(), r.Revision, SafeLabel(r.Hostname))));
                    break;
                default:
                    var gateways = await provider.GetGatewaysAsync(resource.Id, ct).ConfigureAwait(false);
                    var firewall = await provider.GetFirewallStatusAsync(resource.Id, ct).ConfigureAwait(false);
                    var status = !firewall.Enabled ? "unhealthy" : gateways.Count == 0 ? "unknown" : gateways.All(g => g.State == "online") ? "healthy" : "degraded";
                    var now = rt.Clock.GetUtcNow();
                    items = [new { health = new Health(status, [new HealthCheck("gateways", gateways.All(g => g.State == "online") ? "healthy" : "degraded", $"{gateways.Count(g => g.State == "online")} of {gateways.Count} online", now),
                        new HealthCheck("firewall", firewall.Enabled ? "healthy" : "unhealthy", firewall.Enabled ? "firewall is enabled" : "firewall is disabled", now)], 0, false) }];
                    break;
            }
        }
        catch (ProviderException e) { throw new ToolException(e.Code); }

        if (single) return new NetworkGetData(view, items);
        var page = rt.ReadTools.Page(call, items, limit, req.Cursor, CursorCodec.FilterDigest(resource.Id, view, limit), 0, p => new NetworkGetData(view, p));
        return new NetworkGetData(view, page);
    }

    private static string SafeId(string id) => Check.IsId(id) ? id : "unidentified";
    private static string? SafeLabel(string? h) => h is not null && LabelPattern().IsMatch(h.ToLowerInvariant()) ? h.ToLowerInvariant() : null;
    private static bool IsIp(string? a) => a is not null && IPAddress.TryParse(a, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork;
    private static bool IsMac(string? m) => m is not null && MacPattern().IsMatch(m.ToLowerInvariant());

    // ---------------------------------------------------------------- reservation planning

    public static string ReservationId(string mac) => "res_" + Convert.ToHexStringLower(SHA256.HashData(Encoding.ASCII.GetBytes(mac)))[..12];

    public static string Desired(string address, string mac, string? hostname) => $"{address}|{mac}|{hostname ?? ""}";

    private static bool InCidr(IPAddress address, string cidr, out bool isNetworkOrBroadcast)
    {
        isNetworkOrBroadcast = false;
        var parts = cidr.Split('/');
        if (parts.Length != 2 || !IPAddress.TryParse(parts[0], out var net) || !int.TryParse(parts[1], out var bits) || bits is < 8 or > 30 || net.AddressFamily != AddressFamily.InterNetwork) return false;
        uint ToUInt(IPAddress ip) { var b = ip.GetAddressBytes(); return (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]); }
        var mask = uint.MaxValue << (32 - bits);
        var a = ToUInt(address); var n = ToUInt(net) & mask;
        if ((a & mask) != n) return false;
        isNetworkOrBroadcast = a == n || a == (n | ~mask);
        return true;
    }

    /// <summary>All reservation rules in one place, used at planning time and again immediately before the write.</summary>
    public async Task ValidateAsync(INetworkProvider provider, string resourceId, string networkId, string reservationId, string address, string mac, string? hostname, CancellationToken ct)
    {
        var network = (await provider.GetNetworksAsync(resourceId, ct).ConfigureAwait(false)).FirstOrDefault(n => n.NetworkId == networkId);
        if (network.NetworkId is null) throw new ToolException(ErrorCodes.NotFound);
        if (!IPAddress.TryParse(address, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork || ip.ToString() != address) throw ToolException.Invalid("address");
        if (!MacPattern().IsMatch(mac)) throw ToolException.Invalid("mac");
        // The broadcast and multicast bits of the first octet mark addresses that cannot belong to one device.
        if ((Convert.ToByte(mac[..2], 16) & 1) == 1) throw ToolException.Invalid("mac");
        if (hostname is not null && !LabelPattern().IsMatch(hostname)) throw ToolException.Invalid("hostname");
        if (!InCidr(ip, network.Cidr, out var edge) || edge) throw new ToolException(ErrorCodes.PreconditionFailed, "address");
        // Addresses the administrator marked as critical (gateway, DNS, management) can never be reserved through this path.
        if (network.ProtectedAddresses.Contains(address)) throw new ToolException(ErrorCodes.PolicyDenied);

        foreach (var r in await provider.GetReservationsAsync(resourceId, networkId, ct).ConfigureAwait(false))
        {
            if (r.Id == reservationId) continue;
            if (r.Address == address) throw new ToolException(ErrorCodes.PreconditionFailed, "address");
            if (string.Equals(r.Mac, mac, StringComparison.OrdinalIgnoreCase)) throw new ToolException(ErrorCodes.PreconditionFailed, "mac");
        }
    }

    private async Task<(DhcpReservation? Reservation, string NetworkId)> FindAsync(INetworkProvider provider, string resourceId, string reservationId, CancellationToken ct)
    {
        foreach (var n in await provider.GetNetworksAsync(resourceId, ct).ConfigureAwait(false))
            if ((await provider.GetReservationsAsync(resourceId, n.NetworkId, ct).ConfigureAwait(false)).FirstOrDefault(r => r.Id == reservationId) is { } found)
                return (found, n.NetworkId);
        return (null, "");
    }

    private ResolvedAction Build(Resource resource, string action, string networkId, string reservationId, string address, string mac, string? hostname, long? expectedRevision, string expectedFingerprint)
    {
        // Risk floor for network changes: a critical appliance raises it to level 3, which has no handler.
        var step = new PlanStepDocument("s1", action, reservationId, 60,
            [expectedRevision is null ? "no reservation with this identity exists" : "the reservation is still at the expected revision", "address and MAC are unique in the network", "the address is inside the subnet and not a protected address"],
            "the reservation exists with exactly the approved address, MAC and hostname");
        var extra = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["networkId"] = networkId, ["reservationId"] = reservationId, ["address"] = address, ["mac"] = mac, ["hostname"] = hostname ?? "",
            ["expectedRevision"] = expectedRevision?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "",
        };
        return new ResolvedAction("dhcp-reservation", reservationId, hostname ?? reservationId, reservationId, new ChildFacts(reservationId, hostname), "network.dhcp.control", 0, [step],
            [$"resource:{resource.Id}/network:{networkId}"],
            [$"{(expectedRevision is null ? "create" : "update")} DHCP reservation {reservationId} in {networkId}: address {address}, MAC {mac}" + (hostname is null ? "" : $", hostname {hostname}"),
             "the device receives this address at its next lease renewal; an address change can interrupt connections to it",
             "only these three fields are written; firewall, NAT, interface and authentication settings are not touched",
             "out-of-band access to the appliance must be available before any network change"],
            "re-read the reservation and require the exact approved fields", "none automatic: a separate approved update returns the previous values", expectedFingerprint, extra);
    }

    private async Task<ResolvedAction> ResolveCreateAsync(ToolCall call, Resource resource, PlanParameters p, CancellationToken ct)
    {
        Deployment.DeploymentModule.RequireOnly(p, "networkId", "address", "mac", "hostname");
        if (p.Address is null || p.Mac is null) throw ToolException.Invalid(p.Address is null ? "address" : "mac");
        var provider = RequireProvider(resource, "network.dhcp.control");
        var networkId = Check.Id(p.NetworkId, "networkId");
        var mac = p.Mac.ToLowerInvariant();
        var hostname = p.Hostname?.ToLowerInvariant();
        var id = MacPattern().IsMatch(mac) ? ReservationId(mac) : throw ToolException.Invalid("mac");
        try
        {
            await ValidateAsync(provider, resource.Id, networkId, id, p.Address, mac, hostname, ct).ConfigureAwait(false);
            if ((await FindAsync(provider, resource.Id, id, ct).ConfigureAwait(false)).Reservation is not null) throw new ToolException(ErrorCodes.PreconditionFailed, "mac");
        }
        catch (ProviderException e) { throw new ToolException(e.Code); }
        return Build(resource, "dhcp.reservation.create", networkId, id, p.Address, mac, hostname, null, "absent");
    }

    private async Task<ResolvedAction> ResolveUpdateAsync(ToolCall call, Resource resource, PlanParameters p, CancellationToken ct)
    {
        Deployment.DeploymentModule.RequireOnly(p, "reservationId", "expectedRevision", "address", "mac", "hostname");
        if (p.Address is null && p.Mac is null && p.Hostname is null) throw ToolException.Invalid("parameters");
        var provider = RequireProvider(resource, "network.dhcp.control");
        var id = Check.Id(p.ReservationId, "reservationId");
        try
        {
            var (current, networkId) = await FindAsync(provider, resource.Id, id, ct).ConfigureAwait(false);
            if (current is null) throw new ToolException(ErrorCodes.NotFound);
            // The caller states the revision it saw. A reservation that has moved on needs a fresh plan.
            if (current.Revision != p.ExpectedRevision) throw new ToolException(ErrorCodes.StateDrift);
            var address = p.Address ?? current.Address; var mac = (p.Mac ?? current.Mac).ToLowerInvariant(); var hostname = (p.Hostname ?? current.Hostname)?.ToLowerInvariant();
            if (Desired(address, mac, hostname) == Desired(current.Address, current.Mac.ToLowerInvariant(), current.Hostname?.ToLowerInvariant())) throw ToolException.Invalid("parameters");
            await ValidateAsync(provider, resource.Id, networkId, id, address, mac, hostname, ct).ConfigureAwait(false);
            return Build(resource, "dhcp.reservation.update", networkId, id, address, mac, hostname, current.Revision, current.Revision.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
        catch (ProviderException e) { throw new ToolException(e.Code); }
    }

    private sealed class DhcpExecutor(NetworkModule module, BrokerRuntime rt) : IStepExecutor
    {
        private INetworkProvider Provider(PlanDocument doc) => rt.NetworkProviders.TryGetValue(doc.ProviderId, out var p) ? p : throw new ProviderException(ErrorCodes.PlanNotSupported);

        public async Task<SubjectState> ObserveAsync(Resource resource, PlanDocument doc, PlanStepDocument step, CancellationToken ct)
        {
            var r = (await Provider(doc).GetReservationsAsync(resource.Id, doc.Extra!["networkId"], ct).ConfigureAwait(false)).FirstOrDefault(x => x.Id == doc.Extra["reservationId"]);
            return r is null ? new SubjectState(false, "absent", "absent", null, null)
                : new SubjectState(true, Desired(r.Address, r.Mac.ToLowerInvariant(), r.Hostname?.ToLowerInvariant()), r.Revision.ToString(System.Globalization.CultureInfo.InvariantCulture), null, null);
        }

        public bool PreconditionMet(PlanDocument doc, PlanStepDocument step, SubjectState state) => state.Fingerprint == doc.ExpectedFingerprint;

        public bool PostconditionMet(PlanDocument doc, PlanStepDocument step, SubjectState before, SubjectState after) =>
            after.Exists && after.State == Desired(doc.Extra!["address"], doc.Extra["mac"], doc.Extra["hostname"] is { Length: > 0 } h ? h : null);

        public async Task<StepDispatch> DispatchAsync(Resource resource, PlanDocument doc, PlanStepDocument step, CancellationToken ct)
        {
            var x = doc.Extra!;
            var hostname = x["hostname"] is { Length: > 0 } h ? h : null;
            var provider = Provider(doc);
            // Uniqueness, subnet and protected-address rules are checked again right before the write, since other
            // administrators can change the appliance without going through this broker.
            try { await module.ValidateAsync(provider, resource.Id, x["networkId"], x["reservationId"], x["address"], x["mac"], hostname, ct).ConfigureAwait(false); }
            catch (ToolException) { throw new ProviderException(ErrorCodes.StateDrift); }
            long? expected = x["expectedRevision"] is { Length: > 0 } rev ? long.Parse(rev, System.Globalization.CultureInfo.InvariantCulture) : null;
            return await provider.PutReservationAsync(resource.Id, x["networkId"], new DhcpReservation(x["reservationId"], x["address"], x["mac"], hostname, expected ?? 0), expected, ct).ConfigureAwait(false);
        }
    }
}
