using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using PirateBrig.Core;

namespace PirateBrig.Broker.Persistence;

public sealed record ImportDiff(IReadOnlyList<string> Added, IReadOnlyList<string> Changed, IReadOnlyList<string> Unchanged, long FromRevision, long ToRevision, bool Applied);

public sealed record Workload(string Id, string ResourceId, string Kind, string NativeId, string Name);

/// <summary>Authoritative inventory. Edits are revision-checked and transactional; imports never silently overwrite trust pins.</summary>
public sealed class InventoryStore(Database database, TimeProvider clock)
{
    public long Revision => database.Read(db => long.Parse(db.Scalar<string>("SELECT value FROM meta WHERE key='inventory_revision'")!, System.Globalization.CultureInfo.InvariantCulture));

    public IReadOnlySet<string> TrustProfileIds() =>
        database.Read(db => db.Query("SELECT id FROM trust_profiles", r => r.GetString(0))).ToHashSet(StringComparer.Ordinal);

    public ImportDiff Import(InventoryDocument doc, string actor, long? expectedRevision, bool dryRun, IReadOnlySet<string> credentialRefs, IReadOnlySet<string> providers)
    {
        var errors = InventoryValidator.Validate(doc, credentialRefs, providers, TrustProfileIds());
        if (errors.Count > 0) throw new InventoryImportException(errors);

        return database.Write(db =>
        {
            var current = long.Parse(db.Scalar<string>("SELECT value FROM meta WHERE key='inventory_revision'")!, System.Globalization.CultureInfo.InvariantCulture);
            if (expectedRevision is not null && expectedRevision != current)
                throw new InventoryImportException(["expectedRevision: inventory changed; re-read and retry"]);

            // Trust pins are never replaced by an import. Rotation is a separate, explicit administrative act.
            foreach (var t in doc.TrustProfiles ?? [])
            {
                var existing = db.Scalar<string>("SELECT fingerprints_json FROM trust_profiles WHERE id=$i", ("$i", t.Id));
                if (existing is not null && existing != JsonSerializer.Serialize(t.Fingerprints))
                    throw new InventoryImportException([$"trustProfiles: profile exists with different pins; use trust rotate"]);
            }

            var added = new List<string>(); var changed = new List<string>(); var unchanged = new List<string>();
            foreach (var r in doc.Resources ?? [])
            {
                var fingerprint = Fingerprint(r);
                var existing = db.Scalar<string>("SELECT description || '|' || updated_at FROM resources WHERE id=$i", ("$i", r.Id));
                var prior = db.Scalar<string>("SELECT value FROM meta WHERE key=$k", ("$k", "resource_fp:" + r.Id));
                if (existing is null) added.Add(r.Id);
                else if (prior == fingerprint) unchanged.Add(r.Id);
                else changed.Add(r.Id);
            }

            var next = current + 1;
            if (dryRun || (added.Count == 0 && changed.Count == 0 && (doc.TrustProfiles?.Count ?? 0) == 0 && (doc.Dependencies?.Count ?? 0) == 0))
                return new ImportDiff(added, changed, unchanged, current, current, false);

            var now = clock.GetUtcNow().Iso();
            foreach (var t in doc.TrustProfiles ?? [])
                db.Exec("INSERT INTO trust_profiles(id, kind, fingerprints_json, provenance, verified_at) VALUES ($i,$k,$f,$p,$t) ON CONFLICT(id) DO NOTHING",
                    ("$i", t.Id), ("$k", t.Kind), ("$f", JsonSerializer.Serialize(t.Fingerprints)), ("$p", t.Provenance), ("$t", now));

            foreach (var r in doc.Resources ?? [])
            {
                if (unchanged.Contains(r.Id)) continue;
                db.Exec("""
                    INSERT INTO resources(id, display_name, kind, description, environment, criticality, enabled, revision, tags_json, capabilities_json, created_at, updated_at)
                    VALUES ($i,$n,$k,$d,$e,$c,$en,$rev,$tags,$caps,$now,$now)
                    ON CONFLICT(id) DO UPDATE SET display_name=$n, kind=$k, description=$d, environment=$e, criticality=$c, enabled=$en, revision=$rev, tags_json=$tags, capabilities_json=$caps, updated_at=$now
                    """,
                    ("$i", r.Id), ("$n", r.DisplayName), ("$k", r.Kind), ("$d", r.Description), ("$e", r.Environment), ("$c", r.Criticality),
                    ("$en", r.Enabled ? 1 : 0), ("$rev", next), ("$tags", JsonSerializer.Serialize(r.Tags ?? [])), ("$caps", JsonSerializer.Serialize(r.RequestedCapabilities ?? [])), ("$now", now));

                db.Exec("DELETE FROM credential_bindings WHERE resource_id=$i", ("$i", r.Id));
                db.Exec("DELETE FROM endpoints WHERE resource_id=$i", ("$i", r.Id));
                foreach (var e in r.Endpoints ?? [])
                    db.Exec("INSERT INTO endpoints(id, resource_id, protocol, hostname, approved_addresses_json, port, trust_profile_id, provider_id) VALUES ($i,$r,$p,$h,$a,$port,$t,$prov)",
                        ("$i", e.Id), ("$r", r.Id), ("$p", e.Protocol), ("$h", e.Hostname), ("$a", JsonSerializer.Serialize(e.ApprovedAddresses)), ("$port", e.Port), ("$t", e.TrustProfileId), ("$prov", e.ProviderId));
                foreach (var b in r.CredentialBindings ?? [])
                    db.Exec("INSERT INTO credential_bindings(endpoint_id, purpose, resource_id, credential_ref) VALUES ($e,$p,$r,$c)",
                        ("$e", b.EndpointId), ("$p", b.Purpose), ("$r", r.Id), ("$c", b.CredentialRef));
                db.Exec("DELETE FROM services WHERE resource_id=$i", ("$i", r.Id));
                foreach (var s in r.Services ?? [])
                    db.Exec("INSERT INTO services(id, resource_id, name, unit) VALUES ($i,$r,$n,$u)", ("$i", s.Id), ("$r", r.Id), ("$n", s.Name), ("$u", s.Unit));
                db.Exec("INSERT INTO meta(key,value) VALUES ($k,$v) ON CONFLICT(key) DO UPDATE SET value=$v", ("$k", "resource_fp:" + r.Id), ("$v", Fingerprint(r)));
            }

            foreach (var d in doc.Dependencies ?? [])
                db.Exec("INSERT INTO dependencies(from_id, to_id, type) VALUES ($f,$t,$y) ON CONFLICT DO NOTHING", ("$f", d.FromId), ("$t", d.ToId), ("$y", d.Type));

            db.Exec("UPDATE meta SET value=$v WHERE key='inventory_revision'", ("$v", next.ToString(System.Globalization.CultureInfo.InvariantCulture)));
            db.Exec("INSERT INTO inventory_revisions(revision, created_at, actor, summary) VALUES ($r,$t,$a,$s)",
                ("$r", next), ("$t", now), ("$a", actor), ("$s", $"added={added.Count} changed={changed.Count}"));
            return new ImportDiff(added, changed, unchanged, current, next, true);
        });
    }

    private static string Fingerprint(ImportResource r) =>
        Convert.ToHexStringLower(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(r, StrictJson.Output)));

    public void SetEnabled(string resourceId, bool enabled) => database.Write(db =>
    {
        var current = long.Parse(db.Scalar<string>("SELECT value FROM meta WHERE key='inventory_revision'")!, System.Globalization.CultureInfo.InvariantCulture);
        var n = db.Exec("UPDATE resources SET enabled=$e, revision=$r, updated_at=$t WHERE id=$i", ("$e", enabled ? 1 : 0), ("$r", current + 1), ("$t", clock.GetUtcNow().Iso()), ("$i", resourceId));
        if (n == 0) throw new ToolException(ErrorCodes.NotFound);
        db.Exec("UPDATE meta SET value=$v WHERE key='inventory_revision'", ("$v", (current + 1).ToString(System.Globalization.CultureInfo.InvariantCulture)));
        db.Exec("DELETE FROM meta WHERE key=$k", ("$k", "resource_fp:" + resourceId));
    });

    /// <summary>
    /// Removes a connection and everything registered under it. It must be disabled first and have no plan waiting
    /// for a decision and no operation still in flight: removal never interrupts work. Access rules that name it are
    /// removed too, so a later connection reusing the id does not inherit them. Audit records are kept.
    /// </summary>
    public void Remove(string resourceId, string actor) => database.Write(db =>
    {
        var enabled = db.Scalar<long?>("SELECT enabled FROM resources WHERE id=$i", ("$i", resourceId)) ?? throw new ToolException(ErrorCodes.NotFound);
        if (enabled != 0) throw new ToolException(ErrorCodes.PreconditionFailed);
        var open = db.Scalar<long>(
            "SELECT (SELECT COUNT(*) FROM plans WHERE resource_id=$i AND state IN ('awaiting_approval','approved')) + " +
            "(SELECT COUNT(*) FROM operations o JOIN plans p ON p.id=o.plan_id WHERE p.resource_id=$i AND o.state IN ('queued','running','verifying','rolling_back','needs_attention'))", ("$i", resourceId));
        if (open > 0) throw new ToolException(ErrorCodes.PreconditionFailed);

        var p = ("$i", (object?)resourceId);
        db.Exec("DELETE FROM credential_bindings WHERE resource_id=$i", p);
        db.Exec("DELETE FROM endpoints WHERE resource_id=$i", p);
        db.Exec("DELETE FROM services WHERE resource_id=$i", p);
        db.Exec("DELETE FROM workloads WHERE resource_id=$i", p);
        db.Exec("DELETE FROM dependencies WHERE from_id=$i OR to_id=$i", p);
        db.Exec("DELETE FROM compose_revisions WHERE project_id IN (SELECT id FROM compose_projects WHERE resource_id=$i)", p);
        db.Exec("DELETE FROM compose_projects WHERE resource_id=$i", p);
        db.Exec("DELETE FROM backups WHERE resource_id=$i", p);
        db.Exec("DELETE FROM backup_repositories WHERE resource_id=$i", p);
        db.Exec("DELETE FROM update_candidates WHERE resource_id=$i", p);
        db.Exec("DELETE FROM schedules WHERE resource_id=$i", p);
        db.Exec("DELETE FROM findings WHERE resource_id=$i", p);
        db.Exec("DELETE FROM policy_rules WHERE resource_selector=$s", ("$s", "id:" + resourceId));
        db.Exec("DELETE FROM meta WHERE substr(key, 1, length($k)) = $k", ("$k", "log_policy:" + resourceId + ":"));
        db.Exec("DELETE FROM meta WHERE key=$k", ("$k", "resource_fp:" + resourceId));
        db.Exec("DELETE FROM resources WHERE id=$i", p);
        // A pin that no endpoint uses any more is removed with the connection it was made for.
        db.Exec("DELETE FROM trust_profiles WHERE id NOT IN (SELECT trust_profile_id FROM endpoints WHERE trust_profile_id IS NOT NULL)");

        var revision = Bump(db, "inventory_revision");
        Bump(db, "policy_version");
        db.Exec("INSERT INTO inventory_revisions(revision, created_at, actor, summary) VALUES ($r,$t,$a,$s)", ("$r", revision), ("$t", clock.GetUtcNow().Iso()), ("$a", actor), ("$s", "removed " + resourceId));
    });

    private const string ResourceColumns = "id, display_name, kind, description, environment, criticality, enabled, revision, tags_json, capabilities_json";

    private static Resource MapResource(Microsoft.Data.Sqlite.SqliteDataReader r) => new(
        r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetString(5), r.GetInt64(6) != 0, r.GetInt64(7),
        JsonSerializer.Deserialize<List<string>>(r.GetString(8)) ?? [], JsonSerializer.Deserialize<List<string>>(r.GetString(9)) ?? []);

    public Resource? GetResource(string id) =>
        database.Read(db => db.One($"SELECT {ResourceColumns} FROM resources WHERE id=$i", MapResource, ("$i", id)));

    public IReadOnlyList<Resource> ListResources() =>
        database.Read(db => db.Query($"SELECT {ResourceColumns} FROM resources ORDER BY id", MapResource));

    private static Endpoint MapEndpoint(Microsoft.Data.Sqlite.SqliteDataReader r) => new(
        r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), JsonSerializer.Deserialize<List<string>>(r.GetString(4)) ?? [], r.GetInt32(5), r.Str(6), r.GetString(7));

    public IReadOnlyList<Endpoint> GetEndpoints(string resourceId) =>
        database.Read(db => db.Query("SELECT id, resource_id, protocol, hostname, approved_addresses_json, port, trust_profile_id, provider_id FROM endpoints WHERE resource_id=$r ORDER BY id", MapEndpoint, ("$r", resourceId)));

    public TrustProfile? GetTrust(string? id) => id is null ? null :
        database.Read(db => db.One("SELECT id, kind, fingerprints_json, provenance, verified_at FROM trust_profiles WHERE id=$i",
            r => new TrustProfile(r.GetString(0), r.GetString(1), JsonSerializer.Deserialize<List<string>>(r.GetString(2)) ?? [], r.GetString(3), r.Time(4)), ("$i", id)));

    /// <summary>Explicit, audited replacement of trust pins. The only path that changes an existing profile.</summary>
    public void RotateTrust(string id, IReadOnlyList<string> fingerprints, string provenance) => database.Write(db =>
    {
        var n = db.Exec("UPDATE trust_profiles SET fingerprints_json=$f, provenance=$p, verified_at=$t WHERE id=$i",
            ("$f", JsonSerializer.Serialize(fingerprints)), ("$p", provenance), ("$t", clock.GetUtcNow().Iso()), ("$i", id));
        if (n == 0) throw new ToolException(ErrorCodes.NotFound);
        Bump(db, "inventory_revision");
    });

    internal static long Bump(Db db, string key)
    {
        var v = long.Parse(db.Scalar<string>("SELECT value FROM meta WHERE key=$k", ("$k", key))!, System.Globalization.CultureInfo.InvariantCulture) + 1;
        db.Exec("UPDATE meta SET value=$v WHERE key=$k", ("$v", v.ToString(System.Globalization.CultureInfo.InvariantCulture)), ("$k", key));
        return v;
    }

    public string? GetBindingRef(string endpointId, string purpose) =>
        database.Read(db => db.Scalar<string>("SELECT credential_ref FROM credential_bindings WHERE endpoint_id=$e AND purpose=$p", ("$e", endpointId), ("$p", purpose)));

    public IReadOnlyList<RegisteredService> GetServices(string resourceId) =>
        database.Read(db => db.Query("SELECT id, resource_id, name, unit FROM services WHERE resource_id=$r ORDER BY id",
            r => new RegisteredService(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3)), ("$r", resourceId)));

    public RegisteredService? GetService(string resourceId, string serviceId) =>
        GetServices(resourceId).FirstOrDefault(s => s.Id == serviceId);

    public IReadOnlyList<Dependency> GetDependencies(string resourceId) =>
        database.Read(db => db.Query("SELECT from_id, to_id, type FROM dependencies WHERE from_id=$r OR to_id=$r ORDER BY from_id, to_id, type",
            r => new Dependency(r.GetString(0), r.GetString(1), r.GetString(2)), ("$r", resourceId)));

    /// <summary>Stable broker-issued workload identifier derived from the parent and the provider's immutable id.</summary>
    public static string WorkloadId(string resourceId, string nativeId) =>
        "w_" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(resourceId + "\n" + nativeId)))[..16];

    public Workload RecordWorkload(string resourceId, string kind, string nativeId, string name)
    {
        var id = WorkloadId(resourceId, nativeId);
        var now = clock.GetUtcNow().Iso();
        database.Write(db => db.Exec("""
            INSERT INTO workloads(id, resource_id, kind, native_id, name, first_seen, last_seen) VALUES ($i,$r,$k,$n,$name,$t,$t)
            ON CONFLICT(id) DO UPDATE SET name=$name, last_seen=$t
            """, ("$i", id), ("$r", resourceId), ("$k", kind), ("$n", nativeId), ("$name", name), ("$t", now)));
        return new Workload(id, resourceId, kind, nativeId, name);
    }

    public Workload? GetWorkload(string resourceId, string workloadId) =>
        database.Read(db => db.One("SELECT id, resource_id, kind, native_id, name FROM workloads WHERE id=$i AND resource_id=$r",
            r => new Workload(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4)), ("$i", workloadId), ("$r", resourceId)));

    /// <param name="agentProfile">Omits addresses, hostnames and credential references for sharing as project context.</param>
    public InventoryDocument Export(bool agentProfile)
    {
        var resources = ListResources().Select(r =>
        {
            var endpoints = GetEndpoints(r.Id);
            return new ImportResource(r.Id, r.DisplayName, r.Kind, r.Enabled, r.Criticality, r.Environment, r.Description, r.Tags,
                agentProfile ? null : endpoints.Select(e => new ImportEndpoint(e.Id, e.Protocol, e.Hostname, e.ApprovedAddresses, e.Port, e.ProviderId, e.TrustProfileId)).ToList(),
                agentProfile ? null : endpoints.SelectMany(e => Vocab.CredentialPurposes.Select(p => (e, p, c: GetBindingRef(e.Id, p))).Where(x => x.c is not null)
                    .Select(x => new ImportBinding(x.e.Id, x.p, x.c!))).ToList(),
                GetServices(r.Id).Select(s => new ImportService(s.Id, s.Name, s.Unit)).ToList(),
                r.RequestedCapabilities);
        }).ToList();
        var deps = database.Read(db => db.Query("SELECT from_id, to_id, type FROM dependencies ORDER BY from_id, to_id, type", r => new Dependency(r.GetString(0), r.GetString(1), r.GetString(2))));
        var trust = agentProfile ? null : database.Read(db => db.Query("SELECT id, kind, fingerprints_json, provenance FROM trust_profiles ORDER BY id",
            r => new ImportTrustProfile(r.GetString(0), r.GetString(1), JsonSerializer.Deserialize<List<string>>(r.GetString(2)) ?? [], r.GetString(3))));
        return new InventoryDocument(1, resources, trust, deps);
    }
}

public sealed class InventoryImportException(IReadOnlyList<string> errors) : Exception("inventory import rejected")
{
    public IReadOnlyList<string> Errors { get; } = errors;
}
