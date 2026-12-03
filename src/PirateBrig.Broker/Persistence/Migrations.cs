namespace PirateBrig.Broker.Persistence;

/// <summary>Versioned, transactional schema migrations. Never edit a shipped migration; append a new one.</summary>
public static class Migrations
{
    public static int LatestVersion => All.Length;

    private static readonly string[] All =
    [
        // 1: foundation (inventory, principals, policy, credentials metadata, audit, context)
        """
        CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
        INSERT INTO meta(key, value) VALUES ('inventory_revision','0'),('policy_version','0'),('credential_generation','0');

        CREATE TABLE principals(
            id TEXT PRIMARY KEY, binding_kind TEXT NOT NULL, binding_value TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('active','disabled')),
            revocation_generation INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL,
            UNIQUE(binding_kind, binding_value)) WITHOUT ROWID;

        CREATE TABLE policy_rules(
            id TEXT PRIMARY KEY, principal_id TEXT NOT NULL REFERENCES principals(id),
            effect TEXT NOT NULL CHECK(effect IN ('allow','deny')), action TEXT NOT NULL,
            resource_selector TEXT NOT NULL, child_selector TEXT NOT NULL,
            enabled INTEGER NOT NULL, created_at TEXT NOT NULL) WITHOUT ROWID;

        CREATE TABLE trust_profiles(
            id TEXT PRIMARY KEY, kind TEXT NOT NULL, fingerprints_json TEXT NOT NULL,
            provenance TEXT NOT NULL, verified_at TEXT NOT NULL) WITHOUT ROWID;

        CREATE TABLE resources(
            id TEXT PRIMARY KEY, display_name TEXT NOT NULL, kind TEXT NOT NULL, description TEXT NOT NULL,
            environment TEXT NOT NULL, criticality TEXT NOT NULL, enabled INTEGER NOT NULL, revision INTEGER NOT NULL,
            tags_json TEXT NOT NULL, capabilities_json TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL) WITHOUT ROWID;

        CREATE TABLE endpoints(
            id TEXT PRIMARY KEY, resource_id TEXT NOT NULL REFERENCES resources(id), protocol TEXT NOT NULL,
            hostname TEXT NOT NULL, approved_addresses_json TEXT NOT NULL, port INTEGER NOT NULL,
            trust_profile_id TEXT REFERENCES trust_profiles(id), provider_id TEXT NOT NULL) WITHOUT ROWID;
        CREATE INDEX ix_endpoints_resource ON endpoints(resource_id);

        CREATE TABLE credentials(
            ref TEXT PRIMARY KEY, backend TEXT NOT NULL, kind TEXT NOT NULL, username TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('active','revoked')), generation INTEGER NOT NULL,
            created_at TEXT NOT NULL, rotated_at TEXT, expires_at TEXT) WITHOUT ROWID;

        CREATE TABLE credential_bindings(
            endpoint_id TEXT NOT NULL REFERENCES endpoints(id), purpose TEXT NOT NULL,
            resource_id TEXT NOT NULL REFERENCES resources(id),
            credential_ref TEXT NOT NULL REFERENCES credentials(ref),
            PRIMARY KEY(endpoint_id, purpose)) WITHOUT ROWID;

        CREATE TABLE services(
            id TEXT PRIMARY KEY, resource_id TEXT NOT NULL REFERENCES resources(id),
            name TEXT NOT NULL, unit TEXT NOT NULL, UNIQUE(resource_id, unit)) WITHOUT ROWID;

        CREATE TABLE workloads(
            id TEXT PRIMARY KEY, resource_id TEXT NOT NULL REFERENCES resources(id), kind TEXT NOT NULL,
            native_id TEXT NOT NULL, name TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
            UNIQUE(resource_id, native_id)) WITHOUT ROWID;

        CREATE TABLE dependencies(
            from_id TEXT NOT NULL REFERENCES resources(id), to_id TEXT NOT NULL REFERENCES resources(id),
            type TEXT NOT NULL, PRIMARY KEY(from_id, to_id, type)) WITHOUT ROWID;

        CREATE TABLE inventory_revisions(
            revision INTEGER PRIMARY KEY, created_at TEXT NOT NULL, actor TEXT NOT NULL, summary TEXT NOT NULL);

        CREATE TABLE context_records(
            id TEXT PRIMARY KEY, kind TEXT NOT NULL, title TEXT NOT NULL, revision INTEGER NOT NULL,
            updated_at TEXT NOT NULL, provenance TEXT NOT NULL, summary TEXT NOT NULL, related_json TEXT NOT NULL) WITHOUT ROWID;

        CREATE TABLE audit(
            seq INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, request_id TEXT NOT NULL,
            channel TEXT NOT NULL, principal_id TEXT, tool TEXT NOT NULL, action TEXT,
            resource_id TEXT, child_id TEXT, args_digest TEXT, policy_version INTEGER NOT NULL,
            authorization TEXT NOT NULL CHECK(authorization IN ('allowed','denied')),
            outcome TEXT NOT NULL, error_code TEXT, duration_ms REAL, operation_id TEXT, summary TEXT NOT NULL);
        CREATE INDEX ix_audit_ts ON audit(ts);
        CREATE INDEX ix_audit_resource ON audit(resource_id);

        -- Logical append-only audit: rows cannot be rewritten or removed through normal statements.
        -- This is not tamper-proofing against the broker identity or a host administrator.
        CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
        CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit
            WHEN (SELECT value FROM meta WHERE key = 'audit_purge_before') IS NULL
              OR OLD.ts >= (SELECT value FROM meta WHERE key = 'audit_purge_before')
            BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
        """,

        // 2: controlled maintenance (plans, approvals, idempotency, operations, step journal, locks)
        """
        CREATE TABLE plans(
            id TEXT PRIMARY KEY, revision INTEGER NOT NULL, schema_version INTEGER NOT NULL,
            requester_principal_id TEXT NOT NULL REFERENCES principals(id), action TEXT NOT NULL,
            resource_id TEXT NOT NULL, canonical_json TEXT NOT NULL, digest TEXT NOT NULL,
            risk INTEGER NOT NULL, state TEXT NOT NULL CHECK(state IN ('awaiting_approval','approved','rejected','expired','drifted','consumed')),
            created_at TEXT NOT NULL, expires_at TEXT NOT NULL, start_by TEXT NOT NULL,
            max_duration_seconds INTEGER NOT NULL, insecure_fixture_only INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;

        CREATE TABLE approvals(
            id TEXT PRIMARY KEY, plan_id TEXT NOT NULL REFERENCES plans(id), plan_revision INTEGER NOT NULL,
            plan_digest TEXT NOT NULL, approver_identity TEXT NOT NULL, requester_principal_id TEXT NOT NULL,
            nonce TEXT NOT NULL, issued_at TEXT NOT NULL, expires_at TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('granted','rejected','revoked','consumed','expired')),
            consumed_by_operation_id TEXT, UNIQUE(plan_id, plan_revision)) WITHOUT ROWID;

        CREATE TABLE idempotency(
            principal_id TEXT NOT NULL, tool TEXT NOT NULL, request_key TEXT NOT NULL,
            request_digest TEXT NOT NULL, result_kind TEXT NOT NULL, result_id TEXT NOT NULL,
            created_at TEXT NOT NULL, retain_until TEXT NOT NULL,
            PRIMARY KEY(principal_id, tool, request_key)) WITHOUT ROWID;

        CREATE TABLE operations(
            id TEXT PRIMARY KEY, plan_id TEXT NOT NULL UNIQUE REFERENCES plans(id), plan_revision INTEGER NOT NULL,
            principal_id TEXT NOT NULL, approval_id TEXT NOT NULL UNIQUE REFERENCES approvals(id),
            state TEXT NOT NULL CHECK(state IN ('queued','running','verifying','succeeded','failed','rolling_back','rolled_back','rollback_failed','cancelled','needs_attention')),
            accepted_at TEXT NOT NULL, start_by TEXT NOT NULL, started_at TEXT, deadline_at TEXT, completed_at TEXT,
            updated_at TEXT NOT NULL, current_step INTEGER NOT NULL DEFAULT 0, reconciliation_status TEXT NOT NULL DEFAULT 'none',
            verification_status TEXT NOT NULL DEFAULT 'not_started', rollback_status TEXT NOT NULL DEFAULT 'not_required',
            last_error_code TEXT, version INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;

        CREATE TABLE operation_steps(
            operation_id TEXT NOT NULL REFERENCES operations(id), step_index INTEGER NOT NULL, step_id TEXT NOT NULL,
            action TEXT NOT NULL, target_id TEXT NOT NULL, summary TEXT NOT NULL,
            state TEXT NOT NULL CHECK(state IN ('pending','intent_recorded','dispatched','verifying','succeeded','failed','compensating','compensated','needs_attention','skipped')),
            started_at TEXT, finished_at TEXT, PRIMARY KEY(operation_id, step_index)) WITHOUT ROWID;

        -- Attempts are never erased or rewritten except to fill in what became known about that same attempt.
        CREATE TABLE step_attempts(
            operation_id TEXT NOT NULL, step_index INTEGER NOT NULL, attempt INTEGER NOT NULL,
            intent_at TEXT NOT NULL, dispatched_at TEXT, provider_task_id TEXT, delivered INTEGER,
            observed_result TEXT, verification TEXT, PRIMARY KEY(operation_id, step_index, attempt),
            FOREIGN KEY(operation_id, step_index) REFERENCES operation_steps(operation_id, step_index)) WITHOUT ROWID;
        CREATE TRIGGER step_attempts_no_delete BEFORE DELETE ON step_attempts BEGIN SELECT RAISE(ABORT, 'attempts are never erased'); END;

        CREATE TABLE resource_locks(
            lock_domain TEXT PRIMARY KEY, operation_id TEXT NOT NULL REFERENCES operations(id),
            owner_instance TEXT NOT NULL, acquired_at TEXT NOT NULL) WITHOUT ROWID;

        CREATE TABLE maintenance_windows(
            id TEXT PRIMARY KEY, resource_selector TEXT NOT NULL, timezone TEXT NOT NULL,
            days_json TEXT NOT NULL, start_minute INTEGER NOT NULL, end_minute INTEGER NOT NULL,
            enabled INTEGER NOT NULL) WITHOUT ROWID;
        """,

        // 3: deployment revisions, backup evidence, update records, scheduled observations and findings
        """
        CREATE TABLE compose_projects(
            id TEXT PRIMARY KEY, resource_id TEXT NOT NULL REFERENCES resources(id), name TEXT NOT NULL, stateful INTEGER NOT NULL,
            current_revision_id TEXT, previous_revision_id TEXT, UNIQUE(resource_id, name)) WITHOUT ROWID;

        CREATE TABLE compose_revisions(
            project_id TEXT NOT NULL REFERENCES compose_projects(id), id TEXT NOT NULL, digest TEXT NOT NULL,
            staged_at TEXT NOT NULL, staged_by TEXT NOT NULL, model_json TEXT NOT NULL, issues_json TEXT NOT NULL,
            valid INTEGER NOT NULL, migration TEXT NOT NULL CHECK(migration IN ('none','reversible','irreversible')),
            PRIMARY KEY(project_id, id)) WITHOUT ROWID;

        CREATE TABLE backup_repositories(
            id TEXT PRIMARY KEY, resource_id TEXT NOT NULL REFERENCES resources(id), provider TEXT NOT NULL,
            isolated_restore_target INTEGER NOT NULL, freshness_hours INTEGER NOT NULL) WITHOUT ROWID;

        CREATE TABLE backups(
            id TEXT PRIMARY KEY, resource_id TEXT NOT NULL REFERENCES resources(id), repository_id TEXT NOT NULL REFERENCES backup_repositories(id),
            created_at TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('successful','failed','partial','running','unknown')), size_bytes INTEGER,
            verification_method TEXT NOT NULL CHECK(verification_method IN ('none','metadata','checksum','restore-test')),
            verification_outcome TEXT NOT NULL CHECK(verification_outcome IN ('passed','failed','unknown')),
            verified_at TEXT, scope_summary TEXT NOT NULL, retention_until TEXT, provenance TEXT NOT NULL) WITHOUT ROWID;
        CREATE INDEX ix_backups_resource ON backups(resource_id, created_at);

        CREATE TABLE update_candidates(
            subject_id TEXT PRIMARY KEY, resource_id TEXT NOT NULL REFERENCES resources(id), scope TEXT NOT NULL,
            current_version TEXT NOT NULL, candidate_version TEXT, current_digest TEXT, candidate_digest TEXT,
            status TEXT NOT NULL CHECK(status IN ('available','current','unknown')), evidence_source TEXT NOT NULL, checked_at TEXT NOT NULL) WITHOUT ROWID;

        CREATE TABLE schedules(
            id TEXT PRIMARY KEY, resource_id TEXT NOT NULL REFERENCES resources(id), interval_minutes INTEGER NOT NULL,
            enabled INTEGER NOT NULL, last_run_at TEXT, last_outcome TEXT) WITHOUT ROWID;

        CREATE TABLE findings(
            id INTEGER PRIMARY KEY AUTOINCREMENT, dedup_key TEXT NOT NULL, resource_id TEXT NOT NULL, category TEXT NOT NULL,
            severity TEXT NOT NULL, summary TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
            occurrences INTEGER NOT NULL, state TEXT NOT NULL CHECK(state IN ('open','resolved')), resolved_at TEXT, provenance TEXT NOT NULL);
        CREATE UNIQUE INDEX ux_findings_open ON findings(dedup_key) WHERE state = 'open';
        """,

        // 4: broker settings editable after setup
        """
        CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
        """,

        // 5: bearer tokens for remote AI clients (ADR 028). Only a digest is stored.
        """
        CREATE TABLE client_tokens(
            id TEXT PRIMARY KEY, principal_id TEXT NOT NULL REFERENCES principals(id), sha256 TEXT NOT NULL, label TEXT NOT NULL,
            created_at TEXT NOT NULL, expires_at TEXT, last_used_at TEXT, revoked_at TEXT) WITHOUT ROWID;
        """,

        // 6: connections, grants and approval requests (ADR 029, 030). Configuration and secrets are stored sealed.
        """
        CREATE TABLE connections(
            id TEXT PRIMARY KEY, type TEXT NOT NULL, name TEXT NOT NULL, enabled INTEGER NOT NULL,
            config_blob BLOB NOT NULL, secret_blob BLOB, secret_generation INTEGER NOT NULL, revision INTEGER NOT NULL,
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL) WITHOUT ROWID;
        CREATE TABLE grants(
            id TEXT PRIMARY KEY, principal_id TEXT NOT NULL REFERENCES principals(id), connection_id TEXT NOT NULL REFERENCES connections(id),
            operation TEXT NOT NULL, mode TEXT NOT NULL CHECK(mode IN ('allow','ask','deny')), allow_all INTEGER NOT NULL, raw_shell INTEGER NOT NULL,
            starts_at TEXT NOT NULL, expires_at TEXT, created_at TEXT NOT NULL, note TEXT NOT NULL, revoked_at TEXT) WITHOUT ROWID;
        CREATE INDEX ix_grants_principal ON grants(principal_id, connection_id);
        CREATE TABLE connector_approvals(
            id TEXT PRIMARY KEY, principal_id TEXT NOT NULL REFERENCES principals(id), connection_id TEXT NOT NULL, operation TEXT NOT NULL,
            digest TEXT NOT NULL, summary TEXT NOT NULL, reason TEXT NOT NULL, risk INTEGER NOT NULL,
            state TEXT NOT NULL CHECK(state IN ('pending','approved','denied','expired','used','cancelled')),
            created_at TEXT NOT NULL, expires_at TEXT NOT NULL, decided_at TEXT, decided_by TEXT, decision TEXT, hours INTEGER,
            connection_revision INTEGER NOT NULL, args_blob BLOB NOT NULL, nonce TEXT NOT NULL) WITHOUT ROWID;
        CREATE INDEX ix_connector_approvals_state ON connector_approvals(state, created_at);
        """,

        // 7: chat approval channels (ADR 031). Bot tokens, channel and approver list are stored sealed.
        """
        CREATE TABLE chat_channels(
            kind TEXT PRIMARY KEY CHECK(kind IN ('slack','discord')), enabled INTEGER NOT NULL,
            config_blob BLOB NOT NULL, revision INTEGER NOT NULL, updated_at TEXT NOT NULL) WITHOUT ROWID;
        """,
    ];

    public static void Apply(Database database)
    {
        database.Write(db => db.Exec("CREATE TABLE IF NOT EXISTS schema_version(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)"));
        var current = database.Read(db => db.Scalar<long?>("SELECT MAX(version) FROM schema_version") ?? 0);
        if (current > All.Length)
            throw new InvalidOperationException("Database schema is newer than this broker. Refusing to start; do not downgrade against an incompatible schema.");
        for (var v = (int)current + 1; v <= All.Length; v++)
        {
            var version = v;
            database.Write(db =>
            {
                db.Exec(All[version - 1]);
                db.Exec("INSERT INTO schema_version(version, applied_at) VALUES ($v, $t)", ("$v", version), ("$t", DateTimeOffset.UtcNow.Iso()));
            });
        }
    }
}
