"""Row security, sign-in lookups, append-only history and role grants.

Revision ID: 0002
Revises: 0001
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

OWNER, APP, WORKER = "agentsec_owner", "agentsec_app", "agentsec_worker"
CURRENT_ORGANIZATION = "NULLIF(current_setting('app.current_organization', true), '')::uuid"
CURRENT_USER_ID = "NULLIF(current_setting('app.current_user', true), '')::uuid"

TENANT_TABLES = (
    "projects",
    "project_members",
    "encrypted_secrets",
    "application_assets",
    "integrations",
    "target_configurations",
    "assessment_scopes",
    "threat_models",
    "threats",
    "assessments",
    "assessment_jobs",
    "test_executions",
    "findings",
    "finding_evidence",
    "finding_comments",
    "remediation_actions",
    "retests",
    "reports",
    "api_keys",
    "audit_events",
    "usage_records",
)
APPEND_ONLY = ("finding_evidence", "remediation_actions", "audit_events", "assessment_scopes")
CATALOG = ("test_suites", "security_tests")

WORKER_WRITES = (
    "assessments",
    "assessment_jobs",
    "test_executions",
    "findings",
    "retests",
    "reports",
)
WORKER_INSERTS = ("finding_evidence", "remediation_actions", "audit_events", "usage_records")
WORKER_READS = (
    "projects",
    "encrypted_secrets",
    "application_assets",
    "target_configurations",
    "assessment_scopes",
    "threat_models",
    "threats",
    "finding_comments",
    "organizations",
    # The organizations policy looks up memberships; row security still limits this to one organization.
    "organization_members",
)


def _enable(table: str) -> None:
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")


def _tenant_policies() -> None:
    for table in TENANT_TABLES:
        _enable(table)
        op.execute(
            f"CREATE POLICY tenant_isolation ON {table} "
            f"USING (organization_id = {CURRENT_ORGANIZATION}) "
            f"WITH CHECK (organization_id = {CURRENT_ORGANIZATION})"
        )


def _identity_policies() -> None:
    _enable("organizations")
    op.execute(
        "CREATE POLICY member_access ON organizations USING ("
        f"id = {CURRENT_ORGANIZATION} OR id IN (SELECT organization_id FROM organization_members "
        f"WHERE user_id = {CURRENT_USER_ID})) WITH CHECK (id = {CURRENT_ORGANIZATION})"
    )
    _enable("organization_members")
    op.execute(
        "CREATE POLICY member_access ON organization_members USING ("
        f"organization_id = {CURRENT_ORGANIZATION} OR user_id = {CURRENT_USER_ID}) "
        f"WITH CHECK (organization_id = {CURRENT_ORGANIZATION})"
    )
    _enable("users")
    op.execute(
        "CREATE POLICY visible_users ON users FOR SELECT USING ("
        f"id = {CURRENT_USER_ID} OR EXISTS (SELECT 1 FROM organization_members m "
        f"WHERE m.user_id = users.id AND m.organization_id = {CURRENT_ORGANIZATION}))"
    )
    # Registration creates the row before anyone is signed in; the API hashes the password first.
    op.execute("CREATE POLICY register ON users FOR INSERT WITH CHECK (true)")
    op.execute(f"CREATE POLICY own_row ON users FOR UPDATE USING (id = {CURRENT_USER_ID})")
    _enable("user_sessions")
    op.execute(
        f"CREATE POLICY own_sessions ON user_sessions USING (user_id = {CURRENT_USER_ID}) "
        f"WITH CHECK (user_id = {CURRENT_USER_ID})"
    )


def _lookup_functions() -> None:
    # Sign-in and API keys need one row before the caller is known. These functions return exactly that row.
    op.execute(
        """
        CREATE FUNCTION auth_find_user(lookup_email text)
        RETURNS TABLE (id uuid, password_hash text, failed_logins integer, locked_until timestamptz)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
          SELECT u.id, u.password_hash, u.failed_logins, u.locked_until FROM users u
          WHERE u.email = lower(lookup_email)
        $$
        """
    )
    op.execute(
        """
        CREATE FUNCTION auth_record_failed_login(target uuid, max_failures integer, lock_minutes integer)
        RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
          UPDATE users SET failed_logins = failed_logins + 1,
                 locked_until = CASE WHEN failed_logins + 1 >= max_failures
                                     THEN now() + make_interval(mins => lock_minutes) ELSE locked_until END
          WHERE id = target
        $$
        """
    )
    op.execute(
        """
        CREATE FUNCTION api_key_by_lookup(key_lookup text)
        RETURNS TABLE (id uuid, organization_id uuid, secret_hash text, role text,
                       expires_at timestamptz, revoked_at timestamptz)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
          SELECT k.id, k.organization_id, k.secret_hash, k.role, k.expires_at, k.revoked_at
          FROM api_keys k WHERE k.lookup = key_lookup
        $$
        """
    )
    op.execute(
        """
        CREATE FUNCTION stale_assessments(stale_seconds integer)
        RETURNS TABLE (id uuid, organization_id uuid)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
          SELECT a.id, a.organization_id FROM assessments a
          WHERE a.status IN ('queued', 'running')
            AND coalesce(a.heartbeat_at, a.queued_at) < now() - make_interval(secs => stale_seconds)
        $$
        """
    )
    op.execute("CREATE FUNCTION queue_depth() RETURNS bigint LANGUAGE sql STABLE SECURITY DEFINER "
               "SET search_path = public AS $$ SELECT count(*) FROM assessments WHERE status = 'queued' $$")
    for function in ("auth_find_user(text)", "auth_record_failed_login(uuid, integer, integer)", "api_key_by_lookup(text)"):
        op.execute(f"REVOKE ALL ON FUNCTION {function} FROM PUBLIC")
        op.execute(f"GRANT EXECUTE ON FUNCTION {function} TO {APP}")
    for function in ("stale_assessments(integer)", "queue_depth()"):
        op.execute(f"REVOKE ALL ON FUNCTION {function} FROM PUBLIC")
        op.execute(f"GRANT EXECUTE ON FUNCTION {function} TO {APP}, {WORKER}")


def _history_triggers() -> None:
    op.execute(
        """
        CREATE FUNCTION refuse_change() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
          RAISE EXCEPTION '% rows are append-only', TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege';
        END
        $$
        """
    )
    for table in APPEND_ONLY:
        op.execute(f"CREATE TRIGGER {table}_append_only BEFORE UPDATE OR DELETE ON {table} "
                   "FOR EACH ROW EXECUTE FUNCTION refuse_change()")
    op.execute(
        """
        CREATE FUNCTION freeze_finished_assessment() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
          IF OLD.status IN ('completed', 'failed', 'cancelled') THEN
            RAISE EXCEPTION 'a finished assessment is history and cannot change' USING ERRCODE = 'insufficient_privilege';
          END IF;
          RETURN NEW;
        END
        $$
        """
    )
    op.execute("CREATE TRIGGER assessments_frozen BEFORE UPDATE OR DELETE ON assessments "
               "FOR EACH ROW EXECUTE FUNCTION freeze_finished_assessment()")


def _grants() -> None:
    op.execute(f"GRANT USAGE ON SCHEMA public TO {APP}, {WORKER}")
    writable = [table for table in TENANT_TABLES if table not in APPEND_ONLY]
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {', '.join(writable)} TO {APP}")
    op.execute(f"GRANT SELECT, INSERT ON {', '.join(APPEND_ONLY)} TO {APP}")
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON organizations, users, organization_members, user_sessions TO {APP}")
    op.execute(f"GRANT DELETE ON organization_members, user_sessions TO {APP}")
    op.execute(f"GRANT SELECT ON {', '.join(CATALOG)}, worker_heartbeats TO {APP}")
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON {', '.join(WORKER_WRITES)} TO {WORKER}")
    op.execute(f"GRANT SELECT, INSERT ON {', '.join(WORKER_INSERTS)} TO {WORKER}")
    op.execute(f"GRANT SELECT ON {', '.join(WORKER_READS + CATALOG)} TO {WORKER}")
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON worker_heartbeats TO {WORKER}")


# The lookup functions run as the schema owner (SECURITY DEFINER). Row security is forced on the
# owner too, so each table they read gets a policy for the owner alone. Runtime logins never match it.
DEFINER_TABLES = ("users", "api_keys", "assessments")


def _definer_policies() -> None:
    for table in DEFINER_TABLES:
        op.execute(f"CREATE POLICY definer_access ON {table} TO CURRENT_USER USING (true) WITH CHECK (true)")


def upgrade() -> None:
    _tenant_policies()
    _identity_policies()
    _definer_policies()
    _lookup_functions()
    _history_triggers()
    _grants()


def downgrade() -> None:
    op.execute(f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {APP}, {WORKER}")
    for table in DEFINER_TABLES:
        op.execute(f"DROP POLICY definer_access ON {table}")
    op.execute("DROP TRIGGER assessments_frozen ON assessments")
    op.execute("DROP FUNCTION freeze_finished_assessment()")
    for table in APPEND_ONLY:
        op.execute(f"DROP TRIGGER {table}_append_only ON {table}")
    op.execute("DROP FUNCTION refuse_change()")
    for function in (
        "auth_find_user(text)",
        "auth_record_failed_login(uuid, integer, integer)",
        "api_key_by_lookup(text)",
        "stale_assessments(integer)",
        "queue_depth()",
    ):
        op.execute(f"DROP FUNCTION {function}")
    op.execute("DROP POLICY own_sessions ON user_sessions")
    for policy, table in (("visible_users", "users"), ("register", "users"), ("own_row", "users")):
        op.execute(f"DROP POLICY {policy} ON {table}")
    op.execute("DROP POLICY member_access ON organization_members")
    op.execute("DROP POLICY member_access ON organizations")
    for table in ("user_sessions", "users", "organization_members", "organizations", *TENANT_TABLES):
        op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")
    for table in TENANT_TABLES:
        op.execute(f"DROP POLICY tenant_isolation ON {table}")
