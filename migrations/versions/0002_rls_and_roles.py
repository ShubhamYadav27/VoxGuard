"""Enable PostgreSQL FORCE ROW LEVEL SECURITY and least-privilege non-superuser app role.

Revision ID: 0002_rls_and_roles
Revises: 0001_initial_schema
Create Date: 2026-12-03
"""

import re
from collections.abc import Sequence

from alembic import context, op

from voxguard.core.config import get_settings

revision: str = "0002_rls_and_roles"
down_revision: str | Sequence[str] | None = "0001_initial_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TENANT_SCOPED_TABLES: tuple[str, ...] = (
    "agents",
    "conversations",
    "transcript_revisions",
    "policies",
    "policy_versions",
    "audit_runs",
    "violations",
    "evidence_segments",
    "human_reviews",
    "processing_events",
    "idempotency_records",
)

MUTABLE_APP_TABLES: tuple[str, ...] = (
    "tenants",
    "agents",
    "conversations",
    "transcript_revisions",
    "policies",
    "policy_versions",
    "audit_runs",
    "violations",
    "evidence_segments",
    "human_reviews",
    "idempotency_records",
)


def _validated_role_name() -> str:
    role = get_settings().voxguard_app_db_user
    if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", role):
        raise ValueError(f"Invalid VOXGUARD_APP_DB_USER identifier: {role!r}")
    return role


def _app_password_literal() -> str:
    pwd = get_settings().voxguard_app_db_password
    if not pwd:
        if context.is_offline_mode():
            pwd = "SET_VOXGUARD_APP_DB_PASSWORD_IN_ENV"
        else:
            raise RuntimeError(
                "VOXGUARD_APP_DB_PASSWORD must be set in environment or .env before migrating"
            )
    return pwd.replace("'", "''")


def upgrade() -> None:
    app_role = _validated_role_name()
    app_password_sql = _app_password_literal()

    # Dedicated non-superuser application role with NOBYPASSRLS
    op.execute(
        f"""
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{app_role}') THEN
                CREATE ROLE {app_role}
                    WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS
                    PASSWORD '{app_password_sql}';
            ELSE
                ALTER ROLE {app_role}
                    WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS
                    PASSWORD '{app_password_sql}';
            END IF;
        END
        $$;
        """
    )

    op.execute(f"GRANT USAGE ON SCHEMA public TO {app_role};")

    for table in MUTABLE_APP_TABLES:
        op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {table} TO {app_role};")

    # Append-only invariant for audit trail: app role cannot UPDATE or DELETE processing_events
    op.execute(f"REVOKE ALL ON TABLE processing_events FROM {app_role};")
    op.execute(f"GRANT SELECT, INSERT ON TABLE processing_events TO {app_role};")

    for table in TENANT_SCOPED_TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY;")
        op.execute(
            f"""
            CREATE POLICY tenant_isolation_policy ON {table}
                USING (
                    tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
                )
                WITH CHECK (
                    tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
                );
            """
        )


def downgrade() -> None:
    app_role = _validated_role_name()

    for table in reversed(TENANT_SCOPED_TABLES):
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation_policy ON {table};")
        op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY;")
        op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY;")

    op.execute(
        f"""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{app_role}') THEN
                REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM {app_role};
                REVOKE USAGE ON SCHEMA public FROM {app_role};
            END IF;
        END
        $$;
        """
    )
