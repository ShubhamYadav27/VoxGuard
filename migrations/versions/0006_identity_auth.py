"""Phase 2 identity, tenant memberships, refresh tokens, API keys, and RLS policies.

Revision ID: 0006_identity_auth
Revises: 0005_review_insert_invariant
Create Date: 2026-12-03
"""

import re
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from voxguard.core.config import get_settings

revision: str = "0006_identity_auth"
down_revision: str | Sequence[str] | None = "0005_review_insert_invariant"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

IDENTITY_TENANT_TABLES: tuple[str, ...] = (
    "tenant_memberships",
    "refresh_tokens",
    "api_keys",
)
IDENTITY_ALL_TABLES: tuple[str, ...] = ("users",) + IDENTITY_TENANT_TABLES


def _validated_role_name() -> str:
    role = get_settings().voxguard_app_db_user
    if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", role):
        raise ValueError(f"Invalid VOXGUARD_APP_DB_USER identifier: {role!r}")
    return role


def upgrade() -> None:
    app_role = _validated_role_name()

    op.create_table(
        "users",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("email", sa.String(length=320), nullable=False),
        sa.Column("full_name", sa.String(length=255), nullable=False),
        sa.Column("password_hash", sa.Text(), nullable=False),
        sa.Column(
            "status",
            sa.String(length=24),
            server_default=sa.text("'ACTIVE'"),
            nullable=False,
        ),
        sa.Column(
            "token_version",
            sa.Integer(),
            server_default=sa.text("1"),
            nullable=False,
        ),
        sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("email = lower(email)", name="users_email_lowercase"),
        sa.CheckConstraint("status IN ('ACTIVE', 'DISABLED', 'LOCKED')", name="users_status"),
        sa.CheckConstraint("token_version >= 1", name="users_token_version_positive"),
        sa.PrimaryKeyConstraint("id", name="pk_users"),
        sa.UniqueConstraint("email", name="uq_users_email"),
    )

    op.create_table(
        "tenant_memberships",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("role", sa.String(length=32), nullable=False),
        sa.Column(
            "status",
            sa.String(length=24),
            server_default=sa.text("'ACTIVE'"),
            nullable=False,
        ),
        sa.Column("invited_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "role IN ('TENANT_ADMIN', 'AUDITOR', 'REVIEWER', 'READ_ONLY_OPERATOR')",
            name="tenant_memberships_role",
        ),
        sa.CheckConstraint(
            "status IN ('ACTIVE', 'SUSPENDED', 'REVOKED')",
            name="tenant_memberships_status",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_tenant_memberships_tenant_id_tenants",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name="fk_tenant_memberships_user_id_users",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["invited_by_user_id"],
            ["users.id"],
            name="fk_tenant_memberships_invited_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_tenant_memberships"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_tenant_memberships_tenant_id_id"),
        sa.UniqueConstraint("tenant_id", "user_id", name="uq_tenant_memberships_tenant_user"),
    )
    op.create_index("idx_memberships_user", "tenant_memberships", ["user_id", "status"])
    op.create_index(
        "idx_memberships_tenant_role", "tenant_memberships", ["tenant_id", "role", "status"]
    )

    op.create_table(
        "refresh_tokens",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("family_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("token_hash", postgresql.CHAR(length=64), nullable=False),
        sa.Column("issued_ip", sa.String(length=64), nullable=True),
        sa.Column("user_agent", sa.String(length=255), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revocation_reason", sa.String(length=64), nullable=True),
        sa.Column("replaced_by_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "expires_at > created_at",
            name="refresh_tokens_expires_after_created",
        ),
        sa.CheckConstraint(
            "replaced_by_id IS NULL OR revoked_at IS NOT NULL",
            name="refresh_tokens_replaced_must_be_revoked",
        ),
        sa.CheckConstraint(
            "revocation_reason IS NULL OR revocation_reason IN ("
            "'LOGOUT', 'ROTATED', 'REPLAY_DETECTED', 'ADMIN_REVOKED', "
            "'MEMBERSHIP_SUSPENDED', 'PASSWORD_CHANGED', 'EXPIRED')",
            name="refresh_tokens_revocation_reason",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "user_id"],
            ["tenant_memberships.tenant_id", "tenant_memberships.user_id"],
            name="fk_refresh_tokens_tenant_membership",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "replaced_by_id"],
            ["refresh_tokens.tenant_id", "refresh_tokens.id"],
            name="fk_refresh_tokens_replaced_by",
            deferrable=True,
            initially="DEFERRED",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_refresh_tokens"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_refresh_tokens_tenant_id_id"),
        sa.UniqueConstraint("token_hash", name="uq_refresh_tokens_token_hash"),
    )
    op.create_index("idx_refresh_tokens_family", "refresh_tokens", ["tenant_id", "family_id"])
    op.create_index(
        "idx_refresh_tokens_user",
        "refresh_tokens",
        ["tenant_id", "user_id", sa.text("created_at DESC")],
    )

    op.create_table(
        "api_keys",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("key_prefix", sa.String(length=32), nullable=False),
        sa.Column("key_hash", postgresql.CHAR(length=64), nullable=False),
        sa.Column(
            "role",
            sa.String(length=32),
            server_default=sa.text("'INGEST_SERVICE'"),
            nullable=False,
        ),
        sa.Column(
            "status",
            sa.String(length=24),
            server_default=sa.text("'ACTIVE'"),
            nullable=False,
        ),
        sa.Column("created_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "role IN ('INGEST_SERVICE', 'READ_ONLY_OPERATOR')",
            name="api_keys_role",
        ),
        sa.CheckConstraint("status IN ('ACTIVE', 'REVOKED')", name="api_keys_status"),
        sa.CheckConstraint(
            "(status = 'REVOKED' AND revoked_at IS NOT NULL) OR "
            "(status = 'ACTIVE' AND revoked_at IS NULL)",
            name="api_keys_revoked_state",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_api_keys_tenant_id_tenants",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "created_by_user_id"],
            ["tenant_memberships.tenant_id", "tenant_memberships.user_id"],
            name="fk_api_keys_creator_membership",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_api_keys"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_api_keys_tenant_id_id"),
        sa.UniqueConstraint("key_prefix", name="uq_api_keys_key_prefix"),
    )
    op.create_index("idx_api_keys_tenant_status", "api_keys", ["tenant_id", "status"])

    # Enable and FORCE RLS on all new tenant-scoped identity tables
    for table in IDENTITY_TENANT_TABLES:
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

    # Least-privilege grants for voxguard_app (zero DELETE)
    for table in IDENTITY_ALL_TABLES:
        op.execute(f"REVOKE ALL ON TABLE {table} FROM {app_role};")
        op.execute(f"GRANT SELECT, INSERT, UPDATE ON TABLE {table} TO {app_role};")

    # Immutability guards preventing cross-tenant reassignment or revocation rollback
    op.execute(
        """
        CREATE OR REPLACE FUNCTION voxguard_guard_membership_immutable_keys()
        RETURNS TRIGGER AS $$
        BEGIN
            IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
               OR NEW.user_id IS DISTINCT FROM OLD.user_id THEN
                RAISE EXCEPTION 'tenant_memberships tenant_id and user_id are immutable';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_tenant_memberships_immutable_keys
        BEFORE UPDATE ON tenant_memberships
        FOR EACH ROW
        EXECUTE FUNCTION voxguard_guard_membership_immutable_keys();
        """
    )

    op.execute(
        """
        CREATE OR REPLACE FUNCTION voxguard_guard_refresh_token_mutations()
        RETURNS TRIGGER AS $$
        BEGIN
            IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
               OR NEW.user_id IS DISTINCT FROM OLD.user_id
               OR NEW.family_id IS DISTINCT FROM OLD.family_id
               OR NEW.token_hash IS DISTINCT FROM OLD.token_hash
               OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
                RAISE EXCEPTION 'refresh_tokens identity and hash fields are immutable';
            END IF;
            IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS NULL THEN
                RAISE EXCEPTION 'Revoked refresh_token % cannot be un-revoked', OLD.id;
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_refresh_tokens_mutations
        BEFORE UPDATE ON refresh_tokens
        FOR EACH ROW
        EXECUTE FUNCTION voxguard_guard_refresh_token_mutations();
        """
    )

    op.execute(
        """
        CREATE OR REPLACE FUNCTION voxguard_guard_api_key_mutations()
        RETURNS TRIGGER AS $$
        BEGIN
            IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
               OR NEW.key_prefix IS DISTINCT FROM OLD.key_prefix
               OR NEW.key_hash IS DISTINCT FROM OLD.key_hash
               OR NEW.role IS DISTINCT FROM OLD.role
               OR NEW.created_by_user_id IS DISTINCT FROM OLD.created_by_user_id
               OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
                RAISE EXCEPTION 'api_keys identity and key fields are immutable';
            END IF;
            IF OLD.status = 'REVOKED' AND NEW.status != 'REVOKED' THEN
                RAISE EXCEPTION 'Revoked api_key % cannot be reactivated', OLD.id;
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_api_keys_mutations
        BEFORE UPDATE ON api_keys
        FOR EACH ROW
        EXECUTE FUNCTION voxguard_guard_api_key_mutations();
        """
    )

    # Narrow pre-auth SECURITY DEFINER lookup functions (strict search_path, scoped execute)
    op.execute(
        """
        CREATE OR REPLACE FUNCTION voxguard_resolve_user_memberships(p_user_id UUID)
        RETURNS TABLE (
            membership_id UUID,
            tenant_id UUID,
            tenant_slug VARCHAR,
            tenant_name VARCHAR,
            tenant_status VARCHAR,
            role VARCHAR,
            membership_status VARCHAR
        )
        LANGUAGE sql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $$
            SELECT
                tm.id AS membership_id,
                tm.tenant_id,
                t.slug AS tenant_slug,
                t.name AS tenant_name,
                t.status AS tenant_status,
                tm.role,
                tm.status AS membership_status
            FROM public.tenant_memberships tm
            JOIN public.tenants t ON t.id = tm.tenant_id
            WHERE tm.user_id = p_user_id;
        $$;
        """
    )
    op.execute("REVOKE ALL ON FUNCTION voxguard_resolve_user_memberships(UUID) FROM PUBLIC;")
    op.execute(
        f"GRANT EXECUTE ON FUNCTION voxguard_resolve_user_memberships(UUID) TO {app_role};"
    )

    op.execute(
        """
        CREATE OR REPLACE FUNCTION voxguard_resolve_refresh_token(p_token_hash CHAR(64))
        RETURNS TABLE (
            token_id UUID,
            tenant_id UUID,
            user_id UUID,
            family_id UUID,
            expires_at TIMESTAMPTZ,
            revoked_at TIMESTAMPTZ,
            replaced_by_id UUID,
            membership_role VARCHAR,
            membership_status VARCHAR,
            user_status VARCHAR,
            user_token_version INT,
            tenant_status VARCHAR
        )
        LANGUAGE sql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $$
            SELECT
                rt.id AS token_id,
                rt.tenant_id,
                rt.user_id,
                rt.family_id,
                rt.expires_at,
                rt.revoked_at,
                rt.replaced_by_id,
                tm.role AS membership_role,
                tm.status AS membership_status,
                u.status AS user_status,
                u.token_version AS user_token_version,
                t.status AS tenant_status
            FROM public.refresh_tokens rt
            JOIN public.tenant_memberships tm
              ON tm.tenant_id = rt.tenant_id AND tm.user_id = rt.user_id
            JOIN public.users u ON u.id = rt.user_id
            JOIN public.tenants t ON t.id = rt.tenant_id
            WHERE rt.token_hash = p_token_hash;
        $$;
        """
    )
    op.execute("REVOKE ALL ON FUNCTION voxguard_resolve_refresh_token(CHAR(64)) FROM PUBLIC;")
    op.execute(
        f"GRANT EXECUTE ON FUNCTION voxguard_resolve_refresh_token(CHAR(64)) TO {app_role};"
    )

    op.execute(
        """
        CREATE OR REPLACE FUNCTION voxguard_resolve_api_key(p_key_prefix VARCHAR(32))
        RETURNS TABLE (
            api_key_id UUID,
            tenant_id UUID,
            tenant_slug VARCHAR,
            key_hash CHAR(64),
            role VARCHAR,
            status VARCHAR,
            expires_at TIMESTAMPTZ,
            tenant_status VARCHAR
        )
        LANGUAGE sql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $$
            SELECT
                ak.id AS api_key_id,
                ak.tenant_id,
                t.slug AS tenant_slug,
                ak.key_hash,
                ak.role,
                ak.status,
                ak.expires_at,
                t.status AS tenant_status
            FROM public.api_keys ak
            JOIN public.tenants t ON t.id = ak.tenant_id
            WHERE ak.key_prefix = p_key_prefix;
        $$;
        """
    )
    op.execute("REVOKE ALL ON FUNCTION voxguard_resolve_api_key(VARCHAR(32)) FROM PUBLIC;")
    op.execute(f"GRANT EXECUTE ON FUNCTION voxguard_resolve_api_key(VARCHAR(32)) TO {app_role};")


def downgrade() -> None:
    app_role = _validated_role_name()

    op.execute("DROP FUNCTION IF EXISTS voxguard_resolve_api_key(VARCHAR(32));")
    op.execute("DROP FUNCTION IF EXISTS voxguard_resolve_refresh_token(CHAR(64));")
    op.execute("DROP FUNCTION IF EXISTS voxguard_resolve_user_memberships(UUID);")

    op.execute("DROP TRIGGER IF EXISTS trg_api_keys_mutations ON api_keys;")
    op.execute("DROP FUNCTION IF EXISTS voxguard_guard_api_key_mutations();")
    op.execute("DROP TRIGGER IF EXISTS trg_refresh_tokens_mutations ON refresh_tokens;")
    op.execute("DROP FUNCTION IF EXISTS voxguard_guard_refresh_token_mutations();")
    op.execute(
        "DROP TRIGGER IF EXISTS trg_tenant_memberships_immutable_keys ON tenant_memberships;"
    )
    op.execute("DROP FUNCTION IF EXISTS voxguard_guard_membership_immutable_keys();")

    for table in reversed(IDENTITY_ALL_TABLES):
        op.execute(f"REVOKE ALL ON TABLE {table} FROM {app_role};")

    for table in reversed(IDENTITY_TENANT_TABLES):
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation_policy ON {table};")
        op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY;")
        op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY;")

    op.drop_index("idx_api_keys_tenant_status", table_name="api_keys")
    op.drop_table("api_keys")

    op.drop_index("idx_refresh_tokens_user", table_name="refresh_tokens")
    op.drop_index("idx_refresh_tokens_family", table_name="refresh_tokens")
    op.drop_table("refresh_tokens")

    op.drop_index("idx_memberships_tenant_role", table_name="tenant_memberships")
    op.drop_index("idx_memberships_user", table_name="tenant_memberships")
    op.drop_table("tenant_memberships")

    op.drop_table("users")
