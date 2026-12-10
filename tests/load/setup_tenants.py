"""Idempotent multi-tenant provisioning for VoxGuard empirical load benchmarks."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, select, text
from sqlalchemy.engine import URL
from sqlalchemy.orm import Session, sessionmaker

from voxguard.core.config import Settings, get_settings
from voxguard.core.db import (
    load_dotenv_file,
    resolve_database_urls,
    set_tenant_context_sync,
)
from voxguard.core.ids import uuid7
from voxguard.db.models import (
    ApiKey,
    Policy,
    PolicyVersion,
    Tenant,
    TenantMembership,
    User,
)
from voxguard.modules.identity.rbac import Role
from voxguard.modules.identity.security import generate_api_key, hash_password
from voxguard.modules.pipeline.deterministic.rules import (
    DEFAULT_CORE_POLICY_KEY,
    DEFAULT_CORE_POLICY_NAME,
    compute_rules_spec_checksum,
    default_core_rules_spec_dict,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CREDS_PATH = Path(tempfile.gettempdir()) / "voxguard-load-creds.json"


@dataclass(frozen=True, slots=True)
class TenantBenchmarkConfig:
    """Deterministic tenant identifiers for concurrent RLS isolation load benchmarks."""

    slug: str
    name: str
    admin_email: str


BENCHMARK_TENANTS: tuple[TenantBenchmarkConfig, ...] = (
    TenantBenchmarkConfig(
        slug="load-bench-alpha",
        name="Load Benchmark Alpha Corp",
        admin_email="load-alpha-admin@example.invalid",
    ),
    TenantBenchmarkConfig(
        slug="load-bench-beta",
        name="Load Benchmark Beta Corp",
        admin_email="load-beta-admin@example.invalid",
    ),
)


def normalize_host_db_url(url: URL) -> URL:
    """Rewrite internal Compose service hostname 'postgres' to localhost when run on host."""
    if url.host == "postgres":
        return url.set(host="localhost")
    return url


def resolve_bench_db_urls() -> tuple[URL, URL]:
    """Resolve host-reachable migration (admin) and app DB URLs from env/.env."""
    mig_url, app_url = resolve_database_urls(
        env=os.environ,
        dotenv=load_dotenv_file(REPO_ROOT / ".env"),
    )
    return normalize_host_db_url(mig_url), normalize_host_db_url(app_url)


def _ensure_tenant_and_keys(
    session: Session,
    *,
    cfg: TenantBenchmarkConfig,
    settings: Settings,
    key_tag: str,
) -> dict[str, Any]:
    tenant = session.scalar(select(Tenant).where(Tenant.slug == cfg.slug))
    if tenant is None:
        tenant = Tenant(
            id=uuid7(),
            slug=cfg.slug,
            name=cfg.name,
            status="ACTIVE",
            api_key_hash=hashlib.sha256(f"bootstrap-{cfg.slug}".encode()).hexdigest(),
        )
        session.add(tenant)
        session.flush()

    set_tenant_context_sync(session, tenant.id)

    user = session.scalar(select(User).where(User.email == cfg.admin_email.lower()))
    if user is None:
        ephemeral_pw = f"VgLoad!{secrets.token_urlsafe(24)}"
        user = User(
            id=uuid7(),
            email=cfg.admin_email.lower(),
            full_name=f"{cfg.name} Admin",
            password_hash=hash_password(ephemeral_pw, settings),
            status="ACTIVE",
            token_version=1,
        )
        session.add(user)
        session.flush()

    membership = session.scalar(
        select(TenantMembership).where(
            TenantMembership.tenant_id == tenant.id,
            TenantMembership.user_id == user.id,
        )
    )
    if membership is None:
        membership = TenantMembership(
            id=uuid7(),
            tenant_id=tenant.id,
            user_id=user.id,
            role=Role.TENANT_ADMIN.value,
            status="ACTIVE",
        )
        session.add(membership)
        session.flush()

    # Ensure published default policy version exists under this tenant
    pv = session.scalar(
        select(PolicyVersion)
        .where(PolicyVersion.tenant_id == tenant.id, PolicyVersion.status == "PUBLISHED")
        .order_by(PolicyVersion.created_at.desc())
        .limit(1)
    )
    if pv is None:
        rules_spec = default_core_rules_spec_dict()
        policy = session.scalar(
            select(Policy).where(
                Policy.tenant_id == tenant.id,
                Policy.policy_key == DEFAULT_CORE_POLICY_KEY,
            )
        )
        if policy is None:
            policy = Policy(
                id=uuid7(),
                tenant_id=tenant.id,
                policy_key=DEFAULT_CORE_POLICY_KEY,
                name=DEFAULT_CORE_POLICY_NAME,
                description="Built-in VoxGuard deterministic safety policy v1.",
            )
            session.add(policy)
            session.flush()
        pv = PolicyVersion(
            id=uuid7(),
            tenant_id=tenant.id,
            policy_id=policy.id,
            version_number=1,
            status="PUBLISHED",
            llm_mode="RISK_STRATIFIED",
            verification_mode="ON_CANDIDATE",
            rules_spec=rules_spec,
            spec_checksum=compute_rules_spec_checksum(rules_spec),
            published_at=datetime.now(UTC),
            created_by="load-setup",
        )
        session.add(pv)
        session.flush()
        policy.active_version_id = pv.id

    # Revoke prior ephemeral load keys for this tenant to keep key table clean
    old_keys = session.scalars(
        select(ApiKey).where(
            ApiKey.tenant_id == tenant.id,
            ApiKey.name.like("load-bench-%"),
            ApiKey.status == "ACTIVE",
        )
    ).all()
    now = datetime.now(UTC)
    for ok in old_keys:
        ok.status = "REVOKED"
        ok.revoked_at = now

    ingest_plain, ingest_prefix, ingest_hash = generate_api_key(settings)
    reader_plain, reader_prefix, reader_hash = generate_api_key(settings)

    session.add(
        ApiKey(
            id=uuid7(),
            tenant_id=tenant.id,
            name=f"load-bench-ingest-{key_tag}",
            key_prefix=ingest_prefix,
            key_hash=ingest_hash,
            role=Role.INGEST_SERVICE.value,
            status="ACTIVE",
            created_by_user_id=user.id,
        )
    )
    session.add(
        ApiKey(
            id=uuid7(),
            tenant_id=tenant.id,
            name=f"load-bench-read-{key_tag}",
            key_prefix=reader_prefix,
            key_hash=reader_hash,
            role=Role.READ_ONLY_OPERATOR.value,
            status="ACTIVE",
            created_by_user_id=user.id,
        )
    )

    return {
        "tenant_id": str(tenant.id),
        "slug": tenant.slug,
        "policy_version_id": str(pv.id),
        "ingest_api_key": ingest_plain,
        "read_api_key": reader_plain,
    }


def provision_benchmark_tenants(creds_out: Path = DEFAULT_CREDS_PATH) -> dict[str, Any]:
    """Provision two isolated tenants and API keys, storing runtime creds outside git."""
    from sqlalchemy import create_engine

    settings = get_settings()
    mig_url, _ = resolve_bench_db_urls()
    engine: Engine = create_engine(mig_url, pool_pre_ping=True, future=True)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    key_tag = secrets.token_hex(4)

    tenants_out: list[dict[str, Any]] = []
    try:
        with factory() as session, session.begin():
            # Ensure alembic schema exists
            ver = session.execute(text("SELECT version_num FROM alembic_version")).scalar()
            if not ver:
                raise RuntimeError("Database migrations have not been applied.")
            for cfg in BENCHMARK_TENANTS:
                tenants_out.append(
                    _ensure_tenant_and_keys(
                        session,
                        cfg=cfg,
                        settings=settings,
                        key_tag=key_tag,
                    )
                )
    finally:
        engine.dispose()

    payload = {
        "created_at": datetime.now(UTC).isoformat(),
        "tenants": tenants_out,
    }
    creds_out.parent.mkdir(parents=True, exist_ok=True)
    creds_out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return {
        "creds_path": str(creds_out),
        "tenants": [
            {
                "slug": t["slug"],
                "tenant_id": t["tenant_id"],
                "policy_version_id": t["policy_version_id"],
            }
            for t in tenants_out
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Provision isolated synthetic tenants and API keys for VoxGuard load tests.",
    )
    parser.add_argument(
        "--creds-out",
        default=str(DEFAULT_CREDS_PATH),
        help="Path outside git repo where ephemeral benchmark API keys are written.",
    )
    args = parser.parse_args(argv)
    summary = provision_benchmark_tenants(Path(args.creds_out))
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
