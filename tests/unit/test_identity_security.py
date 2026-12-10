"""Unit tests for Argon2id password hashing, JWT validation, RBAC matrix, and scrubbing."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import jwt
import pytest

from voxguard.core.config import Settings
from voxguard.core.errors import VoxGuardError
from voxguard.core.ids import uuid7
from voxguard.core.logging import scrub_sensitive_fields
from voxguard.modules.identity.rbac import (
    ROLE_PERMISSIONS,
    AuthPrincipal,
    Permission,
    PrincipalType,
    Role,
    authorize,
    permissions_for_role,
)
from voxguard.modules.identity.security import (
    decode_access_token,
    generate_api_key,
    hash_password,
    issue_access_token,
    parse_api_key,
    verify_api_key_secret,
    verify_password,
)


def _test_settings(**overrides: object) -> Settings:
    defaults: dict[str, object] = {
        "_env_file": None,
        "ARGON2_TIME_COST": 1,
        "ARGON2_MEMORY_COST": 8192,
        "ARGON2_PARALLELISM": 1,
        "JWT_SIGNING_KEY": "unit-test-signing-key-at-least-32-bytes-long",
        "PASSWORD_PEPPER": "unit-test-password-pepper-secret",
        "API_KEY_PEPPER": "unit-test-api-key-pepper-secret",
        "REFRESH_TOKEN_PEPPER": "unit-test-refresh-pepper-secret",
    }
    defaults.update(overrides)
    return Settings(**defaults)  # type: ignore[arg-type]


def test_argon2id_password_hash_verify_and_pepper_binding() -> None:
    """Passwords use Argon2id bound to env PASSWORD_PEPPER and fail with wrong pepper."""
    s1 = _test_settings()
    s2 = _test_settings(PASSWORD_PEPPER="different-pepper-secret")

    pw_hash = hash_password("Correct-Horse-Battery-1!", s1)
    assert pw_hash.startswith("$argon2id$")

    ok, needs_rehash = verify_password("Correct-Horse-Battery-1!", pw_hash, s1)
    assert ok is True
    assert needs_rehash is False

    bad_pw, _ = verify_password("Wrong-Password-123!", pw_hash, s1)
    assert bad_pw is False

    wrong_pepper, _ = verify_password("Correct-Horse-Battery-1!", pw_hash, s2)
    assert wrong_pepper is False

    corrupt, _ = verify_password("Correct-Horse-Battery-1!", "not-a-valid-phc-hash", s1)
    assert corrupt is False


def test_jwt_validation_rejects_expired_malformed_wrong_iss_aud_and_alg() -> None:
    """JWT validator enforces signature, algorithm pinning, exp, iss, aud, and typ."""
    settings = _test_settings()
    uid = uuid7()
    tid = uuid7()
    now = datetime.now(UTC)

    token, jti, ttl = issue_access_token(
        user_id=uid,
        tenant_id=tid,
        role=Role.AUDITOR,
        token_version=1,
        settings=settings,
        now=now,
    )
    assert ttl == 900
    claims = decode_access_token(token, settings)
    assert claims.sub == uid
    assert claims.tid == tid
    assert claims.role == Role.AUDITOR
    assert claims.jti == jti

    # Expired token
    expired_token, _, _ = issue_access_token(
        user_id=uid,
        tenant_id=tid,
        role=Role.AUDITOR,
        token_version=1,
        settings=settings,
        now=now - timedelta(seconds=905),
    )
    with pytest.raises(VoxGuardError) as exc_exp:
        decode_access_token(expired_token, settings)
    assert exc_exp.value.status_code == 401
    assert exc_exp.value.error_code == "token-expired"

    # Malformed token
    with pytest.raises(VoxGuardError) as exc_mal:
        decode_access_token("not.a.jwt", settings)
    assert exc_mal.value.status_code == 401

    # Unsigned alg=none token
    none_token = jwt.encode(
        {
            "sub": str(uid),
            "tid": str(tid),
            "role": "TENANT_ADMIN",
            "tver": 1,
            "jti": str(uuid7()),
            "iss": settings.jwt_issuer,
            "aud": settings.jwt_audience,
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=10)).timestamp()),
            "typ": "access",
        },
        key="",
        algorithm="none",
    )
    with pytest.raises(VoxGuardError):
        decode_access_token(none_token, settings)

    # Wrong issuer / audience
    wrong_aud = jwt.encode(
        {
            "sub": str(uid),
            "tid": str(tid),
            "role": "TENANT_ADMIN",
            "tver": 1,
            "jti": str(uuid7()),
            "iss": "https://evil.example",
            "aud": "other-service",
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=10)).timestamp()),
            "typ": "access",
        },
        key=settings.jwt_signing_key,
        algorithm="HS256",
    )
    with pytest.raises(VoxGuardError):
        decode_access_token(wrong_aud, settings)


def test_api_key_format_and_constant_time_hmac_verification() -> None:
    """Generated API keys follow vg_live_<prefix>_<secret> and bind to API_KEY_PEPPER."""
    s1 = _test_settings()
    s2 = _test_settings(API_KEY_PEPPER="other-pepper")
    plaintext, prefix, stored_hash = generate_api_key(s1)

    parsed = parse_api_key(plaintext)
    assert parsed is not None
    parsed_prefix, secret = parsed
    assert parsed_prefix == prefix
    assert verify_api_key_secret(secret, stored_hash, s1) is True
    assert verify_api_key_secret("tampered-secret-value-000000", stored_hash, s1) is False
    assert verify_api_key_secret(secret, stored_hash, s2) is False
    assert parse_api_key("invalid_key_format") is None


def test_rbac_permission_matrix_boundaries() -> None:
    """Reviewer, Auditor, ReadOnly, and IngestService must never gain TENANT_ADMIN privileges."""
    assert Permission.TENANT_USERS_MANAGE in ROLE_PERMISSIONS[Role.TENANT_ADMIN]
    assert Permission.TENANT_API_KEYS_MANAGE in ROLE_PERMISSIONS[Role.TENANT_ADMIN]

    # REVIEWER cannot administer tenant users, API keys, policies, or DLQ retries
    reviewer_perms = ROLE_PERMISSIONS[Role.REVIEWER]
    assert {Permission.REVIEWS_READ, Permission.REVIEWS_CLAIM, Permission.REVIEWS_RESOLVE}.issubset(
        reviewer_perms
    )
    for forbidden in (
        Permission.TENANT_USERS_READ,
        Permission.TENANT_USERS_MANAGE,
        Permission.TENANT_API_KEYS_READ,
        Permission.TENANT_API_KEYS_MANAGE,
        Permission.POLICIES_WRITE,
        Permission.POLICIES_PUBLISH,
        Permission.AUDIT_RUNS_RETRY,
    ):
        assert forbidden not in reviewer_perms

    # AUDITOR can manage policies/re-audits, cannot manage tenant users/keys or adjudicate HITL
    auditor_perms = ROLE_PERMISSIONS[Role.AUDITOR]
    assert {Permission.POLICIES_WRITE, Permission.POLICIES_PUBLISH}.issubset(auditor_perms)
    assert Permission.TENANT_USERS_MANAGE not in auditor_perms
    assert Permission.REVIEWS_CLAIM not in auditor_perms
    assert Permission.REVIEWS_RESOLVE not in auditor_perms

    # READ_ONLY_OPERATOR has zero mutating permissions
    ro_perms = ROLE_PERMISSIONS[Role.READ_ONLY_OPERATOR]
    assert ro_perms == frozenset(
        {
            Permission.IDENTITY_READ,
            Permission.AGENTS_READ,
            Permission.POLICIES_READ,
            Permission.CONVERSATIONS_READ,
            Permission.AUDIT_RUNS_READ,
            Permission.REVIEWS_READ,
            Permission.ANALYTICS_READ,
        }
    )

    # Service-boundary authorize() enforces role + JWT requirement
    api_principal = AuthPrincipal(
        principal_type=PrincipalType.API_KEY,
        tenant_id=uuid7(),
        tenant_slug="acme",
        role=Role.INGEST_SERVICE,
        permissions=permissions_for_role(Role.INGEST_SERVICE),
        api_key_id=uuid7(),
    )
    authorize(api_principal, {Permission.CONVERSATIONS_INGEST})
    with pytest.raises(VoxGuardError) as exc_jwt:
        authorize(api_principal, {Permission.IDENTITY_READ}, require_user_jwt=True)
    assert exc_jwt.value.status_code == 403


def test_recursive_log_scrubber_redacts_nested_tokens_and_secrets() -> None:
    """Nested passwords, refresh tokens, JWTs, and API keys are scrubbed from log events."""
    payload = {
        "event": "auth_probe",
        "headers": {
            "Authorization": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.aaa.bbb",
            "x-api-key": "vg_live_0123456789ab_supersecretvalue",
        },
        "message": "failed using vgrt_secrettoken123456 and vg_live_0123456789ab_secret",
        "refresh_token": "vgrt_topsecret",
    }
    scrubbed = scrub_sensitive_fields(None, "info", payload)
    assert scrubbed["refresh_token"] == "[REDACTED]"
    assert scrubbed["headers"]["Authorization"] == "[REDACTED]"
    assert scrubbed["headers"]["x-api-key"] == "[REDACTED]"
    assert "supersecretvalue" not in scrubbed["message"]
    assert "vgrt_secrettoken123456" not in scrubbed["message"]
