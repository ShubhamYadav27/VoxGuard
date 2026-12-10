"""Cryptographic helpers for Argon2id passwords, JWTs, refresh tokens, and API keys."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import jwt
from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import status
from jwt.exceptions import ExpiredSignatureError, InvalidTokenError

from voxguard.core.config import Settings
from voxguard.core.errors import VoxGuardError
from voxguard.core.ids import uuid7
from voxguard.modules.identity.rbac import Role

_API_KEY_PATTERN = re.compile(r"^vg_live_([a-f0-9]{12})_([A-Za-z0-9_-]{20,128})$")
_DUMMY_ARGON2_HASH: str | None = None


def _build_password_hasher(settings: Settings) -> PasswordHasher:
    return PasswordHasher(
        time_cost=settings.argon2_time_cost,
        memory_cost=settings.argon2_memory_cost,
        parallelism=settings.argon2_parallelism,
        hash_len=32,
        salt_len=16,
        type=Type.ID,
    )


def _pepper_secret(secret: str, pepper: str) -> str:
    return hmac.new(
        pepper.encode("utf-8"),
        secret.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def hash_password(password: str, settings: Settings) -> str:
    """Hash a plaintext password using HMAC-SHA256 env pepper + Argon2id."""
    if not password or len(password) > 128:
        raise ValueError("Password length must be between 1 and 128 characters")
    hasher = _build_password_hasher(settings)
    return hasher.hash(_pepper_secret(password, settings.password_pepper))


def verify_password(password: str, stored_hash: str, settings: Settings) -> tuple[bool, bool]:
    """Verify password against Argon2id hash; returns (is_valid, needs_rehash)."""
    if not password or len(password) > 128 or not stored_hash:
        return False, False
    hasher = _build_password_hasher(settings)
    peppered = _pepper_secret(password, settings.password_pepper)
    try:
        verified = hasher.verify(stored_hash, peppered)
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False, False
    if not verified:
        return False, False
    return True, hasher.check_needs_rehash(stored_hash)


def dummy_password_verify(password: str, settings: Settings) -> None:
    """Perform constant-work Argon2id check when email does not exist to blunt timing leaks."""
    global _DUMMY_ARGON2_HASH
    if _DUMMY_ARGON2_HASH is None:
        _DUMMY_ARGON2_HASH = hash_password("VoxGuard-Dummy-Timing-Guard-Key!", settings)
    verify_password(password or "invalid", _DUMMY_ARGON2_HASH, settings)


def hash_refresh_token(raw_token: str, settings: Settings) -> str:
    """Compute HMAC-SHA256 digest of a refresh token for storage and exact lookup."""
    return _pepper_secret(raw_token, settings.refresh_token_pepper)


def generate_refresh_token(settings: Settings) -> tuple[str, str]:
    """Generate an opaque CSPRNG refresh token and its HMAC-SHA256 digest."""
    raw_token = f"vgrt_{secrets.token_urlsafe(32)}"
    return raw_token, hash_refresh_token(raw_token, settings)


def hash_api_key_secret(secret_part: str, settings: Settings) -> str:
    """Compute HMAC-SHA256 digest of an API key secret using API_KEY_PEPPER."""
    return _pepper_secret(secret_part, settings.api_key_pepper)


def generate_api_key(settings: Settings) -> tuple[str, str, str]:
    """Generate (plaintext_key, key_prefix, key_hash) matching vg_live_<prefix>_<secret>."""
    key_prefix = secrets.token_hex(6)
    secret_part = secrets.token_urlsafe(32)
    plaintext_key = f"vg_live_{key_prefix}_{secret_part}"
    key_hash = hash_api_key_secret(secret_part, settings)
    return plaintext_key, key_prefix, key_hash


def parse_api_key(raw_key: str) -> tuple[str, str] | None:
    """Parse X-API-Key header into (key_prefix, secret) or None if malformed."""
    match = _API_KEY_PATTERN.fullmatch(raw_key.strip())
    if not match:
        return None
    return match.group(1), match.group(2)


def verify_api_key_secret(secret_part: str, stored_hash: str, settings: Settings) -> bool:
    """Verify API key secret against stored HMAC-SHA256 hash in constant time."""
    computed = hash_api_key_secret(secret_part, settings)
    return hmac.compare_digest(computed, stored_hash)


@dataclass(frozen=True, slots=True)
class AccessTokenClaims:
    """Validated JWT access-token claims."""

    sub: uuid.UUID
    tid: uuid.UUID
    role: Role
    tver: int
    jti: str
    iss: str
    aud: str
    iat: int
    exp: int


def issue_access_token(
    *,
    user_id: uuid.UUID,
    tenant_id: uuid.UUID,
    role: Role,
    token_version: int,
    settings: Settings,
    now: datetime | None = None,
) -> tuple[str, str, int]:
    """Issue a signed JWT access token returning (token, jti, expires_in_seconds)."""
    current_dt = now or datetime.now(UTC)
    iat = int(current_dt.timestamp())
    ttl = settings.jwt_access_token_ttl_seconds
    exp = iat + ttl
    jti = str(uuid7())

    payload: dict[str, Any] = {
        "sub": str(user_id),
        "tid": str(tenant_id),
        "role": role.value,
        "tver": token_version,
        "jti": jti,
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "iat": iat,
        "exp": exp,
        "typ": "access",
    }
    encoded = jwt.encode(
        payload,
        settings.jwt_signing_key,
        algorithm=settings.jwt_algorithm,
    )
    return encoded, jti, ttl


def _verification_key(settings: Settings) -> str:
    if settings.jwt_algorithm == "HS256":
        return settings.jwt_signing_key
    if not settings.jwt_public_key:
        raise VoxGuardError(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            error_code="jwt-misconfigured",
            title="Authentication Configuration Error",
            detail="Asymmetric JWT verification key is not configured.",
        )
    return settings.jwt_public_key


def decode_access_token(token: str, settings: Settings) -> AccessTokenClaims:
    """Decode and strictly validate JWT signature, algorithm, expiry, issuer, and audience."""
    if not token or len(token) > 4096:
        raise VoxGuardError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            error_code="invalid-token",
            title="Authentication Failed",
            detail="Invalid bearer access token.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        raw_claims = jwt.decode(
            token,
            key=_verification_key(settings),
            algorithms=[settings.jwt_algorithm],
            issuer=settings.jwt_issuer,
            audience=settings.jwt_audience,
            leeway=0,
            options={
                "require": ["exp", "iat", "iss", "aud", "sub", "tid", "role", "tver", "jti", "typ"]
            },
        )
    except ExpiredSignatureError as exc:
        raise VoxGuardError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            error_code="token-expired",
            title="Token Expired",
            detail="Access token has expired.",
            headers={"WWW-Authenticate": "Bearer error=\"invalid_token\""},
        ) from exc
    except InvalidTokenError as exc:
        raise VoxGuardError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            error_code="invalid-token",
            title="Authentication Failed",
            detail="Invalid bearer access token.",
            headers={"WWW-Authenticate": "Bearer error=\"invalid_token\""},
        ) from exc

    if raw_claims.get("typ") != "access":
        raise VoxGuardError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            error_code="invalid-token",
            title="Authentication Failed",
            detail="Invalid token type.",
            headers={"WWW-Authenticate": "Bearer error=\"invalid_token\""},
        )

    try:
        user_id = uuid.UUID(str(raw_claims["sub"]))
        tenant_id = uuid.UUID(str(raw_claims["tid"]))
        role = Role(str(raw_claims["role"]))
        token_version = int(raw_claims["tver"])
        if token_version < 1:
            raise ValueError("token_version must be >= 1")
    except (TypeError, ValueError) as exc:
        raise VoxGuardError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            error_code="invalid-token",
            title="Authentication Failed",
            detail="Malformed token identity claims.",
            headers={"WWW-Authenticate": "Bearer error=\"invalid_token\""},
        ) from exc

    return AccessTokenClaims(
        sub=user_id,
        tid=tenant_id,
        role=role,
        tver=token_version,
        jti=str(raw_claims["jti"]),
        iss=str(raw_claims["iss"]),
        aud=str(raw_claims["aud"]),
        iat=int(raw_claims["iat"]),
        exp=int(raw_claims["exp"]),
    )
