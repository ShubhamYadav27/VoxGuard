"""Application settings loaded strictly from environment variables."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_ALLOWED_JWT_ALGORITHMS = frozenset({"HS256", "RS256", "EdDSA"})


class Settings(BaseSettings):
    """Typed runtime configuration for API, Celery workers, and CLI."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    voxguard_env: str = Field(default="development", alias="VOXGUARD_ENV")
    voxguard_log_level: str = Field(default="INFO", alias="VOXGUARD_LOG_LEVEL")
    cors_origins: str = Field(
        default="http://localhost:3000,http://127.0.0.1:3000",
        alias="VOXGUARD_CORS_ORIGINS",
    )

    database_url: str = Field(
        default="postgresql+asyncpg://voxguard_app:voxguard_app_dev@localhost:5432/voxguard",
        alias="DATABASE_URL",
    )
    database_sync_url: str = Field(
        default="postgresql+psycopg://voxguard_app:voxguard_app_dev@localhost:5432/voxguard",
        alias="DATABASE_SYNC_URL",
    )
    database_migration_url: str = Field(
        default="postgresql+psycopg://voxguard_admin:voxguard_admin_dev@localhost:5432/voxguard",
        alias="DATABASE_MIGRATION_URL",
    )
    voxguard_app_db_user: str = Field(default="voxguard_app", alias="VOXGUARD_APP_DB_USER")
    voxguard_app_db_password: str = Field(default="", alias="VOXGUARD_APP_DB_PASSWORD")

    redis_url: str = Field(default="redis://localhost:6379/0", alias="REDIS_URL")
    celery_broker_url: str = Field(default="redis://localhost:6379/0", alias="CELERY_BROKER_URL")
    celery_result_backend: str = Field(
        default="redis://localhost:6379/1",
        alias="CELERY_RESULT_BACKEND",
    )

    api_key_pepper: str = Field(
        default="dev-only-pepper-override-in-env", alias="API_KEY_PEPPER"
    )
    password_pepper: str = Field(
        default="dev-only-password-pepper-override-in-env", alias="PASSWORD_PEPPER"
    )
    refresh_token_pepper: str = Field(
        default="dev-only-refresh-pepper-override-in-env", alias="REFRESH_TOKEN_PEPPER"
    )
    jwt_signing_key: str = Field(
        default="dev-only-jwt-key-override-in-env", alias="JWT_SIGNING_KEY"
    )
    jwt_public_key: str = Field(default="", alias="JWT_PUBLIC_KEY")
    jwt_algorithm: Literal["HS256", "RS256", "EdDSA"] = Field(
        default="HS256", alias="JWT_ALGORITHM"
    )
    jwt_issuer: str = Field(default="https://voxguard.local", alias="JWT_ISSUER")
    jwt_audience: str = Field(default="voxguard-api", alias="JWT_AUDIENCE")
    jwt_access_token_ttl_seconds: int = Field(
        default=900, alias="JWT_ACCESS_TOKEN_TTL_SECONDS", ge=60, le=3600
    )
    refresh_token_ttl_seconds: int = Field(
        default=604800, alias="REFRESH_TOKEN_TTL_SECONDS", ge=300, le=2592000
    )

    argon2_time_cost: int = Field(default=3, alias="ARGON2_TIME_COST", ge=1, le=10)
    argon2_memory_cost: int = Field(default=65536, alias="ARGON2_MEMORY_COST", ge=8192, le=524288)
    argon2_parallelism: int = Field(default=4, alias="ARGON2_PARALLELISM", ge=1, le=16)

    voxguard_llm_provider: str = Field(default="local_fallback", alias="VOXGUARD_LLM_PROVIDER")
    voxguard_verifier_provider: str = Field(default="", alias="VOXGUARD_VERIFIER_PROVIDER")
    gemini_api_key: str = Field(default="", alias="GEMINI_API_KEY")
    openai_api_key: str = Field(default="", alias="OPENAI_API_KEY")
    gemini_model: str = Field(default="gemini-3.5-flash-lite", alias="VOXGUARD_GEMINI_MODEL")
    gemini_verifier_model: str = Field(
        default="gemini-3.1-flash-lite", alias="VOXGUARD_GEMINI_VERIFIER_MODEL"
    )
    openai_model: str = Field(default="gpt-4o-mini", alias="VOXGUARD_OPENAI_MODEL")
    openai_verifier_model: str = Field(
        default="gpt-4o", alias="VOXGUARD_OPENAI_VERIFIER_MODEL"
    )
    llm_timeout_seconds: float = Field(
        default=15.0, alias="VOXGUARD_LLM_TIMEOUT_SECONDS", ge=0.5, le=120.0
    )
    llm_max_retries: int = Field(default=2, alias="VOXGUARD_LLM_MAX_RETRIES", ge=0, le=6)
    llm_circuit_failure_threshold: int = Field(
        default=5, alias="VOXGUARD_LLM_CB_THRESHOLD", ge=1, le=50
    )
    llm_circuit_cooldown_seconds: float = Field(
        default=60.0, alias="VOXGUARD_LLM_CB_COOLDOWN_SECONDS", ge=1.0, le=600.0
    )
    llm_max_output_bytes: int = Field(
        default=65536, alias="VOXGUARD_LLM_MAX_OUTPUT_BYTES", ge=1024, le=262144
    )
    semantic_sample_rate: float = Field(
        default=0.25, alias="VOXGUARD_SEMANTIC_SAMPLE_RATE", ge=0.0, le=1.0
    )
    semantic_risk_threshold: float = Field(
        default=0.35, alias="VOXGUARD_SEMANTIC_RISK_THRESHOLD", ge=0.0, le=1.0
    )

    @model_validator(mode="after")
    def _validate_security_config(self) -> "Settings":
        if self.jwt_algorithm not in _ALLOWED_JWT_ALGORITHMS:
            raise ValueError(f"Unsupported JWT algorithm: {self.jwt_algorithm}")
        if self.voxguard_env.lower() == "production":
            for field_name, value in (
                ("API_KEY_PEPPER", self.api_key_pepper),
                ("PASSWORD_PEPPER", self.password_pepper),
                ("REFRESH_TOKEN_PEPPER", self.refresh_token_pepper),
                ("JWT_SIGNING_KEY", self.jwt_signing_key),
            ):
                if (
                    not value
                    or value.startswith("dev-only-")
                    or value.startswith("change_me_")
                    or len(value) < 32
                ):
                    raise ValueError(
                        f"{field_name} must be a strong >=32-char secret in production"
                    )
            if self.jwt_algorithm in {"RS256", "EdDSA"} and not self.jwt_public_key:
                raise ValueError(
                    "JWT_PUBLIC_KEY must be configured when using asymmetric JWT_ALGORITHM"
                )
        for origin in self.parsed_cors_origins():
            if origin == "*":
                raise ValueError("Wildcard '*' is forbidden in VOXGUARD_CORS_ORIGINS")
        return self

    def parsed_cors_origins(self) -> list[str]:
        """Return explicit trimmed CORS origins."""
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
