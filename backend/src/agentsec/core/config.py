"""Settings read once from the environment (prefix ``AGENTSEC_``)."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Development defaults; the production validator refuses both.
DEVELOPMENT_JWT_SECRET = "development-only-signing-key-change-me-now"  # noqa: S105
# 32 zero bytes, base64. Refused outside development.
DEVELOPMENT_MASTER_KEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AGENTSEC_", extra="ignore")

    environment: Literal["development", "test", "production"] = "development"
    log_level: str = "INFO"
    database_url: str = "postgresql+asyncpg://agentsec_app:agentsec_app@localhost:5432/agentsec"
    redis_url: str = "redis://localhost:6379/0"
    # Workers connect as their own role, with only the grants a run needs. Falls back to database_url.
    worker_database_url: str | None = None
    # The schema owner: migrations and the catalog sync only. Never used by the API or workers.
    migration_database_url: str | None = None

    # Sessions. Access tokens are short-lived JWTs; refresh tokens rotate and are stored hashed.
    jwt_secret: SecretStr = SecretStr(DEVELOPMENT_JWT_SECRET)
    cookie_secure: bool = False
    cors_origins: list[str] = Field(default_factory=lambda: ["http://localhost:3000"])

    # Secrets at rest: AES-256-GCM. Keys are base64, by key id; new secrets use the active key.
    master_keys: dict[str, SecretStr] = Field(default_factory=lambda: {"dev": SecretStr(DEVELOPMENT_MASTER_KEY)})
    active_key_id: str = "dev"

    # Outbound calls from security tests. Private addresses are refused unless the host is listed here.
    trusted_internal_hosts: list[str] = Field(default_factory=list)
    allow_insecure_http: bool = False
    allowed_python_targets: list[str] = Field(default_factory=list)
    source_roots: list[str] = Field(default_factory=list, description="Folders static inspection may read.")

    # Optional LLM-written remediation notes. Never changes findings, ratings or outcomes.
    remediation_provider: Literal["none", "anthropic", "openai_compatible"] = "none"
    remediation_model: str | None = None
    remediation_base_url: str | None = None
    remediation_api_key: SecretStr | None = None

    otel_exporter_endpoint: str | None = None
    service_name: str = "agentsec"
    worker_concurrency: int = 2

    @model_validator(mode="after")
    def _refuse_development_keys_in_production(self) -> "Settings":
        if self.environment != "production":
            return self
        if self.jwt_secret.get_secret_value() == DEVELOPMENT_JWT_SECRET:
            raise ValueError("set AGENTSEC_JWT_SECRET in production")
        if any(key.get_secret_value() == DEVELOPMENT_MASTER_KEY for key in self.master_keys.values()):
            raise ValueError("set AGENTSEC_MASTER_KEYS in production")
        if not self.cookie_secure:
            raise ValueError("AGENTSEC_COOKIE_SECURE must be true in production")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
