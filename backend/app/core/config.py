"""Application configuration and environment settings with strict Pydantic v2 validation.

Enforces zero-hardcoded secrets, secure production defaults, and fail-closed validation.
"""

from enum import Enum
from pathlib import Path
from secrets import token_hex
from ssl import SSLContext, create_default_context
from typing import Any, List, Optional
from urllib.parse import quote, urlsplit
from uuid import UUID

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import (
    BaseSettings,
    InitSettingsSource,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
)

from app.schemas.risk_policy import RiskThresholds, RiskWeights


class EnvironmentType(str, Enum):
    DEVELOPMENT = "development"
    STAGING = "staging"
    PRODUCTION = "production"
    TEST = "test"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
        hide_input_in_errors=True,
    )

    # Core Application
    ENVIRONMENT: EnvironmentType = Field(default=EnvironmentType.DEVELOPMENT)
    APP_NAME: str = Field(default="AgentShield")
    API_V1_STR: str = Field(default="/v1")
    LOG_LEVEL: str = Field(default="INFO")
    DEBUG: bool = Field(default=False)
    HTTP_MAX_BODY_BYTES: int = Field(default=2_097_152, ge=1024, le=10_485_760)
    HTTP_BODY_TIMEOUT_SECONDS: int = Field(default=15, ge=1, le=60)
    AUTH_REQUESTS_PER_MINUTE: int = Field(default=30, ge=1, le=1000)
    IDENTITY_REQUESTS_PER_MINUTE: int = Field(default=300, ge=1, le=10_000)
    TENANT_REQUESTS_PER_MINUTE: int = Field(default=3000, ge=1, le=100_000)
    ENDPOINT_REQUESTS_PER_MINUTE: int = Field(default=120, ge=1, le=10_000)

    # Secret Key & Cryptography
    SECRET_KEY: str = Field(
        default_factory=lambda: token_hex(32),
        description="Hex-encoded 32-byte secret key for cryptographic signatures",
    )
    SECRETS_DIRECTORY: Path | None = None
    CREDENTIAL_ACTIVE_KEY_ID: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_-]{1,40}$")
    CREDENTIAL_KEYS: dict[str, SecretStr] = Field(default_factory=dict, max_length=8)
    ALGORITHM: str = Field(default="RS256")
    ACCESS_TOKEN_EXPIRE_MINUTES: int = Field(default=15, ge=1, le=1440)
    REFRESH_TOKEN_EXPIRE_DAYS: int = Field(default=7, ge=1, le=30)

    # Database (PostgreSQL 16)
    POSTGRES_SERVER: str = Field(default="localhost")
    POSTGRES_PORT: int = Field(default=5432, ge=1, le=65535)
    POSTGRES_DB: str = Field(default="agentshield")
    POSTGRES_USER: str = Field(default="agentshield_app")
    POSTGRES_PASSWORD: str = ""
    POSTGRES_POOL_SIZE: int = Field(default=20, ge=1, le=100)
    POSTGRES_MAX_OVERFLOW: int = Field(default=10, ge=0, le=50)
    POSTGRES_POOL_TIMEOUT: int = Field(default=30, ge=5, le=120)
    POSTGRES_ECHO: bool = Field(default=False)
    POSTGRES_USE_SSL: bool = Field(default=False)
    POSTGRES_CA_CERT: Path | None = None

    # Redis (Message Bus & Cache)
    REDIS_HOST: str = Field(default="localhost")
    REDIS_PORT: int = Field(default=6379, ge=1, le=65535)
    REDIS_USERNAME: str = ""
    REDIS_PASSWORD: str = ""
    REDIS_DB: int = Field(default=0, ge=0, le=15)
    REDIS_SSL: bool = Field(default=False)
    REDIS_CA_CERT: Path | None = None
    REDIS_POOL_MAX_CONNECTIONS: int = Field(default=50, ge=5, le=200)

    # Identity Provider (Keycloak / OIDC)
    KEYCLOAK_SERVER_URL: str = Field(default="http://localhost:8080")
    KEYCLOAK_PUBLIC_URL: Optional[str] = None
    OIDC_REDIRECT_URIS: List[str] = Field(default_factory=lambda: [
        "http://localhost:3000/auth/callback", "http://127.0.0.1:3000/auth/callback",
    ])
    KEYCLOAK_REALM: str = Field(default="agentshield")
    KEYCLOAK_CLIENT_ID: str = Field(default="agentshield-api")
    KEYCLOAK_CLIENT_SECRET: str = ""
    KEYCLOAK_CA_CERT: Path | None = None
    KEYCLOAK_JWT_PUBLIC_KEYS: dict[str, str] = Field(default_factory=dict, max_length=10)

    # Security & Guardrail Parameters
    PROMPT_GUARD_THRESHOLD: float = Field(default=0.75, ge=0.0, le=1.0)
    GUARDRAIL_TIMEOUT_MS: int = Field(default=500, ge=50, le=5000)
    HITL_APPROVAL_TTL_SECONDS: int = Field(default=300, ge=30, le=3600)
    PROTECTED_TOOL_TIMEOUT_SECONDS: int = Field(default=30, ge=1, le=300)
    MCP_ALLOWED_ORIGINS: List[str] = Field(default_factory=list)
    MCP_TIMEOUT_SECONDS: int = Field(default=8, ge=1, le=30)
    EXECUTION_ISOLATED: bool = False
    MCP_MAX_RESPONSE_BYTES: int = Field(default=262_144, ge=4096, le=1_048_576)
    MCP_MAX_CONCURRENCY: int = Field(default=8, ge=1, le=64)
    MCP_TEST_LOOPBACK: bool = False
    LLM_ALLOWED_ORIGINS: List[str] = Field(default_factory=list)
    LLM_ALLOWED_MODELS: list[str] = Field(default_factory=list, max_length=100)
    LLM_TIMEOUT_SECONDS: int = Field(default=30, ge=1, le=120)
    LLM_MAX_RESPONSE_BYTES: int = Field(default=262_144, ge=4096, le=1_048_576)
    LLM_MAX_CONCURRENCY: int = Field(default=4, ge=1, le=32)
    AGENT_MAX_DELEGATION_DEPTH: int = Field(default=3, ge=1, le=8)
    AGENT_MAX_RUN_SECONDS: int = Field(default=300, ge=15, le=900)
    OBSERVABILITY_METRICS_ENABLED: bool = False
    OBSERVABILITY_METRICS_TOKEN: Optional[str] = None
    OTEL_EXPORTER_OTLP_TRACES_ENDPOINT: Optional[str] = None
    AUDIT_STREAM_SECONDS: int = Field(default=60, ge=5, le=120)
    AUDIT_STREAM_BATCH_SIZE: int = Field(default=32, ge=1, le=100)
    AUDIT_STREAM_MAX_CONNECTIONS: int = Field(default=32, ge=1, le=200)
    ALERT_WEBHOOK_ENDPOINTS: dict[UUID, SecretStr] = Field(default_factory=dict, max_length=100)
    RISK_WEIGHTS: RiskWeights = Field(default_factory=RiskWeights)
    RISK_THRESHOLDS: RiskThresholds = Field(default_factory=RiskThresholds)
    POLICY_EMERGENCY_LOCKDOWN: bool = False
    CORS_ORIGINS: List[str] = Field(
        default_factory=lambda: [
            "http://localhost:3000",
            "http://127.0.0.1:3000",
            "http://localhost:5173",
            "http://127.0.0.1:5173",
        ]
    )
    # ML Classifier (ONNX Runtime inference)
    ML_CLASSIFIER_ENABLED: bool = False
    ML_CLASSIFIER_MODEL_ID: str = Field(
        default="protectai/deberta-v3-base-prompt-injection-v2",
        description="HuggingFace model ID for ONNX prompt-injection classifier (MIT license)",
    )
    ML_CLASSIFIER_REVISION: str | None = Field(
        default=None,
        description="Pinned git revision / commit SHA of the HuggingFace model",
    )
    ML_CLASSIFIER_FILE_SHA256: dict[str, str] = Field(default_factory=dict, max_length=2)
    ML_INFERENCE_TIMEOUT_MS: int = Field(
        default=500,
        ge=100,
        le=5000,
        description="Hard timeout per chunk inference in milliseconds",
    )
    ML_INFERENCE_MAX_CONCURRENCY: int = Field(
        default=4,
        ge=1,
        le=16,
        description="Maximum concurrent ONNX inference sessions",
    )
    MODEL_CACHE_DIR: str = Field(
        default="./model_cache",
        description="Read-only directory for provisioned ONNX artifacts",
    )
    ML_MAX_INPUT_CHARS: int = Field(
        default=200_000,
        ge=1024,
        description="Maximum raw input size in characters before rejection",
    )

    EGRESS_BLOCKED_NETWORKS: List[str] = Field(
        default_factory=lambda: [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.169.254/32",
            "127.0.0.0/8",
        ]
    )

    @field_validator("LOG_LEVEL")
    @classmethod
    def validate_log_level(cls, v: str) -> str:
        valid_levels = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
        upper_v = v.upper()
        if upper_v not in valid_levels:
            raise ValueError(f"Invalid LOG_LEVEL '{v}'. Must be one of {valid_levels}")
        return upper_v

    @classmethod
    def settings_customise_sources(cls, settings_cls: type[BaseSettings], init_settings: PydanticBaseSettingsSource, env_settings: PydanticBaseSettingsSource,
                                   dotenv_settings: PydanticBaseSettingsSource, file_secret_settings: PydanticBaseSettingsSource) -> tuple[PydanticBaseSettingsSource, ...]:
        def mounted_secrets() -> dict[str, str]:
            config = init_settings(), env_settings(), dotenv_settings()
            directory = next((source["SECRETS_DIRECTORY"] for source in config if source.get("SECRETS_DIRECTORY")), None)
            if directory is None:
                return {}
            root = Path(directory)
            if not root.is_dir():
                raise ValueError("Configured secrets directory is unavailable")
            values = {}
            for name in ("SECRET_KEY", "POSTGRES_PASSWORD", "REDIS_PASSWORD", "KEYCLOAK_CLIENT_SECRET",
                         "OBSERVABILITY_METRICS_TOKEN", "CREDENTIAL_KEYS", "ALERT_WEBHOOK_ENDPOINTS",
                         "KEYCLOAK_JWT_PUBLIC_KEYS"):
                path = root / name
                if path.is_file():
                    values[name] = file_secret_settings.prepare_field_value(
                        name, cls.model_fields[name], path.read_text(encoding="utf-8").strip(), False,
                    )
            return values

        class MountedSecretsSource(InitSettingsSource):
            def __call__(self) -> dict[str, Any]:
                return mounted_secrets()

        return (
            init_settings, env_settings, MountedSecretsSource(settings_cls, init_kwargs={}),
            dotenv_settings, file_secret_settings,
        )

    @property
    def async_database_url(self) -> str:
        """Constructs the async PostgreSQL connection URI."""
        ssl_mode = "verify-full" if self.POSTGRES_USE_SSL else "disable"
        return (
            f"postgresql+asyncpg://{quote(self.POSTGRES_USER, safe='')}:{quote(self.POSTGRES_PASSWORD, safe='')}"
            f"@{self.POSTGRES_SERVER}:{self.POSTGRES_PORT}/{quote(self.POSTGRES_DB, safe='')}"
            f"?ssl={ssl_mode}"
        )

    def postgres_tls_context(self) -> SSLContext | None:
        if not self.POSTGRES_USE_SSL:
            return None
        return create_default_context(cafile=self.POSTGRES_CA_CERT)

    @property
    def sync_database_url(self) -> str:
        """Constructs synchronous PostgreSQL URI for Alembic migrations."""
        ssl_mode = "verify-full" if self.POSTGRES_USE_SSL else "disable"
        return (
            f"postgresql+psycopg2://{quote(self.POSTGRES_USER, safe='')}:{quote(self.POSTGRES_PASSWORD, safe='')}"
            f"@{self.POSTGRES_SERVER}:{self.POSTGRES_PORT}/{quote(self.POSTGRES_DB, safe='')}"
            f"?sslmode={ssl_mode}"
        )

    @property
    def redis_url(self) -> str:
        """Constructs Redis URI."""
        auth_part = (f"{quote(self.REDIS_USERNAME, safe='')}:{quote(self.REDIS_PASSWORD, safe='')}@"
                     if self.REDIS_PASSWORD else "")
        scheme = "rediss" if self.REDIS_SSL else "redis"
        return f"{scheme}://{auth_part}{self.REDIS_HOST}:{self.REDIS_PORT}/{self.REDIS_DB}"

    @model_validator(mode="after")
    def validate_production_security(self) -> "Settings":
        """Strict fail-closed check: prevent insecure defaults in staging/production."""
        if self.CREDENTIAL_KEYS or self.CREDENTIAL_ACTIVE_KEY_ID is not None:
            if self.CREDENTIAL_ACTIVE_KEY_ID not in self.CREDENTIAL_KEYS:
                raise ValueError("Active credential encryption key is missing")
            for key_id, key in self.CREDENTIAL_KEYS.items():
                try:
                    valid_key = len(key.get_secret_value()) == 64 and len(bytes.fromhex(key.get_secret_value())) == 32
                except ValueError:
                    valid_key = False
                if not valid_key or not key_id or len(key_id) > 40 or not all(
                    ch.isascii() and (ch.isalnum() or ch in "-_") for ch in key_id
                ):
                    raise ValueError("Invalid credential encryption key or key ID")

        if self.ENVIRONMENT in (EnvironmentType.PRODUCTION, EnvironmentType.STAGING):
            if self.DEBUG:
                raise ValueError("SECURITY REJECTION: DEBUG must be False in production/staging mode.")
            for name in ("SECRET_KEY", "POSTGRES_PASSWORD", "REDIS_PASSWORD", "KEYCLOAK_CLIENT_SECRET"):
                value = getattr(self, name)
                if (len(value.strip()) < (32 if name == "SECRET_KEY" else 16)
                        or any(marker in value.lower() for marker in ("change_me", "dev_password", "0123456789abcdef"))):
                    prefix = "Insecure default" if name == "SECRET_KEY" else "Insecure"
                    raise ValueError(f"{prefix} {name} in production/staging")
            if "SECRET_KEY" not in self.model_fields_set:
                raise ValueError("An explicitly provisioned SECRET_KEY is required")
            if not self.POSTGRES_USE_SSL or not self.REDIS_SSL or self.POSTGRES_ECHO:
                raise ValueError("Production/staging require database and Redis TLS and disabled SQL echo")
            if self.MCP_TEST_LOOPBACK or self.ALGORITHM != "RS256":
                raise ValueError("Production/staging require test loopback disabled and RS256")
            if self.LLM_ALLOWED_ORIGINS and not self.LLM_ALLOWED_MODELS:
                raise ValueError("Approved provider model IDs are required when production LLM origins are enabled")
            urls = [self.KEYCLOAK_SERVER_URL, self.KEYCLOAK_PUBLIC_URL or self.KEYCLOAK_SERVER_URL,
                    *self.OIDC_REDIRECT_URIS, *self.CORS_ORIGINS, *self.LLM_ALLOWED_ORIGINS, *self.MCP_ALLOWED_ORIGINS]
            if self.OTEL_EXPORTER_OTLP_TRACES_ENDPOINT:
                urls.append(self.OTEL_EXPORTER_OTLP_TRACES_ENDPOINT)
            for url in urls:
                parsed = urlsplit(url)
                if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
                        or "*" in url or parsed.query or parsed.fragment or "\\" in url
                        or any(ch.isspace() for ch in url)):
                    raise ValueError("Production/staging require explicit HTTPS URLs without embedded credentials")
            if self.OBSERVABILITY_METRICS_ENABLED and len((self.OBSERVABILITY_METRICS_TOKEN or "").strip()) < 32:
                raise ValueError("A provisioned metrics token is required")

        return self


# Global singleton settings instance
settings = Settings()
