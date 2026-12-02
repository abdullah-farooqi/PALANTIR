from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field, field_validator, model_validator
from urllib.parse import urlsplit
from pathlib import Path


class Settings(BaseSettings):
    PROJECT_NAME: str = "PALANTIR"
    API_V1_STR: str = "/api/v1"
    
    # Security
    PALANTIR_WEBHOOK_SECRET: str = Field(
        default="",
        description="Shared secret for /internal/alert webhook validation",
    )
    PALANTIR_API_READ_TOKEN: str = Field(
        default="",
        description="Bearer token for read-only API access; inject through the trusted proxy",
    )
    PALANTIR_API_ADMIN_TOKEN: str = Field(
        default="",
        description="Bearer token for node-management and investigation API access",
    )
    PALANTIR_API_ENROLL_TOKEN: str = Field(
        default="",
        description="Optional least-privilege token for new, create-only node enrollment",
    )
    CORS_ALLOWED_ORIGINS: str = Field(
        default="",
        description="Comma-separated explicit browser origins allowed to call the API",
    )

    @field_validator("PALANTIR_WEBHOOK_SECRET")
    @classmethod
    def validate_webhook_secret_strength(cls, value: str) -> str:
        if value and (len(value) < 32 or any(char.isspace() for char in value)):
            raise ValueError(
                "Configured webhook secrets must be at least 32 characters and contain no whitespace"
            )
        return value

    @field_validator(
        "PALANTIR_API_READ_TOKEN",
        "PALANTIR_API_ADMIN_TOKEN",
        "PALANTIR_API_ENROLL_TOKEN",
        "AGENT_AUTH_TOKEN",
    )
    @classmethod
    def validate_access_token_strength(cls, value: str) -> str:
        if value and (len(value) < 32 or any(char.isspace() for char in value)):
            raise ValueError(
                "Configured API and collector tokens must be at least 32 characters and contain no whitespace"
            )
        return value

    @model_validator(mode="after")
    def validate_secrets_are_distinct(self):
        configured = [
            token
            for token in (
                self.PALANTIR_WEBHOOK_SECRET,
                self.PALANTIR_API_READ_TOKEN,
                self.PALANTIR_API_ADMIN_TOKEN,
                self.PALANTIR_API_ENROLL_TOKEN,
                self.AGENT_AUTH_TOKEN,
            )
            if token
        ]
        if len(configured) != len(set(configured)):
            raise ValueError("Configured webhook, API, and collector tokens must be distinct")
        if self.NODE_STALE_SECONDS < self.NODE_REACHABLE_SECONDS:
            raise ValueError("NODE_STALE_SECONDS must be greater than or equal to NODE_REACHABLE_SECONDS")
        return self

    @field_validator("CORS_ALLOWED_ORIGINS")
    @classmethod
    def validate_cors_origins(cls, value: str) -> str:
        origins = [origin.strip().rstrip("/") for origin in value.split(",") if origin.strip()]
        if "*" in origins:
            raise ValueError("CORS_ALLOWED_ORIGINS must list explicit origins, not '*'")
        for origin in origins:
            parsed = urlsplit(origin)
            try:
                valid_port = parsed.port is None or 1 <= parsed.port <= 65535
            except ValueError:
                valid_port = False
            if (
                parsed.scheme not in {"http", "https"}
                or not parsed.hostname
                or parsed.username is not None
                or parsed.password is not None
                or parsed.path
                or parsed.query
                or parsed.fragment
                or not valid_port
            ):
                raise ValueError(f"Invalid CORS origin: {origin}")
        return ",".join(origins)

    @property
    def cors_origins(self) -> list[str]:
        return [origin for origin in self.CORS_ALLOWED_ORIGINS.split(",") if origin]

    API_RATE_LIMIT_PER_MINUTE: int = Field(
        default=1200, ge=0, le=100000,
        description="Per-client request ceiling per minute; 0 disables rate limiting",
    )

    # Database
    DATABASE_URL: str = Field(
        default="postgresql+asyncpg://palantir:palantir@localhost:5432/palantir",
        description="Async PostgreSQL database URL",
    )
    SYNC_DATABASE_URL: str = Field(
        default="postgresql+psycopg://palantir:palantir@localhost:5432/palantir",
        description="Sync PostgreSQL URL for Celery workers",
    )

    # Redis & Celery
    REDIS_URL: str = Field(
        default="redis://localhost:6379/0",
        description="Redis URL for broker and caching",
    )

    # Critical alert email (standard SMTP; off until enabled and configured)
    ALERT_EMAIL_ENABLED: bool = False
    SMTP_HOST: str = ""
    SMTP_PORT: int = Field(default=587, ge=1, le=65535)
    SMTP_USER: str = ""
    SMTP_PASSWORD: str = Field(default="", repr=False)
    SMTP_USE_TLS: bool = Field(default=True, description="Upgrade the connection with STARTTLS")
    SMTP_USE_SSL: bool = Field(default=False, description="TLS from the first byte (port 465); overrides SMTP_USE_TLS")
    ALERT_EMAIL_FROM: str = ""
    ALERT_EMAIL_TO: str = Field(default="", description="Comma-separated fleet admins; they get grouped summaries")
    ALERT_EMAIL_SUSTAIN_SECONDS: int = Field(
        default=180, ge=0, le=86400, description="How long an alert must stay critical before it is emailed"
    )
    ALERT_EMAIL_FLAP_COUNT: int = Field(
        default=3, ge=2, le=100, description="Email an unstable alert once it has turned critical this many times in one incident"
    )
    ALERT_EMAIL_RESOLVE_SECONDS: int = Field(
        default=300, ge=0, le=86400, description="Quiet time before an incident counts as resolved"
    )
    ALERT_EMAIL_REMINDER_HOURS: int = Field(
        default=6, ge=0, le=720, description="One owner reminder for a problem still open after this long (0 disables)"
    )
    ALERT_EMAIL_SUMMARY_SECONDS: int = Field(
        default=300, ge=60, le=86400, description="How long admin updates are collected into one summary"
    )
    ALERT_EMAIL_OWNER_MAX_PER_HOUR: int = Field(
        default=6, ge=1, le=100, description="Emails per owner per hour; the rest are combined later"
    )
    PALANTIR_SETTINGS_KEY: str = Field(
        default="", repr=False,
        description="Encrypts the mail password saved from the dashboard; changing it means saving the password again",
    )
    PALANTIR_PUBLIC_URL: str = Field(default="", description="Dashboard address used for links in alert emails")

    # Anomaly Engine Config
    ANOMALY_THRESHOLD: float = Field(default=0.7, ge=0, le=1)
    MIN_CONTEXTS_ANOMALOUS: int = Field(default=2, ge=1)
    COOLDOWN_MINUTES: int = Field(default=10, ge=0)

    # Optional: register the host collector running next to the central stack at startup
    LOCAL_COLLECTOR_URL: str = Field(default="", description="e.g. http://host.docker.internal:20000")
    LOCAL_NODE_HOSTNAME: str = Field(default="local-node")
    AGENT_AUTH_TOKEN: str = Field(
        default="",
        description="Optional shared token sent to PALANTIR host collector endpoints",
    )
    METRICS_RETENTION_HOURS: int = Field(default=24, ge=1)
    LOG_RETENTION_DAYS: int = Field(default=7, ge=1)
    PCAP_STORAGE_DIR: Path = Field(default=Path("/var/lib/palantir-evidence"))
    PCAP_MAX_UPLOAD_MB: int = Field(default=200, ge=1, le=4096)
    PCAP_TRANSFER_TIMEOUT_SECONDS: int = Field(default=180, ge=10, le=3600)
    PCAP_ALERT_COOLDOWN_SECONDS: int = Field(default=900, ge=0, le=86400)
    # How much of the host's capture history an alert fetches, and when to fetch what happened next (0 = never).
    PCAP_ALERT_HISTORY_MINUTES: int = Field(default=60, ge=1, le=10080)
    PCAP_FOLLOWUP_SECONDS: int = Field(default=180, ge=0, le=1800)
    PCAP_EVIDENCE_RETENTION_DAYS: int = Field(default=30, ge=1, le=3650)
    PCAP_EVIDENCE_STORAGE_LIMIT_GB: int = Field(default=50, ge=1, le=4096)
    PCAP_STORAGE_BACKEND: str = Field(default="local", pattern="^(local|minio)$")
    PCAP_ALERT_SNAPLEN: int = Field(default=2048, ge=64, le=262144)
    PCAP_WORKER_CONCURRENCY: int = Field(default=4, ge=1, le=32)
    PCAP_MAX_TASKS_PER_CHILD: int = Field(default=8, ge=1, le=100)
    PCAP_TASK_SOFT_TIME_LIMIT: int = Field(default=600, ge=60, le=3600)
    PCAP_TASK_TIME_LIMIT: int = Field(default=900, ge=120, le=7200)
    PCAP_ARTIFACT_MAX_SIZE_MB: int = Field(default=10, ge=1, le=100)
    PCAP_ALLOWLIST_IPS: str = Field(default="")
    PCAP_ALLOWLIST_DOMAINS: str = Field(default="")
    ABUSEIPDB_API_KEY: str = Field(default="", description="Optional AbuseIPDB API key for IOC enrichment")
    OTX_API_KEY: str = Field(default="", description="Optional AlienVault OTX API key for IOC enrichment")
    MALWAREBAZAAR_API_KEY: str = Field(
        default="", description="Optional abuse.ch key; sends SHA-256 hashes of rebuilt files to MalwareBazaar"
    )
    VIRUSTOTAL_API_KEY: str = Field(
        default="", description="Optional VirusTotal key; sends SHA-256 hashes of rebuilt files to VirusTotal"
    )
    PCAP_HASH_LOOKUP_MAX_FILES: int = Field(default=25, ge=1, le=200)
    COPILOT_LLM_URL: str = Field(
        default="", description="Optional OpenAI-compatible chat completions URL; empty keeps keyword routing"
    )
    COPILOT_LLM_MODEL: str = Field(default="", description="Model name sent to COPILOT_LLM_URL")
    COPILOT_LLM_API_KEY: str = Field(default="", description="Optional bearer key for COPILOT_LLM_URL")
    PCAP_THREAT_FEEDS_ENABLED: bool = Field(
        default=True, description="Download free public IP blocklists daily and match them offline"
    )
    PCAP_THREAT_INTEL_RATE_PER_MIN: int = Field(default=10, ge=1, le=60)
    NODE_REACHABLE_SECONDS: int = Field(default=180, ge=30)
    NODE_STALE_SECONDS: int = Field(default=900, ge=60)
    METRIC_STALE_SECONDS: int = Field(default=180, ge=60)
    WORKER_HEARTBEAT_STALE_SECONDS: int = Field(default=180, ge=60)

    model_config = SettingsConfigDict(
        env_file=".env",
        extra="ignore",
    )


settings = Settings()
