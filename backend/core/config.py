import os

from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field, field_validator, model_validator
from urllib.parse import urlsplit
from pathlib import Path


class Settings(BaseSettings):
    PROJECT_NAME: str = "PALANTIR"
    API_V1_STR: str = "/api/v1"
    
    # Security
    PALANTIR_API_READ_TOKEN: str = Field(
        default="",
        description="Bearer token for read-only API access; inject through the trusted proxy",
    )
    PALANTIR_API_ANALYST_TOKEN: str = Field(
        default="",
        description="Optional bearer token that adds evidence download (captures, carved files, streams, reports) to read access",
    )
    PALANTIR_API_OPERATOR_TOKEN: str = Field(
        default="",
        description="Optional bearer token that adds acting on hosts (kill, stop, start, capture control) to analyst access",
    )
    PALANTIR_API_ADMIN_TOKEN: str = Field(
        default="",
        description="Bearer token for node-management and investigation API access",
    )
    PALANTIR_API_ENROLL_TOKEN: str = Field(
        default="",
        description="Optional least-privilege token for new, create-only node enrollment",
    )
    PALANTIR_DATA_KEY: str = Field(
        default="",
        description="Fernet key(s), comma-separated, that encrypt secrets stored in the database. The first one encrypts, "
                    "all decrypt. Empty keeps the old plain-text storage. Losing it loses the stored host keys",
    )
    PALANTIR_API_PREVIOUS_TOKENS: str = Field(
        default="",
        description="Comma-separated role:token pairs of tokens being retired. They keep working for their role until "
                    "removed, so a token can be rotated without a moment where callers are refused",
    )
    CORS_ALLOWED_ORIGINS: str = Field(
        default="",
        description="Comma-separated explicit browser origins allowed to call the API",
    )

    @field_validator(
        "PALANTIR_API_READ_TOKEN",
        "PALANTIR_API_ANALYST_TOKEN",
        "PALANTIR_API_OPERATOR_TOKEN",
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

    @field_validator("COPILOT_LLM_URL")
    @classmethod
    def validate_model_url(cls, value: str) -> str:
        if not value:
            return value
        parts = urlsplit(value)
        try:
            host = parts.hostname
        except ValueError:
            host = None
        if parts.scheme not in ("http", "https") or not host or parts.username or parts.password or host in ("169.254.169.254", "fd00:ec2::254"):
            raise ValueError("COPILOT_LLM_URL must be an http(s) address without a login in it, and not the cloud metadata address")
        return value

    @field_validator("PALANTIR_DATA_KEY")
    @classmethod
    def validate_data_key(cls, value: str) -> str:
        try:
            if value.strip():
                from cryptography.fernet import Fernet  # lazy: only when a data key is configured

                for part in value.split(","):
                    if part.strip():
                        Fernet(part.strip().encode())
        except (ValueError, TypeError) as exc:
            raise ValueError("PALANTIR_DATA_KEY must be Fernet keys (url-safe base64, 32 bytes), separated by commas") from exc
        return value

    @property
    def previous_tokens(self) -> list[tuple[str, str]]:
        """(role, token) pairs from PALANTIR_API_PREVIOUS_TOKENS; checked when settings load."""
        pairs = (item.strip() for item in self.PALANTIR_API_PREVIOUS_TOKENS.split(",") if item.strip())
        return [tuple(pair.split(":", 1)) if ":" in pair else ("", pair) for pair in pairs]  # type: ignore[misc]

    @model_validator(mode="after")
    def validate_previous_tokens(self):
        current = {t for t in (self.PALANTIR_API_READ_TOKEN, self.PALANTIR_API_ANALYST_TOKEN, self.PALANTIR_API_OPERATOR_TOKEN,
                               self.PALANTIR_API_ADMIN_TOKEN, self.PALANTIR_API_ENROLL_TOKEN, self.AGENT_AUTH_TOKEN) if t}
        seen: set[str] = set()
        for role, token in self.previous_tokens:
            if role not in ("read", "analyst", "operator", "admin", "enroll"):
                raise ValueError("PALANTIR_API_PREVIOUS_TOKENS entries look like role:token, with a real role")
            if len(token) < 32 or any(char.isspace() for char in token):
                raise ValueError("A previous token must be at least 32 characters and contain no whitespace")
            if token in current or token in seen:
                raise ValueError("A previous token must be distinct from every current and other previous token")
            seen.add(token)
        return self

    @model_validator(mode="after")
    def validate_secrets_are_distinct(self):
        configured = [
            token
            for token in (
                self.PALANTIR_API_READ_TOKEN,
                self.PALANTIR_API_ANALYST_TOKEN,
                self.PALANTIR_API_OPERATOR_TOKEN,
                self.PALANTIR_API_ADMIN_TOKEN,
                self.PALANTIR_API_ENROLL_TOKEN,
                self.AGENT_AUTH_TOKEN,
            )
            if token
        ]
        if len(configured) != len(set(configured)):
            raise ValueError("Configured API and collector tokens must be distinct")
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

    PALANTIR_SUBNET: str = Field(
        default="10.213.77.0/24",
        description="The master's Docker network; proxies inside it may name the real caller",
    )

    API_RATE_LIMIT_PER_MINUTE: int = Field(
        default=1200, ge=0, le=100000,
        description="Per-client request ceiling per minute; 0 disables rate limiting",
    )

    HEARTBEAT_RATE_LIMIT_PER_MINUTE: int = Field(
        default=30, ge=0, le=100000, description="Address reports per caller per minute; a host sends one a minute. 0 disables",
    )
    STREAM_RATE_LIMIT_PER_MINUTE: int = Field(
        default=120, ge=0, le=100000, description="Streaming requests per caller per minute; a host sends a hello and about one batch a minute. 0 disables",
    )
    ENROLL_RATE_LIMIT_PER_MINUTE: int = Field(
        default=10, ge=0, le=100000, description="Host registrations per caller per minute. 0 disables",
    )
    FAILED_AUTH_LIMIT_PER_MINUTE: int = Field(
        default=20, ge=0, le=100000, description="Requests refused for a missing or wrong token, per caller per minute, before the caller is slowed down. 0 disables",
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
    ALLOW_SHARED_AGENT_TOKEN: bool = Field(
        default=True,
        description="Hosts without a key of their own are called, and their address reports checked, with AGENT_AUTH_TOKEN. "
                    "Set false once every host has its own key (the node list shows which still do not)",
    )
    ALERT_WEBHOOK_URL: str = Field(default="", description="New alerts and server problems are posted here as {\"text\"}; empty sends nothing")
    HEARTBEAT_PING_URL: str = Field(default="", description="Outside dead-man check, fetched every minute; it warns when PALANTIR stops")
    AGENT_CA_FILE: str = Field(
        default="",
        description="Optional CA bundle used to verify https collectors; empty uses the system trust store",
    )
    AUDIT_RETENTION_DAYS: int = Field(default=365, ge=30, le=3650, description="How long the audit trail is kept; the database refuses to delete rows younger than 30 days")
    METRICS_RETENTION_HOURS: int = Field(default=24, ge=1)
    LOG_RETENTION_DAYS: int = Field(default=7, ge=1)
    PCAP_STORAGE_DIR: Path = Field(default=Path("/var/lib/palantir-evidence"))
    PCAP_MAX_UPLOAD_MB: int = Field(default=200, ge=1, le=4096)
    PCAP_TRANSFER_TIMEOUT_SECONDS: int = Field(default=180, ge=10, le=3600)
    PCAP_ALERT_COOLDOWN_SECONDS: int = Field(default=900, ge=0, le=86400)
    # How much of the host's capture history an alert fetches, and when to fetch what happened next (0 = never).
    PCAP_ALERT_HISTORY_MINUTES: int = Field(default=15, ge=1, le=10080)
    PCAP_FOLLOWUP_SECONDS: int = Field(default=180, ge=0, le=1800)
    PCAP_EVIDENCE_RETENTION_DAYS: int = Field(default=30, ge=1, le=3650)
    PCAP_EVIDENCE_STORAGE_LIMIT_GB: int = Field(default=50, ge=1, le=4096)
    PCAP_MAX_TASKS_PER_CHILD: int = Field(default=8, ge=1, le=100)
    PCAP_TASK_SOFT_TIME_LIMIT: int = Field(default=600, ge=60, le=3600)
    PCAP_TASK_TIME_LIMIT: int = Field(default=900, ge=120, le=7200)
    PCAP_ARTIFACT_MAX_SIZE_MB: int = Field(default=10, ge=1, le=100)
    PCAP_ALLOWLIST_IPS: str = Field(default="")
    PCAP_ALLOWLIST_DOMAINS: str = Field(default="")
    ABUSEIPDB_API_KEY: str = Field(default="", description="Optional AbuseIPDB API key for IOC enrichment")
    OTX_API_KEY: str = Field(default="", description="Optional AlienVault OTX API key for IOC enrichment")
    GEOIP_ACCOUNT_ID: str = Field(default="", description="Free MaxMind account id: with the key, turns on country and network lookups")
    GEOIP_LICENSE_KEY: str = Field(default="", description="Free MaxMind license key for the GeoLite2 files")
    PCAP_ABUSEIPDB_MIN_CONFIDENCE: int = Field(
        default=75, ge=1, le=100, description="AbuseIPDB confidence at which an address counts as a threat"
    )
    MALWAREBAZAAR_API_KEY: str = Field(
        default="", description="Optional abuse.ch Auth-Key. Downloads the ThreatFox and URLhaus lists (nothing is sent) and sends SHA-256 hashes of rebuilt files to MalwareBazaar"
    )
    VIRUSTOTAL_API_KEY: str = Field(
        default="", description="Optional VirusTotal key; sends SHA-256 hashes of rebuilt files to VirusTotal"
    )
    PCAP_HASH_LOOKUP_ENABLED: bool = Field(
        default=True, description="False never sends file hashes to MalwareBazaar or VirusTotal, whatever keys are set"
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
    PCAP_DETECTION_RULES_ENABLED: bool = Field(
        default=True, description="Download the free ET Open rules daily and alert on the names they list"
    )
    PCAP_THREAT_INTEL_RATE_PER_MIN: int = Field(default=10, ge=1, le=60)
    NODE_REACHABLE_SECONDS: int = Field(default=180, ge=30)
    NODE_STALE_SECONDS: int = Field(default=900, ge=60)
    METRIC_STALE_SECONDS: int = Field(default=180, ge=60)
    WORKER_HEARTBEAT_STALE_SECONDS: int = Field(default=180, ge=60)

    model_config = SettingsConfigDict(
        env_file=".env",
        extra="ignore",
        # Docker secrets / mounted files: a file named like the setting holds its value; the environment still wins.
        secrets_dir="/run/secrets" if os.path.isdir("/run/secrets") else None,
    )


settings = Settings()
