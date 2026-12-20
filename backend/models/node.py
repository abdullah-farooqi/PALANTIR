from datetime import datetime, timezone
from sqlalchemy import BigInteger, Column, Float, Integer, String, Boolean, DateTime
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import relationship
from core.crypto import EncryptedString
from .base import Base


class MonitoredNode(Base):
    __tablename__ = "monitored_nodes"

    id = Column(Integer, primary_key=True, autoincrement=True)
    machine_id = Column(String, nullable=True, unique=True, index=True)
    hostname = Column(String, nullable=False, index=True)
    collector_url = Column(String, nullable=True)
    # The key this host's collector answers to; None means the shared AGENT_AUTH_TOKEN.
    agent_token = Column(EncryptedString, nullable=True)  # encrypted when PALANTIR_DATA_KEY is set
    capabilities = Column(JSONB, nullable=True)
    # Packet history this host keeps, set in Settings; None means the default (15 minutes, 300 MB).
    pcap_history_minutes = Column(Integer, nullable=True)
    pcap_max_size_mb = Column(Integer, nullable=True)
    os_type = Column(String, nullable=False, default="linux")
    active = Column(Boolean, nullable=False, default=True)
    # Enrolled itself with the install token and waits for an admin; such a host is never active.
    pending_approval = Column(Boolean, nullable=False, default=False)
    context_count = Column(Integer, nullable=True)
    alert_count = Column(Integer, nullable=True)
    registered_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    last_seen_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    last_collection_at = Column(DateTime(timezone=True), nullable=True)
    collector_version = Column(String(32), nullable=True)
    # The collector's clock minus this server's, measured on each poll; the error is that poll's round trip.
    clock_offset_seconds = Column(Float, nullable=True)
    clock_offset_error_ms = Column(Integer, nullable=True)
    # Timestamp of the newest accepted address report; older (replayed) reports are refused.
    heartbeat_ts = Column(BigInteger, nullable=True)

    @property
    def uses_shared_key(self) -> bool:
        """True while this host answers to the shared AGENT_AUTH_TOKEN instead of a key of its own."""
        return self.agent_token is None

    # Relationships
    snapshots = relationship("MetricSnapshot", back_populates="node", cascade="all, delete-orphan")
    anomaly_events = relationship("AnomalyEvent", back_populates="node", cascade="all, delete-orphan")
    alert_events = relationship("AlertEvent", back_populates="node", cascade="all, delete-orphan")
    investigations = relationship("AgentInvestigation", back_populates="node", cascade="all, delete-orphan")
