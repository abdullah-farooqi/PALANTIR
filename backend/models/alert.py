from datetime import datetime, timezone
from sqlalchemy import Column, BigInteger, Integer, String, Float, Boolean, DateTime, ForeignKey
from sqlalchemy.orm import relationship
from .base import Base


class AlertEvent(Base):
    __tablename__ = "alert_events"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    node_id = Column(Integer, ForeignKey("monitored_nodes.id", ondelete="CASCADE"), nullable=False)
    received_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    event_at = Column(DateTime(timezone=True), nullable=True)
    alert_name = Column(String, nullable=False)
    chart = Column(String, nullable=False)
    status = Column(String, nullable=False)  # WARNING, CRITICAL, CLEAR
    value = Column(Float, nullable=True)
    units = Column(String, nullable=True)
    triggered_agent = Column(Boolean, nullable=False, default=False)  # legacy; no longer exposed
    investigation_id = Column(Integer, nullable=True)
    acknowledged_at = Column(DateTime(timezone=True), nullable=True)
    email_processed_at = Column(DateTime(timezone=True), nullable=True)

    node = relationship("MonitoredNode", back_populates="alert_events")


class AlertIncident(Base):
    """One ongoing problem (host + alert + chart), however often it flips."""

    __tablename__ = "alert_incidents"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    node_id = Column(Integer, ForeignKey("monitored_nodes.id", ondelete="CASCADE"), nullable=False)
    alert_name = Column(String, nullable=False)
    chart = Column(String, nullable=False)
    first_event_id = Column(BigInteger, nullable=False)
    opened_at = Column(DateTime(timezone=True), nullable=False)
    critical_since = Column(DateTime(timezone=True))
    recovered_at = Column(DateTime(timezone=True))
    confirmed_at = Column(DateTime(timezone=True))
    resolved_at = Column(DateTime(timezone=True))
    critical_seconds = Column(Integer, nullable=False, default=0)
    spikes = Column(Integer, nullable=False, default=1)
    last_value = Column(Float)
    units = Column(String)


class AlertNotification(Base):
    __tablename__ = "alert_notifications"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    incident_id = Column(BigInteger, ForeignKey("alert_incidents.id", ondelete="CASCADE"), nullable=False)
    recipient = Column(String, nullable=False)
    audience = Column(String, nullable=False)  # owner, admin
    kind = Column(String, nullable=False)  # opened, reminder, resolved
    created_at = Column(DateTime(timezone=True), nullable=False)
    sent_at = Column(DateTime(timezone=True))
    attempts = Column(Integer, nullable=False, default=0)
    next_attempt_at = Column(DateTime(timezone=True))


class AppSetting(Base):
    __tablename__ = "app_settings"

    key = Column(String, primary_key=True)
    value = Column(String, nullable=False)
