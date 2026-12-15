from datetime import datetime, timezone
from sqlalchemy import BigInteger, Boolean, Column, Integer, String, Text, DateTime, ForeignKey, CheckConstraint, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import relationship
from .base import Base


class AgentInvestigation(Base):
    __tablename__ = "agent_investigations"

    id = Column(Integer, primary_key=True, autoincrement=True)
    node_id = Column(Integer, ForeignKey("monitored_nodes.id", ondelete="CASCADE"), nullable=False)
    job_id = Column(String(64), nullable=True, unique=True)
    queued_at = Column(DateTime(timezone=True), nullable=True, default=lambda: datetime.now(timezone.utc))
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    trigger_type = Column(String, nullable=False)  # anomaly, alert, manual
    trigger_id = Column(Integer, nullable=True)     # anomaly_events.id or alert_events.id
    status = Column(String, nullable=False, default="queued")
    progress = Column(Integer, nullable=False, default=0)
    queue_delay_ms = Column(Integer, nullable=True)
    error_code = Column(String(64), nullable=True)
    error_message = Column(Text, nullable=True)
    summary = Column(Text, nullable=True)
    raw_output = Column(JSONB, nullable=True)
    # The alert timeline, saved once its window closes: host samples are deleted after a day.
    timeline = Column(JSONB(none_as_null=True), nullable=True)
    # The one internal record per host that holds captures taken by hand; never shown as an investigation.
    is_workspace = Column(Boolean, nullable=False, default=False, server_default="false")

    # Who is working it and where it stands. The analysts' notes live in investigation_comments.
    case_status = Column(String(16), nullable=False, default="new", server_default="new")
    assignee = Column(String(64), nullable=True)
    tags = Column(JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb"))

    __table_args__ = (
        CheckConstraint("progress >= 0 AND progress <= 100", name="ck_investigation_progress"),
        CheckConstraint("case_status IN ('new', 'in_progress', 'closed')", name="ck_investigation_case_status"),
    )

    node = relationship("MonitoredNode", back_populates="investigations")


class InvestigationComment(Base):
    """One note an analyst wrote on an investigation. Notes are never edited."""

    __tablename__ = "investigation_comments"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    investigation_id = Column(Integer, ForeignKey("agent_investigations.id", ondelete="CASCADE"), nullable=False)
    author = Column(String(128), nullable=True)
    body = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class InvestigationPin(Base):
    """A finding an analyst pinned to the case. The snapshot is a copy, so re-running or purging an analysis keeps it."""

    __tablename__ = "investigation_pins"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    investigation_id = Column(Integer, ForeignKey("agent_investigations.id", ondelete="CASCADE"), nullable=False)
    kind = Column(String(16), nullable=False)
    label = Column(String(200), nullable=False)
    snapshot = Column(JSONB, nullable=False, default=dict)
    author = Column(String(128), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
