from datetime import datetime, timezone
from sqlalchemy import BigInteger, Column, DateTime, Integer, String, Text
from .base import Base


class AuditLog(Base):
    """One row per change, refusal or evidence download. Never updated; see sql/migrations/20261212_audit_log.sql."""

    __tablename__ = "audit_log"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    actor = Column(Text, nullable=True)
    role = Column(String(16), nullable=True)
    client_ip = Column(Text, nullable=True)
    method = Column(String(8), nullable=False)
    route = Column(Text, nullable=False)
    target = Column(Text, nullable=True)
    status = Column(Integer, nullable=False)
