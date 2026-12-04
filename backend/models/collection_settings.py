from datetime import datetime, timezone
from sqlalchemy import Column, DateTime, Integer, SmallInteger
from .base import Base

MIN_INTERVAL_SECONDS = 10  # matches the CHECK in sql/init.sql
MAX_INTERVAL_SECONDS = 120  # stays inside NODE_REACHABLE_SECONDS, so a host polled this slowly still shows reachable


class CollectionSettings(Base):
    """The single row (id 1) holding how often the fleet is polled."""
    __tablename__ = "collection_settings"

    id = Column(SmallInteger, primary_key=True, default=1)
    interval_seconds = Column(Integer, nullable=False, default=60)
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )
