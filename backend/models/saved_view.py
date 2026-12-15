from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, DateTime, Integer, String, UniqueConstraint, text
from sqlalchemy.dialects.postgresql import JSONB

from .base import Base


class SavedView(Base):
    """A named set of filters on one table of the analysis. Personal to its owner unless shared."""

    __tablename__ = "saved_views"

    id = Column(Integer, primary_key=True)
    owner = Column(String(128), nullable=False)
    name = Column(String(64), nullable=False)
    tab = Column(String(32), nullable=False)
    filters = Column(JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb"))
    shared = Column(Boolean, nullable=False, default=False, server_default="false")
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))

    __table_args__ = (UniqueConstraint("owner", "tab", "name", name="uq_saved_views_owner_tab_name"),)
