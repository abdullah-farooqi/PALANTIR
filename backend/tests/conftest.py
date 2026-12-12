import re
from pathlib import Path

import pytest
from sqlalchemy.engine import make_url

from core.config import settings

# Tests must never write to the database or task queue the running stack uses:
# their fake hosts and investigations would appear in the UI and be polled.
# Set before core.database and the Celery app are imported, as both read these at import.
_LIVE = make_url(settings.SYNC_DATABASE_URL)
TEST_DATABASE = _LIVE.database if _LIVE.database.endswith("_test") else f"{_LIVE.database}_test"
settings.SYNC_DATABASE_URL = _LIVE.set(database=TEST_DATABASE).render_as_string(hide_password=False)
settings.DATABASE_URL = make_url(settings.DATABASE_URL).set(database=TEST_DATABASE).render_as_string(hide_password=False)
TEST_REDIS_INDEX = 15  # shortcut: assumes the live stack does not use Redis database 15
settings.REDIS_URL = re.sub(r"/\d*$", "", settings.REDIS_URL) + f"/{TEST_REDIS_INDEX}"

from core.database import sync_engine  # noqa: E402

SQL_DIR = Path(__file__).resolve().parents[2] / "sql"


def _run_script(path: Path) -> None:
    """Whole file in one call: splitting on ";" breaks DO $$ ... $$ blocks."""
    raw = sync_engine.raw_connection()
    try:
        with raw.cursor() as cursor:
            cursor.execute(path.read_text())
        raw.commit()
    finally:
        raw.close()


@pytest.fixture(scope="session", autouse=True)
def initialize_test_database():
    """Create the separate test database and its schema, and empty the test task queue."""
    import psycopg
    from psycopg import sql
    from redis import Redis

    with psycopg.connect(_LIVE.set(drivername="postgresql").render_as_string(hide_password=False),
                         autocommit=True) as admin:
        if not admin.execute("SELECT 1 FROM pg_database WHERE datname = %s", (TEST_DATABASE,)).fetchone():
            admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(TEST_DATABASE)))
    with sync_engine.connect() as conn:
        fresh = conn.exec_driver_sql("SELECT to_regclass('public.monitored_nodes')").scalar() is None
    if fresh:
        _run_script(SQL_DIR / "init.sql")
    for migration in sorted((SQL_DIR / "migrations").glob("*.sql")):
        _run_script(migration)  # all are idempotent; the master setup applies them the same way
    client = Redis.from_url(settings.REDIS_URL)
    client.flushdb()
    client.close()


@pytest.fixture(autouse=True)
def named_rate_limits_off(monkeypatch):
    """Tests share one caller address; the named limits are switched on only by tests/test_rate_limits.py."""
    from core import request_guards
    from core.config import settings

    for name in ("HEARTBEAT_RATE_LIMIT_PER_MINUTE", "ENROLL_RATE_LIMIT_PER_MINUTE", "FAILED_AUTH_LIMIT_PER_MINUTE"):
        monkeypatch.setattr(settings, name, 0)
    request_guards.bucket_limiter.hits.clear()


@pytest.fixture(autouse=True)
def no_live_query_model(monkeypatch):
    """Tests must never call a model the operator has configured."""
    from core.config import settings

    monkeypatch.setattr(settings, "COPILOT_LLM_URL", "")
    monkeypatch.setattr(settings, "PCAP_THREAT_FEEDS_ENABLED", False)
    monkeypatch.setattr(settings, "PCAP_DETECTION_RULES_ENABLED", False)
    monkeypatch.setattr(settings, "ABUSEIPDB_API_KEY", "")
    monkeypatch.setattr(settings, "OTX_API_KEY", "")
    monkeypatch.setattr(settings, "MALWAREBAZAAR_API_KEY", "")
    monkeypatch.setattr(settings, "VIRUSTOTAL_API_KEY", "")
