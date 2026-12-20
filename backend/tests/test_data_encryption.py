"""Host keys are encrypted in the database when PALANTIR_DATA_KEY is set, and plain text from before still reads."""
import uuid

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import text

from core import crypto
from core.config import Settings, settings
from core.database import get_sync_session
from models.node import MonitoredNode

TOKEN = "host-key-" + "k" * 40


@pytest.fixture
def data_key(monkeypatch):
    key = Fernet.generate_key().decode()
    monkeypatch.setattr(settings, "PALANTIR_DATA_KEY", key)
    return key


@pytest.fixture(autouse=True)
def clean_up():
    with get_sync_session() as session:
        before = session.execute(text("SELECT id, agent_token FROM monitored_nodes")).all()
    yield
    with get_sync_session() as session:  # rows left encrypted would not read in other tests
        session.execute(text("DELETE FROM monitored_nodes WHERE hostname LIKE 'enc-%'"))
        for node_id, token in before:  # one test encrypts every stored key: put the others back
            session.execute(text("UPDATE monitored_nodes SET agent_token = :token WHERE id = :id AND agent_token IS DISTINCT FROM :token"),
                            {"token": token, "id": node_id})
        session.commit()


def _insert(token):
    with get_sync_session() as session:
        node = MonitoredNode(hostname=f"enc-{uuid.uuid4().hex[:8]}", machine_id=uuid.uuid4().hex, agent_token=token,
                             collector_url="http://10.9.7.1:20000", os_type="linux", active=True)
        session.add(node)
        session.commit()
        return node.id


def _stored(node_id):
    with get_sync_session() as session:
        return session.execute(text("SELECT agent_token FROM monitored_nodes WHERE id = :i"), {"i": node_id}).scalar()


def _loaded(node_id):
    with get_sync_session() as session:
        return session.get(MonitoredNode, node_id).agent_token


def test_a_host_key_is_stored_encrypted_and_read_back_whole(data_key):
    node_id = _insert(TOKEN)
    assert _stored(node_id).startswith("enc:v1:") and TOKEN not in _stored(node_id)
    assert _loaded(node_id) == TOKEN


def test_a_key_saved_before_encryption_was_turned_on_still_reads(monkeypatch):
    monkeypatch.setattr(settings, "PALANTIR_DATA_KEY", "")
    node_id = _insert(TOKEN)
    assert _stored(node_id) == TOKEN  # no data key: stored as it always was
    monkeypatch.setattr(settings, "PALANTIR_DATA_KEY", Fernet.generate_key().decode())
    assert _loaded(node_id) == TOKEN


def test_no_key_means_no_host_key_is_lost_or_invented(data_key):
    assert _loaded(_insert(None)) is None


def test_a_stored_encrypted_key_cannot_be_read_without_the_data_key(data_key, monkeypatch):
    node_id = _insert(TOKEN)
    monkeypatch.setattr(settings, "PALANTIR_DATA_KEY", "")
    with pytest.raises(crypto.DataKeyMissing, match="PALANTIR_DATA_KEY"):
        _loaded(node_id)


def test_the_wrong_data_key_is_refused_not_guessed(data_key, monkeypatch):
    node_id = _insert(TOKEN)
    monkeypatch.setattr(settings, "PALANTIR_DATA_KEY", Fernet.generate_key().decode())
    with pytest.raises(crypto.DataKeyMissing):
        _loaded(node_id)


def test_the_data_key_can_be_rotated_by_listing_the_new_one_first(data_key, monkeypatch):
    node_id = _insert(TOKEN)
    newer = Fernet.generate_key().decode()
    monkeypatch.setattr(settings, "PALANTIR_DATA_KEY", f"{newer},{data_key}")
    assert _loaded(node_id) == TOKEN


def test_encrypting_what_is_already_stored_is_safe_to_repeat(monkeypatch):
    monkeypatch.setattr(settings, "PALANTIR_DATA_KEY", "")
    node_id = _insert(TOKEN)
    monkeypatch.setattr(settings, "PALANTIR_DATA_KEY", Fernet.generate_key().decode())
    with get_sync_session() as session:
        first = crypto.encrypt_stored_host_keys(session)
        second = crypto.encrypt_stored_host_keys(session)
    assert first >= 1 and second == 0
    assert _stored(node_id).startswith("enc:v1:") and _loaded(node_id) == TOKEN


@pytest.mark.parametrize("bad", ["not-a-key", Fernet.generate_key().decode() + ",nope"])
def test_a_malformed_data_key_stops_startup(bad):
    with pytest.raises(ValueError, match="PALANTIR_DATA_KEY"):
        Settings(_env_file=None, PALANTIR_DATA_KEY=bad)


@pytest.mark.asyncio
async def test_a_wrong_data_key_is_a_clear_503_not_a_bare_500(data_key, monkeypatch):
    import httpx

    from main import app

    _insert(TOKEN)
    monkeypatch.setattr(settings, "PALANTIR_API_READ_TOKEN", "read-token-" + "r" * 40)
    monkeypatch.setattr(settings, "PALANTIR_DATA_KEY", Fernet.generate_key().decode())
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/api/v1/nodes", headers={"Authorization": "Bearer " + "read-token-" + "r" * 40})
    assert response.status_code == 503
    assert "PALANTIR_DATA_KEY" in response.json()["detail"] and TOKEN not in response.text


def test_the_startup_check_names_the_problem_in_the_log(data_key, monkeypatch, caplog):
    import main

    _insert(TOKEN)
    monkeypatch.setattr(settings, "PALANTIR_DATA_KEY", Fernet.generate_key().decode())
    with caplog.at_level("CRITICAL"):
        main.protect_stored_host_keys()
    assert any("PALANTIR_DATA_KEY" in record.getMessage() for record in caplog.records)
