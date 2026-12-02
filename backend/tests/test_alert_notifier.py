import logging
import smtplib
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, update

from core.config import settings
from core.database import get_sync_session
from main import app
from models.alert import AlertEvent, AlertIncident, AlertNotification, AppSetting
from models.node import MonitoredNode
from services import alert_notifier, mailer

PASSWORD = "smtp-secret-p4ssword"
ADMIN = "admin-token-" + "a" * 40
READ = "read-token-" + "r" * 40
BOSS = "boss@test.invalid"
T0 = datetime(2026, 1, 2, 3, 0, tzinfo=timezone.utc)
MINUTE = 60


@pytest.fixture(autouse=True)
def config(monkeypatch):
    for name, value in {
        "ALERT_EMAIL_ENABLED": True, "SMTP_HOST": "smtp.test", "SMTP_PORT": 587,
        "SMTP_USER": "alerts", "SMTP_PASSWORD": PASSWORD, "SMTP_USE_TLS": True, "SMTP_USE_SSL": False,
        "ALERT_EMAIL_FROM": "palantir@test.invalid", "ALERT_EMAIL_TO": BOSS,
        "PALANTIR_PUBLIC_URL": "https://palantir.test/", "PALANTIR_SETTINGS_KEY": "k" * 40, "NODE_STALE_SECONDS": 10**9,
        "ALERT_EMAIL_SUSTAIN_SECONDS": 180, "ALERT_EMAIL_FLAP_COUNT": 3, "ALERT_EMAIL_RESOLVE_SECONDS": 300,
        "ALERT_EMAIL_REMINDER_HOURS": 6, "ALERT_EMAIL_SUMMARY_SECONDS": 300, "ALERT_EMAIL_OWNER_MAX_PER_HOUR": 6,
        "PALANTIR_API_ADMIN_TOKEN": ADMIN, "PALANTIR_API_READ_TOKEN": READ, "PALANTIR_API_ENROLL_TOKEN": "",
    }.items():
        monkeypatch.setattr(settings, name, value)
    with get_sync_session() as session:  # the test database only (see conftest)
        session.execute(delete(AlertNotification))
        session.execute(delete(AlertIncident))
        session.execute(delete(AppSetting))
        session.execute(update(AlertEvent).values(email_processed_at=T0))
        session.commit()


@pytest.fixture
def outbox(monkeypatch):
    sent = []
    monkeypatch.setattr(alert_notifier, "send_email",
                        lambda to, subject, body, config: sent.append((to[0], subject, body)))
    return sent


@pytest.fixture
def smtp(monkeypatch):
    classes = {}
    for name in ("SMTP", "SMTP_SSL"):
        cls = MagicMock(name=name)
        cls.return_value.__enter__.return_value = cls.return_value
        monkeypatch.setattr(mailer.smtplib, name, cls)
        classes[name] = cls
    return classes


def node(owners=None):
    with get_sync_session() as session:
        row = MonitoredNode(hostname=f"mail-{uuid4().hex[:10]}", os_type="linux",
                            collector_url="http://10.0.0.1:20000", alert_emails=owners)
        session.add(row)
        session.commit()
        return row.id, row.hostname


def event(node_id, at, status="CRITICAL", name="high_cpu_utilization"):
    with get_sync_session() as session:
        session.add(AlertEvent(node_id=node_id, alert_name=name, chart="system.cpu", status=status,
                               value=97.5, units="%", investigation_id=42,
                               received_at=T0 + timedelta(seconds=at)))
        session.commit()


def tick(at):
    with get_sync_session() as session:
        return alert_notifier.run_alert_emails(session, T0 + timedelta(seconds=at))


def to(outbox, address):
    return [mail for mail in outbox if mail[0] == address]


def test_brief_spike_is_never_emailed(outbox):
    node_id, _ = node("owner@test.invalid")
    event(node_id, 0)
    tick(1)
    event(node_id, 60, "CLEAR")
    for at in (61, 400, 2000):
        tick(at)
    assert outbox == []


def test_sustained_problem_reaches_owner_first_then_admin_summary(outbox):
    node_id, hostname = node("Owner@test.invalid")
    event(node_id, 0)
    tick(179)
    assert outbox == []
    tick(180)
    assert [m[0] for m in outbox] == ["owner@test.invalid"]
    owner_body = outbox[0][2]
    assert hostname in owner_body and "CRITICAL now" in owner_body and "97.5 %" in owner_body
    assert "palantir.test" not in owner_body and "Investigation" not in owner_body
    tick(180 + 299)
    assert len(outbox) == 1
    tick(180 + 300)
    summary = to(outbox, BOSS)[0][2]
    assert f"https://palantir.test/?node={node_id}" in summary and "Investigation ID: 42" in summary
    for at in range(600, 3600, 300):
        tick(at)
    assert len(outbox) == 2  # no repeats while it simply stays critical


def test_flapping_is_one_unstable_incident_then_one_resolved_email(outbox):
    node_id, _ = node("owner@test.invalid")
    for start in range(0, 20 * MINUTE, 2 * MINUTE):  # ten 1-minute spikes, none sustained
        event(node_id, start)
        tick(start + 1)
        event(node_id, start + MINUTE, "WARNING")
        tick(start + MINUTE + 1)
    owner = to(outbox, "owner@test.invalid")
    assert len(owner) == 1 and "(unstable)" in owner[0][2]
    tick(19 * MINUTE + 300)
    tick(19 * MINUTE + 900)
    owner = to(outbox, "owner@test.invalid")
    assert len(owner) == 2 and owner[1][1].endswith("resolved")
    assert "became critical 10 times, about 10 min critical" in owner[1][2]


def test_one_owner_reminder_after_six_hours(outbox):
    node_id, _ = node("owner@test.invalid")
    event(node_id, 0)
    tick(180)
    for at in (3600, 6 * 3600 + 179, 6 * 3600 + 180, 13 * 3600, 20 * 3600):
        tick(at)
    owner = to(outbox, "owner@test.invalid")
    assert len(owner) == 2 and "STILL OPEN" in owner[1][2]


def test_a_fleet_storm_is_grouped(outbox):
    owners = [f"o{i}@test.invalid" for i in range(10)]
    for owner in owners:
        node_id, _ = node(owner)
        event(node_id, 0)
        event(node_id, 0, name="ram_in_use")
    tick(180)
    tick(480)
    assert sorted(m[0] for m in outbox) == sorted(owners + [BOSS])
    assert "NEW CRITICAL PROBLEMS (20)" in to(outbox, BOSS)[0][2]


def test_later_admin_summaries_list_what_is_still_open(outbox):
    first, first_name = node()
    event(first, 0)
    tick(180)
    tick(480)
    second, _ = node()
    event(second, 600)
    tick(780)
    tick(1080)
    summary = outbox[-1][2]
    assert "NEW CRITICAL PROBLEMS (1)" in summary and "STILL OPEN (1)" in summary and first_name in summary


def test_owner_limit_holds_back_and_then_combines(outbox, monkeypatch):
    monkeypatch.setattr(settings, "ALERT_EMAIL_OWNER_MAX_PER_HOUR", 2)
    node_id, _ = node("owner@test.invalid")
    for index in range(4):
        event(node_id, index * 200, name=f"alert_{index}")
        tick(index * 200 + 180)
    assert len(to(outbox, "owner@test.invalid")) == 2
    tick(3600 + 400)
    owner = to(outbox, "owner@test.invalid")
    assert len(owner) == 3 and "alert_2" in owner[2][2] and "alert_3" in owner[2][2]


def test_admin_who_owns_the_host_gets_only_the_summary(outbox):
    node_id, _ = node(BOSS)
    event(node_id, 0)
    tick(180)
    tick(480)
    assert [m[0] for m in outbox] == [BOSS]


def test_a_removed_owner_is_not_emailed(outbox):
    node_id, _ = node("owner@test.invalid")
    event(node_id, 0)
    tick(180)
    with get_sync_session() as session:
        session.get(MonitoredNode, node_id).alert_emails = None
        session.commit()
    event(node_id, 200, "CLEAR")
    tick(600)
    assert len(to(outbox, "owner@test.invalid")) == 1


def test_silent_host_is_flagged(outbox, monkeypatch):
    monkeypatch.setattr(settings, "NODE_STALE_SECONDS", 900)
    node_id, _ = node("owner@test.invalid")
    with get_sync_session() as session:
        session.get(MonitoredNode, node_id).last_seen_at = T0 - timedelta(hours=1)
        session.commit()
    event(node_id, 0)
    tick(180)
    assert "No data from this host" in outbox[0][2]


@pytest.mark.parametrize("status", ["WARNING", "CLEAR"])
def test_non_critical_events_send_nothing(outbox, status):
    node_id, _ = node("owner@test.invalid")
    event(node_id, 0, status)
    tick(600)
    tick(1200)
    assert outbox == []


def test_turning_email_on_does_not_replay_old_alerts(outbox, monkeypatch):
    node_id, _ = node("owner@test.invalid")
    event(node_id, 0)
    monkeypatch.setattr(settings, "ALERT_EMAIL_ENABLED", False)
    tick(600)
    monkeypatch.setattr(settings, "ALERT_EMAIL_ENABLED", True)
    tick(900)
    tick(1500)
    assert outbox == []


def test_failed_delivery_stays_pending_and_backs_off(smtp, caplog):
    node_id, _ = node("owner@test.invalid")
    event(node_id, 0)
    client = smtp["SMTP"].return_value
    client.send_message.side_effect = smtplib.SMTPServerDisconnected(PASSWORD)
    with caplog.at_level(logging.DEBUG):
        assert tick(180) == 0
    assert PASSWORD not in caplog.text
    client.send_message.side_effect = None
    assert tick(200) == 0  # still backing off
    assert tick(241) == 1


def test_bad_password_pauses_every_recipient(smtp, caplog):
    for owner in ("a@test.invalid", "b@test.invalid"):
        event(node(owner)[0], 0)
    client = smtp["SMTP"].return_value
    client.login.side_effect = smtplib.SMTPAuthenticationError(535, PASSWORD.encode())
    with caplog.at_level(logging.DEBUG):
        for at in (180, 240, 600):
            tick(at)
    assert client.login.call_count == 1 and PASSWORD not in caplog.text
    client.login.side_effect = None
    assert tick(180 + 901) == 3


def test_one_refused_address_does_not_block_the_others(smtp):
    for owner in ("bad@test.invalid", "good@test.invalid"):
        event(node(owner)[0], 0)
    client = smtp["SMTP"].return_value

    def send(message):
        if message["To"] == "bad@test.invalid":
            raise smtplib.SMTPRecipientsRefused({})

    client.send_message.side_effect = send
    assert tick(180) == 1


def test_starttls_verifies_certificates(smtp):
    mailer.send_email(["a@test.invalid"], "subject", "body", mailer.load_config(None))
    client = smtp["SMTP"].return_value
    assert smtp["SMTP"].call_args.kwargs["timeout"] == 10
    assert client.starttls.call_args.kwargs["context"].check_hostname is True
    client.login.assert_called_once_with("alerts", PASSWORD)


def test_ssl_mode_and_header_injection(smtp, monkeypatch):
    monkeypatch.setattr(settings, "SMTP_USE_SSL", True)
    mailer.send_email(["a@test.invalid"], "line one\r\nBcc: evil@test.invalid", "body",
                      mailer.load_config(None))
    client = smtp["SMTP_SSL"].return_value
    smtp["SMTP"].assert_not_called()
    client.starttls.assert_not_called()
    message = client.send_message.call_args.args[0]
    assert message["Bcc"] is None and "\n" not in message["Subject"]


def test_a_caller_can_supply_its_own_credentials(smtp):
    config = mailer.SmtpConfig(host="other.test", port=2525, sender="app@test.invalid",
                               user="app", password="other-secret")
    mailer.send_email(["a@test.invalid"], "subject", "body", config)
    assert smtp["SMTP"].call_args.args == ("other.test", 2525)
    smtp["SMTP"].return_value.login.assert_called_once_with("app", "other-secret")
    assert "other-secret" not in repr(config)


def test_task_is_scheduled_and_routed_to_a_consumed_queue(outbox):
    from workers.celery_app import celery_app

    name = alert_notifier.process_alert_emails.name
    assert name in {entry["task"] for entry in celery_app.conf.beat_schedule.values()}
    assert celery_app.amqp.router.route({}, name)["queue"].name == "default"
    assert alert_notifier.process_alert_emails.run() == 0


async def _call(method, path, token, **kwargs):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        return await client.request(method, f"/api/v1/settings/notifications{path}",
                                    headers={"Authorization": f"Bearer {token}"}, **kwargs)


async def test_status_and_test_endpoint_hide_the_password(smtp, caplog):
    status = await _call("GET", "", READ)
    assert status.status_code == 200 and status.json()["recipients"] == [BOSS]
    assert PASSWORD not in status.text and PASSWORD not in repr(settings)
    assert (await _call("POST", "/test", READ)).status_code == 403
    smtp["SMTP"].assert_not_called()
    assert (await _call("POST", "/test", ADMIN)).json() == {"delivered": True, "error": None}
    smtp["SMTP"].return_value.login.side_effect = smtplib.SMTPAuthenticationError(535, PASSWORD.encode())
    with caplog.at_level(logging.DEBUG):
        failed = await _call("POST", "/test", ADMIN)
    assert failed.json() == {"delivered": False, "error": "SMTP authentication failed (code 535)"}
    assert PASSWORD not in failed.text and PASSWORD not in caplog.text


async def test_only_an_admin_can_set_valid_node_owners():
    node_id, _ = node()
    path = f"/nodes/{node_id}"
    assert (await _call("PUT", path, READ, json={"emails": ["a@test.invalid"]})).status_code == 403
    for bad in (["nope"], ["a@test.invalid,b@test.invalid"], ["a@test.invalid\r\nBcc: x@test.invalid"],
                [f"a{i}@test.invalid" for i in range(6)]):
        assert (await _call("PUT", path, ADMIN, json={"emails": bad})).status_code == 422, bad
    saved = await _call("PUT", path, ADMIN, json={"emails": [" A@test.invalid ", "a@test.invalid"]})
    assert saved.json()["emails"] == ["a@test.invalid"]
    listed = (await _call("GET", "", READ)).json()["nodes"]
    assert {"id": node_id, "emails": ["a@test.invalid"]}.items() <= next(n for n in listed if n["id"] == node_id).items()


async def test_a_recipient_saved_in_the_dashboard_replaces_the_env_one(outbox, smtp):
    body = {"emails": ["New@test.invalid"]}
    assert (await _call("PUT", "/recipients", READ, json=body)).status_code == 403
    assert (await _call("PUT", "/recipients", ADMIN, json={"emails": ["nope"]})).status_code == 422
    assert (await _call("PUT", "/recipients", ADMIN, json=body)).json() == {"emails": ["new@test.invalid"]}
    assert (await _call("GET", "", READ)).json()["recipients"] == ["new@test.invalid"]

    await _call("POST", "/test", ADMIN)
    assert smtp["SMTP"].return_value.send_message.call_args.args[0]["To"] == "new@test.invalid"
    event(node()[0], 0)
    tick(180)
    tick(480)
    assert [m[0] for m in outbox] == ["new@test.invalid"]

    await _call("PUT", "/recipients", ADMIN, json={"emails": []})  # cleared means nobody, not the .env one
    assert (await _call("POST", "/test", ADMIN)).status_code == 400


NEW_SENDER = {"email": "Sender@test.invalid", "password": "abcd efgh ijkl mnop"}
APP_PASSWORD = "abcdefghijklmnop"


async def test_saved_sender_is_encrypted_hidden_and_used(smtp, caplog):
    assert (await _call("PUT", "/sender", READ, json=NEW_SENDER)).status_code == 403
    with caplog.at_level(logging.DEBUG):
        saved = await _call("PUT", "/sender", ADMIN, json=NEW_SENDER)
    assert saved.status_code == 200
    status = await _call("GET", "", READ)
    assert status.json()["from_address"] == "sender@test.invalid" and status.json()["sender_saved"]
    with get_sync_session() as session:
        stored = session.get(AppSetting, "smtp_sender").value
    for text in (stored, saved.text, status.text, caplog.text):
        assert APP_PASSWORD not in text and "abcd efgh" not in text

    assert (await _call("POST", "/test", ADMIN)).json()["delivered"]
    client = smtp["SMTP"].return_value
    assert smtp["SMTP"].call_args.args == ("smtp.gmail.com", 587)
    client.starttls.assert_called()
    client.login.assert_called_with("sender@test.invalid", APP_PASSWORD)
    assert client.send_message.call_args.args[0]["From"] == "sender@test.invalid"

    client.reset_mock()
    event(node()[0], 0)
    tick(180)
    tick(480)
    client.login.assert_called_with("sender@test.invalid", APP_PASSWORD)


async def test_a_saved_password_cannot_be_redirected_elsewhere():
    assert (await _call("PUT", "/sender", ADMIN, json={"email": "a@test.invalid"})).status_code == 422
    await _call("PUT", "/sender", ADMIN, json=NEW_SENDER)
    keep = {"email": NEW_SENDER["email"]}
    assert (await _call("PUT", "/sender", ADMIN, json=keep)).status_code == 200
    for change in ({"host": "evil.test.invalid"}, {"port": 2525}, {"login": "someone-else"},
                   {"email": "other@test.invalid"}):
        assert (await _call("PUT", "/sender", ADMIN, json={**keep, **change})).status_code == 422, change
    for bad in ({"email": "nope"}, {"host": "bad host"}, {"password": "p" * 300}):
        response = await _call("PUT", "/sender", ADMIN, json={**NEW_SENDER, **bad})
        assert response.status_code == 422 and APP_PASSWORD not in response.text and "ppppp" not in response.text


@pytest.mark.parametrize("key", ["", "different-key-" * 4])
async def test_a_lost_key_keeps_emails_waiting_and_never_uses_another_account(smtp, monkeypatch, key):
    await _call("PUT", "/sender", ADMIN, json=NEW_SENDER)
    event(node()[0], 0)
    tick(180)
    monkeypatch.setattr(settings, "PALANTIR_SETTINGS_KEY", key)
    assert tick(480) == 0
    smtp["SMTP"].assert_not_called()
    status = (await _call("GET", "", READ)).json()
    assert not status["configured"] and "PALANTIR_SETTINGS_KEY" in status["sender_error"]
    assert (await _call("POST", "/test", ADMIN)).status_code == 400
    monkeypatch.setattr(settings, "PALANTIR_SETTINGS_KEY", "k" * 40)
    assert tick(500) == 1


async def test_saving_without_a_key_is_refused(monkeypatch):
    monkeypatch.setattr(settings, "PALANTIR_SETTINGS_KEY", "")
    response = await _call("PUT", "/sender", ADMIN, json=NEW_SENDER)
    assert response.status_code == 503 and APP_PASSWORD not in response.text
