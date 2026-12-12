"""The screens may only show what the server really does."""

import re
from datetime import datetime, timezone
from uuid import UUID, uuid4

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select

from core.api_auth import get_api_role
from core.database import async_engine, get_sync_session
from main import app
from models.alert import AlertEvent
from models.node import MonitoredNode
from models.threshold import SystemAlertThreshold


@pytest.fixture
async def api():
    role = {"value": "admin"}
    app.dependency_overrides[get_api_role] = lambda: role["value"]
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        client.role = role
        yield client
    app.dependency_overrides.pop(get_api_role, None)
    await async_engine.dispose()


@pytest.fixture
def alert():
    with get_sync_session() as session:
        node = MonitoredNode(hostname=f"truth-{uuid4().hex[:8]}", os_type="linux", active=True,
                             collector_url="http://10.99.0.2:20000")
        session.add(node)
        session.flush()
        row = AlertEvent(node_id=node.id, alert_name="high_cpu_utilization", chart="system.cpu", status="CRITICAL",
                         value=99.0, units="%", received_at=datetime.now(timezone.utc))
        session.add(row)
        session.commit()
        ids = (node.id, row.id, node.hostname)
    yield ids
    with get_sync_session() as session:
        session.execute(delete(MonitoredNode).where(MonitoredNode.id == ids[0]))
        session.commit()


async def test_rules_are_the_ones_really_evaluated_and_follow_the_stored_thresholds(api):
    rules = (await api.get("/api/v1/events/rules")).json()["rules"]
    with get_sync_session() as session:
        cpu = session.get(SystemAlertThreshold, "cpu")
        expected = f">= {cpu.critical_val:g}{cpu.units}"

    ids = {rule["id"] for rule in rules}
    assert next(r for r in rules if r["id"] == "threshold-cpu-critical")["condition"] == expected
    assert not any("ebpf" in i.lower() or "c2" in i for i in ids)
    assert {"threshold-disk-warning", "threshold-packets-critical", "threshold-half_open-warning"} <= ids
    assert {r["category"] for r in rules} == {"system", "network", "anomaly", "capture"}


async def test_acknowledge_is_stored_counts_only_real_alerts_and_needs_admin(api, alert):
    node_id, alert_id, _name = alert
    response = await api.post("/api/v1/events/acknowledge", json={"event_ids": [alert_id, 999999999]})
    assert response.json() == {"acknowledged_count": 1, "event_ids": [alert_id], "status": "acknowledged"}

    items = (await api.get("/api/v1/events", params={"node_id": node_id})).json()["items"]
    first = items[0]["acknowledged_at"]
    assert first
    await api.post("/api/v1/events/acknowledge", json={"event_ids": [alert_id]})
    assert (await api.get("/api/v1/events", params={"node_id": node_id})).json()["items"][0]["acknowledged_at"] == first

    api.role["value"] = "read"
    assert (await api.post("/api/v1/events/acknowledge", json={"event_ids": [alert_id]})).status_code == 403


async def test_thresholds_need_admin_reject_inverted_levels_and_say_which_are_checked(api):
    rows = {r["id"]: r for r in (await api.get("/api/v1/settings/thresholds")).json()}
    assert all(row["evaluated"] for row in rows.values())
    body = {"warning_val": rows["cpu"]["warning_val"], "critical_val": rows["cpu"]["critical_val"]}

    assert (await api.put("/api/v1/settings/thresholds/cpu", json={"warning_val": 90, "critical_val": 10})).status_code == 422
    assert (await api.put("/api/v1/settings/thresholds/cpu", json={"warning_val": 90, "critical_val": 150})).status_code == 422
    api.role["value"] = "read"
    assert (await api.put("/api/v1/settings/thresholds/cpu", json=body)).status_code == 403
    assert (await api.get("/api/v1/settings/thresholds")).status_code == 200


async def test_query_console_never_answers_for_another_host_or_fakes_an_answer(api, alert):
    _node_id, _alert_id, hostname = alert
    assert (await api.post("/api/v1/copilot/query", json={"prompt": "show CVE", "host": "no-such-host"})).status_code == 404

    empty = (await api.post("/api/v1/copilot/query", json={"prompt": "show CVE matches", "host": hostname})).json()
    assert empty["diagnostic_badge"] == "NO_DATA"
    unknown = (await api.post("/api/v1/copilot/query", json={"prompt": "hello there friend", "host": hostname})).json()
    assert unknown["diagnostic_badge"] in {"NOT_ANSWERED", "NO_DATA"} and unknown["target_host"] == hostname


async def test_stix_export_follows_the_2_1_object_rules(api, alert):
    bundle = (await api.get("/api/v1/events/export", params={"format": "stix"})).json()

    identifiers = {o["id"] for o in bundle["objects"]}
    for item in [bundle, *bundle["objects"]]:
        kind, value = item["id"].split("--")
        assert kind == item["type"] and UUID(value)
    observed = [o for o in bundle["objects"] if o["type"] == "observed-data"]
    assert observed and all(set(o["object_refs"]) <= identifiers and o["created"] and o["modified"] for o in observed)
    assert all(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", o["first_observed"]) for o in observed)


async def test_allowlist_can_be_listed_added_and_removed(api):
    pattern = f"{uuid4().hex[:10]}.example.com"
    assert (await api.get("/api/v1/investigations/allowlist")).status_code == 200

    created = await api.post("/api/v1/investigations/allowlist", json={"pattern": pattern, "ioc_type": "domain"})
    assert created.status_code == 201
    assert pattern in [row["pattern"] for row in (await api.get("/api/v1/investigations/allowlist")).json()]

    api.role["value"] = "read"
    entry = f"/api/v1/investigations/allowlist/{created.json()['id']}"
    assert (await api.delete(entry)).status_code == 403
    api.role["value"] = "admin"
    assert (await api.delete(entry)).status_code == 204
    assert (await api.get("/api/v1/investigations/999999999")).status_code == 404


async def test_query_console_without_a_host_says_it_looked_across_all_hosts(api, alert):
    _node_id, _alert_id, hostname = alert
    answer = (await api.post("/api/v1/copilot/query", json={"prompt": "show CVE matches"})).json()
    assert answer["target_host"] == "all hosts"  # it must not quietly pick one host and label the answer with it

    alerts = (await api.post("/api/v1/copilot/query", json={"prompt": "summarize alerts"})).json()
    assert alerts["target_host"] == "all hosts"
    assert hostname in alerts["narrative"]  # names the machine, not "node#3"
