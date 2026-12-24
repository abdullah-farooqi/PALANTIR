"""Every API route has a role, and a role that is too weak never reaches the handler.

Routes are read from the OpenAPI schema (included routers are not listed in app.routes), so a route added
without a dependency, or a new write route nobody classified here, fails this file. Only refusals are
exercised: a refused request stops in the auth dependency, so no handler runs and nothing is written.
"""

import httpx
import pytest

from core.config import settings
from main import app

TOKENS = {
    "read": "read-token-" + "r" * 40,
    "analyst": "analyst-token-" + "n" * 40,
    "operator": "operator-token-" + "o" * 40,
    "admin": "admin-token-" + "a" * 40,
    "enroll": "enroll-token-" + "e" * 40,
}
LEVELS = ["read", "analyst", "operator", "admin"]  # each level may do what the ones before it may

PUBLIC = {("GET", "/healthz"), ("POST", "/api/v1/nodes/heartbeat"),
          ("POST", "/api/v1/stream/hello"), ("POST", "/api/v1/stream/batch")}  # these prove themselves with an HMAC
ENROLL = {("POST", "/api/v1/nodes")}
# Writes a read-only account may make (a question to the copilot changes nothing).
READ_WRITES = {("POST", "/api/v1/copilot/query")}
# Reads that take evidence out of the system (captures, carved files, reassembled streams, the report),
# and the case work an analyst does on an investigation: its status, owner, tags and notes.
ANALYST = {
    ("PATCH", "/api/v1/investigations/{investigation_id}/case"),
    ("POST", "/api/v1/views"),
    ("DELETE", "/api/v1/views/{view_id}"),
    ("POST", "/api/v1/investigations/{investigation_id}/comments"),
    ("POST", "/api/v1/investigations/{investigation_id}/pins"),
    ("DELETE", "/api/v1/investigations/{investigation_id}/pins/{pin_id}"),
    ("GET", "/api/v1/investigations/{investigation_id}/evidence/{file_id}/download"),
    ("GET", "/api/v1/investigations/{investigation_id}/analysis/{run_id}/artifacts/{artifact_id}/download"),
    ("GET", "/api/v1/investigations/{investigation_id}/analysis/{run_id}/sessions/{session_id}/stream"),
    ("GET", "/api/v1/investigations/{investigation_id}/export"),
}
# Acting on a host, or starting and stopping what is recorded; a container's own logs are data from inside it.
OPERATOR = {
    ("GET", "/api/v1/nodes/{node_id}/containers/{container_id}/logs"),
    ("POST", "/api/v1/fleet/refresh"),
    ("POST", "/api/v1/events/acknowledge"),
    ("POST", "/api/v1/investigations"),
    ("POST", "/api/v1/investigations/{investigation_id}/analysis/trigger"),
    ("POST", "/api/v1/investigations/{investigation_id}/evidence/capture"),
    ("POST", "/api/v1/investigations/{investigation_id}/evidence/{file_id}/retry"),
    ("POST", "/api/v1/investigations/{investigation_id}/snapshots/{snapshot_id}/combine"),
    ("POST", "/api/v1/nodes/{node_id}/evidence/capture"),
    ("POST", "/api/v1/nodes/{node_id}/evidence/upload"),
    ("POST", "/api/v1/nodes/{node_id}/capture/start"),
    ("POST", "/api/v1/nodes/{node_id}/capture/stop"),
    ("POST", "/api/v1/nodes/{node_id}/containers/{container_id}/restart"),
    ("POST", "/api/v1/nodes/{node_id}/containers/{container_id}/start"),
    ("POST", "/api/v1/nodes/{node_id}/containers/{container_id}/stop"),
    ("POST", "/api/v1/nodes/{node_id}/processes/{pid}/kill"),
    ("POST", "/api/v1/nodes/{node_id}/vms/{vm_id}/restart"),
    ("POST", "/api/v1/nodes/{node_id}/vms/{vm_id}/start"),
    ("POST", "/api/v1/nodes/{node_id}/vms/{vm_id}/stop"),
}


def _operations() -> list[tuple[str, str]]:
    paths = app.openapi()["paths"]
    found = {(method.upper(), path) for path, ops in paths.items() for method in ops}
    found.add(("GET", "/metrics"))  # Prometheus text, not part of the schema
    return sorted(found)


OPERATIONS = _operations()


def _kind(method: str, path: str) -> str:
    """The lowest level that may call the route; anything not listed above is admin (writes) or read (reads)."""
    if (method, path) in PUBLIC:
        return "public"
    if (method, path) in ENROLL:
        return "enroll"
    if (method, path) in ANALYST:
        return "analyst"
    if (method, path) in OPERATOR:
        return "operator"
    if method == "GET" or (method, path) in READ_WRITES:
        return "read"
    return "admin"  # a new write route is admin until someone decides otherwise


def _weaker_roles(kind: str) -> list[str]:
    return LEVELS[: LEVELS.index(kind)]


def _filled(path: str) -> str:
    # Auth is checked before path values are, so any value will do.
    return "/".join("1" if part.startswith("{") else part for part in path.split("/"))


@pytest.fixture(autouse=True)
def real_tokens(monkeypatch):
    monkeypatch.setattr(settings, "PALANTIR_API_READ_TOKEN", TOKENS["read"])
    monkeypatch.setattr(settings, "PALANTIR_API_ANALYST_TOKEN", TOKENS["analyst"])
    monkeypatch.setattr(settings, "PALANTIR_API_OPERATOR_TOKEN", TOKENS["operator"])
    monkeypatch.setattr(settings, "PALANTIR_API_ADMIN_TOKEN", TOKENS["admin"])
    monkeypatch.setattr(settings, "PALANTIR_API_ENROLL_TOKEN", TOKENS["enroll"])
    monkeypatch.setattr(settings, "API_RATE_LIMIT_PER_MINUTE", 0)


async def _call(method: str, path: str, role: str | None) -> int:
    headers = {"Authorization": f"Bearer {TOKENS[role]}"} if role else {}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        response = await client.request(method, _filled(path), headers=headers, json={})
    return response.status_code


def test_the_schema_was_read():
    assert len(OPERATIONS) > 60, "the schema looks truncated; the permission checks would pass on nothing"


@pytest.mark.asyncio
@pytest.mark.parametrize("method,path", [op for op in OPERATIONS if _kind(*op) != "public"])
async def test_no_token_is_refused(method, path):
    assert await _call(method, path, None) == 401


LEVELED = [(m, p, role) for m, p in OPERATIONS if _kind(m, p) in LEVELS for role in _weaker_roles(_kind(m, p))]


@pytest.mark.asyncio
@pytest.mark.parametrize("method,path,role", LEVELED)
async def test_a_weaker_role_is_refused(method, path, role):
    assert await _call(method, path, role) == 403


@pytest.mark.asyncio
@pytest.mark.parametrize("method,path", [op for op in OPERATIONS if _kind(*op) == "enroll"])
async def test_only_enroll_and_admin_may_enroll(method, path):
    for role in ("read", "analyst", "operator"):
        assert await _call(method, path, role) == 403


@pytest.mark.asyncio
@pytest.mark.parametrize("method,path", [op for op in OPERATIONS if _kind(*op) in LEVELS])
async def test_enroll_token_can_only_enroll(method, path):
    assert await _call(method, path, "enroll") == 403


def test_the_roles_are_what_the_table_says():
    assert {_kind(*op) for op in OPERATIONS} >= {"public", "enroll", "read", "analyst", "operator", "admin"}
    assert len([op for op in OPERATIONS if _kind(*op) == "analyst"]) == len(ANALYST), "an ANALYST route is missing from the API"
    assert len([op for op in OPERATIONS if _kind(*op) == "operator"]) == len(OPERATOR), "an OPERATOR route is missing from the API"


@pytest.mark.asyncio
async def test_me_tells_the_ui_which_role_it_is_using():
    for role in LEVELS:
        headers = {"Authorization": f"Bearer {TOKENS[role]}"}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            response = await client.get("/api/v1/me", headers=headers)
        assert response.status_code == 200 and response.json() == {"role": role}
