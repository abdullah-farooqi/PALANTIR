"""Saved views: a named set of filters on one table, kept by the person who made it or shared with everyone."""
from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient

from core.config import settings
from main import app


def _as(monkeypatch, role: str) -> AsyncClient:
    token = f"{role}-token-".ljust(40, "x")  # distinct per role, or the server refuses them all
    monkeypatch.setattr(settings, f"PALANTIR_API_{role.upper()}_TOKEN", token)
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://test", headers={"Authorization": f"Bearer {token}"})


def _view(**change):
    name = f"view-{uuid4().hex[:8]}"
    return {"name": name, "tab": "connections", "filters": {"q": "10.0.0.5", "problems_only": True}, "shared": False, **change}


@pytest.mark.asyncio
async def test_a_view_is_saved_listed_for_its_table_and_deleted(monkeypatch):
    body = _view()
    async with _as(monkeypatch, "analyst") as client:
        made = await client.post("/api/v1/views", json=body)
        assert made.status_code == 201
        mine = (await client.get("/api/v1/views", params={"tab": "connections"})).json()
        assert [v for v in mine if v["id"] == made.json()["id"]] == [
            {"id": made.json()["id"], "name": body["name"], "tab": "connections", "filters": body["filters"], "shared": False, "mine": True}]
        assert all(v["id"] != made.json()["id"] for v in (await client.get("/api/v1/views", params={"tab": "http"})).json())
        assert (await client.delete(f"/api/v1/views/{made.json()['id']}")).status_code == 204
        assert all(v["id"] != made.json()["id"] for v in (await client.get("/api/v1/views", params={"tab": "connections"})).json())


@pytest.mark.asyncio
async def test_a_personal_view_is_private_and_a_shared_one_is_seen_by_all(monkeypatch):
    private, shared = _view(), _view(shared=True)
    async with _as(monkeypatch, "analyst") as client:
        private_id = (await client.post("/api/v1/views", json=private)).json()["id"]
        shared_id = (await client.post("/api/v1/views", json=shared)).json()["id"]
    async with _as(monkeypatch, "read") as client:
        seen = {v["id"]: v for v in (await client.get("/api/v1/views", params={"tab": "connections"})).json()}
    assert private_id not in seen and seen[shared_id]["mine"] is False
    async with _as(monkeypatch, "read") as client:  # reading is allowed; changing is not
        assert (await client.post("/api/v1/views", json=_view())).status_code == 403
        assert (await client.delete(f"/api/v1/views/{shared_id}")).status_code == 403


@pytest.mark.asyncio
async def test_only_the_owner_or_an_admin_can_delete_a_view(monkeypatch):
    async with _as(monkeypatch, "analyst") as client:
        view_id = (await client.post("/api/v1/views", json=_view(shared=True))).json()["id"]
    async with _as(monkeypatch, "operator") as client:
        assert (await client.delete(f"/api/v1/views/{view_id}")).status_code == 403
    async with _as(monkeypatch, "admin") as client:
        assert (await client.delete(f"/api/v1/views/{view_id}")).status_code == 204
        assert (await client.delete(f"/api/v1/views/{view_id}")).status_code == 404


@pytest.mark.asyncio
@pytest.mark.parametrize("change", [
    {"name": ""}, {"name": "x" * 65}, {"tab": "Not A Tab"}, {"filters": {"q": "x" * 201}},
    {"filters": {f"k{n}": "v" for n in range(11)}}, {"filters": {"bad key": "v"}}, {"filters": {"q": {"nested": 1}}},
])
async def test_a_view_that_does_not_fit_is_refused(monkeypatch, change):
    async with _as(monkeypatch, "analyst") as client:
        assert (await client.post("/api/v1/views", json=_view(**change))).status_code == 422


@pytest.mark.asyncio
async def test_saving_the_same_name_twice_replaces_the_first(monkeypatch):
    first = _view()
    async with _as(monkeypatch, "analyst") as client:
        one = (await client.post("/api/v1/views", json=first)).json()["id"]
        two = (await client.post("/api/v1/views", json={**first, "filters": {"q": "other"}})).json()["id"]
        mine = [v for v in (await client.get("/api/v1/views", params={"tab": "connections"})).json() if v["name"] == first["name"]]
    assert one == two and [v["filters"] for v in mine] == [{"q": "other"}]
