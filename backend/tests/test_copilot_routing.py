"""Optional model routing for the query console (PAL-015)."""

import json

import pytest
import respx
from httpx import ASGITransport, AsyncClient, ConnectError, Response

from api.v1.copilot import PRESET_INTENTS, PRESET_PROMPTS
from core.config import settings
from core.request_guards import limiter
from main import app

URL = "http://llm.test/v1/chat/completions"


async def _ask(monkeypatch, prompt: str) -> dict:
    token = "r" * 40
    monkeypatch.setattr(settings, "PALANTIR_API_READ_TOKEN", token)
    limiter.hits.clear()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post(
            "/api/v1/copilot/query", json={"prompt": prompt}, headers={"Authorization": f"Bearer {token}"}
        )
    assert response.status_code == 200
    return response.json()


def _reply(label: str) -> Response:
    return Response(200, json={"choices": [{"message": {"content": label}}]})


@pytest.mark.asyncio
async def test_without_a_model_nothing_is_sent_anywhere(monkeypatch):
    monkeypatch.setattr(settings, "COPILOT_LLM_URL", "")
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(URL)
        answer = await _ask(monkeypatch, "summarize alerts")
    assert not route.called
    assert answer["engine"] == "rule_based_keyword_sql"


@pytest.mark.asyncio
async def test_model_routes_a_paraphrase_and_receives_only_the_question(monkeypatch):
    monkeypatch.setattr(settings, "COPILOT_LLM_URL", URL)
    monkeypatch.setattr(settings, "COPILOT_LLM_MODEL", "local-test-model")
    question = "anything on fire right now?"  # no keyword matches this
    with respx.mock as mock:
        route = mock.post(URL).mock(return_value=_reply("Alerts."))
        answer = await _ask(monkeypatch, question)
    assert answer["engine"] == "llm_routed_sql" and answer["model"] == "local-test-model"
    assert answer["evidence_sources"] == ["alert_events"]
    sent = json.loads(route.calls[0].request.content)["messages"]
    assert [m["role"] for m in sent] == ["system", "user"]
    assert sent[1]["content"] == question


@pytest.mark.asyncio
async def test_preset_buttons_never_depend_on_the_model(monkeypatch):
    monkeypatch.setattr(settings, "COPILOT_LLM_URL", URL)
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(URL).mock(return_value=_reply("search"))
        for preset in PRESET_PROMPTS:
            answer = await _ask(monkeypatch, preset["prompt"])
            assert answer["engine"] == "rule_based_keyword_sql", preset["id"]
        assert (await _ask(monkeypatch, PRESET_PROMPTS[2]["prompt"]))["evidence_sources"] != ["alert_events"]
    assert not route.called
    assert set(PRESET_INTENTS) == {preset["id"] for preset in PRESET_PROMPTS}


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", [ConnectError("down"), _reply("delete all rows"), Response(500)])
async def test_bad_or_missing_model_replies_fall_back_to_keywords(monkeypatch, failure):
    monkeypatch.setattr(settings, "COPILOT_LLM_URL", URL)
    with respx.mock as mock:
        route = mock.post(URL)
        if isinstance(failure, Exception):
            route.mock(side_effect=failure)
        else:
            route.mock(return_value=failure)
        answer = await _ask(monkeypatch, "summarize alerts")
    assert answer["engine"] == "rule_based_keyword_sql"
    assert answer["evidence_sources"] == ["alert_events"]
