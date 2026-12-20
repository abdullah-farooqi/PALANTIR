"""What the master accepts from and sends to a host collector."""

import asyncio
import gzip
import json

import httpx
import pytest

from integrations.agent import client as client_module
from integrations.agent.client import AgentCollectorClient


def _serve(monkeypatch, handler):
    real = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **k: real(transport=httpx.MockTransport(handler), **k))


@pytest.mark.parametrize("method", ["_get", "_post"])
def test_a_compressed_reply_that_unpacks_past_the_limit_is_refused(method, monkeypatch):
    monkeypatch.setattr(client_module, "MAX_REPLY_BYTES", 1024 * 1024)
    bomb = gzip.compress(b'{"data": "' + b"x" * (8 * 1024 * 1024) + b'"}')
    assert len(bomb) < 64 * 1024  # tiny on the wire
    _serve(monkeypatch, lambda _request: httpx.Response(200, headers={"content-encoding": "gzip"}, content=bomb))

    with pytest.raises(RuntimeError, match="larger than 1 MB"):
        asyncio.run(getattr(AgentCollectorClient("http://agent", token=None), method)("/v1/snapshot/system"))


def test_a_reply_under_the_limit_is_read_whole_even_when_compressed(monkeypatch):
    body = gzip.compress(json.dumps({"status": "ok", "data": "y" * 100_000}).encode())
    _serve(monkeypatch, lambda _request: httpx.Response(200, headers={"content-encoding": "gzip"}, content=body))

    payload = asyncio.run(AgentCollectorClient("http://agent", token=None)._get("/v1/snapshot/system"))
    assert payload["status"] == "ok" and len(payload["data"]) == 100_000


def test_kill_sends_what_identifies_the_process_and_never_falls_back_to_the_unchecked_route(monkeypatch):
    from integrations.agent.client import CollectorRequestError

    requests = []

    def handler(request):
        requests.append((request.url.path, json.loads(request.content or b"{}")))
        return httpx.Response(404, json={"detail": "Not Found"})  # an older collector without the checked route

    _serve(monkeypatch, handler)
    with pytest.raises(CollectorRequestError):
        asyncio.run(AgentCollectorClient("http://agent", token=None).kill_process(
            4242, "SIGKILL", expected_process_name="nginx", expected_start_time=1765000000.25))

    assert requests == [("/v1/processes/4242/terminate", {"signal": "SIGKILL", "tree": False,
                                                          "expected_process_name": "nginx",
                                                          "expected_start_time": 1765000000.25})]
