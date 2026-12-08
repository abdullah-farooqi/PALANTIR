import asyncio

import pytest

import httpx

from integrations.agent.client import AgentCollectorClient, CollectorRequestError


def test_client_maps_canonical_vm_category_and_stale_data():
    client = AgentCollectorClient("http://agent", token=None)
    requested = []

    async def fake_get(path, params=None, timeout=None):
        requested.append(path)
        return {
            "schema_version": "1.0",
            "category": "virtual_machines",
            "collector_version": "0.1.0",
            "collected_at": "2026-11-16T12:00:00Z",
            "status": {"state": "stale", "reason": "runtime unavailable"},
            "data": {"virtual_machines": [{"name": "vm-a"}]},
        }

    client._get = fake_get
    result = asyncio.run(client.get_metrics("vms"))

    assert requested == ["/v1/snapshot/virtual_machines"]
    assert result["status"] == "partial"
    assert result["data"]["vms"] == [{"name": "vm-a"}]
    assert result["status_detail"]["reason"] == "runtime unavailable"


def test_client_adapts_canonical_network_interfaces_for_existing_consumers():
    client = AgentCollectorClient("http://agent", token=None)

    async def fake_get(path, params=None, timeout=None):
        return {
            "status": {"state": "available"},
            "data": {"interfaces": [{"name": "lo", "is_loopback": True, "bytes_recv": 10}]},
        }

    client._get = fake_get
    result = asyncio.run(client.get_metrics("network"))

    assert result["data"]["interfaces"] == {"lo": {"is_loopback": True, "bytes_recv": 10}}
    assert result["data"]["interface_rows"][0]["name"] == "lo"


def test_client_falls_back_to_legacy_metrics_route():
    client = AgentCollectorClient("http://agent", token=None)
    requested = []

    async def fake_get(path, params=None, timeout=None):
        requested.append(path)
        if path.startswith("/v1/"):
            raise CollectorRequestError("Host collector request failed (HTTP 404): Not Found", route_missing=True)
        return {"category": "system", "status": "available", "data": {"cpu_pct": 2}}

    client._get = fake_get
    result = asyncio.run(client.get_metrics("system"))

    assert requested == ["/v1/snapshot/system", "/api/v1/metrics/system"]
    assert result["data"]["cpu_pct"] == 2


def test_client_does_not_mask_canonical_authorization_errors_with_legacy_retry():
    client = AgentCollectorClient("http://agent", token=None)
    requested = []

    async def fake_get(path, params=None, timeout=None):
        requested.append(path)
        raise RuntimeError("Host collector request failed (HTTP 403): forbidden")

    client._get = fake_get
    with pytest.raises(RuntimeError, match="HTTP 403"):
        asyncio.run(client.get_metrics("system"))

    assert requested == ["/v1/snapshot/system"]


def test_client_sends_alert_trigger_on_canonical_pcap_snapshot():
    client = AgentCollectorClient("http://agent", token=None)
    requested = []

    async def fake_post(path, params=None, timeout=None, json_body=None):
        requested.append((path, params))
        return {"snapshot_id": "a" * 32}

    client._post = fake_post
    result = asyncio.run(client.create_pcap_snapshot(trigger_type="alert"))

    assert requested == [("/v1/pcap/snapshot", {"trigger_type": "alert"})]
    assert result["snapshot_id"] == "a" * 32


def test_client_prefers_canonical_pcap_files_route():
    client = AgentCollectorClient("http://agent", token=None)
    requested = []

    async def fake_get(path, params=None, timeout=None):
        requested.append((path, params))
        return {"schema_version": "1.0", "files": []}

    client._get = fake_get
    result = asyncio.run(client.get_pcap_files(snapshot_id="b" * 32))

    assert requested == [("/v1/pcap/files", {"snapshot_id": "b" * 32})]
    assert result["schema_version"] == "1.0"


def test_capture_status_says_how_far_the_host_clock_is_from_the_masters():
    from datetime import datetime, timedelta, timezone

    client = AgentCollectorClient("http://agent", token=None)
    behind = datetime.now(timezone.utc) - timedelta(hours=9, minutes=30)

    async def fake_get(path, params=None, timeout=None):
        return {"schema_version": "1.0", "checked_at": behind.isoformat().replace("+00:00", "Z"), "status": {"running": True}}

    client._get = fake_get
    result = asyncio.run(client.get_pcap_status())

    assert result["running"] is True
    assert abs(result["clock_offset_seconds"] + 34200) <= 2


def test_client_falls_back_to_legacy_pcap_files_route():
    client = AgentCollectorClient("http://agent", token=None)
    requested = []

    async def fake_get(path, params=None, timeout=None):
        requested.append(path)
        if path.startswith("/v1/"):
            raise CollectorRequestError("Host collector request failed (HTTP 404): Not Found", route_missing=True)
        return {"schema_version": 1, "files": []}

    client._get = fake_get
    result = asyncio.run(client.get_pcap_files())

    assert requested == ["/v1/pcap/files", "/api/v1/capture/files"]
    assert result["schema_version"] == 1


def test_client_reports_agent_error_detail_and_does_not_retry_a_real_not_found(monkeypatch):
    requested = []

    def handler(request):
        requested.append(request.url.path)
        if request.url.path == "/v1/containers/ghost/action":
            return httpx.Response(404, json={"detail": {"code": "not_found", "message": "Container ghost not found"}})
        return httpx.Response(404, json={"detail": "Not Found"})

    real_client = httpx.AsyncClient
    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kwargs: real_client(transport=transport, **kwargs))
    with pytest.raises(CollectorRequestError) as error:
        asyncio.run(AgentCollectorClient("http://agent", token=None).start_container("ghost"))
    with pytest.raises(CollectorRequestError) as missing_route:
        asyncio.run(AgentCollectorClient("http://agent", token=None)._post("/v1/unknown"))

    assert str(error.value) == "Host collector request failed (HTTP 404): Container ghost not found"
    assert error.value.route_missing is False
    assert requested[0] == "/v1/containers/ghost/action" and len(requested) == 2
    assert missing_route.value.route_missing is True


def test_a_timeout_error_names_what_happened_instead_of_an_empty_reason(monkeypatch):
    class TimingOut:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def get(self, *args, **kwargs):
            raise httpx.ReadTimeout("")  # httpx gives timeouts an empty message

    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **k: TimingOut())

    with pytest.raises(RuntimeError, match=r"request failed: ReadTimeout$"):
        asyncio.run(AgentCollectorClient("http://agent", token=None)._get("/v1/anything"))


def _serve(monkeypatch, handler):
    real = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **k: real(transport=httpx.MockTransport(handler), **k))


@pytest.mark.parametrize("case", ["too_big", "dropped"])
def test_a_failed_download_leaves_no_partial_file(case, monkeypatch, tmp_path):
    async def stream():
        yield b"x" * 70_000
        if case == "dropped":
            raise httpx.ReadError("connection reset")
        yield b"x" * 70_000

    _serve(monkeypatch, lambda request: httpx.Response(200, content=stream(), headers={"content-type": "application/zstd"}))
    target = tmp_path / "evidence-1.partial"
    with pytest.raises(RuntimeError, match="PCAP file download failed: (PCAP file exceeds|ReadError|connection reset)"):
        asyncio.run(AgentCollectorClient("http://agent", token=None).download_pcap_file("capture_20261204T105807Z_650a7f3fb707.pcap", target, max_bytes=100_000))
    assert not target.exists()
