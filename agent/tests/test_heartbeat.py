import hashlib
import hmac
import threading

import heartbeat


def test_report_is_signed_and_contains_no_token():
    token = "t" * 40
    report = heartbeat.build_report(token, "abc12345", "http://10.0.0.2:20000", now=100)
    expected = hmac.new(token.encode(), b"abc12345\nhttp://10.0.0.2:20000\n100", hashlib.sha256).hexdigest()
    assert report["signature"] == expected
    assert token not in str(report)


def test_advertised_url_prefers_the_override_and_brackets_ipv6(monkeypatch):
    assert heartbeat.advertised_url("https://master", 20000, "http://host.tailnet.ts.net:20000/") == "http://host.tailnet.ts.net:20000"
    monkeypatch.setattr(heartbeat, "local_address_towards", lambda _url: "fd7a::2")
    assert heartbeat.advertised_url("https://master", 20001) == "http://[fd7a::2]:20001"


def test_an_unreachable_master_is_logged_once_and_never_raises(monkeypatch):
    stop, lines, calls = threading.Event(), [], []

    def post(*_args, **_kwargs):
        calls.append(1)
        if len(calls) == 3:
            stop.set()
        raise OSError("network unreachable")

    monkeypatch.setattr(heartbeat.httpx, "post", post)
    monkeypatch.setattr(heartbeat, "INTERVAL_SECONDS", 0)
    heartbeat.run(stop, master_url="https://master.test", token="t" * 40, machine_id=lambda: "abc12345",
                  port=20000, override="http://10.0.0.2:20000", log=lines.append)
    assert len(calls) == 3 and lines == ["[palantir-collector] heartbeat: OSError reaching https://master.test"]


def test_master_on_same_machine_reports_the_default_route_address_not_loopback(monkeypatch):
    seen = []
    monkeypatch.setattr(heartbeat, "_source_address", lambda host, _port: seen.append(host) or ("127.0.0.1" if host == "127.0.0.1" else "172.15.41.21"))
    assert heartbeat.local_address_towards("http://127.0.0.1:8002") == "172.15.41.21"
    assert heartbeat.local_address_towards("http://10.0.0.5:8002") == "172.15.41.21"
    assert seen == ["127.0.0.1", "192.0.2.1", "10.0.0.5"]


def _run_once(monkeypatch, response):
    stop, lines = threading.Event(), []

    def post(*_args, **_kwargs):
        stop.set()
        return response

    monkeypatch.setattr(heartbeat.httpx, "post", post)
    heartbeat.run(stop, master_url="https://master.test", token="t" * 40, machine_id=lambda: "abc12345",
                  port=20000, override="http://10.0.0.2:20000", log=lines.append)
    return lines


def test_a_refusal_is_logged_with_the_masters_reason(monkeypatch):
    refusal = heartbeat.httpx.Response(401, json={"detail": "Heartbeat timestamp is 412 s behind the master; check the host clock"})
    assert _run_once(monkeypatch, refusal) == [
        "[palantir-collector] heartbeat: master answered HTTP 401: Heartbeat timestamp is 412 s behind the master; check the host clock"]


def test_a_refusal_without_a_json_body_still_names_the_status(monkeypatch):
    assert _run_once(monkeypatch, heartbeat.httpx.Response(502, text="<html>bad gateway</html>")) == [
        "[palantir-collector] heartbeat: master answered HTTP 502"]


def test_a_host_the_master_ignores_is_not_reported_as_delivered(monkeypatch):
    ignored = heartbeat.httpx.Response(200, json={"status": "ignored", "node_id": 1})
    (line,) = _run_once(monkeypatch, ignored)
    assert "delivered" not in line and "deactivated" in line


def test_an_accepted_report_is_still_delivered(monkeypatch):
    accepted = heartbeat.httpx.Response(200, json={"status": "unchanged", "node_id": 1})
    assert _run_once(monkeypatch, accepted) == ["[palantir-collector] heartbeat: delivered"]
