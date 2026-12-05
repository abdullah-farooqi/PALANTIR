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
    assert len(calls) == 3 and lines == ["[palantir-collector] heartbeat: OSError"]


def test_master_on_same_machine_reports_the_default_route_address_not_loopback(monkeypatch):
    seen = []
    monkeypatch.setattr(heartbeat, "_source_address", lambda host, _port: seen.append(host) or ("127.0.0.1" if host == "127.0.0.1" else "172.15.41.21"))
    assert heartbeat.local_address_towards("http://127.0.0.1:8002") == "172.15.41.21"
    assert heartbeat.local_address_towards("http://10.0.0.5:8002") == "172.15.41.21"
    assert seen == ["127.0.0.1", "192.0.2.1", "10.0.0.5"]
