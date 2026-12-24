"""Registering a streaming host, and reading the host's key from a file."""
import json
import subprocess
import sys
from pathlib import Path

import httpx
import pytest

AGENT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(AGENT))
import register  # noqa: E402

KEY = "palantir-host-" + "a" * 48
ENROLL = "enroll-" + "b" * 40


def _client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


def _register(handler, **changes):
    options = {"master_url": "http://master.test:8000/", "enroll_token": ENROLL, "agent_token": KEY,
               "hostname": "WIN HOST_1", "machine_id": "1b2c3d4e-0000-4000-8000-000000000000", **changes}
    return register.register(client=_client(handler), **options)


def test_a_host_is_registered_as_a_streaming_windows_host_with_its_own_key():
    seen = {}

    def handler(request):
        seen.update(url=str(request.url), auth=request.headers["authorization"], body=json.loads(request.content))
        return httpx.Response(201, json={"pending_approval": True})

    assert _register(handler) == (0, "pending")
    assert seen["url"] == "http://master.test:8000/api/v1/nodes" and seen["auth"] == f"Bearer {ENROLL}"
    assert seen["body"] == {"hostname": "WIN-HOST_1", "os_type": "windows", "agent_token": KEY,
                            "collector_url": "stream://1b2c3d4e-0000-4000-8000-000000000000"}


@pytest.mark.parametrize("status,body,code,word", [
    (200, {"pending_approval": False}, 0, "registered"),
    (409, {"detail": "This machine was removed"}, 1, "exists: This machine was removed"),
    (401, {"detail": f"bad token {ENROLL} {KEY}"}, 1, "failed (HTTP 401): bad token <hidden> <hidden>"),
    (502, None, 1, "failed (HTTP 502): "),
])
def test_the_masters_answer_is_reported_without_any_secret(status, body, code, word):
    reply = httpx.Response(status, json=body) if body is not None else httpx.Response(status, text="<html>")
    assert _register(lambda request: reply) == (code, word)


def test_a_master_that_does_not_answer_is_said_plainly():
    def handler(request):
        raise httpx.ConnectError("refused")

    assert _register(handler) == (1, "failed: the master did not answer (ConnectError)")


@pytest.mark.parametrize("url", ["ftp://master", "master.test", "http://master/\nx"])
def test_only_a_web_address_is_accepted(url):
    assert _register(lambda request: pytest.fail("sent"), master_url=url)[0] == 1


def _config_token(tmp_path, env):
    base = {"SystemRoot": __import__("os").environ.get("SystemRoot", ""), "PATH": __import__("os").environ["PATH"],
            "ProgramData": str(tmp_path), "PYTHONPATH": str(AGENT)}
    done = subprocess.run([sys.executable, "-c", "import agent_config; print(agent_config.AGENT_TOKEN)"],
                          cwd=AGENT, env={**base, **env}, capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr[-1000:]
    return done.stdout.strip()


def test_the_key_can_come_from_a_file_so_the_service_settings_do_not_hold_it(tmp_path):
    key_file = tmp_path / "agent.key"
    key_file.write_text("\ufeff" + KEY + "\n", encoding="utf-8")
    assert _config_token(tmp_path, {"PALANTIR_AGENT_TOKEN_FILE": str(key_file)}) == KEY
    assert _config_token(tmp_path, {"PALANTIR_AGENT_TOKEN_FILE": str(key_file), "PALANTIR_AGENT_TOKEN": "x" * 32}) == "x" * 32
    assert _config_token(tmp_path, {"PALANTIR_AGENT_TOKEN_FILE": str(tmp_path / "missing")}) == ""
