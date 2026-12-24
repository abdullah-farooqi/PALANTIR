"""Register this Windows host on the master as a streaming host. Run by scripts/Install-Collector.ps1.

The enroll token arrives as JSON on stdin ({"master_url", "enroll_token", "ca_file"}), so it is never on a command
line. The host's own key is read the way the collector reads it (PALANTIR_AGENT_TOKEN_FILE). Prints one line with
no secret in it; exit status 0 means registered or waiting for approval.

    register.py               register
    register.py --machine-id  print this host's machine id
"""

from __future__ import annotations

import json
import re
import sys

import httpx

import agent_config
from collectors.system import _host_hostname, _host_machine_id

_WEB_ADDRESS = re.compile(r"https?://[^\s]+")
_MAX_STDIN_BYTES = 65_536


def register(master_url: str, enroll_token: str, agent_token: str, hostname: str, machine_id: str, ca_file: str = "",
             client: httpx.Client | None = None) -> tuple[int, str]:
    if not _WEB_ADDRESS.fullmatch(master_url):
        return 1, "failed: the master address must start with http:// or https://"
    body = {"hostname": re.sub(r"[^A-Za-z0-9_.-]", "-", hostname)[:253], "collector_url": f"stream://{machine_id}",
            "os_type": "windows", "agent_token": agent_token}
    own_client = client is None
    try:
        client = client or httpx.Client(timeout=30.0, verify=ca_file or True, follow_redirects=False)
        response = client.post(f"{master_url.rstrip('/')}/api/v1/nodes", json=body,
                               headers={"Authorization": f"Bearer {enroll_token}"})
    except (httpx.HTTPError, OSError, ValueError) as exc:  # ValueError/OSError: an unreadable certificate file
        return 1, f"failed: the master did not answer ({type(exc).__name__})"
    finally:
        if own_client and client is not None:
            client.close()
    try:
        answer = response.json()
    except ValueError:
        answer = None
    answer = answer if isinstance(answer, dict) else {}
    detail = str(answer.get("detail") or "")
    for secret in (enroll_token, agent_token):
        if secret:
            detail = detail.replace(secret, "<hidden>")
    detail = " ".join(detail.split())[:200]
    if response.status_code in (200, 201):
        return 0, "pending" if answer.get("pending_approval") is True else "registered"
    if response.status_code == 409:
        return 1, f"exists: {detail}"
    return 1, f"failed (HTTP {response.status_code}): {detail}"


def main(arguments: list[str]) -> int:
    if arguments == ["--machine-id"]:
        print(_host_machine_id())
        return 0
    try:
        settings = json.loads(sys.stdin.buffer.read(_MAX_STDIN_BYTES).decode("utf-8-sig"))
        master_url, enroll_token = str(settings["master_url"]), str(settings["enroll_token"])
    except (ValueError, KeyError, TypeError):
        print("failed: expected JSON with master_url and enroll_token on stdin")
        return 1
    if not agent_config.AGENT_TOKEN:
        print("failed: this host's key could not be read")
        return 1
    code, word = register(master_url, enroll_token, agent_config.AGENT_TOKEN, _host_hostname(), _host_machine_id(),
                          str(settings.get("ca_file") or ""))
    print(word)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
