from __future__ import annotations

import hmac

from fastapi import HTTPException

import agent_config


def _guard(token: str | None) -> None:
    if agent_config.AGENT_TOKEN and not (token and hmac.compare_digest(token.encode(), agent_config.AGENT_TOKEN.encode())):
        raise HTTPException(status_code=403, detail="Invalid agent token")


def _guard_pcap(token: str | None) -> None:
    # PCAPs are sensitive and capture control changes what is recorded. Unlike
    # legacy read endpoints, these routes always fail closed without a token.
    if not agent_config.AGENT_TOKEN:
        raise HTTPException(status_code=503, detail="Packet capture requires PALANTIR_AGENT_TOKEN")
    if not token or not hmac.compare_digest(token.encode(), agent_config.AGENT_TOKEN.encode()):
        raise HTTPException(status_code=403, detail="Invalid agent token")


def _guard_actions(token: str | None) -> None:
    if not agent_config.ACTIONS_ENABLED:
        raise HTTPException(status_code=403, detail="Agent actions are disabled")
    _guard(token)
    if not agent_config.AGENT_TOKEN and not agent_config.ALLOW_ANONYMOUS_KILL:
        raise HTTPException(status_code=403, detail="Actions require PALANTIR_AGENT_TOKEN")
