"""Keep a current copy of the ET Open detection rules in evidence storage, and load it for matching.

Downloaded at run time and never shipped: each installation fetches its own copy, under the licence inside the archive.
"""

from __future__ import annotations

import io
import json
import logging
import tarfile
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

from core.config import settings
from services.threat_feeds import REFRESH_AFTER, RETRY_AFTER, _age, _download_bytes, _write_atomic, feed_dir
from workers.pcap.rule_match import RuleSet, parse_rules

logger = logging.getLogger(__name__)

NAME = "ET Open detection rules"
URL = "https://rules.emergingthreats.net/open/suricata-7.0/emerging.rules.tar.gz"
COVERS = "domain names, TLS server names and certificates"
CREDIT = "Proofpoint Emerging Threats (BSD and GPLv2)"
MIN_RULES = 20_000  # the real set has over 50,000; far fewer means a broken or substituted download
MAX_UNPACKED_BYTES = 256 * 1024 * 1024


def rule_file() -> Path:
    return feed_dir() / "et-open.rules"


def _read_state() -> dict[str, Any]:
    try:
        return json.loads((feed_dir() / "et-open.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _unpack(archive: bytes) -> str:
    """The .rules files of the archive as one text. Members are read in memory, never written by their own names."""
    texts, size = [], 0
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        for member in tar:
            if not (member.isfile() and member.name.endswith(".rules")):
                continue
            size += member.size
            if size > MAX_UNPACKED_BYTES:
                raise ValueError("rule archive is too large")
            texts.append(tar.extractfile(member).read().decode("utf-8", errors="replace"))
    return "\n".join(texts)


def refresh_rules(now: datetime | None = None) -> str:
    """Download the rules when the copy is older than a day. A bad download leaves the last good copy in place."""
    if not settings.PCAP_DETECTION_RULES_ENABLED:
        return "disabled"
    now = now or datetime.now(timezone.utc)
    feed_dir().mkdir(parents=True, exist_ok=True)
    state = _read_state()
    if _age(state.get("fetched_at"), now) < REFRESH_AFTER or _age(state.get("attempted_at"), now) < RETRY_AFTER:
        return "current"
    state["attempted_at"] = now.isoformat()
    try:
        text = _unpack(_download_bytes(URL))
        count = sum(line.startswith("alert ") for line in text.splitlines())
        if count < MIN_RULES:
            raise ValueError(f"only {count} rules")
        _write_atomic(rule_file(), text)
        state.update(fetched_at=now.isoformat(), error=None)
        outcome = "updated"
    except Exception as exc:
        logger.warning("Detection rules not updated, keeping the previous copy: %s", str(exc)[:300])
        state["error"] = str(exc)[:300]
        outcome = "failed"
    _write_atomic(feed_dir() / "et-open.json", json.dumps(state))
    return outcome


@lru_cache(maxsize=1)
def _parsed(files: tuple[tuple[str, int], ...]) -> RuleSet:
    rules, not_run = {}, 0
    for path, _changed in files:
        try:
            text = Path(path).read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            logger.warning("Detection rule file %s not read: %s", path, exc)
            continue
        found, skipped = parse_rules(text)
        rules.update((rule.sid, rule) for rule in found)  # custom.rules is read last, so its copy of a sid wins
        not_run += skipped
    return RuleSet(list(rules.values()), not_run)


def load_rules() -> RuleSet | None:
    """The downloaded rules plus the operator's own custom.rules, re-read only when a file changes."""
    if not settings.PCAP_DETECTION_RULES_ENABLED:
        return None
    files = tuple((str(p), p.stat().st_mtime_ns) for p in (rule_file(), feed_dir() / "custom.rules") if p.is_file())
    return _parsed(files) if files else None


def source_record() -> dict[str, Any] | None:
    """What to show beside the threat lists, so "no alerts" is not read as "checked and clean"."""
    if not settings.PCAP_DETECTION_RULES_ENABLED:
        return None
    record = {"name": NAME, "covers": COVERS, "credit": CREDIT}
    loaded = load_rules()
    if not rule_file().is_file() or loaded is None:
        return {**record, "unavailable": "Not downloaded yet. It is fetched when the worker starts, then daily."}
    return {**record, "updated": _read_state().get("fetched_at"),
            "covers": f"{COVERS} ({loaded.size:,} rules run; {loaded.not_run:,} that need more are not run)"}
