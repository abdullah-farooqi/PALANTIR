"""The operator's own YARA rules, run over files rebuilt from captures. None are shipped: put .yar files in the rules folder.

Each file is compiled on its own, so one broken file costs only that file. Changes are picked up without a restart.
"""
from __future__ import annotations

import logging
from functools import lru_cache
from pathlib import Path
from typing import Any

try:
    import yara
except ImportError:  # shortcut: a checkout without the library still runs, with YARA reported as unavailable
    yara = None

from services.threat_feeds import feed_dir

logger = logging.getLogger(__name__)

NAME = "YARA rules"
COVERS = "files rebuilt from captured traffic"
CREDIT = "your own rules"
MAX_FILES = 200  # files scanned per analysis run
TIMEOUT_SECONDS = 10  # per file and per rule file, so a rule that backtracks cannot stall the run
SEVERITIES = ("info", "low", "medium", "high", "critical")
DEFAULT_SEVERITY = "high"  # an analyst wrote the rule to catch something: a match is worth attention unless it says otherwise


def rules_dir() -> Path:
    return feed_dir() / "yara"


@lru_cache(maxsize=1)
def _compiled(files: tuple[tuple[str, int], ...]) -> tuple[list[Any], dict[str, str], int]:
    compiled, broken, count = [], {}, 0
    for path, _changed in files:
        try:
            rules = yara.compile(filepath=path, includes=False)  # no include: a rule file reads nothing but itself
        except (yara.Error, OSError) as exc:
            logger.warning("YARA rule file %s skipped: %s", path, str(exc)[:300])
            broken[Path(path).name] = str(exc)[:200]
            continue
        compiled.append(rules)
        count += sum(1 for _ in rules)
    return compiled, broken, count


def _loaded() -> tuple[list[Any], dict[str, str], int]:
    if yara is None or not rules_dir().is_dir():
        return [], {}, 0
    paths = sorted(p for p in rules_dir().iterdir() if p.suffix.lower() in (".yar", ".yara") and p.is_file())
    return _compiled(tuple((str(p), p.stat().st_mtime_ns) for p in paths))


def has_rules() -> bool:
    return bool(_loaded()[0])


def scan(data: bytes) -> list[Any]:
    """Every rule that matches. Raises yara.TimeoutError when a rule takes longer than TIMEOUT_SECONDS."""
    return [match for rules in _loaded()[0] for match in rules.match(data=data, timeout=TIMEOUT_SECONDS)]


def severity_of(match: Any) -> str:
    said = str(match.meta.get("severity", "")).lower()
    return said if said in SEVERITIES else DEFAULT_SEVERITY


def source_record() -> dict[str, Any]:
    """Shown beside the threat lists, so "no YARA findings" is not read as "checked and clean" when no rules are loaded."""
    record = {"name": NAME, "credit": CREDIT}
    if yara is None:
        return {**record, "covers": COVERS, "unavailable": "The YARA library is not installed in this image."}
    _compiled_rules, broken, count = _loaded()
    if not count:
        folder = rules_dir()
        note = f" Not loaded: {', '.join(sorted(broken))}." if broken else ""
        return {**record, "covers": f"{COVERS} (no rules loaded; put .yar files in {folder}).{note}"}
    note = f"; not loaded: {', '.join(sorted(broken))}" if broken else ""
    return {**record, "covers": f"{COVERS} ({count:,} rule{'s' if count != 1 else ''} loaded{note})"}
