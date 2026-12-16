"""Check raw captures before anything else reads them, and keep a register of what was accepted or refused.

    python -m ml.intake.verify FILE... --dataset ds-0001 --source public

Files are never moved, copied or changed. Later steps read only files whose register entry says "accepted".
"""

import argparse
import hashlib
import json
import logging
import os
import re
import struct
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from core.storage import PCAP_CLASSIC_MAGICS, PCAPNG_MAGIC, compression_for_path, read_capture_head
from workers.pcap.capture import _LINK_TYPES, iter_capture_packets, open_decompressed_pcap, read_capture_header

logger = logging.getLogger(__name__)

REPO = Path(__file__).resolve().parents[2]
DATA_DIR = Path(os.environ.get("ML_DATA_DIR", "~/palantir-ml-data")).expanduser()
MAX_FILE_BYTES = 20 * 1024**3
EARLIEST_PACKET = datetime(2000, 1, 1, tzinfo=timezone.utc)


def _ends_cleanly(path: Path) -> bool:
    """Walk the record lengths without decoding. False when the file stops inside a packet, as a broken copy does."""
    size = path.stat().st_size
    with path.open("rb") as f:
        head = f.read(24)
        if head[:4] == PCAPNG_MAGIC:
            endian, position = ("<" if head[8:12] == b"\x4d\x3c\x2b\x1a" else ">"), 0
            while position < size:
                f.seek(position + 4)
                field = f.read(4)
                length = struct.unpack(f"{endian}I", field)[0] if len(field) == 4 else 0
                if length < 12:
                    return False
                position += length
            return position == size
        endian, position = ("<" if head[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"), 24
        while position < size:
            f.seek(position + 8)
            field = f.read(4)
            if len(field) < 4:
                return False
            position += 16 + struct.unpack(f"{endian}I", field)[0]
        return position == size


def inspect_capture(path: Path) -> tuple[str | None, dict[str, Any]]:
    """Return (reason it is unusable or None, facts about the capture)."""
    facts: dict[str, Any] = {}
    size = path.stat().st_size
    if size == 0:
        return "empty", facts
    if size > MAX_FILE_BYTES:
        return "too_large", facts
    try:
        head = read_capture_head(path, compression_for_path(path))
        if head[:4] not in PCAP_CLASSIC_MAGICS and head[:4] != PCAPNG_MAGIC:
            return "not_a_capture", facts
        snaplen, linktype = read_capture_header(head)
        facts |= {"snaplen": snaplen, "link_type": _LINK_TYPES.get(linktype, str(linktype))}
        if linktype not in _LINK_TYPES:
            return "unsupported_link_type", facts
        with open_decompressed_pcap(path) as plain:
            if not _ends_cleanly(plain):
                return "cut_off", facts
            skipped: dict[str, int] = {}
            packets, first, last = 0, None, None
            for packet in iter_capture_packets(plain, skipped):
                stamp, packets = packet["timestamp"], packets + 1
                first, last = min(first or stamp, stamp), max(last or stamp, stamp)
    except Exception as exc:  # an untrusted file may break the reader in any way; it must not stop the other files
        logger.warning("%s could not be read: %s", path.name, exc)
        return "unreadable", facts
    facts |= {"packets": packets, "not_decoded": skipped.get("not_decoded", 0)}
    if first is None or last is None:
        return "no_usable_packets", facts
    facts |= {"first_packet": first.isoformat(), "last_packet": last.isoformat()}
    if first < EARLIEST_PACKET or last > datetime.now(timezone.utc) + timedelta(days=1):
        return "bad_time_range", facts
    return None, facts


def register_capture(path: Path, register: Path, *, dataset: str, source: str, agreement: str | None = None) -> tuple[dict[str, Any], bool]:
    """Check one file and add it to the register. Returns (entry, True if new); known content is not checked again."""
    if not re.fullmatch(r"ds-\d{4}", dataset):
        raise ValueError("The dataset id must look like ds-0001, so that no company name reaches the public repository")
    if source == "company" and not agreement:
        raise ValueError("Company data needs --agreement with the reference of the written permission")
    with path.open("rb") as f:
        sha256 = hashlib.file_digest(f, "sha256").hexdigest()
    if register.exists():
        for line in register.read_text(encoding="utf-8").splitlines():
            entry = json.loads(line)
            if entry["sha256"] == sha256:
                return entry, False
    reason, facts = inspect_capture(path)
    entry = {
        "sha256": sha256, "file": str(path.resolve()), "size_bytes": path.stat().st_size,
        "dataset": dataset, "source": source, "agreement": agreement,
        "status": "quarantined" if reason else "accepted", "reason": reason, **facts,
        "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    register.parent.mkdir(parents=True, exist_ok=True)
    with register.open("a", encoding="utf-8") as out:
        out.write(json.dumps(entry) + "\n")
    return entry, True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check raw captures and record them in the intake register.")
    parser.add_argument("files", nargs="+", type=Path)
    parser.add_argument("--dataset", required=True, help="neutral id, such as ds-0001")
    parser.add_argument("--source", required=True, choices=["public", "company", "own"])
    parser.add_argument("--agreement", help="reference of the written permission (company data)")
    parser.add_argument("--register", type=Path, default=DATA_DIR / "register.jsonl")
    args = parser.parse_args(argv)
    if args.register.resolve().is_relative_to(REPO):
        parser.error("the register must be outside the repository, which is public")
    failed = False
    for path in args.files:
        try:
            entry, is_new = register_capture(path, args.register, dataset=args.dataset, source=args.source, agreement=args.agreement)
        except (OSError, ValueError) as exc:
            print(f"ERROR        {path}: {exc}")
            failed = True
            continue
        failed |= entry["status"] != "accepted"
        note = entry["reason"] or f"{entry['packets']:,} packets, {entry['first_packet']} to {entry['last_packet']}"
        print(f"{entry['status']:<12} {path}: {note}{'' if is_new else ' (already registered)'}")
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
