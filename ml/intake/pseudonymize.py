"""Replace addresses and domain names with codes, and refuse to store a table that still holds a real one.

The same name always gets the same code, so a host can be followed through a dataset without knowing who it is. Only
someone with the key can check which name a code stands for.
"""

import hashlib
import hmac
import ipaddress
import os
import re

import polars as pl

KEY_VARIABLE = "ML_PSEUDONYM_KEY"
MIN_KEY_LENGTH = 32
# Everything text may be in a dataset: a code, a dataset id, a capture id, a protocol. Any other text is a leak.
_ALLOWED_TEXT = (r"^(?:(?:ip|dn)_[0-9a-f]{16}|ds-[0-9]{4}|[0-9a-f]{16}|tcp|udp|icmp|icmpv6|sctp|gre|esp|other"
                  r"|malicious|normal|background|unknown|public_gt|none)$")


class Pseudonymizer:
    def __init__(self, key: str) -> None:
        self._mac = hmac.new(key.encode(), digestmod=hashlib.sha256)  # holds the key without keeping it readable
        self._known: dict[tuple[str, str], str] = {}
        self.key_id = self._code("key", "id")  # shows that two datasets used different keys; says nothing about the key

    @classmethod
    def from_environment(cls) -> "Pseudonymizer":
        key = os.environ.get(KEY_VARIABLE, "")
        if len(key) < MIN_KEY_LENGTH:
            raise SystemExit(f"{KEY_VARIABLE} must be set to a secret of at least {MIN_KEY_LENGTH} characters (see ml/README.md)")
        return cls(key)

    def _code(self, kind: str, value: str) -> str:
        known = self._known.get((kind, value))
        if known is None:
            mac = self._mac.copy()
            mac.update(f"{kind}:{value}".encode())
            known = self._known[kind, value] = f"{kind}_{mac.hexdigest()[:16]}"
        return known

    def address(self, value: str) -> str:
        return self._code("ip", str(ipaddress.ip_address(value)))

    def domain(self, value: str) -> str:
        return self._code("dn", value.lower().rstrip("."))


def refuse_raw_names(table: pl.DataFrame) -> None:
    """Raise if any text column holds something that is not a known harmless form. The value itself is not repeated."""
    for name in table.columns:
        if table[name].dtype == pl.String and not table[name].str.contains(re.compile(_ALLOWED_TEXT).pattern).fill_null(True).all():
            raise ValueError(f"Column {name!r} holds text that may be a real address or name; nothing was saved")
