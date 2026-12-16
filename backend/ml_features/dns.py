"""Features of one parent domain over a time window: data smuggled out in DNS names looks unlike normal lookups."""
from __future__ import annotations

import math
import re
from collections import defaultdict
from collections.abc import Iterable
from typing import Any

from ml_features.stats import mean, share
from workers.pcap.heuristics import DNS_TXT_TYPES, _entropy, _parent_domain

_A, _CNAME, _AAAA = 1, 5, 28
_HEX_LABEL = re.compile(r"[0-9a-f]{8,}")


def domain_features(dns: Iterable[dict[str, Any]], window_seconds: float) -> dict[str, dict[str, float]]:
    """Parent domain -> its features."""
    by_domain: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for message in dns:
        by_domain[_parent_domain(message["query_name"])].append(message)
    return {domain: _one_domain(messages, window_seconds) for domain, messages in by_domain.items()}


def _one_domain(messages: list[dict[str, Any]], window_seconds: float) -> dict[str, float]:
    queries = [m for m in messages if not m["is_response"]]
    answers = [a for m in messages if m["is_response"] for a in m["answers"]]
    unique = {m["query_name"].lower().rstrip(".") for m in messages}
    labels = [name.split(".")[0] for name in unique]
    lengths, entropies = [len(label) for label in labels], [_entropy(label) for label in labels]
    types = [q["query_type"] for q in queries]
    return {
        "distinct_names": float(len(unique)), "queries": float(len(queries)),
        "queries_per_second": len(queries) / window_seconds, "hosts": float(len({q["host"] for q in queries})),
        "mean_label_length": mean(lengths), "max_label_length": float(max(lengths)),
        "mean_label_entropy": mean(entropies), "max_label_entropy": float(max(entropies)),
        "digit_label_share": mean([float(any(c.isdigit() for c in label)) for label in labels]),
        "hex_label_share": mean([float(bool(_HEX_LABEL.fullmatch(label))) for label in labels]),
        "mean_labels": mean([name.count(".") + 1 for name in unique]),
        "txt_share": share(sum(t in DNS_TXT_TYPES for t in types), len(types)),
        "address_share": share(sum(t in (_A, _AAAA) for t in types), len(types)),
        "cname_share": share(sum(a["type"] == _CNAME for a in answers), len(answers)),
        "log_mean_ttl": math.log1p(mean([a["ttl"] for a in answers])),
    }
