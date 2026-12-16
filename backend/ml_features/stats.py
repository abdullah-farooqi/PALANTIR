"""Small sums shared by the feature modules. fsum keeps results the same whatever order the rows come in."""
from __future__ import annotations

import math
from collections import Counter
from collections.abc import Iterable, Sequence
from typing import Any


def share(part: float, whole: float) -> float:
    return part / whole if whole else 0.0


def mean(values: Sequence[float]) -> float:
    return math.fsum(values) / len(values) if values else 0.0


def spread(values: Sequence[float]) -> float:
    """Standard deviation as a share of the mean, so that big and small values compare."""
    middle = mean(values)
    return math.sqrt(math.fsum((value - middle) ** 2 for value in values) / len(values)) / middle if middle else 0.0


def seconds(row: dict[str, Any]) -> float:
    return (row["last_seen"] - row["first_seen"]).total_seconds()


def peak_per_second(rows: Iterable[dict[str, Any]]) -> int:
    return max(Counter(row["first_seen"].replace(microsecond=0) for row in rows).values(), default=0)
