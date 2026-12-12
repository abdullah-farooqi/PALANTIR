"""The master and the dashboard must print the same size for the same file."""
from api.v1.investigations import _format_bytes


def test_sizes_use_decimal_units_like_the_dashboard():
    assert _format_bytes(None) == "—"
    assert _format_bytes(999) == "999 B"
    assert _format_bytes(64_100) == "64.1 KB"
    assert _format_bytes(1_000) == "1.00 KB"
    assert _format_bytes(10_501) == "10.5 KB"
    assert _format_bytes(1_048_576_000) == "1.05 GB"
    assert _format_bytes(62_600) == "62.6 KB"
