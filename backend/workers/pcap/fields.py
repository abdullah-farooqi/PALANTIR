"""Small helpers for reading tshark's tab-separated output, shared by the dissectors."""

MAX_NAME = 128


def first(value: str) -> str:
    """The first of several values tshark joined with "|"."""
    return value.split("|")[0] if value else ""


def text(value: str) -> str:
    """A short printable string: control characters dropped, length capped."""
    return "".join(c for c in value[:4 * MAX_NAME] if c.isprintable())[:MAX_NAME]
