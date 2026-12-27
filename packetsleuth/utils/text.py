"""Make text taken from a capture safe to display."""

from __future__ import annotations


def safe_text(value: object) -> str:
    """Escape control and other non-printable characters."""
    return "".join(
        char if char.isprintable() else char.encode("unicode_escape", "backslashreplace").decode("ascii")
        for char in str(value)
    )
