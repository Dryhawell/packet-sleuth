"""Build one report from the summaries and write it as JSON or HTML.

A report holds summaries and alerts, never packet payloads. An existing file
is not overwritten, so a capture cannot be replaced by mistake.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import fields, is_dataclass
from datetime import datetime
from enum import Enum
from html import escape
from pathlib import Path

from packetsleuth.utils.text import safe_text

_STYLE = (
    "body{font-family:system-ui,sans-serif;margin:2rem;line-height:1.5}"
    "table{border-collapse:collapse;margin:.5rem 0 1rem}"
    "th,td{border:1px solid #bbb;padding:.25rem .6rem;text-align:left;vertical-align:top}"
    "td{overflow-wrap:break-word;max-width:60rem}"
)


def build_report(sections: Mapping[str, object]) -> dict[str, object]:
    """Turn dataclasses, enums, and tuples into plain JSON-ready values."""
    return {name: _plain(value) for name, value in sections.items()}


def render_json(report: Mapping[str, object]) -> str:
    """Return the report as ASCII-only JSON."""
    return json.dumps(report, indent=2) + "\n"


def render_html(report: Mapping[str, object]) -> str:
    """Return a self-contained page with every captured value escaped."""
    body = "".join(f"<h2>{_text(_label(name))}</h2>{_html(value)}" for name, value in report.items())
    return (
        '<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'\">\n"
        "<title>PacketSleuth report</title>\n"
        f"<style>{_STYLE}</style>\n</head>\n<body>\n<h1>PacketSleuth report</h1>\n"
        f"{body}\n</body>\n</html>\n"
    )


def write_report(path: str | Path, text: str) -> None:
    """Write ``text`` to a new file, creating parent folders.

    Raises:
        FileExistsError: The file is already there.
        OSError: The file cannot be written.
    """
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("x", encoding="utf-8", errors="backslashreplace") as handle:
        handle.write(text)


def _plain(value: object) -> object:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, datetime):
        return value.isoformat()
    if hasattr(value, "to_dict"):
        return _plain(value.to_dict())
    if is_dataclass(value):
        return {item.name: _plain(getattr(value, item.name)) for item in fields(value)}
    if isinstance(value, Mapping):
        return {key: _plain(item) for key, item in value.items()}
    if isinstance(value, (set, frozenset)):
        return sorted(_plain(item) for item in value)
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    return value


def _html(value: object) -> str:
    if isinstance(value, Mapping):
        rows = "".join(
            f"<tr><th>{_text(_label(key))}</th><td>{_html(item)}</td></tr>" for key, item in value.items()
        )
        return f"<table>{rows}</table>"
    if isinstance(value, Sequence) and not isinstance(value, str):
        if not value:
            return "<p>None</p>"
        if all(isinstance(item, Mapping) for item in value):
            # Records with nested values are too wide for one row each.
            if any(isinstance(cell, (Mapping, list)) for item in value for cell in item.values()):
                return "".join(_html(item) for item in value)
            names = list(value[0])
            head = "".join(f"<th>{_text(_label(name))}</th>" for name in names)
            rows = "".join(
                "<tr>" + "".join(f"<td>{_html(item.get(name))}</td>" for name in names) + "</tr>"
                for item in value
            )
            return f"<table><tr>{head}</tr>{rows}</table>"
        return _text(", ".join(str(item) for item in value))
    if value is None:
        return "&ndash;"
    if isinstance(value, float):
        return _number(value)
    return _text(value)


def _number(value: float) -> str:
    """Round for reading. The JSON report keeps the full value."""
    if value and abs(value) < 0.01:
        return f"{value:.3g}"
    return f"{value:.2f}".rstrip("0").rstrip(".")


def _label(name: object) -> str:
    return str(name).replace("_", " ").capitalize().replace("ips", "IPs").replace(" ip", " IP")


def _text(value: object) -> str:
    return escape(safe_text(value))
