"""Read plaintext HTTP metadata from one TCP payload.

A packet is HTTP only when its payload begins with an HTTP start line.
Port 80 is not evidence. Cookie, Authorization, query strings, and message
bodies are not stored. A request split across several TCP packets is not
reassembled here.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

_REQUEST_LINE = re.compile(r"([A-Za-z][A-Za-z0-9-]{0,19}) (\S+) HTTP/\d\.\d\Z")
_RESPONSE_LINE = re.compile(r"HTTP/\d\.\d (\d{3})(?: [\x20-\x7e]*)?\Z")
_MEDIA_TYPE = re.compile(r"[!#$%&'*+.^_`|~0-9a-z-]+/[!#$%&'*+.^_`|~0-9a-z-]+")
_SKIPPED_HEADERS = {b"cookie", b"set-cookie", b"authorization", b"proxy-authorization"}
_MAX_LINE = 2048
_MAX_HEADER_LINES = 40


@dataclass(frozen=True, slots=True)
class HttpMetadata:
    """Plaintext HTTP fields visible in this one TCP payload."""

    method: str | None = None
    host: str | None = None
    path: str | None = None
    status: int | None = None
    user_agent: str | None = None
    content_type: str | None = None


@dataclass(frozen=True, slots=True)
class _Headers:
    host: str | None = None
    user_agent: str | None = None
    content_type: str | None = None


def parse_http_metadata(payload: bytes) -> HttpMetadata | None:
    """Return HTTP metadata, or ``None`` when the payload is not plaintext HTTP.

    A response stores its status code. The reason phrase is left out. Query
    strings are left out because they often carry tokens.
    """
    if not isinstance(payload, (bytes, bytearray)) or not payload:
        return None
    text_line, rest = _first_line(bytes(payload))
    if text_line is None:
        return None
    headers = _selected_headers(rest)
    request = _REQUEST_LINE.fullmatch(text_line)
    if request is None:
        response = _RESPONSE_LINE.fullmatch(text_line)
        if response is None:
            return None
        status = int(response.group(1))
        if not 100 <= status <= 599:
            return None
        return HttpMetadata(
            status=status,
            user_agent=headers.user_agent,
            content_type=headers.content_type,
        )
    method = request.group(1).upper()
    path, url_host = _request_target(request.group(2))
    return HttpMetadata(
        method=method,
        host=headers.host or url_host,
        path=path,
        user_agent=headers.user_agent,
        content_type=headers.content_type,
    )


def _first_line(payload: bytes) -> tuple[str | None, bytes]:
    raw_line, _, rest = payload.partition(b"\n")
    raw_line = raw_line.rstrip(b"\r")
    if not raw_line or len(raw_line) > _MAX_LINE or not raw_line.isascii():
        return None, b""
    return raw_line.decode("ascii"), rest


def _request_target(target: str) -> tuple[str | None, str | None]:
    if target == "*" or (target.startswith("/") and "://" not in target and "@" not in target):
        return _bounded(_without_query(target)), None
    if not target.startswith(("http://", "https://")):
        return None, None
    parts = urlsplit(target)
    if parts.username or parts.password or not parts.hostname:
        return None, None
    path = parts.path or "/"
    host = parts.hostname
    if parts.port is not None:
        host = f"{host}:{parts.port}"
    return _bounded(path), _bounded(host)


def _without_query(target: str) -> str:
    if target == "*":
        return target
    return target.split("?", 1)[0].split("#", 1)[0]


def _selected_headers(rest: bytes) -> _Headers:
    host: str | None = None
    user_agent: str | None = None
    content_type: str | None = None
    for index, raw_line in enumerate(rest.split(b"\n", _MAX_HEADER_LINES)):
        if index >= _MAX_HEADER_LINES:
            break
        line = raw_line.rstrip(b"\r")
        if line == b"":
            break
        name, separator, value = line.partition(b":")
        if separator != b":":
            continue
        key = name.strip().lower()
        if key in _SKIPPED_HEADERS:
            continue
        raw_value = value.strip()
        if not raw_value.isascii() or len(raw_value) > 2048:
            continue
        decoded = raw_value.decode("ascii")
        if key == b"host" and host is None:
            host = decoded
        elif key == b"user-agent" and user_agent is None:
            user_agent = _user_agent(decoded)
        elif key == b"content-type" and content_type is None:
            content_type = _media_type(decoded)
    return _Headers(host=host, user_agent=user_agent, content_type=content_type)


def _user_agent(value: str) -> str | None:
    if len(value) > 256 or "://" in value or "@" in value:
        return None
    return value


def _media_type(value: str) -> str | None:
    media = value.split(";", 1)[0].strip().lower()
    if _MEDIA_TYPE.fullmatch(media) is None:
        return None
    return media


def _bounded(value: str | None) -> str | None:
    if value is None or not value or len(value) > 2048 or "://" in value or "@" in value:
        return None
    return value
