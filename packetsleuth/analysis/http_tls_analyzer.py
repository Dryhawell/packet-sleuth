"""Summarize plaintext HTTP fields and visible TLS records.

The summary counts what this capture showed. It does not reassemble TCP
streams, decrypt TLS, or treat a missing server name as a vulnerability.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass

from packetsleuth.models.enums import Protocol
from packetsleuth.models.packet import Packet
from packetsleuth.models.validation import ModelValidationError

HTTP_NOTE = (
    "HTTP fields come from a plaintext start line in one TCP payload. "
    "Port 80 alone is not HTTP, and a request split across packets is not reassembled."
)
PRIVACY_NOTE = (
    "Cookies, authorization headers, URL userinfo, query strings, and TLS payloads are not stored. "
    "A ClientHello without a server name is not a vulnerability."
)
TLS_NOTE = (
    "The TLS version is the version advertised in the record or handshake. "
    "A supported_versions extension can show TLS 1.3 while the record header says 1.2. "
    "Application data is not decrypted."
)


@dataclass(frozen=True, slots=True)
class HttpMethodCount:
    """How many requests used one HTTP method."""

    method: str
    message_count: int


@dataclass(frozen=True, slots=True)
class HttpHostCount:
    """How many requests named one host."""

    host: str
    message_count: int


@dataclass(frozen=True, slots=True)
class HttpStatusCount:
    """How many responses carried one status code."""

    status_code: int
    message_count: int


@dataclass(frozen=True, slots=True)
class HttpValueCount:
    """How many HTTP messages carried one observed text value."""

    value: str
    message_count: int


@dataclass(frozen=True, slots=True)
class TlsValueCount:
    """How many TLS records carried one observed text value."""

    value: str
    message_count: int


@dataclass(frozen=True, slots=True)
class HttpTlsAnalysis:
    """HTTP and TLS facts computed from normalized packets."""

    http_messages: int
    tls_messages: int
    requests: int
    responses: int
    methods: tuple[HttpMethodCount, ...]
    hosts: tuple[HttpHostCount, ...]
    status_codes: tuple[HttpStatusCount, ...]
    content_types: tuple[HttpValueCount, ...]
    user_agents: tuple[HttpValueCount, ...]
    tls_versions: tuple[TlsValueCount, ...]
    tls_record_types: tuple[TlsValueCount, ...]
    tls_handshakes: tuple[TlsValueCount, ...]
    server_names: tuple[TlsValueCount, ...]
    client_hellos_without_sni: int
    note: str = HTTP_NOTE
    privacy_note: str = PRIVACY_NOTE
    tls_note: str = TLS_NOTE


def analyze_http_tls(packets: Sequence[Packet], *, limit: int | None = None) -> HttpTlsAnalysis:
    """Count HTTP and TLS metadata that is already present on ``packets``.

    ``limit`` keeps the first rows of each ranking. Rankings with equal counts
    use the method, host, status code, or name as the next key.
    """
    _require_packets(packets)
    _require_limit(limit)
    methods: Counter[str] = Counter()
    hosts: Counter[str] = Counter()
    statuses: Counter[int] = Counter()
    content_types: Counter[str] = Counter()
    user_agents: Counter[str] = Counter()
    versions: Counter[str] = Counter()
    record_types: Counter[str] = Counter()
    handshakes: Counter[str] = Counter()
    server_names: Counter[str] = Counter()
    http_messages = 0
    tls_messages = 0
    requests = 0
    responses = 0
    client_hellos_without_sni = 0

    for packet in packets:
        if _is_http(packet):
            http_messages += 1
            if packet.http_method is not None:
                requests += 1
                methods[packet.http_method] += 1
            if packet.http_host is not None:
                hosts[packet.http_host] += 1
            if packet.http_status is not None:
                responses += 1
                statuses[packet.http_status] += 1
            if packet.http_content_type is not None:
                content_types[packet.http_content_type] += 1
            if packet.http_user_agent is not None:
                user_agents[packet.http_user_agent] += 1
        if _is_tls(packet) and packet.tls_metadata is not None:
            tls_messages += 1
            metadata = packet.tls_metadata
            if metadata.version is not None:
                versions[metadata.version] += 1
            if metadata.record_type is not None:
                record_types[metadata.record_type] += 1
            if metadata.handshake_type is not None:
                handshakes[metadata.handshake_type] += 1
            if metadata.sni is not None:
                server_names[metadata.sni] += 1
            if metadata.handshake_type == "client_hello" and metadata.sni is None:
                client_hellos_without_sni += 1

    return HttpTlsAnalysis(
        http_messages=http_messages,
        tls_messages=tls_messages,
        requests=requests,
        responses=responses,
        methods=_text_rows(methods, HttpMethodCount, "method", limit),
        hosts=_text_rows(hosts, HttpHostCount, "host", limit),
        status_codes=_status_rows(statuses, limit),
        content_types=_text_rows(content_types, HttpValueCount, "value", limit),
        user_agents=_text_rows(user_agents, HttpValueCount, "value", limit),
        tls_versions=_text_rows(versions, TlsValueCount, "value", limit),
        tls_record_types=_text_rows(record_types, TlsValueCount, "value", limit),
        tls_handshakes=_text_rows(handshakes, TlsValueCount, "value", limit),
        server_names=_text_rows(server_names, TlsValueCount, "value", limit),
        client_hellos_without_sni=client_hellos_without_sni,
    )


def _require_packets(packets: Sequence[Packet]) -> None:
    if isinstance(packets, (str, bytes)) or not isinstance(packets, Sequence):
        raise ModelValidationError("HTTP and TLS analysis requires Packet records")
    if any(not isinstance(packet, Packet) for packet in packets):
        raise ModelValidationError("HTTP and TLS analysis requires Packet records")


def _require_limit(limit: int | None) -> None:
    if limit is None:
        return
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ModelValidationError("limit must be a positive integer")


def _is_http(packet: Packet) -> bool:
    return Protocol.HTTP in packet.layers or any(
        value is not None
        for value in (
            packet.http_method,
            packet.http_host,
            packet.http_path,
            packet.http_status,
            packet.http_user_agent,
            packet.http_content_type,
        )
    )


def _is_tls(packet: Packet) -> bool:
    return Protocol.TLS in packet.layers or packet.tls_metadata is not None


def _text_rows[Row](
    counts: Counter[str],
    row_type: type[Row],
    field_name: str,
    limit: int | None,
) -> tuple[Row, ...]:
    rows = [row_type(**{field_name: key, "message_count": counts[key]}) for key in counts]
    rows.sort(key=lambda item: (-item.message_count, getattr(item, field_name)))
    return _limited(rows, limit)


def _status_rows(counts: Counter[int], limit: int | None) -> tuple[HttpStatusCount, ...]:
    rows = [HttpStatusCount(status_code=code, message_count=counts[code]) for code in counts]
    rows.sort(key=lambda item: (-item.message_count, item.status_code))
    return _limited(rows, limit)


def _limited[T](rows: list[T], limit: int | None) -> tuple[T, ...]:
    if limit is None:
        return tuple(rows)
    return tuple(rows[:limit])
