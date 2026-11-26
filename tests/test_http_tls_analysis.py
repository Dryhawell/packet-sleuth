"""Tests for HTTP and TLS metadata summaries."""

import struct

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether

from packetsleuth.analysis import analyze_http_tls
from packetsleuth.models import ModelValidationError, Packet, Protocol, TlsMetadata
from packetsleuth.parsers import parse_frame
from tests.test_packet_parser import _frame


def _http(number: int, payload: bytes) -> Packet:
    raw = Ether() / IP(src="192.0.2.10", dst="192.0.2.20", ttl=64) / TCP(sport=40000, dport=8080, flags="PA") / payload
    return parse_frame(_frame(raw, number=number))


def _client_hello_without_sni() -> bytes:
    body = b"\x03\x03" + (b"\x11" * 32) + b"\x00" + b"\x00\x02\x00\x2f" + b"\x01\x00"
    handshake = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x03" + struct.pack("!H", len(handshake)) + handshake


def test_http_and_tls_summary_keeps_visible_metadata_only() -> None:
    packets = [
        _http(
            1,
            b"GET /reports/index.html?token=secret HTTP/1.1\r\n"
            b"Host: files.example\r\n"
            b"User-Agent: PacketSleuth/0.1\r\n"
            b"Content-Type: text/html; charset=utf-8\r\n"
            b"Cookie: session=secret\r\n\r\n",
        ),
        _http(
            2,
            b"POST /reports/upload HTTP/1.1\r\nHost: files.example\r\nUser-Agent: PacketSleuth/0.1\r\n\r\n",
        ),
        _http(3, b"HTTP/1.1 204 No Content\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"),
        _http(4, b"HTTP/1.1 404 Not Found\r\n\r\n"),
        parse_frame(
            _frame(
                Ether()
                / IP(src="192.0.2.10", dst="192.0.2.20", ttl=64)
                / TCP(sport=40000, dport=8443, flags="PA")
                / _client_hello_without_sni(),
                number=5,
            )
        ),
        parse_frame(
            _frame(
                Ether()
                / IP(src="192.0.2.10", dst="192.0.2.20", ttl=64)
                / TCP(sport=40000, dport=443, flags="PA")
                / b"\x17\x03\x03\x00\x05hello",
                number=6,
            )
        ),
    ]
    summary = analyze_http_tls(packets)

    assert packets[0].http_path == "/reports/index.html"
    assert "secret" not in (packets[0].http_path or "")
    assert "secret" not in (packets[0].http_user_agent or "")
    assert summary.http_messages == 4
    assert summary.requests == 2
    assert summary.responses == 2
    assert [(item.method, item.message_count) for item in summary.methods] == [("GET", 1), ("POST", 1)]
    assert summary.hosts[0].host == "files.example"
    assert summary.hosts[0].message_count == 2
    assert [(item.status_code, item.message_count) for item in summary.status_codes] == [(204, 1), (404, 1)]
    assert [(item.value, item.message_count) for item in summary.content_types] == [
        ("text/html", 1),
        ("text/plain", 1),
    ]
    assert summary.user_agents[0].value == "PacketSleuth/0.1"
    assert summary.tls_messages == 2
    assert summary.client_hellos_without_sni == 1
    assert summary.server_names == ()
    assert [item.value for item in summary.tls_record_types] == ["application_data", "handshake"]
    assert "hello" not in " ".join(item.value for item in summary.tls_versions)
    assert "not a vulnerability" in summary.privacy_note
    assert "not decrypted" in summary.tls_note


def test_equal_counts_order_by_the_smaller_status_code() -> None:
    packets = [
        Packet(
            packet_number=1,
            packet_length=80,
            layers=(Protocol.TCP, Protocol.HTTP),
            http_status=404,
        ),
        Packet(
            packet_number=2,
            packet_length=80,
            layers=(Protocol.TCP, Protocol.HTTP),
            http_status=204,
        ),
    ]
    summary = analyze_http_tls(packets)

    assert [item.status_code for item in summary.status_codes] == [204, 404]


def test_sni_is_counted_and_a_missing_name_stays_empty() -> None:
    packet = Packet(
        packet_number=1,
        packet_length=120,
        layers=(Protocol.TCP, Protocol.TLS),
        tls_metadata=TlsMetadata(
            version="TLS 1.3",
            sni="www.example.test",
            handshake_type="client_hello",
            record_type="handshake",
        ),
    )
    summary = analyze_http_tls([packet])

    assert summary.server_names[0].value == "www.example.test"
    assert summary.tls_versions[0].value == "TLS 1.3"
    assert summary.client_hellos_without_sni == 0


def test_empty_capture_and_invalid_input() -> None:
    summary = analyze_http_tls([])

    assert summary.http_messages == 0
    assert summary.tls_messages == 0
    assert summary.client_hellos_without_sni == 0
    assert summary.methods == ()
    with pytest.raises(ModelValidationError):
        Packet(packet_number=1, packet_length=40, http_path="/a?token=secret")
    with pytest.raises(ModelValidationError):
        analyze_http_tls(["packet"])  # type: ignore[list-item]
    with pytest.raises(ModelValidationError):
        analyze_http_tls([], limit=True)  # type: ignore[arg-type]
