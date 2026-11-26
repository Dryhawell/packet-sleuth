"""Tests for DNS query, response, type, TTL, and NXDOMAIN summaries."""

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether

import pytest

from packetsleuth.analysis import analyze_dns
from packetsleuth.models import ModelValidationError, Packet, Protocol
from packetsleuth.parsers import parse_frame
from tests.test_packet_parser import _frame


def _dns(number: int, message: DNS, source: str = "192.0.2.10", destination: str = "192.0.2.53") -> Packet:
    raw = Ether() / IP(src=source, dst=destination, ttl=64) / UDP(sport=41000, dport=53) / message
    return parse_frame(_frame(raw, number=number))


def _query(number: int, name: str, qtype: str) -> Packet:
    return _dns(number, DNS(rd=1, qd=DNSQR(qname=name, qtype=qtype)))


def _answer(number: int, name: str, qtype: str, ttl: int, rdata: str) -> Packet:
    return _dns(
        number,
        DNS(
            qr=1,
            qd=DNSQR(qname=name, qtype=qtype),
            an=DNSRR(rrname=name, type=qtype, ttl=ttl, rdata=rdata),
        ),
        source="192.0.2.53",
        destination="192.0.2.10",
    )


def test_dns_summary_counts_queries_types_ttl_and_nxdomain() -> None:
    packets = [
        _query(1, "example.test", "A"),
        _query(2, "example.test", "A"),
        _query(3, "Example.Test", "A"),
        _query(4, "other.test", "AAAA"),
        _answer(5, "example.test", "A", 300, "192.0.2.80"),
        _answer(6, "example.test", "A", 300, "192.0.2.80"),
        _answer(7, "other.test", "AAAA", 60, "2001:db8::80"),
        _dns(
            8,
            DNS(qr=1, rcode=3, qd=DNSQR(qname="missing.example", qtype="A")),
            source="192.0.2.53",
            destination="192.0.2.10",
        ),
        _dns(
            9,
            DNS(qr=1, rcode=3, qd=DNSQR(qname="missing.example", qtype="A")),
            source="192.0.2.53",
            destination="192.0.2.10",
        ),
        _answer(10, "token.example", "TXT", 120, "secret-token"),
        parse_frame(
            _frame(
                Ether() / IP(src="192.0.2.10", dst="192.0.2.53", ttl=64) / UDP(sport=41000, dport=53) / b"hello world!!",
                number=11,
            )
        ),
    ]
    summary = analyze_dns(packets)

    assert "secret-token" not in (packets[9].dns_response or "")
    assert packets[9].dns_answer_type == "TXT"
    assert packets[9].dns_answer_ttl == 120
    assert packets[10].protocol is Protocol.UDP
    assert summary.dns_messages == 10
    assert summary.query_messages == 4
    assert summary.response_messages == 6
    assert summary.nxdomain_responses == 2
    assert summary.nxdomain_ratio == pytest.approx(2 / 6)
    assert [(item.name, item.message_count) for item in summary.query_names] == [
        ("example.test.", 2),
        ("Example.Test.", 1),
        ("other.test.", 1),
    ]
    assert summary.nxdomain_names[0].name == "missing.example."
    assert summary.nxdomain_names[0].message_count == 2
    assert [(item.record_type, item.message_count) for item in summary.question_types] == [
        ("A", 7),
        ("AAAA", 2),
        ("TXT", 1),
    ]
    assert [(item.record_type, item.message_count) for item in summary.answer_types] == [
        ("A", 2),
        ("AAAA", 1),
        ("TXT", 1),
    ]
    assert [(item.rcode, item.message_count) for item in summary.rcodes] == [
        ("NOERROR", 4),
        ("NXDOMAIN", 2),
    ]
    assert [item.value for item in summary.answer_ttls] == [60, 120, 300]
    assert summary.minimum_answer_ttl == 60
    assert summary.maximum_answer_ttl == 300
    assert summary.most_common_answer_ttl == 300
    assert 64 not in {item.value for item in summary.answer_ttls}
    assert "Port 53 alone is not DNS" in summary.note
    assert "not the IP header TTL" in summary.ttl_note
    assert "ratio is a statistic" in summary.nxdomain_note


def test_equal_ttls_choose_the_lower_value_and_old_summary_still_counts() -> None:
    packets = [
        Packet(
            packet_number=1,
            packet_length=80,
            layers=(Protocol.UDP, Protocol.DNS),
            dns_query="example.test.",
            dns_query_type="A",
            dns_rcode="NOERROR",
            dns_answer_type="A",
            dns_answer_ttl=300,
        ),
        Packet(
            packet_number=2,
            packet_length=80,
            layers=(Protocol.UDP, Protocol.DNS),
            dns_query="example.test.",
            dns_query_type="a",
            dns_rcode="noerror",
            dns_answer_type="A",
            dns_answer_ttl=60,
        ),
        Packet(
            packet_number=3,
            packet_length=70,
            layers=(Protocol.UDP, Protocol.DNS),
            dns_query="missing.example.",
            dns_response="NXDOMAIN",
        ),
    ]
    summary = analyze_dns(packets)

    assert summary.most_common_answer_ttl == 60
    assert summary.query_messages == 0
    assert summary.nxdomain_responses == 1
    assert summary.question_types[0].record_type == "A"
    assert summary.question_types[0].message_count == 2


def test_empty_capture_has_no_invented_dns_rate() -> None:
    summary = analyze_dns([])

    assert summary.dns_messages == 0
    assert summary.nxdomain_ratio is None
    assert summary.query_names == ()
    assert summary.most_common_answer_ttl is None


def test_limit_and_invalid_input() -> None:
    packet = _query(1, "example.test", "A")
    other = _query(2, "other.test", "A")

    assert [item.name for item in analyze_dns([packet, other, packet], limit=1).query_names] == ["example.test."]
    with pytest.raises(ModelValidationError):
        Packet(packet_number=1, packet_length=40, dns_answer_type="A")
    with pytest.raises(ModelValidationError):
        analyze_dns(["packet"])  # type: ignore[list-item]
    with pytest.raises(ModelValidationError):
        analyze_dns([], limit=0)
