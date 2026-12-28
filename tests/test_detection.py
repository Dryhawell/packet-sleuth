"""Tests for the port scan and NXDOMAIN rules."""

from datetime import datetime, timedelta, timezone

from packetsleuth.detection import (
    detect,
    detect_beacons,
    detect_host_sweeps,
    detect_nxdomain,
    detect_port_scans,
)
from packetsleuth.models import Packet, Protocol, TcpFlag

START = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _syn(number: int, port: int, seconds: float, flags: tuple[TcpFlag, ...] = (TcpFlag.SYN,)) -> Packet:
    return Packet(
        packet_number=number,
        timestamp=START + timedelta(seconds=seconds),
        layers=(Protocol.IPV4, Protocol.TCP),
        source_ip="192.0.2.10",
        destination_ip="192.0.2.20",
        source_port=40000,
        destination_port=port,
        packet_length=60,
        tcp_flags=frozenset(flags),
    )


def _answer(number: int, rcode: str) -> Packet:
    return Packet(
        packet_number=number,
        timestamp=START + timedelta(seconds=number),
        layers=(Protocol.IPV4, Protocol.UDP, Protocol.DNS),
        source_ip="192.0.2.53",
        destination_ip="192.0.2.10",
        source_port=53,
        destination_port=50000,
        packet_length=80,
        dns_query=f"name{number}.example.",
        dns_rcode=rcode,
    )


def test_twenty_ports_in_a_minute_raise_one_alert() -> None:
    packets = [_syn(index + 1, 1000 + index, index) for index in range(25)]

    (alert,) = detect_port_scans(packets)

    assert alert.evidence["distinct_ports"] == 25
    assert alert.source_ip == "192.0.2.10"
    assert alert.destination_ip == "192.0.2.20"
    assert len(alert.related_packet_numbers) == 25


def test_below_threshold_slow_repeated_or_reply_traffic_stays_quiet() -> None:
    few = [_syn(index + 1, 1000 + index, index) for index in range(19)]
    slow = [_syn(index + 1, 1000 + index, index * 10) for index in range(25)]
    repeated = [_syn(index + 1, 443, index) for index in range(25)]
    replies = [
        _syn(index + 1, 1000 + index, index, (TcpFlag.SYN, TcpFlag.ACK)) for index in range(25)
    ]

    for packets in (few, slow, repeated, replies):
        assert detect_port_scans(packets) == ()


def test_mostly_missing_names_raise_an_alert() -> None:
    packets = [_answer(index + 1, "NXDOMAIN") for index in range(10)]

    (alert,) = detect_nxdomain(packets)

    assert alert.source_ip == "192.0.2.10"
    assert alert.evidence["nxdomain_responses"] == 10


def test_few_or_diluted_nxdomain_answers_stay_quiet() -> None:
    few = [_answer(index + 1, "NXDOMAIN") for index in range(9)]
    diluted = [_answer(index + 1, "NXDOMAIN") for index in range(10)]
    diluted += [_answer(index + 11, "NOERROR") for index in range(11)]

    assert detect_nxdomain(few) == ()
    assert detect_nxdomain(diluted) == ()


def test_detect_orders_alerts_by_time() -> None:
    packets = [_answer(index + 1, "NXDOMAIN") for index in range(10)]
    packets += [_syn(index + 100, 1000 + index, 0) for index in range(20)]

    assert [alert.rule_id for alert in detect(packets)] == ["PS-SCAN-001", "PS-DNS-001"]


def _attempt(number: int, host: str, port: int, seconds: float, source_port: int = 40000) -> Packet:
    return Packet(
        packet_number=number,
        timestamp=START + timedelta(seconds=seconds),
        layers=(Protocol.IPV4, Protocol.TCP),
        source_ip="10.0.0.5",
        destination_ip=host,
        source_port=source_port,
        destination_port=port,
        packet_length=60,
        tcp_flags=frozenset({TcpFlag.SYN}),
    )


def test_one_port_on_many_hosts_is_a_sweep() -> None:
    packets = [_attempt(n, f"10.0.1.{n}", 445, n) for n in range(1, 21)]

    (alert,) = detect_host_sweeps(packets)

    assert alert.evidence["distinct_hosts"] == 20
    assert alert.evidence["port"] == 445
    assert detect_host_sweeps(packets[:19]) == ()


def test_browsing_many_public_web_servers_is_not_a_sweep() -> None:
    packets = [_attempt(n, f"93.184.216.{n}", 443, n) for n in range(1, 31)]

    assert detect_host_sweeps(packets) == ()


def test_steady_connections_raise_a_beacon_alert() -> None:
    packets = [_attempt(n, "10.0.0.9", 8443, n * 30 + n % 2, 40000 + n) for n in range(1, 9)]

    (alert,) = detect_beacons(packets)

    assert alert.evidence["connections"] == 8


def test_irregular_fast_or_retried_connections_are_not_beacons() -> None:
    irregular = [
        _attempt(n, "10.0.0.9", 8443, seconds, 40000 + n)
        for n, seconds in enumerate((0, 7, 50, 62, 200, 205, 400), start=1)
    ]
    fast = [_attempt(n, "10.0.0.9", 8443, n, 40000 + n) for n in range(1, 11)]
    retried = [_attempt(n, "10.0.0.9", 8443, n * 30) for n in range(1, 9)]

    for packets in (irregular, fast, retried):
        assert detect_beacons(packets) == ()
