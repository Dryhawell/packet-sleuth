"""Tests for bidirectional TCP and UDP flow grouping."""

from datetime import datetime, timedelta, timezone

import pytest

from packetsleuth.analysis import ConnectionAccumulator, analyze_connections
from packetsleuth.models import ModelValidationError, Packet, Protocol, TcpFlag

START = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


def _packet(
    number: int,
    layers: tuple[Protocol, ...],
    source: str,
    destination: str,
    source_port: int,
    destination_port: int,
    *,
    length: int = 60,
    when: datetime | None = START,
    flags: frozenset[TcpFlag] | None = None,
) -> Packet:
    return Packet(
        packet_number=number,
        packet_length=length,
        timestamp=when,
        layers=layers,
        source_ip=source,
        destination_ip=destination,
        source_port=source_port,
        destination_port=destination_port,
        ttl=64,
        tcp_flags=flags,
    )


def test_both_tcp_directions_and_http_share_one_flow() -> None:
    tcp = (Protocol.ETHERNET, Protocol.IPV4, Protocol.TCP)
    http = (Protocol.ETHERNET, Protocol.IPV4, Protocol.TCP, Protocol.HTTP)
    packets = [
        _packet(1, tcp, "192.0.2.10", "192.0.2.20", 12345, 80, flags=frozenset({TcpFlag.SYN})),
        _packet(
            2,
            tcp,
            "192.0.2.20",
            "192.0.2.10",
            80,
            12345,
            when=START + timedelta(seconds=1),
            flags=frozenset({TcpFlag.SYN, TcpFlag.ACK}),
        ),
        _packet(
            3,
            tcp,
            "192.0.2.10",
            "192.0.2.20",
            12345,
            80,
            length=52,
            when=START + timedelta(seconds=1),
            flags=frozenset({TcpFlag.ACK}),
        ),
        _packet(
            4,
            http,
            "192.0.2.10",
            "192.0.2.20",
            12345,
            80,
            length=200,
            when=START + timedelta(seconds=2),
            flags=frozenset({TcpFlag.PSH, TcpFlag.ACK}),
        ),
        _packet(
            5,
            tcp,
            "192.0.2.20",
            "192.0.2.10",
            80,
            12345,
            length=52,
            when=START + timedelta(seconds=3),
            flags=frozenset({TcpFlag.ACK}),
        ),
        Packet(
            packet_number=6,
            packet_length=70,
            timestamp=START,
            layers=(Protocol.ETHERNET, Protocol.IPV4, Protocol.ICMP),
            source_ip="192.0.2.1",
            destination_ip="192.0.2.10",
            ttl=54,
        ),
    ]
    summary = analyze_connections(packets)
    flow = summary.flows[0].connection

    assert summary.tcp_flows == 1
    assert summary.udp_flows == 0
    assert summary.flow_packets == 5
    assert summary.skipped_packets == 1
    assert flow.endpoint_a_ip == "192.0.2.10"
    assert flow.endpoint_a_port == 12345
    assert flow.packets_a_to_b == 3
    assert flow.packets_b_to_a == 2
    assert flow.bytes_a_to_b == 312
    assert flow.bytes_b_to_a == 112
    assert flow.duration_seconds == 3
    assert flow.packet_numbers == (1, 2, 3, 4, 5)
    assert flow.originator_ip == "192.0.2.10"
    assert flow.originator_port == 12345
    assert flow.tcp_flags == frozenset({TcpFlag.SYN, TcpFlag.ACK, TcpFlag.PSH})
    assert summary.flows[0].tcp.syn_observed is True
    assert summary.flows[0].tcp.syn_ack_observed is True
    assert summary.flows[0].tcp.fin_observed is False
    assert "not who started" in summary.note
    assert "do not prove that a handshake finished" in summary.note


def test_midstream_tcp_has_no_invented_originator() -> None:
    tcp = (Protocol.ETHERNET, Protocol.IPV4, Protocol.TCP)
    packets = [
        _packet(1, tcp, "192.0.2.20", "192.0.2.10", 443, 51515, flags=frozenset({TcpFlag.ACK, TcpFlag.PSH})),
        _packet(
            2,
            tcp,
            "192.0.2.10",
            "192.0.2.20",
            51515,
            443,
            when=START + timedelta(seconds=4),
            flags=frozenset({TcpFlag.FIN, TcpFlag.ACK}),
        ),
    ]
    summary = analyze_connections(packets)
    flow = summary.flows[0]

    assert flow.connection.originator_ip is None
    assert flow.connection.originator_port is None
    assert flow.tcp.syn_observed is False
    assert flow.tcp.fin_observed is True
    assert flow.connection.duration_seconds == 4
    assert "did not show who started" in summary.originator_note


def test_syn_ack_alone_does_not_name_the_other_side() -> None:
    packet = _packet(
        1,
        (Protocol.ETHERNET, Protocol.IPV4, Protocol.TCP),
        "192.0.2.20",
        "192.0.2.10",
        80,
        12345,
        flags=frozenset({TcpFlag.SYN, TcpFlag.ACK}),
    )
    flow = analyze_connections([packet]).flows[0]

    assert flow.connection.originator_ip is None
    assert flow.tcp.syn_observed is False
    assert flow.tcp.syn_ack_observed is True


def test_udp_directions_share_a_flow_and_stay_separate_from_tcp() -> None:
    udp = (Protocol.ETHERNET, Protocol.IPV6, Protocol.UDP)
    tcp = (Protocol.ETHERNET, Protocol.IPV6, Protocol.TCP)
    packets = [
        _packet(2, udp, "2001:db8::2", "2001:db8::1", 53, 53000, length=80),
        _packet(
            1,
            udp,
            "2001:db8::1",
            "2001:db8::2",
            53000,
            53,
            length=40,
            when=START + timedelta(seconds=2),
        ),
        _packet(
            3,
            tcp,
            "2001:db8::1",
            "2001:db8::2",
            53000,
            53,
            flags=frozenset({TcpFlag.SYN}),
        ),
    ]
    summary = analyze_connections(packets)
    udp_flow = next(item for item in summary.flows if item.connection.protocol is Protocol.UDP)
    tcp_flow = next(item for item in summary.flows if item.connection.protocol is Protocol.TCP)

    assert summary.udp_flows == 1
    assert summary.tcp_flows == 1
    assert udp_flow.connection.key != tcp_flow.connection.key
    assert udp_flow.connection.endpoint_a_ip == "2001:db8::1"
    assert udp_flow.connection.packets_a_to_b == 1
    assert udp_flow.connection.packets_b_to_a == 1
    assert udp_flow.connection.bytes_a_to_b == 40
    assert udp_flow.connection.originator_ip == "2001:db8::1"
    assert udp_flow.connection.originator_port == 53000
    assert udp_flow.connection.tcp_flags == frozenset()
    assert udp_flow.tcp.syn_observed is False
    assert udp_flow.connection.duration_seconds == 2
    assert udp_flow.connection.packet_numbers == (1, 2)
    assert [item.connection.protocol for item in summary.flows] == [Protocol.UDP, Protocol.TCP]


def test_equal_addresses_use_the_lower_port_as_endpoint_a() -> None:
    packet = _packet(
        1,
        (Protocol.ETHERNET, Protocol.IPV4, Protocol.TCP),
        "192.0.2.10",
        "192.0.2.10",
        12345,
        80,
        flags=frozenset({TcpFlag.SYN}),
    )
    flow = analyze_connections([packet]).flows[0].connection

    assert flow.endpoint_a_port == 80
    assert flow.endpoint_b_port == 12345
    assert flow.packets_a_to_b == 0
    assert flow.packets_b_to_a == 1
    assert flow.originator_port == 12345


def test_missing_time_and_duplicate_numbers_stay_explicit() -> None:
    tcp = (Protocol.ETHERNET, Protocol.IPV4, Protocol.TCP)
    first = _packet(1, tcp, "192.0.2.10", "192.0.2.20", 12345, 80, when=None, flags=frozenset({TcpFlag.ACK}))
    duplicate = _packet(1, tcp, "192.0.2.10", "192.0.2.20", 12345, 80, length=999, flags=frozenset({TcpFlag.ACK}))
    summary = analyze_connections([first, duplicate])
    flow = summary.flows[0].connection

    assert flow.packet_count == 1
    assert flow.bytes_transferred == 60
    assert flow.first_seen is None
    assert flow.duration_seconds is None
    assert summary.skipped_packets == 1
    assert "left empty" in summary.duration_note


def test_empty_input_has_no_flows() -> None:
    summary = analyze_connections([])

    assert summary.flows == ()
    assert summary.flow_packets == 0
    assert summary.skipped_packets == 0


def test_invalid_input_is_rejected() -> None:
    with pytest.raises(ModelValidationError):
        analyze_connections(["packet"])  # type: ignore[list-item]


def test_accumulator_without_packet_numbers_keeps_the_counters() -> None:
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    packets = [
        Packet(
            packet_number=number,
            packet_length=60,
            timestamp=start + timedelta(seconds=number),
            layers=(Protocol.IPV4, Protocol.UDP),
            source_ip="10.0.0.1",
            destination_ip="10.0.0.2",
            source_port=5000,
            destination_port=53,
        )
        for number in (1, 2, 3)
    ]
    accumulator = ConnectionAccumulator(keep_packet_numbers=False)
    for packet in packets:
        accumulator.add(packet)

    (flow,) = accumulator.result().flows

    assert flow.connection.packet_numbers == ()
    assert flow.connection.packet_count == 3
    assert flow.connection.duration_seconds == 2.0
