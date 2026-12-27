"""Tests for capture-wide packet, byte, protocol, endpoint, and rate summaries."""

from datetime import datetime, timedelta, timezone

import pytest

from packetsleuth.analysis import AddressClass, analyze_traffic
from packetsleuth.models import ModelValidationError, Packet, Protocol

START = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


def _packet(
    number: int,
    length: int,
    layers: tuple[Protocol, ...],
    *,
    when: datetime | None = START,
    source: str | None = None,
    destination: str | None = None,
    source_port: int | None = None,
    destination_port: int | None = None,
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
        ttl=64 if Protocol.IPV4 in layers or Protocol.IPV6 in layers else None,
    )


def test_statistics_rank_volume_without_reading_ports_as_protocols() -> None:
    packets = [
        _packet(
            1,
            100,
            (Protocol.ETHERNET, Protocol.IPV4, Protocol.TCP),
            source="192.0.2.10",
            destination="10.0.0.1",
            source_port=12345,
            destination_port=80,
        ),
        _packet(
            2,
            200,
            (Protocol.ETHERNET, Protocol.IPV4, Protocol.TCP),
            when=START + timedelta(seconds=2),
            source="192.0.2.10",
            destination="10.0.0.1",
            source_port=12345,
            destination_port=80,
        ),
        _packet(
            3,
            50,
            (Protocol.ETHERNET, Protocol.IPV4, Protocol.UDP),
            when=START + timedelta(seconds=2),
            source="192.0.2.10",
            destination="192.0.2.53",
            source_port=41000,
            destination_port=53,
        ),
        _packet(
            4,
            42,
            (Protocol.ETHERNET, Protocol.ARP),
            when=START + timedelta(seconds=4),
            source="192.0.2.10",
            destination="198.51.100.20",
        ),
        _packet(5, 10, (), when=None),
    ]
    summary = analyze_traffic(packets)

    assert summary.packet_count == 5
    assert summary.byte_count == 402
    assert summary.average_packet_bytes == pytest.approx(80.4)
    assert summary.duration_seconds == pytest.approx(4.0)
    assert summary.timestamped_packets == 4
    assert summary.untimestamped_packets == 1
    assert summary.packet_rate == pytest.approx(1.0)
    assert summary.throughput_bits_per_second == pytest.approx(784.0)
    assert sum(item.packet_count for item in summary.protocols) == 5
    assert [(item.protocol, item.packet_count, item.byte_count) for item in summary.protocols] == [
        (Protocol.TCP, 2, 300),
        (Protocol.UDP, 1, 50),
        (Protocol.ARP, 1, 42),
        (Protocol.UNKNOWN, 1, 10),
    ]
    by_address = {item.address: item for item in summary.top_ips}
    assert "198.51.100.20" not in by_address
    assert by_address["192.0.2.10"].packet_count == 3
    assert by_address["192.0.2.10"].byte_count == 350
    assert by_address["192.0.2.10"].classification is AddressClass.RESERVED
    assert by_address["10.0.0.1"].classification is AddressClass.PRIVATE
    assert [(item.transport, item.port, item.packet_count) for item in summary.top_destination_ports] == [
        (Protocol.TCP, 80, 2),
        (Protocol.UDP, 53, 1),
    ]
    assert summary.protocols[0].protocol is Protocol.TCP
    assert "highest identified layer" in summary.protocol_note
    assert "does not identify the application" in summary.port_note
    assert "not burst detections" in summary.rate_note
    assert "observed frame lengths" in summary.volume_note


def test_http_is_not_also_counted_as_tcp() -> None:
    packet = _packet(
        1,
        120,
        (Protocol.ETHERNET, Protocol.IPV4, Protocol.TCP, Protocol.HTTP),
        source="192.0.2.10",
        destination="192.0.2.20",
        source_port=12345,
        destination_port=80,
    )
    summary = analyze_traffic([packet])

    assert [item.protocol for item in summary.protocols] == [Protocol.HTTP]
    assert summary.top_destination_ports[0].port == 80
    assert summary.top_destination_ports[0].transport is Protocol.TCP


def test_equal_endpoint_counts_order_by_address() -> None:
    packets = [
        _packet(
            1,
            100,
            (Protocol.ETHERNET, Protocol.IPV4, Protocol.TCP),
            source="192.0.2.20",
            destination="10.0.0.1",
            source_port=12345,
            destination_port=80,
        ),
        _packet(
            2,
            100,
            (Protocol.ETHERNET, Protocol.IPV4, Protocol.TCP),
            source="192.0.2.10",
            destination="10.0.0.1",
            source_port=12346,
            destination_port=80,
        ),
    ]
    summary = analyze_traffic(packets)

    assert [item.address for item in summary.top_sources] == ["192.0.2.10", "192.0.2.20"]
    assert summary.top_destinations[0].packet_count == 2
    assert summary.top_destinations[0].byte_count == 200


def test_one_address_on_both_sides_is_counted_once() -> None:
    packet = _packet(
        1,
        80,
        (Protocol.ETHERNET, Protocol.IPV6, Protocol.UDP),
        source="2001:db8::1",
        destination="2001:db8::1",
        source_port=53,
        destination_port=53,
    )
    summary = analyze_traffic([packet])

    assert summary.top_ips[0].address == "2001:db8::1"
    assert summary.top_ips[0].version == 6
    assert summary.top_ips[0].packet_count == 1
    assert summary.top_ips[0].classification is AddressClass.RESERVED
    assert summary.top_sources[0].packet_count == 1
    assert summary.top_destinations[0].packet_count == 1


def test_zero_duration_does_not_invent_a_rate() -> None:
    packets = [
        _packet(1, 40, (Protocol.ETHERNET,), when=START),
        _packet(2, 40, (Protocol.ETHERNET,), when=START),
    ]
    summary = analyze_traffic(packets)

    assert summary.duration_seconds == 0.0
    assert summary.packet_rate is None
    assert summary.throughput_bits_per_second is None


def test_empty_capture_has_no_invented_volume() -> None:
    summary = analyze_traffic([])

    assert summary.packet_count == 0
    assert summary.byte_count == 0
    assert summary.average_packet_bytes is None
    assert summary.duration_seconds is None
    assert summary.packet_rate is None
    assert summary.protocols == ()
    assert summary.top_ips == ()


def test_limit_keeps_the_first_ranked_rows() -> None:
    packets = [
        _packet(
            1,
            100,
            (Protocol.ETHERNET, Protocol.IPV4, Protocol.UDP),
            source="192.0.2.10",
            destination="192.0.2.20",
            source_port=1,
            destination_port=10,
        ),
        _packet(
            2,
            10,
            (Protocol.ETHERNET, Protocol.IPV4, Protocol.UDP),
            source="192.0.2.30",
            destination="192.0.2.40",
            source_port=2,
            destination_port=20,
        ),
    ]
    summary = analyze_traffic(packets, limit=1)

    assert len(summary.top_ips) == 1
    assert summary.top_ips[0].address == "192.0.2.10"
    assert len(summary.top_destination_ports) == 1
    assert summary.top_destination_ports[0].port == 10
    assert len(summary.protocols) == 1


def test_invalid_input_is_rejected() -> None:
    with pytest.raises(ModelValidationError):
        analyze_traffic(["packet"])  # type: ignore[list-item]
    with pytest.raises(ModelValidationError):
        analyze_traffic([], limit=0)
    with pytest.raises(ModelValidationError):
        analyze_traffic([], limit=True)  # type: ignore[arg-type]


def test_capture_shorter_than_one_second_has_no_rate() -> None:
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    packets = [
        Packet(packet_number=1, packet_length=60, timestamp=start),
        Packet(packet_number=2, packet_length=60, timestamp=start + timedelta(microseconds=15)),
    ]

    summary = analyze_traffic(packets)

    assert summary.duration_seconds == pytest.approx(0.000015)
    assert summary.packet_rate is None
    assert summary.throughput_bits_per_second is None
