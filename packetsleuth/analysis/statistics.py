"""Summarize volume, protocols, endpoints, ports, and average rate.

The summary describes what the capture contains. It does not decide that a
rate is suspicious, and it does not turn a port number into an application
protocol. Burst detection belongs to a later phase.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime

from packetsleuth.analysis.ip_analyzer import ADDRESS_CLASS_NOTE, AddressClass, classify_ip
from packetsleuth.models.enums import Protocol
from packetsleuth.models.packet import Packet
from packetsleuth.models.validation import ModelValidationError

PROTOCOL_NOTE = (
    "Each packet is counted once, under its highest identified layer. "
    "A port number does not choose that layer."
)
PORT_NOTE = (
    "Port rankings count observed TCP and UDP port numbers. "
    "A port does not identify the application protocol."
)
RATE_NOTE = (
    "Packet rate and throughput are averages from the earliest timestamp to the latest. "
    "They are not burst detections, and a capture shorter than one second has none. Packets without a timestamp remain in the totals "
    "and stay out of the rate."
)
_MINIMUM_RATE_SECONDS = 1.0
VOLUME_NOTE = "Byte totals are observed frame lengths. They are not reassembled stream sizes."


@dataclass(frozen=True, slots=True)
class ProtocolVolume:
    """How many packets and bytes used one highest-layer protocol."""

    protocol: Protocol
    packet_count: int
    byte_count: int


@dataclass(frozen=True, slots=True)
class IpVolume:
    """Traffic volume for one IP-header address."""

    address: str
    version: int
    classification: AddressClass
    packet_count: int
    byte_count: int


@dataclass(frozen=True, slots=True)
class PortVolume:
    """Traffic volume for one TCP or UDP port number."""

    transport: Protocol
    port: int
    packet_count: int
    byte_count: int


@dataclass(frozen=True, slots=True)
class TrafficStatistics:
    """Capture-wide counts computed from normalized packets."""

    packet_count: int
    byte_count: int
    average_packet_bytes: float | None
    duration_seconds: float | None
    packet_rate: float | None
    throughput_bits_per_second: float | None
    timestamped_packets: int
    untimestamped_packets: int
    protocols: tuple[ProtocolVolume, ...]
    top_ips: tuple[IpVolume, ...]
    top_sources: tuple[IpVolume, ...]
    top_destinations: tuple[IpVolume, ...]
    top_destination_ports: tuple[PortVolume, ...]
    top_source_ports: tuple[PortVolume, ...]
    protocol_note: str = PROTOCOL_NOTE
    port_note: str = PORT_NOTE
    rate_note: str = RATE_NOTE
    volume_note: str = VOLUME_NOTE
    address_note: str = ADDRESS_CLASS_NOTE


class TrafficAccumulator:
    """Build traffic statistics one packet at a time."""

    def __init__(self, limit: int | None = None) -> None:
        _require_limit(limit)
        self.limit = limit
        self.protocol_counts: dict[Protocol, list[int]] = {}
        self.combined: dict[str, list[int]] = {}
        self.sources: dict[str, list[int]] = {}
        self.destinations: dict[str, list[int]] = {}
        self.source_ports: dict[tuple[Protocol, int], list[int]] = {}
        self.destination_ports: dict[tuple[Protocol, int], list[int]] = {}
        self.first_seen: datetime | None = None
        self.last_seen: datetime | None = None
        self.timestamped_packets = 0
        self.timestamped_bytes = 0
        self.packet_count = 0
        self.byte_count = 0

    def add(self, packet: Packet) -> None:
        """Count one packet."""
        self.packet_count += 1
        self.byte_count += packet.packet_length
        _add(self.protocol_counts, packet.protocol, packet.packet_length)
        moment = packet.timestamp
        if moment is not None:
            self.timestamped_packets += 1
            self.timestamped_bytes += packet.packet_length
            if self.first_seen is None or moment < self.first_seen:
                self.first_seen = moment
            if self.last_seen is None or moment > self.last_seen:
                self.last_seen = moment
        _add_endpoints(packet, self.combined, self.sources, self.destinations)
        _add_ports(packet, self.source_ports, self.destination_ports)

    def result(self) -> TrafficStatistics:
        """Return the statistics of the packets added so far."""
        duration, packet_rate, throughput = _rate(
            self.first_seen, self.last_seen, self.timestamped_packets, self.timestamped_bytes
        )
        count, limit = self.packet_count, self.limit
        return TrafficStatistics(
            packet_count=count,
            byte_count=self.byte_count,
            average_packet_bytes=None if count == 0 else self.byte_count / count,
            duration_seconds=duration,
            packet_rate=packet_rate,
            throughput_bits_per_second=throughput,
            timestamped_packets=self.timestamped_packets,
            untimestamped_packets=count - self.timestamped_packets,
            protocols=_protocol_rows(self.protocol_counts, limit),
            top_ips=_ip_rows(self.combined, limit),
            top_sources=_ip_rows(self.sources, limit),
            top_destinations=_ip_rows(self.destinations, limit),
            top_destination_ports=_port_rows(self.destination_ports, limit),
            top_source_ports=_port_rows(self.source_ports, limit),
        )


def analyze_traffic(
    packets: Sequence[Packet],
    *,
    limit: int | None = None,
) -> TrafficStatistics:
    """Rank protocols, IP endpoints, and ports observed in ``packets``.

    IP rankings use IPv4 and IPv6 header addresses. An ARP protocol address
    stays in the packet and byte totals, and stays out of the IP tables.
    ``limit`` keeps the first rows of each ranking. ``None`` keeps every row.

    When packet counts match, the larger byte count ranks first, then the
    protocol name, address, or port number. Packet rate is ``None`` when the
    capture spans less than one second.
    """
    _require_packets(packets)
    accumulator = TrafficAccumulator(limit)
    for packet in packets:
        accumulator.add(packet)
    return accumulator.result()


def _require_packets(packets: Sequence[Packet]) -> None:
    if isinstance(packets, (str, bytes)) or not isinstance(packets, Sequence):
        raise ModelValidationError("traffic statistics require Packet records")
    if any(not isinstance(packet, Packet) for packet in packets):
        raise ModelValidationError("traffic statistics require Packet records")


def _require_limit(limit: int | None) -> None:
    if limit is None:
        return
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ModelValidationError("limit must be a positive integer")


def _add(bucket: dict[object, list[int]], key: object, length: int) -> None:
    counts = bucket.setdefault(key, [0, 0])
    counts[0] += 1
    counts[1] += length


def _add_endpoints(
    packet: Packet,
    combined: dict[str, list[int]],
    sources: dict[str, list[int]],
    destinations: dict[str, list[int]],
) -> None:
    if Protocol.IPV4 not in packet.layers and Protocol.IPV6 not in packet.layers:
        return
    seen: set[str] = set()
    if packet.source_ip is not None:
        _add(sources, packet.source_ip, packet.packet_length)
        seen.add(packet.source_ip)
    if packet.destination_ip is not None:
        _add(destinations, packet.destination_ip, packet.packet_length)
        seen.add(packet.destination_ip)
    for address in seen:
        _add(combined, address, packet.packet_length)


def _add_ports(
    packet: Packet,
    source_ports: dict[tuple[Protocol, int], list[int]],
    destination_ports: dict[tuple[Protocol, int], list[int]],
) -> None:
    if Protocol.TCP in packet.layers:
        transport = Protocol.TCP
    elif Protocol.UDP in packet.layers:
        transport = Protocol.UDP
    else:
        return
    if packet.source_port is not None:
        _add(source_ports, (transport, packet.source_port), packet.packet_length)
    if packet.destination_port is not None:
        _add(destination_ports, (transport, packet.destination_port), packet.packet_length)


def _rate(
    first_seen: datetime | None,
    last_seen: datetime | None,
    packets: int,
    timestamped_bytes: int,
) -> tuple[float | None, float | None, float | None]:
    if first_seen is None or last_seen is None:
        return None, None, None
    duration = (last_seen - first_seen).total_seconds()
    if duration < _MINIMUM_RATE_SECONDS:
        return duration, None, None
    return duration, packets / duration, (timestamped_bytes * 8) / duration


def _protocol_rows(
    counts: dict[Protocol, list[int]],
    limit: int | None,
) -> tuple[ProtocolVolume, ...]:
    rows = [
        ProtocolVolume(protocol=protocol, packet_count=values[0], byte_count=values[1])
        for protocol, values in counts.items()
    ]
    rows.sort(key=lambda item: (-item.packet_count, -item.byte_count, item.protocol.value))
    return _limited(rows, limit)


def _ip_rows(counts: dict[str, list[int]], limit: int | None) -> tuple[IpVolume, ...]:
    rows = [
        IpVolume(
            address=address,
            version=_ip_version(address),
            classification=classify_ip(address),
            packet_count=values[0],
            byte_count=values[1],
        )
        for address, values in counts.items()
    ]
    rows.sort(key=lambda item: (-item.packet_count, -item.byte_count, item.address))
    return _limited(rows, limit)


def _port_rows(
    counts: dict[tuple[Protocol, int], list[int]],
    limit: int | None,
) -> tuple[PortVolume, ...]:
    rows = [
        PortVolume(transport=transport, port=port, packet_count=values[0], byte_count=values[1])
        for (transport, port), values in counts.items()
    ]
    rows.sort(key=lambda item: (-item.packet_count, -item.byte_count, item.transport.value, item.port))
    return _limited(rows, limit)


def _limited[T](rows: list[T], limit: int | None) -> tuple[T, ...]:
    if limit is None:
        return tuple(rows)
    return tuple(rows[:limit])


def _ip_version(address: str) -> int:
    from ipaddress import ip_address

    return ip_address(address).version
