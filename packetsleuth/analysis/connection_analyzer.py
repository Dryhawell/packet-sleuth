"""Group TCP and UDP packets into bidirectional flows.

A flow is the two directions of one conversation. Endpoint order is an
identity rule. It does not say who started, and the collected TCP flags do
not say that a handshake finished.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime

from packetsleuth.models.connection import Connection, canonicalize_endpoints, flow_key
from packetsleuth.models.enums import Protocol, TcpFlag
from packetsleuth.models.packet import Packet
from packetsleuth.models.validation import ModelValidationError

CONNECTION_NOTE = (
    "Both directions of a TCP or UDP conversation share one flow. "
    "Endpoint order is the lower address, then the lower port, and that order is not who started. "
    "Observed TCP flag bits are collected together. They do not prove that a handshake finished. "
    "Repeated frames are counted again because sequence numbers are not tracked. "
    "A UDP flow is not a TCP session."
)
DURATION_NOTE = (
    "Duration is the span from the earliest timestamp on the flow to the latest. "
    "A missing timestamp is left empty."
)
ORIGINATOR_NOTE = (
    "A TCP originator is recorded only from a packet with SYN and without ACK. "
    "A UDP originator is the sender of the earliest observed datagram. "
    "A missing originator means the capture did not show who started."
)


@dataclass(frozen=True, slots=True)
class TcpObservation:
    """TCP flag facts seen on a flow, without a connection-state verdict."""

    syn_observed: bool
    syn_ack_observed: bool
    fin_observed: bool
    rst_observed: bool


@dataclass(frozen=True, slots=True)
class FlowSummary:
    """One grouped flow and the TCP observations that the flag union cannot show."""

    connection: Connection
    tcp: TcpObservation


@dataclass(frozen=True, slots=True)
class ConnectionAnalysis:
    """Flows built from normalized packets."""

    flows: tuple[FlowSummary, ...]
    flow_packets: int
    skipped_packets: int
    tcp_flows: int
    udp_flows: int
    note: str = CONNECTION_NOTE
    duration_note: str = DURATION_NOTE
    originator_note: str = ORIGINATOR_NOTE


@dataclass(slots=True)
class _Bucket:
    protocol: Protocol
    endpoint_a: tuple[str, int]
    endpoint_b: tuple[str, int]
    first_number: int
    packets_a_to_b: int = 0
    packets_b_to_a: int = 0
    bytes_a_to_b: int = 0
    bytes_b_to_a: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    flags: set[TcpFlag] = field(default_factory=set)
    numbers: list[int] = field(default_factory=list)
    originator: tuple[str, int] | None = None
    syn_observed: bool = False
    syn_ack_observed: bool = False
    fin_observed: bool = False
    rst_observed: bool = False


class ConnectionAccumulator:
    """Build flows one packet at a time.

    Packets must arrive in capture order and each only once.
    ``keep_packet_numbers=False`` leaves ``Connection.packet_numbers`` empty,
    so memory grows with the number of flows and not with the number of packets.
    """

    def __init__(self, *, keep_packet_numbers: bool = True) -> None:
        self.keep_packet_numbers = keep_packet_numbers
        self.buckets: dict[str, _Bucket] = {}
        self.skipped = 0

    def add(self, packet: Packet) -> None:
        """Count one packet."""
        if not _add_packet(self.buckets, packet, self.keep_packet_numbers):
            self.skipped += 1

    def result(self) -> ConnectionAnalysis:
        """Return the flows of the packets added so far."""
        flows = tuple(_summary(bucket) for bucket in sorted(self.buckets.values(), key=_bucket_order))
        return ConnectionAnalysis(
            flows=flows,
            flow_packets=sum(item.connection.packet_count for item in flows),
            skipped_packets=self.skipped,
            tcp_flows=sum(item.connection.protocol is Protocol.TCP for item in flows),
            udp_flows=sum(item.connection.protocol is Protocol.UDP for item in flows),
        )


def analyze_connections(packets: Sequence[Packet]) -> ConnectionAnalysis:
    """Group packets that share a TCP or UDP conversation.

    ICMP, ARP, and transport headers without both addresses and ports stay
    out of the flow table. Their packet count is ``skipped_packets``.
    Duplicate packet numbers are kept once, at the first occurrence.

    Args:
        packets: Normalized records. Capture order is ``packet_number``.
    """
    _require_packets(packets)
    accumulator = ConnectionAccumulator()
    seen: set[int] = set()
    for packet in sorted(packets, key=lambda item: item.packet_number):
        if packet.packet_number in seen:
            accumulator.skipped += 1
            continue
        seen.add(packet.packet_number)
        accumulator.add(packet)
    return accumulator.result()


def _require_packets(packets: Sequence[Packet]) -> None:
    if isinstance(packets, (str, bytes)) or not isinstance(packets, Sequence):
        raise ModelValidationError("connection analysis requires Packet records")
    if any(not isinstance(packet, Packet) for packet in packets):
        raise ModelValidationError("connection analysis requires Packet records")


def _add_packet(buckets: dict[str, _Bucket], packet: Packet, keep_number: bool) -> bool:
    transport = _transport(packet)
    if (
        transport is None
        or packet.source_ip is None
        or packet.destination_ip is None
        or packet.source_port is None
        or packet.destination_port is None
    ):
        return False
    source = (packet.source_ip, packet.source_port)
    destination = (packet.destination_ip, packet.destination_port)
    endpoint_a, endpoint_b = canonicalize_endpoints(source[0], source[1], destination[0], destination[1])
    key = flow_key(transport, endpoint_a[0], endpoint_a[1], endpoint_b[0], endpoint_b[1])
    bucket = buckets.get(key)
    if bucket is None:
        bucket = _Bucket(
            protocol=transport,
            endpoint_a=endpoint_a,
            endpoint_b=endpoint_b,
            first_number=packet.packet_number,
        )
        buckets[key] = bucket
    if source == endpoint_a:
        bucket.packets_a_to_b += 1
        bucket.bytes_a_to_b += packet.packet_length
    else:
        bucket.packets_b_to_a += 1
        bucket.bytes_b_to_a += packet.packet_length
    if keep_number:
        bucket.numbers.append(packet.packet_number)
    moment = packet.timestamp
    if moment is not None:
        if bucket.first_seen is None or moment < bucket.first_seen:
            bucket.first_seen = moment
        if bucket.last_seen is None or moment > bucket.last_seen:
            bucket.last_seen = moment
    _observe_direction(bucket, packet, source)
    return True


def _observe_direction(bucket: _Bucket, packet: Packet, source: tuple[str, int]) -> None:
    if bucket.protocol is Protocol.UDP:
        if bucket.originator is None:
            bucket.originator = source
        return
    flags = packet.tcp_flags
    if not flags:
        return
    bucket.flags.update(flags)
    if TcpFlag.SYN in flags and TcpFlag.ACK in flags:
        bucket.syn_ack_observed = True
    elif TcpFlag.SYN in flags and bucket.originator is None:
        bucket.syn_observed = True
        bucket.originator = source
    elif TcpFlag.SYN in flags:
        bucket.syn_observed = True
    if TcpFlag.FIN in flags:
        bucket.fin_observed = True
    if TcpFlag.RST in flags:
        bucket.rst_observed = True


def _summary(bucket: _Bucket) -> FlowSummary:
    originator_ip = None if bucket.originator is None else bucket.originator[0]
    originator_port = None if bucket.originator is None else bucket.originator[1]
    connection = Connection.create(
        protocol=bucket.protocol,
        source_ip=bucket.endpoint_a[0],
        destination_ip=bucket.endpoint_b[0],
        source_port=bucket.endpoint_a[1],
        destination_port=bucket.endpoint_b[1],
        packets_source_to_destination=bucket.packets_a_to_b,
        packets_destination_to_source=bucket.packets_b_to_a,
        bytes_source_to_destination=bucket.bytes_a_to_b,
        bytes_destination_to_source=bucket.bytes_b_to_a,
        first_seen=bucket.first_seen,
        last_seen=bucket.last_seen,
        tcp_flags=frozenset(bucket.flags),
        packet_numbers=tuple(bucket.numbers),
        originator_ip=originator_ip,
        originator_port=originator_port,
    )
    return FlowSummary(
        connection=connection,
        tcp=TcpObservation(
            syn_observed=bucket.syn_observed,
            syn_ack_observed=bucket.syn_ack_observed,
            fin_observed=bucket.fin_observed,
            rst_observed=bucket.rst_observed,
        ),
    )


def _bucket_order(bucket: _Bucket) -> tuple[int, str]:
    return (
        bucket.first_number,
        flow_key(
            bucket.protocol,
            bucket.endpoint_a[0],
            bucket.endpoint_a[1],
            bucket.endpoint_b[0],
            bucket.endpoint_b[1],
        ),
    )


def _transport(packet: Packet) -> Protocol | None:
    if Protocol.TCP in packet.layers:
        return Protocol.TCP
    if Protocol.UDP in packet.layers:
        return Protocol.UDP
    return None
