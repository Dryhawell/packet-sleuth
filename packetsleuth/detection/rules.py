"""Port scan, host sweep, beacon, and NXDOMAIN rules.

Every rule uses capture timestamps. A packet without one is left out, because
an alert has to say when the pattern was seen.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import timedelta
from statistics import median

from packetsleuth.analysis import AddressClass, classify_ip
from packetsleuth.models import Alert, Packet, Protocol, Severity, TcpFlag

PORT_SCAN_RULE = "PS-SCAN-001"
HOST_SWEEP_RULE = "PS-SCAN-002"
BEACON_RULE = "PS-BEACON-001"
NXDOMAIN_RULE = "PS-DNS-001"
_WEB_PORTS = frozenset({80, 443})
EVIDENCE_ITEMS = 20


@dataclass(frozen=True, slots=True)
class DetectionThresholds:
    """Limits that decide when a pattern becomes an alert.

    The defaults are starting points for triage, not measured baselines.
    """

    scan_ports: int = 20
    scan_window_seconds: float = 60.0
    nxdomain_responses: int = 10
    nxdomain_ratio: float = 0.5
    sweep_hosts: int = 20
    beacon_connections: int = 6
    beacon_minimum_interval: float = 5.0
    beacon_tolerance: float = 0.1
    beacon_regular_share: float = 0.8


def detect(
    packets: Sequence[Packet],
    thresholds: DetectionThresholds = DetectionThresholds(),
) -> tuple[Alert, ...]:
    """Run every rule and return the alerts in time order."""
    alerts = (
        detect_port_scans(packets, thresholds)
        + detect_host_sweeps(packets, thresholds)
        + detect_beacons(packets, thresholds)
        + detect_nxdomain(packets, thresholds)
    )
    return tuple(sorted(alerts, key=lambda alert: (alert.timestamp, alert.alert_id)))


def detect_port_scans(
    packets: Sequence[Packet],
    thresholds: DetectionThresholds = DetectionThresholds(),
) -> tuple[Alert, ...]:
    """Find a source that opened many TCP ports on one host in a short time.

    Only a SYN without ACK counts, so server replies and traffic on an
    established connection are ignored. One alert is raised per source and
    destination pair, for the window with the most distinct ports.
    """
    attempts: dict[tuple[str, str], list[Packet]] = {}
    for packet in _connection_attempts(packets):
        attempts.setdefault((packet.source_ip, packet.destination_ip), []).append(packet)

    window = timedelta(seconds=thresholds.scan_window_seconds)
    alerts: list[Alert] = []
    for (source, destination), items in sorted(attempts.items()):
        best_count, burst = _busiest_window(items, lambda item: item.destination_port, window)
        if best_count < thresholds.scan_ports:
            continue
        seen = sorted({item.destination_port for item in burst})
        span = (burst[-1].timestamp - burst[0].timestamp).total_seconds()
        alerts.append(
            Alert(
                alert_id=f"{PORT_SCAN_RULE}-{len(alerts) + 1}",
                timestamp=burst[0].timestamp,
                rule_id=PORT_SCAN_RULE,
                title="Possible TCP port scan",
                severity=Severity.MEDIUM,
                description=(
                    f"{source} sent TCP SYN to {best_count} ports on {destination} "
                    f"within {span:.1f} s."
                ),
                recommendation=(
                    "Check whether the source is an approved scanner or monitoring "
                    "system, and whether any of the ports answered."
                ),
                source_ip=source,
                destination_ip=destination,
                affected_protocol=Protocol.TCP,
                evidence={
                    "distinct_ports": best_count,
                    "first_ports": seen[:EVIDENCE_ITEMS],
                    "window_seconds": span,
                    "threshold_ports": thresholds.scan_ports,
                },
                related_packet_numbers=tuple(item.packet_number for item in burst),
            )
        )
    return tuple(alerts)


def detect_host_sweeps(
    packets: Sequence[Packet],
    thresholds: DetectionThresholds = DetectionThresholds(),
) -> tuple[Alert, ...]:
    """Find a source that tried one TCP port on many hosts in a short time.

    Web ports on public addresses are ignored, because ordinary browsing
    opens connections to many servers.
    """
    attempts: dict[tuple[str, int], list[Packet]] = {}
    for packet in _connection_attempts(packets):
        port = packet.destination_port
        if port in _WEB_PORTS and classify_ip(packet.destination_ip) is AddressClass.PUBLIC:
            continue
        attempts.setdefault((packet.source_ip, port), []).append(packet)

    window = timedelta(seconds=thresholds.scan_window_seconds)
    alerts: list[Alert] = []
    for (source, port), items in sorted(attempts.items()):
        count, burst = _busiest_window(items, lambda item: item.destination_ip, window)
        if count < thresholds.sweep_hosts:
            continue
        hosts = sorted({item.destination_ip for item in burst})
        span = (burst[-1].timestamp - burst[0].timestamp).total_seconds()
        alerts.append(
            Alert(
                alert_id=f"{HOST_SWEEP_RULE}-{len(alerts) + 1}",
                timestamp=burst[0].timestamp,
                rule_id=HOST_SWEEP_RULE,
                title="Possible host sweep",
                severity=Severity.MEDIUM,
                description=f"{source} sent TCP SYN to port {port} on {count} hosts within {span:.1f} s.",
                recommendation=(
                    "Check whether the source is an approved inventory or management "
                    "system, and which hosts answered."
                ),
                source_ip=source,
                affected_protocol=Protocol.TCP,
                evidence={
                    "port": port,
                    "distinct_hosts": count,
                    "first_hosts": hosts[:EVIDENCE_ITEMS],
                    "window_seconds": span,
                    "threshold_hosts": thresholds.sweep_hosts,
                },
                related_packet_numbers=tuple(item.packet_number for item in burst),
            )
        )
    return tuple(alerts)


def detect_beacons(
    packets: Sequence[Packet],
    thresholds: DetectionThresholds = DetectionThresholds(),
) -> tuple[Alert, ...]:
    """Find new TCP connections to one service at a steady interval.

    Most intervals must be close to the median. Short intervals are ignored
    so that SYN retries and bursts do not count as a schedule.
    """
    attempts: dict[tuple[str, str, int], dict[int, Packet]] = {}
    for packet in _connection_attempts(packets):
        key = (packet.source_ip, packet.destination_ip, packet.destination_port)
        # A repeated source port is a retry of the same connection.
        ports = attempts.setdefault(key, {})
        kept = ports.get(packet.source_port)
        if kept is None or packet.timestamp < kept.timestamp:
            ports[packet.source_port] = packet

    alerts: list[Alert] = []
    for (source, destination, port), by_port in sorted(attempts.items()):
        items = sorted(by_port.values(), key=lambda item: (item.timestamp, item.packet_number))
        if len(items) < thresholds.beacon_connections:
            continue
        gaps = [(b.timestamp - a.timestamp).total_seconds() for a, b in zip(items, items[1:])]
        typical = median(gaps)
        if typical < thresholds.beacon_minimum_interval:
            continue
        regular = sum(abs(gap - typical) <= typical * thresholds.beacon_tolerance for gap in gaps)
        if regular / len(gaps) < thresholds.beacon_regular_share:
            continue
        alerts.append(
            Alert(
                alert_id=f"{BEACON_RULE}-{len(alerts) + 1}",
                timestamp=items[0].timestamp,
                rule_id=BEACON_RULE,
                title="Connections at a regular interval",
                severity=Severity.LOW,
                description=(
                    f"{source} opened {len(items)} connections to {destination} port {port}, "
                    f"about every {typical:.1f} s."
                ),
                recommendation=(
                    "Identify the process on the source. Update checks and monitoring "
                    "also run on a schedule."
                ),
                source_ip=source,
                destination_ip=destination,
                affected_protocol=Protocol.TCP,
                evidence={
                    "connections": len(items),
                    "median_interval_seconds": typical,
                    "regular_intervals": regular,
                    "intervals": len(gaps),
                },
                related_packet_numbers=tuple(item.packet_number for item in items),
            )
        )
    return tuple(alerts)


def detect_nxdomain(
    packets: Sequence[Packet],
    thresholds: DetectionThresholds = DetectionThresholds(),
) -> tuple[Alert, ...]:
    """Find a client that mostly receives "no such name" DNS answers.

    The client is the destination of the response. Both the count and the
    ratio must reach their limits, so a few typing mistakes stay quiet.
    """
    responses: dict[str, list[Packet]] = {}
    for packet in packets:
        if packet.dns_rcode is None or packet.destination_ip is None or packet.timestamp is None:
            continue
        responses.setdefault(packet.destination_ip, []).append(packet)

    alerts: list[Alert] = []
    for client, items in sorted(responses.items()):
        missing = [item for item in items if item.dns_rcode == "NXDOMAIN"]
        ratio = len(missing) / len(items)
        if len(missing) < thresholds.nxdomain_responses or ratio < thresholds.nxdomain_ratio:
            continue
        missing.sort(key=lambda item: (item.timestamp, item.packet_number))
        names = sorted({item.dns_query for item in missing if item.dns_query is not None})
        alerts.append(
            Alert(
                alert_id=f"{NXDOMAIN_RULE}-{len(alerts) + 1}",
                timestamp=missing[0].timestamp,
                rule_id=NXDOMAIN_RULE,
                title="High share of NXDOMAIN answers",
                severity=Severity.LOW,
                description=(
                    f"{client} received {len(missing)} NXDOMAIN answers out of "
                    f"{len(items)} DNS responses ({ratio:.0%})."
                ),
                recommendation=(
                    "Review the names. A wrong search suffix or a broken application "
                    "can cause this, as can software that generates domain names."
                ),
                source_ip=client,
                affected_protocol=Protocol.DNS,
                evidence={
                    "nxdomain_responses": len(missing),
                    "dns_responses": len(items),
                    "distinct_names": len(names),
                    "first_names": names[:EVIDENCE_ITEMS],
                },
                related_packet_numbers=tuple(item.packet_number for item in missing),
            )
        )
    return tuple(alerts)


def _connection_attempts(packets: Sequence[Packet]) -> list[Packet]:
    """Return timestamped TCP SYN packets without ACK."""
    return [
        packet
        for packet in packets
        if packet.timestamp is not None
        and packet.source_ip is not None
        and packet.destination_ip is not None
        and packet.destination_port is not None
        and packet.tcp_flags is not None
        and TcpFlag.SYN in packet.tcp_flags
        and TcpFlag.ACK not in packet.tcp_flags
    ]


def _busiest_window(
    items: list[Packet],
    value: Callable[[Packet], object],
    window: timedelta,
) -> tuple[int, list[Packet]]:
    """Return the most distinct values seen within ``window``, and those packets."""
    items = sorted(items, key=lambda item: (item.timestamp, item.packet_number))
    seen: Counter[object] = Counter()
    start = 0
    best_count, best_start, best_end = 0, 0, 0
    for end, packet in enumerate(items):
        seen[value(packet)] += 1
        while packet.timestamp - items[start].timestamp > window:
            old = value(items[start])
            seen[old] -= 1
            if not seen[old]:
                del seen[old]
            start += 1
        if len(seen) > best_count:
            best_count, best_start, best_end = len(seen), start, end
    return best_count, items[best_start : best_end + 1]
