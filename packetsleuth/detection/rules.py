"""Port scan and NXDOMAIN rules.

Both rules use capture timestamps. A packet without one is left out, because
an alert has to say when the pattern was seen.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import timedelta

from packetsleuth.models import Alert, Packet, Protocol, Severity, TcpFlag

PORT_SCAN_RULE = "PS-SCAN-001"
NXDOMAIN_RULE = "PS-DNS-001"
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


def detect(
    packets: Sequence[Packet],
    thresholds: DetectionThresholds = DetectionThresholds(),
) -> tuple[Alert, ...]:
    """Run every rule and return the alerts in time order."""
    alerts = detect_port_scans(packets, thresholds) + detect_nxdomain(packets, thresholds)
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
    for packet in packets:
        if (
            packet.timestamp is None
            or packet.source_ip is None
            or packet.destination_ip is None
            or packet.destination_port is None
            or packet.tcp_flags is None
            or TcpFlag.SYN not in packet.tcp_flags
            or TcpFlag.ACK in packet.tcp_flags
        ):
            continue
        attempts.setdefault((packet.source_ip, packet.destination_ip), []).append(packet)

    window = timedelta(seconds=thresholds.scan_window_seconds)
    alerts: list[Alert] = []
    for (source, destination), items in sorted(attempts.items()):
        items.sort(key=lambda item: (item.timestamp, item.packet_number))
        ports: Counter[int] = Counter()
        start = 0
        best_count, best_start, best_end = 0, 0, 0
        for end, packet in enumerate(items):
            ports[packet.destination_port] += 1
            while packet.timestamp - items[start].timestamp > window:
                old = items[start].destination_port
                ports[old] -= 1
                if not ports[old]:
                    del ports[old]
                start += 1
            if len(ports) > best_count:
                best_count, best_start, best_end = len(ports), start, end
        if best_count < thresholds.scan_ports:
            continue
        burst = items[best_start : best_end + 1]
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
