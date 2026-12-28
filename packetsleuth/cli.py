"""Command-line interface for offline capture analysis.

The ``analyze`` command reads one capture and prints the existing summaries.
It prints observations and rule alerts, and can save them as a report.
"""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Iterable, Sequence
from dataclasses import replace

from packetsleuth import __app_name__, __version__
from packetsleuth.analysis import (
    ConnectionAccumulator,
    ConnectionAnalysis,
    DnsAccumulator,
    DnsAnalysis,
    HttpTlsAccumulator,
    HttpTlsAnalysis,
    IpAccumulator,
    IpAnalysis,
    TrafficAccumulator,
    TrafficStatistics,
)
from packetsleuth.capture import CaptureReader, FileValidationError, PcapReadError
from packetsleuth.detection import Detector, prioritize, score_alerts
from packetsleuth.models import Alert, Connection, Severity
from packetsleuth.parsers import parse_frames
from packetsleuth.reporting import build_report, render_html, render_json, write_report
from packetsleuth.utils.logger import configure_logging
from packetsleuth.utils.text import safe_text

DEFAULT_LIMIT = 10

logger = logging.getLogger("packetsleuth.cli")


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command line.

    Args:
        argv: Arguments without the program name. Defaults to ``sys.argv``.

    Returns:
        ``0`` on success, ``1`` when the capture cannot be opened or a report
        cannot be written, and ``3`` when ``--fail-on`` matches an alert.
        Invalid arguments exit with status ``2`` through argparse.
    """
    parser = _build_parser()
    args = parser.parse_args(argv)
    _tolerate_console_encoding()
    if args.command is None:
        parser.print_help()
        return 0
    configure_logging(verbose=args.verbose, quiet=args.quiet)
    logger.info("%s %s started", __app_name__, __version__)
    return _analyze(args.capture, args.limit, args.json, args.html, args.fail_on)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="packetsleuth",
        description="Offline, defensive network traffic analyzer.",
    )
    parser.add_argument("--version", action="version", version=f"{__app_name__} {__version__}")
    commands = parser.add_subparsers(dest="command", title="commands")

    analyze = commands.add_parser("analyze", help="summarize one PCAP or PCAPNG file")
    analyze.add_argument("capture", help="path to a .pcap or .pcapng file")
    analyze.add_argument(
        "--limit",
        type=_positive_int,
        default=DEFAULT_LIMIT,
        metavar="N",
        help="rows shown in each ranking (default: %(default)s)",
    )
    analyze.add_argument("--json", metavar="FILE", help="also save a JSON report to a new file")
    analyze.add_argument("--html", metavar="FILE", help="also save an HTML report to a new file")
    analyze.add_argument(
        "--fail-on",
        choices=[severity.value for severity in Severity],
        help="exit with status 3 when an alert has this severity or higher",
    )
    volume = analyze.add_mutually_exclusive_group()
    volume.add_argument("--verbose", action="store_true", help="log debug messages")
    volume.add_argument("--quiet", action="store_true", help="log warnings and errors only")
    return parser


def _positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        number = 0
    if number < 1:
        raise argparse.ArgumentTypeError(f"must be a whole number of at least 1: {value}")
    return number


def _tolerate_console_encoding() -> None:
    """Keep a legacy console code page from aborting output on an odd name."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="backslashreplace")


def _analyze(
    path: str,
    limit: int,
    json_path: str | None,
    html_path: str | None,
    fail_on: str | None,
) -> int:
    traffic_totals = TrafficAccumulator(limit)
    ip_totals = IpAccumulator()
    connection_totals = ConnectionAccumulator(keep_packet_numbers=False)
    dns_totals = DnsAccumulator(limit)
    http_tls_totals = HttpTlsAccumulator(limit)
    detector = Detector()
    consumers = (traffic_totals, ip_totals, connection_totals, dns_totals, http_tls_totals, detector)
    try:
        # One pass: no packet is kept after every consumer has read it.
        with CaptureReader(path) as capture:
            for packet in parse_frames(capture):
                for consumer in consumers:
                    consumer.add(packet)
    except (FileValidationError, PcapReadError) as exc:
        print(f"error: {safe_text(exc)}", file=sys.stderr)
        return 1

    print(f"Capture: {safe_text(capture.path)}")
    print(f"Format:  {capture.file_format}, {capture.size_bytes} bytes")
    if capture.issues:
        _table("Reading issues", ((issue.message,) for issue in capture.issues[:limit]))
        hidden = len(capture.issues) - limit
        if hidden > 0:
            print(f"  ... and {hidden} more")
    traffic = traffic_totals.result()
    ips = ip_totals.result()
    connections = connection_totals.result()
    dns = dns_totals.result()
    http_tls = http_tls_totals.result()
    alerts = prioritize(detector.result())
    _print_traffic(traffic)
    _print_ips(ips)
    _print_connections(connections, limit)
    _print_dns(dns)
    _print_http_tls(http_tls)
    _print_alerts(alerts)
    logger.info("Analyzed %d packets", traffic.packet_count)
    failed = fail_on is not None and any(_at_least(alert.severity, fail_on) for alert in alerts)
    if json_path is None and html_path is None:
        return 3 if failed else 0

    score, explanation = score_alerts(alerts)
    flows = sorted((item.connection for item in connections.flows), key=lambda flow: -flow.packet_count)
    report = build_report(
        {
            "capture": {
                "file": capture.path.name,
                "format": capture.file_format,
                "size_bytes": capture.size_bytes,
                "reading_issues": [issue.message for issue in capture.issues[:limit]],
                "reading_issue_count": len(capture.issues),
            },
            "risk": {"score": score, "explanation": explanation},
            "alerts": alerts,
            "traffic": traffic,
            "ip": replace(ips, addresses=ips.addresses[:limit]),
            "connections": {
                "tcp_flows": connections.tcp_flows,
                "udp_flows": connections.udp_flows,
                "largest_flows": [_flow_row(flow) for flow in flows[:limit]],
            },
            "dns": dns,
            "http_tls": http_tls,
        }
    )
    status = 0
    for target, render in ((json_path, render_json), (html_path, render_html)):
        if target is None:
            continue
        try:
            write_report(target, render(report))
        except FileExistsError:
            print(f"error: report file already exists: {safe_text(target)}", file=sys.stderr)
            status = 1
        except OSError as exc:
            print(f"error: report could not be written: {safe_text(exc)}", file=sys.stderr)
            status = 1
        else:
            print(f"\nReport saved: {safe_text(target)}")
    return status or (3 if failed else 0)


def _at_least(severity: Severity, minimum: str) -> bool:
    order = list(Severity)
    return order.index(severity) >= order.index(Severity(minimum))


def _flow_row(flow: Connection) -> dict[str, object]:
    return {
        "protocol": flow.protocol.value,
        "endpoint_a": _endpoint(flow.endpoint_a_ip, flow.endpoint_a_port),
        "endpoint_b": _endpoint(flow.endpoint_b_ip, flow.endpoint_b_port),
        "packets": flow.packet_count,
        "bytes": flow.bytes_transferred,
        "duration_seconds": flow.duration_seconds,
    }


def _print_traffic(summary: TrafficStatistics) -> None:
    _heading("Traffic")
    print(f"  Packets:  {summary.packet_count}")
    print(f"  Bytes:    {summary.byte_count}")
    if summary.duration_seconds is not None:
        seconds = summary.duration_seconds
        print(f"  Duration: {seconds:.3f} s" if seconds >= 1 else f"  Duration: {seconds * 1000:.3f} ms")
    if summary.packet_rate is not None:
        print(f"  Rate:     {summary.packet_rate:.2f} packets/s")
    _table(
        "Protocols",
        ((row.protocol.value, _packets(row.packet_count), f"{row.byte_count} bytes") for row in summary.protocols),
    )
    _table(
        "Top IP addresses",
        (
            (row.address, row.classification.value, _packets(row.packet_count), f"{row.byte_count} bytes")
            for row in summary.top_ips
        ),
    )
    _table(
        "Top destination ports",
        ((f"{row.transport.value}/{row.port}", _packets(row.packet_count)) for row in summary.top_destination_ports),
    )


def _print_ips(summary: IpAnalysis) -> None:
    _heading("IP")
    print(f"  IPv4: {summary.ipv4_packets}  IPv6: {summary.ipv6_packets}  Non-IP: {summary.non_ip_packets}")
    print(f"  Fragmented: {summary.fragmented_packets}")
    if summary.most_common_ttl is not None:
        print(
            f"  Observed TTL: {summary.minimum_ttl}-{summary.maximum_ttl}, most common {summary.most_common_ttl}"
        )


def _print_connections(summary: ConnectionAnalysis, limit: int) -> None:
    _heading("Connections")
    print(f"  TCP flows: {summary.tcp_flows}  UDP flows: {summary.udp_flows}")
    # sorted() is stable, so flows of equal size keep the analyzer's order.
    flows = sorted((item.connection for item in summary.flows), key=lambda flow: -flow.packet_count)
    _table(
        "Largest flows by packets",
        (
            (
                flow.protocol.value,
                _endpoint(flow.endpoint_a_ip, flow.endpoint_a_port),
                "<->",
                _endpoint(flow.endpoint_b_ip, flow.endpoint_b_port),
                _packets(flow.packet_count),
            )
            for flow in flows[:limit]
        ),
    )


def _print_dns(summary: DnsAnalysis) -> None:
    if summary.dns_messages == 0:
        return
    _heading("DNS")
    print(f"  Queries: {summary.query_messages}  Responses: {summary.response_messages}")
    if summary.nxdomain_ratio is not None:
        print(f"  NXDOMAIN: {summary.nxdomain_responses} ({summary.nxdomain_ratio:.1%} of responses)")
    _table("Queried names", ((row.name, row.message_count) for row in summary.query_names))
    _table("NXDOMAIN names", ((row.name, row.message_count) for row in summary.nxdomain_names))


def _print_http_tls(summary: HttpTlsAnalysis) -> None:
    if summary.http_messages:
        _heading("HTTP (plaintext)")
        print(f"  Requests: {summary.requests}  Responses: {summary.responses}")
        _table("Methods", ((row.method, row.message_count) for row in summary.methods))
        _table("Hosts", ((row.host, row.message_count) for row in summary.hosts))
        _table("Status codes", ((row.status_code, row.message_count) for row in summary.status_codes))
        _table("User agents", ((row.value, row.message_count) for row in summary.user_agents))
    if summary.tls_messages:
        _heading("TLS")
        print(f"  Packets with a visible record: {summary.tls_messages}")
        print(f"  ClientHello without a server name: {summary.client_hellos_without_sni}")
        _table("Versions", ((row.value, row.message_count) for row in summary.tls_versions))
        _table("Server names", ((row.value, row.message_count) for row in summary.server_names))


def _print_alerts(alerts: Sequence[Alert]) -> None:
    _heading("Alerts")
    if not alerts:
        print("  No rule matched. This does not mean the capture is clean.")
    else:
        score, explanation = score_alerts(alerts)
        print(f"  Risk score: {score}/100. {explanation}")
    for alert in alerts:
        print(f"  [{alert.severity.value.upper()}] {alert.rule_id} {safe_text(alert.title)}")
        print(f"    {safe_text(alert.description)}")
        print(f"    Next: {safe_text(alert.recommendation)}")


def _heading(title: str) -> None:
    print(f"\n== {title} ==")


def _table(title: str, rows: Iterable[tuple[object, ...]]) -> None:
    """Print aligned rows under a title, or nothing when there are no rows."""
    cells = [[safe_text(value) for value in row] for row in rows]
    if not cells:
        return
    widths = [max(len(value) for value in column) for column in zip(*cells)]
    print(f"\n  {title}")
    for row in cells:
        print("    " + "  ".join(value.ljust(width) for value, width in zip(row, widths)).rstrip())


def _packets(count: int) -> str:
    return f"{count} packet{'' if count == 1 else 's'}"


def _endpoint(address: str, port: int) -> str:
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"
