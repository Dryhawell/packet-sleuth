"""Write a small synthetic capture that triggers two of the detection rules.

Run from the project directory: ``python tools/make_demo_capture.py``.
Nothing is sent on the network. All addresses are documentation addresses.
"""

from __future__ import annotations

import sys
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

DEFAULT_PATH = "data/reports/demo.pcap"


def _frame(source: str, destination: str) -> Ether:
    return Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=source, dst=destination)


def build_packets() -> list[Ether]:
    """Return a port scan followed by DNS lookups for missing names."""
    client, server, resolver = "192.0.2.10", "192.0.2.20", "192.0.2.53"
    packets = [_frame(client, server) / TCP(sport=40000, dport=20 + index, flags="S") for index in range(25)]
    for index in range(12):
        name = f"missing{index}.example"
        packets.append(_frame(client, resolver) / UDP(sport=50000, dport=53) / DNS(id=index, qd=DNSQR(qname=name)))
        packets.append(
            _frame(resolver, client)
            / UDP(sport=53, dport=50000)
            / DNS(id=index, qr=1, rcode=3, qd=DNSQR(qname=name))
        )
    for index, packet in enumerate(packets):
        packet.time = 1_700_000_000 + index * 0.5
    return packets


def main() -> int:
    target = Path(sys.argv[1] if len(sys.argv) > 1 else DEFAULT_PATH)
    if target.exists():
        print(f"error: file already exists: {target}", file=sys.stderr)
        return 1
    target.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(target), build_packets())
    print(f"Wrote {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
