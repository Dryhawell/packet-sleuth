# PacketSleuth — Network Traffic Analyzer

PacketSleuth is an offline, defensive network traffic analyzer. It will read PCAP and PCAPNG captures, identify protocols from packet layers, calculate traffic statistics, flag suspicious patterns with explainable rules, and write local reports.

This repository is an educational Blue Team project. It analyzes captures you already have. It does not capture live traffic, decrypt TLS, upload packets, or contact external reputation services.

**Current phase: 16 — lower memory use.** The `analyze` command reads a capture, summarizes traffic and DNS, groups flows, and counts plaintext HTTP fields plus visible TLS records. Four detection rules raise alerts. Alerts are listed by severity with an explained risk score. The results can be saved as a JSON or HTML report.

## Demo

```powershell
python tools/make_demo_capture.py
python main.py analyze data/reports/demo.pcap --html data/reports/demo.html
```

The script writes a synthetic capture with a port scan and lookups for missing names. Nothing is sent on the network. The end of the output looks like this:

```text
== Alerts ==
  Risk score: 45/100. 40 points for the highest severity (medium), plus 5 for each of 1 further alert(s).
  [MEDIUM] PS-SCAN-001 Possible TCP port scan
    192.0.2.10 sent TCP SYN to 25 ports on 192.0.2.20 within 12.0 s.
    Next: Check whether the source is an approved scanner or monitoring system, and whether any of the ports answered.
  [LOW] PS-DNS-001 High share of NXDOMAIN answers
    192.0.2.10 received 12 NXDOMAIN answers out of 12 DNS responses (100%).
    Next: Review the names. A wrong search suffix or a broken application can cause this, as can software that generates domain names.
```

The HTML report of the same capture:

![PacketSleuth HTML report showing the risk score and a port scan alert](docs/report.png)

## Why this project exists

Network defenders spend much of their time answering a simple question: what happened on the wire? A packet capture is the evidence. PacketSleuth is a small, readable tool for practicing that work: open a capture, normalize what is actually present, and explain findings without over-claiming.

## What you practice

- Python packages, dataclasses, type hints, logging, and tests
- TCP/IP and the OSI model, applied to real packet layers
- The difference between a port number and a confirmed protocol
- Defensive detection, evidence, and false positives

## PCAP and PCAPNG

A **packet** is one unit of network data. A **frame** is that unit as seen on a link, often including Ethernet addressing.

A **PCAP** file is a recording of frames or packets with timestamps. **PCAPNG** (PCAP Next Generation) is a newer container. It can store the same packets plus extra metadata, such as multiple interfaces. PacketSleuth will accept both. A `.pcap` extension alone does not prove the file is valid PCAP.

## Architecture

Later phases follow this flow. The command line, logging, data models, PCAP reader, packet normalizer, and traffic analyzers exist today. DNS, HTTP, and TLS fields are filled only when those payloads are visible in the frame.

```
PCAP / PCAPNG
      |
      v
 PCAP Reader
      |
      v
 Packet Parser
      |
      v
 Protocol Identification
      |
      v
 Traffic Analyzer
      |
      v
 Detection Engine
      |
      v
 Alert Manager
     / \
    v   v
Reporting  CLI
```

Each stage will stay independent. Raw Scapy packets will not be mixed into the normalized models used by statistics and detection.

## Project structure

```
packet-sleuth/
├── main.py
├── requirements.txt
├── README.md
├── LICENSE
├── .gitignore
├── packetsleuth/
│   ├── __init__.py
│   ├── cli.py
│   ├── reporting/
│   │   ├── __init__.py
│   │   └── report.py
│   ├── detection/
│   │   ├── __init__.py
│   │   ├── rules.py
│   │   └── scoring.py
│   ├── models/
│   │   ├── __init__.py
│   │   ├── alert.py
│   │   ├── analysis_result.py
│   │   ├── connection.py
│   │   ├── enums.py
│   │   ├── packet.py
│   │   └── validation.py
│   ├── capture/
│   │   ├── __init__.py
│   │   ├── file_validator.py
│   │   └── pcap_reader.py
│   ├── parsers/
│   │   ├── __init__.py
│   │   ├── dns_parser.py
│   │   ├── http_parser.py
│   │   ├── packet_parser.py
│   │   ├── protocol_parser.py
│   │   └── tls_parser.py
│   ├── analysis/
│   │   ├── __init__.py
│   │   ├── ip_analyzer.py
│   │   ├── connection_analyzer.py
│   │   ├── dns_analyzer.py
│   │   ├── http_tls_analyzer.py
│   │   └── statistics.py
│   └── utils/
│       ├── __init__.py
│       ├── logger.py
│       └── text.py
├── docs/
│   └── report.png
├── tools/
│   └── make_demo_capture.py
├── data/
│   ├── samples/
│   └── reports/
├── logs/
└── tests/
    ├── __init__.py
    ├── test_cli.py
    ├── test_detection.py
    ├── test_scoring.py
    ├── test_reporting.py
    ├── test_models.py
    ├── test_pcap_reader.py
    ├── test_packet_parser.py
    ├── test_dns_parser.py
    ├── test_http_parser.py
    ├── test_ip_analysis.py
    ├── test_traffic_statistics.py
    ├── test_connections.py
    ├── test_dns_analysis.py
    └── test_http_tls_analysis.py
```

The reader checks the file header and iterates raw packets. The parser turns each frame into a `Packet` and names a protocol only when its header or payload is present. Traffic statistics, connection grouping, DNS summaries, and HTTP/TLS metadata read those records. The detection rules read the same records, and the command line prints the summaries and alerts.

## Requirements

- Windows, macOS, or Linux
- Python 3.12 or newer
- No administrator rights for this phase
- No live capture driver (Npcap/WinPcap) for the offline MVP

## Installation

From PowerShell, in the project directory:

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

`scapy` parses captures in later phases. `pytest` runs the model tests. Pandas, Matplotlib, Streamlit, and Rich are intentionally omitted.

## Usage

```powershell
python main.py analyze data/samples/sample.pcap
python main.py analyze data/samples/sample.pcap --limit 5 --quiet
```

No recorded capture is included; use your own file, or create the synthetic one shown under [Demo](#demo). The summary goes to standard output. Log messages go to standard error and `logs/packetsleuth.log`. `--limit` sets the rows in each ranking (10 by default), `--quiet` logs only warnings and errors, and `--verbose` adds debug messages.

The exit status is `0` on success, `1` when the capture cannot be opened, `2` for invalid arguments, and `3` when `--fail-on` matches an alert. If reading stops partway, the packets read so far are summarized and the problem is listed under "Reading issues". Control characters in names taken from the capture are escaped before printing.

## Detection rules

| Rule | Severity | Raised when |
|---|---|---|
| `PS-SCAN-001` | medium | One source sends TCP SYN (without ACK) to 20 or more ports on one host within 60 seconds |
| `PS-SCAN-002` | medium | One source sends TCP SYN to the same port on 20 or more hosts within 60 seconds. Ports 80 and 443 on public addresses are ignored |
| `PS-BEACON-001` | low | One source opens at least 6 connections to the same service, at least 5 seconds apart, with 80% of intervals within 10% of the median |
| `PS-DNS-001` | low | One client receives at least 10 NXDOMAIN answers and they are half or more of its DNS responses |

The limits are starting points, not measured baselines. Approved scanners and monitoring tools can trigger the first rule; a wrong DNS search suffix or a broken application can trigger the NXDOMAIN rule; update checks and monitoring can trigger the beacon rule. A slow scan is not detected, and neither is a beacon with large random delays. Packets without a timestamp are ignored by every rule.

In a script or CI job, `--fail-on medium` makes the command exit with status `3` when an alert of that severity or higher is raised.

## Risk score

Alerts are listed by severity, then by time. The score starts from the highest severity (info 5, low 20, medium 40, high 70, critical 90), adds 5 for each further alert, and stops at 100. It orders work for review and is not a probability of compromise. A score of 0 does not mean the capture is clean.

## Reports

```powershell
python main.py analyze capture.pcap --json data/reports/capture.json --html data/reports/capture.html
```

A report holds the capture facts, risk score, alerts, and summaries. Rankings follow `--limit`. The HTML file is a single page without scripts, and captured text is escaped. An existing file is never overwritten; the command exits with status `1` instead. Files under `data/reports/` are ignored by git. A report still contains addresses and host names, so share it with care.

## Data models

Normalized records live in `packetsleuth.models`:

- `Packet` — one frame, with missing layers left empty
- `Connection` — one bidirectional TCP or UDP flow
- `Alert` — an explainable finding with evidence and a recommendation
- `AnalysisResult` — the records collected for one capture

These objects do not contain raw payloads, cookies, or credentials. A risk score can be stored only together with a written explanation. The detection package calculates it.

## Reading a capture

The reader is also available to Python:

```python
from packetsleuth.capture import CaptureReader

with CaptureReader("data/samples/sample.pcap") as capture:
    for frame in capture:
        print(frame.packet_number, frame.timestamp)
    print(capture.file_format, capture.packet_count, capture.issues)
```

`.pcap` and `.pcapng` are both accepted. The first bytes of the file choose the reader. A matching extension is checked, but it is not treated as proof. Compressed captures are rejected. The source file is opened read-only.

## Packet parsing

```python
from packetsleuth.capture import CaptureReader
from packetsleuth.parsers import parse_frames

with CaptureReader("data/samples/sample.pcap") as capture:
    for packet in parse_frames(capture):
        print(packet.packet_number, packet.protocol.value, packet.source_ip, packet.destination_port)
```

The parser reads Ethernet, ARP, IPv4, IPv6, TCP, UDP, ICMP, and ICMPv6 from the decoded headers. DNS is recognized from a DNS message, plaintext HTTP from its start line, and TLS from a TLS record. Port 53 does not become DNS, and port 443 does not become TLS. An ICMP error keeps its own addresses. A TCP header quoted inside that error is not treated as this frame's transport. The first network header is kept when one IP packet carries another.

TCP flag bits already observed on the header stay on the packet: SYN, ACK, FIN, RST, PSH, and URG. A single SYN is not a scan. Cookie and Authorization headers are not copied into the record. TLS application data is not decrypted. A ClientHello can show the server name; a capture that starts later will not, and that absence is not treated as a flaw.

## IP analysis

```python
from packetsleuth.analysis import analyze_ips
from packetsleuth.capture import CaptureReader
from packetsleuth.parsers import parse_frames

with CaptureReader("data/samples/sample.pcap") as capture:
    summary = analyze_ips(list(parse_frames(capture)))
print(summary.ipv4_packets, summary.ipv6_packets, summary.most_common_ttl)
for item in summary.addresses:
    print(item.address, item.classification.value, item.packet_count)
```

Each address receives one label: public, private, loopback, link-local, multicast, or reserved. Documentation ranges such as `192.0.2.0/24` are reserved. A private address is not evidence that the traffic is safe, and a public address is not evidence that it is hostile. The observed TTL is the value after routers have decreased it. It is not an operating-system identification. ARP addresses are not counted as IP packets.

## Traffic statistics

```python
from packetsleuth.analysis import analyze_traffic
from packetsleuth.capture import CaptureReader
from packetsleuth.parsers import parse_frames

with CaptureReader("data/samples/sample.pcap") as capture:
    summary = analyze_traffic(list(parse_frames(capture)), limit=10)
print(summary.packet_count, summary.byte_count, summary.packet_rate)
for item in summary.protocols:
    print(item.protocol.value, item.packet_count, item.byte_count)
```

Each packet is counted once under its highest identified layer. TCP port 80 stays a port number unless the payload itself is HTTP. Byte totals are observed frame lengths. Packet rate is the average from the earliest timestamp to the latest; a capture shorter than one second has no rate. Packets without a timestamp remain in the totals and stay out of the rate. ARP protocol addresses stay out of the IP rankings.

## Connection analysis

```python
from packetsleuth.analysis import analyze_connections
from packetsleuth.capture import CaptureReader
from packetsleuth.parsers import parse_frames

with CaptureReader("data/samples/sample.pcap") as capture:
    summary = analyze_connections(list(parse_frames(capture)))
for item in summary.flows:
    flow = item.connection
    print(flow.protocol.value, flow.key, flow.packet_count, flow.duration_seconds)
```

The two directions of one TCP or UDP conversation share a flow. Endpoint A is the lower address, then the lower port. That order is not the side that started. A TCP originator is recorded only when a packet carries SYN without ACK. A SYN-ACK by itself does not name the other side. UDP uses the same identity and records the earliest observed sender; a UDP flow is not a TCP session. Flag bits are collected together and do not prove that the handshake finished. Duration is the span between the earliest and latest timestamps on the flow. ICMP and headers missing an address or port stay in `skipped_packets`.

## DNS analysis

```python
from packetsleuth.analysis import analyze_dns
from packetsleuth.capture import CaptureReader
from packetsleuth.parsers import parse_frames

with CaptureReader("data/samples/sample.pcap") as capture:
    summary = analyze_dns(list(parse_frames(capture)))
print(summary.query_messages, summary.response_messages, summary.nxdomain_ratio)
for item in summary.query_names:
    print(item.name, item.message_count)
```

A message is DNS when its payload has a DNS header and a readable question or answer. Port 53 alone does not make it DNS. Each message contributes its first question and, when present, its first answer. The answer TTL is the cache lifetime in seconds. It is separate from the IP header TTL. Query frequency keeps the spelling seen on query messages. An NXDOMAIN ratio is NXDOMAIN responses divided by all DNS responses. TXT contents are not stored.

## HTTP and TLS metadata

```python
from packetsleuth.analysis import analyze_http_tls
from packetsleuth.capture import CaptureReader
from packetsleuth.parsers import parse_frames

with CaptureReader("data/samples/sample.pcap") as capture:
    summary = analyze_http_tls(list(parse_frames(capture)))
print(summary.requests, summary.responses, summary.client_hellos_without_sni)
for item in summary.status_codes:
    print(item.status_code, item.message_count)
```

Plaintext HTTP is recognized from the start line, not from port 80. The summary counts methods, host names, status codes, media types, and User-Agent values. The path keeps the request target without its query string. Cookie and Authorization headers are not stored. TLS counts use the visible record: version, record type, handshake type, and server name. Application data stays encrypted. A ClientHello without a server name is counted, and that absence is not treated as a vulnerability.

## Testing

From the project directory, with the virtual environment active:

```powershell
python -m pytest
```

## Tried on sample captures

On 2026-12-27 `analyze` read three public Wireshark sample captures (DNS, out-of-order HTTP, and TLS 1.2) without errors and raised no alerts. The files are small and benign, so this says nothing about detection quality or the false-positive rate.

On generated captures, 10,000 packets took 2.9 s with a peak of 97 MB of memory, and 40,000 packets took 13.8 s with 131 MB. Those figures are from an earlier version that held every packet in memory.

`analyze` now reads the capture in one pass and keeps counters, one record per flow, and the few fields the detection rules need from TCP SYN and NXDOMAIN packets. On a mixed synthetic capture, measured side by side on one machine:

| Packets | Before | After |
|---|---|---|
| 20,000 | 5.4 s, 80 MB | 5.8 s, 61 MB |
| 80,000 | 26.7 s, 142 MB | 29.4 s, 71 MB |

Peak memory is much lower and reading is about 10% slower. Memory still grows with the number of flows, distinct names, SYN packets, and NXDOMAIN answers, so a large scan or flood costs more than the figures above. Speed is limited by packet decoding.

The Python functions such as `analyze_traffic` still accept a list. For large files, use the accumulator classes (`TrafficAccumulator`, `Detector`, and the others) and call `add` for each packet.

## Privacy and security

- Analysis stays on the local machine.
- The tool does not upload captures or send packet contents anywhere.
- Source capture files will not be modified.
- Payloads, credentials, cookies, and authorization headers will not be printed by default.
- Live packet capture is out of scope until a later, explicit release.

## Responsible use

Use PacketSleuth on captures you own or are authorized to examine. The project does not intercept traffic, inject packets, scan networks, exploit systems, or decrypt encrypted communications.

## License

MIT. See [LICENSE](LICENSE).
