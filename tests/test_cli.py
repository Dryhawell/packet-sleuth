"""Tests for the command-line interface."""

from pathlib import Path

import pytest
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

from packetsleuth.cli import main
from packetsleuth.utils.text import safe_text


@pytest.fixture(autouse=True)
def _keep_logs_out_of_the_project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)


def _capture(path: Path) -> Path:
    client = Ether() / IP(src="192.0.2.10", dst="192.0.2.20")
    packets = [
        client / UDP(sport=50000, dport=53) / DNS(rd=1, qd=DNSQR(qname="missing.example")),
        Ether()
        / IP(src="192.0.2.20", dst="192.0.2.10")
        / UDP(sport=53, dport=50000)
        / DNS(qr=1, rcode=3, qd=DNSQR(qname="missing.example")),
        client
        / TCP(sport=40000, dport=8080, flags="PA")
        / b"GET /a?token=secret HTTP/1.1\r\nHost: files.example\r\nCookie: session=secret\r\n\r\n",
    ]
    for index, packet in enumerate(packets):
        packet.time = 1_700_000_000.0 + index
    wrpcap(str(path), packets)
    return path


def test_analyze_prints_every_summary_without_secrets(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = _capture(tmp_path / "sample.pcap")
    original = path.read_bytes()

    assert main(["analyze", str(path)]) == 0

    output = capsys.readouterr().out
    assert "Packets:  3" in output
    assert "Duration: 2.000 s" in output
    assert "TCP flows: 1  UDP flows: 1" in output
    assert "NXDOMAIN: 1 (100.0% of responses)" in output
    assert "missing.example" in output
    assert "files.example" in output
    assert "No rule matched" in output
    assert "secret" not in output
    assert path.read_bytes() == original


def test_limit_shortens_rankings(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = _capture(tmp_path / "sample.pcap")

    assert main(["analyze", str(path), "--limit", "1", "--quiet"]) == 0

    captured = capsys.readouterr()
    assert captured.out.count("<->") == 1
    assert captured.err == ""


def test_reading_issue_is_shown_with_the_results(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "wrong-suffix.pcapng"
    _capture(path)

    assert main(["analyze", str(path)]) == 0

    output = capsys.readouterr().out
    assert "Reading issues" in output
    assert "does not match" in output
    assert "Packets:  3" in output


def test_unreadable_capture_returns_an_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["analyze", str(tmp_path / "missing.pcap")]) == 1

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "error: Capture file does not exist" in captured.err


@pytest.mark.parametrize("limit", ["0", "-1", "many"])
def test_invalid_limit_is_a_usage_error(limit: str) -> None:
    with pytest.raises(SystemExit) as caught:
        main(["analyze", "sample.pcap", "--limit", limit])
    assert caught.value.code == 2


def test_no_command_prints_help(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 0
    assert "analyze" in capsys.readouterr().out


def test_capture_text_cannot_send_terminal_escapes() -> None:
    assert safe_text("a\x1b[2J\nb\u202e") == "a\\x1b[2J\\nb\\u202e"
    assert safe_text("örnek.example") == "örnek.example"


@pytest.mark.parametrize(("minimum", "status"), [("low", 3), ("medium", 3), ("high", 0)])
def test_fail_on_sets_the_exit_status(tmp_path: Path, minimum: str, status: int) -> None:
    path = tmp_path / "scan.pcap"
    packets = [
        Ether() / IP(src="192.0.2.10", dst="192.0.2.20") / TCP(sport=40000, dport=1000 + n, flags="S")
        for n in range(20)
    ]
    for index, packet in enumerate(packets):
        packet.time = 1_700_000_000.0 + index
    wrpcap(str(path), packets)

    assert main(["analyze", str(path), "--fail-on", minimum, "--quiet"]) == status
