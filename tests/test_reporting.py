"""Tests for JSON and HTML reports."""

import json
from pathlib import Path

import pytest

from packetsleuth.cli import main
from packetsleuth.reporting import render_html, write_report
from tests.test_cli import _capture


@pytest.fixture(autouse=True)
def _keep_logs_out_of_the_project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)


def test_analyze_writes_both_reports_without_secrets(tmp_path: Path) -> None:
    capture = _capture(tmp_path / "sample.pcap")

    assert main(["analyze", str(capture), "--json", "out/r.json", "--html", "out/r.html", "--quiet"]) == 0

    data = json.loads((tmp_path / "out/r.json").read_text(encoding="utf-8"))
    page = (tmp_path / "out/r.html").read_text(encoding="utf-8")
    assert data["traffic"]["packet_count"] == 3
    assert data["risk"]["score"] == 0
    assert data["alerts"] == []
    assert "files.example" in page
    assert "secret" not in json.dumps(data)
    assert "secret" not in page


def test_existing_file_is_not_overwritten(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    capture = _capture(tmp_path / "sample.pcap")
    original = capture.read_bytes()

    assert main(["analyze", str(capture), "--json", str(capture), "--quiet"]) == 1

    assert capture.read_bytes() == original
    assert "already exists" in capsys.readouterr().err


def test_html_escapes_captured_text() -> None:
    page = render_html({"hosts": [{"host": "<script>alert(1)</script>\x1b"}]})

    assert "<script>" not in page
    assert "&lt;script&gt;" in page
    assert "\x1b" not in page


def test_html_rounds_numbers_and_names_ip_columns() -> None:
    page = render_html({"traffic": {"top_ips": [], "average": 97.52631578947368, "tiny": 0.000016, "whole": 2.0}})

    assert "<td>97.53</td>" in page
    assert "<td>1.6e-05</td>" in page
    assert "<td>2</td>" in page
    assert "Top IPs" in page


def test_html_gives_each_nested_record_its_own_table() -> None:
    alert = {"title": "Scan", "source_ip": "192.0.2.10", "evidence": {"distinct_ports": 25}}

    page = render_html({"alerts": [alert, alert]})

    assert page.count("<th>Title</th><td>Scan</td>") == 2
    assert "Source IP" in page


def test_write_report_creates_folders(tmp_path: Path) -> None:
    write_report(tmp_path / "a/b/r.json", "{}\n")

    assert (tmp_path / "a/b/r.json").read_text(encoding="utf-8") == "{}\n"
