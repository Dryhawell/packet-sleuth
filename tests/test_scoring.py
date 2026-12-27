"""Tests for alert ordering and the risk score."""

from datetime import datetime, timedelta, timezone

from packetsleuth.detection import prioritize, score_alerts
from packetsleuth.models import Alert, Severity

START = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _alert(number: int, severity: Severity) -> Alert:
    return Alert(
        alert_id=f"T-{number}",
        timestamp=START + timedelta(seconds=number),
        rule_id="T",
        title="Test",
        severity=severity,
        description="Observed.",
        recommendation="Check.",
    )


def test_severity_comes_before_time() -> None:
    alerts = [_alert(1, Severity.LOW), _alert(3, Severity.HIGH), _alert(2, Severity.HIGH)]

    assert [item.alert_id for item in prioritize(alerts)] == ["T-2", "T-3", "T-1"]


def test_no_alerts_scores_zero_without_calling_the_capture_clean() -> None:
    score, explanation = score_alerts([])

    assert score == 0
    assert "does not mean" in explanation


def test_score_uses_highest_severity_and_extra_alerts() -> None:
    score, explanation = score_alerts([_alert(1, Severity.LOW), _alert(2, Severity.MEDIUM)])

    assert score == 45
    assert "medium" in explanation
    assert "1 further" in explanation


def test_score_is_capped() -> None:
    score, explanation = score_alerts([_alert(n, Severity.CRITICAL) for n in range(1, 6)])

    assert score == 100
    assert "capped" in explanation
