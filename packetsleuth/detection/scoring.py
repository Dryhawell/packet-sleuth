"""Order alerts for triage and give one explained score.

The score ranks captures for review. It is not a probability of compromise.
"""

from __future__ import annotations

from collections.abc import Sequence

from packetsleuth.models import Alert, Severity

BASE_POINTS = {
    Severity.INFO: 5,
    Severity.LOW: 20,
    Severity.MEDIUM: 40,
    Severity.HIGH: 70,
    Severity.CRITICAL: 90,
}
EXTRA_ALERT_POINTS = 5
_RANK = {severity: rank for rank, severity in enumerate(BASE_POINTS)}


def prioritize(alerts: Sequence[Alert]) -> tuple[Alert, ...]:
    """Return the most severe alerts first, then the earliest."""
    return tuple(
        sorted(alerts, key=lambda item: (-_RANK[item.severity], item.timestamp, item.alert_id))
    )


def score_alerts(alerts: Sequence[Alert]) -> tuple[int, str]:
    """Return a score from 0 to 100 and the sentence that explains it."""
    if not alerts:
        return 0, "No rule matched. This does not mean the capture is clean."
    highest = prioritize(alerts)[0].severity
    base = BASE_POINTS[highest]
    extra = len(alerts) - 1
    score = min(100, base + extra * EXTRA_ALERT_POINTS)
    explanation = f"{base} points for the highest severity ({highest.value})"
    if extra:
        explanation += f", plus {EXTRA_ALERT_POINTS} for each of {extra} further alert(s)"
    if base + extra * EXTRA_ALERT_POINTS > 100:
        explanation += ", capped at 100"
    return score, explanation + "."
