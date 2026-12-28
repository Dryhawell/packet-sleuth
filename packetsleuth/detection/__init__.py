"""Explainable detection rules over normalized packets.

A rule reports a pattern worth checking. It does not prove an attack.
"""

from packetsleuth.detection.rules import (
    DetectionThresholds,
    Detector,
    detect,
    detect_beacons,
    detect_host_sweeps,
    detect_nxdomain,
    detect_port_scans,
)
from packetsleuth.detection.scoring import prioritize, score_alerts

__all__ = [
    "DetectionThresholds",
    "Detector",
    "detect",
    "detect_beacons",
    "detect_host_sweeps",
    "detect_nxdomain",
    "detect_port_scans",
    "prioritize",
    "score_alerts",
]
