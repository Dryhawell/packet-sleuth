"""Explainable detection rules over normalized packets.

A rule reports a pattern worth checking. It does not prove an attack.
"""

from packetsleuth.detection.rules import (
    DetectionThresholds,
    detect,
    detect_nxdomain,
    detect_port_scans,
)

__all__ = ["DetectionThresholds", "detect", "detect_nxdomain", "detect_port_scans"]
