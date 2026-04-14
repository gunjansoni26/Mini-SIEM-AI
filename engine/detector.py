from __future__ import annotations

from typing import Any


SUSPICIOUS_IPS = {"45.33.21.9", "88.23.4.5"}
HIGH_SEVERITY_KEYWORDS = [
    "brute force",
    "privilege escalation",
    "malware",
    "ransomware",
]
MEDIUM_SEVERITY_KEYWORDS = [
    "failed login",
    "suspicious powershell",
]


def classify_alert(event: dict[str, Any]) -> dict[str, Any]:
    message = event["message"].lower()
    ip = event["ip"]

    severity = "Low"
    reason = "Informational event"

    if ip in SUSPICIOUS_IPS:
        severity = "High"
        reason = "Known suspicious IP detected"

    for keyword in HIGH_SEVERITY_KEYWORDS:
        if keyword in message:
            severity = "Critical"
            reason = f"Matched high severity keyword: {keyword}"
            break

    if severity not in {"Critical", "High"}:
        for keyword in MEDIUM_SEVERITY_KEYWORDS:
            if keyword in message:
                severity = "Medium"
                reason = f"Matched medium severity keyword: {keyword}"
                break

    score_map = {
        "Low": 20,
        "Medium": 50,
        "High": 75,
        "Critical": 95,
    }

    return {
        **event,
        "severity": severity,
        "score": score_map[severity],
        "reason": reason,
    }


def detect_alerts(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [classify_alert(event) for event in events]
