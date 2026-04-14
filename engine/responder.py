from __future__ import annotations


def suggest_response(severity: str) -> str:
    if severity == "Critical":
        return "Immediately isolate host and escalate to SOC lead"
    if severity == "High":
        return "Block IP and open incident ticket"
    if severity == "Medium":
        return "Investigate user activity and monitor closely"
    return "No urgent action required"
