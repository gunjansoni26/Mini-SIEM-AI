from __future__ import annotations

import re
from typing import Any


def parse_log_line(line: str) -> dict[str, Any]:
    line = line.strip()

    pattern = (
        r"(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) "
        r"(?P<level>[A-Z]+) "
        r"(?P<message>.*)"
    )

    match = re.match(pattern, line)
    if not match:
        return {
            "timestamp": "Unknown",
            "level": "UNKNOWN",
            "message": line,
            "user": "unknown",
            "ip": "unknown",
        }

    timestamp = match.group("timestamp")
    level = match.group("level")
    message = match.group("message")

    user_match = re.search(r"user=([A-Za-z0-9_.-]+)", message)
    ip_match = re.search(r"ip=([0-9.]+)", message)

    return {
        "timestamp": timestamp,
        "level": level,
        "message": message,
        "user": user_match.group(1) if user_match else "unknown",
        "ip": ip_match.group(1) if ip_match else "unknown",
    }


def parse_log_file(filepath: str) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []

    with open(filepath, "r", encoding="utf-8") as file:
        for line in file:
            if line.strip():
                events.append(parse_log_line(line))

    return events
