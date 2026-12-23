# Author: Luha (@Nurulluha)
# Source: https://github.com/Nurulluha/soc-log-analyzer

import argparse
import ipaddress
import json
import re
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

SYSLOG_RE = re.compile(
    r"^(?P<ts>(?:\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)"
    r"|(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}))\s+"
    r"\S+\s+sshd\[\d+\]:\s+(?P<msg>.+)$"
)
FAILED_RE = re.compile(
    r"^Failed password for (?:(?P<invalid>invalid user)\s+)?(?P<user>\S+)\s+from\s+(?P<ip>[0-9a-fA-F:.]+)"
)
ACCEPTED_RE = re.compile(
    r"^Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>[0-9a-fA-F:.]+)"
)


def is_valid_ip(raw_ip: str) -> bool:
    try:
        ipaddress.ip_address(raw_ip)
        return True
    except ValueError:
        return False


def parse_timestamp(raw: str, default_year: int) -> datetime:
    if raw[0].isdigit():
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        dt = datetime.fromisoformat(raw)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    dt = datetime.strptime(f"{default_year} {raw}", "%Y %b %d %H:%M:%S")
    return dt.replace(tzinfo=timezone.utc)


def parse_ssh_logs(lines: list[str], default_year: int | None = None) -> list[dict]:
    year = default_year or datetime.now(timezone.utc).year
    events = []

    for line_no, line in enumerate(lines, start=1):
        match = SYSLOG_RE.match(line.strip())
        if not match:
            continue

        ts = parse_timestamp(match.group("ts"), year)
        msg = match.group("msg")

        failed = FAILED_RE.match(msg)
        if failed and is_valid_ip(failed.group("ip")):
            events.append({
                "line": line_no,
                "ts": ts,
                "type": "failed",
                "user": failed.group("user"),
                "ip": failed.group("ip"),
                "invalid_user": bool(failed.group("invalid")),
            })
            continue

        accepted = ACCEPTED_RE.match(msg)
        if accepted and is_valid_ip(accepted.group("ip")):
            events.append({
                "line": line_no,
                "ts": ts,
                "type": "accepted",
                "user": accepted.group("user"),
                "ip": accepted.group("ip"),
                "method": accepted.group("method"),
            })

    return sorted(events, key=lambda e: e["ts"])


def detect_alerts(
    events: list[dict],
    fail_threshold: int = 5,
    user_threshold: int = 3,
    window_seconds: int = 120,
) -> list[dict]:
    failures_by_ip: dict[str, list[dict]] = defaultdict(list)
    alerts = []
    brute_alerted = set()
    spray_alerted = set()

    for ev in events:
        ip = ev["ip"]
        ts = ev["ts"]
        recent = [
            f for f in failures_by_ip[ip]
            if 0 <= (ts - f["ts"]).total_seconds() <= window_seconds
        ]
        failures_by_ip[ip] = recent

        if ev["type"] == "failed":
            recent.append(ev)
            users = sorted({f["user"] for f in recent})

            if len(recent) >= fail_threshold and ip not in brute_alerted:
                brute_alerted.add(ip)
                alerts.append({
                    "rule": "SSH_BRUTE_FORCE",
                    "mitre_id": "T1110.001",
                    "severity": "HIGH",
                    "src_ip": ip,
                    "failed_attempts": len(recent),
                    "targeted_users": users,
                    "first_seen": recent[0]["ts"].isoformat(),
                    "last_seen": ts.isoformat(),
                })

            if len(users) >= user_threshold and ip not in spray_alerted:
                spray_alerted.add(ip)
                alerts.append({
                    "rule": "SSH_PASSWORD_SPRAYING",
                    "mitre_id": "T1110.003",
                    "severity": "MEDIUM",
                    "src_ip": ip,
                    "failed_attempts": len(recent),
                    "targeted_users": users,
                    "first_seen": recent[0]["ts"].isoformat(),
                    "last_seen": ts.isoformat(),
                })

        elif ev["type"] == "accepted" and len(recent) >= fail_threshold:
            alerts.append({
                "rule": "POST_BRUTE_FORCE_SUCCESS",
                "mitre_id": "T1078",
                "severity": "CRITICAL",
                "src_ip": ip,
                "user": ev["user"],
                "auth_method": ev["method"],
                "prior_failures": len(recent),
                "timestamp": ts.isoformat(),
            })

    return alerts


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze SSH auth.log files for SOC alerts.")
    parser.add_argument("--input", required=True, help="Path to auth.log file")
    parser.add_argument("--output", help="Optional path to write JSON alerts")
    parser.add_argument("--threshold", type=int, default=5, help="Failed login threshold (default: 5)")
    parser.add_argument("--user-threshold", type=int, default=3, help="Distinct users for spraying (default: 3)")
    parser.add_argument("--window", type=int, default=120, help="Sliding window in seconds (default: 120)")
    parser.add_argument("--year", type=int, help="Default year for BSD syslog timestamps")
    args = parser.parse_args()

    lines = Path(args.input).read_text(encoding="utf-8", errors="replace").splitlines()
    events = parse_ssh_logs(lines, default_year=args.year)
    alerts = detect_alerts(
        events,
        fail_threshold=args.threshold,
        user_threshold=args.user_threshold,
        window_seconds=args.window,
    )

    print(f"Parsed {len(events)} SSH auth events | Generated {len(alerts)} alert(s)")
    for alert in alerts:
        print(
            f"[{alert['severity']}] {alert['rule']} ({alert['mitre_id']}) "
            f"- src_ip={alert['src_ip']}"
        )

    if args.output:
        Path(args.output).write_text(json.dumps(alerts, indent=2) + "\n", encoding="utf-8")
        print(f"Saved JSON report to {args.output}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
