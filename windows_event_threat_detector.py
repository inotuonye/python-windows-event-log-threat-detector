import argparse
import csv
import json
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass
class ThreatAlert:
    event_id: str
    severity: str
    threat_type: str
    timestamp: str
    username: str
    source_ip: str
    details: str


EVENT_RULES = {
    "1102": {
        "severity": "Critical",
        "threat_type": "Security Audit Log Cleared",
        "description": "The Windows Security audit log was cleared.",
    },
    "4720": {
        "severity": "High",
        "threat_type": "New User Account Created",
        "description": "A new local or domain user account was created.",
    },
    "4732": {
        "severity": "High",
        "threat_type": "User Added to Local Security Group",
        "description": "A user was added to a local security group.",
    },
    "4672": {
        "severity": "Medium",
        "threat_type": "Special Privileges Assigned",
        "description": "Administrative privileges were assigned during logon.",
    },
}

SUSPICIOUS_PROCESSES = {
    "powershell.exe",
    "cmd.exe",
    "certutil.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
}


def create_alert(
    row: dict[str, str],
    severity: str,
    threat_type: str,
    details: str,
) -> ThreatAlert:
    return ThreatAlert(
        event_id=row.get("event_id", "Unknown"),
        severity=severity,
        threat_type=threat_type,
        timestamp=row.get("timestamp", "Unknown"),
        username=row.get("username", "Unknown"),
        source_ip=row.get("source_ip", "Unknown"),
        details=details,
    )


def analyze_events(
    csv_path: Path,
    failed_login_threshold: int = 3,
) -> list[ThreatAlert]:
    alerts: list[ThreatAlert] = []
    failed_logins: Counter[tuple[str, str]] = Counter()
    last_failed_event: dict[tuple[str, str], dict[str, str]] = {}

    with csv_path.open("r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)

        required_columns = {
            "timestamp",
            "event_id",
            "username",
            "source_ip",
            "process_name",
            "message",
        }

        if not reader.fieldnames:
            raise ValueError("The CSV file is empty or missing headers.")

        missing = required_columns.difference(reader.fieldnames)
        if missing:
            raise ValueError(
                "Missing required CSV columns: " + ", ".join(sorted(missing))
            )

        for row in reader:
            event_id = row["event_id"].strip()
            username = row["username"].strip() or "Unknown"
            source_ip = row["source_ip"].strip() or "Unknown"
            process_name = row["process_name"].strip().lower()
            message = row["message"].strip()

            if event_id == "4625":
                key = (source_ip, username)
                failed_logins[key] += 1
                last_failed_event[key] = row

            if event_id in EVENT_RULES:
                rule = EVENT_RULES[event_id]
                alerts.append(
                    create_alert(
                        row,
                        rule["severity"],
                        rule["threat_type"],
                        rule["description"],
                    )
                )

            if event_id == "4688" and process_name in SUSPICIOUS_PROCESSES:
                alerts.append(
                    create_alert(
                        row,
                        "High",
                        "Suspicious Process Execution",
                        f"Suspicious process detected: {process_name}. {message}",
                    )
                )

    for (source_ip, username), count in failed_logins.items():
        if count >= failed_login_threshold:
            row = last_failed_event[(source_ip, username)]
            alerts.append(
                create_alert(
                    row,
                    "High",
                    "Possible Brute Force Attack",
                    (
                        f"{count} failed logins detected for user "
                        f"{username} from {source_ip}."
                    ),
                )
            )

    severity_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    return sorted(
        alerts,
        key=lambda alert: severity_order.get(alert.severity, 99),
    )


def print_report(alerts: list[ThreatAlert]) -> None:
    print("\nWINDOWS EVENT LOG THREAT REPORT")
    print("=" * 65)

    if not alerts:
        print("No suspicious Windows events detected.")
        return

    for alert in alerts:
        print(
            f"[{alert.severity}] {alert.threat_type}\n"
            f"  Event ID:  {alert.event_id}\n"
            f"  Time:      {alert.timestamp}\n"
            f"  User:      {alert.username}\n"
            f"  Source IP: {alert.source_ip}\n"
            f"  Details:   {alert.details}\n"
        )

    severity_counts = Counter(alert.severity for alert in alerts)

    print("SUMMARY")
    print("=" * 65)
    print(f"Total alerts: {len(alerts)}")

    for severity in ("Critical", "High", "Medium", "Low"):
        print(f"{severity}: {severity_counts.get(severity, 0)}")


def save_json_report(
    alerts: list[ThreatAlert],
    output_path: Path,
) -> None:
    report = {
        "total_alerts": len(alerts),
        "severity_summary": dict(Counter(alert.severity for alert in alerts)),
        "alerts": [asdict(alert) for alert in alerts],
    }

    output_path.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8",
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Detect suspicious activity in exported Windows Event Logs."
    )
    parser.add_argument(
        "event_file",
        help="Path to the Windows Event Log CSV file",
    )
    parser.add_argument(
        "--threshold",
        type=int,
        default=3,
        help="Failed login threshold for brute force detection",
    )
    parser.add_argument(
        "--output",
        default="windows_threat_report.json",
        help="JSON output filename",
    )

    args = parser.parse_args()

    csv_path = Path(args.event_file)

    if not csv_path.is_file():
        raise SystemExit(f"Error: Event log file not found: {csv_path}")

    try:
        alerts = analyze_events(csv_path, args.threshold)
    except ValueError as error:
        raise SystemExit(f"Error: {error}") from error

    print_report(alerts)

    output_path = Path(args.output)
    save_json_report(alerts, output_path)

    print(f"\nJSON report saved to: {output_path.resolve()}")


if __name__ == "__main__":
    main()
