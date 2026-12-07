#!/usr/bin/env python3
"""Convenience entry point for the hybrid-cloud lab detector."""
from pathlib import Path
import argparse
import json
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))

from cloud_ir.detector import analyze  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze exported hybrid-cloud security events.")
    parser.add_argument("--input", required=True, help="Path to a JSON file containing an events array")
    parser.add_argument("--output", default="reports/alerts.json", help="Path for the JSON alert report")
    args = parser.parse_args()

    input_path = Path(args.input)
    output_path = Path(args.output)
    try:
        payload = json.loads(input_path.read_text(encoding="utf-8"))
        if isinstance(payload, list):
            events_payload = payload
        elif isinstance(payload, dict):
            events_payload = payload.get("events")
        else:
            raise ValueError("Input must be a JSON object with an 'events' array or a JSON array.")
        if not isinstance(events_payload, list):
            raise ValueError("Input JSON does not contain a valid 'events' array.")

        report = analyze(events_payload)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"Events processed : {report['events_processed']}")
        print(f"Alerts generated : {report['alert_count']}")
        for alert in report["alerts"]:
            print(f"- {alert['rule_id']} [{alert['severity']}] {alert['title']}")
        print(f"Report written   : {output_path}")
        return 0
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
