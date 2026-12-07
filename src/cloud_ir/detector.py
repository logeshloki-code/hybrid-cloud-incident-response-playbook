"""Transparent starter detection rules for a hybrid-cloud incident-response lab."""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from .normalizers import normalize

PRIVILEGE_ACTIONS = {
    "attachuserpolicy", "attachrolepolicy", "putuserpolicy", "putrolepolicy",
    "createaccesskey", "createuser", "createrole", "addusertogroup",
    "updateassumerolepolicy", "createLoginProfile".lower(), "passrole",
}
AZURE_PRIVILEGE_FRAGMENTS = (
    "microsoft.authorization/roleassignments/write",
    "microsoft.authorization/roledefinitions/write",
    "microsoft.authorization/elevateaccess/action",
)
STORAGE_READ_ACTIONS = {"getobject", "getblob", "listobjects", "listbucket", "listblobs"}


def _parse_time(value: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


def _alert(rule_id: str, title: str, severity: str, events: list[dict[str, Any]], playbook: str, reason: str) -> dict[str, Any]:
    return {
        "alert_id": f"{rule_id}-{len(events)}-" + "-".join(e["event_id"] for e in events[:2]),
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "reason": reason,
        "evidence_event_ids": [e["event_id"] for e in events],
        "entities": {
            "principals": sorted({e["principal"] for e in events if e["principal"] != "unknown"}),
            "source_ips": sorted({e["source_ip"] for e in events if e["source_ip"] != "unknown"}),
            "resources": sorted({e["resource"] for e in events if e["resource"] != "unknown"}),
        },
        "recommended_playbook": playbook,
        "initial_response": "Validate the alert and preserve evidence. Follow the linked playbook and your organization's approval process before containment.",
    }


def analyze(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Normalize events, apply lab detections, and return a JSON-serializable report."""
    events: list[dict[str, Any]] = []
    for index, item in enumerate(records):
        if not isinstance(item, dict) or "provider" not in item or "record" not in item:
            raise ValueError(f"Event at index {index} must contain 'provider' and 'record'.")
        events.append(normalize(str(item["provider"]), item["record"], index))

    alerts: list[dict[str, Any]] = []

    # Rule 1: Entra risk signal or a short burst of repeated authentication failures.
    risky_signins = [
        e for e in events
        if e["provider"] == "entra_id" and e["details"].get("risk_level") in {"high", "medium"}
    ]
    for event in risky_signins:
        alerts.append(_alert(
            "ANOMALOUS_SIGN_IN", "Risky Entra ID sign-in", "high" if event["details"].get("risk_level") == "high" else "medium",
            [event], "playbooks/01-anomalous-sign-in.md",
            f"Entra ID sign-in risk was reported as {event['details'].get('risk_level')}.",
        ))

    failures: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        if event["provider"] == "entra_id" and event["outcome"] == "failure":
            failures[(event["principal"], event["source_ip"])].append(event)
    for (principal, source_ip), group in failures.items():
        timed = sorted((( _parse_time(e["timestamp"]), e) for e in group), key=lambda x: x[0] or datetime.min.replace(tzinfo=timezone.utc))
        for start_index, (start, _) in enumerate(timed):
            if start is None:
                continue
            window = [e for stamp, e in timed[start_index:] if stamp is not None and stamp <= start + timedelta(minutes=10)]
            if len(window) >= 5:
                alerts.append(_alert(
                    "ANOMALOUS_SIGN_IN", "Repeated failed Entra ID sign-ins", "medium", window,
                    "playbooks/01-anomalous-sign-in.md",
                    f"At least five failed sign-ins were observed for {principal} from {source_ip} within ten minutes.",
                ))
                break

    # Rule 2: selected Azure RBAC operations, AWS IAM changes, or GuardDuty escalation findings.
    privilege_events = []
    for event in events:
        action = event["action"].lower()
        is_azure = event["provider"] == "azure_activity" and any(fragment in action for fragment in AZURE_PRIVILEGE_FRAGMENTS)
        is_aws_iam = event["provider"] == "cloudtrail" and action in PRIVILEGE_ACTIONS
        is_guardduty = event["provider"] == "guardduty" and "privilegeescalation" in action.replace(":", "").replace("/", "").lower()
        if is_azure or is_aws_iam or is_guardduty:
            privilege_events.append(event)
    for event in privilege_events:
        alerts.append(_alert(
            "CLOUD_PRIVILEGE_CHANGE", "Potential cloud privilege escalation", "high", [event],
            "playbooks/02-cloud-privilege-escalation.md",
            f"A monitored privilege-changing operation or finding was observed: {event['action']}.",
        ))

    # Rule 3: repeated object reads in a five-minute window, explicit large egress,
    # or a relevant GuardDuty S3 finding.
    storage_events = [
        e for e in events
        if e["provider"] == "cloudtrail"
        and e["action"].lower() in STORAGE_READ_ACTIONS
        and ("s3" in str(e["details"].get("event_source") or "").lower() or e["details"].get("bucket_name"))
    ]
    by_principal_bucket: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    large_egress = []
    for event in storage_events:
        bucket = str(event["details"].get("bucket_name") or event["resource"])
        by_principal_bucket[(event["principal"], bucket)].append(event)
        raw_bytes = event["details"].get("bytes_transferred_out")
        try:
            if raw_bytes is not None and int(raw_bytes) >= 100 * 1024 * 1024:
                large_egress.append(event)
        except (TypeError, ValueError):
            pass

    for (principal, bucket), group in by_principal_bucket.items():
        timed = sorted(((_parse_time(e["timestamp"]), e) for e in group), key=lambda x: x[0] or datetime.min.replace(tzinfo=timezone.utc))
        detected = None
        for start_index, (start, _) in enumerate(timed):
            if start is None:
                continue
            window = [e for stamp, e in timed[start_index:] if stamp is not None and stamp <= start + timedelta(minutes=5)]
            if len(window) >= 5:
                detected = window
                break
        if detected:
            alerts.append(_alert(
                "SUSPICIOUS_STORAGE_ACCESS", "Repeated cloud object-storage reads", "high", detected,
                "playbooks/03-suspicious-storage-access.md",
                f"At least five object-read/list operations were observed for {principal} against {bucket} within five minutes.",
            ))
    for event in large_egress:
        alerts.append(_alert(
            "SUSPICIOUS_STORAGE_ACCESS", "Large object-storage data transfer", "high", [event],
            "playbooks/03-suspicious-storage-access.md",
            "CloudTrail additional event data reports at least 100 MiB transferred out in one event.",
        ))

    for event in events:
        finding_type = event["action"].lower()
        if event["provider"] == "guardduty" and event["severity"] >= 7 and ("s3" in finding_type or "exfiltration" in finding_type):
            alerts.append(_alert(
                "SUSPICIOUS_STORAGE_ACCESS", "High-severity GuardDuty storage finding", "high", [event],
                "playbooks/03-suspicious-storage-access.md",
                f"GuardDuty reported a storage-related finding with severity {event['severity']}.",
            ))

    return {
        "project": "hybrid-cloud-incident-response-playbooks",
        "generated_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "events_processed": len(events),
        "alert_count": len(alerts),
        "alerts": alerts,
        "normalized_event_count": len(events),
        "disclaimer": "Synthetic/lab analysis only. No cloud resources were changed.",
    }
