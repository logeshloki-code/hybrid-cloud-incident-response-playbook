"""Normalize representative Entra ID, Azure Activity, GuardDuty and CloudTrail records."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


def _get(value: Any, *path: str, default: Any = None) -> Any:
    current = value
    for part in path:
        if isinstance(current, dict):
            current = current.get(part)
        elif isinstance(current, list) and str(part).isdigit() and int(part) < len(current):
            current = current[int(part)]
        else:
            return default
        if current is None:
            return default
    return current


def _iso(value: Any) -> str:
    if not value:
        return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, tz=timezone.utc).isoformat().replace("+00:00", "Z")
    text = str(value)
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    except ValueError:
        return text


def normalize(provider: str, record: dict[str, Any], index: int = 0) -> dict[str, Any]:
    """Convert one provider-shaped record into the detector's common event shape."""
    if not isinstance(record, dict):
        raise ValueError(f"Event at index {index} must contain a JSON object in 'record'.")

    provider = provider.lower().strip()
    event = {
        "event_id": str(record.get("id") or record.get("eventID") or record.get("eventId") or f"event-{index + 1}"),
        "provider": provider,
        "timestamp": "",
        "principal": "unknown",
        "source_ip": "unknown",
        "resource": "unknown",
        "action": "unknown",
        "outcome": "unknown",
        "severity": 0.0,
        "details": {},
    }

    if provider == "entra_id":
        error_code = _get(record, "status", "errorCode", default=0)
        risk = str(record.get("riskLevelDuringSignIn") or record.get("riskLevelAggregated") or "none").lower()
        event.update({
            "timestamp": _iso(record.get("createdDateTime")),
            "principal": record.get("userPrincipalName") or record.get("userId") or "unknown",
            "source_ip": record.get("ipAddress") or "unknown",
            "resource": record.get("appDisplayName") or record.get("resourceDisplayName") or "unknown",
            "action": "signIn",
            "outcome": "success" if str(error_code) in {"0", "None"} else "failure",
            "severity": 8.0 if risk == "high" else (5.0 if risk == "medium" else 0.0),
            "details": {
                "risk_level": risk,
                "risk_event_types": record.get("riskEventTypes") or [],
                "conditional_access_status": record.get("conditionalAccessStatus"),
                "location": record.get("location"),
                "error_code": error_code,
            },
        })
    elif provider == "azure_activity":
        operation = _get(record, "operationName", "value", default=record.get("operationName"))
        status = record.get("activityStatusValue") or record.get("status") or "unknown"
        event.update({
            "timestamp": _iso(record.get("eventTimestamp") or record.get("submissionTimestamp")),
            "principal": record.get("caller") or "unknown",
            "source_ip": record.get("callerIpAddress") or "unknown",
            "resource": record.get("resourceId") or "unknown",
            "action": str(operation or "unknown"),
            "outcome": str(status).lower(),
            "severity": 7.0 if "role" in str(operation).lower() or "elevateaccess" in str(operation).lower() else 0.0,
            "details": {
                "category": _get(record, "category", "value", default=record.get("category")),
                "authorization_action": _get(record, "authorization", "action"),
                "correlation_id": record.get("correlationId"),
            },
        })
    elif provider == "guardduty":
        finding_type = record.get("type") or "unknown"
        remote_ip = (
            _get(record, "service", "action", "awsApiCallAction", "remoteIpDetails", "ipAddressV4")
            or _get(record, "service", "action", "networkConnectionAction", "remoteIpDetails", "ipAddressV4")
            or "unknown"
        )
        user_name = (
            _get(record, "resource", "accessKeyDetails", "userName")
            or _get(record, "resource", "instanceDetails", "iamInstanceProfile", "arn")
            or "unknown"
        )
        resource_id = (
            _get(record, "resource", "s3BucketDetails", 0, "name")
            if isinstance(_get(record, "resource", "s3BucketDetails"), list) and _get(record, "resource", "s3BucketDetails")
            else _get(record, "resource", "instanceDetails", "instanceId", default="unknown")
        )
        # GuardDuty severity is numeric (0-10); preserve it for threshold checks.
        try:
            severity = float(record.get("severity", 0))
        except (TypeError, ValueError):
            severity = 0.0
        event.update({
            "timestamp": _iso(record.get("updatedAt") or record.get("createdAt")),
            "principal": user_name,
            "source_ip": remote_ip,
            "resource": resource_id or "unknown",
            "action": finding_type,
            "outcome": "finding",
            "severity": severity,
            "details": {"title": record.get("title"), "finding_id": record.get("id"), "account_id": record.get("accountId")},
        })
    elif provider == "cloudtrail":
        identity = record.get("userIdentity") or {}
        principal = identity.get("arn") or identity.get("userName") or identity.get("principalId") or "unknown"
        request = record.get("requestParameters") or {}
        resources = record.get("resources") or []
        resource = request.get("bucketName") or request.get("key")
        if not resource and resources and isinstance(resources[0], dict):
            resource = resources[0].get("ARN") or resources[0].get("arn")
        event.update({
            "timestamp": _iso(record.get("eventTime")),
            "principal": principal,
            "source_ip": record.get("sourceIPAddress") or "unknown",
            "resource": resource or "unknown",
            "action": record.get("eventName") or "unknown",
            "outcome": "failure" if record.get("errorCode") else "success",
            "severity": 0.0,
            "details": {
                "event_source": record.get("eventSource"),
                "bucket_name": request.get("bucketName"),
                "object_key": request.get("key"),
                "bytes_transferred_out": record.get("additionalEventData", {}).get("bytesTransferredOut") if isinstance(record.get("additionalEventData"), dict) else None,
                "user_agent": record.get("userAgent"),
            },
        })
    else:
        raise ValueError(f"Unsupported provider '{provider}'. Use entra_id, azure_activity, guardduty, or cloudtrail.")

    return event
