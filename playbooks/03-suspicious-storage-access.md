# Playbook 03 — Suspicious Cloud Storage Access

**Objective:** investigate unusual reads, listing, or possible exfiltration from S3 or Azure Blob Storage.

**Trigger:** `SUSPICIOUS_STORAGE_ACCESS` from repeated S3 object reads, a reported large transfer, or a high-severity GuardDuty storage/exfiltration finding.

## 1. Triage

1. Identify the principal, source IP, bucket/container, object/key (where available), event time, API operation, user agent, and request outcome.
2. Determine whether access is expected for the principal's role, workload, backup process, analytics job, or approved export.
3. Review neighboring object access, list operations, access-denied events, role assumptions, new access keys, and changes to bucket/container policy.
4. Establish the sensitivity and ownership of the affected data. Correlate with data classification and known transfer workflows.
5. Check whether the source IP, device, role session, or workload identity is associated with prior alerts.

## 2. Evidence to preserve

- CloudTrail S3 data events or Azure Storage diagnostic logs, including request IDs.
- Bucket/container policy, object identifiers, principal/session context, source IP, user agent, bytes transferred (if available), and UTC timeline.
- Data owner, classification, expected access pattern, and relevant change/export ticket.

## 3. Containment (approval required)

Engage the data owner and incident commander. If unauthorized access is validated, an authorized administrator may restrict the compromised principal/session, revoke or rotate exposed credentials, and apply a narrowly scoped temporary access restriction. Consider availability and application dependencies before changing bucket/container policies. Do not delete objects or logs as a response action.

## 4. Recovery and validation

1. Confirm the unauthorized access path has been closed.
2. Validate application and legitimate user access after any approved policy change.
3. Review whether data was downloaded or copied to another location; preserve evidence and follow the organization's privacy/breach escalation process.
4. Check logging coverage for data events and retain relevant logs under policy.
5. Add a baseline or alert for the confirmed unusual access pattern.

## 5. Closure report

Summarize principal, data scope, event timeline, verified access/transfer evidence, business impact, approvals, containment, recovery, notifications, root cause, and follow-up monitoring.

## Useful references

- [AWS CloudTrail S3 data events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html)
- [Amazon GuardDuty](https://docs.aws.amazon.com/guardduty/latest/ug/what-is-guardduty.html)
- [Azure Storage monitoring](https://learn.microsoft.com/en-us/azure/storage/blobs/monitor-blob-storage)

## Lab validation

Run `python detect.py --input data/sample_events.json --output reports/sample_alerts.json`. Confirm `SUSPICIOUS_STORAGE_ACCESS` references the repeated S3 `GetObject` events. The sample is synthetic and does not access a real bucket.
