# Hybrid Cloud Incident Response Playbooks

A runnable defensive-security lab that normalizes **Microsoft Entra ID sign-in logs, Azure Activity Logs, AWS GuardDuty findings, and AWS CloudTrail events**, detects selected cloud-incident patterns, and links each alert to a response playbook.

## What is included

- Python command-line detector (`detect.py`).
- Provider normalizers for Entra ID, Azure Activity Log, GuardDuty, and CloudTrail.
- Detection rules for risky sign-ins, cloud privilege changes, and suspicious S3/object-storage access.
- Three response playbooks covering triage, evidence collection, containment approvals, recovery, and reporting.
- Synthetic sample events and automated unit tests.

> **Lab scope:** The included events are synthetic. This project reads local JSON only. It does not connect to cloud tenants or accounts and does not disable users, revoke sessions, modify IAM, or delete resources. Validate and tune the starter rules in an approved lab before any operational use.

## Requirements

- Python 3.10 or newer
- No third-party Python packages (standard library only)

## Run the sample

```bash
python detect.py --input data/sample_events.json --output reports/sample_alerts.json
```

Expected high-level result for the supplied synthetic dataset: 9 events processed and 5 alerts generated (one risky sign-in, three privilege-change alerts, and one repeated-storage-read alert).

## Run tests

```bash
python -m unittest discover -s tests -v
```

## Detection scenarios

| Rule | Starter logic | Playbook |
|---|---|---|
| `ANOMALOUS_SIGN_IN` | Medium/high Entra sign-in risk, or at least five failed sign-ins for the same principal and source IP within ten minutes | `playbooks/01-anomalous-sign-in.md` |
| `CLOUD_PRIVILEGE_CHANGE` | Selected Azure RBAC write/elevation operations, selected AWS IAM policy/credential operations, or GuardDuty privilege-escalation finding | `playbooks/02-cloud-privilege-escalation.md` |
| `SUSPICIOUS_STORAGE_ACCESS` | At least five S3 object reads for the same principal and bucket within five minutes, one event reporting at least 100 MiB egress, or a high-severity related GuardDuty finding | `playbooks/03-suspicious-storage-access.md` |

These are transparent starter rules, not a complete detection system. Expect false positives and tune thresholds, identities, and service-account exclusions for the environment.

## Input format

The input can be a JSON object with an `events` array or a JSON array. Each item in `events` uses this envelope:

```json
{
  "provider": "entra_id | azure_activity | guardduty | cloudtrail",
  "record": { "provider": "specific fields" }
}
```

See `data/sample_events.json` for complete synthetic examples. Do not add real customer data, credentials, access tokens, or confidential logs to a public repository.

## Repository structure

```text
.
├── data/sample_events.json
├── examples/sample_alerts.json
├── playbooks/
│   ├── 01-anomalous-sign-in.md
│   ├── 02-cloud-privilege-escalation.md
│   └── 03-suspicious-storage-access.md
├── src/cloud_ir/
│   ├── __init__.py
│   ├── detector.py
│   └── normalizers.py
├── tests/test_detector.py
└── detect.py
```

## Suggested demonstration

1. Run the sample command and open `reports/sample_alerts.json`.
2. Pick an alert and explain its evidence event IDs and linked playbook.
3. Change a synthetic event (for example, lower the sign-in risk) and run the detector again.
4. Run the unit tests and capture a terminal screenshot for your portfolio.

## Official references

- [Microsoft Entra sign-in logs](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-in-logs)
- [Azure Activity Log](https://learn.microsoft.com/en-us/azure/azure-monitor/essentials/activity-log)
- [Amazon GuardDuty finding format](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-format.html)
- [AWS CloudTrail event record contents](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html)
- [AWS S3 data events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html)

## Disclaimer

For education and authorized defensive security testing only. This repository provides triage guidance, not legal, compliance, or production incident-command advice. Follow organizational approval, evidence-preservation, and change-control procedures.
