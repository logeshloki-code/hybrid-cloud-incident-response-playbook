# Playbook 02 — Cloud Privilege Escalation

**Objective:** investigate unexpected privilege grants or credential changes across Azure RBAC and AWS IAM.

**Trigger:** `CLOUD_PRIVILEGE_CHANGE` from a monitored Azure role-assignment/elevation operation, AWS IAM policy or credential operation, or GuardDuty privilege-escalation finding.

## 1. Triage

1. Identify the actor, source IP, UTC timestamp, target identity/role, subscription or AWS account, resource, operation, and success/failure status.
2. Establish whether the change was part of an approved change, deployment, identity lifecycle workflow, or break-glass process. Validate with the named owner through a trusted channel.
3. For Azure, inspect the Activity Log operation, caller, target resource, authorization details, correlation ID, and preceding role-assignment events.
4. For AWS, inspect the CloudTrail event, user identity/session issuer, source IP, user agent, request parameters, and nearby STS/IAM events. Review the GuardDuty finding if present.
5. Determine whether the new permission can access sensitive data, create credentials, assume other roles, or disable logging/security controls.

## 2. Evidence to preserve

- Full Activity Log / CloudTrail JSON and GuardDuty finding JSON.
- Before/after policy or role-assignment state, actor identity, session context, and correlation/event IDs.
- Change ticket, deployment identity, approvals, and a UTC event timeline.

## 3. Containment (approval required)

Escalate to the cloud account/subscription owner and incident commander. When malicious activity is validated, an authorized administrator may remove the unauthorized grant, disable or rotate affected credentials, revoke the relevant session where supported, and restrict the compromised principal. Preserve policy snapshots and audit evidence first when feasible. Avoid broad role removals that could interrupt production or destroy forensic context.

## 4. Recovery and validation

1. Compare the effective permissions with the approved baseline.
2. Rotate exposed credentials and review trust relationships if they may have been affected.
3. Review subsequent activity performed by the actor and any identities/resources reachable through the new privilege.
4. Confirm diagnostic logging and alerting remain enabled.
5. Monitor for re-creation of removed grants or new credentials.

## 5. Closure report

Record the privilege path, affected accounts/resources, business impact, evidence, approval trail, containment and recovery actions, root cause, and preventive changes (least privilege, privileged identity controls, approvals, and alert coverage).

## Useful references

- [Azure Activity Log](https://learn.microsoft.com/en-us/azure/azure-monitor/essentials/activity-log)
- [AWS CloudTrail record contents](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html)
- [GuardDuty finding format](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-format.html)

## Lab validation

Run `python detect.py --input data/sample_events.json --output reports/sample_alerts.json`. Confirm the report includes `CLOUD_PRIVILEGE_CHANGE` for the Azure role assignment, AWS `AttachRolePolicy` event, and GuardDuty privilege-escalation finding. These records are synthetic and no cloud IAM/RBAC permissions are changed.
