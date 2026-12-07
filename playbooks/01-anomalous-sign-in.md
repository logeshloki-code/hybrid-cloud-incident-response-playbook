# Playbook 01 — Anomalous Entra ID Sign-in

**Objective:** determine whether a risky or unusual identity sign-in is legitimate, compromised, or a false positive.

**Trigger:** `ANOMALOUS_SIGN_IN` from a medium/high Entra ID risk signal or repeated failed sign-ins from one principal and source IP.

## 1. Triage

1. Record the alert ID, user, source IP, event time (UTC), application, risk level, Conditional Access result, and sign-in error code.
2. Open the corresponding Entra ID sign-in record. Review authentication details, device information, location, client app, resource, and Conditional Access policies.
3. Compare the event with the user's normal locations, devices, working hours, and recent activity. A location mismatch alone is not proof of compromise; consider VPNs, mobile networks, and corporate egress.
4. Check whether there are related risky-user detections, MFA fatigue reports, password resets, new devices, mailbox rules, or suspicious OAuth consent grants.

## 2. Evidence to preserve

- Original sign-in event JSON and correlation/request IDs.
- UTC timestamps, source IP, device/browser details, application, authentication method, and policy outcome.
- Relevant audit events and a short timeline of related activity.
- Analyst, ticket number, and decisions made.

Store evidence in the approved case repository. Do not paste tokens, passwords, or personal data into a public GitHub issue.

## 3. Containment (approval required)

If compromise is reasonably suspected, follow the organization's identity incident procedure. Options for an authorized identity administrator may include blocking sign-in, revoking active sessions/refresh tokens, requiring a password reset, and requiring MFA re-registration after validating the user. Preserve evidence before disruptive actions when feasible. Do not take action solely because a geolocation looks unusual.

## 4. Recovery and validation

1. Confirm the user can authenticate from a known-good device after remediation.
2. Review recent sign-ins and audit activity for recurrence.
3. Confirm the reported risk state and relevant Conditional Access controls are resolved.
4. Record user confirmation and any required endpoint investigation.

## 5. Closure report

Document initial signal, validated timeline, affected identity/resources, evidence, containment approvals/actions, recovery checks, root cause (if known), and follow-up controls. Classify as confirmed, benign/expected, or inconclusive.

## Useful references

- [Microsoft Entra sign-in logs](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-in-logs)
- [Investigate risk](https://learn.microsoft.com/en-us/entra/id-protection/howto-identity-protection-investigate-risk)

## Lab validation

From the repository root, run `python detect.py --input data/sample_events.json --output reports/sample_alerts.json`. Confirm that the report includes `ANOMALOUS_SIGN_IN` and evidence event `entra-risk-001`. This is a synthetic detection test; it does not sign in to or modify an Entra tenant.
