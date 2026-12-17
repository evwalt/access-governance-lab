# Identity and access governance lab

This lab reconciles access for a fictional state health and human services department across Active Directory, Microsoft Entra ID, Microsoft 365, a SAML case management app, and an NTFS share for consumer health records. It turns identity and activity exports into approved change plans, prioritized investigation cases, and evidence an access reviewer can trace to the source.

## Overview

The Department synchronizes on-premises Active Directory users to Entra ID, provides Microsoft 365 to staff, and uses a SAML enterprise application for case management. Its file share holds HIPAA-sensitive records under group-based access. All identities, logs, records, and configuration exports in the lab are synthetic. The Python CLI runs offline and produces reports without a tenant, API credentials, or cloud costs.

| Check | Evidence produced |
| --- | --- |
| Lifecycle | Approved joiner, mover, and leaver changes plus drift against AD, Entra, and application inventory |
| Privileged access | Standing and expired assignments, authentication method gaps, and separation-of-duties conflicts |
| AD exposure | User-account indicators such as SPNs, unconstrained delegation, stale admin activity, and residual AdminSDHolder markings |
| Conditional Access | Policy decisions and scenario-level enforcement gaps |
| Monitoring | Evidence-backed cases and ServiceNow incident payloads from Entra sign-in and audit telemetry |
| File access | Broad grants, activity outside the data owner group, label-scope permission changes, and anomalous reads |
| Access reviews | Quarterly roster, decisions, verified revocations, overdue items, and a control evidence pack |

## Architecture

```text
HR + approved role catalog ──┐
AD, Entra, SaaS exports ─────┼─> Python checks ─> Markdown and CSV findings
Sign-in, audit, file logs ────┤              ├─> Lifecycle plan and incident JSON
Policies and review records ─┘              └─> Access review evidence
```

Python performs analysis on synthetic exports. PowerShell scripts are written and syntax-checked locally. The two exporters define the AD and NTFS fixture formats, and the lifecycle script previews a plan by default. The directory write path is separate from the CLI. The Sentinel KQL files express the same detection logic for scheduled analytics, and the ServiceNow artifact contains unsent incident payloads.

## Design decisions

- **Lifecycle authority.** Approved HR events take effect at midnight UTC on their effective date. The latest effective event sets the managed role. The plan preserves groups and direct licenses outside the role catalog. AD owns synced account creation and enabled state, while Graph handles cloud users, cloud-managed Entra groups, and direct licenses. The app owner receives explicit role deltas for SaaS-side reconciliation and returns a refreshed entitlement export. A repeat plan against refreshed, converged exports is empty.
- **PowerShell execution.** Preview works from the JSON alone. The apply path requires explicit `-Apply`, preauthenticated Graph for the selected tenant, and an explicit AD server for synced users. The operator reviews ticket scope, target AD path, and account match before changing anything. Provide initial passwords as SecureStrings held outside the plan. The script checks live memberships before changing them and surfaces outstanding synchronization and app-owner work.
- **Privilege.** The register distinguishes permanent active grants, time-bound active grants, and PIM eligibility. The SoD matrix joins entitlements by person across separate daily-use and privileged accounts. Authentication posture reflects registration in the export. The AD scan treats an SPN on a user object as an exposure indicator and evaluates `adminCount=1` alongside current nested protected-group membership. AD last logon data uses the replicated timestamp exposed as `LastLogonDate`.
- **Conditional Access.** The evaluator models enabled policy scope for individual users, groups, active role template IDs, resource app IDs, and client app types. Exclusions override inclusions within a policy. It evaluates block, MFA, the built-in phishing-resistant strength, compliant devices, hybrid-joined devices, and AND or OR grant logic. A matching block wins, and the remaining applicable policies must all pass. Disabled and report-only policies have no enforcement effect. Scenario coverage uses supplied group, role, device, and authentication state. Location, risk, platform filters, session controls, and Entra authentication flow behavior are outside that model. Unknown condition categories or grants raise an error. [Graph policy schema](https://learn.microsoft.com/en-us/graph/api/conditionalaccessroot-post-policies?view=graph-rest-1.0)
- **Exclusions.** Two documented emergency identities can use the designated modern recovery flow and remain subject to the legacy protocol block. The baseline exports also contain two seeded drift cases, an undocumented user exclusion from MFA and a group exclusion from the legacy block. [Break-glass runbook](docs/runbooks/break-glass.md)
- **Detection and review.** Monitoring compares sign-in time with HR and directory history. An approved role change has to match the actor, target, role, correlation ID, and UTC window. A spray means five distinct users with invalid-credential failures from one IP in a fixed 10-minute UTC window. MFA fatigue means three explicit denials followed by MFA success within 15 minutes. Impossible travel means consecutive geolocated successes from different IPs, at least 500 km apart within four hours and above 900 km/h. Treat these as investigation signals. Access review revocations close only when a later complete export confirms removal. [Sign-in log schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs) · [Audit log schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs)
- **File access.** The check inspects broad read-capable allow entries and resolves the nearest labeled ancestor for each event. An ACL finding identifies a potentially broad grant. Effective Windows access also depends on deny entries, the access token, and share permissions. Bulk reads compare a UTC day's recorded file reads with a supplied per-user daily baseline and require at least 50 reads and three times the baseline.

## Getting started

### Prerequisites

Use Python 3.13 and PowerShell 7. PowerShell is needed for parser verification. Local analysis has two Python dependencies, PyYAML and pytest, listed in `requirements.txt`.

### Run

```sh
python3.13 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m agl all
```

Run a single module with a command such as `python -m agl monitoring`. The default snapshot is defined in `config/lab.yaml`. Use `--as-of 2026-10-15T18:00:00Z` for an explicit cutoff or `--output <directory>` to direct artifacts elsewhere. View or preview the lifecycle plan with `pwsh -NoProfile -File scripts/Invoke-LifecyclePlan.ps1 -PlanPath reports/lifecycle-plan.json`.

### Test

```sh
python -m pytest
```

Tests exercise positive and negative fixture cases, confirm that an approved role change stays quiet, verify plan convergence and revocation closure, and call the PowerShell parser on every script.

## Results

The [example run](examples/summary.md) uses the snapshot taken October 15, 2026, at 1800 UTC.

| Check | Findings | What the run found |
| --- | ---: | --- |
| Lifecycle | 4 | One enabled leaver, one mover retaining prior-role groups, one orphan, and one inactive account. The plan also includes approved joiners. |
| Privileged access | 5 | One permanent active admin grant, one expired justification, one admin without a phishing-resistant registration, one daily-use admin, and one SoD conflict. |
| AD exposure | 7 | A user account with an SPN, a nonexpiring password, and unconstrained delegation, plus one stale privileged account, one residual `adminCount` flag, one PasswordNotRequired account, and one legacy compatibility group member. |
| Conditional Access | 2 | A user exclusion that permits password-only sign-in and a group exclusion that bypasses the explicit legacy block. |
| Monitoring | 6 | One spray, one MFA fatigue sequence, one travel anomaly, two successful sign-ins after disablement or departure, and one out-of-scope role addition. The matching approved activity stays quiet. |
| File access | 4 | One inherited broad grant, one read by an identity outside the owning group, one permission change on a labeled folder, and one bulk-read outlier. |
| Access reviews | 2 | One overdue owner decision and one removal still assigned. The next export verifies a separate revocation. |

## Roadmap

- Collect read-only inventory and policy snapshots through Graph in a test tenant, including PIM eligibility, authentication methods, and effective group membership.
- Pilot the Conditional Access policy set in report-only mode and validate emergency access, role coverage, and SAML sign-in behavior.
- Deploy the analytics in a test Sentinel workspace, add watchlist feeds and ingestion-delay handling, and verify scheduled results against replayed fixtures.
- Add a ticket workflow for operator-approved incidents and app owner revocation tasks, with evidence attached after verification.

## Repository structure

- `agl/` contains the CLI, checks, and report writers.
- `config/`, `fixtures/`, and `policies/` contain the role catalog, synthetic exports, scenarios, and Conditional Access policy JSON.
- `scripts/` contains the PowerShell plan executor and read-only exporters.
- `sentinel/` contains the scheduled analytics query bodies.
- `docs/runbooks/` contains operating procedures. `docs/control-map.md` maps findings to NIST and HIPAA controls.
- `tests/` contains fixture regression tests and PowerShell parsing checks.
- `examples/` contains the reproducible sample output. The CLI writes working reports to gitignored `reports/` by default.
