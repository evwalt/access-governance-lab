# Identity and access governance lab

This lab reconciles access for a fictional state health and human services department across Active Directory, Microsoft Entra ID, Microsoft 365, a SAML case management app, and an NTFS share for consumer health records. It turns identity and activity exports into change plans based on approved HR events, investigation cases with severity labels, and evidence an access reviewer can trace to the source.

## Overview

The Department synchronizes on-premises Active Directory users to Entra ID, provides Microsoft 365 to staff, and uses a SAML enterprise application for case management. Its file share holds HIPAA-sensitive records under group-based access. All identities, logs, records, and configuration exports in the lab are synthetic. The Python CLI runs offline and produces reports without a tenant, API credentials, or cloud costs.

| Check | Evidence produced |
| --- | --- |
| Lifecycle | Planned changes from approved joiner, mover, and leaver events, plus drift against AD, Entra, and application inventory |
| Privileged access | Standing grants, expired assignments and eligibility, authentication method gaps, and active and potential separation-of-duties conflicts |
| AD exposure | User-account indicators such as SPNs, unconstrained delegation, stale admin activity, and residual AdminSDHolder markings |
| Conditional Access | Policy decisions and scenario-level enforcement gaps |
| Monitoring | Evidence-backed cases and ServiceNow incident payloads from Entra sign-in and audit telemetry |
| File access | Broad grants, activity outside the data owner group, label-scope permission changes, and anomalous reads |
| Access reviews | Quarterly roster, decisions, revocation tracking by stable assignment keys, overdue items, and a control evidence pack |

## Architecture

```text
HR + approved role catalog ──┐
AD, Entra, SaaS exports ─────┼─> Python checks ─> Markdown and CSV findings
Sign-in, audit, file logs ────┤              ├─> Lifecycle plan and incident JSON
Policies and review records ─┘              └─> Access review evidence
```

Python performs analysis on synthetic exports. PowerShell scripts are written and syntax-checked locally. The two exporters define the AD and NTFS fixture formats, and the lifecycle script previews a plan by default. The directory write path is separate from the CLI. The Sentinel KQL files are scheduled query drafts. The disabled-account query reads an `AccountStateHistory` watchlist populated from the HR and directory timelines that Python reads from CSV. The role-add query reads approval records from an `ApprovedRoleChanges` watchlist. The ServiceNow artifact contains unsent incident payloads in detection order, with display names in reference fields for resolution in the destination instance.

## Design decisions

- **Lifecycle authority.** Approved HR events take effect at midnight UTC on their effective date. The latest effective event sets the managed role. The plan preserves groups and direct licenses outside the role catalog. The account export's `direct_licenses` column contains SKU names for direct assignments, derived from Graph license assignment states with no assigning group. AD owns synced account creation and enabled state, while Graph handles cloud users, cloud-managed Entra groups, and direct licenses. PowerShell prints an app-owner task with SaaS role deltas. A refreshed entitlement export is a separate input. The convergence test applies the plan deltas to a synthetic inventory and confirms that replanning produces no actions. [Graph license assignment state](https://learn.microsoft.com/en-us/graph/api/resources/licenseassignmentstate)
- **PowerShell execution.** Preview works from the JSON alone. The apply path requires explicit `-Apply`, preauthenticated Graph for the selected tenant, and an explicit AD server for synced users. The operator reviews ticket scope, target AD path, and account match before changing anything. Provide initial passwords as SecureStrings held outside the plan. The script checks live memberships before changing them and surfaces outstanding synchronization and app-owner work.
- **Privilege.** The register distinguishes permanent active grants, time-bound active grants, and PIM eligibility. The SoD matrix joins current entitlements by person across separate daily-use and privileged accounts. It reports active conflicts and potential conflicts that depend on eligibility. Expiry findings identify the end of an assignment or eligibility period. Authentication posture reflects registration in the export. The AD scan treats an SPN on a user object as an exposure indicator and evaluates `adminCount=1` alongside current nested protected-group membership and the SIDs of built-in protected users. The 90-day activity indicator uses the approximate replicated `LastLogonDate` or the creation date when the export has no logon timestamp. [Protected AD accounts and groups](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory) · [AD logon timestamp](https://learn.microsoft.com/en-us/windows/win32/adschema/a-lastlogontimestamp)
- **Conditional Access.** The evaluator models enabled policy scope for individual users, groups, active tenant-wide built-in Entra directory role template IDs, resource app IDs, and client app types. Application inclusions accept individual app IDs or `All`, and exclusions accept individual app IDs. Exclusions override inclusions within a policy. The evaluator supports block, MFA, the built-in phishing-resistant strength, compliant devices, hybrid-joined devices, and AND or OR grant logic. A matching block wins, and the remaining applicable policies must all pass. Disabled and report-only policies have no enforcement effect. Scenario coverage uses supplied group, role, device, and authentication state. Validation rejects unsupported selectors, conditions, and grants, including a policy that combines MFA with an authentication strength. [Graph application selectors](https://learn.microsoft.com/en-us/graph/api/resources/conditionalaccessapplications) · [Entra authentication strengths](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths)
- **Exclusions.** The lab configures two emergency identities with exclusions from the MFA, administrator authentication strength, and device policies, and retains the legacy protocol block. The fixtures exercise a password-only browser exclusion for one identity and a legacy-client block for the other. The baseline exports also contain two seeded drift cases, an undocumented user exclusion from MFA and a group exclusion from the legacy block. [Break-glass runbook](docs/runbooks/break-glass.md)
- **Detection and review.** Monitoring uses the recorded sign-in time and audit activity time. It checks successful sign-ins against HR and directory history. The role detector checks successful `Add member to role` events with direct user targets and matches approvals by actor, target UPN, role display name, correlation ID, and UTC window. A spray means five distinct users with invalid-credential failures from one IP in a fixed 10-minute UTC window. The MFA fatigue signal requires at least three explicit denials followed within 15 minutes by a successful sign-in with a recorded successful mobile-app notification step. Impossible travel means consecutive geolocated successes from different IPs, at least 500 km apart within four hours and above 900 km/h. Treat these as investigation signals. A removal decision closes when a later export marked complete for the app supplies stable principal and entitlement IDs and omits the original ID pair. [Sign-in log schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs) · [Audit log schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs)
- **File access.** The check inspects broad read-capable allow entries that apply to the folder and resolves the nearest labeled ancestor for each event. It uses propagation flags to distinguish inherit-only entries and compares owner-group names case-insensitively. An ACL finding identifies a potentially broad grant. Effective Windows access also depends on deny entries, the access token, and share permissions. Bulk reads compare a UTC day's recorded file reads with a supplied per-user daily baseline and require at least 50 reads and three times the baseline.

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

Run a single module with a command such as `python -m agl monitoring`. The default evaluation time is defined in `config/lab.yaml`. Use `--as-of 2026-10-15T18:00:00Z` to filter dated HR changes, monitoring events, file activity, review decisions, and follow-up review exports, and to set the date for age, expiry, and overdue checks. Each run uses the bundled inventories, starting review roster, and policies as its snapshot inputs. Use `--output <directory>` to direct artifacts elsewhere. Preview the lifecycle plan with `pwsh -NoProfile -File scripts/Invoke-LifecyclePlan.ps1 -PlanPath reports/lifecycle-plan.json`.

### Test

```sh
python -m pytest
```

Tests exercise positive and negative fixture cases, confirm that a matching role approval suppresses the case, verify synthetic plan convergence and revocation closure by stable IDs, and call the PowerShell parser on every script.

## Results

The [example run](examples/summary.md) uses the snapshot taken October 15, 2026, at 1800 UTC.

| Check | Findings | What the run found |
| --- | ---: | --- |
| Lifecycle | 4 | One enabled leaver, one mover retaining prior-role groups, one orphan, and one inactive account. The plan also includes approved joiners. |
| Privileged access | 5 | One permanent active admin grant, one expired role assignment, one admin without a phishing-resistant registration, one daily-use admin, and one active SoD conflict. |
| AD exposure | 7 | A user account with an SPN, a nonexpiring password, and unconstrained delegation, plus one privileged account with an old replicated logon timestamp, one residual `adminCount` flag, one PasswordNotRequired account, and one legacy compatibility group member. |
| Conditional Access | 2 | A user exclusion that permits password-only sign-in and a group exclusion that bypasses the explicit legacy block. |
| Monitoring | 6 | One spray, one MFA fatigue sequence, one travel anomaly, two successful sign-ins after disablement or departure, and one direct user role addition without a matching approval. |
| File access | 4 | One inherited broad grant, one read by an identity outside the owning group, one permission change on a labeled folder, and one bulk-read outlier. |
| Access reviews | 2 | One overdue owner decision and one removal still assigned. The next complete export omits the stable ID pair for a separate removal and closes that review item. |

## Roadmap

- Collect read-only inventory and policy snapshots through Graph in a test tenant, including PIM eligibility, authentication methods, and effective group membership.
- Pilot the Conditional Access policy set in report-only mode and validate emergency access, role coverage, and SAML sign-in behavior.
- Deploy the analytics in a test Sentinel workspace, add watchlist feeds and ingestion-delay handling, and verify scheduled results against replayed fixtures.
- Add a ticket workflow for operator-approved incidents and app owner revocation tasks, with evidence attached after verification.

## Repository structure

- `agl/` contains the CLI, checks, and report writers.
- `config/`, `fixtures/`, and `policies/` contain the role catalog, synthetic exports, scenarios, and Conditional Access policy JSON.
- `scripts/` contains the PowerShell plan executor and read-only exporters.
- `sentinel/` contains the scheduled analytics query drafts.
- `docs/runbooks/` contains operating procedures. `docs/control-map.md` maps findings to NIST and HIPAA controls.
- `tests/` contains fixture regression tests and PowerShell parsing checks.
- `examples/` contains the reproducible sample output. The CLI writes working reports to gitignored `reports/` by default.
