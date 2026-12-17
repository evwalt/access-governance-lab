import csv
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from agl import conditional_access, data_access, exposure, lifecycle, monitoring, privileged, reviews
from agl.common import read_csv, read_jsonl, read_yaml, utc, write_csv

ROOT = Path(__file__).resolve().parents[1]
AS_OF = utc(read_yaml(ROOT / "config/lab.yaml")["as_of"])


def findings_by_rule(result):
    return {(item.rule, item.subject) for item in result.findings}


@pytest.fixture
def fixture_root(tmp_path):
    shutil.copytree(ROOT / "config", tmp_path / "config")
    shutil.copytree(ROOT / "fixtures", tmp_path / "fixtures")
    return tmp_path


def test_lifecycle_reconciles_approved_effective_changes():
    result = lifecycle.run(ROOT, AS_OF)
    assert findings_by_rule(result) == {
        ("retained-prior-role", "alex@dept.example"),
        ("enabled-leaver", "bea@dept.example"),
        ("inactive-90-days", "gio@dept.example"),
        ("orphan", "orphan@dept.example"),
    }
    planned = {row["employee_id"]: row for row in result.artifacts["lifecycle-plan.json"]["actions"]}
    assert set(planned) == {"E001", "E002", "E005", "E008"}
    assert planned["E001"]["changes"]["ad_groups"] == {
        "add": ["Case-Supervisors"], "remove": ["Case-Workers"],
    }
    assert planned["E002"]["enabled"] is False
    assert planned["E002"]["changes"]["licenses"]["remove"] == ["SPE_E3"]
    assert planned["E008"]["changes"]["ad_groups"] == {"add": [], "remove": []}


def test_lifecycle_has_no_changes_after_synthetic_reexport(fixture_root):
    path = fixture_root / "fixtures/accounts.csv"
    rows = read_csv(path)
    columns = list(rows[0])
    by_id = {row["employee_id"]: row for row in rows}
    result = lifecycle.run(fixture_root, AS_OF)
    for change in result.artifacts["lifecycle-plan.json"]["actions"]:
        employee_id = change["employee_id"]
        synced = change["identity_source"] == "synced"
        row = by_id.setdefault(employee_id, dict.fromkeys(columns, ""))
        row.update(employee_id=employee_id, upn=change["upn"], ad_present=str(synced),
                   entra_present="True", ad_enabled=str(synced and change["enabled"]),
                   entra_enabled=str(change["enabled"]), created=row["created"] or AS_OF.isoformat())
        for field, delta in change["changes"].items():
            if field == "licenses":
                field = "direct_licenses"
            values = set(filter(None, row[field].split("|")))
            row[field] = "|".join(sorted((values | set(delta["add"])) - set(delta["remove"])))
    write_csv(path, columns, list(by_id.values()))
    assert lifecycle.run(fixture_root, AS_OF).artifacts["lifecycle-plan.json"]["actions"] == []
    assert "Print-Users" in by_id["E001"]["ad_groups"]


def test_lifecycle_ignores_inherited_skus_and_rejects_ambiguous_inventory(fixture_root):
    path = fixture_root / "fixtures/accounts.csv"
    rows = read_csv(path)
    for row in rows:
        row["inherited_licenses"] = row["direct_licenses"]
        if row["employee_id"] in {"E001", "E002"}:
            row["direct_licenses"] = ""
    write_csv(path, list(rows[0]), rows)
    result = lifecycle.run(fixture_root, AS_OF)
    deltas = {row["employee_id"]: row["changes"]["licenses"]
              for row in result.artifacts["lifecycle-plan.json"]["actions"]}
    assert deltas["E001"] == {"add": ["SPE_E3"], "remove": []}
    assert deltas["E002"] == {"add": [], "remove": []}

    for row in rows:
        row["licenses"] = row.pop("direct_licenses")
    write_csv(path, list(rows[0]), rows)
    with pytest.raises(ValueError, match="direct_licenses"):
        lifecycle.run(fixture_root, AS_OF)


def test_privileged_assignments_and_person_level_conflicts():
    items = findings_by_rule(privileged.run(ROOT, AS_OF))
    assert items == {
        ("permanent-active-admin", "admin-alex@dept.example"),
        ("expired-role-access", "admin-lee@dept.example"),
        ("admin-without-resistant-mfa", "admin-alex@dept.example"),
        ("daily-use-admin", "admin-alex@dept.example"),
        ("sod-conflict", "E001"),
    }


def test_sod_classifies_eligible_active_and_expired_access(fixture_root):
    path = fixture_root / "fixtures/privileged.yaml"
    register = read_yaml(path)
    register["business_roles"].append({"person_id": "E004", "role": "Audit log administrator"})
    rules_path = fixture_root / "config/sod.yaml"
    rules = read_yaml(rules_path) + [["Privileged Role Administrator", "Audit log administrator"]]
    rules_path.write_text(yaml.safe_dump(rules))

    eligible = register["assignments"][1]
    path.write_text(yaml.safe_dump(register))
    assert ("sod-eligibility-conflict", "E004") in findings_by_rule(privileged.run(fixture_root, AS_OF))
    eligible["state"] = "active"
    path.write_text(yaml.safe_dump(register))
    assert ("sod-conflict", "E004") in findings_by_rule(privileged.run(fixture_root, AS_OF))

    eligible["state"] = "eligible"
    eligible["expiry"] = "2026-10-01"
    path.write_text(yaml.safe_dump(register))
    items = [item for item in privileged.run(fixture_root, AS_OF).findings
             if item.subject in {"E004", "admin-dev@dept.example"}]
    assert [(item.rule, item.detail) for item in items] == [
        ("expired-role-access", "Eligibility for Privileged Role Administrator ended 2026-10-01."),
    ]


def test_exposure_indicators_distinguish_current_and_former_admins():
    assert findings_by_rule(exposure.run(ROOT, AS_OF)) == {
        ("password-never-expires", "svc-case"),
        ("kerberoastable-user", "svc-case"),
        ("unconstrained-delegation", "svc-case"),
        ("stale-privileged-account", "old-backup"),
        ("orphaned-admincount", "former-admin"),
        ("password-not-required", "legacy-user"),
        ("pre-windows-2000-member", "legacy-user"),
    }


@pytest.mark.parametrize("rid", [500, 502])
def test_ad_protection_survives_account_renames(fixture_root, rid):
    path = fixture_root / "fixtures/ad-users.csv"
    rows = read_csv(path)
    rows.append(dict(rows[2], SamAccountName="renamed", SID=f"S-1-5-21-100-200-300-{rid}",
                     LastLogonDate="2026-05-01T00:00:00Z"))
    write_csv(path, list(rows[0]), rows)
    items = [item for item in exposure.run(fixture_root, AS_OF).findings if item.subject == "renamed"]
    assert [item.rule for item in items] == ["stale-privileged-account"]
    assert items[0].detail.startswith("Replicated LastLogonDate")


def test_conditional_access_combines_policies_and_exclusions():
    result = conditional_access.run(ROOT, AS_OF)
    decisions = {row["scenario"]: row["decision"]
                 for row in result.artifacts["conditional-access-evaluation.json"]}
    assert decisions == {
        "staff-password": "grant-unsatisfied",
        "staff-mfa": "allow",
        "admin-push": "grant-unsatisfied",
        "admin-fido2": "allow",
        "legacy-block": "block",
        "legacy-group-exclusion": "grant-unsatisfied",
        "mfa-user-exclusion": "allow",
        "case-unmanaged": "grant-unsatisfied",
        "case-compliant": "allow",
        "case-hybrid": "allow",
        "emergency-modern": "allow",
        "emergency-legacy": "block",
    }
    assert findings_by_rule(result) == {
        ("legacy-block-gap", "legacy-group-exclusion"),
        ("mfa-coverage-gap", "mfa-user-exclusion"),
    }


def test_conditional_access_report_only_does_not_enforce_and_unknown_conditions_fail():
    policy = json.loads((ROOT / "policies/03-block-legacy.json").read_text())
    policy["state"] = "enabledForReportingButNotEnforced"
    scenarios = {row["id"]: row for row in read_yaml(ROOT / "fixtures/signin-scenarios.yaml")}
    assert conditional_access.evaluate([policy], scenarios["legacy-block"]) == ("allow", [])
    policy["conditions"]["locations"] = {"includeLocations": ["All"]}
    with pytest.raises(ValueError, match="Unsupported Conditional Access policy"):
        conditional_access.validate(policy)


@pytest.mark.parametrize("selector", ["Office365", "MicrosoftAdminPortals"])
@pytest.mark.parametrize("field", ["includeApplications", "excludeApplications"])
def test_conditional_access_rejects_application_suites(field, selector):
    policy = json.loads((ROOT / "policies/01-mfa.json").read_text())
    policy["conditions"]["applications"][field] = [selector]
    with pytest.raises(ValueError, match=f"Unsupported application selector.*{selector}"):
        conditional_access.validate(policy)


def test_conditional_access_rejects_mfa_with_authentication_strength():
    policy = json.loads((ROOT / "policies/02-admin-strength.json").read_text())
    policy["grantControls"]["builtInControls"] = ["mfa"]
    with pytest.raises(ValueError, match="Unsupported Conditional Access policy"):
        conditional_access.validate(policy)


def test_conditional_access_applies_resource_id_exclusions_case_insensitively():
    policy = json.loads((ROOT / "policies/01-mfa.json").read_text())
    scenario = read_yaml(ROOT / "fixtures/signin-scenarios.yaml")[0]
    app_id = "abcdef00-0000-4000-8000-000000000001"
    policy["conditions"]["applications"]["excludeApplications"] = [app_id.upper()]
    conditional_access.validate(policy)
    assert conditional_access.evaluate([policy], dict(scenario, app_id=app_id)) == ("allow", [])


def test_monitoring_keeps_only_suspicious_evidence():
    result = monitoring.run(ROOT, AS_OF)
    assert findings_by_rule(result) == {
        ("password-spray", "198.51.100.20"),
        ("mfa-fatigue", "alex@dept.example"),
        ("impossible-travel", "eli@dept.example"),
        ("disabled-account-signin", "bea@dept.example"),
        ("disabled-account-signin", "state-only@dept.example"),
        ("unapproved-role-add", "admin-alex@dept.example"),
    }
    ids = {row["Id"] for case in result.artifacts["cases.json"] for row in case["evidence_rows"]}
    assert {"AUD-02", "SIGN-D1", "SIGN-D5", "SIGN-M3", "SIGN-V2"} <= ids
    assert not ({"AUD-01", "AUD-03", "SIGN-D2", "SIGN-D3", "SIGN-D4", "SIGN-D6",
                 "SIGN-M4", "SIGN-M5", "SIGN-M6", "SIGN-V3", "SIGN-T0"} & ids)
    assert all(set(payload) == {"short_description", "description", "assignment_group",
                                "urgency", "impact", "cmdb_ci"}
               for payload in result.artifacts["servicenow-incidents.json"])


def test_monitoring_uses_occurrence_times_for_delayed_rows():
    result = monitoring.run(ROOT, AS_OF)
    evidence = {item.rule: item.evidence for item in result.findings}
    assert "SIGN-S5" in evidence["password-spray"]
    assert evidence["impossible-travel"] == "SIGN-V1, SIGN-V2"
    assert evidence["unapproved-role-add"] == "AUD-02"
    assert all(item.evidence != "SIGN-D2" for item in result.findings)


def test_mfa_sequence_waits_for_a_new_successful_push(fixture_root):
    path = fixture_root / "fixtures/SigninLogs.jsonl"
    rows = read_jsonl(path)
    success = next(row for row in rows if row["Id"] == "SIGN-M3")
    claim = {"authenticationMethod": "Previously satisfied", "succeeded": True,
             "authenticationStepResultDetail": "MFA requirement satisfied by claim in the token"}
    rows.extend([
        dict(success, Id="SIGN-SINGLE", CreatedDateTime="2026-10-15T09:03:00Z",
             AuthenticationRequirement="singleFactorAuthentication", AuthenticationDetails=[]),
        dict(success, Id="SIGN-CLAIM", CreatedDateTime="2026-10-15T09:04:00Z",
             AuthenticationDetails=[claim]),
    ])
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))
    cases = monitoring.run(fixture_root, AS_OF).artifacts["cases.json"]
    fatigue = [case for case in cases if case["what"] == "mfa-fatigue"]
    assert [[row["Id"] for row in case["evidence_rows"]] for case in fatigue] == [
        ["SIGN-M0", "SIGN-M1", "SIGN-M2", "SIGN-M3"],
    ]

    success["AuthenticationDetails"] = []
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))
    assert all(item.rule != "mfa-fatigue" for item in monitoring.run(fixture_root, AS_OF).findings)


def test_data_access_distinguishes_denials_and_non_sensitive_folders():
    result = data_access.run(ROOT, AS_OF)
    assert len(result.findings) == len(findings_by_rule(result))
    assert findings_by_rule(result) == {
        ("broad-sensitive-acl", r"\\files.dept.example\records\Health"),
        ("outside-owning-group", "guest@dept.example"),
        ("labeled-permission-change", "alex@dept.example"),
        ("unusual-bulk-read", "alex@dept.example"),
    }
    bulk = next(item for item in result.findings if item.rule == "unusual-bulk-read")
    assert "67 sensitive files" in bulk.detail


def test_data_access_ignores_inherit_only_and_matches_owner_groups_case_insensitively(fixture_root):
    path = fixture_root / "fixtures/share-acl.csv"
    rows = read_csv(path)
    rows[0]["propagation_flags"] = "NoPropagateInherit, InheritOnly"
    write_csv(path, list(rows[0]), rows)
    path = fixture_root / "fixtures/file-identities.yaml"
    path.write_text(path.read_text().replace("Case-Workers", "CASE-WORKERS"))
    findings = findings_by_rule(data_access.run(fixture_root, AS_OF))
    assert not any(rule == "broad-sensitive-acl" for rule, _ in findings)
    assert {subject for rule, subject in findings if rule == "outside-owning-group"} == {"guest@dept.example"}


def test_review_requires_later_complete_export_to_close_revocation():
    full = reviews.run(ROOT, AS_OF)
    assert findings_by_rule(full) == {
        ("revocation-open", "alex@dept.example / Case management / Case worker"),
        ("overdue-review", "bea@dept.example / Case management / Case worker"),
    }
    rows = full.artifacts["evidence/revocations.csv"][1]
    assert {row["upn"]: row["status"] for row in rows} == {
        "alex@dept.example": "still-assigned", "cam@dept.example": "verified-closed",
    }
    earlier = reviews.run(ROOT, utc("2026-10-05T18:00:00Z"))
    assert {row["status"] for row in earlier.artifacts["evidence/revocations.csv"][1]} == {"awaiting-export"}
    assert all(item.rule != "overdue-review" for item in earlier.findings)


def test_review_uses_stable_ids_and_requires_identified_export_rows(fixture_root):
    path = fixture_root / "fixtures/review-next.yaml"
    following = read_yaml(path)
    renamed = following["assignments"][0]
    renamed.update(upn="alex-renamed@dept.example", entitlement="Case handler")
    path.write_text(yaml.safe_dump(following))
    rows = reviews.run(fixture_root, AS_OF).artifacts["evidence/revocations.csv"][1]
    assert rows[0]["principal_id"] == "case-user-001"
    assert rows[0]["status"] == "still-assigned"

    renamed.pop("principal_id")
    path.write_text(yaml.safe_dump(following))
    rows = reviews.run(fixture_root, AS_OF).artifacts["evidence/revocations.csv"][1]
    assert rows[0]["status"] == "awaiting-export"
    assert rows[1]["status"] == "verified-closed"


def test_cli_writes_evidence_with_control_ids(tmp_path):
    subprocess.run([sys.executable, "-m", "agl", "all", "--output", str(tmp_path)],
                   cwd=ROOT, check=True, capture_output=True, text=True)
    with (tmp_path / "evidence/findings.csv").open() as handle:
        rows = list(csv.DictReader(handle))
    assert {row["module"] for row in rows} == {
        "lifecycle", "privileged", "exposure", "conditional_access", "monitoring", "data_access", "reviews",
    }
    control_map = (tmp_path / "evidence/control-map.md").read_text()
    assert all(f"| {control} |" in control_map
               for row in rows for control in row["controls"].split("; "))


def test_timestamps_require_offsets():
    assert utc("2026-10-15T11:00:00-07:00") == utc("2026-10-15T18:00:00Z")
    with pytest.raises(ValueError, match="explicit UTC offset"):
        utc("2026-10-15T18:00:00")


def test_powershell_scripts_parse_without_execution():
    paths = sorted(ROOT.rglob("scripts/*.ps1"))
    assert paths, "No PowerShell scripts found"
    for path in paths:
        quoted = str(path).replace("'", "''")
        syntax_check = f"""
        $tokens = $errors = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile(
            '{quoted}', [ref]$tokens, [ref]$errors
        )
        if ($errors) {{ $errors | Out-String | Write-Error; exit 1 }}
        """
        result = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-Command", syntax_check],
                                capture_output=True, text=True, timeout=20)
        assert result.returncode == 0, f"{path.name}: {result.stderr}"
