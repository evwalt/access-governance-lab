"""Evaluate the supported subset of Microsoft Graph Conditional Access policies."""

import json
from uuid import UUID

from .common import Finding, Result, read_yaml

RESISTANT_STRENGTH = "00000000-0000-0000-0000-000000000004"
SUPPORTED_CONDITIONS = {"users", "applications", "clientAppTypes"}
SUPPORTED_USERS = {f"{prefix}{suffix}" for prefix in ("include", "exclude")
                   for suffix in ("Users", "Groups", "Roles")}
SUPPORTED_APPS = {"includeApplications", "excludeApplications"}
BUILT_IN = {"block", "mfa", "compliantDevice", "domainJoinedDevice"}


def is_app_id(value):
    try:
        return str(UUID(value)) == value.lower()
    except ValueError:
        return False


def validate(policy):
    conditions = policy["conditions"]
    apps = conditions["applications"]
    grants = policy["grantControls"]
    controls = grants.get("builtInControls", [])
    strength = grants.get("authenticationStrength")
    for field in sorted(SUPPORTED_APPS):
        for selector in apps.get(field, []):
            if field == "includeApplications" and selector == "All":
                continue
            if not is_app_id(selector):
                raise ValueError(f'Unsupported application selector {selector!r} in {policy["displayName"]}')
    if (set(conditions) - SUPPORTED_CONDITIONS
            or set(conditions["users"]) - SUPPORTED_USERS
            or set(apps) - SUPPORTED_APPS
            or set(grants) - {"operator", "builtInControls", "authenticationStrength"}
            or set(controls) - BUILT_IN
            or not (controls or strength)
            or grants["operator"] not in {"AND", "OR"}
            or (strength and (strength["id"] != RESISTANT_STRENGTH or "mfa" in controls))
            or policy.get("sessionControls")
            or policy["state"] not in {"enabled", "disabled", "enabledForReportingButNotEnforced"}):
        raise ValueError(f'Unsupported Conditional Access policy: {policy["displayName"]}')


def applies(policy, scenario):
    conditions = policy["conditions"]
    users = conditions["users"]

    def scope(prefix):
        selected = users.get(f"{prefix}Users", [])
        return ("All" in selected or scenario["user_id"] in selected
                or bool(set(scenario["groups"]) & set(users.get(f"{prefix}Groups", [])))
                or bool(set(scenario["roles"]) & set(users.get(f"{prefix}Roles", []))))

    apps = conditions["applications"]
    included = {value.lower() for value in apps["includeApplications"]}
    excluded = {value.lower() for value in apps.get("excludeApplications", [])}
    app_id = scenario["app_id"].lower()
    clients = conditions["clientAppTypes"]
    return (scope("include") and not scope("exclude")
            and ("all" in included or app_id in included)
            and app_id not in excluded
            and ("all" in clients or scenario["client"] in clients))


def check_grants(grants, scenario):
    controls = {
        "block": False,
        "mfa": scenario["auth"] in {"mfa", "phishing-resistant"},
        "compliantDevice": scenario["compliant"],
        "domainJoinedDevice": scenario["hybrid_joined"],
    }
    required = grants.get("builtInControls", [])
    if "block" in required:
        return False
    outcomes = [controls[control] for control in required]
    if grants.get("authenticationStrength"):
        outcomes.append(scenario["auth"] == "phishing-resistant")
    return all(outcomes) if grants["operator"] == "AND" else any(outcomes)


def evaluate(policies, scenario):
    matched = [p for p in policies if p["state"] == "enabled" and applies(p, scenario)]
    if any("block" in p["grantControls"].get("builtInControls", []) for p in matched):
        decision = "block"
    elif all(check_grants(p["grantControls"], scenario) for p in matched):
        decision = "allow"
    else:
        decision = "grant-unsatisfied"
    return decision, [p["displayName"] for p in matched]


def run(root, as_of):
    policies = [json.loads(path.read_text()) for path in sorted((root / "policies").glob("*.json"))]
    if not policies:
        raise ValueError("No Conditional Access policies found")
    for policy in policies:
        validate(policy)
    exclusions = set(read_yaml(root / "config/conditional-access.yaml")["break_glass"])
    findings = []
    evaluations = []
    for scenario in read_yaml(root / "fixtures/signin-scenarios.yaml"):
        decision, names = evaluate(policies, scenario)
        evaluations.append({"scenario": scenario["id"], "decision": decision, "policies": names})
        password_probe = dict(scenario, auth="password")
        mfa_probe = dict(scenario, auth="mfa")
        rules = []
        if scenario["user_id"] not in exclusions and scenario["client"] not in {"exchangeActiveSync", "other"}:
            if evaluate(policies, password_probe)[0] == "allow":
                rules.append(("mfa-coverage-gap", "Password-only sign-in is allowed."))
            if scenario["roles"] and evaluate(policies, mfa_probe)[0] == "allow":
                rules.append(("admin-strength-gap", "Non-phishing-resistant MFA is allowed for an admin."))
        if scenario["client"] in {"exchangeActiveSync", "other"} and decision != "block":
            rules.append(("legacy-block-gap", "No applicable block policy covers this legacy client."))
        for rule, detail in rules:
            findings.append(Finding(rule, scenario["id"], detail, "IA-2; 164.312(a)(1)",
                                    ", ".join(names)))
    return Result(findings, {"conditional-access-evaluation.json": evaluations})
