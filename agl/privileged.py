"""Evaluate a privileged access register and separation of duties."""

from collections import defaultdict

from .common import Finding, Result, day, read_yaml

RESISTANT = {"fido2", "windowsHelloForBusiness", "certificateBasedMfa"}


def run(root, as_of):
    register = read_yaml(root / "fixtures/privileged.yaml")
    methods = read_yaml(root / "fixtures/auth-methods.yaml")
    conflicts = read_yaml(root / "config/sod.yaml")
    findings = []
    active = defaultdict(set)
    eligible = defaultdict(set)
    for entry in register["assignments"]:
        upn = entry["upn"]
        role = entry["role"]
        state = entry["state"]
        expiry = entry["expiry"]
        evidence = f'{entry["system"]} / {entry["owner"]} / {role}'
        if state == "active" and expiry is None:
            findings.append(Finding("permanent-active-admin", upn, role, "AC-2; AC-6", evidence))
        if expiry is not None and day(expiry) < as_of.date():
            kind = "Eligibility" if state == "eligible" else "Assignment"
            findings.append(Finding("expired-role-access", upn, f"{kind} for {role} ended {expiry}.",
                                    "AC-2; AC-6", evidence))
        elif state == "active":
            active[entry["person_id"]].add(role)
        elif state == "eligible":
            eligible[entry["person_id"]].add(role)
    for entry in register["business_roles"]:
        active[entry["person_id"]].add(entry["role"])
    for account in register["accounts"]:
        upn = account["upn"]
        if not (set(methods.get(upn, [])) & RESISTANT):
            findings.append(Finding("admin-without-resistant-mfa", upn,
                                    "No phishing-resistant method is registered.", "IA-2",
                                    f"Authentication methods: {upn}"))
        if account["mail_enabled"] and account["daily_use"]:
            findings.append(Finding("daily-use-admin", upn,
                                    "Privileged account also serves as a daily-use mailbox.", "AC-6",
                                    f"Privileged account register: {upn}"))
    for person in sorted(active.keys() | eligible.keys()):
        for left, right in conflicts:
            pair = {left, right}
            if pair <= (active[person] | eligible[person]):
                rule = "sod-conflict" if pair <= active[person] else "sod-eligibility-conflict"
                findings.append(Finding(rule, person, f"{left} + {right}", "AC-5",
                                        f"Privileged register and business roles: {person}"))
    return Result(findings)
