"""Evaluate a privileged access register and separation of duties."""

from collections import defaultdict

from .common import Finding, Result, day, read_yaml

RESISTANT = {"fido2", "windowsHelloForBusiness", "certificateBasedMfa"}


def run(root, as_of):
    register = read_yaml(root / "fixtures/privileged.yaml")
    methods = read_yaml(root / "fixtures/auth-methods.yaml")
    conflicts = read_yaml(root / "config/sod.yaml")
    findings = []
    by_person = defaultdict(set)
    for entry in register["assignments"]:
        upn = entry["upn"]
        role = entry["role"]
        state = entry["state"]
        expiry = entry["expiry"]
        evidence = f'{entry["system"]} / {entry["owner"]} / {role}'
        by_person[entry["person_id"]].add(role)
        if state == "active" and expiry is None:
            findings.append(Finding("permanent-active-admin", upn, role, "AC-2; AC-6", evidence))
        if expiry is not None and day(expiry) < as_of.date():
            findings.append(Finding("expired-justification", upn, f"{role} expired {expiry}.",
                                    "AC-2; AC-6", evidence))
    for entry in register["business_roles"]:
        by_person[entry["person_id"]].add(entry["role"])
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
    for person, roles in sorted(by_person.items()):
        for left, right in conflicts:
            if {left, right} <= roles:
                findings.append(Finding("sod-conflict", person, f"{left} + {right}", "AC-5",
                                        f"Privileged register and business roles: {person}"))
    return Result(findings)
