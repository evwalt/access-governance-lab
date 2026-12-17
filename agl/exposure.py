"""Check Active Directory user posture and effective protected group membership."""

import re
from datetime import timedelta

from .common import Finding, Result, members, read_csv, truth, utc

DOMAIN_USER_SID = re.compile(r"S-1-5-21-(?:[0-9]+-){3}([0-9]+)", re.IGNORECASE)


def run(root, as_of):
    findings = []
    for row in read_csv(root / "fixtures/ad-users.csv"):
        sid = DOMAIN_USER_SID.fullmatch(row.get("SID") or "")
        built_in_protected = sid is not None and sid[1] in {"500", "502"}
        privileged = truth(row["IsProtectedGroupMember"]) or built_in_protected
        last_activity = row["LastLogonDate"] or row["whenCreated"]
        checks = (
            ("password-never-expires", truth(row["PasswordNeverExpires"]), "IA-2"),
            ("kerberoastable-user", row["ObjectClass"] == "user" and bool(row["ServicePrincipalName"]), "AC-6; IA-2"),
            ("unconstrained-delegation", truth(row["TrustedForDelegation"]), "AC-6"),
            ("stale-privileged-account", privileged and last_activity
             and utc(last_activity) <= as_of - timedelta(days=90), "AC-2; AC-6"),
            ("orphaned-admincount", row["adminCount"] == "1" and sid is not None and not privileged, "AC-6"),
            ("password-not-required", truth(row["PasswordNotRequired"]), "IA-2"),
            ("pre-windows-2000-member", "S-1-5-32-554" in members(row["EffectiveGroupSids"]), "AC-6"),
        )
        for rule, flagged, controls in checks:
            if flagged:
                dn = row["DistinguishedName"]
                detail = f"Indicator present for {dn}."
                if rule == "stale-privileged-account":
                    source = "Replicated LastLogonDate" if row["LastLogonDate"] else "Account creation date"
                    detail = f"{source} is at least 90 days old for {dn}."
                findings.append(Finding(rule, row["SamAccountName"],
                                        detail, controls, dn))
    return Result(findings)
