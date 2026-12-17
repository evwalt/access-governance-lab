"""Check Active Directory user posture and effective protected group membership."""

from datetime import timedelta

from .common import Finding, Result, members, read_csv, truth, utc


def run(root, as_of):
    findings = []
    for row in read_csv(root / "fixtures/ad-users.csv"):
        privileged = truth(row["IsProtectedGroupMember"])
        last_activity = row["LastLogonDate"] or row["whenCreated"]
        checks = (
            ("password-never-expires", truth(row["PasswordNeverExpires"]), "IA-2"),
            ("kerberoastable-user", row["ObjectClass"] == "user" and bool(row["ServicePrincipalName"]), "AC-6; IA-2"),
            ("unconstrained-delegation", truth(row["TrustedForDelegation"]), "AC-6"),
            ("stale-privileged-account", privileged and last_activity
             and utc(last_activity) <= as_of - timedelta(days=90), "AC-2; AC-6"),
            ("orphaned-admincount", row["adminCount"] == "1" and not privileged, "AC-6"),
            ("password-not-required", truth(row["PasswordNotRequired"]), "IA-2"),
            ("pre-windows-2000-member", "S-1-5-32-554" in members(row["EffectiveGroupSids"]), "AC-6"),
        )
        for rule, flagged, controls in checks:
            if flagged:
                findings.append(Finding(rule, row["SamAccountName"],
                                        f'Indicator present for {row["DistinguishedName"]}.', controls,
                                        row["DistinguishedName"]))
    return Result(findings)
