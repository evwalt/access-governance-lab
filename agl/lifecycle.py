"""Reconcile approved HR role changes with identity inventory."""

from datetime import timedelta

from .common import Finding, Result, day, members, read_csv, read_yaml, truth, utc


GROUP_FIELDS = ("entra_groups", "ad_groups", "app_roles")
CONTROLS = "AC-2; AC-6; 164.308(a)(4)"


def run(root, as_of):
    roles = read_yaml(root / "config/roles.yaml")
    accounts = {row["employee_id"]: row for row in read_csv(root / "fixtures/accounts.csv")}
    if any(row.get("direct_licenses") is None for row in accounts.values()):
        raise ValueError("Account inventory must include a direct_licenses column.")
    events = read_csv(root / "fixtures/hr.csv")
    recorded = {event["employee_id"] for event in events}
    effective = [event for event in events if day(event["effective"]) <= as_of.date()
                 and truth(event["approved"]) and event["ticket"]]
    latest = {}
    for event in sorted(effective, key=lambda row: day(row["effective"])):
        latest[event["employee_id"]] = event

    findings = []
    actions = []
    managed = {key: {item for role in roles.values() for item in role[key]}
               for key in GROUP_FIELDS}
    managed_licenses = {role["license"] for role in roles.values()}

    for employee_id, event in sorted(latest.items()):
        account = accounts.get(employee_id)
        departed = event["event"] == "leaver"
        if departed and account is None:
            continue
        role = {} if departed else roles[event["job_code"]]
        desired_enabled = not departed
        changes = {}
        for key in GROUP_FIELDS:
            present = members(account[key]) if account else set()
            desired = set(role.get(key, []))
            changes[key] = {
                "add": sorted(desired - present),
                "remove": sorted((present & managed[key]) - desired),
            }
        licenses = members(account["direct_licenses"]) if account else set()
        desired_licenses = {role["license"]} if role else set()
        changes["licenses"] = {
            "add": sorted(desired_licenses - licenses),
            "remove": sorted((licenses & managed_licenses) - desired_licenses),
        }
        if account:
            ad_present = truth(account["ad_present"])
            entra_present = truth(account["entra_present"])
            enabled = truth(account["ad_enabled"]) or truth(account["entra_enabled"])
            enable_drift = ((ad_present and truth(account["ad_enabled"]) != desired_enabled)
                            or (entra_present and truth(account["entra_enabled"]) != desired_enabled))
        else:
            ad_present = entra_present = enabled = enable_drift = False
        if not departed and (not entra_present
                             or (event["identity_source"] == "synced" and not ad_present)):
            enable_drift = True
        if enable_drift or any(delta["add"] or delta["remove"] for delta in changes.values()):
            actions.append({
                "employee_id": employee_id, "upn": event["upn"], "event": event["event"],
                "effective": event["effective"], "ticket": event["ticket"],
                "identity_source": event["identity_source"],
                "sam_account_name": event["sam_account_name"],
                "display_name": event["display_name"], "enabled": desired_enabled,
                "changes": changes,
            })
        evidence = f'HR {event["ticket"]}, employee {employee_id}'
        if departed and enabled:
            findings.append(Finding("enabled-leaver", event["upn"],
                                    "An effective leaver is still enabled.", CONTROLS, evidence))
        if event["event"] == "mover":
            prior = roles[event["prior_job_code"]]
            retained = [f"{key}: {item}" for key in ("entra_groups", "ad_groups")
                        for item in changes[key]["remove"] if item in prior[key]]
            if retained:
                findings.append(Finding("retained-prior-role", event["upn"],
                                        ", ".join(retained), CONTROLS, evidence))

    for employee_id, account in sorted(accounts.items()):
        if employee_id not in recorded:
            findings.append(Finding("orphan", account["upn"], "No HR record.", CONTROLS,
                                    f"Accounts employee {employee_id}"))
        if ((truth(account["ad_enabled"]) or truth(account["entra_enabled"]))
                and account["last_signin"]
                and utc(account["last_signin"]) <= as_of - timedelta(days=90)):
            findings.append(Finding("inactive-90-days", account["upn"],
                                    "Last successful sign-in was at least 90 days ago.",
                                    CONTROLS, account["last_signin"]))
        if ((truth(account["ad_enabled"]) or truth(account["entra_enabled"]))
                and not account["last_signin"] and utc(account["created"])
                <= as_of - timedelta(days=90)):
            findings.append(Finding("inactive-90-days", account["upn"],
                                    "No sign-in observed since account creation.",
                                    CONTROLS, account["created"]))
    return Result(findings, {"lifecycle-plan.json": {"as_of": as_of.isoformat(),
                                                       "actions": actions}})
