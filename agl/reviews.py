"""Produce quarterly review rosters and verify revocations on later exports."""

from .common import Finding, Result, day, read_csv, read_yaml

CONTROLS = "AC-2; AC-6; 164.308(a)(4)"


def key(row):
    return row["app"], row["upn"].casefold(), row["entitlement"]


def assignment_key(row):
    return row["app"], row.get("principal_id"), row.get("entitlement_id")


def run(root, as_of):
    campaign = read_yaml(root / "fixtures/review-campaign.yaml")
    exports = [read_yaml(root / f"fixtures/{name}.yaml") for name in ("review-start", "review-next")]
    initial, following = exports
    records = sorted(read_csv(root / "fixtures/review-decisions.csv"), key=lambda row: day(row["date"]))
    recorded = [row for row in records if day(row["date"]) <= as_of.date()]
    decisions = {key(row): row for row in recorded}
    still_assigned = {assignment_key(row) for row in following["assignments"]}
    unidentified_apps = {app for app, principal_id, entitlement_id in still_assigned
                         if not (principal_id and entitlement_id)}
    due = day(campaign["due"])
    findings = []
    roster = []
    tracking = []
    for assignment in initial["assignments"]:
        app, upn, entitlement = key(assignment)
        subject = f"{upn} / {app} / {entitlement}"
        owner = campaign["owners"][app]
        stable_key = assignment_key(assignment)
        cohort = {"campaign": campaign["id"], "app": app, "owner": owner,
                  "upn": upn, "entitlement": entitlement, "due": str(due),
                  "principal_id": stable_key[1], "entitlement_id": stable_key[2]}
        decision = decisions.get(key(assignment))
        if decision and (decision["reviewer"] != owner
                         or day(decision["date"]) < day(initial["export_date"])
                         or decision["decision"] not in {"keep", "remove"}):
            findings.append(Finding("invalid-review-decision", subject,
                                    "Reviewer, decision, or decision date is invalid for the campaign.",
                                    CONTROLS, decision["date"]))
            decision = None
        roster.append(cohort | {"decision": decision["decision"] if decision else ""})
        if decision is None and as_of.date() > due:
            findings.append(Finding("overdue-review", subject, f"Owner response due {due}.",
                                    CONTROLS, owner))
        if decision and decision["decision"] == "remove":
            export_date = day(following["export_date"])
            can_verify = (day(decision["date"]) < export_date <= as_of.date()
                          and app in following["complete_apps"] and app not in unidentified_apps
                          and all(stable_key))
            if can_verify and stable_key not in still_assigned:
                status = "verified-closed"
            else:
                status = "still-assigned" if can_verify else "awaiting-export"
                findings.append(Finding("revocation-open", subject, status, CONTROLS,
                                        following["export_date"] if can_verify else decision["date"]))
            tracking.append(cohort | {"reviewer": decision["reviewer"], "decision_date": decision["date"],
                                      "comment": decision["comment"], "status": status,
                                      "verified_against": following["export_date"] if can_verify else ""})
    return Result(findings, {
        "evidence/review-roster.csv": (["campaign", "app", "owner", "upn", "entitlement", "due",
                                        "decision", "principal_id", "entitlement_id"], roster),
        "evidence/revocations.csv": (["campaign", "app", "owner", "upn", "entitlement", "due",
                                     "reviewer", "decision_date", "comment", "status",
                                     "verified_against", "principal_id", "entitlement_id"], tracking),
        "evidence/review-decisions.csv": (["app", "upn", "entitlement", "decision", "reviewer",
                                           "date", "comment"], recorded),
    })
