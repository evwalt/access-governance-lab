"""Correlate synthetic Entra logs into analyst cases and incident payloads."""

import json
import math
from collections import defaultdict
from datetime import timedelta

from .common import Finding, Result, read_csv, read_jsonl, truth, utc

METADATA = {
    "password-spray": ("high", "Identity operations", "Review source activity and affected accounts."),
    "mfa-fatigue": ("high", "Identity operations", "Confirm the prompts with the user and revoke suspicious sessions."),
    "impossible-travel": ("medium", "Security operations", "Check VPN egress, travel, and sign-in context."),
    "disabled-account-signin": ("high", "Identity operations", "Verify account disablement, session revocation, and sync."),
    "unapproved-role-add": ("high", "Identity governance", "Validate the assignment with the owner and remove if unauthorized."),
}
CONTROLS = "AU-6; 164.312(b)"
MFA_WINDOW = timedelta(minutes=15)


def distance(left, right):
    lat1, lon1 = (math.radians(left[key]) for key in ("latitude", "longitude"))
    lat2, lon2 = (math.radians(right[key]) for key in ("latitude", "longitude"))
    arc = (math.sin((lat2 - lat1) / 2) ** 2
           + math.cos(lat1) * math.cos(lat2) * math.sin((lon2 - lon1) / 2) ** 2)
    return 6371 * 2 * math.asin(math.sqrt(min(arc, 1)))


def is_denial(row):
    return (row["ResultType"] == "500121"
            and row["AuthenticationRequirement"] == "multiFactorAuthentication"
            and any(step.get("authenticationStepResultDetail") == "MFA denied; user declined the authentication"
                    for step in row.get("AuthenticationDetails", [])))


def has_successful_push(row):
    return any(step.get("authenticationMethod") == "Mobile app notification"
               and step.get("succeeded") is True
               and step.get("authenticationStepResultDetail") == "MFA successfully completed"
               for step in row.get("AuthenticationDetails", []))


def approved_change(row, upn, role, actor, timestamp, changes):
    return any(
        truth(change["approved"]) and change["ticket"]
        and change["correlation_id"] == row["CorrelationId"]
        and change["target"].casefold() == upn
        and change["role"].casefold() == role.casefold()
        and change["actor"].casefold() == actor
        and utc(change["start"]) <= timestamp <= utc(change["end"])
        for change in changes
    )


def run(root, as_of):
    findings = []
    cases = []
    payloads = []

    def emit(rule, subject, detail, rows, additional_controls=""):
        severity, owner, action = METADATA[rule]
        case_id = f"CASE-{len(cases) + 1:04d}"
        controls = CONTROLS + additional_controls
        ids = ", ".join(row["Id"] for row in rows)
        findings.append(Finding(rule, subject, detail, controls, ids))
        cases.append({"id": case_id, "who": subject, "what": rule, "detail": detail,
                      "evidence_rows": rows, "severity": severity, "recommended_action": action,
                      "owner": owner, "controls": controls})
        payloads.append({"short_description": f"{case_id} {rule}: {subject}",
                         "description": f"{detail}\nEvidence: {ids}\n{action}",
                         "assignment_group": owner, "urgency": "1" if severity == "high" else "2",
                         "impact": "2", "cmdb_ci": "Department identity service"})

    spray = defaultdict(list)
    denials = defaultdict(list)
    previous = {}
    lifecycle = defaultdict(list)
    for row in read_csv(root / "fixtures/account-state-history.csv"):
        lifecycle[row["upn"].casefold()].append((utc(row["effective"]), row["state"]))
    for row in read_csv(root / "fixtures/hr.csv"):
        if truth(row["approved"]) and row["ticket"]:
            lifecycle[row["upn"].casefold()].append((
                utc(f'{row["effective"]}T00:00:00Z'), "leaver" if row["event"] == "leaver" else "employed"
            ))

    rows = sorted(read_jsonl(root / "fixtures/SigninLogs.jsonl"),
                  key=lambda row: (utc(row["CreatedDateTime"]), row["Id"]))
    for row in rows:
        timestamp = utc(row["CreatedDateTime"])
        if timestamp > as_of:
            break
        upn = row["UserPrincipalName"].casefold()
        if row["ResultType"] == "50126":
            window = timestamp.replace(minute=timestamp.minute // 10 * 10, second=0, microsecond=0)
            spray[row["IPAddress"], window].append(row)
        if is_denial(row):
            denials[upn] = [item for item in denials[upn]
                            if timestamp - utc(item["CreatedDateTime"]) <= MFA_WINDOW]
            denials[upn].append(row)
        if row["ResultType"] != "0":
            continue
        if has_successful_push(row):
            pending = denials.pop(upn, [])
            recent = [item for item in pending
                      if timedelta(0) < timestamp - utc(item["CreatedDateTime"]) <= MFA_WINDOW]
            denials[upn] = [item for item in pending if utc(item["CreatedDateTime"]) == timestamp]
            if len(recent) >= 3:
                emit("mfa-fatigue", upn, f"{len(recent)} MFA denials followed by a successful push.",
                     [*recent, row], "; IA-2")
        old = previous.get(upn)
        coords = row.get("LocationDetails", {}).get("geoCoordinates")
        if coords and old:
            hours = (timestamp - utc(old["CreatedDateTime"])).total_seconds() / 3600
            km = distance(old["LocationDetails"]["geoCoordinates"], coords)
            if (0 < hours <= 4 and km >= 500 and km / hours > 900
                    and old["IPAddress"] != row["IPAddress"]):
                emit("impossible-travel", upn, f"{km:.0f} km in {hours:.2f} hours.", [old, row])
        if coords:
            previous[upn] = row
        past = [(when, state) for when, state in lifecycle[upn] if when <= timestamp]
        # HR employment and directory enabled state are independent timelines.
        hr = max((item for item in past if item[1] in {"employed", "leaver"}), default=None)
        directory = max((item for item in past if item[1] in {"enabled", "disabled"}), default=None)
        if (hr and hr[1] == "leaver") or (directory and directory[1] == "disabled"):
            emit("disabled-account-signin", upn, "Successful sign-in after disablement or departure.",
                 [row], "; AC-2")

    for (ip, window), attempts in sorted(spray.items()):
        users = {row["UserPrincipalName"].casefold() for row in attempts}
        if len(users) >= 5:
            emit("password-spray", ip, f"{len(users)} users failed password checks in the {window.isoformat()} window.",
                 attempts, "; IA-2")

    changes = read_csv(root / "fixtures/approved-changes.csv")
    for row in sorted(read_jsonl(root / "fixtures/AuditLogs.jsonl"),
                      key=lambda item: (utc(item["ActivityDateTime"]), item["Id"])):
        timestamp = utc(row["ActivityDateTime"])
        if (timestamp > as_of or row["OperationName"] != "Add member to role"
                or row["Result"].casefold() != "success"):
            continue
        actor = row["InitiatedBy"].get("user", {}).get("userPrincipalName", "").casefold()
        if not actor:
            actor = row["InitiatedBy"].get("app", {}).get("servicePrincipalId", "").casefold()
        for target in row["TargetResources"]:
            if target["type"] != "User":
                continue
            upn = target["userPrincipalName"].casefold()
            for prop in target.get("modifiedProperties", []):
                if prop["displayName"] != "Role.DisplayName":
                    continue
                role = json.loads(prop["newValue"])
                if not approved_change(row, upn, role, actor, timestamp, changes):
                    emit("unapproved-role-add", upn, f"{actor} assigned {role} without a matching approval.",
                         [row], "; AC-2; AC-6")
    return Result(findings, {"cases.json": cases, "servicenow-incidents.json": payloads})
