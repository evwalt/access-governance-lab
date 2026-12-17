"""Review labeled folders, broad read grants, and file activity."""

from collections import defaultdict
from pathlib import PureWindowsPath

from .common import Finding, Result, read_csv, read_yaml, truth, utc

BROAD = {"everyone", "authenticated users", "domain users",
         "s-1-1-0", "s-1-5-11"}
READ_RIGHTS = {"read", "readandexecute", "listdirectory", "readdata", "modify", "fullcontrol"}
CONTROLS = "AC-6; AU-6; 164.312(a)(1); 164.312(b)"


def run(root, as_of):
    labels = {PureWindowsPath(path): item for path, item in
              read_yaml(root / "fixtures/sensitivity-labels.yaml").items()}
    access = read_yaml(root / "fixtures/file-identities.yaml")
    findings = []
    reads = defaultdict(int)

    def label_for(path):
        parsed = PureWindowsPath(path)
        return next((labels[folder] for folder in (parsed, *parsed.parents)
                     if folder in labels), None)

    for ace in read_csv(root / "fixtures/share-acl.csv"):
        label = label_for(ace["path"])
        identity = ace["identity"].rsplit("\\", 1)[-1].casefold()
        rights = {right.strip().casefold() for right in ace["rights"].split(",")}
        flags = ace.get("propagation_flags") or ""
        propagation = {flag.strip().casefold() for flag in flags.split(",")}
        if (label and label["sensitive"] and identity in BROAD
                and flags.strip() and "inheritonly" not in propagation
                and ace["access_control_type"].casefold() == "allow" and rights & READ_RIGHTS):
            inheritance = "inherited" if truth(ace["inherited"]) else "explicit"
            findings.append(Finding("broad-sensitive-acl", ace["path"],
                                    f'{ace["identity"]} has {inheritance} {ace["rights"]}.',
                                    CONTROLS, ace["identity"]))

    for event in read_csv(root / "fixtures/file-events.csv"):
        timestamp = utc(event["timestamp"])
        if timestamp > as_of:
            continue
        label = label_for(event["path"])
        if label is None:
            continue
        upn = event["identity"].casefold()
        profile = access.get(upn, {})
        if event["action"] == "read" and label["sensitive"]:
            groups = {group.casefold() for group in profile.get("groups", [])}
            if label["owner_group"].casefold() not in groups:
                findings.append(Finding("outside-owning-group", upn, event["path"],
                                        CONTROLS, event["id"]))
            reads[upn, timestamp.date()] += int(event["files"])
        if event["action"] == "permissions_changed":
            findings.append(Finding("labeled-permission-change", upn, event["path"],
                                    CONTROLS, event["id"]))

    for (upn, read_date), count in sorted(reads.items()):
        baseline = access.get(upn, {}).get("daily_baseline")
        if baseline is not None and count >= max(50, 3 * baseline):
            findings.append(Finding("unusual-bulk-read", upn,
                                    f"{count} sensitive files read versus a {baseline}-file daily baseline.",
                                    CONTROLS, str(read_date)))
    return Result(findings)
