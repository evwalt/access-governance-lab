"""Run the lab from the repository root."""

import argparse
from collections import Counter
from dataclasses import asdict
from pathlib import Path

from . import conditional_access, data_access, exposure, lifecycle, monitoring, privileged, reviews
from .common import read_yaml, utc, write_artifacts, write_result

MODULES = {module.__name__.rsplit(".", 1)[-1]: module for module in (
    lifecycle, privileged, exposure, conditional_access, monitoring, data_access, reviews
)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=[*MODULES, "all"])
    parser.add_argument("--as-of", type=utc, help="ISO 8601 timestamp with an explicit offset")
    parser.add_argument("--output", type=Path, default=Path("reports"))
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    as_of = args.as_of or utc(read_yaml(root / "config/lab.yaml")["as_of"])
    modules = MODULES if args.command == "all" else {args.command: MODULES[args.command]}
    findings = []
    summary = ["# Example report summary", "", f"Snapshot: {as_of.isoformat()}", "",
               "| Check | Findings |", "| --- | ---: |"]
    for name, module in modules.items():
        result = module.run(root, as_of)
        write_result(args.output, name, result)
        findings.extend({"module": name, **asdict(item)} for item in result.findings)
        summary.append(f"| {name} | {len(result.findings)} |")
        print(f"{name}: {len(result.findings)} findings")
    if args.command in {"all", "reviews"}:
        control_map = (root / "docs/control-map.md").read_text()
        controls = Counter(control for item in findings for control in item["controls"].split("; "))
        evidence = {
            "evidence/control-map.md": control_map,
            "evidence/control-counts.csv": (["control", "findings"], [
                {"control": control, "findings": count} for control, count in sorted(controls.items())
            ]),
            "evidence/findings.csv": (["module", "rule", "subject", "detail", "controls", "evidence"], findings),
        }
        if args.command == "all":
            evidence["summary.md"] = "\n".join(summary) + "\n"
        write_artifacts(args.output, evidence)


if __name__ == "__main__":
    main()
