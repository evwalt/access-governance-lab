"""Read exports and write deterministic report artifacts."""

import csv
import json
from dataclasses import asdict, dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path

import yaml


@dataclass(frozen=True)
class Finding:
    rule: str
    subject: str
    detail: str
    controls: str
    evidence: str = ""


@dataclass
class Result:
    findings: list[Finding]
    artifacts: dict[str, object] = field(default_factory=dict)


def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def read_yaml(path):
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def read_jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()]


def utc(value):
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError(f"Timestamp requires an explicit UTC offset: {value}")
    return parsed.astimezone(timezone.utc)


def day(value):
    return date.fromisoformat(str(value))


def truth(value):
    return str(value).lower() == "true"


def members(value):
    return {item.strip() for item in value.split("|") if item.strip()}


def write_csv(path, columns, rows):
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def markdown_cell(value):
    return str(value).replace("|", "\\|").replace("\n", " ")


def write_result(output: Path, module, result):
    output.mkdir(parents=True, exist_ok=True)
    columns = list(Finding.__dataclass_fields__)
    rows = [asdict(item) for item in result.findings]
    write_csv(output / f"{module}.csv", columns, rows)
    lines = [f"# {module.replace('_', ' ').capitalize()}", "",
             f"Findings: {len(rows)}", "",
             "| Rule | Subject | Detail | Controls | Evidence |",
             "| --- | --- | --- | --- | --- |"]
    lines.extend("| " + " | ".join(markdown_cell(row[col]) for col in columns) + " |"
                 for row in rows)
    (output / f"{module}.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    write_artifacts(output, result.artifacts)


def write_artifacts(output, artifacts):
    for name, value in artifacts.items():
        path = output / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.suffix == ".json":
            path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
        elif path.suffix == ".csv":
            columns, rows = value
            write_csv(path, columns, rows)
        else:
            path.write_text(value, encoding="utf-8")
