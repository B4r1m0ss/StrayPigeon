#!/usr/bin/env python3
"""Validate T00/T05 JSONL rows against the new-round schema + hygiene checks.

Checks:
1. JSON Schema (draft-07 subset used by ``new_round_record.schema.json``):
   required fields, enums, types, minimums, nested timestamps/counters.
2. Data integrity: every row has a stage/run_tag, rounds are unique per file,
   every ``raw_files`` path exists under the task's ``raw/`` directory.
3. Hygiene: no raw email addresses, IPv4 literals, home/tmp paths or obvious
   secret markers in data/raw/derived artifacts.

Usage:
  .venv/bin/python experiments/t00_t05/verify_schema.py [--archive-root ...]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from experiments.t00_t05.records import TASK_DIRS, redact_text  # noqa: E402

DEFAULT_ARCHIVE_ROOT = (
    Path.home()
    / "Desktop/Workspace4DSH/10_强创新论文_数据归档_2026-12-18/03_新实验数据_待采集"
)

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SENSITIVE_RES = {
    "email": _EMAIL_RE,
    "ipv4": _IPV4_RE,
    "home_path": re.compile(r"/home/[A-Za-z0-9_.-]+"),
    "tmp_exp_path": re.compile(r"/tmp/sp_"),
    "secret_marker": re.compile(r"(?i)(password\s*[=:]|passwd\s*[=:]|P2P_IMAP_PASSWORD|api[_-]?key\s*[=:]|token\s*=\s*[A-Za-z0-9])"),
}

_JSON_TYPES = {
    "object": dict,
    "array": list,
    "string": str,
    "boolean": bool,
    "null": type(None),
}


def _type_ok(value: Any, type_name: str) -> bool:
    if type_name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if type_name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    cls = _JSON_TYPES.get(type_name)
    if cls is None:
        return True
    if cls is bool:
        return isinstance(value, bool)
    if cls is int:
        return isinstance(value, int) and not isinstance(value, bool)
    return isinstance(value, cls)


def validate_node(value: Any, schema: dict[str, Any], path: str, errors: list[str]) -> None:
    expected = schema.get("type")
    if expected is not None:
        types = expected if isinstance(expected, list) else [expected]
        if not any(_type_ok(value, t) for t in types):
            errors.append(f"{path}: expected type {expected}, got {type(value).__name__}")
            return
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: {value!r} not in enum {schema['enum']}")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path}: {value} < minimum {schema['minimum']}")
    if isinstance(value, dict):
        for req in schema.get("required", []):
            if req not in value:
                errors.append(f"{path}: missing required key {req!r}")
        props = schema.get("properties", {})
        for key, sub_schema in props.items():
            if key in value:
                validate_node(value[key], sub_schema, f"{path}.{key}", errors)
    if isinstance(value, list) and "items" in schema:
        for idx, item in enumerate(value):
            validate_node(item, schema["items"], f"{path}[{idx}]", errors)


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}:{lineno}: invalid JSON: {exc}") from exc
    return rows


def scan_text_for_sensitive(text: str, label: str, errors: list[str]) -> None:
    for name, pattern in _SENSITIVE_RES.items():
        for match in pattern.finditer(text):
            snippet = match.group(0)
            errors.append(f"hygiene[{name}] {label}: {snippet!r}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Validate T00/T05 records and artifacts")
    ap.add_argument("--archive-root", default=str(DEFAULT_ARCHIVE_ROOT))
    ap.add_argument("--no-sensitive-scan", action="store_true")
    ap.add_argument("--report", default="", help="optional JSON report path")
    args = ap.parse_args()
    archive_root = Path(args.archive_root).expanduser()
    schema_path = archive_root / "schemas" / "new_round_record.schema.json"
    if not schema_path.exists():
        schema_path = DEFAULT_ARCHIVE_ROOT / "schemas" / "new_round_record.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    errors: list[str] = []
    per_file: dict[str, dict[str, Any]] = {}
    staged_rows: list[dict[str, Any]] = []

    for task, dirname in TASK_DIRS.items():
        task_dir = archive_root / dirname
        data_dir = task_dir / "data"
        raw_dir = task_dir / "raw"
        if not data_dir.exists():
            continue
        for jsonl_path in sorted(data_dir.glob("*.jsonl")):
            rel = f"{task}/data/{jsonl_path.name}"
            try:
                rows = load_jsonl(jsonl_path)
            except ValueError as exc:
                errors.append(str(exc))
                continue
            rounds: list[int] = []
            for idx, row in enumerate(rows):
                row_errors: list[str] = []
                validate_node(row, schema, f"{rel}#{idx}", row_errors)
                errors.extend(row_errors)
                rounds.append(row.get("round"))
                derived = row.get("derived") or {}
                if derived.get("stage") not in ("A_pre_fix", "B_post_fix"):
                    errors.append(f"{rel}#{idx}: missing/invalid derived.stage={derived.get('stage')!r}")
                if not derived.get("run_tag"):
                    errors.append(f"{rel}#{idx}: missing derived.run_tag")
                for raw_file in row.get("raw_files") or []:
                    target = raw_dir / Path(raw_file)
                    if not target.exists():
                        errors.append(f"{rel}#{idx}: raw file missing: {raw_file}")
                staged_rows.append(row)
            if len(set(rounds)) != len(rounds):
                errors.append(f"{rel}: duplicate round numbers: {rounds}")
            per_file[rel] = {
                "rows": len(rows),
                "stages": sorted({(r.get("derived") or {}).get("stage") for r in rows}),
                "exp_ids": sorted({r.get("exp_id") for r in rows}),
                "ok_true": sum(1 for r in rows if r.get("ok")),
                "errors": sum(1 for r in rows if r.get("error_code")),
            }
            if not args.no_sensitive_scan:
                scan_text_for_sensitive(jsonl_path.read_text(encoding="utf-8"), rel, errors)

        # raw + derived hygiene scan
        if not args.no_sensitive_scan:
            for sub in ("raw", "derived"):
                base = task_dir / sub
                if not base.exists():
                    continue
                for path in sorted(base.rglob("*")):
                    if not path.is_file():
                        continue
                    if path.name == "schema_validation.json":
                        continue
                    if path.suffix not in (".json", ".jsonl", ".log", ".md", ".txt"):
                        continue
                    try:
                        text = path.read_text(encoding="utf-8")
                    except (OSError, UnicodeDecodeError):
                        continue
                    scan_text_for_sensitive(text, path.relative_to(task_dir).as_posix(), errors)

    report = {
        "archive_root": redact_text(str(archive_root)),
        "schema": redact_text(str(schema_path)),
        "files": per_file,
        "rows_total": len(staged_rows),
        "rows_by_stage": {
            stage: sum(1 for r in staged_rows if (r.get("derived") or {}).get("stage") == stage)
            for stage in ("A_pre_fix", "B_post_fix")
        },
        "errors_count": len(errors),
        "errors": errors,
    }
    if args.report:
        Path(args.report).write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    else:
        for task, dirname in TASK_DIRS.items():
            out = archive_root / dirname / "derived" / "schema_validation.json"
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"rows_total={len(staged_rows)} files={len(per_file)} errors={len(errors)}")
    for rel, info in per_file.items():
        print(f"  {rel}: rows={info['rows']} ok={info['ok_true']} err_rows={info['errors']} stages={info['stages']}")
    if errors:
        print("ERRORS:")
        for err in errors[:80]:
            print("  -", err)
        if len(errors) > 80:
            print(f"  ... ({len(errors) - 80} more)")
        return 1
    print("VALIDATION OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
