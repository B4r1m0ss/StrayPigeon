#!/usr/bin/env python3
"""Small maintenance helpers for T00/T05 archive JSONL/raw directories.

Used for documented, auditable cleanups (e.g. dropping rows from a superseded
protocol revision before the frozen protocol run) without touching valid
attempts.  Rows are never deleted silently: callers print exactly what was
removed and why.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from experiments.t00_t05.records import (  # noqa: E402
    TASK_DIRS,
    expected_met_for,
    expected_outcome_for,
)

DEFAULT_ARCHIVE_ROOT = (
    Path.home()
    / "Desktop/Workspace4DSH/10_强创新论文_数据归档_2026-12-18/03_新实验数据_待采集"
)


def drop_superseded_inject(archive_root: Path, *, stage: str, run_tag: str, apply: bool) -> dict[str, Any]:
    """Drop inject rows/raw for one (stage, run_tag) superseded by a protocol fix."""
    task_dir = archive_root / TASK_DIRS["T05"]
    data_path = task_dir / "data" / "lease_window_rounds.jsonl"
    kept: list[dict[str, Any]] = []
    dropped: list[dict[str, Any]] = []
    if data_path.exists():
        for line in data_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            d = row.get("derived") or {}
            if (
                d.get("stage") == stage
                and d.get("run_tag") == run_tag
                and d.get("sub_experiment") == "inject"
            ):
                dropped.append(row)
            else:
                kept.append(row)
    # Renumber rounds sequentially in file order after dropping superseded rows.
    for idx, row in enumerate(kept):
        row["round"] = idx
    raw_dir = task_dir / "raw" / stage / run_tag / "inject"
    raw_exists = raw_dir.exists()
    print(f"data={data_path}")
    print(f"drop rows={len(dropped)} (stage={stage} run_tag={run_tag} sub_experiment=inject); keep rows={len(kept)}")
    for row in dropped:
        print(f"  drop round={row.get('round')} cell={(row.get('derived') or {}).get('cell')} arm={row.get('arm')} p1h={(row.get('derived') or {}).get('p1_handled_handoff')}")
    print(f"raw dir={raw_dir} exists={raw_exists}")
    if apply:
        if dropped:
            tmp = data_path.with_name(f".{data_path.name}.tmp")
            tmp.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in kept) + ("\n" if kept else ""), encoding="utf-8")
            tmp.replace(data_path)
        if raw_exists:
            shutil.rmtree(raw_dir)
        print("APPLIED")
    else:
        print("DRY-RUN (pass --apply to modify)")
    return {"dropped": len(dropped), "kept": len(kept), "raw_removed": bool(apply and raw_exists)}


def migrate_expected_outcomes(archive_root: Path, *, apply: bool) -> dict[str, Any]:
    """Recompute derived.expected_outcome / expected_met for existing rows.

    Pure derived-metadata migration (no rows added/removed) so stage A rows
    written before the per-cell expected-outcome bookkeeping match the
    pre-registered predictions (e.g. inject hop1>=4 expected to fail at lease).
    """
    changed = 0
    total = 0
    details: list[str] = []
    for task, dirname in TASK_DIRS.items():
        data_dir = archive_root / dirname / "data"
        if not data_dir.exists():
            continue
        for path in sorted(data_dir.glob("*.jsonl")):
            rows: list[dict[str, Any]] = []
            file_changed = False
            for line in path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                row = json.loads(line)
                d = row.setdefault("derived", {})
                sub = str(d.get("sub_experiment", ""))
                arm = str(row.get("arm", ""))
                cell = str(d.get("cell", ""))
                exp_out = expected_outcome_for(sub, arm, cell)
                exp_met = expected_met_for(
                    exp_out,
                    ok=bool(row.get("ok")),
                    primary_error=row.get("error_code"),
                    failure_stage=row.get("failure_stage"),
                    fake_connected=bool(d.get("fake_connected")),
                    stale_setup_effective=bool(d.get("stale_setup_effective")),
                )
                total += 1
                if d.get("expected_outcome") != exp_out or d.get("expected_met") != exp_met:
                    changed += 1
                    file_changed = True
                    details.append(
                        f"{path.name} round={row.get('round')} {sub} {arm} {cell}: "
                        f"{d.get('expected_outcome')}/{d.get('expected_met')} -> {exp_out}/{exp_met}"
                    )
                    d["expected_outcome"] = exp_out
                    d["expected_met"] = exp_met
                rows.append(row)
            if apply and file_changed:
                tmp = path.with_name(f".{path.name}.tmp")
                tmp.write_text(
                    "\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + ("\n" if rows else ""),
                    encoding="utf-8",
                )
                tmp.replace(path)
    print(f"rows_total={total} changed={changed} apply={apply}")
    for line in details[:80]:
        print("  ", line)
    if len(details) > 80:
        print(f"  ... ({len(details) - 80} more)")
    return {"total": total, "changed": changed}


def main() -> int:
    ap = argparse.ArgumentParser(description="T00/T05 archive maintenance")
    ap.add_argument("--archive-root", default=str(DEFAULT_ARCHIVE_ROOT))
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("drop-superseded-inject", help="drop inject rows/raw of one superseded (stage, run_tag)")
    p.add_argument("--stage", required=True, choices=["A_pre_fix", "B_post_fix"])
    p.add_argument("--run-tag", required=True)
    p.add_argument("--apply", action="store_true")
    m = sub.add_parser("migrate-expected", help="recompute derived.expected_outcome/expected_met")
    m.add_argument("--apply", action="store_true")
    args = ap.parse_args()
    if args.cmd == "drop-superseded-inject":
        drop_superseded_inject(Path(args.archive_root).expanduser(), stage=args.stage, run_tag=args.run_tag, apply=args.apply)
    elif args.cmd == "migrate-expected":
        migrate_expected_outcomes(Path(args.archive_root).expanduser(), apply=args.apply)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
