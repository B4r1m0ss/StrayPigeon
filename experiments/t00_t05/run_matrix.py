#!/usr/bin/env python3
"""Run the T00/T05 local delayed-channel experiment matrix.

Examples
--------
Stage A (baseline copies, `/tmp/sp_b1_base` and `/tmp/sp_b1_base_lazy`):
  .venv/bin/python experiments/t00_t05/run_matrix.py --stage A

Stage B (b1 working tree; after lead freezes P0/M1a):
  .venv/bin/python experiments/t00_t05/run_matrix.py --stage B

Only one group:
  .venv/bin/python experiments/t00_t05/run_matrix.py --stage A --only storm,handoff
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from experiments.t00_t05.matrix import (  # noqa: E402
    STAGE_IDS,
    build_jobs,
    execute_jobs,
    _resolve_identity,
)
from experiments.t00_t05.records import Archive, utc_compact  # noqa: E402

DEFAULT_ARCHIVE_ROOT = (
    Path.home()
    / "Desktop/Workspace4DSH/10_强创新论文_数据归档_2026-12-18/03_新实验数据_待采集"
)
DEFAULT_BASE_ROOT = "/tmp/sp_b1_base"
DEFAULT_LAZY_ROOT = "/tmp/sp_b1_base_lazy"
ALL_GROUPS = ["storm", "handoff", "window", "lazy", "delta", "inject"]


def _parse_inject_map(raw: str | None) -> dict[int, int] | None:
    if not raw:
        return None
    out: dict[int, int] = {}
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        if ":" not in part:
            raise SystemExit(f"--inject-rounds-map expects hop1:rounds pairs, got {part!r}")
        k, v = part.split(":", 1)
        out[int(k)] = int(v)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="T00/T05 local delayed-channel matrix runner")
    ap.add_argument("--stage", choices=["A", "B"], required=True)
    ap.add_argument("--only", default=",".join(ALL_GROUPS), help=f"comma list from {ALL_GROUPS}")
    ap.add_argument("--archive-root", default=str(DEFAULT_ARCHIVE_ROOT))
    ap.add_argument("--base-code-root", default=DEFAULT_BASE_ROOT, help="stage A baseline 0222b5c export")
    ap.add_argument("--lazy-code-root", default=DEFAULT_LAZY_ROOT, help="stage A baseline + lazy/TTL param patch")
    ap.add_argument("--b1-code-root", default=str(REPO_ROOT), help="stage B b1 working tree")
    ap.add_argument("--run-tag", default="")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--serial-all", action="store_true")
    ap.add_argument("--replace-stage", action="store_true")
    ap.add_argument("--code-commit", default="", help="fallback commit string (stage A: 0222b5c)")
    # per-experiment round overrides (None -> stage defaults)
    ap.add_argument("--storm-rounds", type=int, default=None)
    ap.add_argument("--handoff-rounds-per-arm", type=int, default=None)
    ap.add_argument("--window-rounds", type=int, default=None)
    ap.add_argument("--lazy-rounds", type=int, default=None)
    ap.add_argument("--delta-rounds", type=int, default=None)
    ap.add_argument("--inject-rounds-map", default="", help='e.g. "0:2,10:2,30:2,60:2,120:1"')
    ap.add_argument("--inject-hops", default="", help="debug: comma list of hop1 cells to run, e.g. 30,60")
    ap.add_argument("--no-m1a", dest="include_m1a", action="store_false", help="stage B: skip M1a_early arm")
    ap.add_argument("--list-jobs", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    args.inject_rounds_map = _parse_inject_map(args.inject_rounds_map)
    args.inject_hops = [int(x) for x in args.inject_hops.split(",") if x.strip()] or None

    stage_id = STAGE_IDS[args.stage]
    only = [x.strip() for x in args.only.split(",") if x.strip()]
    bad = [x for x in only if x not in ALL_GROUPS]
    if bad:
        raise SystemExit(f"unknown --only items {bad}; valid: {ALL_GROUPS}")
    args.only = only

    code_roots = {
        "base": str(Path(args.base_code_root).expanduser()),
        "base_lazy": str(Path(args.lazy_code_root).expanduser()),
        "b1": str(Path(args.b1_code_root).expanduser()),
    }
    if args.stage == "A":
        for key in ("base", "base_lazy"):
            if not Path(code_roots[key]).is_dir():
                raise SystemExit(f"stage A code root not found: {key}={code_roots[key]}")
    else:
        if not Path(code_roots["b1"]).is_dir():
            raise SystemExit(f"stage B b1 code root not found: {code_roots['b1']}")

    run_tag = args.run_tag or f"stage{args.stage}_{utc_compact()}"
    archive_root = Path(args.archive_root).expanduser()
    archive = Archive(archive_root, stage_id, run_tag)
    jobs = build_jobs(args.stage, args, code_roots)
    if not jobs:
        print("no jobs selected", file=sys.stderr)
        return 1
    print(f"stage={stage_id} run_tag={run_tag} jobs={len(jobs)} archive={archive_root}")
    if args.list_jobs:
        for j in jobs:
            print(
                f"  order={j['order']:03d} group={j['group']:6s} {j['task']}/{j['exp_id']} "
                f"cell={j['cell']:<18s} arm={j['arm']:<11s} handoff={j['handoff_arm']:<9s} "
                f"n={j['rounds']} hop1={j['hop1']} hop2={j['hop2']} W={j['punch_window']} "
                f"sig={j['signal_timeout']} delta={j['start_delay_a']} root={j['code_root']}"
            )
    if args.dry_run or args.list_jobs:
        return 0

    identity = _resolve_identity(args.stage, code_roots, args.code_commit)
    print(f"code_identity={identity}")
    summary = execute_jobs(
        jobs,
        stage=args.stage,
        run_tag=run_tag,
        archive_root=str(archive_root),
        code_identity=identity,
        workers=args.workers,
        serial_all=args.serial_all,
        replace_stage=args.replace_stage,
    )
    print("DONE", summary)
    print(f"next: .venv/bin/python experiments/t00_t05/analyze.py --archive-root {archive_root}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
