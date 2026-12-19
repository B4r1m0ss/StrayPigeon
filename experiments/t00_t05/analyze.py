#!/usr/bin/env python3
"""Aggregate T00/T05 JSONL rounds into derived summaries (JSON + Markdown).

Groups by (task, sub_experiment, stage, arm, cell/handoff_arm) and reports:
- success rate with Wilson 95% CI (denominator = all attempts, failures kept);
- failure codes / stages / fake-connected counts;
- P1 handled during handoff (median/min/max/total, count <20);
- connection latency over successful rounds (a_ready, end-to-end QUIC,
  handshake, session wall) with bootstrap 95% CI for medians;
- stage A (pre-fix) vs stage B (post-fix) comparison tables.

Usage:
  .venv/bin/python experiments/t00_t05/analyze.py [--stage A|B|all]
"""

from __future__ import annotations

import argparse
import json
import math
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from experiments.t00_t05.records import TASK_DIRS, redact_text, utc_iso  # noqa: E402

DEFAULT_ARCHIVE_ROOT = (
    Path.home()
    / "Desktop/Workspace4DSH/10_强创新论文_数据归档_2026-12-18/03_新实验数据_待采集"
)
BOOTSTRAP_DEFAULT = 2000
SEED_DEFAULT = 20261218

STAGE_ORDER = {"A_pre_fix": 0, "B_post_fix": 1}
SUB_ORDER = ["storm", "handoff", "window", "lazy", "delta", "inject"]
ARM_ORDER = ["S0_serial", "S1_lazy", "M1a_early", "M1b_one_delivery", "P_parallel", "fallback", "control", "other"]


# --- stats helpers ---------------------------------------------------------
def mean(xs: list[float]) -> float | None:
    return (sum(xs) / len(xs)) if xs else None


def percentile(sorted_xs: list[float], q: float) -> float | None:
    if not sorted_xs:
        return None
    if len(sorted_xs) == 1:
        return float(sorted_xs[0])
    pos = (len(sorted_xs) - 1) * q
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return float(sorted_xs[lo])
    frac = pos - lo
    return float(sorted_xs[lo] * (1 - frac) + sorted_xs[hi] * frac)


def describe(xs: list[float | None]) -> dict[str, Any]:
    vals = sorted(float(x) for x in xs if x is not None)
    if not vals:
        return {"n": 0, "median": None, "p95": None, "min": None, "max": None, "mean": None}
    return {
        "n": len(vals),
        "median": round(percentile(vals, 0.5), 3),
        "p95": round(percentile(vals, 0.95), 3),
        "min": round(vals[0], 3),
        "max": round(vals[-1], 3),
        "mean": round(sum(vals) / len(vals), 3),
    }


def bootstrap_ci(
    xs: list[float | None],
    *,
    stat: str = "median",
    resamples: int = BOOTSTRAP_DEFAULT,
    seed: int = SEED_DEFAULT,
    alpha: float = 0.05,
) -> list[float] | None:
    vals = [float(x) for x in xs if x is not None]
    if len(vals) < 2:
        return None
    rng = random.Random(seed)
    stats: list[float] = []
    n = len(vals)
    for _ in range(max(1, resamples)):
        sample = [vals[rng.randrange(n)] for _ in range(n)]
        sample.sort()
        if stat == "mean":
            stats.append(sum(sample) / n)
        else:
            stats.append(percentile(sample, 0.5) or 0.0)
    stats.sort()
    lo = percentile(stats, alpha / 2)
    hi = percentile(stats, 1 - alpha / 2)
    return [round(lo, 3), round(hi, 3)] if lo is not None and hi is not None else None


def wilson(k: int, n: int, z: float = 1.96) -> list[float] | None:
    if n <= 0:
        return None
    p = k / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = (z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / denom
    return [round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)]


# --- row helpers -----------------------------------------------------------
def stage_of(row: dict[str, Any]) -> str:
    return str((row.get("derived") or {}).get("stage") or "unknown")


def sub_of(row: dict[str, Any]) -> str:
    return str((row.get("derived") or {}).get("sub_experiment") or "unknown")


def unit_of(row: dict[str, Any]) -> str:
    derived = row.get("derived") or {}
    sub = sub_of(row)
    if sub == "handoff":
        direct = derived.get("handoff_arm")
        if direct:
            return str(direct)
        params = derived.get("params") or {}
        if params.get("handoff_arm"):
            return str(params["handoff_arm"])
        handoff = derived.get("handoff") or {}
        return str(handoff.get("mode") or "unknown")
    return str(derived.get("cell") or "unknown")


def _rel(row: dict[str, Any], key: str) -> float | None:
    derived = row.get("derived") or {}
    rel = derived.get("timestamps_rel") or {}
    val = rel.get(key)
    return float(val) if isinstance(val, (int, float)) else None


def _metric_latencies(row: dict[str, Any]) -> dict[str, float | None]:
    """Per-round latency metrics (seconds); None where unobservable."""
    derived = row.get("derived") or {}
    ts_rel = derived.get("timestamps_rel") or {}
    a_bound = ts_rel.get("a_bound")
    a_ready = ts_rel.get("a_quic_ready")
    b_bound = ts_rel.get("b_bound")
    b_ready = ts_rel.get("b_quic_ready")
    quic_conn = ts_rel.get("quic_connected")

    def diff(x, y):
        if isinstance(x, (int, float)) and isinstance(y, (int, float)):
            return round(float(x) - float(y), 3)
        return None

    handoff = derived.get("handoff") or {}
    return {
        "a_ready_minus_bound_s": diff(a_ready, a_bound),
        "b_ready_minus_bound_s": diff(b_ready, b_bound),
        "quic_connected_minus_a_bound_s": diff(quic_conn, a_bound),
        "quic_connected_minus_a_ready_s": diff(quic_conn, a_ready),
        "handshake_s": handoff.get("handshake_s"),
        "msg_rtt_s": handoff.get("msg_rtt_s"),
        "session_wall_s": derived.get("session_wall_s"),
    }


def summarize_group(rows: list[dict[str, Any]], *, resamples: int, seed: int) -> dict[str, Any]:
    n = len(rows)
    ok_rows = [r for r in rows if r.get("ok")]
    exp_met_rows = [r for r in rows if (r.get("derived") or {}).get("expected_met")]
    p1_vals = [int((r.get("derived") or {}).get("p1_handled_handoff", 0)) for r in rows]
    p1_total_vals = [int((r.get("derived") or {}).get("p1_total_observed", 0)) for r in rows]
    p1_sorted = sorted(p1_vals)
    lat_ok = [_metric_latencies(r) for r in ok_rows]
    lat_all = [_metric_latencies(r) for r in rows]
    error_codes = Counter(str(r.get("error_code")) for r in rows if r.get("error_code"))
    failure_stages = Counter(str(r.get("failure_stage")) for r in rows if r.get("failure_stage"))
    fake_n = sum(1 for r in rows if (r.get("derived") or {}).get("fake_connected"))
    p1_handoff_under = sum(1 for v in p1_vals if v < 20)
    p1_total_under = sum(1 for v in p1_total_vals if v < 20)
    p1_under_both = sum(
        1 for r in rows if (r.get("derived") or {}).get("p1_under_20")
    )
    hop1_obs = [float((r.get("derived") or {}).get("hop1_observed_s")) for r in rows if (r.get("derived") or {}).get("hop1_observed_s") is not None]
    hop2_obs = [float((r.get("derived") or {}).get("hop2_observed_s")) for r in rows if (r.get("derived") or {}).get("hop2_observed_s") is not None]
    stale_lbs = [float((r.get("derived") or {}).get("stale_p1_lower_bound_s") or 0.0) for r in rows]
    msgs_a = [int((r.get("counters") or {}).get("msgs_sent_a", 0)) for r in rows]
    msgs_b = [int((r.get("counters") or {}).get("msgs_sent_b", 0)) for r in rows]
    p1_received = [int((r.get("counters") or {}).get("p1_received", 0)) for r in rows]

    latency_ok: dict[str, Any] = {}
    for key in (
        "a_ready_minus_bound_s",
        "b_ready_minus_bound_s",
        "quic_connected_minus_a_bound_s",
        "quic_connected_minus_a_ready_s",
        "handshake_s",
        "msg_rtt_s",
    ):
        vals = [m[key] for m in lat_ok]
        latency_ok[key] = describe(vals)
        if vals:
            latency_ok[key]["ci95_median"] = bootstrap_ci(vals, resamples=resamples, seed=seed)

    session_wall = describe([m["session_wall_s"] for m in lat_all])
    session_wall["ci95_median"] = bootstrap_ci(
        [m["session_wall_s"] for m in lat_all], resamples=resamples, seed=seed
    )

    p1_block = {
        "n": len(p1_vals),
        "median": describe(p1_vals)["median"],
        "p95": describe(p1_vals)["p95"],
        "min": describe(p1_vals)["min"],
        "max": describe(p1_vals)["max"],
        "mean": describe(p1_vals)["mean"],
        "total": sum(p1_vals),
        "under_20": p1_handoff_under,
        "under_20_rate": round(p1_handoff_under / n, 4) if n else None,
        "ci95_median": bootstrap_ci(p1_vals, resamples=resamples, seed=seed),
    }
    p1_total_block = {
        "n": len(p1_total_vals),
        "median": describe(p1_total_vals)["median"],
        "p95": describe(p1_total_vals)["p95"],
        "min": describe(p1_total_vals)["min"],
        "max": describe(p1_total_vals)["max"],
        "mean": describe(p1_total_vals)["mean"],
        "total": sum(p1_total_vals),
        "under_20": p1_total_under,
        "under_20_rate": round(p1_total_under / n, 4) if n else None,
        "ci95_median": bootstrap_ci(p1_total_vals, resamples=resamples, seed=seed),
    }
    ok_rate = round(len(ok_rows) / n, 4) if n else None
    return {
        "n": n,
        "ok": len(ok_rows),
        "ok_rate": ok_rate,
        "ok_wilson95": wilson(len(ok_rows), n),
        "expected_met": len(exp_met_rows),
        "expected_met_rate": round(len(exp_met_rows) / n, 4) if n else None,
        "error_codes": dict(error_codes),
        "failure_stages": dict(failure_stages),
        "fake_connected": fake_n,
        "p1_handoff": p1_block,
        "p1_total": p1_total_block,
        "p1_under_20": p1_under_both,
        "p1_under_20_rate": round(p1_under_both / n, 4) if n else None,
        "p1_received_counters": describe(p1_received),
        "hop1_observed_s": describe(hop1_obs),
        "hop2_observed_s": describe(hop2_obs),
        "stale_p1_lower_bound_s": describe(stale_lbs),
        "msgs_sent_a": {"n": len(msgs_a), "median": describe(msgs_a)["median"], "min": describe(msgs_a)["min"], "max": describe(msgs_a)["max"], "total": sum(msgs_a)},
        "msgs_sent_b": {"n": len(msgs_b), "median": describe(msgs_b)["median"], "min": describe(msgs_b)["min"], "max": describe(msgs_b)["max"], "total": sum(msgs_b)},
        "latency_ok_rounds": latency_ok,
        "session_wall_all_rounds": session_wall,
    }


def _sort_key(group: tuple) -> tuple:
    task, sub, stage, arm, unit = group
    def _num_unit(u: str):
        # extract first number for ordering (delta=5 before delta=30; hop2=9.5 ...)
        import re

        m = re.search(r"(-?\d+(?:\.\d+)?)", u)
        return (float(m.group(1)) if m else 0.0, u)

    return (
        task,
        SUB_ORDER.index(sub) if sub in SUB_ORDER else 99,
        STAGE_ORDER.get(stage, 99),
        ARM_ORDER.index(arm) if arm in ARM_ORDER else 99,
        _num_unit(unit),
    )


# --- report assembly -------------------------------------------------------
def load_rows(archive_root: Path, stage_filter: str) -> dict[str, list[dict[str, Any]]]:
    tasks: dict[str, list[dict[str, Any]]] = {task: [] for task in TASK_DIRS}
    for task, dirname in TASK_DIRS.items():
        data_dir = archive_root / dirname / "data"
        if not data_dir.exists():
            continue
        for path in sorted(data_dir.glob("*.jsonl")):
            for line in path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                stage = stage_of(row)
                if stage_filter == "A" and stage != "A_pre_fix":
                    continue
                if stage_filter == "B" and stage != "B_post_fix":
                    continue
                row["_source_file"] = path.name
                tasks[task].append(row)
    return tasks


def build_task_summary(task: str, rows: list[dict[str, Any]], *, resamples: int, seed: int) -> dict[str, Any]:
    by_group: dict[tuple, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        key = (task, sub_of(row), stage_of(row), str(row.get("arm")), unit_of(row))
        by_group[key].append(row)

    groups: list[dict[str, Any]] = []
    for key in sorted(by_group, key=_sort_key):
        _, sub, stage, arm, unit = key
        grp_rows = by_group[key]
        summary = summarize_group(grp_rows, resamples=resamples, seed=seed)
        exp_ids = sorted({r.get("exp_id") for r in grp_rows})
        code_variants = sorted({(r.get("derived") or {}).get("code_variant") for r in grp_rows})
        summary.update(
            {
                "task_id": task,
                "sub_experiment": sub,
                "exp_ids": exp_ids,
                "stage": stage,
                "arm": arm,
                "unit": unit,
                "cell": unit,
                "code_variants": code_variants,
                "source_files": sorted({r.get("_source_file") for r in grp_rows}),
            }
        )
        groups.append(summary)

    comparisons: list[dict[str, Any]] = []
    by_cell: dict[tuple, dict[str, list[dict[str, Any]]]] = defaultdict(lambda: defaultdict(list))
    for row in rows:
        sub = sub_of(row)
        arm = str(row.get("arm"))
        unit = unit_of(row)
        by_cell[(sub, arm, unit)][stage_of(row)].append(row)
    for (sub, arm, unit), stages in sorted(by_cell.items(), key=lambda kv: _sort_key((task, kv[0][0], "A_pre_fix", kv[0][1], kv[0][2]))):
        if "A_pre_fix" not in stages or "B_post_fix" not in stages:
            continue
        a_rows = stages["A_pre_fix"]
        b_rows = stages["B_post_fix"]
        a_sum = summarize_group(a_rows, resamples=resamples, seed=seed)
        b_sum = summarize_group(b_rows, resamples=resamples, seed=seed)
        comparisons.append(
            {
                "sub_experiment": sub,
                "arm": arm,
                "unit": unit,
                "A_pre_fix": {
                    "n": a_sum["n"], "ok": a_sum["ok"], "ok_rate": a_sum["ok_rate"],
                    "expected_met": a_sum["expected_met"],
                    "p1_median": a_sum["p1_handoff"]["median"], "p1_max": a_sum["p1_handoff"]["max"],
                    "p1_total_median": a_sum["p1_total"]["median"], "p1_total_max": a_sum["p1_total"]["max"],
                    "p1_under_20": a_sum["p1_under_20"],
                    "fake_connected": a_sum["fake_connected"],
                    "errors": a_sum["error_codes"],
                    "a_ready_median_s": a_sum["latency_ok_rounds"]["a_ready_minus_bound_s"]["median"],
                    "quic_e2e_median_s": a_sum["latency_ok_rounds"]["quic_connected_minus_a_bound_s"]["median"],
                },
                "B_post_fix": {
                    "n": b_sum["n"], "ok": b_sum["ok"], "ok_rate": b_sum["ok_rate"],
                    "expected_met": b_sum["expected_met"],
                    "p1_median": b_sum["p1_handoff"]["median"], "p1_max": b_sum["p1_handoff"]["max"],
                    "p1_total_median": b_sum["p1_total"]["median"], "p1_total_max": b_sum["p1_total"]["max"],
                    "p1_under_20": b_sum["p1_under_20"],
                    "fake_connected": b_sum["fake_connected"],
                    "errors": b_sum["error_codes"],
                    "a_ready_median_s": b_sum["latency_ok_rounds"]["a_ready_minus_bound_s"]["median"],
                    "quic_e2e_median_s": b_sum["latency_ok_rounds"]["quic_connected_minus_a_bound_s"]["median"],
                },
            }
        )
    return {
        "task_id": task,
        "rows_total": len(rows),
        "rows_by_stage": dict(Counter(stage_of(r) for r in rows)),
        "groups": groups,
        "comparisons_A_vs_B": comparisons,
    }


def _fmt_rate(k: int, n: int, ci: list[float] | None) -> str:
    if n == 0:
        return "-"
    ci_s = f" [{ci[0]:.2f},{ci[1]:.2f}]" if ci else ""
    return f"{k}/{n} ({k/n:.2f}){ci_s}"


def _fmt_num(x: Any) -> str:
    if x is None:
        return "-"
    if isinstance(x, float):
        return f"{x:.3f}".rstrip("0").rstrip(".") if abs(x) < 1000 else f"{x:.1f}"
    return str(x)


def render_markdown(task: str, summary: dict[str, Any], *, stage_filter: str) -> str:
    lines: list[str] = []
    lines.append(f"# {task} 派生汇总（自动生成，`analyze.py`）")
    lines.append("")
    lines.append(f"- 生成时间：{utc_iso()}；数据集：T00/T05 本地延迟文件通道；stage 过滤：`{stage_filter}`")
    lines.append(f"- 分母 = 全部尝试（失败/超时/回退/失败握手均入分母，不删行）；成功判据见 T00/T05 `PROTOCOL.md`。")
    lines.append(f"- 行数：{summary['rows_total']}；分 stage：{summary['rows_by_stage']}")
    lines.append("- 区间：成功率用 Wilson 95%；中位数用 bootstrap 95%（B=2000, seed=20261218）。")
    lines.append("")

    groups = summary["groups"]
    by_sub: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for g in groups:
        by_sub[g["sub_experiment"]].append(g)

    for sub in SUB_ORDER:
        if sub not in by_sub:
            continue
        lines.append(f"## {sub}")
        lines.append("")
        if sub == "storm":
            lines.append("| stage | arm | cell | n | 成功(判据) | 失败码 | P1 handoff 中位 [min,max] | P1 total 中位 [min,max] | P1<20（handoff+total 均<20） | a_ready−bound 中位 s | QUIC e2e 中位 s |")
            lines.append("|---|---|---|---|---|---|---|---|---|---|---|")
            for g in by_sub[sub]:
                lat = g["latency_ok_rounds"]
                lines.append(
                    "| {stage} | {arm} | {unit} | {n} | {ok} | {errs} | {p1} [{mn},{mx}] | {pt} [{tmn},{tmx}] | {u20}/{n} | {ar} | {qe} |".format(
                        stage=g["stage"], arm=g["arm"], unit=g["cell"], n=g["n"],
                        ok=_fmt_rate(g["ok"], g["n"], g["ok_wilson95"]),
                        errs=",".join(f"{k}:{v}" for k, v in g["error_codes"].items()) or "-",
                        p1=_fmt_num(g["p1_handoff"]["median"]),
                        mn=_fmt_num(g["p1_handoff"]["min"]), mx=_fmt_num(g["p1_handoff"]["max"]),
                        pt=_fmt_num(g["p1_total"]["median"]),
                        tmn=_fmt_num(g["p1_total"]["min"]), tmx=_fmt_num(g["p1_total"]["max"]),
                        u20=g["p1_under_20"],
                        ar=_fmt_num(lat["a_ready_minus_bound_s"]["median"]),
                        qe=_fmt_num(lat["quic_connected_minus_a_bound_s"]["median"]),
                    )
                )
        elif sub == "handoff":
            lines.append("| stage | handoff 臂 | n | 成功 | 失败码 | P1 handoff 中位 [min,max] | P1 total 中位 [min,max] | P1<20 | handshake 中位 s | QUIC e2e 中位 s |")
            lines.append("|---|---|---|---|---|---|---|---|---|---|")
            for g in by_sub[sub]:
                lat = g["latency_ok_rounds"]
                lines.append(
                    "| {stage} | {unit} | {n} | {ok} | {errs} | {p1} [{mn},{mx}] | {pt} [{tmn},{tmx}] | {u20}/{n} | {hs} | {qe} |".format(
                        stage=g["stage"], unit=g["cell"], n=g["n"],
                        ok=_fmt_rate(g["ok"], g["n"], g["ok_wilson95"]),
                        errs=",".join(f"{k}:{v}" for k, v in g["error_codes"].items()) or "-",
                        p1=_fmt_num(g["p1_handoff"]["median"]),
                        mn=_fmt_num(g["p1_handoff"]["min"]), mx=_fmt_num(g["p1_handoff"]["max"]),
                        pt=_fmt_num(g["p1_total"]["median"]),
                        tmn=_fmt_num(g["p1_total"]["min"]), tmx=_fmt_num(g["p1_total"]["max"]),
                        u20=g["p1_under_20"],
                        hs=_fmt_num(lat["handshake_s"]["median"]),
                        qe=_fmt_num(lat["quic_connected_minus_a_bound_s"]["median"]),
                    )
                )
        elif sub == "window":
            lines.append("| stage | arm | cell | n | 成功 | 假 connected | expected_met | 失败码 | P1 handoff 中位 | P1 total 中位 | stale_lb 中位 s | QUIC e2e 中位 s |")
            lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|")
            for g in by_sub[sub]:
                lat = g["latency_ok_rounds"]
                lines.append(
                    "| {stage} | {arm} | {unit} | {n} | {ok} | {fake} | {em}/{n} | {errs} | {p1} | {pt} | {sl} | {qe} |".format(
                        stage=g["stage"], arm=g["arm"], unit=g["cell"], n=g["n"],
                        ok=_fmt_rate(g["ok"], g["n"], g["ok_wilson95"]),
                        fake=g["fake_connected"], em=g["expected_met"],
                        errs=",".join(f"{k}:{v}" for k, v in g["error_codes"].items()) or "-",
                        p1=_fmt_num(g["p1_handoff"]["median"]),
                        pt=_fmt_num(g["p1_total"]["median"]),
                        sl=_fmt_num(g["stale_p1_lower_bound_s"]["median"]),
                        qe=_fmt_num(lat["quic_connected_minus_a_bound_s"]["median"]),
                    )
                )
        elif sub in ("lazy", "delta", "inject"):
            lines.append("| stage | arm | cell | n | 成功 | expected_met | 失败码 | 失败阶段 | P1 handoff 中位 [min,max] | P1 total 中位 [min,max] | session wall 中位 s | QUIC e2e 中位 s |")
            lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|")
            for g in by_sub[sub]:
                lat = g["latency_ok_rounds"]
                lines.append(
                    "| {stage} | {arm} | {unit} | {n} | {ok} | {em}/{n} | {errs} | {stages} | {p1} [{mn},{mx}] | {pt} [{tmn},{tmx}] | {sw} | {qe} |".format(
                        stage=g["stage"], arm=g["arm"], unit=g["cell"], n=g["n"],
                        ok=_fmt_rate(g["ok"], g["n"], g["ok_wilson95"]),
                        em=g["expected_met"],
                        errs=",".join(f"{k}:{v}" for k, v in g["error_codes"].items()) or "-",
                        stages=",".join(f"{k}:{v}" for k, v in g["failure_stages"].items()) or "-",
                        p1=_fmt_num(g["p1_handoff"]["median"]),
                        mn=_fmt_num(g["p1_handoff"]["min"]), mx=_fmt_num(g["p1_handoff"]["max"]),
                        pt=_fmt_num(g["p1_total"]["median"]),
                        tmn=_fmt_num(g["p1_total"]["min"]), tmx=_fmt_num(g["p1_total"]["max"]),
                        sw=_fmt_num(g["session_wall_all_rounds"]["median"]),
                        qe=_fmt_num(lat["quic_connected_minus_a_bound_s"]["median"]),
                    )
                )
        else:
            lines.append("| stage | arm | cell | n | 成功 | 失败码 | P1 handoff 中位 |")
            lines.append("|---|---|---|---|---|---|---|")
            for g in by_sub[sub]:
                lines.append(
                    f"| {g['stage']} | {g['arm']} | {g['cell']} | {g['n']} | "
                    f"{_fmt_rate(g['ok'], g['n'], g['ok_wilson95'])} | "
                    f"{','.join(f'{k}:{v}' for k, v in g['error_codes'].items()) or '-'} | "
                    f"{_fmt_num(g['p1_handoff']['median'])} |"
                )
        lines.append("")
        lines.append("说明：分母为全部尝试；失败/超时/假 connected 保留。成功时延仅在成功轮上统计（条件分布），另见 `session_wall_all_rounds`（含失败等待）。")
        lines.append("P1 说明：表内 `P1 handoff` 仅计 handoff 阶段；修后 `punch()` drain 使旧队列落入 session 阶段，`p1_total`（handoff+session）与 handoff 均在 `summary.json` 的 `p1_handoff`/`p1_total` 中给出；T00 storm 验收同时要求两者 <20。")
        lines.append("")

    comps = summary.get("comparisons_A_vs_B") or []
    if comps:
        lines.append("## 阶段对照：A（修前基线）vs B（修后 b1）")
        lines.append("")
        lines.append("| sub | arm | cell | A n/成功 | A 预测命中 | A P1 handoff 中位/max | A P1 total 中位/max | A 假 connected | B n/成功 | B 预测命中 | B P1 handoff 中位/max | B P1 total 中位/max | B 假 connected | B a_ready 中位 s | B QUIC e2e 中位 s |")
        lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
        for c in comps:
            a, b = c["A_pre_fix"], c["B_post_fix"]
            lines.append(
                f"| {c['sub_experiment']} | {c['arm']} | {c['unit']} | "
                f"{a['ok']}/{a['n']} | {a.get('expected_met', '-')}/{a['n']} | {_fmt_num(a['p1_median'])}/{_fmt_num(a['p1_max'])} | "
                f"{_fmt_num(a.get('p1_total_median'))}/{_fmt_num(a.get('p1_total_max'))} | {a['fake_connected']} | "
                f"{b['ok']}/{b['n']} | {b.get('expected_met', '-')}/{b['n']} | {_fmt_num(b['p1_median'])}/{_fmt_num(b['p1_max'])} | "
                f"{_fmt_num(b.get('p1_total_median'))}/{_fmt_num(b.get('p1_total_max'))} | {b['fake_connected']} | "
                f"{_fmt_num(b['a_ready_median_s'])} | {_fmt_num(b['quic_e2e_median_s'])} |"
            )
        lines.append("")
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description="Aggregate T00/T05 rounds")
    ap.add_argument("--archive-root", default=str(DEFAULT_ARCHIVE_ROOT))
    ap.add_argument("--stage", choices=["A", "B", "all"], default="all")
    ap.add_argument("--bootstrap", type=int, default=BOOTSTRAP_DEFAULT)
    ap.add_argument("--seed", type=int, default=SEED_DEFAULT)
    ap.add_argument("--no-write", action="store_true")
    args = ap.parse_args()
    archive_root = Path(args.archive_root).expanduser()
    tasks = load_rows(archive_root, args.stage)
    combined: dict[str, Any] = {
        "generated_utc": utc_iso(),
        "bootstrap": {"resamples": args.bootstrap, "seed": args.seed},
        "archive_root": redact_text(str(archive_root)),
        "stage_filter": args.stage,
        "tasks": {},
    }
    for task, rows in tasks.items():
        summary = build_task_summary(task, rows, resamples=args.bootstrap, seed=args.seed)
        combined["tasks"][task] = summary
        task_dir = archive_root / TASK_DIRS[task]
        derived_dir = task_dir / "derived"
        derived_dir.mkdir(parents=True, exist_ok=True)
        md = render_markdown(task, summary, stage_filter=args.stage)
        if not args.no_write:
            (derived_dir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            (derived_dir / "summary.md").write_text(md, encoding="utf-8")
        print(f"=== {task}: rows={len(rows)} groups={len(summary['groups'])} comparisons={len(summary['comparisons_A_vs_B'])} ===")
        for g in summary["groups"]:
            print(
                f"  {g['sub_experiment']:<7s} {g['stage']:<10s} {g['arm']:<11s} {g['cell']:<20s} "
                f"n={g['n']} ok={g['ok']} p1_med={_fmt_num(g['p1_handoff']['median'])} "
                f"p1_max={_fmt_num(g['p1_handoff']['max'])} "
                f"p1_total_med={_fmt_num(g['p1_total']['median'])} "
                f"p1_total_max={_fmt_num(g['p1_total']['max'])} fake={g['fake_connected']} "
                f"errs={g['error_codes']}"
            )
    # Combined machine-readable summary in both task derived dirs (same content).
    for task, dirname in TASK_DIRS.items():
        derived_dir = archive_root / dirname / "derived"
        derived_dir.mkdir(parents=True, exist_ok=True)
        if not args.no_write:
            (derived_dir / "combined_T00_T05_summary.json").write_text(
                json.dumps(combined, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
