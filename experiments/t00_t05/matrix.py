"""Experiment matrix definitions and parallel job runner for T00/T05.

Experiments:
  T00_p1_storm    - P1 echo storm during handoff (pre-fix baseline vs fixed arm)
  T00_handoff     - handoff rerun: direct / repunch / newsocket (randomized)
  T05_window      - window alignment hop2 = W-eps / W / W+eps (plus winalign 12s
                    and a stale-P1 freshness control cell)
  T05_lazy        - lease cliff with P2P_LEASE_TTL=3: eager (S0) vs lazy (S1)
  T05_delta       - startup offset Delta=0..60 s: S0 vs S1 (stage B also M1a)
  T05_inject      - hop1 injection 0/10/30/60/120 s: eager vs lazy candidate age

All jobs are described as plain dicts so they can be pickled to spawned worker
processes.  Every attempt (including failures/timeouts) produces a schema row.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import random
import secrets
import shutil
import sys
import time
import traceback
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any

from .records import (
    Archive,
    build_record,
    redact_obj,
    redact_text,
    utc_compact,
    utc_iso,
    write_round_raw,
)
from .runtime import (
    RoundSpec,
    dep_versions,
    env_scope,
    extract_timeline,
    git_code_identity,
    install_p1_meter,
    load_runtime,
    run_pair,
)

STAGE_A = "A_pre_fix"
STAGE_B = "B_post_fix"
STAGE_IDS = {"A": STAGE_A, "B": STAGE_B}

DEFAULT_TMP_ROOT = "/tmp/sp_t00t05"
RANDOM_SEED = 20261218

T00_STORM_FILE = "p1_storm.jsonl"
T00_HANDOFF_FILE = "handoff_rerun.jsonl"
T05_LEASE_FILE = "lease_window_rounds.jsonl"
T05_DELTA_FILE = "delta_scan.jsonl"

# Experiment groups for execution ordering
GROUP_SERIAL = "serial"
GROUP_LIGHT = "light"
GROUP_HEAVY = "heavy"


def _base_env(lease_ttl: float = 45.0, lazy: bool = False, early: bool = False,
              responder_listen: float = 0.0, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "P2P_LEASE_TTL": str(lease_ttl),
        "P2P_LAZY_REFRESH": "1" if lazy else "0",
        "P2P_EARLY_PROBE": "1" if early else "0",
        "P2P_P1_FRESHNESS": "5.0",
        "P2P_P1_RATE_LIMIT": "0.5",
        "P2P_P1_V2": "1",
        "P2P_RESPONDER_LISTEN": str(responder_listen),
        "P2P_QUIC_IDENTITY": "1",
    }
    if extra:
        env.update({str(k): str(v) for k, v in extra.items()})
    return env


def _job(
    *,
    order: int,
    group: str,
    task: str,
    exp_id: str,
    sub_experiment: str,
    exp_slug: str,
    data_file: str,
    acceptance: str,
    expected_outcome: str,
    description: str,
    code_family: str,
    code_variant: str,
    code_root: str,
    cell: str,
    arm: str,
    handoff_arm: str,
    rounds: int,
    hop1: float,
    hop2: float,
    punch_window: float,
    signal_timeout: float,
    start_delay_a: float,
    start_delay_b: float,
    env: dict[str, str],
    job_slug: str,
    trial_labels: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "order": order,
        "group": group,
        "task": task,
        "exp_id": exp_id,
        "sub_experiment": sub_experiment,
        "exp_slug": exp_slug,
        "data_file": data_file,
        "acceptance": acceptance,
        "expected_outcome": expected_outcome,
        "description": description,
        "code_family": code_family,
        "code_variant": code_variant,
        "code_root": str(code_root),
        "cell": cell,
        "arm": arm,
        "handoff_arm": handoff_arm,
        "rounds": int(rounds),
        "hop1": float(hop1),
        "hop2": float(hop2),
        "punch_window": float(punch_window),
        "signal_timeout": float(signal_timeout),
        "start_delay_a": float(start_delay_a),
        "start_delay_b": float(start_delay_b),
        "env": {str(k): str(v) for k, v in env.items()},
        "job_slug": job_slug,
        "trial_labels": trial_labels,
    }


def build_jobs(stage: str, args: Any, code_roots: dict[str, str]) -> list[dict[str, Any]]:
    """Build the full job list for stage A or B.

    ``code_roots`` maps ``base`` / ``base_lazy`` / ``b1`` to absolute paths.
    """
    stage_id = STAGE_IDS[stage]
    jobs: list[dict[str, Any]] = []
    order = 0
    only = getattr(args, "only", None)
    only_set = set(only) if only else None

    def want(name: str) -> bool:
        return only_set is None or name in only_set

    is_b = stage == "B"
    base_root = code_roots.get("base", "")
    lazy_root = code_roots.get("base_lazy", base_root)
    b1_root = code_roots["b1"]
    baseline_family = "baseline"

    # ---------------- T00 storm ----------------
    if want("storm"):
        n = int(args.storm_rounds) if getattr(args, "storm_rounds", None) is not None else (5 if is_b else 5)
        env_s0 = _base_env(45.0, lazy=False, early=False)
        if is_b:
            jobs.append(_job(
                order=order, group=GROUP_SERIAL, task="T00", exp_id="T00_P1_storm",
                sub_experiment="storm", exp_slug="storm", data_file=T00_STORM_FILE,
                acceptance="storm", expected_outcome="storm_under_20",
                description="P1 回显风暴：handoff 期间处理的 P1 数（修后目标 <20）",
                code_family="b1", code_variant="b1_post_fix", code_root=b1_root,
                cell="hop2=3.0", arm="S0_serial", handoff_arm="direct", rounds=n,
                hop1=0.2, hop2=3.0, punch_window=10.0, signal_timeout=15.0,
                start_delay_a=0.0, start_delay_b=0.0, env=env_s0,
                job_slug="S0_serial_direct",
            ))
            order += 1
            if getattr(args, "include_m1a", True):
                env_m1a = _base_env(45.0, lazy=False, early=True)
                jobs.append(_job(
                    order=order, group=GROUP_SERIAL, task="T00", exp_id="T00_P1_storm",
                    sub_experiment="storm", exp_slug="storm", data_file=T00_STORM_FILE,
                    acceptance="storm", expected_outcome="storm_under_20",
                    description="P1 回显风暴：M1a 早探测路径 handoff 期间 P1 数",
                    code_family="b1", code_variant="b1_post_fix", code_root=b1_root,
                    cell="hop2=3.0_early", arm="M1a_early", handoff_arm="direct", rounds=n,
                    hop1=0.2, hop2=3.0, punch_window=10.0, signal_timeout=15.0,
                    start_delay_a=0.0, start_delay_b=0.0, env=env_m1a,
                    job_slug="M1a_early_direct",
                ))
                order += 1
        else:
            jobs.append(_job(
                order=order, group=GROUP_SERIAL, task="T00", exp_id="T00_P1_storm",
                sub_experiment="storm", exp_slug="storm", data_file=T00_STORM_FILE,
                acceptance="storm", expected_outcome="storm_under_20",
                description="P1 回显风暴基线（修前）：handoff 期间处理的 P1 数",
                code_family=baseline_family, code_variant="baseline_0222b5c", code_root=base_root,
                cell="hop2=3.0", arm="S0_serial", handoff_arm="direct", rounds=n,
                hop1=0.2, hop2=3.0, punch_window=10.0, signal_timeout=15.0,
                start_delay_a=0.0, start_delay_b=0.0, env=env_s0,
                job_slug="S0_serial_direct",
            ))
            order += 1

    # ---------------- T00 handoff rerun ----------------
    if want("handoff"):
        per_arm = int(args.handoff_rounds_per_arm) if getattr(args, "handoff_rounds_per_arm", None) is not None else (10 if is_b else 3)
        arm_list = ["direct"] * per_arm + ["repunch"] * per_arm + ["newsocket"] * per_arm
        rng = random.Random(RANDOM_SEED + (1 if is_b else 0))
        rng.shuffle(arm_list)
        env_h = _base_env(45.0, lazy=False, early=False)
        for idx, arm in enumerate(arm_list):
            jobs.append(_job(
                order=order, group=GROUP_SERIAL, task="T00", exp_id="T00_handoff",
                sub_experiment="handoff", exp_slug="handoff", data_file=T00_HANDOFF_FILE,
                acceptance="handoff", expected_outcome="handoff_success",
                description=f"handoff 重测（{arm}）：同 socket direct / 同 socket repunch / 新 socket 对照",
                code_family="b1" if is_b else baseline_family,
                code_variant="b1_post_fix" if is_b else "baseline_0222b5c",
                code_root=b1_root if is_b else base_root,
                cell=f"trial-{idx:02d}-{arm}", arm="S0_serial", handoff_arm=arm, rounds=1,
                hop1=0.2, hop2=3.0, punch_window=10.0, signal_timeout=15.0,
                start_delay_a=0.0, start_delay_b=0.0, env=env_h,
                job_slug=f"trial-{idx:02d}-{arm}", trial_labels=[f"trial-{idx:02d}"],
            ))
            order += 1

    # ---------------- T05 window alignment ----------------
    if want("window"):
        w_rounds = int(args.window_rounds) if getattr(args, "window_rounds", None) is not None else 3
        cells = [
            ("hop2=9.5", 9.5, 0.0),
            ("hop2=10.0", 10.0, 0.0),
            ("hop2=10.5", 10.5, 0.0),
            ("hop2=12.0", 12.0, 0.0),
            ("hop2=12.0_listen5", 12.0, 5.0),
        ]
        arms = ["S0_serial", "S1_lazy"]
        for cell_label, hop2, listen in cells:
            for arm in arms:
                lazy = arm == "S1_lazy"
                env = _base_env(45.0, lazy=lazy, early=False, responder_listen=listen)
                if is_b:
                    root, family, variant = b1_root, "b1", "b1_post_fix"
                else:
                    root = lazy_root if lazy else base_root
                    family = baseline_family
                    variant = "baseline_0222b5c+lazy_param_patch" if lazy else "baseline_0222b5c"
                expected = "no_fake_connected" if listen > 0 else "handoff_success"
                jobs.append(_job(
                    order=order, group=GROUP_LIGHT, task="T05", exp_id="T05_window",
                    sub_experiment="window", exp_slug="window", data_file=T05_LEASE_FILE,
                    acceptance="window", expected_outcome=expected,
                    description=(
                        "窗口对齐/假 connected：B 长听 + P1 新鲜度；"
                        + ("stale P1 对照（B 仅听 5 s，hop2=12 s）" if listen > 0 else "hop2 vs W=10 s")
                    ),
                    code_family=family, code_variant=variant, code_root=root,
                    cell=cell_label, arm=arm, handoff_arm="direct", rounds=w_rounds,
                    hop1=0.2, hop2=hop2, punch_window=10.0, signal_timeout=15.0,
                    start_delay_a=0.0, start_delay_b=0.0, env=env,
                    job_slug=f"{cell_label}_{arm}",
                ))
                order += 1

    # ---------------- T05 lazy lease cliff ----------------
    if want("lazy"):
        l_rounds = int(args.lazy_rounds) if getattr(args, "lazy_rounds", None) is not None else 5
        for arm, lazy, cell_label in (
            ("S0_serial", False, "ttl=3_eager"),
            ("S1_lazy", True, "ttl=3_lazy"),
        ):
            env = _base_env(3.0, lazy=lazy, early=False)
            if is_b:
                root, family, variant = b1_root, "b1", "b1_post_fix"
            else:
                root, family, variant = lazy_root, baseline_family, "baseline_0222b5c+lazy_param_patch"
            jobs.append(_job(
                order=order, group=GROUP_LIGHT, task="T05", exp_id="T05_lazy",
                sub_experiment="lazy", exp_slug="lazy", data_file=T05_LEASE_FILE,
                acceptance="lazy", expected_outcome="handoff_success",
                description="租约悬崖（TTL=3 s 模拟 45 s cliff）：eager 候选过期 vs lazy 刷新",
                code_family=family, code_variant=variant, code_root=root,
                cell=cell_label, arm=arm, handoff_arm="direct", rounds=l_rounds,
                hop1=2.0, hop2=2.0, punch_window=10.0, signal_timeout=15.0,
                start_delay_a=0.0, start_delay_b=0.0, env=env,
                job_slug=f"lazy_{cell_label}",
            ))
            order += 1

    # ---------------- T05 delta scan ----------------
    if want("delta"):
        d_rounds = int(args.delta_rounds) if getattr(args, "delta_rounds", None) is not None else (5 if is_b else 3)
        deltas = [0, 5, 10, 15, 20, 30, 45, 60]
        arms = [("S0_serial", False, False), ("S1_lazy", True, False)]
        if is_b and getattr(args, "include_m1a", True):
            arms.append(("M1a_early", False, True))
        for delta in deltas:
            for arm, lazy, early in arms:
                env = _base_env(3.0, lazy=lazy, early=early)
                hop1, hop2, window = 0.5, 1.5, 10.0
                signal_timeout = max(delta + hop1 + window + 2.0, hop1 + hop2 + 8.0)
                if is_b:
                    root, family, variant = b1_root, "b1", "b1_post_fix"
                else:
                    root, family, variant = lazy_root, baseline_family, "baseline_0222b5c+lazy_param_patch"
                jobs.append(_job(
                    order=order, group=GROUP_HEAVY, task="T05", exp_id="T05_delta",
                    sub_experiment="delta", exp_slug="delta", data_file=T05_DELTA_FILE,
                    acceptance="delta", expected_outcome="handoff_success",
                    description="M2-lite Δ 扫描：B 先启动、A 延迟 Δ 启动；eager/lazy 租约与窗口边界",
                    code_family=family, code_variant=variant, code_root=root,
                    cell=f"delta={delta}", arm=arm, handoff_arm="direct", rounds=d_rounds,
                    hop1=hop1, hop2=hop2, punch_window=window, signal_timeout=signal_timeout,
                    start_delay_a=float(delta), start_delay_b=0.0, env=env,
                    job_slug=f"delta{delta:02d}_{arm}",
                ))
                order += 1

    # ---------------- T05 hop1 injection sweep ----------------
    if want("inject"):
        inject_map = getattr(args, "inject_rounds_map", None)
        # TTL=3 compression of the 45 s lease cliff (hop2=2 s, W=10 s).
        #   eager B-candidate age = hop1+hop2 -> only hop1=0 succeeds (0+2<3);
        #   lazy  B-candidate age = hop2, but A-candidate age = hop1 -> hop1=0,2
        #   succeed, hop1>=4 fails at B with E_NO_CANDIDATE (A candidate expired);
        #   A's later E_NO_PATH is downstream (earliest-error rule -> lease).
        # Frozen sample sizes (lead 2026-12-18 + boundary amendment):
        #   stage A: 0/10/30/60/120 x 1 + 2/4 x 2 per arm = 18
        #   stage B: 0/10/30/60 x 2 + 120 x 1 + 2/4 x 2 per arm = 26
        default_map = (
            {0: 2, 2: 2, 4: 2, 10: 2, 30: 2, 60: 2, 120: 1}
            if is_b
            else {0: 1, 2: 2, 4: 2, 10: 1, 30: 1, 60: 1, 120: 1}
        )
        rmap = inject_map or default_map
        inject_hops = getattr(args, "inject_hops", None) or [0, 2, 4, 10, 30, 60, 120]
        for hop1 in inject_hops:
            rounds = int(rmap.get(hop1, rmap.get(str(hop1), 1)))
            for arm, lazy in (("S0_serial", False), ("S1_lazy", True)):
                env = _base_env(3.0, lazy=lazy, early=False)
                hop2, window = 2.0, 10.0
                signal_timeout = max(hop1 + hop2 + window + 5.0, 15.0)
                if is_b:
                    root, family, variant = b1_root, "b1", "b1_post_fix"
                else:
                    root, family, variant = lazy_root, baseline_family, "baseline_0222b5c+lazy_param_patch"
                jobs.append(_job(
                    order=order, group=GROUP_HEAVY, task="T05", exp_id="T05_inject",
                    sub_experiment="inject", exp_slug="inject", data_file=T05_LEASE_FILE,
                    acceptance="inject", expected_outcome="handoff_success",
                    description=(
                        "延迟注入扫描（hop1=0/2/4/10/30/60/120 s，TTL=3 s 压缩，hop2=2 s，W=10 s）："
                        "eager 需 hop1+hop2<TTL；lazy 需 hop1<TTL 且 hop2<TTL（A 候选年龄=hop1）"
                    ),
                    code_family=family, code_variant=variant, code_root=root,
                    cell=f"hop1={hop1}", arm=arm, handoff_arm="direct", rounds=rounds,
                    hop1=float(hop1), hop2=hop2, punch_window=window,
                    signal_timeout=signal_timeout, start_delay_a=0.0, start_delay_b=0.0,
                    env=env, job_slug=f"inject_hop1_{hop1:03d}_{arm}",
                ))
                order += 1

    return jobs


# ---------------------------------------------------------------------------
# Worker
# ---------------------------------------------------------------------------
def _harness_failure_record(
    job: dict[str, Any],
    spec: RoundSpec,
    code_identity: dict[str, Any],
    stage: str,
    run_tag: str,
    exc: BaseException,
    cell_round: int,
) -> dict[str, Any]:
    t0 = time.time()
    detail = f"{type(exc).__name__}: {exc}"
    return {
        "exp_id": job["exp_id"],
        "round": int(cell_round),
        "arm": spec.arm,
        "topology": "loopback_delayed_file",
        "role_a": "initiator",
        "role_b": "responder",
        "nat_a": "none",
        "nat_b": "none",
        "filter_a": "none",
        "filter_b": "none",
        "email_a": "<mailbox-alice>",
        "email_b": "<mailbox-bob>",
        "code_commit": str(code_identity.get("commit") or "unknown"),
        "dep_versions": code_identity.get("dep_versions") or {},
        "ts_utc": utc_iso(t0),
        "clock_offset_ms": 0.0,
        "timestamps": {
            "a_bound": None, "b_bound": None, "a_sent": None, "b_sent": None,
            "a_peer_ready": None, "b_peer_ready": None, "a_first_p1": None,
            "b_first_p1": None, "a_punch_start": None, "b_punch_start": None,
            "a_quic_ready": None, "b_quic_ready": None, "quic_connected": None,
            "file_done": None, "fallback_decided": None,
        },
        "counters": {"msgs_sent_a": 0, "msgs_sent_b": 0, "p1_received": 0, "retries": 0},
        "ok": False,
        "error_code": "E_HARNESS",
        "failure_stage": "other",
        "fallback": False,
        "notes": f"harness exception before/within round: {detail[:200]}",
        "raw_files": [],
        "derived": {
            "task_id": job["task"],
            "sub_experiment": job["sub_experiment"],
            "stage": stage,
            "run_tag": run_tag,
            "code_variant": job["code_variant"],
            "cell": job["cell"],
            "cell_round": int(cell_round),
            "cell_label": job["cell"],
            "trial_label": job["trial_labels"][0] if job.get("trial_labels") else f"round-{cell_round:02d}",
            "handoff_arm": spec.handoff_arm,
            "env": dict(spec.env),
            "harness_exception": detail[:500],
            "harness_traceback_tail": traceback.format_exc().splitlines()[-6:],
            "p1_under_20": False,
        },
    }


def run_job(payload: dict[str, Any]) -> dict[str, Any]:
    """Execute all rounds of one job (top-level so spawned workers can import)."""
    job = payload["job"]
    archive_root = payload["archive_root"]
    stage = payload["stage"]
    run_tag = payload["run_tag"]
    code_identity = payload["code_identity"]
    tmp_root = Path(payload.get("tmp_root", DEFAULT_TMP_ROOT))
    archive = Archive(archive_root, stage, run_tag)
    records: list[dict[str, Any]] = []
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    rt = None
    meter = None
    setup_error: BaseException | None = None
    try:
        with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
            rt = load_runtime(job["code_root"])
            meter = install_p1_meter(rt)
    except BaseException as exc:  # noqa: BLE001
        setup_error = exc
        stderr_buf.write(traceback.format_exc())

    cert_dir = tmp_root / "certs" / f"{run_tag}-{os.getpid()}"
    exp_arg = dict(job)
    exp_arg["task_id"] = job["task"]
    for idx in range(int(job["rounds"])):
        trial_label = (
            job["trial_labels"][idx]
            if job.get("trial_labels") and idx < len(job["trial_labels"])
            else f"round-{idx:02d}"
        )
        spec = RoundSpec(
            round=idx,
            arm=job["arm"],
            handoff_arm=job["handoff_arm"],
            hop1=job["hop1"],
            hop2=job["hop2"],
            punch_window=job["punch_window"],
            signal_timeout=job["signal_timeout"],
            start_delay_a=job["start_delay_a"],
            start_delay_b=job["start_delay_b"],
            env=dict(job["env"]),
            replay_window=max(120.0, job["hop1"] + job["hop2"] + 60.0),
            handoff_timeout=10.0,
            client_only_probe_timeout=2.0,
            psk=secrets.token_bytes(32),
        )
        base_dir = tmp_root / f"{stage}-{job['job_slug']}-r{idx:02d}-{secrets.token_hex(4)}"
        base_dir.mkdir(parents=True, exist_ok=True)
        try:
            if setup_error is not None:
                raise setup_error
            with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                outcome = run_pair(rt, spec, meter, base_dir)
                timeline = extract_timeline(outcome)
                raw_files, raw_dir = write_round_raw(
                    archive,
                    task=job["task"],
                    exp_slug=job["exp_slug"],
                    job_slug=job["job_slug"],
                    cell_round=idx,
                    spec=spec,
                    outcome=outcome,
                    timeline=timeline,
                    env=spec.env,
                    extra_meta={
                        "exp_id": job["exp_id"],
                        "order": job["order"],
                        "cell": job["cell"],
                        "trial_label": trial_label,
                    },
                )
                rec = build_record(
                    exp=exp_arg,
                    spec=spec,
                    outcome=outcome,
                    timeline=timeline,
                    code_identity=code_identity,
                    stage=stage,
                    run_tag=run_tag,
                    raw_files=raw_files,
                    cell=job["cell"],
                    cell_round=idx,
                    env=spec.env,
                    extra_derived={
                        "order": int(job["order"]),
                        "job_slug": job["job_slug"],
                        "trial_label": trial_label,
                        "cell_label": job["cell"],
                    },
                )
        except BaseException as exc:  # noqa: BLE001
            stderr_buf.write(traceback.format_exc())
            rec = _harness_failure_record(job, spec, code_identity, stage, run_tag, exc, idx)
            rec["derived"]["trial_label"] = trial_label
        finally:
            shutil.rmtree(base_dir, ignore_errors=True)
        records.append(redact_obj(rec))

    # Write a job-level driver log and attach it to all records of this job.
    driver_log_path = (
        archive.task_dir(job["task"])
        / "raw"
        / stage
        / run_tag
        / job["exp_slug"]
        / job["job_slug"]
        / "driver.log"
    )
    log_text = "=== stdout ===\n" + stdout_buf.getvalue() + "\n=== stderr ===\n" + stderr_buf.getvalue()
    archive.write_text(driver_log_path, redact_text(log_text))
    rel_log = archive.rel_raw(job["task"], driver_log_path)
    for rec in records:
        if isinstance(rec.get("raw_files"), list):
            rec["raw_files"].append(rel_log)
    return {
        "order": int(job["order"]),
        "job_slug": job["job_slug"],
        "task": job["task"],
        "data_file": job["data_file"],
        "records": records,
        "driver_log": rel_log,
    }


# ---------------------------------------------------------------------------
# Execution
# ---------------------------------------------------------------------------
def _resolve_identity(stage: str, code_roots: dict[str, str], fallback_commit: str) -> dict[str, Any]:
    deps = dep_versions()
    if stage == "A":
        ident = {"commit": fallback_commit or "0222b5c", "head": None, "dirty": False}
    else:
        ident = git_code_identity(code_roots["b1"], fallback_commit=fallback_commit or "unknown")
    ident["dep_versions"] = deps
    return ident


def execute_jobs(
    jobs: list[dict[str, Any]],
    *,
    stage: str,
    run_tag: str,
    archive_root: str,
    code_identity: dict[str, Any],
    tmp_root: str = DEFAULT_TMP_ROOT,
    workers: int = 8,
    serial_all: bool = False,
    replace_stage: bool = False,
    verbose: bool = True,
) -> dict[str, Any]:
    """Run jobs in groups (serial first, then light/heavy pools), write data."""
    stage_id = STAGE_IDS[stage]
    os.makedirs(tmp_root, exist_ok=True)
    payload_base = {
        "archive_root": str(archive_root),
        "stage": stage_id,
        "run_tag": run_tag,
        "code_identity": code_identity,
        "tmp_root": tmp_root,
    }
    results: list[dict[str, Any]] = []
    groups = [(GROUP_SERIAL, 1), (GROUP_LIGHT, min(6, max(1, workers))), (GROUP_HEAVY, max(1, workers))]
    for group_name, group_workers in groups:
        group_jobs = [j for j in jobs if j["group"] == group_name]
        if not group_jobs:
            continue
        if verbose:
            print(
                f"[{stage_id}] group={group_name} jobs={len(group_jobs)} "
                f"workers={1 if (serial_all or group_name == GROUP_SERIAL) else group_workers}",
                flush=True,
            )
        if serial_all or group_name == GROUP_SERIAL or group_workers <= 1:
            for job in group_jobs:
                payload = dict(payload_base, job=job)
                res = run_job(payload)
                results.append(res)
                _progress(res, verbose)
        else:
            import multiprocessing as mp  # noqa: PLC0415

            ctx = mp.get_context("spawn")
            payloads = [dict(payload_base, job=job) for job in group_jobs]
            with ProcessPoolExecutor(max_workers=group_workers, mp_context=ctx) as pool:
                for res in pool.map(run_job, payloads):
                    results.append(res)
                    _progress(res, verbose)

    # Assemble records per data file, sorted by planned order / cell_round.
    by_file: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for res in results:
        key = (res["task"], res["data_file"])
        by_file.setdefault(key, []).extend(res["records"])
    archive = Archive(archive_root, stage_id, run_tag)
    written: dict[str, Any] = {}
    for (task, filename), recs in sorted(by_file.items()):
        recs.sort(key=lambda r: (int((r.get("derived") or {}).get("order", 0)), int((r.get("derived") or {}).get("cell_round", 0))))
        path = archive.append_stage_records(task, filename, recs, replace_stage=replace_stage)
        written[f"{task}/{filename}"] = {"rows_written": len(recs), "path": str(path)}
        if verbose:
            print(f"[{stage_id}] wrote {len(recs)} rows -> {task}/{filename}", flush=True)
    return {"stage": stage_id, "run_tag": run_tag, "jobs": len(jobs), "written": written}


def _progress(res: dict[str, Any], verbose: bool) -> None:
    if not verbose:
        return
    recs = res.get("records") or []
    if not recs:
        return
    r0 = recs[0]
    d = r0.get("derived") or {}
    ok_n = sum(1 for r in recs if r.get("ok"))
    p1s = [int((r.get("derived") or {}).get("p1_handled_handoff", 0)) for r in recs]
    print(
        f"  job={res['job_slug']} n={len(recs)} ok={ok_n}/{len(recs)} "
        f"p1_handoff={p1s} states={[r.get('error_code') for r in recs]}",
        flush=True,
    )
