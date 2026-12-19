"""Record construction, desensitization and archive writing for T00/T05.

All archived data follows ``schemas/new_round_record.schema.json``; raw event
logs are desensitized before being placed under ``Txx/raw/``.  No real
mailboxes, IPs, credentials or paths are written to archived files.
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import re
import time
from pathlib import Path
from typing import Any

from .runtime import RoundSpec

T00_DIRNAME = "T00_P1_前置修复与_handoff_重测"
T05_DIRNAME = "T05_E-LEASE_窗口_+_M2-lite_Δ_扫描"
TASK_DIRS = {"T00": T00_DIRNAME, "T05": T05_DIRNAME}

# --- redaction -------------------------------------------------------------
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_PATH_RULES = (
    (re.compile(r"/tmp/sp_t00t05[^\s\"',;)\]]*"), "<exp-tmp-path>"),
    (re.compile(r"/tmp/sp_b1_base_lazy[^\s\"',;)\]]*"), "<code-root-A>"),
    (re.compile(r"/tmp/sp_b1_base[^\s\"',;)\]]*"), "<code-root-A>"),
    (re.compile(r"/home/Yuxiang/Desktop/Workspace4DSH[^\s\"',;)\]]*"), "<workspace-path>"),
    (re.compile(r"/home/Yuxiang[^\s\"',;)\]]*"), "<home-path>"),
    (re.compile(r"/tmp/[^\s\"',;)\]]*"), "<tmp-path>"),
)
_SECRET_KEY_HINTS = ("psk", "password", "passwd", "token", "secret", "credential", "private_key")


def expected_outcome_for(sub_experiment: str, arm: str, cell: str) -> str:
    """Pre-registered expected outcome per (sub-experiment, arm, cell).

    Values:
      - ``handoff_success``: expected functional handoff success;
      - ``lease_failure_expected``: expected failure at lease stage
        (primary E_NO_CANDIDATE; B-first for inject hop1>=4);
      - ``no_fake_connected``: expected B stop before A punch, A rejects
        stale P1 and does NOT report quic_ready (stale control);
      - ``storm_under_20``: expected handoff functional success with
        p1_handled_handoff<20 and p1_total_observed<20.
    """
    sub = str(sub_experiment)
    if sub == "storm":
        return "storm_under_20"
    if sub == "handoff":
        return "handoff_success"
    if sub == "window":
        return "no_fake_connected" if "listen5" in str(cell) else "handoff_success"
    if sub == "lazy":
        return "lease_failure_expected" if arm == "S0_serial" else "handoff_success"
    if sub == "delta":
        if arm == "S0_serial" and str(cell) != "delta=0":
            return "lease_failure_expected"
        return "handoff_success"
    if sub == "inject":
        m = re.search(r"hop1=(\d+)", str(cell))
        hop1 = int(m.group(1)) if m else 0
        if hop1 == 0:
            return "handoff_success"
        if hop1 == 2:
            return "lease_failure_expected" if arm == "S0_serial" else "handoff_success"
        return "lease_failure_expected"
    return "handoff_success"


def expected_met_for(
    expected_outcome: str,
    *,
    ok: bool,
    primary_error: str | None,
    failure_stage: str | None,
    fake_connected: bool,
    stale_setup_effective: bool,
) -> bool:
    if expected_outcome == "no_fake_connected":
        return (not fake_connected) and stale_setup_effective
    if expected_outcome == "lease_failure_expected":
        return (
            (not ok)
            and primary_error == "E_NO_CANDIDATE"
            and failure_stage == "lease"
        )
    # handoff_success / storm_under_20
    return bool(ok)


def redact_text(text: str) -> str:
    out = str(text)
    for pattern, replacement in _PATH_RULES:
        out = pattern.sub(replacement, out)

    def _ip(match: re.Match) -> str:
        val = match.group(0)
        if val.startswith("127.") or val == "0.0.0.0":
            return "<loopback>"
        return "<ip>"

    out = _IPV4_RE.sub(_ip, out)
    out = _EMAIL_RE.sub("<mailbox>", out)
    return out


def redact_obj(value: Any, key: str = "") -> Any:
    if isinstance(value, dict):
        return {str(k): redact_obj(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_obj(v, key) for v in value]
    if isinstance(value, (bytes, bytearray)):
        return f"<{len(value)} bytes>"
    if key and any(hint in key.lower() for hint in _SECRET_KEY_HINTS):
        return "***"
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            return None
        return round(value, 6)
    return value


def utc_iso(ts: float | None = None) -> str:
    dt = _dt.datetime.fromtimestamp(ts if ts is not None else time.time(), tz=_dt.timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def utc_compact(ts: float | None = None) -> str:
    dt = _dt.datetime.fromtimestamp(ts if ts is not None else time.time(), tz=_dt.timezone.utc)
    return dt.strftime("%Y%m%dT%H%M%SZ")


# --- archive ---------------------------------------------------------------
class Archive:
    def __init__(self, archive_root: str | Path, stage: str, run_tag: str):
        self.root = Path(archive_root)
        self.stage = stage
        self.run_tag = run_tag
        self.task_dirs = {task: self.root / dirname for task, dirname in TASK_DIRS.items()}
        for task_dir in self.task_dirs.values():
            for sub in ("data", "raw", "derived"):
                (task_dir / sub).mkdir(parents=True, exist_ok=True)

    def task_dir(self, task: str) -> Path:
        return self.task_dirs[task]

    def raw_dir(self, task: str, exp_slug: str, job_slug: str, round_label: str) -> Path:
        path = (
            self.task_dirs[task]
            / "raw"
            / self.stage
            / self.run_tag
            / exp_slug
            / job_slug
            / round_label
        )
        path.mkdir(parents=True, exist_ok=True)
        return path

    def rel_raw(self, task: str, path: Path) -> str:
        return Path(path).relative_to(self.task_dirs[task] / "raw").as_posix()

    def write_text(self, path: Path, text: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f".{path.name}.{time.time_ns()}.tmp")
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, path)

    def write_json(self, path: Path, obj: Any) -> None:
        self.write_text(path, json.dumps(redact_obj(obj), ensure_ascii=False, indent=2) + "\n")

    def write_jsonl(self, path: Path, rows: list[dict[str, Any]]) -> None:
        lines = [json.dumps(redact_obj(row), ensure_ascii=False) for row in rows]
        self.write_text(path, "\n".join(lines) + ("\n" if lines else ""))

    def append_stage_records(
        self,
        task: str,
        filename: str,
        records: list[dict[str, Any]],
        *,
        replace_stage: bool = False,
    ) -> Path:
        """Append *records* to ``Txx/data/<filename>``, assigning unique rounds.

        Existing rows of other stages are preserved.  With ``replace_stage``
        only rows of the current stage are replaced; otherwise rows with the
        same ``run_tag`` are replaced (idempotent reruns) and new run tags are
        appended.  All rows (including failures) are kept.
        """
        path = self.task_dirs[task] / "data" / filename
        existing: list[dict[str, Any]] = []
        if path.exists():
            for line in path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                derived = row.get("derived") or {}
                if replace_stage and derived.get("stage") == self.stage:
                    continue
                if not replace_stage and derived.get("run_tag") == self.run_tag:
                    continue
                existing.append(row)
        existing_rounds = [int(r.get("round", -1)) for r in existing if isinstance(r.get("round"), int)]
        start_round = (max(existing_rounds) + 1) if existing_rounds else 0
        new_rows = []
        for idx, rec in enumerate(records):
            rec = dict(rec)
            rec["round"] = start_round + idx
            new_rows.append(rec)
        all_rows = existing + new_rows
        lines = [json.dumps(redact_obj(row), ensure_ascii=False) for row in all_rows]
        tmp = path.with_name(f".{path.name}.{time.time_ns()}.tmp")
        tmp.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
        os.replace(tmp, path)
        return path


def redact_session_log(path: Path, dest: Path) -> int:
    """Copy a JsonlLogger file to *dest* with paths/IPs/emails redacted."""
    count = 0
    if not path.exists():
        return 0
    lines: list[str] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        raw = raw.strip()
        if not raw:
            continue
        try:
            rec = json.loads(raw)
        except json.JSONDecodeError:
            lines.append(redact_text(raw))
            count += 1
            continue
        lines.append(json.dumps(redact_obj(rec), ensure_ascii=False, sort_keys=True))
        count += 1
    dest.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return count


def _session_log_name(log_dir: Path, name: str) -> Path:
    return Path(log_dir) / f"{name}.jsonl"


def write_round_raw(
    archive: Archive,
    *,
    task: str,
    exp_slug: str,
    job_slug: str,
    cell_round: int,
    spec: RoundSpec,
    outcome: dict[str, Any],
    timeline: dict[str, Any],
    env: dict[str, str],
    extra_meta: dict[str, Any] | None = None,
) -> tuple[list[str], Path]:
    """Write desensitized raw artifacts for one round; return (raw_files, dir)."""
    raw_dir = archive.raw_dir(task, exp_slug, job_slug, f"round-{cell_round:02d}")
    t0 = float(outcome["t0"])
    events = outcome["events"]
    for side, name in (("A", spec.name_a), ("B", spec.name_b)):
        rows = []
        for t, ev_side, kind, payload in events:
            if ev_side != side:
                continue
            rows.append(
                {
                    "t_wall": round(float(t), 6),
                    "t_rel": round(float(t) - t0, 3),
                    "side": side,
                    "kind": kind,
                    "payload": redact_obj(payload),
                }
            )
        archive.write_jsonl(raw_dir / f"{name}.events.jsonl", rows)
    # Redacted copies of the session's own JSONL log
    for side, name in (("A", spec.name_a), ("B", spec.name_b)):
        log_path = _session_log_name(outcome["log_dirs"][side], name)
        redact_session_log(log_path, raw_dir / f"{name}.sessionlog.jsonl")
    # Channel metadata only (no blobs)
    ch_rows = []
    for rec in outcome["transcript"]:
        item = dict(rec)
        if "t" in item:
            item["t_rel"] = round(float(item.pop("t")) - t0, 3)
        if "sent_at" in item and item["sent_at"] is not None:
            item["sent_rel"] = round(float(item.pop("sent_at")) - t0, 3)
        if "visible_at" in item and item["visible_at"] is not None:
            item["visible_rel"] = round(float(item.pop("visible_at")) - t0, 3)
        ch_rows.append(item)
    archive.write_jsonl(raw_dir / "channel.jsonl", ch_rows)
    meta = {
        "t0": t0,
        "t0_utc": utc_iso(t0),
        "task": task,
        "stage": archive.stage,
        "run_tag": archive.run_tag,
        "exp_slug": exp_slug,
        "job_slug": job_slug,
        "cell_round": cell_round,
        "spec": {
            "arm": spec.arm,
            "handoff_arm": spec.handoff_arm,
            "hop1_s": spec.hop1,
            "hop2_s": spec.hop2,
            "punch_window_s": spec.punch_window,
            "signal_timeout_s": spec.signal_timeout,
            "start_delay_a_s": spec.start_delay_a,
            "start_delay_b_s": spec.start_delay_b,
            "replay_window_s": spec.resolved_replay_window(),
            "imap_poll_interval_s": spec.imap_poll_interval,
            "handoff_timeout_s": spec.handoff_timeout,
            "client_only_probe_timeout_s": spec.client_only_probe_timeout,
        },
        "env": dict(env),
        "rc": outcome["rc"],
        "exceptions": outcome["exceptions"],
        "timed_out": outcome["timed_out"],
        "handoff": outcome["handoff"],
        "meter": outcome["meter"],
        "session_state": outcome["session_state"],
        "channel_stats": outcome["channel_stats"],
        "timeline_summary": {
            "mock": "see data JSONL for canonical timestamps",
            "errors": timeline["errors"],
            "fake_connected": timeline["fake_connected"],
            "stale_p1_lower_bound_s": timeline["stale_p1_lower_bound_s"],
            "hop1_observed_s": timeline["hop1_observed_s"],
            "hop2_observed_s": timeline["hop2_observed_s"],
        },
    }
    if extra_meta:
        meta.update(extra_meta)
    archive.write_json(raw_dir / "meta.json", meta)
    raw_files = [
        archive.rel_raw(task, raw_dir / f"{spec.name_a}.events.jsonl"),
        archive.rel_raw(task, raw_dir / f"{spec.name_b}.events.jsonl"),
        archive.rel_raw(task, raw_dir / f"{spec.name_a}.sessionlog.jsonl"),
        archive.rel_raw(task, raw_dir / f"{spec.name_b}.sessionlog.jsonl"),
        archive.rel_raw(task, raw_dir / "channel.jsonl"),
        archive.rel_raw(task, raw_dir / "meta.json"),
    ]
    return raw_files, raw_dir


# --- record construction ---------------------------------------------------
def _pick_primary_error(timeline: dict[str, Any]) -> tuple[str | None, str | None]:
    errors = timeline["errors"]
    rc = timeline["rc"]
    a_errs = [e for e in errors if e["side"] == "A"]
    b_errs = [e for e in errors if e["side"] == "B"]
    if a_errs or b_errs:
        # Prefer the earliest observed error: it is the root cause (e.g. B's
        # E_NO_CANDIDATE when A's candidate expired), later errors are
        # downstream consequences (e.g. A's E_NO_PATH after B already exited).
        timed = [e for e in errors if e.get("t") is not None]
        if timed:
            err = min(timed, key=lambda e: float(e["t"]))
        elif rc.get("A") not in (0, None) and a_errs:
            err = a_errs[-1]
        elif rc.get("B") not in (0, None) and b_errs:
            err = b_errs[-1]
        elif a_errs:
            err = a_errs[-1]
        else:
            err = b_errs[-1]
        return str(err["code"]), None
    handoff = timeline["handoff"]
    if handoff.get("attempted"):
        if not handoff.get("t_connected"):
            return "E_QUIC", None
        return "E_HANDOFF_MSG", None
    return "E_FAILED", None


def _failure_stage(primary_error: str, spec: RoundSpec, timeline: dict[str, Any]) -> str:
    if primary_error == "E_NO_CANDIDATE":
        return "lease"
    if primary_error == "E_NO_PATH":
        stale = float(timeline.get("stale_p1_lower_bound_s") or 0.0)
        if stale > 0.0 or spec.hop2 >= spec.punch_window:
            return "window"
        return "punch"
    if primary_error in ("E_QUIC",):
        return "quic"
    if primary_error in ("E_HANDOFF", "E_HANDOFF_MSG"):
        return "handoff"
    if primary_error in ("E_AUTH", "E_KEY_EXCHANGE"):
        return "auth"
    if primary_error in ("E_SIGNAL_TIMEOUT", "E_REPLAY"):
        return "signal"
    if primary_error == "E_P1_STORM":
        return "p1"
    if primary_error == "E_FAILED":
        return "other"
    return "other"


def _guard_numbers(p1_stats: dict[str, Any]) -> dict[str, int]:
    out: dict[str, int] = {}
    for key in ("sent", "received", "accepted", "echoed", "rejected", "duplicates"):
        try:
            out[key] = int(p1_stats.get(key, 0) or 0)
        except (TypeError, ValueError):
            out[key] = 0
    return out


def build_record(
    *,
    exp: dict[str, Any],
    spec: RoundSpec,
    outcome: dict[str, Any],
    timeline: dict[str, Any],
    code_identity: dict[str, Any],
    stage: str,
    run_tag: str,
    raw_files: list[str],
    cell: str,
    cell_round: int,
    env: dict[str, str],
    extra_derived: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build one schema-conformant round record."""
    t0 = float(outcome["t0"])
    acceptance = exp.get("acceptance", "handoff")
    functional_ok = bool(timeline["session_ok"] and timeline["handoff_ok"])
    p1_handoff = int(timeline["p1_handoff"])
    p1_total = int(timeline["p1_total_observed"])
    p1_handoff_under_20 = p1_handoff < 20
    p1_total_under_20 = p1_total < 20
    p1_under_20 = p1_handoff_under_20 and p1_total_under_20
    stale_lb = float(timeline["stale_p1_lower_bound_s"] or 0.0)
    stale_setup_effective = bool(stale_lb > 0.0)

    ok = functional_ok
    primary_error: str | None = None
    failure_stage: str | None = None
    if acceptance == "storm":
        ok = functional_ok and p1_under_20
        if functional_ok and not p1_under_20:
            primary_error = "E_P1_STORM"
            failure_stage = "p1"
        elif not functional_ok:
            primary_error, _ = _pick_primary_error(timeline)
            if primary_error == "E_FAILED" and timeline["handoff"].get("attempted"):
                primary_error = "E_QUIC"
            failure_stage = _failure_stage(primary_error or "", spec, timeline)
    elif not ok:
        primary_error, _ = _pick_primary_error(timeline)
        if primary_error == "E_FAILED" and timeline["handoff"].get("attempted"):
            primary_error = "E_QUIC"
        failure_stage = _failure_stage(primary_error or "", spec, timeline)

    expected_outcome = expected_outcome_for(exp["sub_experiment"], spec.arm, cell)
    expected_met = expected_met_for(
        expected_outcome,
        ok=ok,
        primary_error=primary_error,
        failure_stage=failure_stage,
        fake_connected=bool(timeline["fake_connected"]),
        stale_setup_effective=stale_setup_effective,
    )

    # counters: measured values only; method recorded in derived
    p1_stats_a = timeline.get("p1_stats_a") or {}
    p1_stats_b = timeline.get("p1_stats_b") or {}
    guard_a = _guard_numbers(p1_stats_a)
    guard_b = _guard_numbers(p1_stats_b)
    guard_handoff = timeline.get("p1_guard_handoff") or {}
    counter_method = "raw_observed"
    p1_echoed: int | None = None
    p1_sent: int | None = None
    if guard_a.get("sent", 0) or guard_b.get("sent", 0) or guard_handoff.get("echoed", 0):
        p1_sent = guard_a.get("sent", 0) + guard_b.get("sent", 0) + int(guard_handoff.get("sent", 0) or 0)
        p1_echoed = (
            guard_a.get("echoed", 0)
            + guard_b.get("echoed", 0)
            + int(guard_handoff.get("echoed", 0) or 0)
        )
        counter_method = "guard_stats+raw_observed"
    elif exp.get("code_family") == "baseline":
        # Baseline echoes every accepted P1 unconditionally; observed P1 is
        # therefore a close proxy for echoed P1 (documented, not guard-measured).
        p1_echoed = int(timeline["p1_total_observed"])
        counter_method = "baseline_observed_proxy"
    counters: dict[str, Any] = {
        "msgs_sent_a": int(timeline["msgs_sent_a"]),
        "msgs_sent_b": int(timeline["msgs_sent_b"]),
        "p1_received": int(timeline["p1_total_observed"]),
        "retries": 0,
    }
    if p1_sent is not None:
        counters["p1_sent"] = int(p1_sent)
    if p1_echoed is not None:
        counters["p1_echoed"] = int(p1_echoed)

    timestamps = {k: (round(float(v), 6) if isinstance(v, (int, float)) else None) for k, v in timeline["timestamps"].items()}
    params = {
        "hop1_s": spec.hop1,
        "hop2_s": spec.hop2,
        "punch_window_s": spec.punch_window,
        "signal_timeout_s": spec.signal_timeout,
        "start_delay_a_s": spec.start_delay_a,
        "start_delay_b_s": spec.start_delay_b,
        "replay_window_s": spec.resolved_replay_window(),
        "handoff_arm": spec.handoff_arm,
        "lease_ttl_s": _env_float(env, "P2P_LEASE_TTL"),
        "lazy_refresh": env.get("P2P_LAZY_REFRESH", "0") in ("1", "true", "yes", "on"),
        "early_probe": env.get("P2P_EARLY_PROBE", "0") in ("1", "true", "yes", "on"),
        "p1_freshness_s": _env_float(env, "P2P_P1_FRESHNESS"),
        "p1_rate_limit_s": _env_float(env, "P2P_P1_RATE_LIMIT"),
        "responder_listen_s": _env_float(env, "P2P_RESPONDER_LISTEN"),
    }
    derived: dict[str, Any] = {
        "task_id": exp.get("task_id", exp.get("task")),
        "sub_experiment": exp["sub_experiment"],
        "stage": stage,
        "run_tag": run_tag,
        "code_variant": exp.get("code_variant", ""),
        "code_commit": code_identity.get("commit"),
        "code_head": code_identity.get("head"),
        "code_dirty": bool(code_identity.get("dirty")),
        "harness_dirty": bool(code_identity.get("harness_dirty", False)),
        "cell": cell,
        "cell_round": int(cell_round),
        "handoff_arm": spec.handoff_arm,
        "env": dict(env),
        "params": params,
        "acceptance": acceptance,
        "expected_outcome": expected_outcome,
        "expected_met": bool(expected_met),
        "session_ok": bool(timeline["session_ok"]),
        "handoff_ok": bool(timeline["handoff_ok"]),
        "functional_ok": functional_ok,
        "p1_under_20": bool(p1_under_20),
        "p1_handoff_under_20": bool(p1_handoff_under_20),
        "p1_total_under_20": bool(p1_total_under_20),
        "fake_connected": bool(timeline["fake_connected"]),
        "stale_p1_lower_bound_s": stale_lb,
        "stale_setup_effective": stale_setup_effective,
        "side_rc": timeline["rc"],
        "side_errors": [
            {"side": e["side"], "code": e["code"], "detail": e.get("detail", ""), "t_rel": round(e["t"] - t0, 3) if e.get("t") is not None else None}
            for e in timeline["errors"]
        ],
        "a_handoff": bool(timeline["handoff"].get("a_handoff")),
        "b_handoff": bool(timeline["handoff"].get("b_handoff")),
        "early_used_a": bool(timeline["early_used_a"]),
        "early_used_b": bool(timeline["early_used_b"]),
        "timestamps_rel": timeline["timestamps_rel"],
        "session_wall_s": timeline["session_wall_s"],
        "timed_out": bool(timeline["timed_out"]),
        "hop1_injected_s": spec.hop1,
        "hop2_injected_s": spec.hop2,
        "hop1_observed_s": timeline["hop1_observed_s"],
        "hop2_observed_s": timeline["hop2_observed_s"],
        "msgs_sent_a": int(timeline["msgs_sent_a"]),
        "msgs_sent_b": int(timeline["msgs_sent_b"]),
        "msgs_observed_a": int(timeline["msgs_observed_a"]),
        "msgs_observed_b": int(timeline["msgs_observed_b"]),
        "p1_handled_handoff": p1_handoff,
        "p1_handled_client": int(timeline["p1_handoff_client"]),
        "p1_handled_server": int(timeline["p1_handoff_server"]),
        "p1_handled_bytes": int(timeline["p1_handoff_bytes"]),
        "p1_session_rx": int(timeline["p1_session_rx"]),
        "p1_total_observed": int(timeline["p1_total_observed"]),
        "p1_guard_handoff": guard_handoff,
        "p1_stats_a": guard_a,
        "p1_stats_b": guard_b,
        "counter_method": counter_method,
        "handoff": timeline["handoff"],
        "channel": timeline["channel_stats"],
    }
    if extra_derived:
        derived.update(extra_derived)
    if exp.get("description"):
        derived["description"] = exp["description"]

    notes = (
        f"{exp.get('description', exp['exp_id'])}; stage={stage}; arm={spec.arm}; "
        f"hop1={spec.hop1}s hop2={spec.hop2}s W={spec.punch_window}s "
        f"TTL={params['lease_ttl_s']}s delta_A={spec.start_delay_a}s "
        f"handoff_arm={spec.handoff_arm}; loopback delayed file channel; no real mailbox."
    )
    return {
        "exp_id": exp["exp_id"],
        "round": int(cell_round),  # reassigned globally by Archive.append_stage_records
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
        "timestamps": timestamps,
        "counters": counters,
        "ok": bool(ok),
        "error_code": primary_error,
        "failure_stage": failure_stage,
        "fallback": False,
        "notes": notes,
        "raw_files": list(raw_files),
        "derived": derived,
    }


def _env_float(env: dict[str, str], key: str, default: float | None = None) -> float | None:
    raw = env.get(key)
    if raw is None:
        return default
    try:
        return float(raw)
    except (TypeError, ValueError):
        return default
