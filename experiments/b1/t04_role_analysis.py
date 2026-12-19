#!/usr/bin/env python3
"""T04 E-ROLE role-reversal analysis (new defaults, T02 formal + T04 S0 add-on).

Read-only analysis of the T04 preferred-plan JSONL inputs:

* ``T02_formal_real_lan`` (163->126 favourable arm: S0 10 + M1b 20)
* ``T02_formal_cloud``    (126->163 reversal arm: M1b 12; read-only reuse)
* ``T04_S0_addon``        (126->163 reversal arm: S0 8; T04 new emails)
* ``T02_formal_home``     (optional; budget accounting only, never in role tables)

The script never sends mail, logs into a mailbox, deploys, modifies the input
files, or reads legacy T01/T02/old-matrix data.  It writes:

* ``<out-data>``                    merged read-only role_rounds.jsonl
* ``<out-dir>/<prefix>.json``       machine-readable summary (deterministic)
* ``<out-dir>/<prefix>.md``         human-readable report
* ``<out-dir>/role_rounds_meta.json`` input/output hashes + row accounting

Protocol basis (frozen; not re-tuned here):
* T04 PROTOCOL §2.1 / §2.4 / §2.9:
  - H1 role asymmetry: reversal ``saving_pct <= 40%`` OR ``saving_s <= 3.0 s``
    AND reversal M1b e2e P50 ``>= 5 s``; favourable control ``>= 70%`` makes it
    stronger; reversal ``saving_pct >= 70%`` OR M1b P50 ``<= 3 s`` refutes H1;
    the middle is boundary/uncertain.
  - H2 new-default stable cloud reversal: reversal M1b success ``>= 90%``
    (>= 11/12), emails=1 ``>= 75%`` (>= 9/12), fallback rounds succeed
    (``fallback_ok == fallback_n``; no fallback -> N/A), F3 fallback e2e
    (below), hit/early P1 ``< 20``, ``E_MSG_TIMEOUT == 0``.  Success ``< 75%``
    OR emails=1 ``< 50%`` refutes H2.
  - H3: three-factor role rule (initiator reachable / sender reliable /
    responder inbox fast), favourable-vs-reversal saving contrast, decision
    table old-vs-new; no extrapolation beyond this pair/new defaults.
* T02 PROTOCOL §12.5 F3 (lead-approved): if fallback rounds exist,
  ``fallback_p50 <= s0_p50 + max(1.5, grace_effective_p50) + 0.5`` where
  ``s0_p50`` is the in-data T04 S0 (8 rounds) and ``grace_effective_p50`` is
  the median of fallback rounds' ``derived.m1b.grace_effective_s`` (a missing
  value defaults to 1.5).  ``fallback_ok == fallback_n`` is required for H2;
  no fallback -> F3 N/A.
* T02 formal cloud criteria (§12.5) are reported separately/layered; they do
  not overwrite T04 H1/H2/H3 and T04 H2 does not overwrite T02 criteria.

Conventions:
* e2e = ``derived.e2e_quic_s`` on ``ok`` rounds; quantiles are conditional on
  ok and report their own n.  Failures/fallbacks remain in every attempt
  denominator; success and emails=1 use all attempts (Wilson 95%).
* P1 = ``counters.p1_wire_est`` or ``p1_sent + p1_echoed``; threshold ``< 20``
  applies to M1a/early and M1b hit/early rounds; fallback P1 is reported
  separately (never silently dropped).
* Evidence: ``both`` follows analyze.py's M1b semantics (pcap + event/watcher).
  It is parsed from raw pcap when available (auto-resolved from
  ``derived.raw_secret_files`` under ``<raw-archive>/T02`` / ``<raw-archive>/T04`` or via
  ``--raw-dir``); otherwise a clearly-labelled JSONL-only proxy is reported
  and ``both`` stays unavailable instead of being fabricated.
* Bootstrap: within-arm nonparametric resampling, B=10000, seed=20261220,
  percentile 95% CI; M1b-S0 median diff and saving_s/saving_pct CIs.
* Deterministic output: no wall-clock timestamp unless ``--generated-at`` is
  passed (fixed string) or ``--generated-at auto`` is explicitly requested.
* No P99 / higher quantiles (n is small); no strong significance claims.

Examples
--------
::

  PY=<repo-root>/.venv/bin/python
  T02='.../<new-experiment-data>/T02'
  T04='.../<new-experiment-data>/T04'
  $PY experiments/b1/t04_role_analysis.py \
    --real-lan "$T02/data/T02_m1b_rounds_formal_real_lan.jsonl" \
    --cloud "$T02/data/T02_m1b_rounds_formal_cloud.jsonl" \
    --s0-addon "$T04/data/T04_role_rounds_rev_S0_126to163_addon.jsonl" \
    --home "$T02/data/T02_m1b_rounds_formal_home.jsonl" \
    --out-data "$T04/data/role_rounds.jsonl" \
    --out-dir "$T04/derived/role_new" --prefix T04_role_summary \
    --seed 20261220 --boot 10000 --prior-real 150 --cap 300
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import random
import statistics as st
import sys
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

try:  # pragma: no cover - zoneinfo is stdlib on the supported Python
    from zoneinfo import ZoneInfo

    LOCAL_TZ = ZoneInfo("Asia/Shanghai")
except Exception:  # pragma: no cover
    LOCAL_TZ = timezone(timedelta(hours=8))

# ---------------------------------------------------------------------------
# constants
# ---------------------------------------------------------------------------
SCHEMA_VERSION = "t04_role_analysis.v1"
ROLE_ROUNDS_META_VERSION = "t04_role_rounds_meta.v1"

DEFAULT_SEED = 20261220
DEFAULT_BOOT = 10000
DEFAULT_PRIOR_REAL = 150
DEFAULT_CAP = 300
Z95 = 1.959963984540054

WORKSPACE = Path(
    os.environ.get("B1_WORKSPACE", str(Path.home() / "Desktop" / "<workspace>"))
)
SECRET_RAW_ROOT = WORKSPACE / "<raw-archive>"
RAW_BASES = (
    SECRET_RAW_ROOT / "T02",
    SECRET_RAW_ROOT / "T04",
    SECRET_RAW_ROOT / "T01",
)

# H1 thresholds (T04 PROTOCOL §2.1)
H1_SAVING_PCT_MAX = 40.0
H1_SAVING_S_MAX = 3.0
H1_M1B_P50_MIN = 5.0
H1_FAVORABLE_CONTROL_PCT_MIN = 70.0
H1_NEG_SAVING_PCT = 70.0
H1_NEG_M1B_P50_MAX = 3.0

# H2 thresholds (T04 PROTOCOL §2.1) and T02 §12.5 F3
H2_SUCCESS_MIN_RATE = 0.90
H2_EMAILS1_MIN_RATE = 0.75
H2_NEG_SUCCESS_MAX_RATE = 0.75
H2_NEG_EMAILS1_MAX_RATE = 0.50
F3_GRACE_FLOOR_S = 1.5
F3_MARGIN_S = 0.5
F3_GRACE_FALLBACK_DEFAULT_S = 1.5
P1_THRESHOLD = 20

# T02 §12.5 layered criteria (new-default formal data; thresholds from protocol)
T02_CLOUD_SUCCESS_MIN_RATE = 0.90
T02_REAL_LAN_EMAILS1_MIN_RATE = 0.90
T02_REAL_LAN_SUCCESS_MIN_RATE = 0.90
T02_REAL_LAN_E2E_MARGIN_S = 1.0
T02_EVIDENCE_MIN_RATE = 0.90

EPS = 1e-9

REQUIRED_FIELDS = (
    "run_id",
    "round",
    "arm",
    "topology",
    "ok",
    "timestamps",
    "counters",
    "derived",
)
RECOMMENDED_FIELDS = ("exp_id", "ts_utc", "role_a", "role_b")
KNOWN_ARMS = ("S0_serial", "M1a_early", "M1b_one_delivery")
M1B_ARM = "M1b_one_delivery"
S0_ARM = "S0_serial"
M1A_ARM = "M1a_early"
KNOWN_CLASSIFICATIONS = ("hit_single", "fallback_two", "early_but_fallback", "failed")

# Files the analyser must never overwrite (old T04 tables / old T02 data).
PROTECTED_BASENAMES = {
    "t04_role_tables.json",
    "t04_role_tables.md",
    "old_matrix_reanalysis.jsonl",
    "t04_reanalyze.py",
    "t02_m1b_rounds_lan.jsonl",
    "t02_m1b_rounds_real_lan.jsonl",
    "t02_m1b_rounds_home.jsonl",
    "t02_m1b_rounds_cloud.jsonl",
    "t01_m1a_rounds_real_lan.jsonl",
}
PROTECTED_BASENAME_PREFIXES = ("t04_role_tables",)


@dataclass(frozen=True)
class SourceSpec:
    key: str
    role_source: str
    expected_file: str
    role_direction: str
    role_arm: str
    expected_arms: Mapping[str, int]
    expected_topologies: tuple[str, ...]
    expected_rows: int
    emails_range: tuple[int, int]
    senders: Mapping[str, str]
    in_role_rounds: bool
    in_role_tables: bool
    budget_only: bool
    required: bool


SOURCE_SPECS: dict[str, SourceSpec] = {
    "real_lan": SourceSpec(
        key="real_lan",
        role_source="T02_formal_real_lan",
        expected_file="T02_m1b_rounds_formal_real_lan.jsonl",
        role_direction="163->126",
        role_arm="favorable",
        expected_arms={S0_ARM: 10, M1B_ARM: 20},
        expected_topologies=("LAN_real_mail",),
        expected_rows=30,
        emails_range=(40, 60),
        senders={"A": "163", "B": "126"},
        in_role_rounds=True,
        in_role_tables=True,
        budget_only=False,
        required=True,
    ),
    "cloud": SourceSpec(
        key="cloud",
        role_source="T02_formal_cloud",
        expected_file="T02_m1b_rounds_formal_cloud.jsonl",
        role_direction="126->163",
        role_arm="reversal",
        expected_arms={M1B_ARM: 12},
        expected_topologies=("cloud_to_home",),
        expected_rows=12,
        emails_range=(12, 24),
        senders={"A": "126", "B": "163"},
        in_role_rounds=True,
        in_role_tables=True,
        budget_only=False,
        required=True,
    ),
    "s0_addon": SourceSpec(
        key="s0_addon",
        role_source="T04_S0_addon",
        expected_file="T04_role_rounds_rev_S0_126to163_addon.jsonl",
        role_direction="126->163",
        role_arm="reversal",
        expected_arms={S0_ARM: 8},
        expected_topologies=("cloud_to_home",),
        expected_rows=8,
        emails_range=(16, 16),
        senders={"A": "126", "B": "163"},
        in_role_rounds=True,
        in_role_tables=True,
        budget_only=False,
        required=True,
    ),
    "home": SourceSpec(
        key="home",
        role_source="T02_formal_home",
        expected_file="T02_m1b_rounds_formal_home.jsonl",
        role_direction="163->126",
        role_arm="favorable",
        expected_arms={M1B_ARM: 12},
        expected_topologies=("home_to_cloud_fallback",),
        expected_rows=12,
        emails_range=(12, 24),
        senders={"A": "163", "B": "126"},
        in_role_rounds=False,
        in_role_tables=False,
        budget_only=True,
        required=False,
    ),
}
SOURCE_ORDER = ("real_lan", "cloud", "s0_addon", "home")

# Historical reference only (static protocol summary; never recomputed here and
# never read from old files).  T04 PROTOCOL §0/§1.7 + T02 PROTOCOL §10/§11.
OLD_REFERENCE: dict[str, Any] = {
    "label": "旧数据/旧默认（静态引用 T04 PROTOCOL §0/§1.7；脚本未重算、未读旧文件）",
    "favorable": {
        "campaign": "旧 T02 real_lan（旧默认 0.8/0.1/8/15）",
        "m1b": "7/7 ok（7/7 hit，emails=1 7/7）",
        "m1b_p50_s": 1.6871,
        "s0": "5/5 ok",
        "s0_p50_s": 10.9668,
        "saving_pct": 84.6,
        "m1a": "旧 T01 real_lan M1a 12/12，1.998 vs 10.980 s（−81.8%）",
    },
    "reversal": {
        "campaign": "旧 T02 cloud（旧默认 0.8/0.1/8/15）",
        "m1b": "3/4 ok（2 hit + 2 fallback；2/4 early_but_fallback；1 E_MSG_TIMEOUT；round1 P1=21）",
        "m1b_hit_p50_s": 7.231,
        "s0_ref": "T01 cloud S0 8 轮 9.189 s",
        "saving_pct": 21.3,
        "m1a": "旧 T01 cloud M1a 7.964 vs 9.189 s（−13.3%）",
        "hop1": "5.85–5.95 s 主导",
    },
    "factors": (
        "旧 matrix/paced/T06：F3 响应方收件箱 126≈2–4 s、163≈10 s（QQ/189 28–40 s、139 0）；"
        "F2 发送可靠 163/126 100%；F1 发起方可达（T03 受控 netns 补充）。"
    ),
}

STATUS_LABELS = {
    "SUPPORTED": "支持",
    "PARTIAL_SUPPORT": "部分支持",
    "BOUNDARY": "边界/不确定",
    "REFUTED": "否定",
    "NOT_MET": "未达/边界（未支持）",
    "INSUFFICIENT": "证据不足",
    "INCOMPLETE": "不完整/缺证据",
    "PASS": "通过",
    "FAIL": "未通过",
    "N/A": "不适用",
    "INFO": "仅报告",
    "WARN": "注意",
    "CONDITIONAL_SUPPORT": "条件性支持",
    "PARTIAL": "部分/边界",
    "EXPLORATORY": "探索性",
}


class T04AnalysisError(RuntimeError):
    """Fatal, user-facing input/validation/output error."""


# ---------------------------------------------------------------------------
# small numeric / formatting helpers
# ---------------------------------------------------------------------------
def _num(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        f = float(value)
        return f if math.isfinite(f) else None
    try:
        f = float(value)
    except (TypeError, ValueError):
        return None
    return f if math.isfinite(f) else None


def _int_nonneg(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, float):
        if not math.isfinite(value) or value != int(value):
            return None
        return int(value) if value >= 0 else None
    try:
        f = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(f) or f != int(f) or f < 0:
        return None
    return int(f)


def _round_or_none(value: Any, digits: int = 6) -> float | None:
    v = _num(value)
    return None if v is None else round(v, digits)


def quantile(xs: Sequence[float], p: float) -> float | None:
    """Linear-interpolation quantile (numpy default)."""
    if not xs:
        return None
    ys = sorted(float(x) for x in xs)
    n = len(ys)
    if n == 1:
        return ys[0]
    h = (n - 1) * p
    lo = int(math.floor(h))
    hi = min(lo + 1, n - 1)
    frac = h - lo
    return ys[lo] + (ys[hi] - ys[lo]) * frac


def median(xs: Sequence[float]) -> float | None:
    if not xs:
        return None
    return float(st.median([float(x) for x in xs]))


def mean(xs: Sequence[float]) -> float | None:
    if not xs:
        return None
    return float(st.fmean([float(x) for x in xs]))


def wilson(k: int, n: int, z: float = Z95) -> tuple[float | None, float | None]:
    if n <= 0:
        return None, None
    p = k / n
    denom = 1.0 + z * z / n
    center = (p + z * z / (2.0 * n)) / denom
    half = z * math.sqrt(p * (1.0 - p) / n + z * z / (4.0 * n * n)) / denom
    return max(0.0, center - half), min(1.0, center + half)


def _wilson_rounded(k: int, n: int) -> list[float | None]:
    lo, hi = wilson(k, n)
    return [round(lo, 4) if lo is not None else None, round(hi, 4) if hi is not None else None]


def percentile_from_sorted(xs: Sequence[float], p: float) -> float | None:
    if not xs:
        return None
    if len(xs) == 1:
        return xs[0]
    h = (len(xs) - 1) * p
    lo = int(math.floor(h))
    hi = min(lo + 1, len(xs) - 1)
    return xs[lo] + (xs[hi] - xs[lo]) * (h - lo)


def bootstrap_ci(
    xs: Sequence[float], stat_fn, *, B: int, seed: int
) -> tuple[float | None, float | None]:
    """Percentile 95% CI for a statistic of one sample (within-arm resample)."""
    values = [float(x) for x in xs]
    if not values:
        return None, None
    rng = random.Random(seed)
    n = len(values)
    boots: list[float] = []
    for _ in range(B):
        sample = [values[rng.randrange(n)] for _ in range(n)]
        v = stat_fn(sample)
        if v is not None:
            boots.append(float(v))
    if not boots:
        return None, None
    boots.sort()
    return (
        round(percentile_from_sorted(boots, 0.025), 6),
        round(percentile_from_sorted(boots, 0.975), 6),
    )


def bootstrap_saving(
    m1b_vals: Sequence[float], s0_vals: Sequence[float], *, B: int, seed: int
) -> dict[str, Any]:
    """Within-arm bootstrap for M1b−S0 median diff and saving_s / saving_pct."""
    m_vals = [float(v) for v in m1b_vals]
    s_vals = [float(v) for v in s0_vals]
    point_m = median(m_vals)
    point_s = median(s_vals)
    point_diff = (point_m - point_s) if (point_m is not None and point_s is not None) else None
    point_saving_s = (point_s - point_m) if (point_m is not None and point_s is not None) else None
    point_saving_pct = (
        point_saving_s / point_s * 100.0
        if (point_saving_s is not None and point_s not in (None, 0))
        else None
    )
    result: dict[str, Any] = {
        "B": B,
        "seed": seed,
        "median_diff_m1b_minus_s0": {"point": _round_or_none(point_diff), "ci95": [None, None]},
        "saving_s": {"point": _round_or_none(point_saving_s), "ci95": [None, None]},
        "saving_pct": {
            "point": round(point_saving_pct, 2) if point_saving_pct is not None else None,
            "ci95": [None, None],
        },
    }
    if not m_vals or not s_vals:
        return result
    rng = random.Random(seed)
    nm, ns = len(m_vals), len(s_vals)
    diffs: list[float] = []
    savings: list[float] = []
    pcts: list[float] = []
    for _ in range(B):
        sm = [m_vals[rng.randrange(nm)] for _ in range(nm)]
        ss = [s_vals[rng.randrange(ns)] for _ in range(ns)]
        mm, ms = median(sm), median(ss)
        if mm is None or ms is None:
            continue
        diff = mm - ms
        saving = ms - mm
        diffs.append(diff)
        savings.append(saving)
        if ms != 0:
            pcts.append(saving / ms * 100.0)

    def _ci(vals: Sequence[float], digits: int) -> list[float | None]:
        if not vals:
            return [None, None]
        ordered = sorted(vals)
        return [
            round(percentile_from_sorted(ordered, 0.025), digits),
            round(percentile_from_sorted(ordered, 0.975), digits),
        ]

    result["median_diff_m1b_minus_s0"]["ci95"] = _ci(diffs, 6)
    result["saving_s"]["ci95"] = _ci(savings, 6)
    result["saving_pct"]["ci95"] = _ci(pcts, 2)
    return result


def _seconds_summary(
    values: Sequence[float], *, boot: int | None = None, seed: int | None = None
) -> dict[str, Any]:
    vals = [float(v) for v in values if v is not None]
    out: dict[str, Any] = {
        "n": len(vals),
        "min": _round_or_none(min(vals)) if vals else None,
        "p50": _round_or_none(quantile(vals, 0.50)) if vals else None,
        "p95": _round_or_none(quantile(vals, 0.95)) if vals else None,
        "max": _round_or_none(max(vals)) if vals else None,
        "mean": _round_or_none(mean(vals)) if vals else None,
    }
    if boot is not None and seed is not None:
        lo, hi = bootstrap_ci(vals, median, B=boot, seed=seed)
        out["boot_median_ci95"] = [lo, hi]
    return out


def _fmt(value: Any, digits: int = 3) -> str:
    if value is None:
        return "—"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        if isinstance(value, float) and value != value:  # NaN
            return "—"
        return f"{value:.{digits}f}"
    return str(value)


def _fmt_pct(value: Any, digits: int = 2) -> str:
    if value is None:
        return "—"
    return f"{float(value):.{digits}f}%"


def _fmt_wilson(w: Any) -> str:
    if not isinstance(w, (list, tuple)) or len(w) != 2 or w[0] is None or w[1] is None:
        return "—"
    return f"[{w[0]:.4f}, {w[1]:.4f}]"


def _status_label(status: Any) -> str:
    if status is None:
        return "—"
    s = str(status)
    cn = STATUS_LABELS.get(s)
    return f"{s}（{cn}）" if cn else s


def _parse_ts_utc(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    try:
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _record_dates(rec: Mapping[str, Any]) -> dict[str, str | None]:
    dt = _parse_ts_utc(rec.get("ts_utc"))
    if dt is None:
        return {"utc_date": None, "local_date": None}
    return {
        "utc_date": dt.date().isoformat(),
        "local_date": dt.astimezone(LOCAL_TZ).date().isoformat(),
    }


# ---------------------------------------------------------------------------
# input loading and validation
# ---------------------------------------------------------------------------
@dataclass
class LoadedSource:
    spec: SourceSpec
    path: Path
    file: str
    rows: list[tuple[int, dict[str, Any]]]  # (1-based line number, record)
    sha256: str
    lines_total: int
    blank_lines: int


def _load_jsonl_strict(spec: SourceSpec, path: Path) -> LoadedSource:
    if not path.exists():
        raise T04AnalysisError(
            f"input file not found for {spec.role_source} ({spec.key}): {path}"
        )
    if not path.is_file():
        raise T04AnalysisError(
            f"input path for {spec.role_source} ({spec.key}) is not a regular file: {path}"
        )
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise T04AnalysisError(
            f"cannot read input file for {spec.role_source} ({spec.key}): {path}: {exc}"
        ) from exc
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise T04AnalysisError(
            f"input file for {spec.role_source} ({spec.key}) is not valid UTF-8: {path}: {exc}"
        ) from exc
    lines = text.splitlines()
    rows: list[tuple[int, dict[str, Any]]] = []
    blank = 0
    for lineno, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped:
            blank += 1
            continue
        try:
            obj = json.loads(stripped)
        except ValueError as exc:
            raise T04AnalysisError(
                f"{spec.role_source} ({path.name}) line {lineno}: invalid JSON: {exc}"
            ) from exc
        if not isinstance(obj, dict):
            raise T04AnalysisError(
                f"{spec.role_source} ({path.name}) line {lineno}: expected a JSON object, "
                f"got {type(obj).__name__}"
            )
        rows.append((lineno, obj))
    if not rows:
        raise T04AnalysisError(
            f"{spec.role_source} ({path.name}) contains 0 records; refusing to analyse empty input"
        )
    return LoadedSource(
        spec=spec,
        path=path,
        file=path.name,
        rows=rows,
        sha256=hashlib.sha256(raw_bytes).hexdigest(),
        lines_total=len(lines),
        blank_lines=blank,
    )


def load_sources(paths: Mapping[str, Path | None]) -> list[LoadedSource]:
    """Load required + optional inputs; fail clearly on any missing path."""
    missing: list[str] = []
    for key in SOURCE_ORDER:
        spec = SOURCE_SPECS[key]
        path = paths.get(key)
        if path is None:
            if spec.required:
                missing.append(f"--{key.replace('_', '-')} ({spec.role_source})")
            continue
        if not path.exists() or not path.is_file():
            missing.append(f"--{key.replace('_', '-')}={path} ({spec.role_source})")
    if missing:
        raise T04AnalysisError(
            "missing/unreadable input file(s): "
            + "; ".join(missing)
            + ".  Required inputs: --real-lan, --cloud, --s0-addon; --home is optional "
            "(budget only). 请确认 T02/T04 采集文件已落盘后重跑。"
        )
    loaded: list[LoadedSource] = []
    for key in SOURCE_ORDER:
        path = paths.get(key)
        if path is None:
            continue
        loaded.append(_load_jsonl_strict(SOURCE_SPECS[key], path))
    # Duplicate run_id across the merged inputs makes the role join ambiguous.
    seen: dict[str, str] = {}
    duplicates: list[str] = []
    for src in loaded:
        for lineno, rec in src.rows:
            run_id = rec.get("run_id")
            if isinstance(run_id, str) and run_id:
                if run_id in seen:
                    duplicates.append(
                        f"run_id {run_id!r} at {src.file}:{lineno} duplicates {seen[run_id]}"
                    )
                else:
                    seen[run_id] = f"{src.file}:{lineno}"
    if duplicates:
        raise T04AnalysisError(
            "duplicate run_id across inputs (would make role_rounds ambiguous): "
            + "; ".join(duplicates[:10])
        )
    return loaded


def _check_type(fieldname: str, value: Any) -> str | None:
    if fieldname == "run_id":
        return None if isinstance(value, str) and value.strip() else "expected non-empty str"
    if fieldname == "round":
        return None if isinstance(value, int) and not isinstance(value, bool) else "expected int"
    if fieldname == "arm":
        return None if isinstance(value, str) and value.strip() else "expected non-empty str"
    if fieldname == "topology":
        return None if isinstance(value, str) and value.strip() else "expected non-empty str"
    if fieldname == "ok":
        return None if isinstance(value, bool) else "expected bool"
    if fieldname in ("timestamps", "counters", "derived"):
        return None if isinstance(value, dict) else "expected object"
    return None


def validate_sources(loaded: Sequence[LoadedSource]) -> dict[str, Any]:
    sources_out: list[dict[str, Any]] = []
    total_issues = 0
    all_missing_counts: Counter[str] = Counter()
    row_accounting: dict[str, dict[str, int]] = {}
    for src in loaded:
        spec = src.spec
        arm_counts: Counter[str] = Counter()
        topo_counts: Counter[str] = Counter()
        missing_counts: Counter[str] = Counter()
        type_counts: Counter[str] = Counter()
        issues: list[dict[str, Any]] = []
        ts_unparseable: list[dict[str, Any]] = []
        missing_emails: list[dict[str, Any]] = []
        for lineno, rec in src.rows:
            arm_counts[str(rec.get("arm"))] += 1
            topo_counts[str(rec.get("topology"))] += 1
            missing: list[str] = []
            type_issues: list[str] = []
            for fname in REQUIRED_FIELDS:
                if fname not in rec:
                    missing.append(fname)
                    missing_counts[fname] += 1
                    all_missing_counts[fname] += 1
                else:
                    err = _check_type(fname, rec.get(fname))
                    if err:
                        type_issues.append(f"{fname}: {err}")
                        type_counts[fname] += 1
            if missing or type_issues:
                issues.append(
                    {
                        "source": spec.role_source,
                        "file": src.file,
                        "line": lineno,
                        "run_id": rec.get("run_id"),
                        "round": rec.get("round"),
                        "missing": missing,
                        "type_issues": type_issues,
                    }
                )
            if _parse_ts_utc(rec.get("ts_utc")) is None:
                ts_unparseable.append(
                    {"line": lineno, "run_id": rec.get("run_id"), "ts_utc": rec.get("ts_utc")}
                )
            if _emails_sent(rec) is None:
                missing_emails.append({"line": lineno, "run_id": rec.get("run_id")})
        unexpected_arms = sorted(a for a in arm_counts if a not in spec.expected_arms)
        unexpected_topos = sorted(t for t in topo_counts if t not in spec.expected_topologies)
        arm_expectation: dict[str, Any] = {}
        for arm, expected_n in spec.expected_arms.items():
            actual_n = int(arm_counts.get(arm, 0))
            arm_expectation[arm] = {
                "expected": expected_n,
                "actual": actual_n,
                "matches": actual_n == expected_n,
            }
        for arm, actual_n in sorted(arm_counts.items()):
            if arm not in arm_expectation:
                arm_expectation[arm] = {"expected": 0, "actual": actual_n, "matches": False}
        actual_rows = len(src.rows)
        if actual_rows == spec.expected_rows:
            count_status = "OK"
        elif actual_rows < spec.expected_rows:
            count_status = "PARTIAL"
        else:
            count_status = "EXCESS"
        total_issues += len(issues)
        row_accounting[spec.role_source] = {
            "rows": actual_rows,
            "in_role_rounds": int(spec.in_role_rounds),
            "budget_only": int(spec.budget_only),
        }
        sources_out.append(
            {
                "key": spec.key,
                "role_source": spec.role_source,
                "file": src.file,
                "expected_file": spec.expected_file,
                "file_name_matches_expected": src.file == spec.expected_file,
                "rows": actual_rows,
                "expected_rows": spec.expected_rows,
                "count_status": count_status,
                "lines_total": src.lines_total,
                "blank_lines": src.blank_lines,
                "sha256": src.sha256,
                "expected_arms": dict(spec.expected_arms),
                "actual_arms": dict(sorted(arm_counts.items())),
                "arm_expectation": arm_expectation,
                "unexpected_arms": unexpected_arms,
                "expected_topologies": list(spec.expected_topologies),
                "actual_topologies": dict(sorted(topo_counts.items())),
                "unexpected_topologies": unexpected_topos,
                "schema_ok": not issues,
                "schema_issues": issues,
                "missing_field_counts": dict(sorted(missing_counts.items())),
                "type_issue_counts": dict(sorted(type_counts.items())),
                "schema_missing_rounds": [
                    {"line": i["line"], "run_id": i["run_id"], "missing": i["missing"]}
                    for i in issues
                ],
                "ts_utc_unparseable": ts_unparseable,
                "missing_emails_rounds": missing_emails,
            }
        )
    schema_ok = total_issues == 0
    return {
        "required_fields": list(REQUIRED_FIELDS),
        "recommended_fields": list(RECOMMENDED_FIELDS),
        "schema_ok": schema_ok,
        "issues_total": total_issues,
        "missing_field_totals": dict(sorted(all_missing_counts.items())),
        "sources": sources_out,
        "notes": (
            "全部记录行均被读入并保留（不删行）；缺失字段/类型问题按行单列，不静默丢弃。"
            " 预期轮数/臂数偏差单独列出（不补足、不隐藏）。"
        ),
    }


def _sample_completeness(loaded: Sequence[LoadedSource], *, role_only: bool) -> dict[str, Any]:
    relevant = [s for s in loaded if (s.spec.in_role_rounds if role_only else True)]
    checks: list[dict[str, Any]] = []
    complete = True
    for src in relevant:
        spec = src.spec
        counts = Counter(str(rec.get("arm")) for _, rec in src.rows)
        row_ok = len(src.rows) == spec.expected_rows
        arm_ok = all(counts.get(a, 0) == n for a, n in spec.expected_arms.items())
        unexpected = [a for a in counts if a not in spec.expected_arms]
        ok = row_ok and arm_ok and not unexpected
        if not ok:
            complete = False
        checks.append(
            {
                "role_source": spec.role_source,
                "expected_rows": spec.expected_rows,
                "actual_rows": len(src.rows),
                "expected_arms": dict(spec.expected_arms),
                "actual_arms": dict(sorted(counts.items())),
                "count_matches": row_ok,
                "arms_match": arm_ok,
                "unexpected_arms": unexpected,
                "ok": ok,
            }
        )
    return {"sample_complete": complete, "checks": checks}


# ---------------------------------------------------------------------------
# record accessors (defensive: missing fields never drop a row)
# ---------------------------------------------------------------------------
def _derived(rec: Mapping[str, Any]) -> dict[str, Any]:
    d = rec.get("derived")
    return d if isinstance(d, dict) else {}


def _timestamps(rec: Mapping[str, Any]) -> dict[str, Any]:
    t = rec.get("timestamps")
    return t if isinstance(t, dict) else {}


def _counters(rec: Mapping[str, Any]) -> dict[str, Any]:
    c = rec.get("counters")
    return c if isinstance(c, dict) else {}


def _m1b_info(rec: Mapping[str, Any]) -> dict[str, Any]:
    m = _derived(rec).get("m1b")
    return m if isinstance(m, dict) else {}


def _watch_info(rec: Mapping[str, Any]) -> dict[str, Any]:
    w = _derived(rec).get("watch")
    return w if isinstance(w, dict) else {}


def _ok(rec: Mapping[str, Any]) -> bool:
    return rec.get("ok") is True


def _e2e(rec: Mapping[str, Any]) -> float | None:
    return _num(_derived(rec).get("e2e_quic_s"))


def _hop1(rec: Mapping[str, Any]) -> float | None:
    return _num(_derived(rec).get("hop1_s"))


def _hop2(rec: Mapping[str, Any]) -> float | None:
    return _num(_derived(rec).get("hop2_s"))


def _emails_a(rec: Mapping[str, Any]) -> int | None:
    c = _counters(rec)
    d = _derived(rec)
    m = _m1b_info(rec)
    candidates = (
        c.get("emails_sent_a"),
        (d.get("emails") or {}).get("a") if isinstance(d.get("emails"), dict) else None,
        m.get("emails_sent_a"),
    )
    for value in candidates:
        n = _int_nonneg(value)
        if n is not None:
            return n
    return None


def _emails_b(rec: Mapping[str, Any]) -> int | None:
    c = _counters(rec)
    d = _derived(rec)
    m = _m1b_info(rec)
    candidates = (
        c.get("emails_sent_b"),
        (d.get("emails") or {}).get("b") if isinstance(d.get("emails"), dict) else None,
        m.get("emails_sent_b"),
    )
    for value in candidates:
        n = _int_nonneg(value)
        if n is not None:
            return n
    return None


def _emails_sent(rec: Mapping[str, Any]) -> int | None:
    c = _counters(rec)
    d = _derived(rec)
    m = _m1b_info(rec)
    candidates = (
        c.get("emails_sent"),
        (d.get("emails") or {}).get("total") if isinstance(d.get("emails"), dict) else None,
        m.get("emails_sent"),
    )
    for value in candidates:
        n = _int_nonneg(value)
        if n is not None:
            return n
    a, b = _emails_a(rec), _emails_b(rec)
    if a is not None and b is not None:
        return a + b
    return None


def _p1_wire(rec: Mapping[str, Any]) -> int | None:
    c = _counters(rec)
    wire = _int_nonneg(c.get("p1_wire_est"))
    sent = _int_nonneg(c.get("p1_sent"))
    echoed = _int_nonneg(c.get("p1_echoed"))
    alt = (sent + echoed) if (sent is not None or echoed is not None) else None
    if wire is not None and wire != 0:
        return wire
    if alt is not None and alt != 0:
        return alt
    if wire is not None:
        return wire
    return alt


def _error_codes(rec: Mapping[str, Any]) -> list[str]:
    codes: list[str] = []
    top = rec.get("error_code")
    if isinstance(top, str) and top.strip():
        codes.append(top.strip())
    errors = _derived(rec).get("errors")
    if isinstance(errors, dict):
        for side in ("a", "b"):
            side_err = errors.get(side)
            if isinstance(side_err, dict):
                code = side_err.get("code")
                if isinstance(code, str) and code.strip() and code.strip() not in codes:
                    codes.append(code.strip())
    return codes


def _primary_error_code(rec: Mapping[str, Any]) -> str | None:
    codes = _error_codes(rec)
    return codes[0] if codes else None


def _failure_stage(rec: Mapping[str, Any]) -> str | None:
    stage = rec.get("failure_stage")
    if isinstance(stage, str) and stage.strip():
        return stage.strip()
    errors = _derived(rec).get("errors")
    if isinstance(errors, dict):
        for side in ("a", "b"):
            side_err = errors.get(side)
            if isinstance(side_err, dict):
                s = side_err.get("stage")
                if isinstance(s, str) and s.strip():
                    return s.strip()
    return None


def _has_e_msg_timeout(rec: Mapping[str, Any]) -> bool:
    return "E_MSG_TIMEOUT" in _error_codes(rec)


def _is_m1b_fallback(rec: Mapping[str, Any]) -> bool:
    if rec.get("arm") != M1B_ARM:
        return False
    m = _m1b_info(rec)
    if isinstance(m.get("fallback"), bool):
        return bool(m["fallback"])
    if isinstance(rec.get("fallback"), bool):
        return bool(rec["fallback"])
    eb, et = _emails_b(rec), _emails_sent(rec)
    if eb is not None and et is not None and eb >= 1 and et >= 2:
        return True
    return False


def _is_m1b_hit(rec: Mapping[str, Any]) -> bool:
    if rec.get("arm") != M1B_ARM:
        return False
    m = _m1b_info(rec)
    if isinstance(m.get("hit"), bool):
        return bool(m["hit"])
    return _ok(rec) and not _is_m1b_fallback(rec) and _emails_sent(rec) == 1


def _classification(rec: Mapping[str, Any]) -> str | None:
    if rec.get("arm") != M1B_ARM:
        return None
    m = _m1b_info(rec)
    raw = m.get("classification")
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    hit = _is_m1b_hit(rec)
    fb = _is_m1b_fallback(rec)
    eb, et = _emails_b(rec), _emails_sent(rec)
    early_used = bool((_derived(rec).get("early") or {}).get("used")) if isinstance(_derived(rec).get("early"), dict) else False
    if not _ok(rec):
        return "failed"
    if hit and eb == 0 and et == 1:
        return "hit_single"
    if fb and eb is not None and eb >= 1:
        return "early_but_fallback" if early_used else "fallback_two"
    if hit and eb == 0:
        return "hit_single"
    return "unknown"


def _p1_group(rec: Mapping[str, Any]) -> str:
    arm = rec.get("arm")
    if arm == M1A_ARM:
        return "m1a_early"
    if arm == M1B_ARM:
        return "m1b_fallback" if _is_m1b_fallback(rec) else "m1b_hit_early"
    return "other"


# ---------------------------------------------------------------------------
# evidence (pcap + event; JSONL proxy fallback)
# ---------------------------------------------------------------------------
_ANALYZE_MODULE: Any | None = None
_ANALYZE_TRIED = False


def _load_analyze_compat() -> Any | None:
    """Lazily load sibling analyze.py for pcap evidence only.

    The helper is optional: if analyze.py is temporarily mid-edit, is missing,
    or has changed its pcap API, the analyser falls back to clearly-labelled
    JSONL evidence instead of failing the T04 analysis.
    """
    global _ANALYZE_MODULE, _ANALYZE_TRIED
    if _ANALYZE_TRIED:
        return _ANALYZE_MODULE
    _ANALYZE_TRIED = True
    try:
        import importlib.util

        path = Path(__file__).with_name("analyze.py")
        if not path.is_file():
            return None
        spec = importlib.util.spec_from_file_location("_t04_analyze_compat", path)
        if spec is None or spec.loader is None:
            return None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        if callable(getattr(module, "validate_pcap_round", None)):
            _ANALYZE_MODULE = module
    except Exception:  # noqa: BLE001 - optional evidence helper
        _ANALYZE_MODULE = None
    return _ANALYZE_MODULE


def _jsonl_evidence(rec: Mapping[str, Any]) -> dict[str, Any]:
    """JSONL-only evidence proxy; never claims pcap-confirmed ``both``."""
    m = _m1b_info(rec)
    w = _watch_info(rec)
    hit = _is_m1b_hit(rec)
    fb = _is_m1b_fallback(rec)
    eb = _emails_b(rec)
    watched_matched = w.get("matched") if isinstance(w.get("matched"), bool) else None
    out: dict[str, Any] = {
        "kind": "n/a",
        "pcap_available": False,
        "both": None,
        "jsonl_proxy": None,
        "hit_via": m.get("hit_via") if isinstance(m.get("hit_via"), str) else None,
        "evidence_kind": "n/a (no raw pcap; JSONL proxy only)",
    }
    if hit:
        b_absent = (eb == 0) if eb is not None else None
        unmatched = (not watched_matched) if watched_matched is not None else None
        proxy = (
            bool(b_absent and unmatched)
            if (b_absent is not None and unmatched is not None)
            else None
        )
        out.update(
            {
                "kind": "hit",
                "b_candidate_absent": b_absent,
                "watcher_matched": watched_matched,
                "jsonl_proxy": proxy,
                "evidence_kind": (
                    "hit (JSONL proxy): B candidate absent + watcher unmatched; "
                    "pcap P1/echo/QUIC-Initial not parsed"
                ),
            }
        )
    elif fb:
        wm = w.get("matched") if isinstance(w.get("matched"), bool) else None
        p1_before = w.get("p1_before_b_mail") if isinstance(w.get("p1_before_b_mail"), bool) else None
        b_present = (eb >= 1) if eb is not None else None
        proxy = (
            bool(eb == 1 and p1_before is True)
            if (eb is not None and p1_before is not None)
            else None
        )
        out.update(
            {
                "kind": "fallback",
                "b_candidate_present": b_present,
                "watcher_matched": wm,
                "p1_before_b_mail": p1_before,
                "jsonl_proxy": proxy,
                "evidence_kind": (
                    "fallback (JSONL proxy): B sent candidate + watcher P1-before-B-mail; "
                    "pcap first-P1-before-visible not parsed"
                ),
            }
        )
    return out


def _evidence_from_pcap(rec: Mapping[str, Any], pcap: Mapping[str, Any]) -> dict[str, Any]:
    """Per-round M1b evidence, mirroring analyze._m1b_round_evidence semantics."""
    m = _m1b_info(rec)
    w = _watch_info(rec)
    aa = (pcap or {}).get("a") or {}
    bb = (pcap or {}).get("b") or {}
    eb = _emails_b(rec)
    hit = _is_m1b_hit(rec)
    fb = _is_m1b_fallback(rec)
    hit_via = str(m.get("hit_via") or "")
    watched_matched = bool(w.get("matched"))
    pcap_ts = aa.get("first_inbound_probe_ts")
    b_echo = bb.get("a_echo_reply_seen_at_b")
    b_quic = bb.get("quic_initial_seen_at_b")
    proxy = _jsonl_evidence(rec).get("jsonl_proxy")
    out: dict[str, Any] = {
        "kind": "n/a",
        "pcap_available": True,
        "both": False,
        "jsonl_proxy": proxy,
        "hit_via": hit_via or None,
        "pcap_first_inbound_p1_ts": pcap_ts,
        "pcap_b_echo_seen": b_echo,
        "pcap_b_quic_initial_seen": b_quic,
        "evidence_kind": "n/a (not hit/fallback)",
    }
    if hit:
        if hit_via == "quic_initial":
            both = bool(
                eb == 0
                and not watched_matched
                and pcap_ts is not None
                and b_quic is True
            )
            out["evidence_kind"] = (
                "hit: B skipped candidate mail (hit_via=quic_initial; A QUIC Initial "
                "seen at B, B echo not required; watcher unmatched expected)"
            )
        else:
            both = bool(
                eb == 0
                and not watched_matched
                and pcap_ts is not None
                and b_echo is True
                and b_quic is True
            )
            out["evidence_kind"] = (
                "hit: B skipped candidate mail (watcher unmatched expected; "
                "pcap P1 + echo + QUIC Initial)"
            )
        out["kind"] = "hit"
        out["both"] = both
    elif fb:
        both = bool(
            aa.get("first_probe_before_watcher_visible") is True
            and bool(w.get("p1_before_b_mail"))
            and eb == 1
        )
        out.update(
            {
                "kind": "fallback",
                "both": both,
                "pcap_first_probe_before_watcher_visible": aa.get(
                    "first_probe_before_watcher_visible"
                ),
                "event_p1_before_b_mail": bool(w.get("p1_before_b_mail")),
                "evidence_kind": "fallback: pcap first P1 < watcher visible + B candidate sent",
            }
        )
    return out


def _find_run_dir(rec: Mapping[str, Any], raw_dirs: Sequence[Path]) -> Path | None:
    run_id = rec.get("run_id")
    if not isinstance(run_id, str) or not run_id:
        return None
    candidates: list[Path] = []
    for rd in raw_dirs:
        rd = Path(rd)
        candidates.append(rd / run_id)
        if rd.name == run_id:
            candidates.append(rd)
        if rd.parent != rd:
            candidates.append(rd.parent / run_id)
    raw_secret = _derived(rec).get("raw_secret_files")
    if isinstance(raw_secret, list):
        for rel in raw_secret:
            try:
                parent = Path(str(rel)).parent
            except Exception:  # noqa: BLE001
                continue
            for base in RAW_BASES:
                candidates.append(base / parent)
    for base in RAW_BASES:
        candidates.append(base / run_id)
    for cand in candidates:
        try:
            if cand.is_dir() and (
                (cand / "pcap-A.pcap").is_file() or (cand / "pcap-B.pcap").is_file()
            ):
                return cand
        except OSError:
            continue
    return None


def compute_evidence_map(
    m1b_records: Sequence[Mapping[str, Any]],
    raw_dirs: Sequence[Path],
    *,
    use_pcap: bool,
    meta_out: dict[str, Any] | None = None,
) -> dict[str, dict[str, Any]]:
    """Compute per-run evidence for M1b rows (pcap when available, else JSONL)."""
    evidence: dict[str, dict[str, Any]] = {}
    pcap_found = 0
    pcap_ok = 0
    pcap_errors: list[str] = []
    pcap_notes: list[str] = []
    analyze_mod: Any | None = None
    analyze_import_tried = False
    for rec in m1b_records:
        run_id = str(rec.get("run_id") or "")
        ev = _jsonl_evidence(rec)
        if use_pcap:
            run_dir = _find_run_dir(rec, raw_dirs)
            if run_dir is not None:
                pcap_found += 1
                if not analyze_import_tried:
                    analyze_mod = _load_analyze_compat()
                    analyze_import_tried = True
                if analyze_mod is None:
                    ev["pcap_note"] = "raw pcap found but analyze.py evidence helper unavailable"
                    pcap_notes.append("analyze.py evidence helper unavailable; JSONL proxy only")
                else:
                    try:
                        pcap = analyze_mod.validate_pcap_round(run_dir.parent, dict(rec))
                        if isinstance(pcap, dict) and pcap.get("available"):
                            ev = _evidence_from_pcap(rec, pcap)
                            pcap_ok += 1
                        else:
                            ev["pcap_note"] = "raw dir found but pcap evidence unavailable"
                    except Exception as exc:  # noqa: BLE001 - evidence is optional
                        ev["pcap_error"] = f"{type(exc).__name__}: {exc}"
                        pcap_errors.append(f"{run_id}: {type(exc).__name__}: {exc}")
        evidence[run_id] = ev
    if meta_out is not None:
        meta_out.update(
            {
                "pcap_enabled": bool(use_pcap),
                "pcap_rounds_found": pcap_found,
                "pcap_rounds_available": pcap_ok,
                "pcap_rounds_unavailable": len(m1b_records) - pcap_ok,
                "pcap_errors": pcap_errors[:10],
                "pcap_notes": sorted(set(pcap_notes)),
                "method": (
                    "both = pcap + event evidence (analyze.py _m1b_round_evidence semantics); "
                    "JSONL proxy reported separately when pcap unavailable"
                ),
            }
        )
    return evidence


def _signature(rec: Mapping[str, Any]) -> dict[str, Any]:
    """Compact per-round signature for evidence aggregation."""
    return {"round": rec.get("round"), "run_id": rec.get("run_id")}


def summarize_evidence(
    m1b_rows: Sequence[Mapping[str, Any]],
    evidence_map: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    entries: list[tuple[Mapping[str, Any], dict[str, Any]]] = []
    for rec in m1b_rows:
        run_id = str(rec.get("run_id") or "")
        ev = evidence_map.get(run_id) if evidence_map else None
        if ev is None:
            ev = _jsonl_evidence(rec)
        entries.append((rec, dict(ev)))

    def _agg(rows: Sequence[tuple[Mapping[str, Any], dict[str, Any]]]) -> dict[str, Any]:
        n = len(rows)
        pcap_avail = sum(1 for _, e in rows if e.get("pcap_available"))
        both_vals = [e.get("both") for _, e in rows if e.get("pcap_available")]
        both_n = sum(1 for v in both_vals if v is True) if pcap_avail > 0 else None
        both_known = sum(1 for v in both_vals if v is not None)
        proxy_true = sum(1 for _, e in rows if e.get("jsonl_proxy") is True)
        proxy_known = sum(1 for _, e in rows if e.get("jsonl_proxy") is not None)
        return {
            "n": n,
            "pcap_available_n": pcap_avail,
            "pcap_unavailable_n": n - pcap_avail,
            "both_n": both_n,
            "both_known_n": both_known,
            "both_all_confirmed": (
                (both_n == n) if (pcap_avail == n and n > 0 and both_n is not None) else None
            ),
            "jsonl_proxy_n": proxy_true,
            "jsonl_proxy_known_n": proxy_known,
            "jsonl_proxy_all": (
                (proxy_true == n and proxy_known == n) if n > 0 else None
            ),
            "unavailable_rounds": [
                _signature(r) for r, e in rows if not e.get("pcap_available")
            ],
        }

    hit_entries = [(r, e) for r, e in entries if _is_m1b_hit(r)]
    fb_entries = [(r, e) for r, e in entries if _is_m1b_fallback(r)]
    pcap_avail_total = sum(1 for _, e in entries if e.get("pcap_available"))
    return {
        "hit": _agg(hit_entries),
        "fallback": _agg(fb_entries),
        "eligible_total": len(entries),
        "pcap_available_rounds": pcap_avail_total,
        "pcap_unavailable_rounds": len(entries) - pcap_avail_total,
        "both_total": (
            (sum(1 for _, e in entries if e.get("both") is True) if pcap_avail_total > 0 else None)
        ),
        "both_total_known_n": (
            sum(1 for _, e in entries if e.get("pcap_available") and e.get("both") is not None)
            if pcap_avail_total > 0
            else 0
        ),
        "jsonl_proxy_total": sum(1 for _, e in entries if e.get("jsonl_proxy") is True),
        "note": (
            "both = pcap+event evidence (requires raw pcap); JSONL proxy is advisory only; "
            "pcap 不可用时 both 记为 null，不伪造。"
        ),
    }


# ---------------------------------------------------------------------------
# group statistics
# ---------------------------------------------------------------------------
def _common_arm(rows: Sequence[Mapping[str, Any]]) -> str:
    arms = {str(r.get("arm")) for r in rows}
    if len(arms) == 1:
        return next(iter(arms))
    return "mixed" if arms else "none"


def summarize_p1(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    vals: list[float] = []
    missing: list[dict[str, Any]] = []
    for rec in rows:
        v = _p1_wire(rec)
        if v is None:
            missing.append(_signature(rec))
        else:
            vals.append(float(v))
    return {
        "n_rows": len(rows),
        "n": len(vals),
        "p50": _round_or_none(quantile(vals, 0.50), 3) if vals else None,
        "max": _round_or_none(max(vals), 3) if vals else None,
        "lt_20": sum(1 for v in vals if v < P1_THRESHOLD),
        "ge_20": sum(1 for v in vals if v >= P1_THRESHOLD),
        "all_lt_20": (all(v < P1_THRESHOLD for v in vals) if (vals and not missing) else None),
        "threshold": P1_THRESHOLD,
        "missing_rounds": missing,
    }


def summarize_failures(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    by_error: Counter[str] = Counter()
    by_stage: Counter[str] = Counter()
    e_msg_rounds: list[dict[str, Any]] = []
    failed_rounds: list[dict[str, Any]] = []
    harness_rounds: list[dict[str, Any]] = []
    for rec in rows:
        codes = _error_codes(rec)
        if _has_e_msg_timeout(rec):
            e_msg_rounds.append(_signature(rec))
        if not _ok(rec):
            code = _primary_error_code(rec) or "UNSPECIFIED"
            stage = _failure_stage(rec) or "UNSPECIFIED"
            by_error[code] += 1
            by_stage[stage] += 1
            failed_rounds.append(
                {
                    "round": rec.get("round"),
                    "run_id": rec.get("run_id"),
                    "arm": rec.get("arm"),
                    "error_code": _primary_error_code(rec),
                    "error_codes": codes,
                    "failure_stage": _failure_stage(rec),
                    "classification": _classification(rec),
                }
            )
            if str(stage).lower() == "harness" or any("HARNESS" in c.upper() for c in codes):
                harness_rounds.append(_signature(rec))
    n_total = len(rows)
    n_ok = sum(1 for r in rows if _ok(r))
    return {
        "n_total": n_total,
        "n_ok": n_ok,
        "n_failed": n_total - n_ok,
        "failed_rate": round((n_total - n_ok) / n_total, 4) if n_total else None,
        "by_error_code": dict(sorted(by_error.items())),
        "by_failure_stage": dict(sorted(by_stage.items())),
        "e_msg_timeout": len(e_msg_rounds),
        "e_msg_timeout_rounds": e_msg_rounds,
        "harness_failures": len(harness_rounds),
        "harness_failure_rounds": harness_rounds,
        "failed_rounds": failed_rounds,
    }


def group_stats(
    rows: Sequence[Mapping[str, Any]],
    *,
    evidence_map: Mapping[str, Mapping[str, Any]] | None = None,
    boot: int = DEFAULT_BOOT,
    seed: int = DEFAULT_SEED,
) -> dict[str, Any]:
    rows = list(rows)
    arm = _common_arm(rows)
    is_m1b = arm == M1B_ARM
    n_total = len(rows)
    ok_rows = [r for r in rows if _ok(r)]
    n_ok = len(ok_rows)
    e2e_vals = [v for v in (_e2e(r) for r in ok_rows) if v is not None]
    hop1_vals = [v for v in (_hop1(r) for r in ok_rows) if v is not None]
    hop2_vals = [v for v in (_hop2(r) for r in ok_rows) if v is not None]
    em_vals = [_emails_sent(r) for r in rows]
    known_em = [v for v in em_vals if v is not None]
    em_missing = [
        _signature(r) for r, v in zip(rows, em_vals) if v is None
    ]
    em_dist = Counter(known_em)
    failures = summarize_failures(rows)
    group: dict[str, Any] = {
        "arm": arm,
        "n_total": n_total,
        "n_ok": n_ok,
        "n_failed": n_total - n_ok,
        "success": {
            "n_ok": n_ok,
            "n_total": n_total,
            "rate": round(n_ok / n_total, 4) if n_total else None,
            "wilson_95": _wilson_rounded(n_ok, n_total),
        },
        "e2e_s": _seconds_summary(e2e_vals, boot=boot, seed=seed),
        "hop1_s": _seconds_summary(hop1_vals),
        "hop2_s": _seconds_summary(hop2_vals),
        "emails": {
            "n_total": n_total,
            "n_known": len(known_em),
            "n_one": int(em_dist.get(1, 0)),
            "n_two": int(em_dist.get(2, 0)),
            "distribution": {str(k): int(v) for k, v in sorted(em_dist.items())},
            "missing_rounds": em_missing,
        },
        "p1_all": summarize_p1(rows),
        "failures": failures,
        "m1b": None,
    }
    if is_m1b:
        m_rows = rows
        hit_rows = [r for r in m_rows if _is_m1b_hit(r)]
        fb_rows = [r for r in m_rows if _is_m1b_fallback(r)]
        hit_ok = [r for r in hit_rows if _ok(r)]
        fb_ok = [r for r in fb_rows if _ok(r)]
        fb_e2e_vals = [v for v in (_e2e(r) for r in fb_ok) if v is not None]
        hit_e2e_vals = [v for v in (_e2e(r) for r in hit_ok) if v is not None]
        e1_rows = [r for r in m_rows if _emails_sent(r) == 1]
        e1_ok = [r for r in e1_rows if _ok(r)]
        cls_counts: Counter[str] = Counter()
        for r in m_rows:
            cls_counts[str(_classification(r) or "unknown")] += 1
        p1_hit_early = summarize_p1([r for r in m_rows if _p1_group(r) == "m1b_hit_early"])
        p1_m1a = summarize_p1([r for r in m_rows if _p1_group(r) == "m1a_early"])
        p1_combined = summarize_p1(
            [r for r in m_rows if _p1_group(r) in ("m1b_hit_early", "m1a_early")]
        )
        p1_fb = summarize_p1([r for r in m_rows if _p1_group(r) == "m1b_fallback"])
        group["m1b"] = {
            "emails_one": {
                "applicable": True,
                "n_one": len(e1_rows),
                "n_one_ok": len(e1_ok),
                "n_total": n_total,
                "n_ok": n_ok,
                "ratio": round(len(e1_rows) / n_total, 4) if n_total else None,
                "ratio_ok": round(len(e1_ok) / n_ok, 4) if n_ok else None,
                "wilson_95": _wilson_rounded(len(e1_rows), n_total),
                "wilson_95_ok": _wilson_rounded(len(e1_ok), n_ok),
                "threshold_pct": round(H2_EMAILS1_MIN_RATE * 100.0, 2),
                "required_count": math.ceil(H2_EMAILS1_MIN_RATE * n_total) if n_total else None,
            },
            "hit": {
                "n": len(hit_rows),
                "n_ok": len(hit_ok),
                "rate": round(len(hit_rows) / n_total, 4) if n_total else None,
                "e2e_s": _seconds_summary(hit_e2e_vals, boot=boot, seed=seed),
            },
            "fallback": {
                "n": len(fb_rows),
                "n_ok": len(fb_ok),
                "rate": round(len(fb_rows) / n_total, 4) if n_total else None,
                "wilson_95": _wilson_rounded(len(fb_rows), n_total),
                "e2e_s": _seconds_summary(fb_e2e_vals, boot=boot, seed=seed),
                "n_emails_two": sum(1 for r in fb_rows if _emails_sent(r) == 2),
            },
            "classification_counts": {k: int(v) for k, v in sorted(cls_counts.items())},
            "p1_hit_early": p1_hit_early,
            "p1_m1a_early": p1_m1a,
            "p1_combined_early": p1_combined,
            "p1_fallback": p1_fb,
            "evidence": summarize_evidence(m_rows, evidence_map),
        }
    return group


# ---------------------------------------------------------------------------
# arm comparison
# ---------------------------------------------------------------------------
def _ok_e2e_values(rows: Sequence[Mapping[str, Any]]) -> list[float]:
    return [v for v in (_e2e(r) for r in rows if _ok(r)) if v is not None]


def build_comparison(
    m1b_rows: Sequence[Mapping[str, Any]],
    s0_rows: Sequence[Mapping[str, Any]],
    *,
    boot: int,
    seed: int,
) -> dict[str, Any]:
    m_vals = _ok_e2e_values(m1b_rows)
    s_vals = _ok_e2e_values(s0_rows)
    m_p50 = median(m_vals)
    s_p50 = median(s_vals)
    saving_s = (s_p50 - m_p50) if (m_p50 is not None and s_p50 is not None) else None
    saving_pct = (
        saving_s / s_p50 * 100.0
        if (saving_s is not None and s_p50 not in (None, 0))
        else None
    )
    return {
        "m1b_p50_s": _round_or_none(m_p50),
        "s0_p50_s": _round_or_none(s_p50),
        "saving_s": _round_or_none(saving_s),
        "saving_pct": round(saving_pct, 2) if saving_pct is not None else None,
        "n_m1b_ok_e2e": len(m_vals),
        "n_s0_ok_e2e": len(s_vals),
        "bootstrap": bootstrap_saving(m_vals, s_vals, B=boot, seed=seed),
        "saving_definition": (
            "saving_s = S0_p50 - M1b_p50; saving_pct = 100 * saving_s / S0_p50 "
            "(same-direction in-data S0; quantiles conditional on ok)"
        ),
        "notes": (
            "bootstrap 中位差/省幅 CI 为描述性 95% 百分位区间；n 小，不作强显著性宣称。"
        ),
    }


# ---------------------------------------------------------------------------
# hypothesis / criterion evaluations
# ---------------------------------------------------------------------------
def evaluate_h1(
    *,
    reversal_comparison: Mapping[str, Any],
    favorable_comparison: Mapping[str, Any] | None,
    sample_complete: bool = True,
) -> dict[str, Any]:
    """H1 role asymmetry (T04 PROTOCOL §2.1)."""
    m_p50 = _num(reversal_comparison.get("m1b_p50_s"))
    s_p50 = _num(reversal_comparison.get("s0_p50_s"))
    saving_s = (s_p50 - m_p50) if (m_p50 is not None and s_p50 is not None) else None
    saving_pct = (
        saving_s / s_p50 * 100.0
        if (saving_s is not None and s_p50 not in (None, 0))
        else None
    )
    fav_pct = _num((favorable_comparison or {}).get("saving_pct"))
    fav_s = _num((favorable_comparison or {}).get("saving_s"))
    fav_m = _num((favorable_comparison or {}).get("m1b_p50_s"))
    fav_s0 = _num((favorable_comparison or {}).get("s0_p50_s"))

    if m_p50 is None or s_p50 is None or saving_pct is None or saving_s is None:
        status = "INSUFFICIENT"
        criteria = {
            "saving_pct_le_40": None,
            "saving_s_le_3": None,
            "reversal_m1b_p50_ge_5": None,
            "support_condition_met": None,
            "negation_saving_pct_ge_70": None,
            "negation_m1b_p50_le_3": None,
            "negated": None,
            "favorable_control_ge_70": None,
        }
        explanation = "缺少反转臂 S0 或 M1b 的 ok e2e，无法评估 H1（不补足、不外推）。"
        fav_ok: bool | None = None
    else:
        pct_le_40 = saving_pct <= H1_SAVING_PCT_MAX + EPS
        s_le_3 = saving_s <= H1_SAVING_S_MAX + EPS
        p50_ge_5 = m_p50 >= H1_M1B_P50_MIN - EPS
        support = (pct_le_40 or s_le_3) and p50_ge_5
        neg_pct = saving_pct >= H1_NEG_SAVING_PCT - EPS
        neg_p50 = m_p50 <= H1_NEG_M1B_P50_MAX + EPS
        negated = neg_pct or neg_p50
        fav_ok = fav_pct is not None and fav_pct >= H1_FAVORABLE_CONTROL_PCT_MIN - EPS
        criteria = {
            "saving_pct_le_40": pct_le_40,
            "saving_s_le_3": s_le_3,
            "reversal_m1b_p50_ge_5": p50_ge_5,
            "support_condition_met": support,
            "negation_saving_pct_ge_70": neg_pct,
            "negation_m1b_p50_le_3": neg_p50,
            "negated": negated,
            "favorable_control_ge_70": fav_ok,
        }
        rev_desc = (
            f"反转臂 saving_pct={saving_pct:.2f}%、saving_s={saving_s:.3f} s、"
            f"M1b P50={m_p50:.3f} s（S0 P50={s_p50:.3f} s）"
        )
        fav_desc = (
            f"有利臂对照 saving_pct={fav_pct:.2f}%（≥70%: {fav_ok}）"
            if fav_pct is not None
            else "有利臂对照缺失（无法确认 ≥70%）"
        )
        if negated:
            status = "REFUTED"
            reasons: list[str] = []
            if neg_pct:
                reasons.append(f"saving_pct {saving_pct:.2f}% ≥ 70%")
            if neg_p50:
                reasons.append(f"M1b P50 {m_p50:.3f} s ≤ 3 s")
            explanation = (
                f"{rev_desc}；触发 H1 否定条件（{' 或 '.join(reasons)}）；{fav_desc}。"
                " 角色不对称预测不成立。"
            )
        elif support:
            if fav_ok:
                status = "SUPPORTED"
                explanation = (
                    f"{rev_desc}，满足 H1 支持条件（≤40% 或 ≤3.0 s，且 M1b P50 ≥5 s）；"
                    f"{fav_desc}；支持角色不对称（角色红利条件性）。"
                )
            else:
                status = "PARTIAL_SUPPORT"
                explanation = (
                    f"{rev_desc}，满足反转支持条件；但{fav_desc}，"
                    " 有利角色对照未达 ≥70%（或缺失），角色不对称对照不足，降级为部分支持。"
                )
        else:
            status = "BOUNDARY"
            explanation = (
                f"{rev_desc}；未满足支持条件且未触发否定条件（落在 40%–70% / 3–5 s 中间区），"
                f" H1 边界/不确定；{fav_desc}。"
            )
    notes = [
        "n 小（反转 M1b/S0 与有利 M1b/S0 均为小样本），不做强显著性宣称；bootstrap CI 为描述性。",
        "反转 S0（T04 add-on）与反转 M1b（T02 formal cloud）来自不同 campaign/时间块；"
        "时间块差异不得写成角色效应，bootstrap 未按时间块分层。",
        "H1 判据写死自 T04 PROTOCOL §2.1，未根据数据调阈值；不外推到其它账号对/provider。",
    ]
    if not sample_complete:
        notes.append("样本不完整（实际 n/臂与预注册不符，见验证表）；结论按实际 n 计算，不补足。")
    return {
        "id": "H1",
        "title": "H1 角色不对称",
        "statement": (
            "反转 126→163 的 M1b 省幅显著小于有利角色："
            "saving_pct ≤ 40% 或 saving_s ≤ 3.0 s，且反转 M1b e2e P50 ≥ 5 s；"
            "有利对照 ≥ 70% 更强；反转 ≥70% 或 M1b P50 ≤ 3 s → 否定；中间 → 边界/不确定。"
        ),
        "status": status,
        "status_cn": STATUS_LABELS.get(status, status),
        "thresholds": {
            "saving_pct_max": H1_SAVING_PCT_MAX,
            "saving_s_max": H1_SAVING_S_MAX,
            "reversal_m1b_p50_min": H1_M1B_P50_MIN,
            "favorable_control_pct_min": H1_FAVORABLE_CONTROL_PCT_MIN,
            "negation_saving_pct_min": H1_NEG_SAVING_PCT,
            "negation_m1b_p50_max": H1_NEG_M1B_P50_MAX,
        },
        "observed": {
            "reversal": {
                "m1b_p50_s": _round_or_none(m_p50),
                "s0_p50_s": _round_or_none(s_p50),
                "saving_s": _round_or_none(saving_s),
                "saving_pct": round(saving_pct, 2) if saving_pct is not None else None,
                "n_m1b_ok_e2e": reversal_comparison.get("n_m1b_ok_e2e"),
                "n_s0_ok_e2e": reversal_comparison.get("n_s0_ok_e2e"),
            },
            "favorable": {
                "m1b_p50_s": _round_or_none(fav_m),
                "s0_p50_s": _round_or_none(fav_s0),
                "saving_s": _round_or_none(fav_s),
                "saving_pct": round(fav_pct, 2) if fav_pct is not None else None,
                "n_m1b_ok_e2e": (favorable_comparison or {}).get("n_m1b_ok_e2e"),
                "n_s0_ok_e2e": (favorable_comparison or {}).get("n_s0_ok_e2e"),
            },
        },
        "criteria": criteria,
        "favorable_control": {
            "available": fav_pct is not None,
            "saving_pct": round(fav_pct, 2) if fav_pct is not None else None,
            "saving_s": _round_or_none(fav_s),
            "m1b_p50_s": _round_or_none(fav_m),
            "s0_p50_s": _round_or_none(fav_s0),
            "meets_70pct": fav_ok,
        },
        "bootstrap": reversal_comparison.get("bootstrap"),
        "evidence": [
            f"反转臂：{reversal_comparison.get('saving_definition')}；"
            f"observed saving_pct={round(saving_pct, 2) if saving_pct is not None else None}%, "
            f"saving_s={_round_or_none(saving_s)} s, M1b P50={_round_or_none(m_p50)} s。",
            f"有利臂对照：{fav_pct}% (≥70%: {fav_ok})。",
        ],
        "explanation": explanation,
        "notes": notes,
        "sample_complete": sample_complete,
    }


def evaluate_f3(
    *,
    fallback_rows: Sequence[Mapping[str, Any]],
    s0_p50: float | None,
    s0_n_ok: int | None,
    s0_source: str = "T04_S0_addon",
) -> dict[str, Any]:
    """T02 §12.5 F3 fallback e2e criterion (lead-approved formula)."""
    fb_rows = list(fallback_rows)
    fb_n = len(fb_rows)
    fb_ok = sum(1 for r in fb_rows if _ok(r))
    fb_e2e = [v for v in (_e2e(r) for r in fb_rows if _ok(r)) if v is not None]
    grace_values: list[float] = []
    grace_present = 0
    grace_missing = 0
    for rec in fb_rows:
        g = _num(_m1b_info(rec).get("grace_effective_s"))
        if g is None:
            grace_missing += 1
            grace_values.append(F3_GRACE_FALLBACK_DEFAULT_S)
        else:
            grace_present += 1
            grace_values.append(g)
    grace_p50 = median(grace_values) if grace_values else None
    grace_used = max(F3_GRACE_FLOOR_S, grace_p50) if grace_p50 is not None else None
    fallback_p50 = median(fb_e2e)
    s0_val = _num(s0_p50)
    result: dict[str, Any] = {
        "formula": "fallback_p50 <= s0_p50 + max(1.5, grace_effective_p50) + 0.5",
        "status": "N/A",
        "fallback_n": fb_n,
        "fallback_ok": fb_ok,
        "fallback_e2e_n": len(fb_e2e),
        "fallback_p50_s": _round_or_none(fallback_p50),
        "s0_p50_s": _round_or_none(s0_val),
        "s0_n_ok": s0_n_ok,
        "s0_source": s0_source,
        "grace_effective_values_s": [_round_or_none(v) for v in grace_values],
        "grace_present_n": grace_present,
        "grace_missing_n": grace_missing,
        "grace_missing_default_s": F3_GRACE_FALLBACK_DEFAULT_S,
        "grace_effective_p50_s": _round_or_none(grace_p50),
        "grace_used_s": _round_or_none(grace_used),
        "threshold_s": None,
        "delta_vs_s0_s": (
            _round_or_none(fallback_p50 - s0_val)
            if (fallback_p50 is not None and s0_val is not None)
            else None
        ),
        "headroom_s": None,
        "explanation": "",
    }
    if fb_n == 0:
        result["status"] = "N/A"
        result["explanation"] = "无回退轮（fallback=0）；F3 回退 e2e 判据 N/A（不设阈值）。"
    elif s0_val is None:
        result["status"] = "INSUFFICIENT"
        result["explanation"] = "无可用 T04 S0 ok e2e，无法计算 F3 阈值。"
    elif fallback_p50 is None:
        result["status"] = "INSUFFICIENT"
        result["explanation"] = "存在回退轮但无 ok 回退 e2e，无法计算 fallback_p50。"
    else:
        assert grace_used is not None
        threshold = s0_val + grace_used + F3_MARGIN_S
        headroom = threshold - fallback_p50
        status = "PASS" if fallback_p50 <= threshold + EPS else "FAIL"
        result.update(
            {
                "status": status,
                "threshold_s": _round_or_none(threshold),
                "headroom_s": _round_or_none(headroom),
                "explanation": (
                    f"fallback_p50={fallback_p50:.3f} s vs s0_p50({s0_source})={s0_val:.3f} s + "
                    f"max(1.5, grace_effective_p50={grace_p50:.3f})={grace_used:.3f} s + 0.5 s "
                    f"= {threshold:.3f} s；headroom={headroom:+.3f} s → {status}。"
                ),
            }
        )
    return result


def _p1_check_from_summary(p1: Mapping[str, Any]) -> dict[str, Any]:
    n_rows = int(p1.get("n_rows") or 0)
    n = int(p1.get("n") or 0)
    missing = p1.get("missing_rounds") or []
    if n_rows == 0:
        status = "N/A"
        note = "无 hit/early 轮（P1 不适用）"
    elif n < n_rows:
        status = "INSUFFICIENT"
        note = f"{n_rows - n} 轮缺少 P1 计数器，无法确认全部 <20"
    elif p1.get("all_lt_20") is True:
        status = "PASS"
        note = f"hit/early P1 max={p1.get('max')} < 20"
    else:
        status = "FAIL"
        note = f"{p1.get('ge_20')} 轮 P1 ≥20（max={p1.get('max')}）"
    return {
        "id": "hit_early_p1_lt20",
        "label": "hit/early P1 < 20",
        "required": "全部 hit/early 轮 P1 < 20（fallback P1 单列）",
        "observed": (
            f"n={n}/{n_rows}, p50={p1.get('p50')}, max={p1.get('max')}, "
            f"lt20={p1.get('lt_20')}, ge20={p1.get('ge_20')}"
        ),
        "status": status,
        "note": note,
        "details": {
            "n_rows": n_rows,
            "n": n,
            "p50": p1.get("p50"),
            "max": p1.get("max"),
            "lt_20": p1.get("lt_20"),
            "ge_20": p1.get("ge_20"),
            "all_lt_20": p1.get("all_lt_20"),
            "missing_rounds": missing,
        },
    }


def _e_msg_check(failures: Mapping[str, Any]) -> dict[str, Any]:
    count = int(failures.get("e_msg_timeout") or 0)
    return {
        "id": "e_msg_timeout_zero",
        "label": "E_MSG_TIMEOUT == 0",
        "required": "E_MSG_TIMEOUT 计数为 0",
        "observed": f"count={count}",
        "status": "PASS" if count == 0 else "FAIL",
        "note": "0 才支持稳定；出现即如实计入失败分类与 H2 判定",
        "details": {
            "count": count,
            "rounds": failures.get("e_msg_timeout_rounds") or [],
        },
    }


def _success_check(
    *, n_ok: int, n_total: int, rate: float | None, wilson_95: Any, min_rate: float, label: str
) -> dict[str, Any]:
    if n_total <= 0:
        return {
            "id": "success_ge_90pct",
            "label": label,
            "required": f"≥{min_rate * 100:.0f}%",
            "observed": "n=0",
            "status": "INSUFFICIENT",
            "details": {"n_ok": 0, "n_total": 0},
        }
    # Integer cross-multiplication avoids float boundary ambiguity.
    num, den = (9, 10) if abs(min_rate - 0.90) < 1e-9 else (3, 4)
    ok = n_ok * den >= n_total * num
    required_count = math.ceil(min_rate * n_total)
    return {
        "id": "success_ge_90pct",
        "label": label,
        "required": f"≥{min_rate * 100:.0f}%（n={n_total} → ≥{required_count}/{n_total}）",
        "observed": (
            f"{n_ok}/{n_total} = {rate * 100:.1f}%（Wilson 95% {_fmt_wilson(wilson_95)}）"
            if rate is not None
            else f"{n_ok}/{n_total}"
        ),
        "status": "PASS" if ok else "FAIL",
        "details": {
            "n_ok": n_ok,
            "n_total": n_total,
            "rate": rate,
            "required_count": required_count,
            "wilson_95": wilson_95,
            "min_rate": min_rate,
        },
    }


def _emails1_check(m1b_group: Mapping[str, Any]) -> dict[str, Any]:
    m = m1b_group.get("m1b") or {}
    e = m.get("emails_one") or {}
    n_one = int(e.get("n_one") or 0)
    n_total = int(e.get("n_total") or 0)
    rate = e.get("ratio")
    if n_total <= 0:
        return {
            "id": "emails_one_ge_75pct",
            "label": "emails=1 ≥ 75%",
            "required": "≥75%",
            "observed": "n=0",
            "status": "INSUFFICIENT",
            "details": {},
        }
    required_count = math.ceil(H2_EMAILS1_MIN_RATE * n_total)
    ok = n_one * 4 >= n_total * 3
    return {
        "id": "emails_one_ge_75pct",
        "label": "emails=1 比例 ≥ 75%（全 M1b 尝试为分母）",
        "required": f"≥75%（n={n_total} → ≥{required_count}/{n_total}）",
        "observed": (
            f"{n_one}/{n_total} = {rate * 100:.1f}%（Wilson 95% {_fmt_wilson(e.get('wilson_95'))}）"
            if rate is not None
            else f"{n_one}/{n_total}"
        ),
        "status": "PASS" if ok else "FAIL",
        "details": {
            "n_one": n_one,
            "n_total": n_total,
            "rate": rate,
            "required_count": required_count,
            "wilson_95": e.get("wilson_95"),
            "wilson_95_ok": e.get("wilson_95_ok"),
            "fallback_rounds_in_denominator": int((m.get("fallback") or {}).get("n") or 0),
        },
    }


def evaluate_h2(
    *,
    m1b_group: Mapping[str, Any],
    f3: Mapping[str, Any],
    reversal_comparison: Mapping[str, Any] | None = None,
    sample_complete: bool = True,
) -> dict[str, Any]:
    """H2 new-default stable cloud reversal (T04 PROTOCOL §2.1)."""
    malformed = "m1b" not in m1b_group or m1b_group.get("m1b") is None
    m = m1b_group.get("m1b") or {}
    failures = m1b_group.get("failures") or {}
    n_total = int(m1b_group.get("n_total") or 0)
    n_ok = int(m1b_group.get("n_ok") or 0)
    success = m1b_group.get("success") or {}
    rate = success.get("rate")
    emails = m.get("emails_one") or {}
    e_n_one = int(emails.get("n_one") or 0)
    fb = m.get("fallback") or {}
    fb_n = int(fb.get("n") or 0)
    fb_ok = int(fb.get("n_ok") or 0)
    p1 = m.get("p1_combined_early") or {}
    evidence = m.get("evidence") or {}

    if malformed or n_total == 0:
        checks: list[dict[str, Any]] = []
        status = "INSUFFICIENT"
        unmet: list[str] = ["no_reversal_m1b_rows"]
        neg_checks = [
            {"id": "success_lt_75pct", "label": "成功率 < 75% → H2 否定", "observed": "n=0", "triggered": None},
            {"id": "emails_one_lt_50pct", "label": "emails=1 < 50% → H2 否定", "observed": "n=0", "triggered": None},
        ]
        explanation = "反转 M1b 无数据，无法评估 H2。"
    else:
        success_chk = _success_check(
            n_ok=n_ok,
            n_total=n_total,
            rate=rate,
            wilson_95=success.get("wilson_95"),
            min_rate=H2_SUCCESS_MIN_RATE,
            label="反转 M1b 成功率 ≥ 90%（全 M1b 尝试为分母）",
        )
        emails_chk = _emails1_check(m1b_group)
        if fb_n == 0:
            fb_chk = {
                "id": "fallback_rounds_success",
                "label": "回退轮成功（fallback_ok == fallback_n）",
                "required": "fallback_ok == fallback_n；无 fallback 则 N/A",
                "observed": "无回退轮（N/A）",
                "status": "N/A",
                "details": {"fallback_n": 0, "fallback_ok": 0},
            }
        else:
            fb_chk = {
                "id": "fallback_rounds_success",
                "label": "回退轮成功（fallback_ok == fallback_n）",
                "required": "fallback_ok == fallback_n",
                "observed": f"fallback_ok={fb_ok}/{fb_n}",
                "status": "PASS" if fb_ok == fb_n else "FAIL",
                "details": {"fallback_n": fb_n, "fallback_ok": fb_ok},
            }
        f3_status = str(f3.get("status") or "INSUFFICIENT")
        f3_chk = {
            "id": "f3_fallback_e2e",
            "label": "F3 回退 e2e（fallback_p50 ≤ s0_p50 + max(1.5, grace_p50) + 0.5）",
            "required": f3.get("formula"),
            "observed": (
                f"{f3.get('explanation')}"
                if f3.get("explanation")
                else f"status={f3_status}"
            ),
            "status": f3_status,
            "details": dict(f3),
        }
        p1_chk = _p1_check_from_summary(p1)
        e_msg_chk = _e_msg_check(failures)
        checks = [success_chk, emails_chk, fb_chk, f3_chk, p1_chk, e_msg_chk]

        # Negation thresholds use integer cross-multiplication.
        success_neg = n_ok * 4 < n_total * 3
        emails1_neg = e_n_one * 2 < n_total
        neg_checks = [
            {
                "id": "success_lt_75pct",
                "label": "成功率 < 75% → H2 否定",
                "observed": f"{n_ok}/{n_total} = {(n_ok / n_total * 100):.1f}%",
                "triggered": bool(success_neg),
            },
            {
                "id": "emails_one_lt_50pct",
                "label": "emails=1 < 50% → H2 否定",
                "observed": f"{e_n_one}/{n_total} = {(e_n_one / n_total * 100):.1f}%",
                "triggered": bool(emails1_neg),
            },
        ]
        gating = checks
        failed_ids = [c["id"] for c in gating if c["status"] == "FAIL"]
        insufficient_ids = [c["id"] for c in gating if c["status"] == "INSUFFICIENT"]
        unmet = failed_ids + insufficient_ids
        if success_neg or emails1_neg:
            status = "REFUTED"
            reasons: list[str] = []
            if success_neg:
                reasons.append(f"成功率 {n_ok}/{n_total}={(n_ok / n_total * 100):.1f}% <75%")
            if emails1_neg:
                reasons.append(f"emails=1 {e_n_one}/{n_total}={(e_n_one / n_total * 100):.1f}% <50%")
            explanation = (
                f"触发 H2 否定线：{'；'.join(reasons)}。"
                " 报告为慢路径/角色反转边界，不硬凑。"
            )
        elif failed_ids:
            status = "NOT_MET"
            explanation = (
                "未触发 H2 否定线，但未达全部支持条件；未达项："
                + ", ".join(failed_ids)
                + "。如实报告，不宣称稳定。"
            )
        elif insufficient_ids:
            status = "INSUFFICIENT"
            explanation = (
                "未触发否定线，但以下判据证据不足："
                + ", ".join(insufficient_ids)
                + "；不足以支持 H2。"
            )
        else:
            status = "SUPPORTED"
            explanation = (
                f"反转 M1b 成功率 {n_ok}/{n_total}={(n_ok / n_total * 100):.1f}%（≥90%）、"
                f"emails=1 {e_n_one}/{n_total}={(e_n_one / n_total * 100):.1f}%（≥75%）、"
                f"回退轮 {fb_ok}/{fb_n}（无回退则 N/A）、F3 {f3_status}、"
                f"hit/early P1 {p1_chk['status']}、E_MSG_TIMEOUT {e_msg_chk['details']['count']}；"
                "H2 支持。"
            )

    return {
        "id": "H2",
        "title": "H2 新默认稳定云角色反转",
        "statement": (
            "新默认下 126→163 反转 M1b：成功率 ≥90%（≥11/12）、emails=1 ≥75%（≥9/12）、"
            "回退轮成功（fallback_ok==fallback_n；无 fallback 则 N/A）、F3 回退 e2e 通过、"
            "hit/early P1<20、E_MSG_TIMEOUT=0；成功率 <75% 或 emails=1 <50% → 否定。"
        ),
        "status": status,
        "status_cn": STATUS_LABELS.get(status, status),
        "thresholds": {
            "success_min_rate": H2_SUCCESS_MIN_RATE,
            "success_min_count_n12": 11,
            "emails_one_min_rate": H2_EMAILS1_MIN_RATE,
            "emails_one_min_count_n12": 9,
            "negation_success_max_rate": H2_NEG_SUCCESS_MAX_RATE,
            "negation_emails_one_max_rate": H2_NEG_EMAILS1_MAX_RATE,
            "p1_lt": P1_THRESHOLD,
            "e_msg_timeout_max": 0,
            "f3_formula": f3.get("formula"),
        },
        "checks": checks,
        "negation_checks": neg_checks,
        "unmet_criteria": unmet,
        "f3": dict(f3),
        "observed": {
            "n_total": n_total,
            "n_ok": n_ok,
            "success_rate": rate,
            "emails_one_n": e_n_one,
            "emails_one_rate": emails.get("ratio"),
            "fallback_n": fb_n,
            "fallback_ok": fb_ok,
            "p1_hit_early": {
                "n": p1.get("n"),
                "n_rows": p1.get("n_rows"),
                "max": p1.get("max"),
                "ge_20": p1.get("ge_20"),
            },
            "e_msg_timeout": int(failures.get("e_msg_timeout") or 0),
            "reversal_saving_pct": (reversal_comparison or {}).get("saving_pct"),
            "reversal_saving_s": (reversal_comparison or {}).get("saving_s"),
        },
        "evidence_info": {
            "status": "INFO",
            "pcap_available_rounds": (evidence or {}).get("pcap_available_rounds"),
            "hit_both_n": ((evidence or {}).get("hit") or {}).get("both_n"),
            "hit_n": ((evidence or {}).get("hit") or {}).get("n"),
            "fallback_both_n": ((evidence or {}).get("fallback") or {}).get("both_n"),
            "fallback_n": ((evidence or {}).get("fallback") or {}).get("n"),
            "hit_jsonl_proxy_n": ((evidence or {}).get("hit") or {}).get("jsonl_proxy_n"),
            "fallback_jsonl_proxy_n": ((evidence or {}).get("fallback") or {}).get("jsonl_proxy_n"),
            "note": (
                "证据 both 为 T02/T04 证据口径报告项（非 H2 硬阈值）；"
                "pcap 不可用时 both=null，仅报 JSONL 代理。"
            ),
        },
        "explanation": explanation,
        "notes": [
            "H2 判据写死自 T04 PROTOCOL §2.1；n 按实际样本动态计算 ceil 阈值（n=12 时即 ≥11/12、≥9/12）。",
            "与 T02 formal cloud 判据分层：T02 用 §12.5（emails=1 仅报告等），T04 用本 H2，两者分列、不互相覆盖。",
            "反转 S0（T04 add-on）与反转 M1b（T02 formal cloud）来自不同 campaign/时间块；"
            "同日/跨日仅作敏感性说明，不把时间块差异写成角色效应。",
            "n 小；不做强显著性宣称；不报更高分位。",
        ]
        + (
            ["样本不完整（实际 n/臂与预注册不符，见验证表）；阈值按实际 n 动态计算，不补足。"]
            if not sample_complete
            else []
        ),
        "sample_complete": sample_complete,
    }


def evaluate_t02_cloud_criteria(
    *,
    m1b_group: Mapping[str, Any],
    f3: Mapping[str, Any],
) -> dict[str, Any]:
    """T02 §12.5 cloud criteria, layered under T04 (never overriding T04 H2)."""
    m = m1b_group.get("m1b") or {}
    failures = m1b_group.get("failures") or {}
    n_total = int(m1b_group.get("n_total") or 0)
    n_ok = int(m1b_group.get("n_ok") or 0)
    success = m1b_group.get("success") or {}
    p1 = m.get("p1_combined_early") or {}
    p1_fb = m.get("p1_fallback") or {}
    emails = m.get("emails_one") or {}
    evidence = m.get("evidence") or {}
    e_msg = _e_msg_check(failures)
    if n_total <= 0:
        succ_chk = {
            "id": "success_ge_90pct",
            "label": "成功 ≥90%（T02 §12.5 cloud）",
            "required": "≥90%（n=12 → ≥11/12）",
            "observed": "n=0",
            "status": "INSUFFICIENT",
        }
    else:
        succ_chk = _success_check(
            n_ok=n_ok,
            n_total=n_total,
            rate=success.get("rate"),
            wilson_95=success.get("wilson_95"),
            min_rate=T02_CLOUD_SUCCESS_MIN_RATE,
            label="成功 ≥90%（T02 §12.5 cloud）",
        )
    p1_chk = _p1_check_from_summary(p1)
    f3_status = str(f3.get("status") or "INSUFFICIENT")
    f3_chk = {
        "id": "f3_fallback_e2e",
        "label": "F3 回退 e2e（与 T02 §12.5 对齐）",
        "required": f3.get("formula"),
        "observed": f3.get("explanation"),
        "status": f3_status,
        "details": dict(f3),
    }
    cls_counts = m.get("classification_counts") or {}
    all_classified = all(k in KNOWN_CLASSIFICATIONS for k in cls_counts) and "unknown" not in cls_counts
    explainable = bool(all_classified and n_total > 0)
    hit_n = int((m.get("hit") or {}).get("n") or 0)
    fb_n = int((m.get("fallback") or {}).get("n") or 0)
    hit_fb_chk = {
        "id": "hit_fallback_explainable",
        "label": "hit/fallback 可解释",
        "required": "hit/fallback 分类与证据可解释（报告项）",
        "observed": (
            f"hit={hit_n}, fallback={fb_n}, classifications={cls_counts}, "
            f"evidence hit both={((evidence.get('hit') or {}).get('both_n'))}/"
            f"{(evidence.get('hit') or {}).get('n')} (JSONL proxy "
            f"{((evidence.get('hit') or {}).get('jsonl_proxy_n'))}/"
            f"{(evidence.get('hit') or {}).get('n')}), "
            f"fallback both={((evidence.get('fallback') or {}).get('both_n'))}/"
            f"{(evidence.get('fallback') or {}).get('n')}"
        ),
        "status": "INFO" if explainable else "WARN",
        "details": {
            "classification_counts": cls_counts,
            "all_classified": all_classified,
            "hit_n": hit_n,
            "fallback_n": fb_n,
            "evidence": evidence,
        },
    }
    fb_p1_chk = {
        "id": "p1_fallback_reported",
        "label": "fallback P1 单列",
        "required": "单独报告实际值（不并入 hit/early <20 阈值）",
        "observed": (
            f"n={p1_fb.get('n')}/{p1_fb.get('n_rows')}, p50={p1_fb.get('p50')}, "
            f"max={p1_fb.get('max')}, ge20={p1_fb.get('ge_20')}"
        ),
        "status": "INFO",
        "details": p1_fb,
    }
    emails_chk = {
        "id": "emails_one_report_only",
        "label": "emails=1 仅报告（T02 §12.5 cloud）",
        "required": "仅报告；T04 H2 另有 ≥75% 阈值，分列不覆盖",
        "observed": (
            f"{emails.get('n_one')}/{emails.get('n_total')} = "
            f"{_fmt_pct((emails.get('ratio') or 0) * 100 if emails.get('ratio') is not None else None, 1)}"
            f"（Wilson 95% {_fmt_wilson(emails.get('wilson_95'))}）"
        ),
        "status": "INFO",
        "details": {
            "n_one": emails.get("n_one"),
            "n_total": emails.get("n_total"),
            "ratio": emails.get("ratio"),
            "wilson_95": emails.get("wilson_95"),
        },
    }
    no_6s_chk = {
        "id": "no_6s_threshold",
        "label": "不设 6.0 s e2e 阈值（T02 §12.5 cloud）",
        "required": "报告而不设 6.0 s 硬阈值",
        "observed": "未设 6.0 s 阈值；e2e 分位数仅作报告",
        "status": "INFO",
    }
    checks = [e_msg, succ_chk, hit_fb_chk, p1_chk, fb_p1_chk, emails_chk, f3_chk, no_6s_chk]
    gating_statuses = [e_msg["status"], succ_chk["status"], p1_chk["status"], f3_status]
    if n_total <= 0:
        overall = "INSUFFICIENT"
    elif any(s == "FAIL" for s in gating_statuses):
        overall = "FAIL"
    elif any(s == "INSUFFICIENT" for s in gating_statuses):
        overall = "INSUFFICIENT"
    else:
        overall = "PASS"
    return {
        "title": "T02 §12.5 cloud 判据（分层报告；不覆盖 T04 H2）",
        "data_source": "T02_formal_cloud（只读复用；新默认）",
        "s0_reference_for_f3": "T04_S0_addon（in-data；新默认、同方向）",
        "checks": checks,
        "overall_status": overall,
        "overall_status_cn": STATUS_LABELS.get(overall, overall),
        "note": (
            "T02 §12.5 判据与 T04 H2 分列、不互相覆盖：T02 cloud 的 emails=1 仅报告，"
            "T04 H2 要求 ≥75%；若 T02 通过而 T04 H2 未达，应如实写“T02 通过、T04 角色阈值未达”。"
            " F3 的 S0 参照使用本次 T04 S0 add-on；旧 T01 cloud S0 历史参照未自动读取（旧数据只作对照，除非显式传入）。"
        ),
    }


def evaluate_t02_real_lan_criteria(
    *,
    m1b_group: Mapping[str, Any],
    s0_group: Mapping[str, Any],
    comparison: Mapping[str, Any],
) -> dict[str, Any]:
    """T02 §12.5 real_mail_lan criteria, layered/report-only for T04."""
    m = m1b_group.get("m1b") or {}
    failures = m1b_group.get("failures") or {}
    n_total = int(m1b_group.get("n_total") or 0)
    n_ok = int(m1b_group.get("n_ok") or 0)
    success = m1b_group.get("success") or {}
    emails = m.get("emails_one") or {}
    p1 = m.get("p1_combined_early") or {}
    evidence = m.get("evidence") or {}
    m_p50 = _num(comparison.get("m1b_p50_s"))
    s_p50 = _num(comparison.get("s0_p50_s"))

    if n_total <= 0:
        emails_chk = {
            "id": "emails_one_ge_90pct",
            "label": "M1b emails=1 ≥90%（T02 §12.5 real_lan）",
            "required": "≥90%（n=20 → ≥18/20）",
            "observed": "n=0",
            "status": "INSUFFICIENT",
        }
        succ_chk = {
            "id": "success_ge_90pct",
            "label": "M1b 成功 ≥90%（T02 §12.5 real_lan）",
            "required": "≥90%（n=20 → ≥18/20）",
            "observed": "n=0",
            "status": "INSUFFICIENT",
        }
    else:
        n_one = int(emails.get("n_one") or 0)
        emails_ok = n_one * 10 >= n_total * 9
        req_e = math.ceil(T02_REAL_LAN_EMAILS1_MIN_RATE * n_total)
        emails_chk = {
            "id": "emails_one_ge_90pct",
            "label": "M1b emails=1 ≥90%（T02 §12.5 real_lan）",
            "required": f"≥90%（n={n_total} → ≥{req_e}/{n_total}）",
            "observed": (
                f"{n_one}/{n_total} = {(n_one / n_total * 100):.1f}%"
                f"（Wilson 95% {_fmt_wilson(emails.get('wilson_95'))}）"
            ),
            "status": "PASS" if emails_ok else "FAIL",
            "details": {"n_one": n_one, "n_total": n_total, "required_count": req_e},
        }
        succ_chk = _success_check(
            n_ok=n_ok,
            n_total=n_total,
            rate=success.get("rate"),
            wilson_95=success.get("wilson_95"),
            min_rate=T02_REAL_LAN_SUCCESS_MIN_RATE,
            label="M1b 成功 ≥90%（T02 §12.5 real_lan）",
        )
    if m_p50 is not None and s_p50 is not None:
        e2e_ok = m_p50 <= s_p50 - T02_REAL_LAN_E2E_MARGIN_S + EPS
        e2e_chk = {
            "id": "e2e_median_le_s0_minus_1s",
            "label": "M1b e2e 中位 ≤ S0 中位 − 1.0 s",
            "required": "M1b P50 ≤ S0 P50 − 1.0 s",
            "observed": f"M1b P50={m_p50:.3f} s vs S0 P50={s_p50:.3f} s（saving={comparison.get('saving_s')} s）",
            "status": "PASS" if e2e_ok else "FAIL",
            "details": {
                "m1b_p50_s": _round_or_none(m_p50),
                "s0_p50_s": _round_or_none(s_p50),
                "margin_s": T02_REAL_LAN_E2E_MARGIN_S,
            },
        }
    else:
        e2e_chk = {
            "id": "e2e_median_le_s0_minus_1s",
            "label": "M1b e2e 中位 ≤ S0 中位 − 1.0 s",
            "required": "M1b P50 ≤ S0 P50 − 1.0 s",
            "observed": "M1b/S0 ok e2e 不足",
            "status": "INSUFFICIENT",
        }
    p1_chk = _p1_check_from_summary(p1)
    ev_hit = evidence.get("hit") or {}
    ev_fb = evidence.get("fallback") or {}
    pcap_avail = int(evidence.get("pcap_available_rounds") or 0)
    eligible = int(evidence.get("eligible_total") or 0)
    both_total = evidence.get("both_total")
    if eligible <= 0:
        ev_chk = {
            "id": "evidence_ge_90pct",
            "label": "M1b 证据 ≥90%",
            "required": "hit+fallback both ≥90%（需 raw pcap）",
            "observed": "无 M1b 记录",
            "status": "N/A",
        }
    elif pcap_avail == 0 or both_total is None:
        ev_chk = {
            "id": "evidence_ge_90pct",
            "label": "M1b 证据 ≥90%",
            "required": "hit+fallback both ≥90%（需 raw pcap）",
            "observed": (
                f"pcap 不可用（0/{eligible} 轮）；JSONL 代理 hit={ev_hit.get('jsonl_proxy_n')}/{ev_hit.get('n')}, "
                f"fallback={ev_fb.get('jsonl_proxy_n')}/{ev_fb.get('n')}"
            ),
            "status": "INSUFFICIENT",
            "details": {"evidence": evidence},
        }
    else:
        req_ev = math.ceil(T02_EVIDENCE_MIN_RATE * eligible)
        ev_ok = (both_total * 10 >= eligible * 9) and (pcap_avail == eligible)
        ev_chk = {
            "id": "evidence_ge_90pct",
            "label": "M1b 证据 ≥90%",
            "required": f"both ≥90%（n={eligible} → ≥{req_ev}/{eligible}）",
            "observed": (
                f"pcap available {pcap_avail}/{eligible}; both={both_total}/{eligible}; "
                f"hit both={ev_hit.get('both_n')}/{ev_hit.get('n')}; "
                f"fallback both={ev_fb.get('both_n')}/{ev_fb.get('n')}"
            ),
            "status": "PASS" if ev_ok else "FAIL",
            "details": {"evidence": evidence, "both_total": both_total, "pcap_available_rounds": pcap_avail},
        }
    fb = m.get("fallback") or {}
    fb_n = int(fb.get("n") or 0)
    fb_ok = int(fb.get("n_ok") or 0)
    fb_chk = {
        "id": "fallback_reported",
        "label": "回退轮单列并报代价",
        "required": "fallback 单列；成本报告",
        "observed": (
            f"fallback={fb_n}/{n_total}"
            + (
                f", fallback_ok={fb_ok}/{fb_n}, fallback e2e P50={fb.get('e2e_s', {}).get('p50')}"
                if fb_n
                else "（无回退）"
            )
            + f", E_MSG_TIMEOUT={int(failures.get('e_msg_timeout') or 0)}"
        ),
        "status": "INFO",
        "details": {"fallback": fb, "e_msg_timeout": int(failures.get("e_msg_timeout") or 0)},
    }
    checks = [emails_chk, succ_chk, e2e_chk, p1_chk, ev_chk, fb_chk]
    gating_statuses = [emails_chk["status"], succ_chk["status"], e2e_chk["status"], p1_chk["status"], ev_chk["status"]]
    if n_total <= 0:
        overall = "INSUFFICIENT"
    elif any(s == "FAIL" for s in gating_statuses):
        overall = "FAIL"
    elif any(s == "INSUFFICIENT" for s in gating_statuses):
        overall = "INCOMPLETE"
    else:
        overall = "PASS"
    return {
        "title": "T02 §12.5 real_mail_lan 判据（分层/参考；不覆盖 T04 H1/H3）",
        "data_source": "T02_formal_real_lan（只读复用；新默认）",
        "checks": checks,
        "overall_status": overall,
        "overall_status_cn": STATUS_LABELS.get(overall, overall),
        "note": (
            "T02 §12.5 real_mail_lan 判据仅分层/参考；T04 的有利臂对照与 H1/H3 使用 T04 口径。"
            " 证据 ≥90% 需要 raw pcap；无 raw 时该项为 INSUFFICIENT、整体为 INCOMPLETE，"
            "不把缺证据写成 PASS/FAIL。"
        ),
    }


def _build_h3(
    *,
    favorable_rows_m1b: Sequence[Mapping[str, Any]],
    favorable_rows_s0: Sequence[Mapping[str, Any]],
    reversal_rows_m1b: Sequence[Mapping[str, Any]],
    reversal_rows_s0: Sequence[Mapping[str, Any]],
    favorable_table: Mapping[str, Any],
    reversal_table: Mapping[str, Any],
    h1: Mapping[str, Any],
    h2: Mapping[str, Any],
    t02_cloud: Mapping[str, Any],
    h3_time_block: Mapping[str, Any],
) -> dict[str, Any]:
    fav_cmp = favorable_table.get("comparison") or {}
    rev_cmp = reversal_table.get("comparison") or {}
    fav_m1b = favorable_table.get("m1b") or {}
    rev_m1b = reversal_table.get("m1b") or {}
    fav_s0 = favorable_table.get("s0") or {}
    rev_s0 = reversal_table.get("s0") or {}

    def _sends(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        a_vals = [_emails_a(r) for r in rows]
        b_vals = [_emails_b(r) for r in rows]
        a_known = [v for v in a_vals if v is not None]
        b_known = [v for v in b_vals if v is not None]
        fails = summarize_failures(rows)
        return {
            "n_rows": len(rows),
            "emails_a_total": sum(a_known),
            "emails_b_total": sum(b_known),
            "a_missing_rows": len(a_vals) - len(a_known),
            "b_missing_rows": len(b_vals) - len(b_known),
            "failed_rounds": fails["failed_rounds"],
            "by_error_code": fails["by_error_code"],
            "by_failure_stage": fails["by_failure_stage"],
        }

    rev_hop1 = (rev_m1b.get("hop1_s") or {}).get("p50")
    rev_m1b_p50 = rev_cmp.get("m1b_p50_s")
    fav_all_rows = list(favorable_rows_m1b) + list(favorable_rows_s0)
    rev_all_rows = list(reversal_rows_m1b) + list(reversal_rows_s0)
    rev_ratio = (
        (rev_hop1 / rev_m1b_p50)
        if (rev_hop1 is not None and rev_m1b_p50 not in (None, 0))
        else None
    )
    slow_hop1_dominant = bool(
        rev_hop1 is not None
        and rev_m1b_p50 is not None
        and rev_hop1 >= H1_M1B_P50_MIN - EPS
        and rev_ratio is not None
        and rev_ratio >= 0.5
    )
    fav_hop1 = (fav_m1b.get("hop1_s") or {}).get("p50")
    fav_m1b_p50 = fav_cmp.get("m1b_p50_s")
    fav_saving_pct = fav_cmp.get("saving_pct")
    rev_saving_pct = rev_cmp.get("saving_pct")

    h1_status = h1.get("status")
    if h1_status == "SUPPORTED":
        h3_status = "CONDITIONAL_SUPPORT"
        dividend_conditional: bool | None = True
    elif h1_status == "PARTIAL_SUPPORT":
        h3_status = "PARTIAL"
        dividend_conditional = None
    elif h1_status == "BOUNDARY":
        h3_status = "BOUNDARY"
        dividend_conditional = None
    elif h1_status == "REFUTED":
        h3_status = "REFUTED"
        dividend_conditional = False
    else:
        h3_status = "INSUFFICIENT"
        dividend_conditional = None

    def _pct_txt(v: Any) -> str:
        return f"{v:.2f}%" if v is not None else "—"

    def _sec_txt(v: Any) -> str:
        return f"{v:.3f} s" if v is not None else "—"

    new_fav_saving = _pct_txt(fav_saving_pct)
    new_rev_saving = _pct_txt(rev_saving_pct)
    new_h2 = h2.get("status")
    new_h1 = h1.get("status")
    hop1_share = f"{rev_ratio * 100:.1f}%" if rev_ratio is not None else "—"

    decision_table = [
        {
            "scenario": "有利角色 163→126（快收件箱 126 响应；慢 hop2 可被 M1b 命中消除）",
            "old_defaults_old_data": (
                f"{OLD_REFERENCE['favorable']['campaign']}：M1b {OLD_REFERENCE['favorable']['m1b']}；"
                f"M1b P50 {OLD_REFERENCE['favorable']['m1b_p50_s']} s vs S0 P50 "
                f"{OLD_REFERENCE['favorable']['s0_p50_s']} s，省幅 {OLD_REFERENCE['favorable']['saving_pct']}%；"
                f"{OLD_REFERENCE['favorable']['m1a']}"
            ),
            "new_defaults_current_data": (
                f"本次 T02 formal real_lan（新默认）：M1b P50={_sec_txt(fav_m1b_p50)} vs "
                f"S0 P50={_sec_txt(fav_cmp.get('s0_p50_s'))}，saving={new_fav_saving}；"
                f"M1b 成功 {fav_m1b.get('n_ok')}/{fav_m1b.get('n_total')}，"
                f"emails=1 {(fav_m1b.get('m1b') or {}).get('emails_one', {}).get('n_one')}/"
                f"{(fav_m1b.get('m1b') or {}).get('emails_one', {}).get('n_total')}，"
                f"回退 {(fav_m1b.get('m1b') or {}).get('fallback', {}).get('n')}/"
                f"{fav_m1b.get('n_total')}；H1 有利对照 ≥70%: "
                f"{h1.get('criteria', {}).get('favorable_control_ge_70')}。"
            ),
            "conclusion_supported_by_current_data": (
                (
                    "本次新默认有利角色复现大省幅（≥70%）与 M1b 单投递倾向；"
                    "省幅数值与旧数据分列，不把旧数字当新结果。"
                )
                if (fav_saving_pct is not None and fav_saving_pct >= 70.0)
                else (
                    "本次有利臂省幅未达 ≥70% 或数据不足；不能沿用‘有利角色大省幅’作为本次结论，"
                    "按观测值如实报告。"
                )
            ),
            "extrapolation_guard": (
                "仅本次 163↔126 pair、新默认、当前样本；不外推到其它 provider/账号对，"
                "不把旧 84.6% 当新默认实测。"
            ),
        },
        {
            "scenario": "反转角色 126→163（慢收件箱 163 落 hop1；hop1 不可被 M1b 消除）",
            "old_defaults_old_data": (
                f"{OLD_REFERENCE['reversal']['campaign']}：M1b {OLD_REFERENCE['reversal']['m1b']}；"
                f"hit P50 {OLD_REFERENCE['reversal']['m1b_hit_p50_s']} s vs "
                f"{OLD_REFERENCE['reversal']['s0_ref']}，省幅 {OLD_REFERENCE['reversal']['saving_pct']}%；"
                f"hop1 {OLD_REFERENCE['reversal']['hop1']}"
            ),
            "new_defaults_current_data": (
                f"本次 T02 formal cloud + T04 S0 add-on（新默认）：M1b P50={_sec_txt(rev_cmp.get('m1b_p50_s'))} vs "
                f"S0 P50={_sec_txt(rev_cmp.get('s0_p50_s'))}，saving={new_rev_saving}；"
                f"M1b 成功 {rev_m1b.get('n_ok')}/{rev_m1b.get('n_total')}，"
                f"emails=1 {(rev_m1b.get('m1b') or {}).get('emails_one', {}).get('n_one')}/"
                f"{(rev_m1b.get('m1b') or {}).get('emails_one', {}).get('n_total')}，"
                f"fallback {(rev_m1b.get('m1b') or {}).get('fallback', {}).get('n')}/{rev_m1b.get('n_total')}，"
                f"F3={((h2.get('f3') or {}).get('status'))}，E_MSG_TIMEOUT={h2.get('observed', {}).get('e_msg_timeout')}；"
                f"hop1 P50={_sec_txt(rev_hop1)}（占 M1b P50 {hop1_share}）；"
                f"H1={new_h1}，H2={new_h2}。"
            ),
            "conclusion_supported_by_current_data": (
                (
                    "本次新默认反转臂支持 H1（省幅 ≤40% 或 ≤3.0 s 且 M1b P50 ≥5 s，且有利对照 ≥70%），"
                    "反转+慢 hop1 主导；"
                    + (
                        "H2 支持：反转 M1b 在新默认下稳定（成功/emails=1/回退/F3/P1/E_MSG 全达）。"
                        if new_h2 == "SUPPORTED"
                        else (
                            "H2 否定：新默认下反转仍不稳（未达否定线）；慢路径/角色反转边界仍在。"
                            if new_h2 == "REFUTED"
                            else f"H2 未达（{new_h2}）：如实报告未达项，不宣称稳定。"
                        )
                    )
                )
                if new_h1 == "SUPPORTED"
                else (
                    (
                        "本次新默认反转臂省幅达到 ≥70% 或 M1b P50 ≤3 s，H1 否定："
                        "旧‘反转省幅小/角色红利不可外推’叙述在本样本不成立，需更新决策表（仅本次数据）。"
                    )
                    if new_h1 == "REFUTED"
                    else (
                        f"本次数据对 H1 为 {new_h1}（边界/部分/不足）；不宣称角色不对称或角色红利条件性成立，"
                        "仅报告观测省幅、hop1 与 H2 结果。"
                    )
                )
            ),
            "extrapolation_guard": (
                "反转 S0（T04 add-on，seed 20261223）与 T02 formal cloud（seed 20261218）不同 campaign/时间块；"
                "同日/跨日见时间块说明，不把时间块差异写成角色效应；不外推其它 provider。"
            ),
        },
        {
            "scenario": "M1b 单投递与回退代价（条件式）",
            "old_defaults_old_data": (
                "旧默认：有利 T02 real_lan 7/7 单投递（省 84.6%）；旧 cloud 0.8 s grace 下 2/4 early_but_fallback + "
                "1 E_MSG_TIMEOUT（3/4 ok，省 21.3%）。"
            ),
            "new_defaults_current_data": (
                f"新默认有利臂：emails=1 {((fav_m1b.get('m1b') or {}).get('emails_one') or {}).get('n_one')}/"
                f"{((fav_m1b.get('m1b') or {}).get('emails_one') or {}).get('n_total')}，"
                f"fallback {((fav_m1b.get('m1b') or {}).get('fallback') or {}).get('n')}/"
                f"{fav_m1b.get('n_total')}；反转臂：emails=1 "
                f"{((rev_m1b.get('m1b') or {}).get('emails_one') or {}).get('n_one')}/"
                f"{((rev_m1b.get('m1b') or {}).get('emails_one') or {}).get('n_total')}，"
                f"fallback {((rev_m1b.get('m1b') or {}).get('fallback') or {}).get('n')}/"
                f"{rev_m1b.get('n_total')}（ok "
                f"{((rev_m1b.get('m1b') or {}).get('fallback') or {}).get('n_ok')}），"
                f"F3={((h2.get('f3') or {}).get('status'))}，E_MSG_TIMEOUT={h2.get('observed', {}).get('e_msg_timeout')}。"
            ),
            "conclusion_supported_by_current_data": (
                (
                    "新默认下本次数据支持条件式 M1b：有利角色大省幅；反转臂按 H2 结果如实表述"
                    f"（H2={new_h2}）。"
                )
                if (fav_saving_pct is not None and fav_saving_pct >= 70.0)
                else (
                    f"本次数据不足/未达有利角色大省幅；M1b 条件式结论仅供本次报告（H2={new_h2}），不外推。"
                )
            ),
            "extrapolation_guard": (
                "M1b 省幅取决于角色/慢 hop 位置；不写成‘单投递普遍省 80%’；"
                "单封/回退代价仅针对本次 163↔126 与新默认，不外推其它 pair/provider。"
            ),
        },
        {
            "scenario": "角色三因子决策规则（H3，探索性）",
            "old_defaults_old_data": (
                "旧数据：F1 发起方可达 + F2 发送可靠 + F3 响应方快收件箱；"
                "163→126 有利角色大省幅、126→163 反转受慢 hop1 限制（省 13–21%）。"
            ),
            "new_defaults_current_data": (
                f"F1 代理：两臂 A 侧候选投递/成功轮可运行（本次不重建 NAT 分类；F1 由 T03/旧 matrix 支撑）；"
                f"F2 代理（M1b+S0）：有利 A(163) 发 {_sends(fav_all_rows).get('emails_a_total')}、"
                f"B(126) 发 {_sends(fav_all_rows).get('emails_b_total')}；"
                f"反转 A(126) 发 {_sends(rev_all_rows).get('emails_a_total')}、"
                f"B(163) 发 {_sends(rev_all_rows).get('emails_b_total')}（含回退），"
                f"错误码 {sorted((_sends(rev_all_rows).get('by_error_code') or {}).keys())}；"
                f"F3 代理：反转 S0 hop1 P50={_sec_txt((rev_s0.get('hop1_s') or {}).get('p50'))}、"
                f"hop2 P50={_sec_txt((rev_s0.get('hop2_s') or {}).get('p50'))}；"
                f"有利 S0 hop1 P50={_sec_txt((fav_s0.get('hop1_s') or {}).get('p50'))}、"
                f"hop2 P50={_sec_txt((fav_s0.get('hop2_s') or {}).get('p50'))}；"
                f"反转 M1b hop1 P50={_sec_txt(rev_hop1)}；H3={h3_status}。"
            ),
            "conclusion_supported_by_current_data": (
                "本次数据支持条件性规则：慢收件箱落在响应方/慢 hop1（反转 126→163）时省幅受限，"
                "慢收件箱落在 hop2（有利 163→126）时 M1b 命中可消除慢 hop2；角色红利条件性、"
                "反转+慢 hop1 主导。"
                if h3_status == "CONDITIONAL_SUPPORT"
                else (
                    "本次数据未足以支持条件性三因子结论；按 H1/H2 实际状态如实更新，不把旧规则外推为普遍规律。"
                )
            ),
            "extrapolation_guard": (
                "探索性；F1 未被本次直接测量（依赖 T03/旧 matrix），F2/F3 为本次代理指标；"
                "角色目前写死在邀请码，脚本不声称自动 NAT 分类/自动选角色；不外推其它 pair/provider。"
            ),
        },
    ]

    return {
        "id": "H3",
        "title": "H3 角色三因子决策规则（探索性）",
        "statement": (
            "F1 发起方可达 + F2 发起方发送可靠 + F3 响应方快收件箱；"
            "若两侧发送都可靠，则慢收件箱一侧发起、快收件箱一侧响应更优；"
            "省幅与 hop 位置对照支持其条件性。"
        ),
        "status": h3_status,
        "status_cn": STATUS_LABELS.get(h3_status, h3_status),
        "role_dividend_conditional": dividend_conditional,
        "slow_hop1_dominant_reversal": slow_hop1_dominant,
        "hop1_share_of_m1b_p50_pct": round(rev_ratio * 100.0, 2) if rev_ratio is not None else None,
        "factors": {
            "F1_initiator_reachability": {
                "name": "F1 发起方可达",
                "observed": (
                    f"反转 M1b 成功 {rev_m1b.get('n_ok')}/{rev_m1b.get('n_total')}、"
                    f"S0 成功 {rev_s0.get('n_ok')}/{rev_s0.get('n_total')}；"
                    f"有利 M1b 成功 {fav_m1b.get('n_ok')}/{fav_m1b.get('n_total')}、"
                    f"S0 成功 {fav_s0.get('n_ok')}/{fav_s0.get('n_total')}"
                ),
                "note": "本次数据不直接测 NAT/过滤分类；F1 由 T03 E-NAT 与旧 matrix 支撑，两臂 A 侧均观察到候选投递/连接。",
            },
            "F2_initiator_send_reliability": {
                "name": "F2 发起方发送可靠",
                "scope": "M1b + S0 rows in each arm",
                "favorable": _sends(fav_all_rows),
                "reversal": _sends(rev_all_rows),
                "note": (
                    "A=发起方（有利 163 / 反转 126），B=响应方（S0 与回退时由 B 发候选）；"
                    "按 counters.emails_sent_a/b 汇总，失败按 error_code/failure_stage 列示；"
                    "发送可靠性不与消息阶段超时混淆。"
                ),
            },
            "F3_responder_fast_inbox": {
                "name": "F3 响应方快收件箱",
                "reversal_s0_hop1_s": rev_s0.get("hop1_s"),
                "reversal_s0_hop2_s": rev_s0.get("hop2_s"),
                "favorable_s0_hop1_s": fav_s0.get("hop1_s"),
                "favorable_s0_hop2_s": fav_s0.get("hop2_s"),
                "reversal_m1b_hop1_s": rev_m1b.get("hop1_s"),
                "favorable_m1b_hop1_s": fav_m1b.get("hop1_s"),
                "note": (
                    "hop1 = 响应方收发起方候选（反转 126→163 为慢 163 收件箱；有利 163→126 为快 126 收件箱）；"
                    "hop2 = 发起方收响应方候选（仅 S0/回退路径；M1b 命中时被消除）。"
                ),
            },
        },
        "saving_contrast": {
            "favorable": {
                "m1b_p50_s": fav_cmp.get("m1b_p50_s"),
                "s0_p50_s": fav_cmp.get("s0_p50_s"),
                "saving_s": fav_cmp.get("saving_s"),
                "saving_pct": fav_cmp.get("saving_pct"),
            },
            "reversal": {
                "m1b_p50_s": rev_cmp.get("m1b_p50_s"),
                "s0_p50_s": rev_cmp.get("s0_p50_s"),
                "saving_s": rev_cmp.get("saving_s"),
                "saving_pct": rev_cmp.get("saving_pct"),
            },
            "favorable_minus_reversal_pct_points": (
                round(fav_saving_pct - rev_saving_pct, 2)
                if (fav_saving_pct is not None and rev_saving_pct is not None)
                else None
            ),
            "slow_hop1_dominant_reversal": slow_hop1_dominant,
            "hop1_share_of_m1b_p50_pct": round(rev_ratio * 100.0, 2) if rev_ratio is not None else None,
        },
        "decision_table": decision_table,
        "time_block_note": h3_time_block.get("caveat"),
        "notes": [
            "反转+慢 hop1 主导：M1b 命中时消除的是 hop2；慢收件箱落在 hop1 时 M1b 无法消除，故反转省幅受限/回退风险。",
            "角色红利条件性：有利角色大省幅不能外推到反转方向或其它 provider/账号对；新默认是否改变旧边界以本次 H1/H2 实测为准。",
            "旧列仅为静态历史对照（旧数据/旧默认），与本次新默认数据分列；跨 campaign 对比不构成因果归因。",
            "H3 为探索性；n 小、不同时间块、F1 依赖 T03/旧 matrix、F2/F3 为本次代理指标。",
        ],
    }


# ---------------------------------------------------------------------------
# time-block / same-day stratification
# ---------------------------------------------------------------------------
def _date_summary(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    rows = list(rows)
    ts_vals: list[datetime] = []
    by_local: dict[str, list[Mapping[str, Any]]] = {}
    for rec in rows:
        dt = _parse_ts_utc(rec.get("ts_utc"))
        if dt is None:
            continue
        ts_vals.append(dt)
        local_date = dt.astimezone(LOCAL_TZ).date().isoformat()
        by_local.setdefault(local_date, []).append(rec)
    by_local_out: dict[str, Any] = {}
    for date_str in sorted(by_local):
        sub = by_local[date_str]
        ok_sub = [r for r in sub if _ok(r)]
        e2e_vals = [v for v in (_e2e(r) for r in ok_sub) if v is not None]
        by_local_out[date_str] = {
            "n": len(sub),
            "n_ok": len(ok_sub),
            "e2e_p50_s": _round_or_none(median(e2e_vals)) if e2e_vals else None,
        }
    return {
        "n": len(rows),
        "n_ts_parsed": len(ts_vals),
        "first_ts_utc": min(ts_vals).strftime("%Y-%m-%dT%H:%M:%SZ") if ts_vals else None,
        "last_ts_utc": max(ts_vals).strftime("%Y-%m-%dT%H:%M:%SZ") if ts_vals else None,
        "utc_dates": sorted({dt.date().isoformat() for dt in ts_vals}),
        "local_dates": sorted(by_local),
        "by_local_date": by_local_out,
        "timezone_for_local_dates": "Asia/Shanghai",
    }


def build_time_block(
    cloud_m1b_rows: Sequence[Mapping[str, Any]],
    s0_addon_rows: Sequence[Mapping[str, Any]],
    *,
    flag: bool | None,
) -> dict[str, Any]:
    """Report time-block composition and lead-specified same-day flag.

    The flag is a labelling/sensitivity aid only: T02 formal cloud and T04 S0
    are different campaigns (seed 20261218 vs 20261223) and not interleaved.
    """
    cloud = _date_summary(cloud_m1b_rows)
    s0 = _date_summary(s0_addon_rows)
    c_local, s_local = cloud["local_dates"], s0["local_dates"]
    c_utc, s_utc = cloud["utc_dates"], s0["utc_dates"]
    observed_same_local: bool | None
    if c_local and s_local:
        observed_same_local = len(c_local) == 1 and len(s_local) == 1 and c_local == s_local
    else:
        observed_same_local = None
    observed_same_utc: bool | None
    if c_utc and s_utc:
        observed_same_utc = len(c_utc) == 1 and len(s_utc) == 1 and c_utc == s_utc
    else:
        observed_same_utc = None
    gap_days: int | None = None
    if len(c_local) == 1 and len(s_local) == 1:
        try:
            gap_days = (
                datetime.fromisoformat(s_local[0]).date()
                - datetime.fromisoformat(c_local[0]).date()
            ).days
        except ValueError:
            gap_days = None
    flag_consistent: bool | None = None
    if flag is not None and observed_same_local is not None:
        flag_consistent = bool(flag) == observed_same_local

    if flag is True:
        flag_text = "同日/紧邻（lead 指定）"
    elif flag is False:
        flag_text = "跨日（lead 指定）"
    else:
        flag_text = "未指定（待 lead 填；可传 --s0-same-day / --no-s0-same-day）"
    if observed_same_local is True:
        obs_text = f"按 ts_utc（Asia/Shanghai）观察：同日（{', '.join(c_local)}）"
    elif observed_same_local is False:
        obs_text = (
            f"按 ts_utc（Asia/Shanghai）观察：跨日/不同日（cloud M1b={c_local}, "
            f"S0 add-on={s_local}, gap={gap_days} 天）"
        )
    else:
        obs_text = "按 ts_utc 无法判断（缺少可解析 ts_utc）"
    caveat = (
        "T04 S0 与 T02 cloud 为不同 campaign/时间块（seed 20261218 vs 20261223；非随机交错）；"
        "同日/跨日仅作敏感性说明，不把时间块差异写成角色效应；bootstrap CI 未按时间块分层。"
    )
    return {
        "s0_same_day_flag": flag,
        "s0_same_day_flag_text": flag_text,
        "observed_same_local_date": observed_same_local,
        "observed_same_utc_date": observed_same_utc,
        "flag_consistent_with_observed_local_date": flag_consistent,
        "date_gap_days": gap_days,
        "cloud_m1b": cloud,
        "s0_addon": s0,
        "status_text": f"{flag_text}；{obs_text}",
        "observed_text": obs_text,
        "caveat": caveat,
        "sensitivity_note": (
            "若 lead 标记为跨日，S0/M1b 的 e2e 差异包含时间块/负载/网络状态差异，"
            "不能全部归因于角色或 M1b 机制；若为同日，也仍是两个非交错 campaign，"
            "仅降低（而非消除）时间块混淆。"
        ),
    }


# ---------------------------------------------------------------------------
# budget / accounting
# ---------------------------------------------------------------------------
def build_budget(
    loaded_by_key: Mapping[str, LoadedSource],
    *,
    prior_real: int,
    cap: int,
) -> dict[str, Any]:
    files_out: list[dict[str, Any]] = []
    global_warnings: list[str] = []
    new_real_total = 0
    emails_missing_total = 0
    directional_complete = True
    all_directional_missing: list[dict[str, Any]] = []
    all_mismatch: list[dict[str, Any]] = []
    counted_sources: list[str] = []
    expected_counted = [0, 0]
    expected_all = [0, 0]
    sent_163_total = 0
    sent_126_total = 0
    by_source_direction: dict[str, Any] = {}
    for key in SOURCE_ORDER:
        spec = SOURCE_SPECS[key]
        expected_all[0] += spec.emails_range[0]
        expected_all[1] += spec.emails_range[1]
        src = loaded_by_key.get(key)
        if src is None:
            entry = {
                "key": spec.key,
                "role_source": spec.role_source,
                "file": None,
                "provided": False,
                "counted": False,
                "rows": 0,
                "expected_rows": spec.expected_rows,
                "expected_emails_range": list(spec.emails_range),
                "emails_total": None,
                "emails_missing_rows": [],
                "within_expected_range": None,
                "sent_163": None,
                "sent_126": None,
                "directional_known_rows": 0,
                "directional_missing_rows": [],
                "directional_sum_matches": None,
                "warnings": [],
                "note": (
                    "未提供 --home：12–24 封未计入 total_real（累计预算为下限）；"
                    "如已采集 home，请传入 --home 后重算（不进入角色主表/role_rounds）。"
                ),
            }
            files_out.append(entry)
            global_warnings.append(
                "T02_formal_home 未提供（--home 省略）：预计 12–24 封未计入 total_real；累计预算为下限。"
            )
            continue
        rows = [rec for _, rec in src.rows]
        counted_sources.append(spec.role_source)
        expected_counted[0] += spec.emails_range[0]
        expected_counted[1] += spec.emails_range[1]
        em_vals = [_emails_sent(r) for r in rows]
        known = [v for v in em_vals if v is not None]
        emails_total = sum(known)
        missing_rows = [
            {"line": lineno, "run_id": rec.get("run_id")}
            for (lineno, rec), val in zip(src.rows, em_vals)
            if val is None
        ]
        emails_missing_total += len(missing_rows)
        new_real_total += emails_total
        lo, hi = spec.emails_range
        within = lo <= emails_total <= hi
        w: list[str] = []
        if not within:
            w.append(
                f"{spec.role_source} 实际 {emails_total} 封，不在预计 {lo}–{hi} 封区间内；"
                "核查提前停止/回退/重试/UID 增量与台账。"
            )
        if missing_rows:
            w.append(
                f"{spec.role_source} 有 {len(missing_rows)} 行缺少 emails_sent；"
                "未计入预算（预算为下限），请核查 counters。"
            )
        if len(rows) != spec.expected_rows:
            w.append(
                f"{spec.role_source} 行数 {len(rows)} ≠ 预期 {spec.expected_rows}；"
                "按实际行计账，未补足/未删行。"
            )
        a_vals = [_emails_a(r) for r in rows]
        b_vals = [_emails_b(r) for r in rows]
        dir_missing: list[dict[str, Any]] = []
        mismatch: list[dict[str, Any]] = []
        sent_163 = 0
        sent_126 = 0
        dir_known_rows = 0
        for (lineno, rec), a, b, em in zip(src.rows, a_vals, b_vals, em_vals):
            if a is None or b is None:
                dir_missing.append(
                    {"line": lineno, "run_id": rec.get("run_id"), "emails_a": a, "emails_b": b}
                )
                continue
            dir_known_rows += 1
            if em is not None and a + b != em:
                mismatch.append(
                    {
                        "line": lineno,
                        "run_id": rec.get("run_id"),
                        "emails_sent": em,
                        "emails_a": a,
                        "emails_b": b,
                    }
                )
            acc_a = spec.senders.get("A")
            acc_b = spec.senders.get("B")
            if acc_a == "163":
                sent_163 += a
            elif acc_a == "126":
                sent_126 += a
            if acc_b == "163":
                sent_163 += b
            elif acc_b == "126":
                sent_126 += b
        sent_163_total += sent_163
        sent_126_total += sent_126
        if dir_missing:
            directional_complete = False
            w.append(
                f"{spec.role_source} 有 {len(dir_missing)} 行缺少 emails_sent_a/b；"
                "无法完整拆出 163/126 方向。"
            )
        if mismatch:
            w.append(
                f"{spec.role_source} 有 {len(mismatch)} 行 emails_sent_a + emails_sent_b ≠ emails_sent。"
            )
        all_directional_missing.extend(
            {"role_source": spec.role_source, **m} for m in dir_missing
        )
        all_mismatch.extend({"role_source": spec.role_source, **m} for m in mismatch)
        dir_matches = (not dir_missing) and (not mismatch) and (sent_163 + sent_126 == emails_total)
        by_source_direction[spec.role_source] = {
            "direction": spec.role_direction,
            "A_account": spec.senders.get("A"),
            "B_account": spec.senders.get("B"),
            "sent_163": sent_163,
            "sent_126": sent_126,
            "emails_total": emails_total,
            "matches": dir_matches,
        }
        files_out.append(
            {
                "key": spec.key,
                "role_source": spec.role_source,
                "file": src.file,
                "provided": True,
                "counted": True,
                "rows": len(rows),
                "expected_rows": spec.expected_rows,
                "expected_emails_range": [lo, hi],
                "emails_total": emails_total,
                "emails_missing_rows": missing_rows,
                "within_expected_range": within,
                "sent_163": sent_163,
                "sent_126": sent_126,
                "directional_known_rows": dir_known_rows,
                "directional_missing_rows": dir_missing,
                "directional_sum_matches": dir_matches,
                "warnings": w,
            }
        )
        global_warnings.extend(w)
    total_real = prior_real + new_real_total
    within_cap = total_real <= cap
    remaining = cap - total_real
    if not within_cap:
        global_warnings.append(
            f"累计真实邮件 {total_real} 封 > cap {cap} 封（超出 {-remaining} 封）；"
            "停止新增真实发信并核查台账/UID 增量，不挤占预算。"
        )
    if not directional_complete or all_mismatch:
        global_warnings.append(
            "163/126 方向发送明细不完整或与 emails_sent 不一致（见 direction）；"
            "按源方向映射尽量计算，缺失单列不伪造。"
        )
    if sent_163_total + sent_126_total != new_real_total:
        global_warnings.append(
            f"方向汇总 {sent_163_total}+{sent_126_total} ≠ 新发合计 {new_real_total}；"
            "请核查 counters.emails_sent_a/b 与缺失行。"
        )
    return {
        "prior_real": prior_real,
        "cap": cap,
        "counted_sources": counted_sources,
        "files": files_out,
        "new_real_total": new_real_total,
        "total_real": total_real,
        "within_cap": within_cap,
        "remaining": remaining,
        "over_cap_by": max(0, total_real - cap),
        "expected_new_emails_range_counted": expected_counted,
        "expected_total_range_counted": [prior_real + expected_counted[0], prior_real + expected_counted[1]],
        "expected_new_emails_range_all_four": expected_all,
        "expected_total_range_all_four": [prior_real + expected_all[0], prior_real + expected_all[1]],
        "emails_missing_rows_total": emails_missing_total,
        "direction": {
            "sent_by_163": sent_163_total,
            "sent_by_126": sent_126_total,
            "sum": sent_163_total + sent_126_total,
            "emails_total": new_real_total,
            "matches": bool(
                directional_complete
                and not all_mismatch
                and sent_163_total + sent_126_total == new_real_total
            ),
            "mapping": {
                SOURCE_SPECS[k].role_source: {
                    "direction": SOURCE_SPECS[k].role_direction,
                    "A": SOURCE_SPECS[k].senders.get("A"),
                    "B": SOURCE_SPECS[k].senders.get("B"),
                }
                for k in SOURCE_ORDER
            },
            "by_source": by_source_direction,
            "missing_directional_rows": all_directional_missing,
            "mismatched_rows": all_mismatch,
            "note": (
                "A=发起方，B=响应方（回退时 B 发候选）；163/126 按各源方向映射："
                "real_lan/home 为 A=163→B=126；cloud/s0_addon 为 A=126→B=163。"
                " 以 counters.emails_sent_a/b 为主，缺失时回退 derived.emails.a/b 或 m1b.emails_sent_a/b；"
                "算不了则单列缺失，不伪造。"
            ),
        },
        "checks": {
            "within_cap": within_cap,
            "all_sources_within_expected": all(
                f["within_expected_range"] for f in files_out if f["provided"]
            ),
            "home_counted": "home" in loaded_by_key,
            "directional_sum_matches": bool(
                directional_complete
                and not all_mismatch
                and sent_163_total + sent_126_total == new_real_total
            ),
            "emails_missing_rows_total": emails_missing_total,
        },
        "warnings": global_warnings,
        "note": (
            f"真实邮件记账：prior_real={prior_real} + 本次实测={new_real_total} = {total_real} / cap {cap}；"
            "以 counters.emails_sent 汇总，需由 lead 与 IMAP UID 增量/人工台账交叉核对；"
            "--max-emails 是单 campaign 上限，累计预算不能只依赖它。"
        ),
    }


# ---------------------------------------------------------------------------
# failure classification section
# ---------------------------------------------------------------------------
def build_failures_section(loaded: Sequence[LoadedSource]) -> dict[str, Any]:
    all_records: list[dict[str, Any]] = []
    by_source: dict[str, Any] = {}
    for src in loaded:
        rows = [rec for _, rec in src.rows]
        all_records.extend(rows)
        fs = summarize_failures(rows)
        by_source[src.spec.role_source] = {
            "file": src.file,
            "role_arm": src.spec.role_arm,
            "role_direction": src.spec.role_direction,
            **fs,
        }
    overall = summarize_failures(all_records)
    by_arm: dict[str, Any] = {}
    for rec in all_records:
        arm = str(rec.get("arm") or "unknown")
        by_arm.setdefault(arm, []).append(rec)
    overall["by_arm"] = {
        arm: {
            "n_total": len(rows),
            "n_ok": sum(1 for r in rows if _ok(r)),
            "n_failed": sum(1 for r in rows if not _ok(r)),
            "by_error_code": summarize_failures(rows)["by_error_code"],
        }
        for arm, rows in sorted(by_arm.items())
    }
    overall["scope"] = "all read inputs (role sources + home budget-only if provided)"

    by_role_arm: dict[str, Any] = {}
    role_groups: dict[str, list[tuple[str, dict[str, Any]]]] = {
        "favorable": [],
        "reversal": [],
    }
    for src in loaded:
        if not src.spec.in_role_rounds:
            continue
        role_groups.setdefault(src.spec.role_arm, [])
        for _, rec in src.rows:
            arm = str(rec.get("arm") or "")
            if arm in (S0_ARM, M1B_ARM):
                role_groups[src.spec.role_arm].append((arm, rec))
    for role_arm in ("favorable", "reversal"):
        buckets: dict[str, list[dict[str, Any]]] = {S0_ARM: [], M1B_ARM: []}
        for arm, rec in role_groups.get(role_arm, []):
            buckets[arm].append(rec)
        by_role_arm[role_arm] = {
            "M1b": summarize_failures(buckets[M1B_ARM]),
            "S0": summarize_failures(buckets[S0_ARM]),
        }
    return {
        "overall": overall,
        "by_source": by_source,
        "by_role_arm": by_role_arm,
        "M1b_classification_counts": {
            "favorable": _classification_counts_for_role(loaded, "favorable"),
            "reversal": _classification_counts_for_role(loaded, "reversal"),
        },
    }


def _classification_counts_for_role(
    loaded: Sequence[LoadedSource], role_arm: str
) -> dict[str, int]:
    counts: Counter[str] = Counter()
    for src in loaded:
        if not src.spec.in_role_rounds or src.spec.role_arm != role_arm:
            continue
        for _, rec in src.rows:
            if rec.get("arm") == M1B_ARM:
                counts[str(_classification(rec) or "unknown")] += 1
    return {k: int(v) for k, v in sorted(counts.items())}


# ---------------------------------------------------------------------------
# role-rounds serialisation + compact per-round facts
# ---------------------------------------------------------------------------
def _role_row_with_metadata(rec: Mapping[str, Any], src: LoadedSource) -> dict[str, Any]:
    out = dict(rec)  # shallow copy preserves original fields/order; nested values untouched
    dates = _record_dates(rec)
    out["role_direction"] = src.spec.role_direction
    out["role_arm"] = src.spec.role_arm
    out["role_source"] = src.spec.role_source
    out["source_file"] = src.file
    out["role_date_utc"] = dates["utc_date"]
    out["role_date_local"] = dates["local_date"]
    return out


def _compact_round(
    rec: Mapping[str, Any],
    src: LoadedSource,
    *,
    evidence: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    arm = rec.get("arm")
    is_m1b = arm == M1B_ARM
    m = _m1b_info(rec)
    dates = _record_dates(rec)
    return {
        "role_source": src.spec.role_source,
        "source_file": src.file,
        "role_direction": src.spec.role_direction,
        "role_arm": src.spec.role_arm,
        "round": rec.get("round"),
        "run_id": rec.get("run_id"),
        "arm": arm,
        "topology": rec.get("topology"),
        "ok": _ok(rec),
        "error_code": _primary_error_code(rec),
        "failure_stage": _failure_stage(rec),
        "classification": _classification(rec) if is_m1b else None,
        "ts_utc": rec.get("ts_utc"),
        "role_date_utc": dates["utc_date"],
        "role_date_local": dates["local_date"],
        "e2e_quic_s": _e2e(rec),
        "hop1_s": _hop1(rec),
        "hop2_s": _hop2(rec),
        "emails_sent": _emails_sent(rec),
        "emails_a": _emails_a(rec),
        "emails_b": _emails_b(rec),
        "p1_wire": _p1_wire(rec),
        "m1b_fallback": _is_m1b_fallback(rec) if is_m1b else None,
        "m1b_hit": _is_m1b_hit(rec) if is_m1b else None,
        "m1b_hit_via": (m.get("hit_via") if isinstance(m.get("hit_via"), str) else None)
        if is_m1b
        else None,
        "grace_effective_s": _num(m.get("grace_effective_s")) if is_m1b else None,
        "evidence": dict(evidence) if evidence is not None else None,
    }


# ---------------------------------------------------------------------------
# orchestration
# ---------------------------------------------------------------------------
@dataclass
class AnalysisConfig:
    paths: dict[str, Path | None]
    out_data: Path
    out_dir: Path
    prefix: str = "T04_role_summary"
    seed: int = DEFAULT_SEED
    boot: int = DEFAULT_BOOT
    prior_real: int = DEFAULT_PRIOR_REAL
    cap: int = DEFAULT_CAP
    s0_same_day: bool | None = None
    generated_at: str | None = None
    raw_dirs: list[Path] = field(default_factory=list)
    strict_schema: bool = False
    no_pcap_evidence: bool = False


@dataclass
class AnalysisResult:
    summary: dict[str, Any]
    markdown: str
    role_rounds_rows: list[dict[str, Any]]
    role_rounds_text: str
    role_rounds_meta: dict[str, Any]
    warnings: list[str]


def _validate_prefix(prefix: str) -> str:
    if not prefix or not isinstance(prefix, str):
        raise T04AnalysisError("--prefix must be a non-empty filename prefix")
    if any(sep in prefix for sep in ("/", "\\")) or prefix in (".", ".."):
        raise T04AnalysisError(
            f"--prefix must be a plain filename prefix without path separators: {prefix!r}"
        )
    low = prefix.lower()
    if low in PROTECTED_BASENAMES or low.startswith(PROTECTED_BASENAME_PREFIXES):
        raise T04AnalysisError(
            f"--prefix {prefix!r} would overwrite protected legacy T04/T02 output names; "
            "choose a new prefix (e.g. T04_role_summary)."
        )
    return prefix


def _validate_output_targets(
    config: AnalysisConfig, input_paths: Sequence[Path]
) -> None:
    prefix = _validate_prefix(config.prefix)
    out_dir = Path(config.out_dir)
    if out_dir.exists() and not out_dir.is_dir():
        raise T04AnalysisError(f"--out-dir exists and is not a directory: {out_dir}")
    targets = [
        Path(config.out_data),
        out_dir / f"{prefix}.json",
        out_dir / f"{prefix}.md",
        out_dir / "role_rounds_meta.json",
    ]
    resolved = [t.resolve() for t in targets]
    if len(set(resolved)) != len(resolved):
        raise T04AnalysisError(
            "output targets collide (check --out-data / --out-dir / --prefix): "
            + ", ".join(str(t) for t in targets)
        )
    input_resolved = {Path(p).resolve() for p in input_paths}
    for target, res in zip(targets, resolved):
        name_low = target.name.lower()
        if res in input_resolved:
            raise T04AnalysisError(
                f"refusing to overwrite an input file: {target}"
            )
        if name_low in PROTECTED_BASENAMES or name_low.startswith(PROTECTED_BASENAME_PREFIXES):
            raise T04AnalysisError(
                f"refusing to write protected legacy name {target.name!r}; "
                "do not overwrite t04_role_tables.* / old T02 data."
            )


def _fallback_section(
    m1b_rows: Sequence[Mapping[str, Any]],
    m1b_group: Mapping[str, Any],
    s0_group: Mapping[str, Any],
    *,
    f3: Mapping[str, Any] | None,
    evidence_map: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    fb_rows = [r for r in m1b_rows if _is_m1b_fallback(r)]
    fb_ok = [r for r in fb_rows if _ok(r)]
    fb_e2e = [v for v in (_e2e(r) for r in fb_ok) if v is not None]
    fb_p50 = median(fb_e2e)
    s0_p50 = (s0_group.get("e2e_s") or {}).get("p50")
    m = m1b_group.get("m1b") or {}
    # compact facts for fallback rounds (uses the per-row evidence when available)
    rounds: list[dict[str, Any]] = []
    for rec in fb_rows:
        run_id = str(rec.get("run_id") or "")
        ev = (evidence_map or {}).get(run_id) if evidence_map else None
        rounds.append(
            {
                "round": rec.get("round"),
                "run_id": rec.get("run_id"),
                "arm": rec.get("arm"),
                "ok": _ok(rec),
                "error_code": _primary_error_code(rec),
                "failure_stage": _failure_stage(rec),
                "classification": _classification(rec),
                "emails_sent": _emails_sent(rec),
                "e2e_s": _e2e(rec),
                "e2e_delta_vs_s0_s": (
                    _round_or_none(_e2e(rec) - s0_p50)
                    if (_e2e(rec) is not None and s0_p50 is not None)
                    else None
                ),
                "grace_effective_s": _num(_m1b_info(rec).get("grace_effective_s")),
                "p1_wire": _p1_wire(rec),
                "hit_via": _m1b_info(rec).get("hit_via") or None,
                "fallback_quic_initial": bool(
                    _m1b_info(rec).get("fallback_quic_initial")
                ),
                "evidence": dict(ev) if ev is not None else None,
            }
        )
    return {
        "n": int((m.get("fallback") or {}).get("n") or len(fb_rows)),
        "n_ok": int((m.get("fallback") or {}).get("n_ok") or len(fb_ok)),
        "rate": (m.get("fallback") or {}).get("rate"),
        "wilson_95": (m.get("fallback") or {}).get("wilson_95"),
        "rounds": rounds,
        "e2e_s": (m.get("fallback") or {}).get("e2e_s"),
        "fallback_p50_s": _round_or_none(fb_p50),
        "s0_p50_s": _round_or_none(_num(s0_p50)),
        "delta_vs_s0_s": (
            _round_or_none(fb_p50 - _num(s0_p50))
            if (fb_p50 is not None and _num(s0_p50) is not None)
            else None
        ),
        "f3": dict(f3) if f3 is not None else None,
        "note": (
            "回退率=fallback 轮/全部 M1b 尝试（回退轮成功也入分母）；"
            "fallback e2e 条件于 ok 回退轮；F3 仅 T04 H2/反转臂判据，公式见 T02 §12.5。"
        ),
    }


def _build_role_table(
    *,
    role_arm: str,
    direction: str,
    label: str,
    m1b_sources: Sequence[str],
    s0_sources: Sequence[str],
    m1b_group: Mapping[str, Any],
    s0_group: Mapping[str, Any],
    comparison: Mapping[str, Any],
    fallback_section: Mapping[str, Any],
    time_block: Mapping[str, Any],
    unexpected_excluded: Mapping[str, Any],
) -> dict[str, Any]:
    return {
        "role_arm": role_arm,
        "role_direction": direction,
        "label": label,
        "sources": {"m1b": list(m1b_sources), "s0": list(s0_sources)},
        "m1b": dict(m1b_group),
        "s0": dict(s0_group),
        "comparison": dict(comparison),
        "fallback": dict(fallback_section),
        "time_block": dict(time_block),
        "constraints": {
            "unexpected_arms_excluded_from_aggregation": dict(unexpected_excluded),
            "rows_preserved_in_role_rounds": True,
            "note": (
                "M1b 与 S0 来源写死：反转 M1b=T02_formal_cloud、反转 S0=T04_S0_addon；"
                "有利 M1b/S0 均来自 T02_formal_real_lan。来源外的臂不混入本表，"
                "但仍保留在 role_rounds.jsonl 与验证/逐轮表中。"
            ),
        },
    }


def _unexpected_by_source(
    loaded: Sequence[LoadedSource], *, role_only: bool
) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {}
    for src in loaded:
        if role_only and not src.spec.in_role_rounds:
            continue
        counts = Counter(
            str(rec.get("arm"))
            for _, rec in src.rows
            if rec.get("arm") not in src.spec.expected_arms
        )
        if counts:
            out[src.spec.role_source] = {k: int(v) for k, v in sorted(counts.items())}
    return out


def _dedupe(items: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def run_analysis(config: AnalysisConfig) -> AnalysisResult:
    input_paths = [p for p in config.paths.values() if p is not None]
    _validate_output_targets(config, input_paths)
    loaded = load_sources(config.paths)
    loaded_by_key = {src.spec.key: src for src in loaded}
    validation = validate_sources(loaded)
    role_sample = _sample_completeness(loaded, role_only=True)
    all_sample = _sample_completeness(loaded, role_only=False)
    if config.strict_schema and not validation["schema_ok"]:
        first = []
        for src_v in validation["sources"]:
            for issue in src_v["schema_issues"][:3]:
                first.append(
                    f"{issue['source']}:{issue['line']} missing={issue['missing']} "
                    f"type={issue['type_issues']}"
                )
        raise T04AnalysisError(
            f"--strict-schema: {validation['issues_total']} schema issue(s): "
            + "; ".join(first[:10])
        )
    warnings: list[str] = []
    if not validation["schema_ok"]:
        warnings.append(
            f"schema 校验有 {validation['issues_total']} 处缺失/类型问题"
            f"（{validation['missing_field_totals']}）；已按行单列、未删行；"
            "相关指标可能不完整，见 validation.schema_issues。"
        )
    if not role_sample["sample_complete"]:
        warnings.append(
            "角色样本轮数/臂数与预注册不一致（见 validation.sources）；"
            "结论按实际 n 计算（H2 阈值动态 ceil），不补足、不隐藏。"
        )
    for src_v in validation["sources"]:
        if src_v["unexpected_arms"]:
            warnings.append(
                f"{src_v['role_source']} 出现非预期臂 {src_v['unexpected_arms']}；"
                "保留在 role_rounds 与逐轮表，不进入 M1b/S0 角色聚合。"
            )
        if src_v["unexpected_topologies"]:
            warnings.append(
                f"{src_v['role_source']} 出现非预期 topology {src_v['unexpected_topologies']}；"
                "请核对采集文件/拓扑。"
            )
        if not src_v["file_name_matches_expected"]:
            warnings.append(
                f"{src_v['role_source']} 文件名 {src_v['file']} 与约定 "
                f"{src_v['expected_file']} 不同（按实际内容分析，请核对来源）。"
            )
        if src_v["ts_utc_unparseable"]:
            warnings.append(
                f"{src_v['role_source']} 有 {len(src_v['ts_utc_unparseable'])} 行 ts_utc 不可解析；"
                "时间块观察不完整（不影响 e2e 统计）。"
            )
    role_sources = [s for s in loaded if s.spec.in_role_rounds]

    # ---- merged role_rounds.jsonl (read-only derivative; all role rows) ----
    role_rounds_rows: list[dict[str, Any]] = []
    for src in role_sources:
        for _, rec in src.rows:
            role_rounds_rows.append(_role_row_with_metadata(rec, src))
    role_rounds_text = (
        "\n".join(json.dumps(r, ensure_ascii=False) for r in role_rounds_rows) + "\n"
        if role_rounds_rows
        else ""
    )
    role_rounds_sha = hashlib.sha256(role_rounds_text.encode("utf-8")).hexdigest()

    # ---- per-round evidence for role M1b rows (pcap if raw available) ----
    role_m1b_all = [
        rec
        for src in role_sources
        for _, rec in src.rows
        if rec.get("arm") == M1B_ARM
    ]
    evidence_meta: dict[str, Any] = {}
    evidence_map = compute_evidence_map(
        role_m1b_all,
        config.raw_dirs,
        use_pcap=not config.no_pcap_evidence,
        meta_out=evidence_meta,
    )
    if config.no_pcap_evidence:
        warnings.append("--no-pcap-evidence 已启用：hit/fallback both 记为 null，仅报 JSONL 代理。")
    elif evidence_meta.get("pcap_rounds_available", 0) == 0:
        warnings.append(
            "pcap 证据不可用（0/"
            f"{len(role_m1b_all)} 轮；raw 目录未找到或 --raw-dir 未指向 <raw-archive>/T02）；"
            "hit/fallback both 未确认（null），仅报 JSONL 代理；如需证据请确认 raw 并重跑。"
        )
    elif evidence_meta.get("pcap_rounds_unavailable", 0) > 0:
        warnings.append(
            f"pcap 证据仅覆盖 {evidence_meta.get('pcap_rounds_available')}/"
            f"{len(role_m1b_all)} 轮；未覆盖轮 both=null，仅报 JSONL 代理。"
        )
    if evidence_meta.get("pcap_errors"):
        warnings.append(
            f"pcap 证据解析有 {len(evidence_meta['pcap_errors'])} 个错误（见 meta.evidence）；"
            "对应轮回退 JSONL 代理。"
        )

    # ---- arm groups ----
    def _rows(spec_key: str, arm: str) -> list[dict[str, Any]]:
        src = loaded_by_key[spec_key]
        return [rec for _, rec in src.rows if rec.get("arm") == arm]

    fav_m1b_rows = _rows("real_lan", M1B_ARM)
    fav_s0_rows = _rows("real_lan", S0_ARM)
    rev_m1b_rows = _rows("cloud", M1B_ARM)
    rev_s0_rows = _rows("s0_addon", S0_ARM)
    fav_m1b_group = group_stats(
        fav_m1b_rows, evidence_map=evidence_map, boot=config.boot, seed=config.seed
    )
    fav_s0_group = group_stats(
        fav_s0_rows, evidence_map=evidence_map, boot=config.boot, seed=config.seed
    )
    rev_m1b_group = group_stats(
        rev_m1b_rows, evidence_map=evidence_map, boot=config.boot, seed=config.seed
    )
    rev_s0_group = group_stats(
        rev_s0_rows, evidence_map=evidence_map, boot=config.boot, seed=config.seed
    )
    fav_cmp = build_comparison(fav_m1b_rows, fav_s0_rows, boot=config.boot, seed=config.seed)
    rev_cmp = build_comparison(rev_m1b_rows, rev_s0_rows, boot=config.boot, seed=config.seed)

    # ---- time block / same-day ----
    time_block = build_time_block(rev_m1b_rows, rev_s0_rows, flag=config.s0_same_day)
    if config.s0_same_day is None:
        warnings.append(
            "未指定 --s0-same-day/--no-s0-same-day；时间块说明为占位（"
            + time_block["observed_text"]
            + "），请 lead 确认后写入。"
        )
    elif time_block["flag_consistent_with_observed_local_date"] is False:
        warnings.append(
            "CLI --s0-same-day 标记与 ts_utc 观察不一致（"
            + time_block["observed_text"]
            + "）；请 lead 核对执行记录/时区。"
        )

    # ---- fallback / F3 ----
    rev_fb_rows = [r for r in rev_m1b_rows if _is_m1b_fallback(r)]
    rev_f3 = evaluate_f3(
        fallback_rows=rev_fb_rows,
        s0_p50=rev_cmp.get("s0_p50_s"),
        s0_n_ok=rev_s0_group.get("e2e_s", {}).get("n"),
        s0_source="T04_S0_addon",
    )
    fav_fb_rows = [r for r in fav_m1b_rows if _is_m1b_fallback(r)]
    rev_fallback_section = _fallback_section(
        rev_m1b_rows,
        rev_m1b_group,
        rev_s0_group,
        f3=rev_f3,
        evidence_map=evidence_map,
    )
    fav_fallback_section = _fallback_section(
        fav_m1b_rows,
        fav_m1b_group,
        fav_s0_group,
        f3=None,
        evidence_map=evidence_map,
    )

    # ---- role tables ----
    unexpected_role = _unexpected_by_source(loaded, role_only=True)
    reversal_table = _build_role_table(
        role_arm="reversal",
        direction="126->163",
        label="反转臂 126→163（M1b=T02 formal cloud；S0=T04 S0 add-on）",
        m1b_sources=["T02_formal_cloud"],
        s0_sources=["T04_S0_addon"],
        m1b_group=rev_m1b_group,
        s0_group=rev_s0_group,
        comparison=rev_cmp,
        fallback_section=rev_fallback_section,
        time_block=time_block,
        unexpected_excluded={
            src: arms
            for src, arms in unexpected_role.items()
            if src in ("T02_formal_cloud", "T04_S0_addon")
        },
    )
    favorable_table = _build_role_table(
        role_arm="favorable",
        direction="163->126",
        label="有利臂 163→126（M1b/S0=T02 formal real_lan）",
        m1b_sources=["T02_formal_real_lan"],
        s0_sources=["T02_formal_real_lan"],
        m1b_group=fav_m1b_group,
        s0_group=fav_s0_group,
        comparison=fav_cmp,
        fallback_section=fav_fallback_section,
        time_block={
            "note": (
                "有利臂 M1b/S0 来自同一 T02 formal real_lan campaign（同一文件/seed 20261218）；"
                "仍为单 campaign 顺序执行，非随机交错。"
            ),
            "m1b": _date_summary(fav_m1b_rows),
            "s0": _date_summary(fav_s0_rows),
        },
        unexpected_excluded={
            src: arms
            for src, arms in unexpected_role.items()
            if src == "T02_formal_real_lan"
        },
    )

    # ---- hypotheses / layered T02 criteria ----
    h1 = evaluate_h1(
        reversal_comparison=rev_cmp,
        favorable_comparison=fav_cmp,
        sample_complete=role_sample["sample_complete"],
    )
    h2 = evaluate_h2(
        m1b_group=rev_m1b_group,
        f3=rev_f3,
        reversal_comparison=rev_cmp,
        sample_complete=role_sample["sample_complete"],
    )
    t02_cloud = evaluate_t02_cloud_criteria(m1b_group=rev_m1b_group, f3=rev_f3)
    t02_real = evaluate_t02_real_lan_criteria(
        m1b_group=fav_m1b_group, s0_group=fav_s0_group, comparison=fav_cmp
    )
    h3 = _build_h3(
        favorable_rows_m1b=fav_m1b_rows,
        favorable_rows_s0=fav_s0_rows,
        reversal_rows_m1b=rev_m1b_rows,
        reversal_rows_s0=rev_s0_rows,
        favorable_table=favorable_table,
        reversal_table=reversal_table,
        h1=h1,
        h2=h2,
        t02_cloud=t02_cloud,
        h3_time_block=time_block,
    )

    # ---- budget and failure classification ----
    budget = build_budget(loaded_by_key, prior_real=config.prior_real, cap=config.cap)
    failures = build_failures_section(loaded)
    for w in budget["warnings"]:
        warnings.append(w)

    # ---- compact per-round tables (role + home budget-only) ----
    role_compact: list[dict[str, Any]] = []
    for src in role_sources:
        for _, rec in src.rows:
            ev = (
                evidence_map.get(str(rec.get("run_id") or ""))
                if rec.get("arm") == M1B_ARM
                else None
            )
            role_compact.append(_compact_round(rec, src, evidence=ev))
    home_compact: list[dict[str, Any]] = []
    for key in ("home",):
        src = loaded_by_key.get(key)
        if src is None:
            continue
        for _, rec in src.rows:
            home_compact.append(_compact_round(rec, src, evidence=None))

    # ---- row accounting / no-drop check ----
    input_rows_total = sum(len(src.rows) for src in loaded)
    role_rows_total = sum(len(src.rows) for src in role_sources)
    home_rows_total = sum(
        len(src.rows) for src in loaded if src.spec.budget_only
    )
    no_drop_ok = (role_rows_total == len(role_rounds_rows)) and (
        role_rows_total + home_rows_total == input_rows_total
    )
    if not no_drop_ok:
        raise T04AnalysisError(
            "internal row accounting mismatch: input="
            f"{input_rows_total}, role_rounds={len(role_rounds_rows)}, "
            f"home_budget_only={home_rows_total}; refusing to write outputs."
        )
    validation["row_accounting"] = {
        "input_rows_total": input_rows_total,
        "role_input_rows": role_rows_total,
        "role_rounds_rows": len(role_rounds_rows),
        "home_budget_only_rows": home_rows_total,
        "no_row_dropped": no_drop_ok,
        "role_rows_by_source": {
            src.spec.role_source: len(src.rows) for src in role_sources
        },
        "home_disposition": (
            f"{home_rows_total} 行仅用于预算/逐轮附录，不进入 role_rounds 与角色主表"
            if home_rows_total
            else "home 未提供（0 行）"
        ),
    }
    validation["expected_counts"] = {
        "role_total_expected": sum(
            SOURCE_SPECS[k].expected_rows for k in ("real_lan", "cloud", "s0_addon")
        ),
        "all_inputs_expected_including_home": sum(
            SOURCE_SPECS[k].expected_rows for k in SOURCE_ORDER
        ),
    }

    # ---- meta / inputs ----
    input_meta: list[dict[str, Any]] = []
    for src in loaded:
        input_meta.append(
            {
                "key": src.spec.key,
                "role_source": src.spec.role_source,
                "file": src.file,
                "expected_file": src.spec.expected_file,
                "rows": len(src.rows),
                "expected_rows": src.spec.expected_rows,
                "sha256": src.sha256,
                "role_direction": src.spec.role_direction,
                "role_arm": src.spec.role_arm,
                "in_role_rounds": src.spec.in_role_rounds,
                "in_role_tables": src.spec.in_role_tables,
                "budget_only": src.spec.budget_only,
                "in_budget": True,
            }
        )
    home_src = loaded_by_key.get("home")
    budget_only_meta: dict[str, Any] = {
        "role_source": "T02_formal_home",
        "provided": home_src is not None,
        "file": home_src.file if home_src is not None else None,
        "rows": len(home_src.rows) if home_src is not None else 0,
        "expected_rows": SOURCE_SPECS["home"].expected_rows,
        "sha256": home_src.sha256 if home_src is not None else None,
        "in_role_rounds": False,
        "in_role_tables": False,
        "disposition": (
            "budget_only (read, counted in budget, listed in per-round appendix; not in role_rounds/role tables)"
            if home_src is not None
            else "not provided; not counted in budget (budget is a lower bound)"
        ),
    }

    # ---- sample sizes / limitations ----
    def _n_desc(group: Mapping[str, Any]) -> str:
        return (
            f"n={group.get('n_total')}（ok {group.get('n_ok')}, "
            f"ok e2e {group.get('e2e_s', {}).get('n')}）"
        )

    rev_fb_n = int((rev_m1b_group.get("m1b", {}).get("fallback") or {}).get("n") or 0)
    fav_fb_n = int((fav_m1b_group.get("m1b", {}).get("fallback") or {}).get("n") or 0)
    limitations: list[str] = []
    limitations.append(
        f"样本量小：反转 M1b {_n_desc(rev_m1b_group)}、反转 S0 {_n_desc(rev_s0_group)}；"
        f"有利 M1b {_n_desc(fav_m1b_group)}、有利 S0 {_n_desc(fav_s0_group)}。"
        " Wilson 95% CI 宽；仅作方向/量级 + 描述性 bootstrap CI + 逐轮表，不做强显著性宣称。"
    )
    if not role_sample["sample_complete"]:
        limitations.append(
            "角色样本不完整：实际轮数/臂数与预注册不一致（预期反转 M1b 12、反转 S0 8、"
            "有利 M1b 20、有利 S0 10）；H2 阈值按实际 n 动态 ceil，不补足、不隐藏缺失。"
        )
    if rev_fb_n > 0:
        limitations.append(
            f"反转回退轮仅 {rev_fb_n} 轮（favorable 回退 {fav_fb_n} 轮）；"
            "F3/回退 e2e 仅基于这些回退轮，不能外推回退 e2e 分布或 grace 行为。"
        )
    limitations.append(
        "时间块：反转 S0（T04 add-on，seed 20261223）与反转 M1b（T02 formal cloud，seed 20261218）"
        "来自不同 campaign/时间块且非随机交错；"
        + time_block["status_text"]
        + "。时间块/负载差异不得写成角色效应；bootstrap 未按时间块分层。"
    )
    if evidence_meta.get("pcap_rounds_available", 0) == 0:
        limitations.append(
            "证据 both 未确认：无可用 raw pcap（0/"
            f"{evidence_meta.get('pcap_rounds_found', 0)} 找到、"
            f"{len(role_m1b_all)} 轮 M1b）；仅报告 JSONL 代理，both=null。"
            " lead 应在 raw 可用时重跑或与 analyze.py 证据交叉核对。"
        )
    elif evidence_meta.get("pcap_rounds_unavailable", 0) > 0:
        limitations.append(
            f"证据 both 部分缺失：pcap 覆盖 {evidence_meta.get('pcap_rounds_available')}/"
            f"{len(role_m1b_all)} 轮；缺证据轮保留并单列，不伪造 both。"
        )
    if home_src is None:
        limitations.append(
            "T02 formal home 未提供：预算只计 real_lan/cloud/T04 S0；若有 home（12–24 封），"
            "累计预算为下限，需补传 --home 重算。"
        )
    limitations.append(
        "旧数据对照（H3 决策表旧列）为 T04 PROTOCOL §0/§1.7 的静态引用（旧默认 0.8/0.1/8/15），"
        "脚本未重算、未读旧文件；新默认（1.5/2.5/0.2/12/25）与旧数据分列，跨 campaign 差异不构成因果归因。"
    )
    limitations.append(
        "T02 §12.5 判据分层报告（不覆盖 T04 H1/H2/H3，也不覆盖 T02 原摘要）；"
        "T02 cloud F3 的 S0 参照使用本次 T04 S0 add-on，而非旧 T01 cloud S0（旧数据未自动读取）。"
    )
    limitations.append(
        "F1 未被本次直接测量（依赖 T03 netns 与旧 matrix）；F2/F3 为本次代理指标；"
        "角色当前写死在邀请码，本脚本不声称自动 NAT 分类/自动选角色，不外推到其它账号对/provider（含 LAN MTA 结果）。"
    )
    limitations.append(
        "分位数仅 P50/P95（条件于 ok）；失败/回退/超时保留在成功率与 emails=1 分母；"
        "bootstrap CI 为描述性，不用于强显著性；n 小不报更高分位。"
    )
    limitations.append(
        "记账基于 counters.emails_sent / emails_sent_a/b 汇总；"
        "须由 lead 与 IMAP UID 增量、人工台账、4xx/限流记录交叉核对；"
        "本脚本未登录邮箱、未发信、未 deploy/push、未触碰 139/QQ。"
    )
    limitations.append(
        "P1 使用 counters（p1_wire_est 或 sent+echoed），未做 pcap ±2 交叉核对；"
        "回退轮 P1 单列，不并入 hit/early <20 判据。"
    )
    limitations.append(
        "同一 pair（163↔126）、同一组新默认、小样本；不外推到其它 provider/账号对；"
        "旧 163→126 省幅不能被外推为反转或普遍规律。"
    )

    generated_at = config.generated_at
    meta = {
        "analysis": "T04 E-ROLE 角色反转新默认分析（T02 formal cloud/real_lan + T04 S0 add-on）",
        "schema_version": SCHEMA_VERSION,
        "protocol_refs": [
            "T04 PROTOCOL §2.1 H1/H2/H3",
            "T04 PROTOCOL §2.4 metrics / stratification",
            "T04 PROTOCOL §2.9 GO status",
            "T02 PROTOCOL §12.5 F3 / T02 layered criteria",
            "T02 PROTOCOL §11.2 P1<20 scope",
        ],
        "seed": config.seed,
        "boot": config.boot,
        "prior_real": config.prior_real,
        "cap": config.cap,
        "generated_at": generated_at,
        "deterministic": generated_at is None,
        "timezone_for_local_dates": "Asia/Shanghai",
        "quantiles": "linear interpolation; conditional on ok; P50/P95 only",
        "bootstrap": (
            "within-arm nonparametric resampling of ok e2e; "
            "M1b−S0 median diff + saving_s/saving_pct; percentile 95% CI"
        ),
        "inputs": input_meta,
        "budget_only": budget_only_meta,
        "role_rounds": {
            "file": config.out_data.name,
            "rows": len(role_rounds_rows),
            "sha256": role_rounds_sha,
            "sources": [src.spec.role_source for src in role_sources],
            "columns_added": [
                "role_direction",
                "role_arm",
                "role_source",
                "source_file",
                "role_date_utc",
                "role_date_local",
            ],
        },
        "outputs": {
            "summary_json": f"{config.prefix}.json",
            "summary_md": f"{config.prefix}.md",
            "role_rounds_meta_json": "role_rounds_meta.json",
            "role_rounds_jsonl": config.out_data.name,
        },
        "same_day_flag": config.s0_same_day,
        "sample_complete_role": role_sample["sample_complete"],
        "sample_complete_all_inputs": all_sample["sample_complete"],
        "evidence": evidence_meta,
        "warnings_count": len(warnings),
    }

    role_tables = {"reversal": reversal_table, "favorable": favorable_table}
    hypotheses = {"H1": h1, "H2": h2, "H3": h3}
    verdicts = {
        "H1": {"status": h1["status"], "status_cn": h1["status_cn"]},
        "H2": {"status": h2["status"], "status_cn": h2["status_cn"]},
        "H3": {"status": h3["status"], "status_cn": h3["status_cn"]},
        "T02_cloud_layered": {
            "status": t02_cloud["overall_status"],
            "status_cn": t02_cloud["overall_status_cn"],
        },
        "T02_real_lan_layered": {
            "status": t02_real["overall_status"],
            "status_cn": t02_real["overall_status_cn"],
        },
    }
    summary: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "meta": meta,
        "verdicts": verdicts,
        "warnings": _dedupe(warnings),
        "validation": validation,
        "failures": failures,
        "role_tables": role_tables,
        "hypotheses": hypotheses,
        "t02_formal_criteria": {
            "note": (
                "T02 §12.5 判据分层报告：与 T04 H1/H2/H3 分列、不互相覆盖；"
                "T02 原摘要仍由 T02/analyze 工具产出，本脚本不改写。"
            ),
            "cloud": t02_cloud,
            "real_lan": t02_real,
        },
        "time_blocks": {
            "reversal": time_block,
            "favorable": favorable_table["time_block"],
        },
        "budget": budget,
        "rounds": {"role": role_compact, "home_budget_only": home_compact},
        "limitations": limitations,
    }
    meta["warnings_count"] = len(summary["warnings"])
    summary["warnings"] = _dedupe(warnings)

    markdown = render_markdown(summary)
    role_rounds_meta = {
        "schema_version": ROLE_ROUNDS_META_VERSION,
        "meta": {
            "analysis": meta["analysis"],
            "seed": config.seed,
            "boot": config.boot,
            "generated_at": generated_at,
            "deterministic": generated_at is None,
            "protocol_refs": meta["protocol_refs"],
        },
        "inputs": input_meta,
        "budget_only": budget_only_meta,
        "role_rounds": {
            "file": config.out_data.name,
            "rows": len(role_rounds_rows),
            "sha256": role_rounds_sha,
            "sources": [src.spec.role_source for src in role_sources],
            "columns_added": meta["role_rounds"]["columns_added"],
            "rows_by_source": {
                src.spec.role_source: len(src.rows) for src in role_sources
            },
            "source_files": {src.spec.role_source: src.file for src in role_sources},
        },
        "no_drop_check": {
            "input_rows_total": input_rows_total,
            "role_input_rows": role_rows_total,
            "role_rounds_rows": len(role_rounds_rows),
            "home_budget_only_rows": home_rows_total,
            "no_row_dropped": no_drop_ok,
        },
        "validation": {
            "schema_ok": validation["schema_ok"],
            "issues_total": validation["issues_total"],
            "missing_field_totals": validation["missing_field_totals"],
            "row_accounting": validation["row_accounting"],
            "expected_counts": validation["expected_counts"],
        },
        "evidence": evidence_meta,
    }
    return AnalysisResult(
        summary=summary,
        markdown=markdown,
        role_rounds_rows=role_rounds_rows,
        role_rounds_text=role_rounds_text,
        role_rounds_meta=role_rounds_meta,
        warnings=summary["warnings"],
    )


# ---------------------------------------------------------------------------
# markdown rendering
# ---------------------------------------------------------------------------
def _md_cell(value: Any) -> str:
    if value is None:
        return "—"
    if isinstance(value, bool):
        return "✓" if value else "✗"
    return str(value).replace("|", "\\|").replace("\n", " ")


def _md_table(headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> list[str]:
    out = [
        "| " + " | ".join(_md_cell(h) for h in headers) + " |",
        "|" + "|".join(["---"] * len(headers)) + "|",
    ]
    for row in rows:
        out.append("| " + " | ".join(_md_cell(c) for c in row) + " |")
    return out


def _wilson_rate(rate: Any, wilson: Any) -> str:
    if rate is None:
        return "—"
    return f"{float(rate) * 100:.1f}% ({_fmt_wilson(wilson)})"


def _evidence_cell(ev: Mapping[str, Any] | None) -> str:
    if not ev:
        return "—"
    if ev.get("pcap_available"):
        b = ev.get("both")
        txt = "both=" + ("true" if b is True else ("false" if b is False else "null"))
        kind = ev.get("evidence_kind")
        return f"{txt} (pcap)" + (f"：{kind}" if kind else "")
    proxy = ev.get("jsonl_proxy")
    p = "true" if proxy is True else ("false" if proxy is False else "null")
    return f"JSONL代理={p}（pcap 不可用）"


def _group_core_row(label: str, source: str, group: Mapping[str, Any]) -> list[Any]:
    e2e = group.get("e2e_s") or {}
    hop1 = group.get("hop1_s") or {}
    hop2 = group.get("hop2_s") or {}
    succ = group.get("success") or {}
    em = group.get("emails") or {}
    return [
        label,
        source,
        f"{group.get('n_ok')}/{group.get('n_total')}",
        _wilson_rate(succ.get("rate"), succ.get("wilson_95")),
        f"{_fmt(e2e.get('p50'))} / {_fmt(e2e.get('p95'))} (n={e2e.get('n')})",
        f"{_fmt(hop1.get('p50'))} (n={hop1.get('n')})",
        f"{_fmt(hop2.get('p50'))} (n={hop2.get('n')})",
        ", ".join(f"{k}:{v}" for k, v in (em.get("distribution") or {}).items()) or "—",
        group.get("n_failed"),
    ]


def _group_m1b_row(label: str, source: str, group: Mapping[str, Any]) -> list[Any]:
    m = group.get("m1b") or {}
    e1 = m.get("emails_one") or {}
    fb = m.get("fallback") or {}
    fb_e2e = fb.get("e2e_s") or {}
    p1 = m.get("p1_combined_early") or {}
    p1_fb = m.get("p1_fallback") or {}
    ev = m.get("evidence") or {}
    hit_ev = ev.get("hit") or {}
    fb_ev = ev.get("fallback") or {}
    f = group.get("failures") or {}
    both_txt = (
        f"hit {hit_ev.get('both_n')}/{hit_ev.get('n')}, fallback {fb_ev.get('both_n')}/{fb_ev.get('n')}"
        if ev.get("pcap_available_rounds")
        else f"pcap n/a; JSONL hit {hit_ev.get('jsonl_proxy_n')}/{hit_ev.get('n')}, "
        f"fallback {fb_ev.get('jsonl_proxy_n')}/{fb_ev.get('n')}"
    )
    return [
        label,
        source,
        _wilson_rate(e1.get("ratio"), e1.get("wilson_95")),
        f"{fb.get('n')}/{group.get('n_total')} ({_fmt_pct((fb.get('rate') or 0) * 100 if fb.get('rate') is not None else None, 1)})",
        f"{fb.get('n_ok')}/{fb.get('n')}" if fb.get("n") else "N/A",
        f"{_fmt(fb_e2e.get('p50'))} (n={fb_e2e.get('n')})",
        f"n={p1.get('n')}/{p1.get('n_rows')}, max={_fmt(p1.get('max'), 2)}",
        f"n={p1_fb.get('n')}/{p1_fb.get('n_rows')}, max={_fmt(p1_fb.get('max'), 2)}",
        f.get("e_msg_timeout"),
        both_txt,
    ]


def _comparison_rows(comparison: Mapping[str, Any]) -> list[list[Any]]:
    b = comparison.get("bootstrap") or {}
    diff = b.get("median_diff_m1b_minus_s0") or {}
    sav_s = b.get("saving_s") or {}
    sav_p = b.get("saving_pct") or {}
    return [
        [
            "重复采样中位差（M1b−S0）",
            _fmt(comparison.get("m1b_p50_s")),
            _fmt(comparison.get("s0_p50_s")),
            _fmt(comparison.get("saving_s")),
            _fmt_pct(comparison.get("saving_pct")),
            f"diff={_fmt(diff.get('point'))} CI95={diff.get('ci95')}",
            f"saving_s CI95={sav_s.get('ci95')}; saving_pct CI95={sav_p.get('ci95')}",
        ]
    ]


def _criteria_table(checks: Sequence[Mapping[str, Any]]) -> list[str]:
    rows = []
    for c in checks:
        rows.append(
            [
                c.get("label") or c.get("id"),
                c.get("required"),
                c.get("observed"),
                _status_label(c.get("status")),
                c.get("note"),
            ]
        )
    return _md_table(["判据", "要求", "观测", "状态", "备注"], rows)


def render_markdown(summary: Mapping[str, Any]) -> str:
    meta = summary["meta"]
    verdicts = summary["verdicts"]
    validation = summary["validation"]
    failures = summary["failures"]
    role_tables = summary["role_tables"]
    hyp = summary["hypotheses"]
    t02 = summary["t02_formal_criteria"]
    time_blocks = summary["time_blocks"]
    budget = summary["budget"]
    rounds = summary["rounds"]
    rev = role_tables["reversal"]
    fav = role_tables["favorable"]
    rev_m1b, rev_s0 = rev["m1b"], rev["s0"]
    fav_m1b, fav_s0 = fav["m1b"], fav["s0"]
    rev_cmp, fav_cmp = rev["comparison"], fav["comparison"]
    h1, h2, h3 = hyp["H1"], hyp["H2"], hyp["H3"]
    L: list[str] = []
    L.append("# T04 E-ROLE 角色反转新默认分析（T02 formal cloud/real_lan + T04 S0 add-on）")
    L.append("")
    inputs_txt = "；".join(
        f"`{i['file']}`（{i['role_source']}，{i['rows']} 行）" for i in meta["inputs"]
    )
    L.append(f"- 输入：{inputs_txt}")
    L.append(
        f"- 参数：`seed={meta['seed']}`，`boot={meta['boot']}`，"
        f"`prior_real={meta['prior_real']}`，`cap={meta['cap']}`；"
        f"时间块同日标记 `s0_same_day={meta['same_day_flag']}`。"
    )
    L.append(
        "- 口径：只读复用 JSONL（不修改 T02/T04 原始文件）；e2e 条件于 ok；"
        "成功率/emails=1 以全部尝试为分母（Wilson 95%）；失败/回退/超时保留入分母；"
        "分位数仅 P50/P95；bootstrap B=10000（或 CLI 指定），seed 固定。"
    )
    L.append(
        f"- 确定性：`generated_at={meta['generated_at']}`"
        + ("（未写入时间戳，可复算）" if meta.get("deterministic") else "（由 CLI 指定，不参与核心指标）")
    )
    L.append(
        "- 只读安全：本脚本未发信、未登录邮箱、未 deploy/push、未触碰 139/QQ；不改 T02/T04 摘要。"
    )
    L.append("")
    if summary.get("warnings"):
        L.append("## Warnings（采集后请先核对）")
        L.append("")
        for w in summary["warnings"]:
            L.append(f"- {w}")
        L.append("")
    L.append("## 1. 结论速览（H1 / H2 / H3 + T02 分层判据）")
    L.append("")
    L.extend(
        _md_table(
            ["假设/判据", "状态", "关键观测", "说明"],
            [
                [
                    "H1 角色不对称",
                    _status_label(h1["status"]),
                    f"反转 saving_pct={_fmt_pct(h1['observed']['reversal']['saving_pct'])}，"
                    f"saving_s={_fmt(h1['observed']['reversal']['saving_s'])} s，"
                    f"M1b P50={_fmt(h1['observed']['reversal']['m1b_p50_s'])} s；"
                    f"有利对照={_fmt_pct(h1['observed']['favorable']['saving_pct'])}",
                    h1["explanation"],
                ],
                [
                    "H2 新默认稳定云反转",
                    _status_label(h2["status"]),
                    f"成功率 {h2['observed']['n_ok']}/{h2['observed']['n_total']}，"
                    f"emails=1 {h2['observed']['emails_one_n']}/{h2['observed']['n_total']}，"
                    f"fallback {h2['observed']['fallback_ok']}/{h2['observed']['fallback_n']}，"
                    f"F3={h2['f3'].get('status')}，E_MSG={h2['observed']['e_msg_timeout']}",
                    h2["explanation"],
                ],
                [
                    "H3 三因子决策规则（探索性）",
                    _status_label(h3["status"]),
                    f"hop1 占 M1b P50={_fmt_pct(h3.get('hop1_share_of_m1b_p50_pct'))}，"
                    f"慢 hop1 主导={h3.get('slow_hop1_dominant_reversal')}，"
                    f"角色红利条件性={h3.get('role_dividend_conditional')}",
                    "见 §7 决策表（旧 vs 新默认分列；新列只写本次数据可支持的结论，不外推）。",
                ],
                [
                    "T02 §12.5 cloud（分层）",
                    _status_label(t02["cloud"]["overall_status"]),
                    "0 E_MSG / 成功 / P1 / F3（emails=1 仅报告）",
                    "不覆盖 T04 H2；若 T02 通过而 T04 H2 未达，如实写“T02 通过、T04 角色阈值未达”。",
                ],
                [
                    "T02 §12.5 real_lan（分层）",
                    _status_label(t02["real_lan"]["overall_status"]),
                    "emails=1 / 成功 / e2e≤S0−1 s / P1 / 证据",
                    "仅分层/参考；不覆盖 T04 H1/H3。",
                ],
            ],
        )
    )
    L.append("")

    # ---- 2. data & validation ----
    L.append("## 2. 数据读取、校验与失败分类")
    L.append("")
    val_rows = []
    for s in validation["sources"]:
        schema_txt = (
            "OK"
            if s["schema_ok"]
            else f"{len(s['schema_issues'])} 行问题：{s['missing_field_counts']} {s['type_issue_counts']}"
        )
        val_rows.append(
            [
                s["role_source"],
                s["file"],
                f"{s['rows']}/{s['expected_rows']} ({s['count_status']})",
                f"{s['sha256'][:12]}…",
                schema_txt,
                ", ".join(s["unexpected_arms"]) or "—",
                ", ".join(s["unexpected_topologies"]) or "—",
                len(s["ts_utc_unparseable"]),
                len(s["missing_emails_rounds"]),
            ]
        )
    L.extend(
        _md_table(
            [
                "来源",
                "文件",
                "行数(实际/预期)",
                "sha256 前 12",
                "schema",
                "非预期臂",
                "非预期 topology",
                "ts_utc 不可解析",
                "缺 emails_sent",
            ],
            val_rows,
        )
    )
    L.append("")
    if not validation["schema_ok"]:
        L.append("**Schema 缺失/类型问题（逐行单列；未删行，相关指标可能不完整）：**")
        for s in validation["sources"]:
            for issue in s["schema_issues"]:
                L.append(
                    f"- `{issue['source']}` line {issue['line']}（run_id={issue['run_id']}，"
                    f"round={issue['round']}）：missing={issue['missing']} "
                    f"type_issues={issue['type_issues']}"
                )
        L.append("")
    ra = validation.get("row_accounting") or {}
    L.append(
        f"- 行数核对：输入合计 **{ra.get('input_rows_total')}** 行 = role 输入 "
        f"**{ra.get('role_input_rows')}** 行 + home（预算专用）**{ra.get('home_budget_only_rows')}** 行；"
        f"`role_rounds.jsonl` 写入 **{ra.get('role_rounds_rows')}** 行；"
        f"`no_row_dropped={ra.get('no_row_dropped')}`。"
    )
    L.append(
        f"- 预期行数：角色输入预期 {validation.get('expected_counts', {}).get('role_total_expected')} 行"
        f"（real_lan 30 + cloud 12 + T04 S0 8），含 home 预期 "
        f"{validation.get('expected_counts', {}).get('all_inputs_expected_including_home')} 行；"
        "偏差不补足、不隐藏（见上表 count_status）。"
    )
    L.append(
        f"- home 处置：{ra.get('home_disposition')}；home 不进入 role_rounds 与角色主表"
        "（仅预算与 §9 附录逐轮表）。"
    )
    L.append("")
    L.append("**失败分类（全部读入行；overall 含 home 预算来源；E_MSG_TIMEOUT 单列）：**")
    L.append("")
    ov = failures["overall"]
    fail_rows = []
    for src, fs in failures["by_source"].items():
        fail_rows.append(
            [
                src,
                f"{fs['n_ok']}/{fs['n_total']}",
                fs["n_failed"],
                ", ".join(f"{k}:{v}" for k, v in fs["by_error_code"].items()) or "—",
                ", ".join(f"{k}:{v}" for k, v in fs["by_failure_stage"].items()) or "—",
                fs["e_msg_timeout"],
                fs["harness_failures"],
            ]
        )
    fail_rows.append(
        [
            "合计（overall）",
            f"{ov['n_ok']}/{ov['n_total']}",
            ov["n_failed"],
            ", ".join(f"{k}:{v}" for k, v in ov["by_error_code"].items()) or "—",
            ", ".join(f"{k}:{v}" for k, v in ov["by_failure_stage"].items()) or "—",
            ov["e_msg_timeout"],
            ov["harness_failures"],
        ]
    )
    L.extend(
        _md_table(
            ["来源", "ok/total", "失败", "error_code 分布", "failure_stage 分布", "E_MSG_TIMEOUT", "harness"],
            fail_rows,
        )
    )
    L.append("")
    if ov["failed_rounds"]:
        L.append("失败轮次清单：")
        for fr in ov["failed_rounds"]:
            L.append(
                f"- {fr.get('arm')} round {fr.get('round')} `{fr.get('run_id')}`："
                f"error_code={fr.get('error_code')} stage={fr.get('failure_stage')} "
                f"classification={fr.get('classification')}"
            )
        L.append("")
    L.append(
        f"- M1b 分类计数：有利 {failures['M1b_classification_counts']['favorable']}；"
        f"反转 {failures['M1b_classification_counts']['reversal']}。"
    )
    L.append("")

    # ---- 3. role arm tables ----
    L.append("## 3. 角色臂指标（反转 126→163 与有利 163→126）")
    L.append("")
    for arm_key, arm_table in (("reversal", rev), ("favorable", fav)):
        label = arm_table["label"]
        direction = arm_table["role_direction"]
        m1b_g, s0_g = arm_table["m1b"], arm_table["s0"]
        cmp_ = arm_table["comparison"]
        L.append(f"### 3.{1 if arm_key == 'reversal' else 2} {label}")
        L.append("")
        L.append(
            f"- 方向：`{direction}`；来源：M1b={', '.join(arm_table['sources']['m1b'])}，"
            f"S0={', '.join(arm_table['sources']['s0'])}"
        )
        if arm_table["constraints"].get("unexpected_arms_excluded_from_aggregation"):
            L.append(
                f"- 非预期臂（保留在 role_rounds/逐轮表，不进入聚合）："
                f"{arm_table['constraints']['unexpected_arms_excluded_from_aggregation']}"
            )
        L.append("")
        L.extend(
            _md_table(
                [
                    "臂",
                    "来源",
                    "n/ok",
                    "成功率 (Wilson 95%)",
                    "e2e P50 / P95 s (n)",
                    "hop1 P50 s (n)",
                    "hop2 P50 s (n)",
                    "emails 分布",
                    "失败",
                ],
                [
                    _group_core_row("M1b", ", ".join(arm_table["sources"]["m1b"]), m1b_g),
                    _group_core_row("S0", ", ".join(arm_table["sources"]["s0"]), s0_g),
                ],
            )
        )
        L.append("")
        L.extend(
            _md_table(
                [
                    "M1b 臂",
                    "来源",
                    "emails=1（全尝试，Wilson）",
                    "fallback n/率",
                    "fallback ok",
                    "fallback e2e P50 s (n)",
                    "hit/early P1 (n/max)",
                    "fallback P1 (n/max)",
                    "E_MSG_TIMEOUT",
                    "证据 both / JSONL 代理",
                ],
                [
                    _group_m1b_row(
                        "M1b", ", ".join(arm_table["sources"]["m1b"]), m1b_g
                    )
                ],
            )
        )
        L.append("")
        L.append("**角色省幅与 bootstrap：**")
        L.append("")
        L.extend(
            _md_table(
                [
                    "对比",
                    "M1b P50 s",
                    "S0 P50 s",
                    "saving_s",
                    "saving_pct",
                    "M1b−S0 中位差 (bootstrap 95% CI)",
                    "saving CI / 口径",
                ],
                _comparison_rows(cmp_),
            )
        )
        L.append("")
        L.append(
            f"- {cmp_.get('saving_definition')}；n_m1b_ok_e2e={cmp_.get('n_m1b_ok_e2e')}，"
            f"n_s0_ok_e2e={cmp_.get('n_s0_ok_e2e')}；{cmp_.get('notes')}"
        )
        L.append(
            f"- 证据字段：{m1b_g['m1b']['evidence'].get('note')} "
            f"（pcap available rounds="
            f"{m1b_g['m1b']['evidence'].get('pcap_available_rounds')}/"
            f"{m1b_g['m1b']['evidence'].get('eligible_total')}）。"
        )
        L.append(
            f"- 失败分类（M1b）：{m1b_g['failures'].get('by_error_code') or '无'}；"
            f"failure_stage={m1b_g['failures'].get('by_failure_stage') or '无'}；"
            f"S0：{s0_g['failures'].get('by_error_code') or '无'}。"
        )
        L.append("")

    # ---- time block ----
    L.append("### 3.3 时间块 / 同日说明（反转 S0 vs 反转 M1b）")
    L.append("")
    tb = time_blocks["reversal"]
    L.append(f"- 标记：**{tb['s0_same_day_flag_text']}**；`s0_same_day={tb['s0_same_day_flag']}`。")
    L.append(f"- 观察：{tb['observed_text']}；UTC 日期 cloud={tb['cloud_m1b']['utc_dates']}，"
             f"S0={tb['s0_addon']['utc_dates']}；本地日期（Asia/Shanghai）cloud="
             f"{tb['cloud_m1b']['local_dates']}，S0={tb['s0_addon']['local_dates']}。")
    L.append(
        f"- 与 CLI 标记一致性：`flag_consistent_with_observed_local_date="
        f"{tb['flag_consistent_with_observed_local_date']}`（None=未指定/不可判定）。"
    )
    L.append(
        f"- cloud M1b 时间范围：{tb['cloud_m1b']['first_ts_utc']} → {tb['cloud_m1b']['last_ts_utc']}；"
        f"S0 add-on：{tb['s0_addon']['first_ts_utc']} → {tb['s0_addon']['last_ts_utc']}。"
    )
    L.append(f"- 按本地日期：cloud M1b={tb['cloud_m1b']['by_local_date']}；"
             f"S0 add-on={tb['s0_addon']['by_local_date']}。")
    L.append(f"- 注意：{tb['caveat']} {tb['sensitivity_note']}")
    L.append(f"- 有利臂：{time_blocks['favorable'].get('note')}")
    L.append("")

    # ---- 4. H1 ----
    L.append("## 4. H1 判定（角色不对称）")
    L.append("")
    L.append(f"- 状态：**{_status_label(h1['status'])}**")
    L.append(f"- 判据：{h1['statement']}")
    L.append(f"- 解释：{h1['explanation']}")
    L.append("")
    c1 = h1["criteria"]
    L.extend(
        _md_table(
            ["条件", "阈值", "观测", "结果"],
            [
                [
                    "反转 saving_pct ≤ 40%",
                    "≤40%",
                    f"{_fmt_pct(h1['observed']['reversal']['saving_pct'])}",
                    c1.get("saving_pct_le_40"),
                ],
                [
                    "反转 saving_s ≤ 3.0 s",
                    "≤3.0 s",
                    f"{_fmt(h1['observed']['reversal']['saving_s'])} s",
                    c1.get("saving_s_le_3"),
                ],
                [
                    "反转 M1b e2e P50 ≥ 5 s",
                    "≥5.0 s",
                    f"{_fmt(h1['observed']['reversal']['m1b_p50_s'])} s",
                    c1.get("reversal_m1b_p50_ge_5"),
                ],
                [
                    "支持条件（前两者 OR 且 M1b P50≥5）",
                    "—",
                    f"saving_pct={_fmt_pct(h1['observed']['reversal']['saving_pct'])}", 
                    c1.get("support_condition_met"),
                ],
                [
                    "否定：反转 saving_pct ≥ 70% 或 M1b P50 ≤ 3 s",
                    "≥70% 或 ≤3 s",
                    f"saving_pct={_fmt_pct(h1['observed']['reversal']['saving_pct'])}，"
                    f"M1b P50={_fmt(h1['observed']['reversal']['m1b_p50_s'])} s",
                    c1.get("negated"),
                ],
                [
                    "有利臂对照 saving_pct ≥ 70%",
                    "≥70%",
                    f"{_fmt_pct(h1['observed']['favorable']['saving_pct'])}"
                    f"（M1b P50={_fmt(h1['observed']['favorable']['m1b_p50_s'])} s，"
                    f"S0 P50={_fmt(h1['observed']['favorable']['s0_p50_s'])} s）",
                    c1.get("favorable_control_ge_70"),
                ],
            ],
        )
    )
    L.append("")
    rb = h1.get("bootstrap") or {}
    L.append(
        f"- 反转臂 bootstrap：M1b−S0 中位差点估计 "
        f"{_fmt((rb.get('median_diff_m1b_minus_s0') or {}).get('point'))} s，"
        f"95% CI {(rb.get('median_diff_m1b_minus_s0') or {}).get('ci95')}；"
        f"saving_s CI {(rb.get('saving_s') or {}).get('ci95')}；"
        f"saving_pct CI {(rb.get('saving_pct') or {}).get('ci95')}（B={rb.get('B')}，seed={rb.get('seed')}）。"
    )
    for note in h1.get("notes", []):
        L.append(f"- {note}")
    L.append("")

    # ---- 5. H2 ----
    L.append("## 5. H2 判定（新默认稳定云反转）")
    L.append("")
    L.append(f"- 状态：**{_status_label(h2['status'])}**")
    L.append(f"- 判据：{h2['statement']}")
    L.append(f"- 解释：{h2['explanation']}")
    L.append("")
    L.extend(_criteria_table(h2.get("checks", [])))
    L.append("")
    L.append("**否定线：**")
    L.append("")
    L.extend(
        _md_table(
            ["否定条件", "观测", "是否触发"],
            [
                [n["label"], n["observed"], n["triggered"]]
                for n in h2.get("negation_checks", [])
            ],
        )
    )
    L.append("")
    f3 = h2.get("f3") or {}
    L.append("**F3 回退 e2e 计算：**")
    L.append("")
    L.extend(
        _md_table(
            ["项", "值"],
            [
                ["公式", f3.get("formula")],
                ["状态", _status_label(f3.get("status"))],
                ["fallback_n / fallback_ok", f"{f3.get('fallback_n')} / {f3.get('fallback_ok')}"],
                ["fallback e2e n / P50 s", f"{f3.get('fallback_e2e_n')} / {_fmt(f3.get('fallback_p50_s'))}"],
                ["S0 P50 s（来源）", f"{_fmt(f3.get('s0_p50_s'))}（{f3.get('s0_source')}，n_ok={f3.get('s0_n_ok')}）"],
                [
                    "grace_effective 值 / 中位",
                    f"{f3.get('grace_effective_values_s')} / {_fmt(f3.get('grace_effective_p50_s'))}"
                    f"（present={f3.get('grace_present_n')}, missing→1.5={f3.get('grace_missing_n')}）",
                ],
                ["max(1.5, grace_p50)", _fmt(f3.get("grace_used_s"))],
                ["阈值 / 余量", f"{_fmt(f3.get('threshold_s'))} s / {_fmt(f3.get('headroom_s'))} s"],
                ["相对 S0 的 delta", f"{_fmt(f3.get('delta_vs_s0_s'))} s"],
                ["解释", f3.get("explanation")],
            ],
        )
    )
    L.append("")
    evi = h2.get("evidence_info") or {}
    L.append(
        f"- 证据信息（非 H2 硬阈值）：pcap 可用轮 {evi.get('pcap_available_rounds')}；"
        f"hit both={evi.get('hit_both_n')}/{evi.get('hit_n')}（JSONL 代理 "
        f"{evi.get('hit_jsonl_proxy_n')}/{evi.get('hit_n')}）；fallback both="
        f"{evi.get('fallback_both_n')}/{evi.get('fallback_n')}（JSONL 代理 "
        f"{evi.get('fallback_jsonl_proxy_n')}/{evi.get('fallback_n')}）。"
    )
    for note in h2.get("notes", []):
        L.append(f"- {note}")
    L.append("")

    # ---- 6. layered T02 criteria ----
    L.append("## 6. T02 §12.5 分层判据（不覆盖 T04 H1/H2/H3）")
    L.append("")
    L.append(f"> {t02.get('note')}")
    L.append("")
    for key, label in (("cloud", "T02 formal cloud"), ("real_lan", "T02 formal real_lan")):
        sec = t02[key]
        L.append(f"### 6.{1 if key == 'cloud' else 2} {label} — {_status_label(sec['overall_status'])}")
        L.append("")
        L.append(f"- {sec.get('title')}；数据：{sec.get('data_source')}。")
        if sec.get("s0_reference_for_f3"):
            L.append(f"- F3 的 S0 参照：{sec.get('s0_reference_for_f3')}。")
        L.append("")
        L.extend(_criteria_table(sec.get("checks", [])))
        L.append("")
        L.append(f"- 说明：{sec.get('note')}")
        L.append("")

    # ---- 7. H3 ----
    L.append("## 7. H3 三因子与角色决策表")
    L.append("")
    L.append(f"- 状态：**{_status_label(h3['status'])}**（探索性）")
    L.append(f"- 角色红利条件性：`{h3.get('role_dividend_conditional')}`；"
             f"反转慢 hop1 主导：`{h3.get('slow_hop1_dominant_reversal')}`；"
             f"hop1 占 M1b P50：{_fmt_pct(h3.get('hop1_share_of_m1b_p50_pct'))}。")
    L.append("")
    fac = h3["factors"]
    L.append("**三因子本次代理观测：**")
    L.append("")
    f2 = fac["F2_initiator_send_reliability"]
    L.extend(
        _md_table(
            ["因子", "本次观测（代理）", "说明"],
            [
                [
                    "F1 发起方可达",
                    fac["F1_initiator_reachability"]["observed"],
                    fac["F1_initiator_reachability"]["note"],
                ],
                [
                    "F2 发起方发送可靠",
                    f"有利 A(163) 发 {f2['favorable'].get('emails_a_total')}、"
                    f"B(126) 发 {f2['favorable'].get('emails_b_total')}，错误码 "
                    f"{sorted((f2['favorable'].get('by_error_code') or {}).keys())}；"
                    f"反转 A(126) 发 {f2['reversal'].get('emails_a_total')}、"
                    f"B(163) 发 {f2['reversal'].get('emails_b_total')}（含回退），错误码 "
                    f"{sorted((f2['reversal'].get('by_error_code') or {}).keys())}",
                    f2["note"],
                ],
                [
                    "F3 响应方快收件箱",
                    f"反转 S0 hop1={_fmt((fac['F3_responder_fast_inbox']['reversal_s0_hop1_s'] or {}).get('p50'))} s，"
                    f"hop2={_fmt((fac['F3_responder_fast_inbox']['reversal_s0_hop2_s'] or {}).get('p50'))} s；"
                    f"有利 S0 hop1={_fmt((fac['F3_responder_fast_inbox']['favorable_s0_hop1_s'] or {}).get('p50'))} s，"
                    f"hop2={_fmt((fac['F3_responder_fast_inbox']['favorable_s0_hop2_s'] or {}).get('p50'))} s；"
                    f"反转 M1b hop1={_fmt((fac['F3_responder_fast_inbox']['reversal_m1b_hop1_s'] or {}).get('p50'))} s",
                    fac["F3_responder_fast_inbox"]["note"],
                ],
            ],
        )
    )
    L.append("")
    sc = h3["saving_contrast"]
    L.extend(
        _md_table(
            ["方向", "M1b P50 s", "S0 P50 s", "saving_s", "saving_pct"],
            [
                [
                    "有利 163→126",
                    _fmt(sc["favorable"]["m1b_p50_s"]),
                    _fmt(sc["favorable"]["s0_p50_s"]),
                    _fmt(sc["favorable"]["saving_s"]),
                    _fmt_pct(sc["favorable"]["saving_pct"]),
                ],
                [
                    "反转 126→163",
                    _fmt(sc["reversal"]["m1b_p50_s"]),
                    _fmt(sc["reversal"]["s0_p50_s"]),
                    _fmt(sc["reversal"]["saving_s"]),
                    _fmt_pct(sc["reversal"]["saving_pct"]),
                ],
            ],
        )
    )
    L.append("")
    L.append(
        f"- 有利−反转省幅差：{_fmt(sc.get('favorable_minus_reversal_pct_points'))} 个百分点；"
        f"反转 hop1 占 M1b P50：{_fmt_pct(sc.get('hop1_share_of_m1b_p50_pct'))}；"
        f"慢 hop1 主导：{sc.get('slow_hop1_dominant_reversal')}。"
    )
    L.append("")
    L.append("**角色决策表（旧 vs 新默认分列；新列只写本次数据可支持的结论，不外推）：**")
    L.append("")
    L.extend(
        _md_table(
            [
                "情景",
                "旧默认/旧数据（静态对照）",
                "新默认/本次数据（只写本次可支持）",
                "结论（仅本次）",
                "外推边界",
            ],
            [
                [
                    row["scenario"],
                    row["old_defaults_old_data"],
                    row["new_defaults_current_data"],
                    row["conclusion_supported_by_current_data"],
                    row["extrapolation_guard"],
                ]
                for row in h3["decision_table"]
            ],
        )
    )
    L.append("")
    for note in h3.get("notes", []):
        L.append(f"- {note}")
    L.append("")

    # ---- 8. fallback table ----
    L.append("## 8. 回退轮表（fallback）")
    L.append("")
    all_fb: list[tuple[str, str, Mapping[str, Any]]] = []
    for arm_key, arm_table in (("reversal", rev), ("favorable", fav)):
        for row in arm_table["fallback"].get("rounds", []):
            all_fb.append((arm_key, arm_table["label"], row))
    if all_fb:
        fb_rows_md = []
        for arm_key, _, row in all_fb:
            ev = row.get("evidence") or {}
            fb_rows_md.append(
                [
                    arm_key,
                    row.get("round"),
                    row.get("run_id"),
                    row.get("ok"),
                    row.get("error_code"),
                    row.get("classification"),
                    row.get("emails_sent"),
                    _fmt(row.get("e2e_s")),
                    _fmt(row.get("e2e_delta_vs_s0_s")),
                    _fmt(row.get("grace_effective_s")),
                    row.get("p1_wire"),
                    _evidence_cell(ev),
                ]
            )
        L.extend(
            _md_table(
                [
                    "臂",
                    "round",
                    "run_id",
                    "ok",
                    "error",
                    "classification",
                    "emails",
                    "e2e s",
                    "vs S0 Δ s",
                    "grace_eff s",
                    "P1",
                    "证据",
                ],
                fb_rows_md,
            )
        )
    else:
        L.append("- 两臂均无回退轮。")
    L.append("")
    L.append(
        f"- 反转回退：n={rev['fallback']['n']}/{rev_m1b['n_total']}（rate={_fmt_pct((rev['fallback']['rate'] or 0) * 100 if rev['fallback']['rate'] is not None else None, 1)}），"
        f"fallback_ok={rev['fallback']['n_ok']}/{rev['fallback']['n']}，"
        f"fallback e2e P50={_fmt(rev['fallback']['fallback_p50_s'])} s，"
        f"delta vs S0={_fmt(rev['fallback']['delta_vs_s0_s'])} s；F3={_status_label(rev['fallback']['f3']['status'])}。"
    )
    L.append(
        f"- 有利回退：n={fav['fallback']['n']}/{fav_m1b['n_total']}，"
        f"fallback_ok={fav['fallback']['n_ok']}/{fav['fallback']['n']}，"
        f"fallback e2e P50={_fmt(fav['fallback']['fallback_p50_s'])} s，"
        f"delta vs S0={_fmt(fav['fallback']['delta_vs_s0_s'])} s。"
    )
    L.append(f"- {rev['fallback']['note']}")
    L.append("")

    # ---- 9. per-round tables ----
    L.append("## 9. 逐轮表（全部角色输入行；不删行）")
    L.append("")
    role_rows_md = []
    for row in rounds["role"]:
        em = f"{row.get('emails_sent')} ({row.get('emails_a')}/{row.get('emails_b')})"
        fb = "fallback" if row.get("m1b_fallback") else ("hit" if row.get("m1b_hit") else "—")
        role_rows_md.append(
            [
                row.get("role_arm"),
                row.get("role_source"),
                row.get("round"),
                row.get("run_id"),
                row.get("arm"),
                row.get("ok"),
                row.get("error_code") or row.get("failure_stage") or "—",
                _fmt(row.get("e2e_quic_s")),
                _fmt(row.get("hop1_s")),
                _fmt(row.get("hop2_s")),
                em,
                fb,
                row.get("p1_wire"),
                row.get("classification") or "—",
                _evidence_cell(row.get("evidence")),
            ]
        )
    L.extend(
        _md_table(
            [
                "角色臂",
                "来源",
                "round",
                "run_id",
                "arm",
                "ok",
                "err/stage",
                "e2e s",
                "hop1 s",
                "hop2 s",
                "emails (a/b)",
                "M1b",
                "P1",
                "classification",
                "证据",
            ],
            role_rows_md,
        )
    )
    L.append("")
    L.append(
        f"- 角色逐轮行数：**{len(rounds['role'])}**（= role_rounds.jsonl 行数 "
        f"{meta['role_rounds']['rows']}）。"
    )
    L.append("")
    if rounds["home_budget_only"]:
        L.append("### 9.1 附录：T02 formal home（仅预算记账；不进入角色主表/role_rounds）")
        L.append("")
        home_rows_md = []
        for row in rounds["home_budget_only"]:
            em = f"{row.get('emails_sent')} ({row.get('emails_a')}/{row.get('emails_b')})"
            fb = "fallback" if row.get("m1b_fallback") else ("hit" if row.get("m1b_hit") else "—")
            home_rows_md.append(
                [
                    row.get("round"),
                    row.get("run_id"),
                    row.get("ok"),
                    row.get("error_code") or row.get("failure_stage") or "—",
                    _fmt(row.get("e2e_quic_s")),
                    _fmt(row.get("hop1_s")),
                    _fmt(row.get("hop2_s")),
                    em,
                    fb,
                    row.get("p1_wire"),
                    row.get("classification") or "—",
                ]
            )
        L.extend(
            _md_table(
                ["round", "run_id", "ok", "err/stage", "e2e s", "hop1 s", "hop2 s", "emails (a/b)", "M1b", "P1", "classification"],
                home_rows_md,
            )
        )
        L.append("")
        L.append(
            f"- home 逐轮行数：**{len(rounds['home_budget_only'])}**；仅预算/附录，不进入角色主表。"
        )
        L.append("")

    # ---- 10. budget ----
    L.append("## 10. 预算与记账")
    L.append("")
    budget_rows = []
    for f in budget["files"]:
        budget_rows.append(
            [
                f["role_source"],
                f["file"] or "—（未提供）",
                f"{f['rows']}/{f['expected_rows']}",
                f["emails_total"] if f["provided"] else "—（未计）",
                f"{f['expected_emails_range'][0]}–{f['expected_emails_range'][1]}",
                f.get("within_expected_range") if f["provided"] else "—",
                f.get("sent_163") if f["provided"] else "—",
                f.get("sent_126") if f["provided"] else "—",
                "; ".join(f.get("warnings") or []) or ("未提供：未计入" if not f["provided"] else "—"),
            ]
        )
    L.extend(
        _md_table(
            [
                "来源",
                "文件",
                "行数(实际/预期)",
                "实测邮件",
                "预计区间",
                "区间内",
                "163 发",
                "126 发",
                "提示",
            ],
            budget_rows,
        )
    )
    L.append("")
    L.append(
        f"- 记账：`prior_real={budget['prior_real']}` + 本次实测 "
        f"`new_real_total={budget['new_real_total']}` = **`total_real={budget['total_real']}`** "
        f"/ `cap={budget['cap']}`；`within_cap={budget['within_cap']}`，剩余 `{budget['remaining']}` 封"
        + (f"，超出 {budget['over_cap_by']} 封" if budget["over_cap_by"] else "")
        + "。"
    )
    L.append(
        f"- 预计区间（已计来源）：本次 {budget['expected_new_emails_range_counted']}，"
        f"累计 {budget['expected_total_range_counted']}；"
        f"四文件全计（含 home）本次 {budget['expected_new_emails_range_all_four']}，"
        f"累计 {budget['expected_total_range_all_four']}。"
    )
    d = budget["direction"]
    L.append(
        f"- 方向发送明细：163 发 **{d['sent_by_163']}**，126 发 **{d['sent_by_126']}**，"
        f"合计 {d['sum']} vs 新发 {d['emails_total']}（matches={d['matches']}）；"
        f"缺失方向行 {len(d['missing_directional_rows'])}，不一致行 {len(d['mismatched_rows'])}。"
    )
    L.append(f"- 方向映射：{d['note']}")
    for src, dsrc in d["by_source"].items():
        L.append(
            f"  - {src}（{dsrc['direction']}）：163={dsrc['sent_163']}，126={dsrc['sent_126']}，"
            f"合计 {dsrc['emails_total']}，matches={dsrc['matches']}；A={dsrc['A_account']}，B={dsrc['B_account']}。"
        )
    L.append(f"- {budget['note']}")
    if budget.get("warnings"):
        L.append("- 预算偏差提示：")
        for w in budget["warnings"]:
            L.append(f"  - {w}")
    L.append("")

    # ---- 11. limitations ----
    L.append("## 11. Limitations")
    L.append("")
    for lim in summary["limitations"]:
        L.append(f"- {lim}")
    L.append("")

    # ---- 12. reproduce ----
    L.append("## 12. 复算命令")
    L.append("")
    L.append("```bash")
    L.append("PY=<repo-root>/.venv/bin/python")
    L.append("T02='.../T02'")
    L.append("T04='.../T04'")
    L.append("$PY experiments/b1/t04_role_analysis.py \\")
    L.append('  --real-lan "$T02/data/T02_m1b_rounds_formal_real_lan.jsonl" \\')
    L.append('  --cloud "$T02/data/T02_m1b_rounds_formal_cloud.jsonl" \\')
    L.append('  --s0-addon "$T04/data/T04_role_rounds_rev_S0_126to163_addon.jsonl" \\')
    L.append('  --home "$T02/data/T02_m1b_rounds_formal_home.jsonl" \\')
    L.append('  --out-data "$T04/data/role_rounds.jsonl" \\')
    L.append('  --out-dir "$T04/derived/role_new" --prefix T04_role_summary \\')
    L.append(
        f"  --seed {meta['seed']} --boot {meta['boot']} --prior-real {meta['prior_real']} --cap {meta['cap']}"
    )
    L.append("# 可选：--s0-same-day / --no-s0-same-day 标记时间块；")
    L.append("#       --raw-dir <<raw-archive>/T02 或 run 根> 指定 pcap 证据；--generated-at <固定字符串|auto>；")
    L.append("#       省略 --home 时预算单列 home 未计；--no-pcap-evidence 强制 JSONL 代理；")
    L.append("#       --strict-schema 使 schema 缺失/类型问题成为致命错误（默认单列警告、不删行）。")
    L.append("```")
    L.append("")
    L.append(
        "- 输出：`<out-data>` role_rounds.jsonl；`<out-dir>/<prefix>.json`、"
        "`<out-dir>/<prefix>.md`、`<out-dir>/role_rounds_meta.json`。"
        " 旧 `t04_role_tables.*` 与 T02/T04 原始文件不被读写覆盖。"
    )
    L.append("")
    return "\n".join(L) + "\n"


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def _resolve_generated_at(raw: str | None) -> str | None:
    if raw is None:
        return None
    s = raw.strip()
    if not s or s.lower() in ("none", "off", "disabled"):
        return None
    if s.lower() == "auto":
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return s


def _write_text_atomic(path: Path, text: str) -> None:
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, path)
    except OSError as exc:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass
        raise T04AnalysisError(f"cannot write output {path}: {exc}") from exc


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=(
            "T04 E-ROLE role-reversal analysis: T02 formal real_lan/cloud + T04 S0 add-on "
            "(H1/H2/H3, F3, budget; read-only; deterministic by default)."
        )
    )
    p.add_argument(
        "--real-lan",
        dest="real_lan",
        required=True,
        metavar="PATH",
        help="T02 formal real_lan JSONL (163->126: S0 10 + M1b 20)",
    )
    p.add_argument(
        "--cloud",
        dest="cloud",
        required=True,
        metavar="PATH",
        help="T02 formal cloud JSONL (126->163 reversal M1b 12; read-only reuse)",
    )
    p.add_argument(
        "--s0-addon",
        dest="s0_addon",
        required=True,
        metavar="PATH",
        help="T04 S0 add-on JSONL (126->163 reversal S0 8)",
    )
    p.add_argument(
        "--home",
        dest="home",
        default=None,
        metavar="PATH",
        help="optional T02 formal home JSONL (163->126; budget accounting only, not role tables)",
    )
    p.add_argument(
        "--out-data",
        dest="out_data",
        required=True,
        metavar="PATH",
        help="output path for merged read-only role_rounds.jsonl",
    )
    p.add_argument(
        "--out-dir",
        dest="out_dir",
        required=True,
        metavar="DIR",
        help="output directory for {prefix}.json / {prefix}.md / role_rounds_meta.json",
    )
    p.add_argument(
        "--prefix",
        default="T04_role_summary",
        help="output filename prefix (default: T04_role_summary; must not be t04_role_tables*)",
    )
    p.add_argument("--seed", type=int, default=DEFAULT_SEED, help="bootstrap seed (default 20261220)")
    p.add_argument("--boot", type=int, default=DEFAULT_BOOT, help="bootstrap resamples (default 10000)")
    p.add_argument(
        "--prior-real",
        dest="prior_real",
        type=int,
        default=DEFAULT_PRIOR_REAL,
        help="prior real emails already spent (default 150: old T01+T02)",
    )
    p.add_argument("--cap", type=int, default=DEFAULT_CAP, help="cumulative real-email cap (default 300)")
    day = p.add_mutually_exclusive_group()
    day.add_argument(
        "--s0-same-day",
        dest="s0_same_day",
        action="store_true",
        default=None,
        help="lead confirms T04 S0 add-on and T02 cloud were on the same day/adjacent block",
    )
    day.add_argument(
        "--no-s0-same-day",
        dest="s0_same_day",
        action="store_false",
        default=None,
        help="lead confirms T04 S0 add-on and T02 cloud were on different days",
    )
    p.add_argument(
        "--generated-at",
        dest="generated_at",
        default=None,
        help="fixed timestamp string written to meta.generated_at; omit for deterministic output; "
        "'auto' uses current UTC time",
    )
    p.add_argument(
        "--raw-dir",
        dest="raw_dirs",
        action="append",
        default=[],
        metavar="DIR",
        help="optional raw pcap root(s) for hit/fallback 'both' evidence; auto-resolved via "
        "derived.raw_secret_files under <raw-archive>/T02, <raw-archive>/T04, <raw-archive>/T01 when omitted",
    )
    p.add_argument(
        "--no-pcap-evidence",
        dest="no_pcap_evidence",
        action="store_true",
        help="skip optional pcap parsing; report JSONL evidence proxy only (both=null)",
    )
    p.add_argument(
        "--strict-schema",
        dest="strict_schema",
        action="store_true",
        help="treat missing required fields/type issues as fatal (default: list per row, keep rows)",
    )
    p.add_argument("--quiet", action="store_true", help="suppress stdout summary (warnings still on stderr)")
    return p


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    return build_parser().parse_args(argv)


def _config_from_args(args: argparse.Namespace) -> AnalysisConfig:
    if args.boot <= 0:
        raise T04AnalysisError(f"--boot must be > 0, got {args.boot}")
    if args.prior_real < 0:
        raise T04AnalysisError(f"--prior-real must be >= 0, got {args.prior_real}")
    if args.cap < 0:
        raise T04AnalysisError(f"--cap must be >= 0, got {args.cap}")
    prefix = _validate_prefix(args.prefix)
    paths: dict[str, Path | None] = {
        "real_lan": Path(args.real_lan).expanduser(),
        "cloud": Path(args.cloud).expanduser(),
        "s0_addon": Path(args.s0_addon).expanduser(),
        "home": Path(args.home).expanduser() if args.home else None,
    }
    raw_dirs = [Path(r).expanduser() for r in (args.raw_dirs or [])]
    return AnalysisConfig(
        paths=paths,
        out_data=Path(args.out_data).expanduser(),
        out_dir=Path(args.out_dir).expanduser(),
        prefix=prefix,
        seed=args.seed,
        boot=args.boot,
        prior_real=args.prior_real,
        cap=args.cap,
        s0_same_day=args.s0_same_day,
        generated_at=_resolve_generated_at(args.generated_at),
        raw_dirs=raw_dirs,
        strict_schema=bool(args.strict_schema),
        no_pcap_evidence=bool(args.no_pcap_evidence),
    )


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        config = _config_from_args(args)
        result = run_analysis(config)
        _write_text_atomic(config.out_data, result.role_rounds_text)
        _write_text_atomic(
            config.out_dir / "role_rounds_meta.json",
            json.dumps(result.role_rounds_meta, ensure_ascii=False, indent=2) + "\n",
        )
        _write_text_atomic(
            config.out_dir / f"{config.prefix}.json",
            json.dumps(result.summary, ensure_ascii=False, indent=2) + "\n",
        )
        _write_text_atomic(config.out_dir / f"{config.prefix}.md", result.markdown)
    except T04AnalysisError as exc:
        print(f"[t04_role_analysis] ERROR: {exc}", file=sys.stderr)
        return 2
    for w in result.warnings:
        print(f"[t04_role_analysis] WARNING: {w}", file=sys.stderr)
    if not args.quiet:
        summary = result.summary
        v = summary["verdicts"]
        b = summary["budget"]
        print(
            "[t04_role_analysis] inputs: "
            + ", ".join(
                f"{i['role_source']}={i['file']} ({i['rows']} rows)"
                for i in summary["meta"]["inputs"]
            )
        )
        print(
            f"[t04_role_analysis] role_rounds: {len(result.role_rounds_rows)} rows -> {config.out_data}"
        )
        print(
            f"[t04_role_analysis] verdicts: H1={v['H1']['status']}; H2={v['H2']['status']}; "
            f"H3={v['H3']['status']}; T02_cloud={v['T02_cloud_layered']['status']}; "
            f"T02_real_lan={v['T02_real_lan_layered']['status']}"
        )
        print(
            f"[t04_role_analysis] budget: new={b['new_real_total']} + prior={b['prior_real']} = "
            f"{b['total_real']} / cap={b['cap']} (within_cap={b['within_cap']})"
        )
        print(
            f"[t04_role_analysis] wrote: {config.out_dir / (config.prefix + '.json')}, "
            f"{config.out_dir / (config.prefix + '.md')}, {config.out_dir / 'role_rounds_meta.json'}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
