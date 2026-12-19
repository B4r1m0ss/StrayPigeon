#!/usr/bin/env python3
"""T02-M1A-ADDON analysis: new-default real-mail M1a early-probe add-on.

Dedicated, deterministic, stdlib-only analysis for the T02 M1a add-on
(10 rounds of new-default ``M1a_early`` real-LAN/real-mail rounds) compared
with the same-day T02 formal real-LAN S0/M1b arms and the old-window
T01 M1a / T02 M1b rounds.

Design notes
------------
* Read-only inputs: four JSONL files (new add-on, T02 formal real-LAN,
  old T01 real-LAN, old T02 real-LAN).  No network, no mailbox access, and
  no modification of any archive data/manuscript.
* Outputs (written only under ``--out-dir``):
  ``T02_m1a_addon_summary.json`` and ``T02_m1a_addon_summary.md``.
* Deterministic by default: bootstrap uses ``random.Random(seed)`` with
  seed 20261225 and B=10000; JSON is sorted-key; no timestamp is written
  unless ``--generated-at`` is supplied.  Re-running with the same inputs
  and arguments yields byte-identical outputs.
* ``evidence.both`` uses the same pcap + event semantics as
  ``experiments/b1/analyze.py`` (T01 real-LAN evidence check and T02 M1b
  evidence check).  Raw pcaps are read when available under
  ``<raw-archive>/{T02,T01}`` (or ``--raw-dir``); if raw pcaps
  are unavailable the script falls back to a JSONL evidence proxy and marks
  the evidence gate INSUFFICIENT rather than claiming pcap-confirmed
  ``both``.
* ``saving_pct`` for every vs-S0 comparison and every decomposition
  component uses the S0 median as denominator.  For the M1a-vs-M1b
  comparison the treatment is T02 M1b and the baseline is M1a add-on:
  ``saving_s`` = M1a median - M1b median = single-delivery increment
  (positive = M1b faster); the comparison also reports M1a-M1b and
  M1b-M1a explicitly.  The S0-based percentages of the increment are
  reported in the decomposition.

Run ``--help`` for the CLI.  See ``PROTOCOL_M1A_ADDON.md`` in the archive
for the frozen protocol; this script only analyses the frozen inputs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import random
import socket
import statistics as st
import struct
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

# ---------------------------------------------------------------------------
# constants
# ---------------------------------------------------------------------------
SCHEMA_VERSION = "t02_m1a_addon_summary.v1"
SCHEMA_NAME = "t02_m1a_addon_summary"

DEFAULT_SEED = 20261225
DEFAULT_BOOT = 10000
Z95 = 1.959963984540054
ADDON_EXPECTED_ROUNDS = 10
ADDON_SUCCESS_MIN_RATE = 0.90
ADDON_EVIDENCE_MIN_RATE = 0.90

ARM_M1A = "M1a_early"
ARM_M1B = "M1b_one_delivery"
ARM_S0 = "S0_serial"

# Attribution thresholds (T02-M1A-ADDON protocol §4, descriptive only).
SAVING_PCT_EARLY_SUPPORT_MIN = 75.0
EARLY_SHARE_SUPPORT_MIN = 75.0
SAVING_PCT_SINGLE_DELIVERY_DOMINANT_MAX = 40.0

# Expected row counts (frozen archive / protocol).
EXPECTED_ARM_COUNTS: dict[str, int] = {
    "new_m1a_addon": 10,
    "t02_same_day_s0": 10,
    "t02_same_day_m1b": 20,
    "t01_old_m1a": 12,
    "t01_old_s0": 12,
    "t02_old_m1b": 7,
    "t02_old_s0": 5,
}

# arm key -> (arm name, source key, label)
ARM_DEFS: tuple[tuple[str, str, str, str], ...] = (
    (
        "new_m1a_addon",
        ARM_M1A,
        "m1a_addon",
        "New default M1a add-on (T02-M1A-ADDON, 2026-12-19; real LAN + real mail)",
    ),
    (
        "t02_same_day_s0",
        ARM_S0,
        "t02_formal_real_lan",
        "T02 same-day real-LAN S0 (10; new default, 2026-12-19 02:30-02:40 CST)",
    ),
    (
        "t02_same_day_m1b",
        ARM_M1B,
        "t02_formal_real_lan",
        "T02 same-day real-LAN M1b (20; new default, 2026-12-19 02:30-02:40 CST)",
    ),
    (
        "t01_old_m1a",
        ARM_M1A,
        "t01_old_real_lan",
        "Old T01 real-LAN M1a (12; old window/default, 2026-12-17 UTC)",
    ),
    (
        "t01_old_s0",
        ARM_S0,
        "t01_old_real_lan",
        "Old T01 real-LAN S0 (12; old window/default, 2026-12-17 UTC)",
    ),
    (
        "t02_old_m1b",
        ARM_M1B,
        "t02_old_real_lan",
        "Old T02 real-LAN M1b (7; old window/default, 2026-12-17 UTC)",
    ),
    (
        "t02_old_s0",
        ARM_S0,
        "t02_old_real_lan",
        "Old T02 real-LAN S0 (5; old window/default, 2026-12-17 UTC)",
    ),
)

SOURCE_LABELS: dict[str, str] = {
    "m1a_addon": "New default M1a add-on JSONL",
    "t02_formal_real_lan": "T02 formal real-LAN JSONL (S0 10 + M1b 20)",
    "t01_old_real_lan": "Old T01 real-LAN JSONL (S0 12 + M1a 12)",
    "t02_old_real_lan": "Old T02 real-LAN JSONL (S0 5 + M1b 7)",
}

SOURCE_EXPECTED_ARMS: dict[str, dict[str, int]] = {
    "m1a_addon": {ARM_M1A: 10},
    "t02_formal_real_lan": {ARM_S0: 10, ARM_M1B: 20},
    "t01_old_real_lan": {ARM_S0: 12, ARM_M1A: 12},
    "t02_old_real_lan": {ARM_S0: 5, ARM_M1B: 7},
}

# Published reference values from the frozen archive summaries (used only for
# INFO-level legacy consistency checks; never a gate).
PUBLISHED_P50_S: dict[str, float] = {
    "t02_same_day_s0": 10.4417005,
    "t02_same_day_m1b": 1.7246345,
    "t01_old_m1a": 1.998263,
    "t01_old_s0": 10.9796785,
    "t02_old_m1b": 1.686071,
    "t02_old_s0": 10.966831,
}
PUBLISHED_SAVING_PCT: dict[str, float] = {
    "new_m1b_vs_t02_same_day_s0": 83.48,
    "old_t01_m1a_vs_t01_old_s0": 81.8,
    "old_t02_m1b_vs_t02_old_s0": 84.63,
}

# Documented LAN / T03 mechanism-reference constants (protocol §4).  These are
# NOT real-mail measurements and are not read from disk unless an optional
# --lan-summary / --t03-summary override is given.
DEFAULT_LAN_REFERENCE: dict[str, Any] = {
    "label": "T02 formal LAN (laboratory LAN/MTA channel, not real mailbox)",
    "source": (
        "documented constants from T02-M1A-ADDON protocol §4; archive "
        "derived/formal/lan/T02_m1b_formal_lan_summary.json (not read by default)"
    ),
    "n_per_arm": {"s0": 30, "m1a": 30, "m1b": 30},
    "e2e_p50_s": {"s0": 0.282475, "m1a": 0.237559, "m1b": 0.170579},
    "overridden": False,
    "note": "Protocol §4 rounds to S0 0.282 / M1a 0.238 / M1b 0.171 s.",
}
DEFAULT_T03_REFERENCE: dict[str, Any] = {
    "label": "T03 A-reachable file channel (controlled mechanism reference, not real mailbox)",
    "source": (
        "documented constants from T02-M1A-ADDON protocol §4; archive "
        "derived/t03_nat_summary.json (not read by default)"
    ),
    "n_per_arm": {"s0": 34, "m1a": 34, "m1b": 34},
    "e2e_p50_s": {"s0": 2.498983, "m1a": 0.898711, "m1b": 0.896292},
    "hop1_p50_s": 0.897352,
    "overridden": False,
    "note": (
        "A-reachable cells (A profile public/fullcone): M1a≈M1b≈0.90 s "
        "(protocol §4); exact medians computed from archive T03 rounds."
    ),
}

# Workspace / archive defaults (override via CLI or B1_WORKSPACE).
WORKSPACE = Path(
    os.environ.get("B1_WORKSPACE", str(Path.home() / "Desktop" / "<workspace>"))
)
ARCHIVE_ROOT = WORKSPACE / "<data-archive>" / "<new-experiment-data>"
T02_ARCHIVE_DIR = ARCHIVE_ROOT / "T02"
T01_ARCHIVE_DIR = ARCHIVE_ROOT / "T01"

DEFAULT_M1A_ADDON = (
    T02_ARCHIVE_DIR / "data" / "T02_m1a_rounds_formal_real_lan_addon.jsonl"
)
DEFAULT_T02_REAL_LAN = (
    T02_ARCHIVE_DIR / "data" / "T02_m1b_rounds_formal_real_lan.jsonl"
)
DEFAULT_T01_REAL_LAN = T01_ARCHIVE_DIR / "data" / "T01_m1a_rounds_real_lan.jsonl"
DEFAULT_T02_OLD_REAL_LAN = (
    T02_ARCHIVE_DIR / "data" / "T02_m1b_rounds_real_lan.jsonl"
)
DEFAULT_OUT_DIR = T02_ARCHIVE_DIR / "derived" / "formal" / "m1a_addon"

SECRET_RAW_ROOT = WORKSPACE / "<raw-archive>"
AUTO_RAW_BASES: tuple[Path, ...] = (SECRET_RAW_ROOT / "T02", SECRET_RAW_ROOT / "T01")

OUT_JSON_NAME = "T02_m1a_addon_summary.json"
OUT_MD_NAME = "T02_m1a_addon_summary.md"


class AnalysisError(Exception):
    """Clear, user-facing analysis/input error (exit code 2)."""


# ---------------------------------------------------------------------------
# small numeric / formatting helpers (mirrors analyze.py / t04 style)
# ---------------------------------------------------------------------------
def _num(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        v = float(value)
        return v if math.isfinite(v) else None
    try:
        v = float(value)
    except (TypeError, ValueError):
        return None
    return v if math.isfinite(v) else None


def _int(value: Any) -> int | None:
    v = _num(value)
    if v is None:
        return None
    return int(v)


def _round_or_none(value: Any, digits: int = 6) -> float | None:
    v = _num(value)
    if v is None:
        return None
    r = round(v, digits)
    return 0.0 if r == 0 else r


def percentile_from_sorted(xs: Sequence[float], p: float) -> float | None:
    if not xs:
        return None
    if len(xs) == 1:
        return float(xs[0])
    h = (len(xs) - 1) * p
    lo = int(math.floor(h))
    hi = min(lo + 1, len(xs) - 1)
    return float(xs[lo]) + (float(xs[hi]) - float(xs[lo])) * (h - lo)


def quantile(xs: Sequence[float], p: float) -> float | None:
    """Linear-interpolation quantile (numpy default; same as analyze.py)."""
    if not xs:
        return None
    return percentile_from_sorted(sorted(float(x) for x in xs), p)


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


def summarize_values(xs: Sequence[float]) -> dict[str, Any]:
    vals = [float(x) for x in xs if x is not None]
    if not vals:
        return {
            "n": 0,
            "min": None,
            "p50": None,
            "p95": None,
            "p99": None,
            "max": None,
            "mean": None,
        }
    return {
        "n": len(vals),
        "min": _round_or_none(min(vals)),
        "p50": _round_or_none(quantile(vals, 0.50)),
        "p95": _round_or_none(quantile(vals, 0.95)),
        "p99": _round_or_none(quantile(vals, 0.99)),
        "max": _round_or_none(max(vals)),
        "mean": _round_or_none(mean(vals)),
    }


def _bootstrap_median_ci(
    xs: Sequence[float], *, B: int, seed: int
) -> list[float | None]:
    """Within-arm percentile 95% CI for the median (B resamples, seed)."""
    vals = [float(x) for x in xs if x is not None]
    if not vals:
        return [None, None]
    rng = random.Random(seed)
    n = len(vals)
    boots: list[float] = []
    for _ in range(B):
        sample = [vals[rng.randrange(n)] for _ in range(n)]
        boots.append(float(st.median(sample)))
    boots.sort()
    return [
        _round_or_none(percentile_from_sorted(boots, 0.025)),
        _round_or_none(percentile_from_sorted(boots, 0.975)),
    ]


def _seconds_summary(
    xs: Sequence[float], *, B: int, seed: int
) -> dict[str, Any]:
    vals = [float(x) for x in xs if x is not None]
    out = summarize_values(vals)
    out["boot_median_ci95"] = _bootstrap_median_ci(vals, B=B, seed=seed)
    return out


def _saving_pct(point_saving: float | None, baseline: float | None) -> float | None:
    if point_saving is None or baseline is None or baseline == 0:
        return None
    return round(point_saving / baseline * 100.0, 2)


def _ci_negated(ci: Sequence[float | None]) -> list[float | None]:
    if not ci or len(ci) != 2 or ci[0] is None or ci[1] is None:
        return [None, None]
    return [-ci[1], -ci[0]]


# ---------------------------------------------------------------------------
# pcap parsing (compact stdlib port of analyze.py semantics)
# ---------------------------------------------------------------------------
def _decode_frame(frame: bytes, linktype: int, ts: float) -> dict[str, Any] | None:
    try:
        if linktype == 1:  # Ethernet
            if len(frame) < 14:
                return None
            et = struct.unpack("!H", frame[12:14])[0]
            pos = 14
            while et in (0x8100, 0x88A8) and len(frame) >= pos + 4:
                et = struct.unpack("!H", frame[pos + 2 : pos + 4])[0]
                pos += 4
            if et != 0x0800:
                return None
        elif linktype == 113:  # Linux cooked SLL
            if len(frame) < 16:
                return None
            et = struct.unpack("!H", frame[14:16])[0]
            pos = 16
            if et != 0x0800:
                return None
        elif linktype == 276:  # Linux cooked SLL2
            if len(frame) < 20:
                return None
            et = struct.unpack("!H", frame[0:2])[0]
            pos = 20
            if et != 0x0800:
                return None
        elif linktype == 101:  # raw IP
            pos = 0
        elif linktype in (0, 108):  # BSD loopback / null
            if len(frame) < 4:
                return None
            pos = 4
        else:
            return None
        if len(frame) < pos + 20:
            return None
        vihl = frame[pos]
        if (vihl >> 4) != 4:
            return None
        ihl = (vihl & 0x0F) * 4
        if ihl < 20 or len(frame) < pos + ihl:
            return None
        proto = frame[pos + 9]
        src = socket.inet_ntoa(frame[pos + 12 : pos + 16])
        dst = socket.inet_ntoa(frame[pos + 16 : pos + 20])
        if proto != 17:
            return None
        if len(frame) < pos + ihl + 8:
            return None
        sport, dport, ulen = struct.unpack("!HHH", frame[pos + ihl : pos + ihl + 6])
        end = pos + ihl + (ulen if ulen >= 8 else len(frame) - pos - ihl)
        payload = frame[pos + ihl + 8 : min(end, len(frame))]
        return {
            "ts": ts,
            "src": src,
            "dst": dst,
            "sport": sport,
            "dport": dport,
            "payload": payload,
        }
    except Exception:  # noqa: BLE001 - malformed frames are skipped
        return None


def _parse_pcap(path: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    info: dict[str, Any] = {"path": str(path), "ok": False}
    try:
        data = path.read_bytes()
    except OSError as exc:
        info["error"] = f"{type(exc).__name__}: {exc}"
        return [], info
    if len(data) < 24:
        info["error"] = "short pcap"
        return [], info
    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian, nano = "<", False
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian, nano = ">", False
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian, nano = "<", True
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian, nano = ">", True
    else:
        info["error"] = f"unsupported pcap magic {magic.hex()}"
        return [], info
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    packets: list[dict[str, Any]] = []
    off = 24
    while off + 16 <= len(data):
        ts_sec, ts_frac, incl, _orig = struct.unpack(
            endian + "IIII", data[off : off + 16]
        )
        off += 16
        if incl == 0 or off + incl > len(data):
            break
        frame = data[off : off + incl]
        off += incl
        ts = ts_sec + (ts_frac / 1e9 if nano else ts_frac / 1e6)
        pkt = _decode_frame(frame, linktype, ts)
        if pkt is not None:
            packets.append(pkt)
    info.update(
        {
            "ok": True,
            "linktype": linktype,
            "n_udp_packets": len(packets),
            "bytes": len(data),
        }
    )
    return packets, info


def _p1_info(payload: bytes) -> dict[str, Any] | None:
    """Recognise P1 v2 (69 B) / v1 (36 B) wire packets."""
    if len(payload) == 69 and payload[:4] == b"P2P2":
        try:
            ts_ms = struct.unpack("!Q", payload[36:44])[0]
        except struct.error:
            ts_ms = 0
        flags = payload[44]
        return {
            "version": 2,
            "sid": payload[4:20].hex(),
            "nonce": payload[20:36].hex(),
            "ts_ms": ts_ms,
            "flags": flags,
            "reply": bool(flags & 1),
            "len": 69,
        }
    if len(payload) == 36 and payload[:4] == b"P2P1":
        return {
            "version": 1,
            "sid": payload[4:20].hex(),
            "lease": payload[20:28].hex(),
            "reply": None,
            "flags": 0,
            "len": 36,
        }
    return None


def _is_stun(payload: bytes) -> bool:
    return len(payload) >= 20 and payload[4:8] == b"\x21\x12\xa4\x42"


def _addr_ip(value: Any) -> str:
    text = str(value or "")
    if ":" in text:
        return text.rsplit(":", 1)[0]
    return text


def _load_json_quiet(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _find_run_dir(prep: Mapping[str, Any], raw_bases: Sequence[Path]) -> Path | None:
    run_id = str(prep.get("run_id") or "")
    if not run_id:
        return None
    rels = prep.get("raw_secret_files") or []
    exp_prefix = "T01" if str(prep.get("exp_id") or "").startswith("T01") else "T02"
    cands: list[Path] = []
    for base in raw_bases:
        b = Path(base)
        if b.name == run_id:
            cands.append(b)
        cands.append(b / run_id)
        cands.append(b / exp_prefix / run_id)
        for rel in rels:
            try:
                p = Path(str(rel)).parent
            except (TypeError, ValueError):
                continue
            cands.append(b / p)
            cands.append(b / exp_prefix / p)
            if b.parent != b:
                cands.append(b.parent / p)
    seen: set[str] = set()
    for cand in cands:
        key = str(cand)
        if key in seen:
            continue
        seen.add(key)
        try:
            if cand.is_dir() and (
                (cand / "pcap-A.pcap").is_file() or (cand / "pcap-B.pcap").is_file()
            ):
                return cand
        except OSError:
            continue
    return None


def _validate_pcap_round(
    run_dir: Path, prep: Mapping[str, Any]
) -> dict[str, Any]:
    """Pcap-based evidence for one round (A first inbound P1 / B echo+QUIC)."""
    out: dict[str, Any] = {"available": False, "run_dir": str(run_dir)}
    a_path = run_dir / "pcap-A.pcap"
    b_path = run_dir / "pcap-B.pcap"
    if not a_path.is_file() and not b_path.is_file():
        return out
    out["available"] = True
    a_raw = _load_json_quiet(run_dir / "A_result.raw.json")
    b_raw = _load_json_quiet(run_dir / "B_result.raw.json")
    a_sess = a_raw.get("session") if isinstance(a_raw.get("session"), dict) else {}
    b_sess = b_raw.get("session") if isinstance(b_raw.get("session"), dict) else {}
    a_raw_ts = (
        a_raw.get("timestamps") if isinstance(a_raw.get("timestamps"), dict) else {}
    )
    sid = str(a_sess.get("sid") or b_sess.get("sid") or "")

    a_ips: set[str] = {"127.0.0.1"}
    b_ips: set[str] = set()
    for c in a_sess.get("my_candidates") or []:
        if isinstance(c, Mapping) and c.get("ip"):
            a_ips.add(str(c["ip"]))
    for c in b_sess.get("my_candidates") or []:
        if isinstance(c, Mapping) and c.get("ip"):
            b_ips.add(str(c["ip"]))
    for c in a_sess.get("peer_candidates") or []:
        if isinstance(c, Mapping) and c.get("ip"):
            b_ips.add(str(c["ip"]))
    if a_sess.get("peer_addr"):
        b_ips.add(_addr_ip(a_sess.get("peer_addr")))
    if b_sess.get("peer_addr"):
        a_ips.add(_addr_ip(b_sess.get("peer_addr")))
    a_port: int | None = None
    for c in a_sess.get("my_candidates") or []:
        if isinstance(c, Mapping) and c.get("port") is not None:
            try:
                a_port = int(c["port"])
                break
            except (TypeError, ValueError):
                pass
    b_port: int | None = None
    for c in b_sess.get("my_candidates") or []:
        if isinstance(c, Mapping) and c.get("port") is not None:
            try:
                b_port = int(c["port"])
                break
            except (TypeError, ValueError):
                pass
    overlap = bool(a_ips & b_ips)
    has_raw_dirs = bool(
        (a_sess.get("my_candidates") or a_sess.get("peer_addr"))
        and (b_sess.get("my_candidates") or b_sess.get("peer_addr"))
    )

    def classify(pkt: Mapping[str, Any]) -> dict[str, Any] | None:
        info = _p1_info(pkt["payload"])
        if info is None:
            return None
        if sid and info.get("sid") != sid:
            return None
        return info

    ts = prep.get("timestamps") or {}
    watch = prep.get("watch") or {}

    def pick(name: str, raw_name: str) -> float | None:
        v = _num(ts.get(name))
        if v is None:
            v = _num(a_raw_ts.get(raw_name))
        return v

    cand = pick("a_peer_ready", "candidate_received")
    first_p1_event = pick("a_first_p1", "first_p1")
    quic_ready = pick("a_quic_ready", "quic_ready")
    quic_conn = pick("quic_connected", "handoff_client_connected")
    visible = pick("peer_candidate_visible_at", "peer_candidate_visible_at")
    b_sent = _num(ts.get("b_sent"))
    mta_b = _num(watch.get("mta_b_saved_at"))

    # ---- A-side pcap ----------------------------------------------------
    a_res: dict[str, Any] = {}
    if a_path.is_file():
        pkts, pinfo = _parse_pcap(a_path)
        a_res["parse"] = pinfo
        in_probes: list[float] = []
        in_replies: list[float] = []
        out_p1 = 0
        for pkt in pkts:
            info = classify(pkt)
            if info is None:
                continue
            if has_raw_dirs:
                if overlap:
                    inbound = (
                        pkt["dport"] == a_port
                        if a_port is not None
                        else (pkt["src"] in b_ips)
                    )
                else:
                    inbound = (pkt["src"] in b_ips) and (pkt["src"] not in a_ips)
            else:
                inbound = not bool(info.get("reply"))
            if inbound:
                (in_replies if info.get("reply") else in_probes).append(pkt["ts"])
            else:
                out_p1 += 1
        first_probe = min(in_probes) if in_probes else None
        a_res.update(
            {
                "inbound_probe_count": len(in_probes),
                "inbound_reply_count": len(in_replies),
                "outbound_p1_count": out_p1,
                "first_inbound_probe_ts": (
                    _round_or_none(first_probe) if first_probe is not None else None
                ),
                "first_inbound_reply_ts": (
                    _round_or_none(min(in_replies)) if in_replies else None
                ),
            }
        )
        if first_probe is not None:
            a_res.update(
                {
                    "first_probe_before_candidate_received": (
                        (first_probe <= cand + 1e-3) if cand is not None else None
                    ),
                    "first_probe_before_quic_ready": (
                        (first_probe <= quic_ready + 1e-3)
                        if quic_ready is not None
                        else None
                    ),
                    "first_probe_before_quic_connected": (
                        (first_probe <= quic_conn + 1e-3)
                        if quic_conn is not None
                        else None
                    ),
                    "first_probe_before_watcher_visible": (
                        (first_probe <= visible + 1e-3) if visible is not None else None
                    ),
                    "first_probe_before_mta_b_saved": (
                        (first_probe <= mta_b + 1e-3) if mta_b is not None else None
                    ),
                }
            )
    out["a"] = a_res

    # ---- B-side pcap ----------------------------------------------------
    b_res: dict[str, Any] = {}
    if b_path.is_file():
        pkts, pinfo = _parse_pcap(b_path)
        b_res["parse"] = pinfo
        in_probes = []
        in_replies = []
        out_p1 = 0
        first_quic_initial: float | None = None
        first_quic_any: float | None = None
        for pkt in pkts:
            info = classify(pkt)
            if info is not None:
                if has_raw_dirs:
                    if overlap:
                        inbound = (
                            pkt["dport"] == b_port
                            if b_port is not None
                            else (pkt["src"] in a_ips)
                        )
                    else:
                        inbound = (pkt["src"] in a_ips) and (pkt["src"] not in b_ips)
                else:
                    inbound = bool(info.get("reply"))
                if inbound:
                    (in_replies if info.get("reply") else in_probes).append(pkt["ts"])
                else:
                    out_p1 += 1
                continue
            payload = pkt["payload"]
            if not payload or _is_stun(payload):
                continue
            if has_raw_dirs:
                if overlap:
                    inbound = (
                        pkt["dport"] == b_port
                        if b_port is not None
                        else (pkt["src"] in a_ips)
                    )
                else:
                    inbound = (pkt["src"] in a_ips) and (pkt["src"] not in b_ips)
            else:
                inbound = True
            if inbound:
                if first_quic_any is None:
                    first_quic_any = pkt["ts"]
                if (payload[0] & 0xF0) == 0xC0 and first_quic_initial is None:
                    first_quic_initial = pkt["ts"]
        b_res.update(
            {
                "inbound_probe_count": len(in_probes),
                "inbound_reply_count": len(in_replies),
                "outbound_p1_count": out_p1,
                "first_inbound_probe_ts": (
                    _round_or_none(min(in_probes)) if in_probes else None
                ),
                "first_inbound_reply_ts": (
                    _round_or_none(min(in_replies)) if in_replies else None
                ),
                "first_quic_initial_from_a_ts": (
                    _round_or_none(first_quic_initial)
                    if first_quic_initial is not None
                    else None
                ),
                "first_quic_from_a_ts": (
                    _round_or_none(first_quic_any)
                    if first_quic_any is not None
                    else None
                ),
                "a_echo_reply_seen_at_b": bool(in_replies),
                "quic_initial_seen_at_b": first_quic_initial is not None,
            }
        )
    out["b"] = b_res
    return out


# ---------------------------------------------------------------------------
# evidence semantics (M1a early / M1b hit+fallback / S0 n/a)
# ---------------------------------------------------------------------------
def _not_applicable_evidence() -> dict[str, Any]:
    return {
        "kind": "not_applicable",
        "pcap_available": False,
        "both": None,
        "jsonl_proxy": None,
        "pcap_first_inbound_p1_ts": None,
        "pcap_first_probe_before_watcher_visible": None,
        "pcap_first_probe_before_candidate_received": None,
        "pcap_first_probe_before_mta_b_saved": None,
        "pcap_b_echo_seen": None,
        "pcap_b_quic_initial_seen": None,
        "event_p1_before_b_mail": None,
        "event_early_evidence": None,
        "pcap_before_selected": None,
        "event_evidence": None,
        "hit_via": None,
        "evidence_kind": "n/a (S0 serial: early-path evidence not applicable)",
        "source": "not_applicable",
    }


def _jsonl_evidence(prep: Mapping[str, Any]) -> dict[str, Any]:
    """JSONL-only evidence proxy; never claims pcap-confirmed ``both``."""
    arm = prep["arm"]
    w = prep.get("watch") or {}
    eb = int(prep.get("emails_b") or 0)
    early_ev = bool(prep.get("early_evidence"))
    out: dict[str, Any] = {
        "kind": "n/a",
        "pcap_available": False,
        "both": None,
        "jsonl_proxy": None,
        "pcap_first_inbound_p1_ts": None,
        "pcap_first_probe_before_watcher_visible": None,
        "pcap_first_probe_before_candidate_received": None,
        "pcap_first_probe_before_mta_b_saved": None,
        "pcap_b_echo_seen": None,
        "pcap_b_quic_initial_seen": None,
        "event_p1_before_b_mail": (
            bool(w["p1_before_b_mail"]) if isinstance(w.get("p1_before_b_mail"), bool) else None
        ),
        "event_early_evidence": early_ev,
        "pcap_before_selected": None,
        "event_evidence": None,
        "hit_via": str((prep.get("m1b") or {}).get("hit_via") or "") or None,
        "evidence_kind": "jsonl_proxy_only (raw pcap not parsed)",
        "source": "jsonl_proxy",
    }
    if arm == ARM_M1A:
        if prep.get("early_used") and not prep.get("fallback"):
            out["kind"] = "early"
            out["jsonl_proxy"] = bool(early_ev and w.get("p1_before_b_mail") is True)
            out["evidence_kind"] = (
                "early (JSONL proxy): early_evidence + watcher p1_before_b_mail; "
                "pcap first P1 before visible not parsed"
            )
        elif prep.get("fallback"):
            out["kind"] = "fallback"
            out["jsonl_proxy"] = bool(w.get("p1_before_b_mail") is True)
            out["evidence_kind"] = (
                "fallback (JSONL proxy): watcher p1_before_b_mail; pcap not parsed"
            )
        else:
            out["jsonl_proxy"] = False
    elif arm == ARM_M1B:
        hit = bool(prep.get("m1b_hit"))
        fb = bool(prep.get("m1b_fallback"))
        if hit:
            out["kind"] = "hit"
            matched = w.get("matched")
            out["jsonl_proxy"] = bool(eb == 0 and matched is False)
            out["evidence_kind"] = (
                "hit (JSONL proxy): B candidate absent + watcher unmatched; "
                "pcap P1/echo/QUIC-Initial not parsed"
            )
        elif fb:
            out["kind"] = "fallback"
            out["jsonl_proxy"] = bool(eb == 1 and w.get("p1_before_b_mail") is True)
            out["evidence_kind"] = (
                "fallback (JSONL proxy): B candidate sent + watcher p1_before_b_mail; "
                "pcap not parsed"
            )
        else:
            out["jsonl_proxy"] = False
    else:
        return _not_applicable_evidence()
    return out


def _pcap_evidence(prep: Mapping[str, Any], pcap: Mapping[str, Any]) -> dict[str, Any]:
    """Per-round evidence from pcap + row events (analyze.py semantics)."""
    arm = prep["arm"]
    topo = str(prep.get("topology") or "")
    w = prep.get("watch") or {}
    ts = prep.get("timestamps") or {}
    aa = (pcap or {}).get("a") or {}
    bb = (pcap or {}).get("b") or {}
    eb = int(prep.get("emails_b") or 0)
    early_ev = bool(prep.get("early_evidence"))
    pcap_ts = aa.get("first_inbound_probe_ts")
    b_echo = bb.get("a_echo_reply_seen_at_b")
    b_quic = bb.get("quic_initial_seen_at_b")
    pcap_before_watch = aa.get("first_probe_before_watcher_visible")
    pcap_before_cand = aa.get("first_probe_before_candidate_received")
    pcap_before_mta = aa.get("first_probe_before_mta_b_saved")
    out: dict[str, Any] = {
        "kind": "n/a",
        "pcap_available": True,
        "both": False,
        "jsonl_proxy": _jsonl_evidence(prep).get("jsonl_proxy"),
        "pcap_first_inbound_p1_ts": pcap_ts,
        "pcap_first_probe_before_watcher_visible": pcap_before_watch,
        "pcap_first_probe_before_candidate_received": pcap_before_cand,
        "pcap_first_probe_before_mta_b_saved": pcap_before_mta,
        "pcap_b_echo_seen": b_echo,
        "pcap_b_quic_initial_seen": b_quic,
        "event_p1_before_b_mail": (
            bool(w["p1_before_b_mail"]) if isinstance(w.get("p1_before_b_mail"), bool) else None
        ),
        "event_early_evidence": early_ev,
        "pcap_before_selected": None,
        "event_evidence": None,
        "hit_via": str((prep.get("m1b") or {}).get("hit_via") or "") or None,
        "evidence_kind": "n/a",
        "source": "pcap+row_events",
    }
    if arm == ARM_M1A:
        fallback_ev = bool(prep.get("fallback") and ts.get("a_peer_ready") is not None)
        if topo == "LAN":
            pcap_before = pcap_before_mta
            if pcap_before is None:
                pcap_before = pcap_before_watch
            ev_event = (
                bool(w.get("p1_before_mta_b_saved"))
                or bool(w.get("p1_before_b_mail"))
                or fallback_ev
            )
        else:
            pcap_before = pcap_before_watch
            if pcap_before is None:
                pcap_before = pcap_before_cand
            ev_event = (
                bool(w.get("p1_before_mta_b_saved"))
                or bool(w.get("p1_before_b_mail"))
                or fallback_ev
            )
        both = bool(pcap_before is True and ev_event)
        out["pcap_before_selected"] = pcap_before
        out["event_evidence"] = ev_event
        if prep.get("early_used") and not prep.get("fallback"):
            out["kind"] = "early"
            out["both"] = both
            out["evidence_kind"] = (
                "early: pcap first inbound P1 before B mail visible + watcher/fallback event"
            )
        elif prep.get("fallback"):
            out["kind"] = "fallback"
            out["both"] = both
            out["evidence_kind"] = (
                "fallback: pcap first inbound P1 vs watcher/fallback candidate event"
            )
        else:
            out["kind"] = "n/a"
            out["both"] = False
            out["evidence_kind"] = "n/a (not ok / not early)"
        return out

    if arm == ARM_M1B:
        hit = bool(prep.get("m1b_hit"))
        fb = bool(prep.get("m1b_fallback"))
        hit_via = str((prep.get("m1b") or {}).get("hit_via") or "")
        matched = bool(w.get("matched"))
        if topo == "LAN":
            mta_b = _num(w.get("mta_b_saved_at"))
            if hit:
                out["kind"] = "hit"
                if hit_via == "quic_initial":
                    out["both"] = bool(
                        mta_b is None
                        and eb == 0
                        and pcap_ts is not None
                        and b_quic is True
                    )
                else:
                    out["both"] = bool(
                        mta_b is None
                        and eb == 0
                        and pcap_ts is not None
                        and b_echo is True
                    )
            elif fb:
                out["kind"] = "fallback"
                out["pcap_before_selected"] = pcap_before_mta
                out["event_evidence"] = bool(w.get("p1_before_mta_b_saved"))
                out["both"] = bool(
                    pcap_before_mta is True
                    and bool(w.get("p1_before_mta_b_saved"))
                    and eb == 1
                )
            else:
                out["both"] = False
        else:  # LAN_real_mail (and cloud_to_home-style) semantics
            if hit:
                out["kind"] = "hit"
                if hit_via == "quic_initial":
                    out["both"] = bool(
                        eb == 0
                        and not matched
                        and pcap_ts is not None
                        and b_quic is True
                    )
                    out["evidence_kind"] = (
                        "hit: B skipped candidate mail (hit_via=quic_initial; A QUIC Initial "
                        "seen at B, B echo not required; watcher unmatched expected)"
                    )
                else:
                    out["both"] = bool(
                        eb == 0
                        and not matched
                        and pcap_ts is not None
                        and b_echo is True
                        and b_quic is True
                    )
                    out["evidence_kind"] = (
                        "hit: B skipped candidate mail (watcher unmatched expected; "
                        "P1 + echo + QUIC Initial in pcap)"
                    )
            elif fb:
                out["kind"] = "fallback"
                out["pcap_before_selected"] = pcap_before_watch
                out["event_evidence"] = bool(w.get("p1_before_b_mail"))
                out["both"] = bool(
                    pcap_before_watch is True
                    and bool(w.get("p1_before_b_mail"))
                    and eb == 1
                )
                out["evidence_kind"] = (
                    "fallback: pcap first P1 < watcher visible + B candidate sent"
                )
            else:
                out["both"] = False
                out["evidence_kind"] = "n/a (not hit/fallback)"
            return out
        # LAN branch evidence_kind
        if out["kind"] == "hit":
            out["evidence_kind"] = (
                "hit: B skipped candidate mail (no B mail in MTA, no candidate_sent)"
            )
        elif out["kind"] == "fallback":
            out["evidence_kind"] = (
                "fallback: B sent candidate; pcap first P1 < MTA B saved_at"
            )
        return out

    return _not_applicable_evidence()


# ---------------------------------------------------------------------------
# JSONL loading / row preparation
# ---------------------------------------------------------------------------
def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_bytes(path: Path, label: str) -> bytes:
    if not path.exists():
        raise AnalysisError(f"{label} not found: {path}")
    if not path.is_file():
        raise AnalysisError(f"{label} is not a regular file: {path}")
    try:
        return path.read_bytes()
    except OSError as exc:
        raise AnalysisError(f"cannot read {label} {path}: {exc}") from exc


def _load_jsonl(
    path: Path, *, label: str
) -> tuple[list[dict[str, Any]], str]:
    raw = _read_bytes(path, label)
    sha = _sha256_bytes(raw)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AnalysisError(f"{label} is not valid UTF-8: {path}: {exc}") from exc
    rows: list[dict[str, Any]] = []
    for i, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except ValueError as exc:
            raise AnalysisError(
                f"{label}: invalid JSON at {path}:{i}: {exc}"
            ) from exc
        if not isinstance(obj, dict):
            raise AnalysisError(
                f"{label}: JSONL line {i} is not a JSON object: {path}"
            )
        rows.append(obj)
    if not rows:
        raise AnalysisError(f"{label} contains no rows (empty JSONL): {path}")
    return rows, sha


def _load_json_ref(path: Path, *, label: str) -> tuple[dict[str, Any], str]:
    raw = _read_bytes(path, label)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise AnalysisError(f"{label} is not valid JSON: {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise AnalysisError(f"{label} must be a JSON object: {path}")
    return data, _sha256_bytes(raw)


_ARM_ALIASES: dict[str, str] = {
    ARM_M1A: ARM_M1A,
    "m1a": ARM_M1A,
    "m1a_early": ARM_M1A,
    "early": ARM_M1A,
    "m1a_early_probe": ARM_M1A,
    ARM_M1B: ARM_M1B,
    "m1b": ARM_M1B,
    "m1b_one_delivery": ARM_M1B,
    "one_delivery": ARM_M1B,
    ARM_S0: ARM_S0,
    "s0": ARM_S0,
    "serial": ARM_S0,
    "s0_serial": ARM_S0,
}


def _arm_key(rec: Mapping[str, Any], derived: Mapping[str, Any]) -> str | None:
    raw_arm = rec.get("arm")
    if isinstance(raw_arm, str) and raw_arm.strip():
        s = raw_arm.strip()
        if s in _ARM_ALIASES:
            return _ARM_ALIASES[s]
        low = s.lower()
        if low in _ARM_ALIASES:
            return _ARM_ALIASES[low]
        if "m1a" in low:
            return ARM_M1A
        if "m1b" in low:
            return ARM_M1B
        if low.startswith("s0") or "serial" in low:
            return ARM_S0
        return None
    kind = derived.get("arm_kind")
    if kind == "early":
        return ARM_M1A
    if kind == "m1b":
        return ARM_M1B
    if kind == "serial":
        return ARM_S0
    if isinstance(derived.get("m1b"), dict) and derived.get("m1b"):
        return ARM_M1B
    if derived.get("early_used") or derived.get("early_evidence"):
        return ARM_M1A
    return None


def _sum_p1_component(p1: Mapping[str, Any], key: str) -> int | None:
    total = 0
    found = False
    for side in ("a", "b"):
        side_data = p1.get(side)
        if not isinstance(side_data, Mapping):
            continue
        for scope in ("session", "handoff"):
            scope_data = side_data.get(scope)
            if not isinstance(scope_data, Mapping):
                continue
            v = _int(scope_data.get(key))
            if v is not None:
                total += v
                found = True
    return total if found else None


def _prepare_row(
    rec: Mapping[str, Any], *, source_key: str, line_no: int, label: str
) -> dict[str, Any]:
    if not isinstance(rec, Mapping):
        raise AnalysisError(f"{label} line {line_no}: row is not a JSON object")
    run_id = rec.get("run_id")
    if not isinstance(run_id, str) or not run_id.strip():
        raise AnalysisError(f"{label} line {line_no}: missing/empty run_id")
    rnd_raw = rec.get("round")
    rnd_num = _num(rnd_raw)
    if rnd_num is None or int(rnd_num) != rnd_num:
        raise AnalysisError(f"{label} line {line_no}: missing/invalid round {rnd_raw!r}")
    rnd = int(rnd_num)
    d = rec.get("derived") if isinstance(rec.get("derived"), dict) else {}
    arm = _arm_key(rec, d)
    if arm is None:
        raise AnalysisError(
            f"{label} line {line_no}: cannot determine arm from arm={rec.get('arm')!r} "
            f"or derived.arm_kind={d.get('arm_kind')!r}"
        )
    ts = rec.get("timestamps") if isinstance(rec.get("timestamps"), dict) else {}
    counters = rec.get("counters") if isinstance(rec.get("counters"), dict) else {}
    watch = d.get("watch") if isinstance(d.get("watch"), dict) else {}
    early = d.get("early") if isinstance(d.get("early"), dict) else {}
    m1b = d.get("m1b") if isinstance(d.get("m1b"), dict) else {}
    errors = d.get("errors") if isinstance(d.get("errors"), dict) else {}

    # ---- e2e / hop metrics (derived first; timestamp fallbacks) ----------
    e2e = _num(d.get("e2e_quic_s"))
    if e2e is None:
        qc = _num(ts.get("quic_connected"))
        ab = _num(ts.get("a_bound"))
        if qc is not None and ab is not None:
            e2e = qc - ab
    hop1 = _num(d.get("hop1_s"))
    if hop1 is None:
        b_recv = _num(ts.get("b_peer_ready"))
        a_sent = _num(ts.get("a_sent"))
        if b_recv is not None and a_sent is not None:
            hop1 = b_recv - a_sent
    hop2 = _num(d.get("hop2_s"))
    if hop2 is None:
        a_recv = _num(ts.get("a_peer_ready"))
        b_sent = _num(ts.get("b_sent"))
        if a_recv is not None and b_sent is not None:
            hop2 = a_recv - b_sent

    # ---- ok / errors ----------------------------------------------------
    ok_raw = rec.get("ok")
    if isinstance(ok_raw, bool):
        ok = ok_raw
    else:
        err_codes = []
        for side in ("a", "b"):
            side_err = errors.get(side)
            if isinstance(side_err, Mapping) and side_err.get("code"):
                err_codes.append(str(side_err["code"]))
        ok = bool(e2e is not None and not err_codes)
    error_code = rec.get("error_code")
    failure_stage = rec.get("failure_stage")
    if not error_code:
        for side in ("a", "b"):
            side_err = errors.get(side)
            if isinstance(side_err, Mapping) and side_err.get("code"):
                error_code = side_err["code"]
                if not failure_stage:
                    failure_stage = side_err.get("stage")
                break
    if not ok and not error_code:
        error_code = "E_UNKNOWN"
    if not ok and not failure_stage:
        failure_stage = "unknown"

    # ---- emails ---------------------------------------------------------
    d_em = d.get("emails") if isinstance(d.get("emails"), dict) else {}
    a_em = _int(d_em.get("a"))
    b_em = _int(d_em.get("b"))
    t_em = _int(d_em.get("total"))
    if a_em is None:
        a_em = _int(counters.get("emails_sent_a"))
    if b_em is None:
        b_em = _int(counters.get("emails_sent_b"))
    if t_em is None:
        t_em = _int(counters.get("emails_sent"))
    if a_em is None and b_em is None and t_em is None:
        a_em, b_em, t_em = 0, 0, 0
    else:
        if a_em is None:
            a_em = max((t_em or 0) - (b_em or 0), 0)
        if b_em is None:
            b_em = max((t_em or 0) - (a_em or 0), 0)
        if t_em is None:
            t_em = (a_em or 0) + (b_em or 0)

    # ---- P1 -------------------------------------------------------------
    p1_sent = _int(counters.get("p1_sent"))
    p1_recv = _int(counters.get("p1_received"))
    p1_echo = _int(counters.get("p1_echoed"))
    p1_wire = _int(counters.get("p1_wire_est"))
    p1 = d.get("p1") if isinstance(d.get("p1"), dict) else {}
    if p1_sent is None:
        p1_sent = _sum_p1_component(p1, "sent")
    if p1_recv is None:
        p1_recv = _sum_p1_component(p1, "received")
    if p1_echo is None:
        p1_echo = _sum_p1_component(p1, "echoed")
    if p1_wire is None and p1_sent is not None and p1_echo is not None:
        p1_wire = p1_sent + p1_echo
    if p1_wire is None:
        p1_wire = 0
    p1_sent = 0 if p1_sent is None else p1_sent
    p1_recv = 0 if p1_recv is None else p1_recv
    p1_echo = 0 if p1_echo is None else p1_echo

    # ---- early path / fallback / M1b ------------------------------------
    early_used_raw = d.get("early_used")
    if isinstance(early_used_raw, bool):
        early_used = early_used_raw
    elif isinstance(early.get("used"), bool):
        early_used = bool(early["used"])
    else:
        early_used = bool(
            arm in (ARM_M1A, ARM_M1B)
            and ts.get("a_peer_ready") is None
            and _num(ts.get("a_first_p1")) is not None
            and _num(ts.get("a_quic_ready")) is not None
        )
    early_ev_raw = d.get("early_evidence")
    if isinstance(early_ev_raw, bool):
        early_evidence = early_ev_raw
    else:
        early_evidence = bool(
            arm in (ARM_M1A, ARM_M1B)
            and early_used
            and _num(ts.get("a_first_p1")) is not None
            and ts.get("a_peer_ready") is None
            and _num(ts.get("a_quic_ready")) is not None
        )
    fallback_raw = rec.get("fallback")
    if isinstance(fallback_raw, bool):
        fallback = fallback_raw
    elif isinstance(d.get("fallback"), bool):
        fallback = bool(d["fallback"])
    elif isinstance(m1b.get("fallback"), bool):
        fallback = bool(m1b["fallback"])
    else:
        fallback = False
    m1b_hit: bool | None = None
    m1b_fallback: bool | None = None
    if arm == ARM_M1B:
        if isinstance(m1b.get("hit"), bool):
            m1b_hit = bool(m1b["hit"])
        else:
            m1b_hit = bool(ok and not fallback and b_em == 0 and a_em == 1)
        if isinstance(m1b.get("fallback"), bool):
            m1b_fallback = bool(m1b["fallback"])
        else:
            m1b_fallback = bool(fallback)
    m1b_class = str(m1b.get("classification") or "") if arm == ARM_M1B else ""

    raw_secret = d.get("raw_secret_files")
    raw_secret_files = (
        [str(x) for x in raw_secret] if isinstance(raw_secret, list) else []
    )

    return {
        "run_id": run_id,
        "round": rnd,
        "arm": arm,
        "ok": ok,
        "error_code": str(error_code) if error_code else None,
        "failure_stage": str(failure_stage) if failure_stage else None,
        "e2e": e2e,
        "hop1": hop1,
        "hop2": hop2,
        "emails_total": int(t_em or 0),
        "emails_a": int(a_em or 0),
        "emails_b": int(b_em or 0),
        "p1_sent": int(p1_sent),
        "p1_recv": int(p1_recv),
        "p1_echo": int(p1_echo),
        "p1_wire": int(p1_wire),
        "early_used": bool(early_used),
        "early_evidence": bool(early_evidence),
        "fallback": bool(fallback),
        "m1b_hit": m1b_hit,
        "m1b_fallback": m1b_fallback,
        "m1b_class": m1b_class,
        "watch": watch,
        "m1b": m1b,
        "timestamps": ts,
        "raw_secret_files": raw_secret_files,
        "exp_id": str(rec.get("exp_id") or ""),
        "topology": str(rec.get("topology") or ""),
        "ts_utc": str(rec.get("ts_utc") or "") or None,
        "code_commit": str(rec.get("code_commit") or "") or None,
        "clock_offset_ms": _num(rec.get("clock_offset_ms")),
        "source_key": source_key,
        "line_no": line_no,
        "_evidence": None,
    }


def _load_and_prepare(
    path: Path, *, label: str, source_key: str
) -> tuple[list[dict[str, Any]], str, int]:
    raw_rows, sha = _load_jsonl(path, label=label)
    prepared: list[dict[str, Any]] = []
    derived_missing = 0
    for i, rec in enumerate(raw_rows, 1):
        if not isinstance(rec.get("derived"), dict):
            derived_missing += 1
        prepared.append(
            _prepare_row(rec, source_key=source_key, line_no=i, label=label)
        )
    return prepared, sha, derived_missing


def _split_by_arm(
    rows: Sequence[dict[str, Any]],
    expected_arms: Sequence[str],
    *,
    label: str,
    strict_single_arm: bool = False,
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, int]]:
    selected: dict[str, list[dict[str, Any]]] = {a: [] for a in expected_arms}
    ignored: dict[str, int] = {}
    for row in rows:
        arm = row["arm"]
        if arm in selected:
            selected[arm].append(row)
        else:
            if strict_single_arm:
                raise AnalysisError(
                    f"{label}: unexpected arm {arm!r} (expected only {list(expected_arms)})"
                )
            ignored[arm] = ignored.get(arm, 0) + 1
    for arm in expected_arms:
        if not selected[arm]:
            raise AnalysisError(
                f"{label}: required arm {arm!r} has 0 rows (found arms: "
                f"{sorted({r['arm'] for r in rows})})"
            )
    return selected, ignored


def _check_duplicates(
    rows: Sequence[dict[str, Any]],
    *,
    label: str,
    strict_round: bool,
    warnings: list[str],
) -> None:
    seen_run: dict[str, int] = {}
    seen_round_arm: dict[tuple[str, int], int] = {}
    for row in rows:
        rid = row["run_id"]
        if rid in seen_run:
            raise AnalysisError(
                f"{label}: duplicate run_id {rid!r} (lines {seen_run[rid]} and {row['line_no']})"
            )
        seen_run[rid] = row["line_no"]
        key = (row["arm"], row["round"])
        if key in seen_round_arm:
            msg = (
                f"{label}: duplicate round {row['round']} for arm {row['arm']!r} "
                f"(lines {seen_round_arm[key]} and {row['line_no']})"
            )
            if strict_round:
                raise AnalysisError(msg)
            warnings.append(msg)
        else:
            seen_round_arm[key] = row["line_no"]


# ---------------------------------------------------------------------------
# evidence resolution
# ---------------------------------------------------------------------------
def _resolve_evidence(
    prepared_by_arm: Mapping[str, Sequence[dict[str, Any]]],
    *,
    raw_bases: Sequence[Path],
    raw_resolution: str,
    pcap_enabled: bool,
    warnings: list[str],
) -> dict[str, Any]:
    by_arm: dict[str, dict[str, int]] = {}
    found = 0
    available = 0
    applicable = 0
    errors: list[str] = []
    for arm_key, rows in prepared_by_arm.items():
        applicable_arm = arm_key in ("new_m1a_addon", "t02_same_day_m1b", "t01_old_m1a", "t02_old_m1b")
        stats = {"applicable_rows": 0, "pcap_found": 0, "pcap_available": 0}
        for prep in rows:
            if not applicable_arm:
                prep["_evidence"] = _not_applicable_evidence()
                continue
            stats["applicable_rows"] += 1
            applicable += 1
            if not pcap_enabled:
                prep["_evidence"] = _jsonl_evidence(prep)
                continue
            run_dir = _find_run_dir(prep, raw_bases)
            ev: dict[str, Any] | None = None
            if run_dir is not None:
                stats["pcap_found"] += 1
                found += 1
                try:
                    pcap = _validate_pcap_round(run_dir, prep)
                except Exception as exc:  # noqa: BLE001 - evidence is optional
                    pcap = {"available": False, "error": f"{type(exc).__name__}: {exc}"}
                    errors.append(f"{prep['run_id']}: {type(exc).__name__}: {exc}")
                    warnings.append(
                        f"pcap evidence failed for {prep['run_id']}: {type(exc).__name__}: {exc}"
                    )
                if pcap.get("available"):
                    stats["pcap_available"] += 1
                    available += 1
                    ev = _pcap_evidence(prep, pcap)
                else:
                    ev = _jsonl_evidence(prep)
                    ev["evidence_kind"] = (
                        f"{ev.get('evidence_kind')}; raw dir found but pcap unavailable"
                    )
            else:
                ev = _jsonl_evidence(prep)
            prep["_evidence"] = ev
        by_arm[arm_key] = stats
    existing = [str(b) for b in raw_bases if Path(b).exists()]
    if not pcap_enabled:
        overall_source = "disabled (jsonl_proxy only)"
        warnings.append(
            "--no-pcap-evidence set: evidence.both is null; add-on evidence gate is INSUFFICIENT "
            "(JSONL proxy reported separately)"
        )
    elif applicable > 0 and available == 0:
        overall_source = "row_fields_only (jsonl_proxy)"
        warnings.append(
            "no raw pcap available for any applicable round; evidence.both is null and the add-on "
            "evidence gate is INSUFFICIENT (JSONL proxy reported separately). Provide --raw-dir or run "
            "where <raw-archive>/{T02,T01} exists."
        )
    elif applicable > 0 and available < applicable:
        overall_source = "mixed"
        warnings.append(
            f"raw pcap available for {available}/{applicable} applicable rounds; "
            "missing rounds use JSONL proxy (evidence.both=null)"
        )
    elif applicable > 0:
        overall_source = "pcap+row_events"
    else:
        overall_source = "not_applicable"
    return {
        "pcap_enabled": bool(pcap_enabled),
        "raw_dirs": [str(b) for b in raw_bases],
        "raw_resolution": raw_resolution,
        "raw_dirs_existing": existing,
        "applicable_rows": applicable,
        "pcap_rounds_found": found,
        "pcap_rounds_available": available,
        "pcap_rounds_missing": applicable - available,
        "pcap_errors": errors[:10],
        "evidence_source_overall": overall_source,
        "by_arm": by_arm,
        "note": (
            "evidence.both uses analyze.py semantics: M1a/early = pcap first inbound P1 before "
            "watcher-visible mail AND watcher/fallback event; M1b hit = B candidate absent + watcher "
            "unmatched + pcap P1 + B echo + B QUIC Initial (hit_via=quic_initial: QUIC Initial only); "
            "M1b fallback = pcap first P1 before watcher visible + B candidate mail. If pcap is "
            "unavailable, both=null and jsonl_proxy is reported; the add-on evidence gate then fails "
            "as INSUFFICIENT rather than PASS."
        ),
    }


# ---------------------------------------------------------------------------
# arm summaries
# ---------------------------------------------------------------------------
def _rows_sorted(rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(rows, key=lambda r: (r["round"], r["run_id"]))


def _evidence_summary(
    rows: Sequence[dict[str, Any]], *, pcap_enabled: bool
) -> dict[str, Any]:
    rows_s = _rows_sorted(rows)
    arm = rows_s[0]["arm"] if rows_s else None
    applicable = arm in (ARM_M1A, ARM_M1B)
    n_rows = len(rows_s)
    ok_rows = [r for r in rows_s if r["ok"]]
    pcap_available_n = sum(
        1 for r in rows_s if (r["_evidence"] or {}).get("pcap_available") is True
    )
    both_n = sum(1 for r in rows_s if (r["_evidence"] or {}).get("both") is True)
    both_ok_n = sum(
        1 for r in ok_rows if (r["_evidence"] or {}).get("both") is True
    )
    proxy_n = sum(
        1 for r in rows_s if (r["_evidence"] or {}).get("jsonl_proxy") is True
    )
    missing_rounds = [
        r["round"]
        for r in rows_s
        if not ((r["_evidence"] or {}).get("both") is True)
    ]
    pcap_missing_rounds = [
        r["round"]
        for r in rows_s
        if (r["_evidence"] or {}).get("pcap_available") is not True
    ]
    if not applicable:
        source = "not_applicable"
    elif not pcap_enabled:
        source = "disabled (jsonl_proxy only)"
    elif pcap_available_n == n_rows and n_rows > 0:
        source = "pcap+row_events"
    elif pcap_available_n > 0:
        source = "mixed"
    else:
        source = "row_fields_only (jsonl_proxy)"
    per_round = []
    for r in rows_s:
        ev = r["_evidence"] or {}
        per_round.append(
            {
                "round": r["round"],
                "run_id": r["run_id"],
                "ok": r["ok"],
                "kind": ev.get("kind"),
                "pcap_available": ev.get("pcap_available"),
                "both": ev.get("both"),
                "jsonl_proxy": ev.get("jsonl_proxy"),
                "pcap_first_inbound_p1_ts": ev.get("pcap_first_inbound_p1_ts"),
                "pcap_b_echo_seen": ev.get("pcap_b_echo_seen"),
                "pcap_b_quic_initial_seen": ev.get("pcap_b_quic_initial_seen"),
                "pcap_first_probe_before_watcher_visible": ev.get(
                    "pcap_first_probe_before_watcher_visible"
                ),
                "pcap_first_probe_before_candidate_received": ev.get(
                    "pcap_first_probe_before_candidate_received"
                ),
                "event_p1_before_b_mail": ev.get("event_p1_before_b_mail"),
                "event_early_evidence": ev.get("event_early_evidence"),
                "evidence_kind": ev.get("evidence_kind"),
            }
        )
    return {
        "applicable": applicable,
        "pcap_enabled": bool(pcap_enabled),
        "source": source,
        "n_rows": n_rows,
        "n_ok": len(ok_rows),
        "n_pcap_available": pcap_available_n,
        "n_both": both_n,
        "n_both_ok": both_ok_n,
        "both_rate_total": (
            round(both_n / n_rows, 4) if applicable and n_rows and pcap_enabled else None
        ),
        "both_rate_ok": (
            round(both_ok_n / len(ok_rows), 4)
            if applicable and ok_rows and pcap_enabled
            else None
        ),
        "n_jsonl_proxy_true": proxy_n,
        "proxy_rate_total": round(proxy_n / n_rows, 4) if applicable and n_rows else None,
        "missing_rounds": missing_rounds,
        "pcap_missing_rounds": pcap_missing_rounds,
        "per_round": per_round,
        "note": (
            "both = pcap + event evidence (analyze.py semantics); if pcap is unavailable both is "
            "null and jsonl_proxy is reported separately. S0 serial has no early-path evidence claim."
        ),
    }


def _p1_block(values: Sequence[int], rounds: Sequence[int]) -> dict[str, Any]:
    vals = [int(v) for v in values]
    if not vals:
        return {
            "n": 0,
            "min": None,
            "max": None,
            "mean": None,
            "rounds_over_20": 0,
            "violations_ge_20": [],
        }
    return {
        "n": len(vals),
        "min": min(vals),
        "max": max(vals),
        "mean": round(mean([float(v) for v in vals]), 3),
        "rounds_over_20": sum(1 for v in vals if v > 20),
        "violations_ge_20": sorted(
            int(rd) for rd, v in zip(rounds, vals) if v >= 20
        ),
    }


def _arm_summary(
    rows: Sequence[dict[str, Any]],
    *,
    arm_key: str,
    arm_name: str,
    source_key: str,
    label: str,
    expected_n: int,
    B: int,
    seed: int,
    pcap_enabled: bool,
) -> tuple[dict[str, Any], list[float]]:
    rows_s = _rows_sorted(rows)
    n_total = len(rows_s)
    ok_rows = [r for r in rows_s if r["ok"]]
    failed_rows = [r for r in rows_s if not r["ok"]]
    n_ok = len(ok_rows)
    n_failed = n_total - n_ok
    e2e_vals = [r["e2e"] for r in ok_rows if r["e2e"] is not None]
    hop1_vals = [r["hop1"] for r in ok_rows if r["hop1"] is not None]
    hop2_vals = [r["hop2"] for r in ok_rows if r["hop2"] is not None]

    wlo, whi = wilson(n_ok, n_total)
    error_counts: dict[str, int] = {}
    stage_counts: dict[str, int] = {}
    failed_rounds = []
    for r in failed_rows:
        code = str(r["error_code"] or "E_UNKNOWN")
        stage = str(r["failure_stage"] or "unknown")
        error_counts[code] = error_counts.get(code, 0) + 1
        stage_counts[stage] = stage_counts.get(stage, 0) + 1
        failed_rounds.append(
            {
                "round": r["round"],
                "run_id": r["run_id"],
                "error_code": code,
                "failure_stage": stage,
                "emails_total": r["emails_total"],
                "early_used": r["early_used"],
                "fallback": r["fallback"],
            }
        )

    emails_vals = [r["emails_total"] for r in rows_s]
    per_round_emails: dict[str, int] = {}
    for v in sorted(set(emails_vals)):
        per_round_emails[str(v)] = emails_vals.count(v)
    emails2_n = sum(1 for v in emails_vals if v == 2)
    emails1_n = sum(1 for v in emails_vals if v == 1)

    early_ok = [r for r in ok_rows if r["early_used"] and not r["fallback"]]
    fallback_ok = [r for r in ok_rows if r["fallback"]]
    fallback_all = [r for r in rows_s if r["fallback"]]
    early_all = [r for r in rows_s if r["early_used"]]
    early_evidence_ok = [r for r in ok_rows if r["early_evidence"]]

    p1_all_vals = [r["p1_wire"] for r in rows_s]
    p1_all_rounds = [r["round"] for r in rows_s]
    p1_early_vals = [r["p1_wire"] for r in early_ok]
    p1_early_rounds = [r["round"] for r in early_ok]
    p1_fb_vals = [r["p1_wire"] for r in fallback_ok]
    p1_fb_rounds = [r["round"] for r in fallback_ok]

    ev_summary = _evidence_summary(rows_s, pcap_enabled=pcap_enabled)

    ts_list = sorted({r["ts_utc"] for r in rows_s if r["ts_utc"]})
    code_commits = sorted({r["code_commit"] for r in rows_s if r["code_commit"]})
    exp_ids = sorted({r["exp_id"] for r in rows_s if r["exp_id"]})
    topos = sorted({r["topology"] for r in rows_s if r["topology"]})

    per_round = []
    for r in rows_s:
        ev = r["_evidence"] or {}
        per_round.append(
            {
                "round": r["round"],
                "run_id": r["run_id"],
                "ok": r["ok"],
                "error_code": r["error_code"],
                "failure_stage": r["failure_stage"],
                "e2e_quic_s": _round_or_none(r["e2e"]),
                "hop1_s": _round_or_none(r["hop1"]),
                "hop2_s": _round_or_none(r["hop2"]),
                "emails": {
                    "total": r["emails_total"],
                    "a": r["emails_a"],
                    "b": r["emails_b"],
                },
                "early_used": r["early_used"],
                "early_evidence": r["early_evidence"],
                "fallback": r["fallback"],
                "p1_wire_est": r["p1_wire"],
                "clock_offset_ms": _round_or_none(r["clock_offset_ms"], 3),
                "evidence": {
                    "kind": ev.get("kind"),
                    "pcap_available": ev.get("pcap_available"),
                    "both": ev.get("both"),
                    "jsonl_proxy": ev.get("jsonl_proxy"),
                },
            }
        )

    summary: dict[str, Any] = {
        "key": arm_key,
        "label": label,
        "arm": arm_name,
        "source": source_key,
        "expected_n": expected_n,
        "complete": bool(n_total == expected_n),
        "code_commits": code_commits,
        "exp_ids": exp_ids,
        "topologies": topos,
        "first_ts_utc": ts_list[0] if ts_list else None,
        "last_ts_utc": ts_list[-1] if ts_list else None,
        "n_total": n_total,
        "n_ok": n_ok,
        "n_failed": n_failed,
        "success_rate": round(n_ok / n_total, 6) if n_total else None,
        "success_wilson_95": [
            round(wlo, 6) if wlo is not None else None,
            round(whi, 6) if whi is not None else None,
        ],
        "failed_rounds": failed_rounds,
        "error_code_counts": dict(sorted(error_counts.items())),
        "failure_stage_counts": dict(sorted(stage_counts.items())),
        "emails": {
            "total": sum(emails_vals),
            "a_total": sum(r["emails_a"] for r in rows_s),
            "b_total": sum(r["emails_b"] for r in rows_s),
            "mean_per_round": (
                round(mean([float(v) for v in emails_vals]), 4) if emails_vals else None
            ),
            "per_round_counts": per_round_emails,
            "emails2_n": emails2_n,
            "emails2_rate": round(emails2_n / n_total, 4) if n_total else None,
            "emails1_n": emails1_n,
        },
        "e2e_quic_s": _seconds_summary(e2e_vals, B=B, seed=seed),
        "hop1_s": summarize_values(hop1_vals),
        "hop2_s": summarize_values(hop2_vals),
        "clock_offset_ms": summarize_values(
            [r["clock_offset_ms"] for r in rows_s if r["clock_offset_ms"] is not None]
        ),
        "early_path": {
            "n_ok_early": len(early_ok),
            "rate_ok": round(len(early_ok) / n_ok, 4) if n_ok else None,
            "n_early_all": len(early_all),
            "n_ok_early_evidence": len(early_evidence_ok),
            "rounds": [r["round"] for r in early_ok],
        },
        "fallback": {
            "n_ok": len(fallback_ok),
            "rate_ok": round(len(fallback_ok) / n_ok, 4) if n_ok else None,
            "n_all": len(fallback_all),
            "rounds_all": [r["round"] for r in fallback_all],
            "rounds_ok": [r["round"] for r in fallback_ok],
        },
        "p1": {
            "sent_total": sum(r["p1_sent"] for r in rows_s),
            "received_total": sum(r["p1_recv"] for r in rows_s),
            "echoed_total": sum(r["p1_echo"] for r in rows_s),
            "per_round_total": {
                "max": max(p1_all_vals) if p1_all_vals else None,
                "mean": (
                    round(mean([float(v) for v in p1_all_vals]), 3)
                    if p1_all_vals
                    else None
                ),
            },
            "rounds_over_20": sum(1 for v in p1_all_vals if v > 20),
            "early": _p1_block(p1_early_vals, p1_early_rounds),
            "fallback": _p1_block(p1_fb_vals, p1_fb_rounds),
            "all": _p1_block(p1_all_vals, p1_all_rounds),
            "note": (
                "P1 per-round = counters.p1_wire_est (sent+echoed = outgoing wire packets; "
                "fallback to p1_sent+p1_echoed). Early P1 gate is P1 < 20; fallback rows are "
                "reported separately and excluded from the early P1 gate."
            ),
        },
        "evidence": ev_summary,
        "per_round": per_round,
    }
    return summary, e2e_vals


# ---------------------------------------------------------------------------
# bootstrap comparisons / decomposition
# ---------------------------------------------------------------------------
def _bootstrap_compare(
    a_vals: Sequence[float],
    b_vals: Sequence[float],
    *,
    treatment: str,
    baseline: str,
    label: str,
    note: str,
    B: int,
    seed: int,
) -> dict[str, Any]:
    """Within-arm bootstrap for treatment-minus-baseline median difference.

    ``saving_s`` is always ``median_baseline - median_treatment`` (positive =
    treatment faster); ``saving_pct`` uses the baseline median as denominator.
    """
    a = [float(x) for x in a_vals if x is not None]
    b = [float(x) for x in b_vals if x is not None]
    med_a = median(a)
    med_b = median(b)
    diff = (med_a - med_b) if (med_a is not None and med_b is not None) else None
    saving = (-diff) if diff is not None else None
    pct = _saving_pct(saving, med_b)
    diff_ci: list[float | None] = [None, None]
    saving_ci: list[float | None] = [None, None]
    pct_ci: list[float | None] = [None, None]
    if a and b:
        rng = random.Random(seed)
        na, nb = len(a), len(b)
        diffs: list[float] = []
        savings: list[float] = []
        pcts: list[float] = []
        for _ in range(B):
            sa = [a[rng.randrange(na)] for _ in range(na)]
            sb = [b[rng.randrange(nb)] for _ in range(nb)]
            ma = float(st.median(sa))
            mb = float(st.median(sb))
            d = ma - mb
            s = mb - ma
            diffs.append(d)
            savings.append(s)
            if mb != 0:
                pcts.append(s / mb * 100.0)

        def _ci(vals: Sequence[float], digits: int) -> list[float | None]:
            if not vals:
                return [None, None]
            ordered = sorted(vals)
            return [
                _round_or_none(percentile_from_sorted(ordered, 0.025), digits),
                _round_or_none(percentile_from_sorted(ordered, 0.975), digits),
            ]

        diff_ci = _ci(diffs, 6)
        saving_ci = _ci(savings, 6)
        pct_ci = _ci(pcts, 2)
    return {
        "label": label,
        "treatment": treatment,
        "baseline": baseline,
        "n_treatment": len(a),
        "n_baseline": len(b),
        "median_treatment_s": _round_or_none(med_a),
        "median_baseline_s": _round_or_none(med_b),
        "median_diff_treatment_minus_baseline": {
            "point": _round_or_none(diff),
            "ci95": diff_ci,
        },
        "median_diff_baseline_minus_treatment": {
            "point": _round_or_none(-diff if diff is not None else None),
            "ci95": _ci_negated(diff_ci),
        },
        "saving_s": {
            "point": _round_or_none(saving),
            "ci95": saving_ci,
            "definition": "median_baseline - median_treatment (positive = treatment faster)",
        },
        "saving_pct": {
            "point": pct,
            "ci95": pct_ci,
            "denominator": "median_baseline",
            "denominator_arm": baseline,
            "definition": "saving_s / median_baseline * 100",
        },
        "B": B,
        "seed": seed,
        "note": note,
    }


def _bootstrap_decomposition(
    s0_vals: Sequence[float],
    m1a_vals: Sequence[float],
    m1b_vals: Sequence[float],
    *,
    label: str,
    s0_arm: str,
    m1a_arm: str,
    m1b_arm: str,
    notes: Sequence[str],
    B: int,
    seed: int,
) -> dict[str, Any]:
    s0 = [float(x) for x in s0_vals if x is not None]
    m1a = [float(x) for x in m1a_vals if x is not None]
    m1b = [float(x) for x in m1b_vals if x is not None]
    p0, p1, p2 = median(s0), median(m1a), median(m1b)

    def _stats(m0: float | None, m1: float | None, m2: float | None) -> dict[str, Any]:
        if m0 is None or m1 is None or m2 is None:
            return {
                "total": None,
                "total_pct": None,
                "early": None,
                "early_pct": None,
                "inc": None,
                "inc_pct_s0": None,
                "inc_pct_m1a": None,
                "share": None,
            }
        total = m0 - m2
        early = m0 - m1
        inc = m1 - m2
        return {
            "total": total,
            "total_pct": (total / m0 * 100.0) if m0 != 0 else None,
            "early": early,
            "early_pct": (early / m0 * 100.0) if m0 != 0 else None,
            "inc": inc,
            "inc_pct_s0": (inc / m0 * 100.0) if m0 != 0 else None,
            "inc_pct_m1a": (inc / m1 * 100.0) if m1 != 0 else None,
            "share": (early / total) if total not in (None, 0) else None,
        }

    point = _stats(p0, p1, p2)
    per: dict[str, list[float]] = {
        "total": [],
        "total_pct": [],
        "early": [],
        "early_pct": [],
        "inc": [],
        "inc_pct_s0": [],
        "inc_pct_m1a": [],
        "share": [],
    }
    if s0 and m1a and m1b:
        rng = random.Random(seed)
        n0, n1, n2 = len(s0), len(m1a), len(m1b)
        for _ in range(B):
            r0 = [s0[rng.randrange(n0)] for _ in range(n0)]
            r1 = [m1a[rng.randrange(n1)] for _ in range(n1)]
            r2 = [m1b[rng.randrange(n2)] for _ in range(n2)]
            q = _stats(float(st.median(r0)), float(st.median(r1)), float(st.median(r2)))
            for k, v in q.items():
                if v is not None:
                    per[k].append(v)

    def _ci(key: str, digits: int) -> list[float | None]:
        vals = per.get(key) or []
        if not vals:
            return [None, None]
        ordered = sorted(vals)
        return [
            _round_or_none(percentile_from_sorted(ordered, 0.025), digits),
            _round_or_none(percentile_from_sorted(ordered, 0.975), digits),
        ]

    total = point["total"]
    early = point["early"]
    inc = point["inc"]
    identity_ok = False
    identity_error = None
    if total is not None and early is not None and inc is not None:
        identity_error = abs(total - (early + inc))
        identity_ok = identity_error <= 1e-9
    return {
        "label": label,
        "arms": {"s0": s0_arm, "m1a": m1a_arm, "m1b": m1b_arm},
        "n": {"s0": len(s0), "m1a": len(m1a), "m1b": len(m1b)},
        "e2e_p50_s": {
            "s0": _round_or_none(p0),
            "m1a": _round_or_none(p1),
            "m1b": _round_or_none(p2),
        },
        "total_saving_s0_to_m1b": {
            "point": _round_or_none(total),
            "ci95": _ci("total", 6),
            "pct_of_s0": {"point": _round_or_none(point["total_pct"], 2), "ci95": _ci("total_pct", 2)},
            "denominator": "S0 median",
        },
        "early_probing_saving_s0_to_m1a": {
            "point": _round_or_none(early),
            "ci95": _ci("early", 6),
            "pct_of_s0": {"point": _round_or_none(point["early_pct"], 2), "ci95": _ci("early_pct", 2)},
            "denominator": "S0 median",
        },
        "single_delivery_increment_m1a_to_m1b": {
            "point": _round_or_none(inc),
            "ci95": _ci("inc", 6),
            "sign_convention": "M1a median - M1b median (positive = M1b faster)",
            "pct_of_s0": {"point": _round_or_none(point["inc_pct_s0"], 2), "ci95": _ci("inc_pct_s0", 2)},
            "pct_of_m1a": {"point": _round_or_none(point["inc_pct_m1a"], 2), "ci95": _ci("inc_pct_m1a", 2)},
            "denominator_s0": "S0 median",
            "denominator_m1a": "M1a median",
        },
        "early_probing_share": {
            "point": _round_or_none(point["share"], 4),
            "ci95": _ci("share", 4),
            "definition": "(S0 median - M1a median) / (S0 median - M1b median)",
            "note": (
                "undefined if total saving is zero/non-positive; percentile CI may exceed [0, 1] "
                "because this is a ratio of resampled medians (not truncated)"
            ),
        },
        "identity_check": {
            "total_saving_s": _round_or_none(total),
            "early_plus_increment_s": _round_or_none(early + inc if (early is not None and inc is not None) else None),
            "abs_error": _round_or_none(identity_error, 12),
            "holds": identity_ok,
        },
        "B": B,
        "seed": seed,
        "notes": list(notes),
    }


# ---------------------------------------------------------------------------
# gates / attribution / reference constants
# ---------------------------------------------------------------------------
def _gate(
    name: str,
    status: str,
    observed: Mapping[str, Any],
    requirement: str,
    *,
    hard: bool = True,
    note: str | None = None,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "name": name,
        "status": status,
        "hard": bool(hard),
        "observed": dict(observed),
        "requirement": requirement,
    }
    if note:
        out["note"] = note
    return out


def _build_gates(
    *,
    addon_arm: Mapping[str, Any],
    addon_rows: Sequence[dict[str, Any]],
    expected_n: int,
    allow_partial: bool,
    inputs_meta: Mapping[str, Mapping[str, Any]],
) -> dict[str, Any]:
    n_total = int(addon_arm["n_total"])
    n_ok = int(addon_arm["n_ok"])
    n_failed = int(addon_arm["n_failed"])
    early = addon_arm["early_path"]
    fallback = addon_arm["fallback"]
    emails = addon_arm["emails"]
    ev = addon_arm["evidence"]
    p1 = addon_arm["p1"]
    p1_early = p1["early"]
    p1_fb = p1["fallback"]
    complete_n = n_total == expected_n

    gates: list[dict[str, Any]] = []

    # 1) completeness
    gates.append(
        _gate(
            "addon completeness (expected 10 rounds)",
            "PASS" if complete_n else "INSUFFICIENT",
            {
                "n_total": n_total,
                "expected_n": expected_n,
                "allow_partial": bool(allow_partial),
                "complete": complete_n,
                "parse_errors": 0,
            },
            f"n_total == {expected_n} (protocol §2); short inputs require --allow-partial and are marked INCOMPLETE",
        )
    )

    # 1b) completeness of the comparison inputs (T02 same-day + old window)
    comp_obs: dict[str, Any] = {}
    comp_complete = True
    for skey in ("t02_formal_real_lan", "t01_old_real_lan", "t02_old_real_lan"):
        meta = inputs_meta.get(skey) or {}
        comp_obs[skey] = {
            "arms": meta.get("arms"),
            "expected_arms": meta.get("expected_arms"),
            "complete": meta.get("complete"),
        }
        comp_complete = comp_complete and bool(meta.get("complete"))
    gates.append(
        _gate(
            "comparison inputs completeness (T02 formal + old T01/T02)",
            "PASS" if comp_complete else "INSUFFICIENT",
            comp_obs,
            (
                "T02 formal real-LAN S0=10/M1b=20; old T01 S0=12/M1a=12; old T02 S0=5/M1b=7 "
                "(frozen archive; comparison inputs complete)"
            ),
        )
    )

    # 2) success >= ceil(0.9*n) (expected 10/10, failures retained)
    success_min = int(math.ceil(ADDON_SUCCESS_MIN_RATE * expected_n))
    if not complete_n:
        success_status = "INSUFFICIENT"
    else:
        success_status = "PASS" if n_ok >= success_min else "FAIL"
    gates.append(
        _gate(
            "success",
            success_status,
            {
                "n_ok": n_ok,
                "n_total": n_total,
                "success_rate": addon_arm["success_rate"],
                "success_wilson_95": addon_arm["success_wilson_95"],
                "threshold": success_min,
                "expected_10_of_10": bool(n_ok == expected_n),
                "failed_rounds": addon_arm["failed_rounds"],
                "error_code_counts": addon_arm["error_code_counts"],
                "failure_stage_counts": addon_arm["failure_stage_counts"],
            },
            (
                f"n_ok >= ceil(0.9*n_total) = {success_min}/{expected_n} (>=90%); "
                "expected 10/10; failures retained in denominators, no replacement"
            ),
        )
    )

    # 2b) early path >= ceil(0.9*n) (expected 10/10; fallback/failed excluded)
    early_min = int(math.ceil(ADDON_SUCCESS_MIN_RATE * expected_n))
    early_n = int(early["n_ok_early"])
    if not complete_n:
        early_status = "INSUFFICIENT"
    else:
        early_status = "PASS" if early_n >= early_min else "FAIL"
    gates.append(
        _gate(
            "early path >= 9/10",
            early_status,
            {
                "n_ok_early": early_n,
                "n_ok": n_ok,
                "rate_ok": early["rate_ok"],
                "threshold": early_min,
                "expected_10_of_10": bool(early_n == expected_n),
                "n_early_all": early["n_early_all"],
                "n_ok_early_evidence": early["n_ok_early_evidence"],
                "fallback_ok": fallback["n_ok"],
                "rounds": early["rounds"],
                "excluded_rounds": sorted(
                    r["round"]
                    for r in addon_rows
                    if not (r["ok"] and r["early_used"] and not r["fallback"])
                ),
            },
            (
                f"n_ok_early >= ceil(0.9*n_total) = {early_min}/{expected_n} ok rounds on the early "
                "path (early_used=True, fallback=False; expected 10/10); pcap+event proof is "
                "enforced separately by evidence.both; failed/fallback rounds retained in denominators"
            ),
        )
    )

    # 3) emails == 2 on all rounds (10/10)
    emails2_n = int(emails["emails2_n"])
    if not complete_n:
        emails_status = "INSUFFICIENT"
    else:
        emails_status = "PASS" if emails2_n == n_total else "FAIL"
    not_two = sorted(
        r["round"] for r in addon_rows if r["emails_total"] != 2
    )
    gates.append(
        _gate(
            "emails == 2 (all 10 rounds)",
            emails_status,
            {
                "n_emails2": emails2_n,
                "n_total": n_total,
                "emails2_rate": emails["emails2_rate"],
                "emails_total": emails["total"],
                "emails_a_total": emails["a_total"],
                "emails_b_total": emails["b_total"],
                "per_round_counts": emails["per_round_counts"],
                "rounds_not_2": not_two,
                "threshold": n_total,
            },
            "emails_sent == 2 for all 10/10 rounds (protocol §2/§4; 20 real emails expected)",
        )
    )

    # 4) evidence.both >= ceil(0.9*n) (pcap + event)
    ev_min = int(math.ceil(ADDON_EVIDENCE_MIN_RATE * expected_n))
    ev_both = int(ev["n_both"])
    ev_pcap = int(ev["n_pcap_available"])
    if not complete_n:
        ev_status = "INSUFFICIENT"
        ev_note = "add-on incomplete"
    elif not ev["pcap_enabled"]:
        ev_status = "INSUFFICIENT"
        ev_note = (
            "pcap evidence disabled (--no-pcap-evidence); JSONL proxy reported separately; "
            "evidence.both not pcap-verified"
        )
    elif ev_pcap < ev_min:
        ev_status = "INSUFFICIENT"
        ev_note = (
            f"pcap evidence available for only {ev_pcap}/{n_total} rounds (< {ev_min}); "
            "cannot verify pcap-confirmed evidence.both"
        )
    else:
        ev_status = "PASS" if ev_both >= ev_min else "FAIL"
        ev_note = None
    gates.append(
        _gate(
            "evidence.both (pcap + event) >= 9/10",
            ev_status,
            {
                "n_both": ev_both,
                "threshold": ev_min,
                "n_pcap_available": ev_pcap,
                "n_rows": n_total,
                "evidence_source": ev["source"],
                "pcap_missing_rounds": ev["pcap_missing_rounds"],
                "missing_rounds": ev["missing_rounds"],
                "n_jsonl_proxy_true": ev["n_jsonl_proxy_true"],
                "proxy_rate_total": ev["proxy_rate_total"],
                "pcap_enabled": ev["pcap_enabled"],
            },
            (
                f">= ceil(0.9*n_total) = {ev_min}/{expected_n} rounds with evidence.both "
                "(pcap first inbound P1 before watcher-visible mail AND watcher/row event; "
                "identical to T01 real-LAN evidence check; JSONL proxy reported separately)"
            ),
            note=ev_note,
        )
    )

    # 5) P1 early < 20 (strict; fallback rows excluded and reported separately)
    early_n = int(p1_early["n"])
    violations = list(p1_early["violations_ge_20"])
    if not complete_n:
        p1_status = "INSUFFICIENT"
    elif early_n <= 0:
        p1_status = "INSUFFICIENT"
    elif violations:
        p1_status = "FAIL"
    else:
        p1_status = "PASS"
    gates.append(
        _gate(
            "P1 early < 20",
            p1_status,
            {
                "early_ok_rounds": early_n,
                "max_p1_per_round": p1_early["max"],
                "mean_p1_per_round": p1_early["mean"],
                "violations_ge_20": violations,
                "rounds_over_20": p1_early["rounds_over_20"],
                "fallback_ok_rounds": p1_fb["n"],
                "fallback_max_p1": p1_fb["max"],
                "fallback_mean_p1": p1_fb["mean"],
                "fallback_violations_ge_20": p1_fb["violations_ge_20"],
                "scope": "ok early-path rounds (M1a early); fallback rows excluded from this gate",
            },
            (
                "every M1a early ok round has P1 wire < 20 (p1_wire_est; strict); "
                "fallback rows reported separately and excluded from this gate; failed rounds retained"
            ),
        )
    )

    # report-only fallback
    fallback_reports = []
    for r in addon_rows:
        if r["fallback"]:
            fallback_reports.append(
                {
                    "round": r["round"],
                    "run_id": r["run_id"],
                    "ok": r["ok"],
                    "e2e_quic_s": _round_or_none(r["e2e"]),
                    "emails_total": r["emails_total"],
                    "p1_wire_est": r["p1_wire"],
                    "early_used": r["early_used"],
                }
            )
    gates.append(
        _gate(
            "fallback rounds (report only)",
            "INFO",
            {
                "n_fallback_all": fallback["n_all"],
                "n_fallback_ok": fallback["n_ok"],
                "fallback_rate_ok": fallback["rate_ok"],
                "rounds": fallback["rounds_all"],
                "fallback_p1": p1["fallback"],
                "details": fallback_reports,
            },
            "report fallback rounds and their cost; no threshold; fallback rows stay in denominators",
            hard=False,
        )
    )

    hard_gates = [g for g in gates if g["hard"]]
    hard_failures = [g["name"] for g in hard_gates if g["status"] == "FAIL"]
    insufficient = [g["name"] for g in hard_gates if g["status"] == "INSUFFICIENT"]
    if hard_failures:
        overall_status = "FAIL"
    elif insufficient:
        overall_status = "INCOMPLETE"
    else:
        overall_status = "PASS"
    overall = {
        "status": overall_status,
        "hard_failures": hard_failures,
        "insufficient": insufficient,
        "n_hard_gates": len(hard_gates),
        "n_pass": sum(1 for g in hard_gates if g["status"] == "PASS"),
        "n_fail": len(hard_failures),
        "n_insufficient": len(insufficient),
        "expected_10_of_10_success": bool(n_ok == expected_n and complete_n),
        "note": (
            "PASS = every hard gate PASS; FAIL = any hard gate FAIL; INCOMPLETE = no hard FAIL but "
            "at least one hard gate INSUFFICIENT (e.g. short input or missing pcap evidence)."
        ),
    }
    return {"gates": gates, "overall": overall}


def _build_attribution(
    *,
    comparisons: Mapping[str, Any],
    decomposition: Mapping[str, Any],
    reference_constants: Mapping[str, Any],
) -> dict[str, Any]:
    new_cmp = comparisons.get("new_m1a_vs_t02_same_day_s0") or {}
    m1b_cmp = comparisons.get("new_m1a_vs_t02_same_day_m1b") or {}
    saving_pct = (new_cmp.get("saving_pct") or {}).get("point")
    saving_s = (new_cmp.get("saving_s") or {}).get("point")
    new_dec = decomposition.get("new_window") or {}
    share_block = new_dec.get("early_probing_share") or {}
    share = share_block.get("point")
    inc_block = new_dec.get("single_delivery_increment_m1a_to_m1b") or {}
    inc_point = inc_block.get("point")
    inc_ci = inc_block.get("ci95") or [None, None]
    m1a_minus_m1b = (m1b_cmp.get("median_diff_baseline_minus_treatment") or {}).get("point")
    m1b_minus_m1a = (m1b_cmp.get("median_diff_treatment_minus_baseline") or {}).get("point")

    # Threshold evaluation (descriptive, protocol §4; no p-values).
    if saving_pct is None or share is None:
        status = "INSUFFICIENT"
        reason = "missing saving_pct or early-probing share (insufficient e2e data)"
    elif (
        saving_pct >= SAVING_PCT_EARLY_SUPPORT_MIN
        and (share * 100.0) >= EARLY_SHARE_SUPPORT_MIN
    ):
        status = "SUPPORTS_EARLY_PROBING"
        reason = (
            f"new M1a saving vs S0 = {saving_pct:.2f}% >= {SAVING_PCT_EARLY_SUPPORT_MIN:.0f}% and "
            f"early-probing share = {share*100:.2f}% >= {EARLY_SHARE_SUPPORT_MIN:.0f}%: supports "
            "'vs-S0 saving mainly comes from early probing'"
        )
    elif saving_pct < SAVING_PCT_SINGLE_DELIVERY_DOMINANT_MAX:
        status = "SINGLE_DELIVERY_DOMINANT"
        reason = (
            f"new M1a saving vs S0 = {saving_pct:.2f}% < "
            f"{SAVING_PCT_SINGLE_DELIVERY_DOMINANT_MAX:.0f}%: single-delivery increment dominates; "
            "attribution must be rewritten"
        )
    else:
        status = "INTERMEDIATE"
        reason = (
            f"new M1a saving vs S0 = {saving_pct:.2f}% and early-probing share = {share*100:.2f}%; "
            "neither both-thresholds support nor <40% single-delivery dominance; report as-is "
            "(protocol: no hard fit)"
        )
    if inc_point is None:
        inc_sign = "unknown"
    elif inc_point > 0:
        inc_sign = "m1b_faster"
    elif inc_point < 0:
        inc_sign = "m1a_faster"
    else:
        inc_sign = "equal"
    lan_inc = reference_constants.get("lan_increment_m1a_minus_m1b_s")
    old_inc = (
        (decomposition.get("old_window") or {})
        .get("single_delivery_increment_m1a_to_m1b", {})
        .get("point")
    )
    return {
        "status": status,
        "reason": reason,
        "thresholds": {
            "early_support_min_saving_pct": SAVING_PCT_EARLY_SUPPORT_MIN,
            "early_support_min_early_probing_share": EARLY_SHARE_SUPPORT_MIN,
            "single_delivery_dominant_max_saving_pct": SAVING_PCT_SINGLE_DELIVERY_DOMINANT_MAX,
        },
        "observed": {
            "new_m1a_saving_vs_t02_s0_s": saving_s,
            "new_m1a_saving_pct_vs_t02_s0": saving_pct,
            "early_probing_share": share,
            "early_probing_share_ci95": share_block.get("ci95"),
            "single_delivery_increment_m1a_minus_m1b_s": inc_point,
            "single_delivery_increment_ci95": inc_ci,
            "median_diff_m1a_minus_m1b_s": m1a_minus_m1b,
            "median_diff_m1b_minus_m1a_s": m1b_minus_m1a,
        },
        "single_delivery_increment": {
            "point_s": inc_point,
            "ci95": inc_ci,
            "sign": inc_sign,
            "definition": "M1a median - M1b median (positive = M1b faster than M1a)",
            "note": (
                "If negative (M1a faster) or near zero, report as-is; cross-campaign/time-block "
                "difference is not a controlled single-arm contrast (protocol §4)."
            ),
        },
        "context": {
            "old_window_increment_m1a_minus_m1b_s": old_inc,
            "lan_reference_increment_m1a_minus_m1b_s": lan_inc,
            "note": "old window and lab-LAN constants are context only, not controls for this add-on.",
        },
        "criteria": (
            "Descriptive (no p-values): >=75% saving vs S0 and >=75% early-probing share => "
            "SUPPORTS_EARLY_PROBING; saving vs S0 <40% => SINGLE_DELIVERY_DOMINANT; otherwise "
            "INTERMEDIATE reported as-is. Not randomized/interleaved; see caveats."
        ),
    }


def _extract_lan_reference(path: Path) -> dict[str, Any]:
    data, sha = _load_json_ref(path, label="LAN summary (--lan-summary)")
    topos = data.get("topologies")
    if not isinstance(topos, Mapping) or not topos:
        raise AnalysisError(f"--lan-summary has no topologies mapping: {path}")
    if "LAN" in topos:
        topo_key = "LAN"
    elif "LAN_real_mail" in topos:
        topo_key = "LAN_real_mail"
    else:
        topo_key = sorted(topos.keys())[0]
    lan = topos.get(topo_key)
    if not isinstance(lan, Mapping):
        raise AnalysisError(f"--lan-summary topology {topo_key!r} is not an object: {path}")
    arms = lan.get("arms")
    if not isinstance(arms, Mapping):
        raise AnalysisError(f"--lan-summary topology {topo_key!r} has no arms mapping: {path}")

    def _arm_p50(arm_name: str) -> tuple[float | None, int | None]:
        arm_data = arms.get(arm_name)
        if not isinstance(arm_data, Mapping):
            return None, None
        e2e = arm_data.get("e2e_quic_s")
        p50 = _num(e2e.get("p50")) if isinstance(e2e, Mapping) else None
        n = _int(arm_data.get("n_total"))
        if n is None and isinstance(e2e, Mapping):
            n = _int(e2e.get("n"))
        return p50, n

    s0_p50, s0_n = _arm_p50(ARM_S0)
    m1a_p50, m1a_n = _arm_p50(ARM_M1A)
    m1b_p50, m1b_n = _arm_p50(ARM_M1B)
    if all(v is None for v in (s0_p50, m1a_p50, m1b_p50)):
        raise AnalysisError(
            f"--lan-summary: no e2e_quic_s.p50 found for {ARM_S0}/{ARM_M1A}/{ARM_M1B} "
            f"under topology {topo_key!r}: {path}"
        )
    return {
        "label": f"LAN reference parsed from --lan-summary ({path.name}; topology {topo_key})",
        "source": f"{path} (topology={topo_key})",
        "sha256": sha,
        "topology": topo_key,
        "n_per_arm": {"s0": s0_n, "m1a": m1a_n, "m1b": m1b_n},
        "e2e_p50_s": {
            "s0": _round_or_none(s0_p50),
            "m1a": _round_or_none(m1a_p50),
            "m1b": _round_or_none(m1b_p50),
        },
        "overridden": True,
        "note": "Values parsed from --lan-summary; topology key recorded.",
    }


def _extract_t03_reference(path: Path) -> dict[str, Any]:
    data, sha = _load_json_ref(path, label="T03 summary (--t03-summary)")
    rounds = data.get("rounds") if isinstance(data.get("rounds"), list) else []
    a_reachable = {"public", "fullcone"}
    by_arm: dict[str, list[float]] = {ARM_S0: [], ARM_M1A: [], ARM_M1B: []}
    per_arm_n: dict[str, int] = {}
    for r in rounds:
        if not isinstance(r, Mapping) or r.get("ok") is not True:
            continue
        arm = str(r.get("arm") or "")
        cell = str(r.get("cell") or "")
        side_a = cell.split("_to_", 1)[0] if "_to_" in cell else ""
        e2e = _num(r.get("e2e_s"))
        if arm in by_arm and side_a in a_reachable and e2e is not None:
            by_arm[arm].append(e2e)
    for arm, vals in by_arm.items():
        per_arm_n[arm] = len(vals)
    p50 = {arm: _round_or_none(median(vals)) for arm, vals in by_arm.items()}
    hop1 = None
    ev = data.get("evidence")
    if isinstance(ev, Mapping):
        h1 = ev.get("hop1_s")
        if isinstance(h1, Mapping):
            hop1 = _round_or_none(_num(h1.get("p50")))
    if all(v is None for v in p50.values()) and hop1 is None:
        raise AnalysisError(
            f"--t03-summary: no A-reachable e2e_s rounds or evidence.hop1_s.p50 found: {path}"
        )
    return {
        "label": f"T03 A-reachable reference parsed from --t03-summary ({path.name})",
        "source": str(path),
        "sha256": sha,
        "n_per_arm": {
            "s0": per_arm_n.get(ARM_S0, 0),
            "m1a": per_arm_n.get(ARM_M1A, 0),
            "m1b": per_arm_n.get(ARM_M1B, 0),
        },
        "e2e_p50_s": {
            "s0": p50.get(ARM_S0),
            "m1a": p50.get(ARM_M1A),
            "m1b": p50.get(ARM_M1B),
        },
        "hop1_p50_s": hop1,
        "overridden": True,
        "note": (
            "Computed from --t03-summary rounds where A profile is reachable (public/fullcone) "
            "and ok; hop1 p50 from evidence.hop1_s."
        ),
    }


def _reference_constants(
    lan_summary: Path | None, t03_summary: Path | None
) -> dict[str, Any]:
    lan = (
        _extract_lan_reference(lan_summary)
        if lan_summary is not None
        else dict(DEFAULT_LAN_REFERENCE)
    )
    t03 = (
        _extract_t03_reference(t03_summary)
        if t03_summary is not None
        else dict(DEFAULT_T03_REFERENCE)
    )
    lan_p50 = lan.get("e2e_p50_s") or {}
    t03_p50 = t03.get("e2e_p50_s") or {}
    lan_total = None
    lan_inc = None
    if lan_p50.get("s0") is not None and lan_p50.get("m1b") is not None:
        lan_total = _round_or_none(lan_p50["s0"] - lan_p50["m1b"])
    if lan_p50.get("m1a") is not None and lan_p50.get("m1b") is not None:
        lan_inc = _round_or_none(lan_p50["m1a"] - lan_p50["m1b"])
    return {
        "lan": lan,
        "t03": t03,
        "lan_total_saving_s0_to_m1b_s": lan_total,
        "lan_increment_m1a_minus_m1b_s": lan_inc,
        "t03_a_reachable_m1a_minus_m1b_s": (
            _round_or_none(t03_p50["m1a"] - t03_p50["m1b"])
            if t03_p50.get("m1a") is not None and t03_p50.get("m1b") is not None
            else None
        ),
        "usage_note": (
            "Controlled LAN/T03 constants are mechanism context only (not real mailbox, different "
            "harness/network); they are not merged into the real-LAN comparisons. Override with "
            "--lan-summary/--t03-summary if different archive summaries should be used."
        ),
    }


def _legacy_consistency(
    arms: Mapping[str, Any], comparisons: Mapping[str, Any]
) -> dict[str, Any]:
    checks = []
    all_p50_match = True
    for arm_key, published in PUBLISHED_P50_S.items():
        actual = (arms.get(arm_key) or {}).get("e2e_quic_s", {}).get("p50")
        diff = abs(actual - published) if actual is not None else None
        match = diff is not None and diff <= 2e-6
        all_p50_match = all_p50_match and match
        checks.append(
            {
                "arm": arm_key,
                "metric": "e2e_quic_s.p50",
                "published": published,
                "recomputed": actual,
                "abs_diff": _round_or_none(diff, 9),
                "matches": bool(match),
                "tolerance": 2e-6,
                "source": "frozen archive T01/T02 derived summaries",
            }
        )
    all_pct_match = True
    for cmp_key, published in PUBLISHED_SAVING_PCT.items():
        actual = (comparisons.get(cmp_key) or {}).get("saving_pct", {}).get("point")
        diff = abs(actual - published) if actual is not None else None
        match = diff is not None and diff <= 0.05
        all_pct_match = all_pct_match and match
        checks.append(
            {
                "comparison": cmp_key,
                "metric": "saving_pct",
                "published": published,
                "recomputed": actual,
                "abs_diff": _round_or_none(diff, 4),
                "matches": bool(match),
                "tolerance": 0.05,
                "source": "frozen archive T01/T02 derived summaries",
            }
        )
    return {
        "status": "INFO",
        "note": (
            "Informational only: compares recomputed medians/saving_pct with values published in the "
            "frozen T01/T02 archive summaries. Mismatch is expected for synthetic fixtures and does "
            "not affect gates; for the real archive inputs the recomputed medians should match "
            "within rounding (p50 tolerance 2e-6 s, saving_pct tolerance 0.05 pp)."
        ),
        "all_p50_match": bool(all_p50_match),
        "all_saving_pct_match": bool(all_pct_match),
        "checks": checks,
    }


# ---------------------------------------------------------------------------
# summary assembly
# ---------------------------------------------------------------------------
@dataclass
class AnalysisConfig:
    m1a_addon: Path = DEFAULT_M1A_ADDON
    t02_real_lan: Path = DEFAULT_T02_REAL_LAN
    t01_real_lan: Path = DEFAULT_T01_REAL_LAN
    t02_old_real_lan: Path = DEFAULT_T02_OLD_REAL_LAN
    out_dir: Path = DEFAULT_OUT_DIR
    seed: int = DEFAULT_SEED
    boot: int = DEFAULT_BOOT
    raw_dirs: list[Path] = field(default_factory=list)
    no_pcap_evidence: bool = False
    allow_partial: bool = False
    generated_at: str | None = None
    lan_summary: Path | None = None
    t03_summary: Path | None = None


def _input_meta(
    *,
    path: Path,
    sha: str,
    rows: Sequence[dict[str, Any]],
    selected: Mapping[str, Sequence[dict[str, Any]]],
    ignored: Mapping[str, int],
    expected_arms: Mapping[str, int],
    source_key: str,
) -> dict[str, Any]:
    counts = {arm: len(selected.get(arm, [])) for arm in sorted(expected_arms)}
    ignored_counts = {k: int(v) for k, v in sorted(ignored.items())}
    complete = all(
        counts.get(arm, 0) == exp for arm, exp in expected_arms.items()
    )
    ts_list = sorted({r["ts_utc"] for r in rows if r["ts_utc"]})
    code_commits = sorted({r["code_commit"] for r in rows if r["code_commit"]})
    exp_ids = sorted({r["exp_id"] for r in rows if r["exp_id"]})
    topos = sorted({r["topology"] for r in rows if r["topology"]})
    return {
        "source": source_key,
        "label": SOURCE_LABELS.get(source_key, source_key),
        "path": str(path),
        "sha256": sha,
        "n_rows": len(rows),
        "n_selected": sum(len(v) for v in selected.values()),
        "arms": counts,
        "ignored_arms": ignored_counts,
        "expected_arms": dict(expected_arms),
        "expected_total": sum(expected_arms.values()),
        "complete": bool(complete),
        "exp_ids": exp_ids,
        "topologies": topos,
        "code_commits": code_commits,
        "first_ts_utc": ts_list[0] if ts_list else None,
        "last_ts_utc": ts_list[-1] if ts_list else None,
    }


def _email_accounting(arms: Mapping[str, Any]) -> dict[str, Any]:
    addon = arms["new_m1a_addon"]["emails"]["total"]
    t02_formal = (
        arms["t02_same_day_s0"]["emails"]["total"]
        + arms["t02_same_day_m1b"]["emails"]["total"]
    )
    old_t01 = arms["t01_old_m1a"]["emails"]["total"] + arms["t01_old_s0"]["emails"]["total"]
    old_t02 = arms["t02_old_m1b"]["emails"]["total"] + arms["t02_old_s0"]["emails"]["total"]
    return {
        "m1a_addon_real_emails": addon,
        "m1a_addon_expected_real_emails": 20,
        "m1a_addon_within_expected_emails": bool(addon == 20),
        "t02_formal_real_lan_emails": t02_formal,
        "old_t01_real_lan_emails": old_t01,
        "old_t02_real_lan_emails": old_t02,
        "sum_four_inputs_real_emails": addon + t02_formal + old_t01 + old_t02,
        "per_arm_emails": {
            key: {
                "total": arms[key]["emails"]["total"],
                "a_total": arms[key]["emails"]["a_total"],
                "b_total": arms[key]["emails"]["b_total"],
                "emails2_n": arms[key]["emails"]["emails2_n"],
                "emails1_n": arms[key]["emails"]["emails1_n"],
            }
            for key in (
                "new_m1a_addon",
                "t02_same_day_s0",
                "t02_same_day_m1b",
                "t01_old_m1a",
                "t01_old_s0",
                "t02_old_m1b",
                "t02_old_s0",
            )
        },
        "note": (
            "Counts only rows in the four input JSONLs (old T01/T02 counts are real_lan subsets). "
            "The full campaign real-email budget (protocol §2: 231->251/300) is tracked by "
            "ledger.json/campaign_ledger.py and is NOT recomputed here."
        ),
    }


def _limitations() -> list[str]:
    return [
        "Descriptive statistics only: no p-values, no multiplicity correction, no formal non-inferiority test; bootstrap CIs are percentile 95% intervals reflecting within-arm resampling variability only.",
        "The new M1a add-on (10 single-arm rounds, sequential 0-9, 2026-12-19 ~06:00 CST) and the T02 formal real-LAN S0/M1b rounds (10+20, randomized/interleaved, 2026-12-19 02:30-02:40 CST) are same-day but different campaigns/time blocks; the add-on is not randomized/interleaved with T02 and there is no ablation within the add-on.",
        "T02 S0/M1b are randomized/interleaved within T02, whereas the add-on is a single-arm block; arm order, time-of-day/provider load and mail-queue drift are confounded with the M1a vs M1b single-delivery increment.",
        "Old-window comparisons use old defaults/code (old T01: bc887ab; old T02: a6980e8) and old dates, and T01 old M1a vs T02 old M1b is a cross-campaign comparison (12 vs 7 rounds); old T02 S0 n=5 is very small.",
        "Bootstrap comparison CIs treat each arm's observed values as an i.i.d. sample; they do not model time-block, campaign, provider or ordering effects. Early-probing share CIs come from a joint within-arm resampling of S0/M1a/M1b.",
        "T01/T02 old-window arms and T02 formal arms were not re-collected for this add-on; the summary only re-analyses the frozen archive rows.",
        "The <raw-archive> raw pcaps are read read-only for evidence.both when available; if raw pcaps are unavailable, evidence.both is null and the evidence gate is INSUFFICIENT with the JSONL proxy reported separately.",
        "T01 old M1a and T02 old M1b falling under old defaults may differ in non-arm defaults; old-window numbers are analogies only, not a controlled replication of the new-default add-on.",
        "LAN/T03 reference constants come from different harnesses (lab LAN/MTA and a controlled file channel) and are not real-mail measurements; they are mechanism context only.",
        "The add-on re-uses the frozen protocol/defaults and was not designed to estimate M1b fallback/grace behavior; fallback rounds (if any) are reported descriptively.",
        "Small n (10 add-on rounds; 7-20 comparison rounds) makes percentile bootstrap CIs coarse and sensitive to individual rounds; e.g., the T05/T04/T03 reference summaries are not pooled here.",
        "First-round cold-start (round 0 vs rounds 1-9) and per-round clock offsets are reported descriptively only; no formal cold-start or clock-drift test is performed, and these checks do not remove the non-interleaved campaign/time-block caveat.",
    ]


def _caveats() -> list[str]:
    return [
        "Same day, different campaigns/time blocks: 新 M1a add-on（2026-12-19 ~06:00 CST）与 T02 formal real_lan S0/M1b（2026-12-19 02:30-02:40 CST）同日但不同 campaign、不同时段；不是同一 campaign 的随机交错对照，不能把全部差异写成机制。",
        "No randomization/interleaving for the add-on: add-on 为单臂顺序 10 轮（round 0-9），无 arm 随机化/交错；T02 formal S0/M1b 为随机交错；因此单投递增量（M1a−M1b）含 campaign/时段/队列漂移，不是纯机制估计。",
        "T01/T02 old window/defaults: 旧 T01 M1a、旧 T02 M1b 为旧默认/旧代码/旧日期；old M1b−M1a 是跨 window、跨 campaign（T01 vs T02）比较；仅作旧窗口类比。",
        "Old T02 S0 n=5 and old T02 M1b n=7 are small; T01 old M1a/S0 n=12 each. Old-window CIs are correspondingly wide/coarse.",
        "saving_pct 分母约定：vs-S0 对比与分解中的 saving_pct 均以 S0 中位数为分母；M1a vs M1b 对比中 treatment=M1b、baseline=M1a，故该对比的 saving_pct 分母为 M1a 中位数（单投递增量），其 S0 分母百分比见分解。",
        "Descriptive only: no p-values, no causal claim, no multiple-comparison adjustment; CIs are within-arm bootstrap and exclude cross-campaign/time-block uncertainty. 不把 add-on 与 T02 formal 合并成同一 formal summary（单独 summary 并标注来源）。",
        "Real mail queueing and provider/IMAP timing affect e2e; the real-LAN add-on P50 (~2 s) is not directly comparable to lab-LAN (~0.24 s M1a) or T03 A-reachable (~0.90 s) constants, which are mechanism references only.",
        "evidence.both is pcap+event verified when <raw-archive> raw pcaps are available; otherwise it is null with JSONL proxy separate and the evidence gate INSUFFICIENT. Raw pcaps are not copied into outputs.",
        "Email accounting in this summary covers only the four input JSONLs; the full campaign budget is maintained by ledger/campaign_ledger.py.",
    ]


def build_summary(
    config: AnalysisConfig,
) -> tuple[dict[str, Any], str]:
    """Load inputs, compute all metrics/gates, and return (summary, markdown)."""
    if config.boot <= 0:
        raise AnalysisError(f"--boot must be > 0, got {config.boot}")
    warnings: list[str] = []

    # ---- load/prepare all four inputs ----------------------------------
    sources = {
        "m1a_addon": (config.m1a_addon, "m1a_addon"),
        "t02_formal_real_lan": (config.t02_real_lan, "t02_formal_real_lan"),
        "t01_old_real_lan": (config.t01_real_lan, "t01_old_real_lan"),
        "t02_old_real_lan": (config.t02_old_real_lan, "t02_old_real_lan"),
    }
    prepared_by_source: dict[str, list[dict[str, Any]]] = {}
    sha_by_source: dict[str, str] = {}
    derived_missing_by_source: dict[str, int] = {}
    for skey, (path, label) in sources.items():
        rows, sha, dmiss = _load_and_prepare(
            path, label=SOURCE_LABELS[skey], source_key=skey
        )
        prepared_by_source[skey] = rows
        sha_by_source[skey] = sha
        derived_missing_by_source[skey] = dmiss
        if dmiss:
            warnings.append(
                f"{skey}: {dmiss} row(s) missing derived object; used timestamp/counter fallbacks"
            )

    # ---- add-on validation (single arm, expected 10) -------------------
    addon_rows = prepared_by_source["m1a_addon"]
    for row in addon_rows:
        if row["arm"] != ARM_M1A:
            raise AnalysisError(
                f"m1a_addon: expected only {ARM_M1A!r} rows, found arm {row['arm']!r} "
                f"at line {row['line_no']} (run_id={row['run_id']!r})"
            )
    _check_duplicates(
        addon_rows, label="m1a_addon", strict_round=True, warnings=warnings
    )
    n_addon = len(addon_rows)
    if n_addon != ADDON_EXPECTED_ROUNDS:
        if not config.allow_partial:
            raise AnalysisError(
                f"m1a_addon: expected {ADDON_EXPECTED_ROUNDS} rows, found {n_addon} at "
                f"{config.m1a_addon}; wait for the run to finish or pass --allow-partial "
                "to compute an explicitly incomplete summary"
            )
        warnings.append(
            f"m1a_addon: found {n_addon}/{ADDON_EXPECTED_ROUNDS} rows with --allow-partial; "
            "summary is marked INCOMPLETE"
        )

    # ---- split other files into expected arms --------------------------
    t02_formal = prepared_by_source["t02_formal_real_lan"]
    _check_duplicates(
        t02_formal, label="t02_formal_real_lan", strict_round=False, warnings=warnings
    )
    t02_sel, t02_ignored = _split_by_arm(
        t02_formal,
        [ARM_S0, ARM_M1B],
        label="t02_formal_real_lan",
    )
    t01_old = prepared_by_source["t01_old_real_lan"]
    _check_duplicates(
        t01_old, label="t01_old_real_lan", strict_round=False, warnings=warnings
    )
    t01_sel, t01_ignored = _split_by_arm(
        t01_old,
        [ARM_S0, ARM_M1A],
        label="t01_old_real_lan",
    )
    t02_old = prepared_by_source["t02_old_real_lan"]
    _check_duplicates(
        t02_old, label="t02_old_real_lan", strict_round=False, warnings=warnings
    )
    t02_old_sel, t02_old_ignored = _split_by_arm(
        t02_old,
        [ARM_S0, ARM_M1B],
        label="t02_old_real_lan",
    )
    for name, ignored in (
        ("t02_formal_real_lan", t02_ignored),
        ("t01_old_real_lan", t01_ignored),
        ("t02_old_real_lan", t02_old_ignored),
    ):
        if ignored:
            warnings.append(
                f"{name}: ignored rows from unexpected arms: "
                + ", ".join(f"{k}={v}" for k, v in sorted(ignored.items()))
            )
    for skey, sel, exp in (
        ("t02_formal_real_lan", t02_sel, SOURCE_EXPECTED_ARMS["t02_formal_real_lan"]),
        ("t01_old_real_lan", t01_sel, SOURCE_EXPECTED_ARMS["t01_old_real_lan"]),
        ("t02_old_real_lan", t02_old_sel, SOURCE_EXPECTED_ARMS["t02_old_real_lan"]),
    ):
        for arm_name, exp_n in exp.items():
            actual_n = len(sel.get(arm_name, []))
            if actual_n != exp_n:
                warnings.append(
                    f"{skey}: arm {arm_name} has {actual_n} rows (expected {exp_n}); "
                    "summary records complete=false for this input"
                )

    # ---- arm selection map ---------------------------------------------
    selected: dict[str, list[dict[str, Any]]] = {
        "new_m1a_addon": addon_rows,
        "t02_same_day_s0": t02_sel[ARM_S0],
        "t02_same_day_m1b": t02_sel[ARM_M1B],
        "t01_old_m1a": t01_sel[ARM_M1A],
        "t01_old_s0": t01_sel[ARM_S0],
        "t02_old_m1b": t02_old_sel[ARM_M1B],
        "t02_old_s0": t02_old_sel[ARM_S0],
    }

    # ---- evidence resolution (pcap + row events) ----------------------
    if config.no_pcap_evidence:
        raw_bases: list[Path] = []
        raw_resolution = "disabled (--no-pcap-evidence)"
        pcap_enabled = False
    elif config.raw_dirs:
        raw_bases = [Path(p).expanduser() for p in config.raw_dirs]
        raw_resolution = "explicit --raw-dir"
        pcap_enabled = True
    else:
        raw_bases = list(AUTO_RAW_BASES)
        raw_resolution = "auto (<raw-archive>/T02, <raw-archive>/T01 via derived.raw_secret_files)"
        pcap_enabled = True
    raw_meta = _resolve_evidence(
        selected,
        raw_bases=raw_bases,
        raw_resolution=raw_resolution,
        pcap_enabled=pcap_enabled,
        warnings=warnings,
    )

    # ---- per-arm summaries ---------------------------------------------
    arm_meta_by_key = {
        key: {"arm": arm_name, "source": source_key, "label": label}
        for key, arm_name, source_key, label in ARM_DEFS
    }
    arms: dict[str, Any] = {}
    e2e_by_arm: dict[str, list[float]] = {}
    for key, arm_name, source_key, label in ARM_DEFS:
        summary, e2e_vals = _arm_summary(
            selected[key],
            arm_key=key,
            arm_name=arm_name,
            source_key=source_key,
            label=label,
            expected_n=EXPECTED_ARM_COUNTS[key],
            B=config.boot,
            seed=config.seed,
            pcap_enabled=pcap_enabled,
        )
        arms[key] = summary
        e2e_by_arm[key] = e2e_vals
        if summary["n_ok"] > summary["e2e_quic_s"]["n"]:
            warnings.append(
                f"{key}: {summary['n_ok'] - summary['e2e_quic_s']['n']} ok row(s) missing "
                "e2e_quic_s; skipped from e2e summaries/CIs"
            )

    # ---- comparisons ----------------------------------------------------
    def _cmp(
        key: str,
        treatment_key: str,
        baseline_key: str,
        label: str,
        note: str,
    ) -> dict[str, Any]:
        return _bootstrap_compare(
            e2e_by_arm[treatment_key],
            e2e_by_arm[baseline_key],
            treatment=treatment_key,
            baseline=baseline_key,
            label=label,
            note=note,
            B=config.boot,
            seed=config.seed,
        )

    comparisons: dict[str, Any] = {}
    comparisons["new_m1a_vs_t02_same_day_s0"] = _cmp(
        "new_m1a_vs_t02_same_day_s0",
        "new_m1a_addon",
        "t02_same_day_s0",
        "New M1a add-on vs same-day T02 S0 (saving_pct denominator = S0 median)",
        (
            "Treatment = new M1a add-on; baseline = T02 same-day S0. median_diff_treatment_minus_baseline "
            "= M1a - S0; saving_s = S0 - M1a; saving_pct = saving_s / S0 median * 100."
        ),
    )
    new_c = comparisons["new_m1a_vs_t02_same_day_s0"]
    new_c["median_diff_m1a_minus_s0"] = new_c["median_diff_treatment_minus_baseline"]

    comparisons["new_m1a_vs_t02_same_day_m1b"] = _cmp(
        "new_m1a_vs_t02_same_day_m1b",
        "t02_same_day_m1b",
        "new_m1a_addon",
        (
            "New M1a add-on vs same-day T02 M1b: treatment = T02 M1b, baseline = new M1a; "
            "M1a - M1b and M1b - M1a both reported; saving_s = M1a - M1b = single-delivery increment "
            "(positive = M1b faster); saving_pct denominator = M1a median"
        ),
        (
            "Treatment = T02 M1b; baseline = new M1a add-on. median_diff_treatment_minus_baseline = "
            "M1b - M1a; median_diff_baseline_minus_treatment = M1a - M1b; saving_s = M1a - M1b = "
            "single-delivery increment (positive = M1b faster). saving_pct denominator is M1a median; "
            "S0-based percentages of the increment are in decomposition.new_window."
        ),
    )
    m1b_c = comparisons["new_m1a_vs_t02_same_day_m1b"]
    m1b_c["median_diff_m1a_minus_m1b"] = m1b_c["median_diff_baseline_minus_treatment"]
    m1b_c["median_diff_m1b_minus_m1a"] = m1b_c["median_diff_treatment_minus_baseline"]
    m1b_c["single_delivery_increment_s"] = {
        "point": m1b_c["saving_s"]["point"],
        "ci95": m1b_c["saving_s"]["ci95"],
        "sign_convention": "M1a median - M1b median (positive = M1b faster)",
        "definition": "same as saving_s for this comparison: M1b - M1a diff is its negative",
    }

    comparisons["new_m1b_vs_t02_same_day_s0"] = _cmp(
        "new_m1b_vs_t02_same_day_s0",
        "t02_same_day_m1b",
        "t02_same_day_s0",
        "Same-day T02 M1b vs same-day T02 S0 (reference total saving; saving_pct denominator = S0 median)",
        (
            "Treatment = T02 M1b; baseline = T02 S0. median_diff = M1b - S0; saving_s = S0 - M1b; "
            "saving_pct = saving_s / S0 median * 100."
        ),
    )
    ref_c = comparisons["new_m1b_vs_t02_same_day_s0"]
    ref_c["median_diff_m1b_minus_s0"] = ref_c["median_diff_treatment_minus_baseline"]

    comparisons["old_t01_m1a_vs_t01_old_s0"] = _cmp(
        "old_t01_m1a_vs_t01_old_s0",
        "t01_old_m1a",
        "t01_old_s0",
        "Old T01 M1a vs old T01 S0 (old-window early-probing saving; saving_pct denominator = T01 old S0 median)",
        (
            "Treatment = old T01 M1a; baseline = old T01 S0. median_diff = M1a - S0; saving_s = "
            "S0 - M1a; saving_pct = saving_s / T01 old S0 median * 100. Old window/default; not same-day."
        ),
    )
    old_t01_c = comparisons["old_t01_m1a_vs_t01_old_s0"]
    old_t01_c["median_diff_m1a_minus_s0"] = old_t01_c["median_diff_treatment_minus_baseline"]

    comparisons["old_t02_m1b_vs_t02_old_s0"] = _cmp(
        "old_t02_m1b_vs_t02_old_s0",
        "t02_old_m1b",
        "t02_old_s0",
        "Old T02 M1b vs old T02 S0 (old-window T02 total saving; saving_pct denominator = T02 old S0 median)",
        (
            "Treatment = old T02 M1b; baseline = old T02 S0. median_diff = M1b - S0; saving_s = "
            "S0 - M1b; saving_pct = saving_s / T02 old S0 median * 100. Old window/default; n=5 S0."
        ),
    )
    old_t02_c = comparisons["old_t02_m1b_vs_t02_old_s0"]
    old_t02_c["median_diff_m1b_minus_s0"] = old_t02_c["median_diff_treatment_minus_baseline"]

    comparisons["old_t02_m1b_vs_t01_old_s0"] = _cmp(
        "old_t02_m1b_vs_t01_old_s0",
        "t02_old_m1b",
        "t01_old_s0",
        "Old T02 M1b vs old T01 S0 (cross-campaign sensitivity; saving_pct denominator = T01 old S0 median)",
        (
            "Sensitivity only: old T02 M1b (7) vs old T01 S0 (12) are different old campaigns; "
            "saving_pct denominator = T01 old S0 median."
        ),
    )
    old_t02_t01_c = comparisons["old_t02_m1b_vs_t01_old_s0"]
    old_t02_t01_c["median_diff_m1b_minus_s0"] = old_t02_t01_c["median_diff_treatment_minus_baseline"]

    comparisons["old_m1b_vs_old_m1a"] = _cmp(
        "old_m1b_vs_old_m1a",
        "t02_old_m1b",
        "t01_old_m1a",
        (
            "Old T02 M1b vs old T01 M1a (cross-window single-delivery increment): treatment = old T02 M1b, "
            "baseline = old T01 M1a; M1b - M1a and M1a - M1b both reported; saving_s = M1a - M1b "
            "(positive = M1b faster); saving_pct denominator = T01 old M1a median"
        ),
        (
            "Cross-window/cross-campaign: old T02 M1b (n=7) vs old T01 M1a (n=12). treatment = M1b, "
            "baseline = M1a; median_diff_treatment_minus_baseline = M1b - M1a; "
            "median_diff_baseline_minus_treatment = M1a - M1b; saving_s = M1a - M1b (positive = M1b faster); "
            "saving_pct denominator = T01 old M1a median."
        ),
    )
    old_m1b_m1a_c = comparisons["old_m1b_vs_old_m1a"]
    old_m1b_m1a_c["median_diff_m1b_minus_m1a"] = old_m1b_m1a_c["median_diff_treatment_minus_baseline"]
    old_m1b_m1a_c["median_diff_m1a_minus_m1b"] = old_m1b_m1a_c["median_diff_baseline_minus_treatment"]
    old_m1b_m1a_c["single_delivery_increment_s"] = {
        "point": old_m1b_m1a_c["saving_s"]["point"],
        "ci95": old_m1b_m1a_c["saving_s"]["ci95"],
        "sign_convention": "M1a median - M1b median (positive = M1b faster)",
    }

    # ---- decomposition --------------------------------------------------
    new_decomp = _bootstrap_decomposition(
        e2e_by_arm["t02_same_day_s0"],
        e2e_by_arm["new_m1a_addon"],
        e2e_by_arm["t02_same_day_m1b"],
        label="New same-day window: S0 -> M1b total, S0 -> M1a early probing, M1a -> M1b single-delivery increment",
        s0_arm="t02_same_day_s0",
        m1a_arm="new_m1a_addon",
        m1b_arm="t02_same_day_m1b",
        notes=[
            "S0 = T02 same-day real-LAN S0 (10); M1a = new add-on (10); M1b = T02 same-day real-LAN M1b (20).",
            "Identity: (S0 - M1b) = (S0 - M1a) + (M1a - M1b); holds exactly on point medians.",
            "Single-delivery increment = M1a median - M1b median (positive = M1b faster); pct_of_s0 uses S0 median as denominator.",
            "Comparison and decomposition CIs come from separate deterministic bootstrap streams "
            "(same seed/B); point estimates are identical but CI endpoints may differ slightly.",
            "Same-day but different campaigns/time blocks; not randomized/interleaved; see caveats.",
        ],
        B=config.boot,
        seed=config.seed,
    )
    old_decomp = _bootstrap_decomposition(
        e2e_by_arm["t01_old_s0"],
        e2e_by_arm["t01_old_m1a"],
        e2e_by_arm["t02_old_m1b"],
        label="Old window: old T01 S0 base; S0 -> old T02 M1b total, S0 -> old T01 M1a early probing, old T01 M1a -> old T02 M1b single-delivery increment",
        s0_arm="t01_old_s0",
        m1a_arm="t01_old_m1a",
        m1b_arm="t02_old_m1b",
        notes=[
            "Base S0 = old T01 S0 (12); M1a = old T01 M1a (12); M1b = old T02 M1b (7).",
            "Old-window analogy only: old defaults/code; M1b is from a different old campaign (T02) than S0/M1a (T01), so total/increment are cross-campaign.",
            "Alternative T02-old-S0-based total saving (T02 old M1b vs T02 old S0) is reported in comparisons.old_t02_m1b_vs_t02_old_s0.",
            "Old T01 S0->M1a saving (81.8% published) and old T02 S0->M1b saving (84.63% published) are the protocol §4 references.",
            "Comparison and decomposition CIs come from separate deterministic bootstrap streams "
            "(same seed/B); point estimates are identical but CI endpoints may differ slightly.",
        ],
        B=config.boot,
        seed=config.seed,
    )
    old_decomp["alternative_t02_old_s0_total"] = {
        "s0_arm": "t02_old_s0",
        "m1b_arm": "t02_old_m1b",
        "s0_p50_s": arms["t02_old_s0"]["e2e_quic_s"]["p50"],
        "m1b_p50_s": arms["t02_old_m1b"]["e2e_quic_s"]["p50"],
        "saving_s": comparisons["old_t02_m1b_vs_t02_old_s0"]["saving_s"]["point"],
        "saving_s_ci95": comparisons["old_t02_m1b_vs_t02_old_s0"]["saving_s"]["ci95"],
        "saving_pct": comparisons["old_t02_m1b_vs_t02_old_s0"]["saving_pct"]["point"],
        "saving_pct_ci95": comparisons["old_t02_m1b_vs_t02_old_s0"]["saving_pct"]["ci95"],
        "note": "T02 old S0 (n=5) -> T02 old M1b (n=7), same old campaign.",
    }
    # Attach S0-based percentage of the new M1a->M1b increment to the comparison.
    m1b_c["increment_pct_of_s0_from_decomposition"] = new_decomp[
        "single_delivery_increment_m1a_to_m1b"
    ]["pct_of_s0"]
    m1b_c["saving_pct_of_s0"] = {
        **new_decomp["single_delivery_increment_m1a_to_m1b"]["pct_of_s0"],
        "denominator": "S0 median",
        "denominator_arm": "t02_same_day_s0",
        "definition": "(M1a median - M1b median) / S0 median * 100 (from decomposition.new_window)",
        "note": "S0-denominated percentage of the single-delivery increment; saving_pct for this comparison uses the M1a baseline median.",
    }
    # For every vs-S0 comparison, saving_pct already has the S0 median as
    # denominator; expose the explicit S0-denominated alias for clarity.
    for _ck in (
        "new_m1a_vs_t02_same_day_s0",
        "new_m1b_vs_t02_same_day_s0",
        "old_t01_m1a_vs_t01_old_s0",
        "old_t02_m1b_vs_t02_old_s0",
        "old_t02_m1b_vs_t01_old_s0",
    ):
        _c = comparisons[_ck]
        _c["saving_pct_of_s0"] = dict(_c["saving_pct"])
    old_m1b_m1a_c["saving_pct_of_s0"] = {
        **old_decomp["single_delivery_increment_m1a_to_m1b"]["pct_of_s0"],
        "denominator": "old T01 S0 median",
        "denominator_arm": "t01_old_s0",
        "definition": "(old T01 M1a median - old T02 M1b median) / old T01 S0 median * 100 (from decomposition.old_window)",
        "note": "S0-denominated percentage of the old-window single-delivery increment; saving_pct for this comparison uses the old T01 M1a baseline median.",
    }

    decomposition = {"new_window": new_decomp, "old_window": old_decomp}

    # ---- input metadata -------------------------------------------------
    inputs_meta: dict[str, Any] = {}
    for skey, (path, _label) in sources.items():
        if skey == "m1a_addon":
            sel = {"M1a_early": addon_rows}
            ignored: dict[str, int] = {}
        elif skey == "t02_formal_real_lan":
            sel = {ARM_S0: t02_sel[ARM_S0], ARM_M1B: t02_sel[ARM_M1B]}
            ignored = t02_ignored
        elif skey == "t01_old_real_lan":
            sel = {ARM_S0: t01_sel[ARM_S0], ARM_M1A: t01_sel[ARM_M1A]}
            ignored = t01_ignored
        else:
            sel = {ARM_S0: t02_old_sel[ARM_S0], ARM_M1B: t02_old_sel[ARM_M1B]}
            ignored = t02_old_ignored
        inputs_meta[skey] = _input_meta(
            path=path,
            sha=sha_by_source[skey],
            rows=prepared_by_source[skey],
            selected=sel,
            ignored=ignored,
            expected_arms=SOURCE_EXPECTED_ARMS[skey],
            source_key=skey,
        )
        if not inputs_meta[skey]["complete"]:
            warnings.append(
                f"{skey}: row counts do not match expected "
                f"{SOURCE_EXPECTED_ARMS[skey]} (actual selected={inputs_meta[skey]['arms']}); "
                "input marked complete=false"
            )

    # ---- gates / attribution / references ------------------------------
    criteria_gates = _build_gates(
        addon_arm=arms["new_m1a_addon"],
        addon_rows=addon_rows,
        expected_n=ADDON_EXPECTED_ROUNDS,
        allow_partial=config.allow_partial,
        inputs_meta=inputs_meta,
    )
    reference_constants = _reference_constants(config.lan_summary, config.t03_summary)
    attribution = _build_attribution(
        comparisons=comparisons,
        decomposition=decomposition,
        reference_constants=reference_constants,
    )
    legacy_consistency = _legacy_consistency(arms, comparisons)

    # ---- descriptive robustness / boundary checks -----------------------
    addon_sorted = _rows_sorted(addon_rows)
    first_row = addon_sorted[0] if addon_sorted else None
    rest_rows = addon_sorted[1:]
    rest_e2e = [r["e2e"] for r in rest_rows if r["ok"] and r["e2e"] is not None]
    clock_vals = [
        r["clock_offset_ms"]
        for r in addon_sorted
        if r["clock_offset_ms"] is not None
    ]
    robustness = {
        "addon_first_round": (
            {
                "round": first_row["round"],
                "ok": first_row["ok"],
                "e2e_quic_s": _round_or_none(first_row["e2e"]),
                "early_used": first_row["early_used"],
                "p1_wire_est": first_row["p1_wire"],
            }
            if first_row is not None
            else None
        ),
        "addon_rest_rounds": {
            "n": len(rest_e2e),
            "e2e_p50_s": _round_or_none(median(rest_e2e)),
            "e2e_mean_s": _round_or_none(mean(rest_e2e)),
        },
        "addon_per_round_e2e_s": [
            {
                "round": r["round"],
                "ok": r["ok"],
                "e2e_quic_s": _round_or_none(r["e2e"]),
                "p1_wire_est": r["p1_wire"],
            }
            for r in addon_sorted
        ],
        "addon_clock_offset_ms": summarize_values(clock_vals),
        "per_round_p1": [
            {"round": r["round"], "p1_wire_est": r["p1_wire"]}
            for r in addon_sorted
        ],
        "note": (
            "Descriptive only: first-round cold-start check (round 0 vs rounds 1-9, n=1 first round), "
            "per-round e2e/P1 listing, and clock-offset summary (A minus B, ms). No formal drift or "
            "cold-start test; non-interleaved campaign/time-block caveat still applies."
        ),
    }

    # ---- parameters / summary -------------------------------------------
    parameters: dict[str, Any] = {
        "seed": config.seed,
        "bootstrap_B": config.boot,
        "bootstrap_method": (
            "within-arm independent resampling with replacement; percentile 95% CI (2.5%, 97.5%); "
            "random.Random(seed); one deterministic RNG stream per arm CI / comparison / decomposition"
        ),
        "quantile_method": "linear interpolation on sorted values, h=(n-1)*p (numpy default; matches analyze.py / t04_role_analysis.py)",
        "median_method": "standard median (average of two middle values for even n; equals quantile p=0.5)",
        "rate_wilson_z": Z95,
        "saving_pct_denominator": "S0 median for vs-S0 comparisons and decomposition; each comparison records baseline arm; M1a-vs-M1b saving_pct uses M1a median as baseline",
        "expected_arm_counts": dict(EXPECTED_ARM_COUNTS),
        "addon_expected_rounds": ADDON_EXPECTED_ROUNDS,
        "allow_partial": bool(config.allow_partial),
        "pcap_evidence_enabled": bool(pcap_enabled),
        "raw_evidence_resolution": raw_resolution,
        "attribution_thresholds": {
            "early_support_min_saving_pct": SAVING_PCT_EARLY_SUPPORT_MIN,
            "early_support_min_early_probing_share": EARLY_SHARE_SUPPORT_MIN,
            "single_delivery_dominant_max_saving_pct": SAVING_PCT_SINGLE_DELIVERY_DOMINANT_MAX,
        },
    }
    if config.generated_at is not None:
        parameters["generated_at_utc"] = config.generated_at

    summary: dict[str, Any] = {
        "schema": SCHEMA_NAME,
        "schema_version": SCHEMA_VERSION,
        "analysis": "T02-M1A-ADDON",
        "parameters": parameters,
        "inputs": inputs_meta,
        "raw_evidence": raw_meta,
        "arms": arms,
        "comparisons": comparisons,
        "decomposition": decomposition,
        "robustness": robustness,
        "reference_constants": reference_constants,
        "criteria": {
            "gates": criteria_gates["gates"],
            "overall": criteria_gates["overall"],
            "attribution": attribution,
            "legacy_consistency": legacy_consistency,
        },
        "email_accounting": _email_accounting(arms),
        "limitations": _limitations(),
        "caveats": _caveats(),
        "warnings": sorted(set(warnings)),
    }
    if config.generated_at is not None:
        summary["generated_at_utc"] = config.generated_at

    markdown = render_markdown(summary)
    return summary, markdown


# ---------------------------------------------------------------------------
# markdown rendering
# ---------------------------------------------------------------------------
def _fmt_s(value: Any, digits: int = 4) -> str:
    v = _num(value)
    return "—" if v is None else f"{v:.{digits}f}"


def _fmt_pct(value: Any, digits: int = 2) -> str:
    v = _num(value)
    return "—" if v is None else f"{v:.{digits}f}%"


def _fmt_ci(ci: Any, digits: int = 4) -> str:
    if not isinstance(ci, (list, tuple)) or len(ci) != 2:
        return "—"
    lo, hi = _num(ci[0]), _num(ci[1])
    if lo is None or hi is None:
        return "—"
    return f"[{lo:.{digits}f}, {hi:.{digits}f}]"


def _fmt_point_ci(block: Any, digits: int = 4, pct: bool = False) -> str:
    if not isinstance(block, Mapping):
        return "—"
    point = _num(block.get("point"))
    ci = block.get("ci95")
    if pct:
        p = "—" if point is None else f"{point:.2f}%"
        return f"{p} {_fmt_ci(ci, 2)}"
    p = "—" if point is None else f"{point:.{digits}f}"
    return f"{p} {_fmt_ci(ci, digits)}"


def _md_cell(value: Any) -> str:
    text = str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def _gate_observed_md(gate: Mapping[str, Any]) -> str:
    name = str(gate.get("name") or "")
    o = gate.get("observed") or {}
    if name.startswith("addon completeness"):
        return (
            f"n_total={o.get('n_total')}/{o.get('expected_n')}, "
            f"complete={o.get('complete')}, allow_partial={o.get('allow_partial')}, "
            f"parse_errors={o.get('parse_errors')}"
        )
    if name.startswith("comparison inputs completeness"):
        parts = []
        for skey in ("t02_formal_real_lan", "t01_old_real_lan", "t02_old_real_lan"):
            item = o.get(skey) or {}
            parts.append(
                f"{skey}: arms={item.get('arms')} expected={item.get('expected_arms')} "
                f"complete={item.get('complete')}"
            )
        return "; ".join(parts)
    if name == "success":
        return (
            f"n_ok={o.get('n_ok')}/{o.get('n_total')} ({_fmt_pct((o.get('success_rate') or 0) * 100)}), "
            f"Wilson95={_fmt_ci(o.get('success_wilson_95'), 4)}, threshold={o.get('threshold')}, "
            f"expected_10_of_10={o.get('expected_10_of_10')}, "
            f"failed_rounds={len(o.get('failed_rounds') or [])}, "
            f"error_codes={o.get('error_code_counts') or '{}'}"
        )
    if name.startswith("emails"):
        return (
            f"emails=2: {o.get('n_emails2')}/{o.get('n_total')} "
            f"({_fmt_pct((o.get('emails2_rate') or 0) * 100)}), total={o.get('emails_total')} "
            f"(A={o.get('emails_a_total')}, B={o.get('emails_b_total')}), "
            f"counts={o.get('per_round_counts') or '{}'}, rounds_not_2={o.get('rounds_not_2') or '[]'}"
        )
    if name.startswith("evidence.both"):
        return (
            f"both={o.get('n_both')}/{o.get('n_rows')} (threshold {o.get('threshold')}), "
            f"pcap_available={o.get('n_pcap_available')}/{o.get('n_rows')}, "
            f"source={o.get('evidence_source')}, missing={o.get('missing_rounds') or '[]'}, "
            f"pcap_missing={o.get('pcap_missing_rounds') or '[]'}, "
            f"jsonl_proxy_true={o.get('n_jsonl_proxy_true')} ({_fmt_pct((o.get('proxy_rate_total') or 0) * 100)})"
            + (f"; note={o.get('note')}" if o.get("note") else "")
        )
    if name.startswith("P1 early"):
        return (
            f"early_ok={o.get('early_ok_rounds')}, max={o.get('max_p1_per_round')}, "
            f"mean={_fmt_s(o.get('mean_p1_per_round'), 3)}, violations_ge_20={o.get('violations_ge_20') or '[]'}; "
            f"fallback_ok={o.get('fallback_ok_rounds')}, fallback_max={o.get('fallback_max_p1')}, "
            f"fallback_mean={_fmt_s(o.get('fallback_mean_p1'), 3)} (excluded from gate)"
        )
    if name.startswith("fallback rounds"):
        return (
            f"fallback_all={o.get('n_fallback_all')}, fallback_ok={o.get('n_fallback_ok')}, "
            f"rounds={o.get('rounds') or '[]'}, fallback_p1={o.get('fallback_p1')}"
        )
    if name.startswith("early path"):
        return (
            f"early_ok={o.get('n_ok_early')}/{o.get('n_ok')} (rate_ok={o.get('rate_ok')}, "
            f"threshold={o.get('threshold')}, expected_10_of_10={o.get('expected_10_of_10')}), "
            f"early_all={o.get('n_early_all')}, early_evidence_ok={o.get('n_ok_early_evidence')}, "
            f"fallback_ok={o.get('fallback_ok')}, rounds={o.get('rounds') or '[]'}, "
            f"excluded_rounds={o.get('excluded_rounds') or '[]'}"
        )
    return _md_cell(json.dumps(o, ensure_ascii=False, sort_keys=True))


def render_markdown(summary: Mapping[str, Any]) -> str:
    """Render a readable Chinese/English Markdown summary (deterministic)."""
    S = summary
    params = S["parameters"]
    arms = S["arms"]
    comparisons = S["comparisons"]
    decomposition = S["decomposition"]
    new_dec = decomposition["new_window"]
    old_dec = decomposition["old_window"]
    criteria = S["criteria"]
    gates = criteria["gates"]
    overall = criteria["overall"]
    attribution = criteria["attribution"]
    refs = S["reference_constants"]
    addon = arms["new_m1a_addon"]
    s0 = arms["t02_same_day_s0"]
    m1b = arms["t02_same_day_m1b"]
    cmp_s0 = comparisons["new_m1a_vs_t02_same_day_s0"]
    cmp_m1b = comparisons["new_m1a_vs_t02_same_day_m1b"]

    L: list[str] = []
    L.append("# T02-M1A-ADDON 分析摘要 / Analysis Summary")
    L.append("")
    L.append(
        "> 对象 / Scope: 新默认真实邮箱 M1a 早探测 add-on（T02-M1A-ADDON，10 轮，163→126，"
        "real-LAN + real mail），对照同日 T02 formal real-LAN S0/M1b 与旧窗口 T01 M1a / T02 M1b。"
    )
    L.append(
        f"> schema: `{S['schema']}` `{S['schema_version']}`；bootstrap B={params['bootstrap_B']}，"
        f"seed={params['seed']}；分位数方法={params['quantile_method']}。"
    )
    if S.get("generated_at_utc"):
        L.append(f"> generated_at_utc: `{S['generated_at_utc']}`")
    L.append(
        "> 描述性统计（不设 p 值）；**saving_pct 分母约定**：vs-S0 对比与分解中的 saving_pct 均以 "
        "S0 中位数为分母；M1a vs M1b 对比中 treatment=M1b、baseline=M1a，该对比的 saving_pct 分母为 "
        "M1a 中位数（单投递增量），其 S0 分母百分比见分解。"
    )
    L.append("")

    # ---- 1. key findings -------------------------------------------------
    L.append("## 1. 结论速览 / Key findings")
    L.append("")
    L.append(
        f"- **新 M1a add-on 完整性**: n={addon['n_total']}，成功 {addon['n_ok']}/{addon['n_total']}"
        f"（{_fmt_pct((addon['success_rate'] or 0) * 100)}），emails=2 为 "
        f"{addon['emails']['emails2_n']}/{addon['n_total']}，成功轮 early 路径 "
        f"{addon['early_path']['n_ok_early']}/{addon['n_ok']}，evidence.both "
        f"{addon['evidence']['n_both']}/{addon['n_total']}（pcap available "
        f"{addon['evidence']['n_pcap_available']}/{addon['n_total']}），early P1 max="
        f"{addon['p1']['early']['max']}，mean={_fmt_s(addon['p1']['early']['mean'], 3)}。"
    )
    L.append(
        f"- **新 M1a e2e QUIC P50**: {_fmt_s(addon['e2e_quic_s']['p50'])} s "
        f"(95% bootstrap CI {_fmt_ci(addon['e2e_quic_s']['boot_median_ci95'])}；"
        f"P95={_fmt_s(addon['e2e_quic_s']['p95'])}，min–max={_fmt_s(addon['e2e_quic_s']['min'])}–"
        f"{_fmt_s(addon['e2e_quic_s']['max'])}，mean={_fmt_s(addon['e2e_quic_s']['mean'])}，n={addon['e2e_quic_s']['n']})."
    )
    L.append(
        f"- **新 M1a vs 同日 T02 S0**（S0 P50={_fmt_s(s0['e2e_quic_s']['p50'])} s，n={s0['e2e_quic_s']['n']}）: "
        f"`saving_s = S0 P50 − M1a P50 = {_fmt_s(cmp_s0['saving_s']['point'])} s` "
        f"(CI {_fmt_ci(cmp_s0['saving_s']['ci95'])})；"
        f"`saving_pct = saving_s / S0 P50 = {_fmt_pct(cmp_s0['saving_pct']['point'])}` "
        f"(CI {_fmt_ci(cmp_s0['saving_pct']['ci95'], 2)})；"
        f"median diff M1a−S0 = {_fmt_s(cmp_s0['median_diff_treatment_minus_baseline']['point'])} s "
        f"(CI {_fmt_ci(cmp_s0['median_diff_treatment_minus_baseline']['ci95'])})。"
    )
    L.append(
        f"- **新 M1a vs 同日 T02 M1b**（M1b P50={_fmt_s(m1b['e2e_quic_s']['p50'])} s，n={m1b['e2e_quic_s']['n']}）: "
        f"`M1a − M1b = {_fmt_s(cmp_m1b['median_diff_m1a_minus_m1b']['point'])} s` "
        f"(CI {_fmt_ci(cmp_m1b['median_diff_m1a_minus_m1b']['ci95'])})；"
        f"`M1b − M1a = {_fmt_s(cmp_m1b['median_diff_m1b_minus_m1a']['point'])} s` "
        f"(CI {_fmt_ci(cmp_m1b['median_diff_m1b_minus_m1a']['ci95'])})；"
        f"**单投递增量（正=M1b 更快）** = {_fmt_s(cmp_m1b['single_delivery_increment_s']['point'])} s "
        f"(CI {_fmt_ci(cmp_m1b['single_delivery_increment_s']['ci95'])})；"
        f"占 S0 {_fmt_pct((cmp_m1b.get('increment_pct_of_s0_from_decomposition') or {}).get('point'))}。"
    )
    L.append(
        f"- **分解（新同日窗口）**: S0→M1b 总省幅 = {_fmt_point_ci(new_dec['total_saving_s0_to_m1b'], 4)} s "
        f"(占 S0 {_fmt_point_ci(new_dec['total_saving_s0_to_m1b']['pct_of_s0'], 2, pct=True)})；"
        f"S0→M1a 早探测省幅 = {_fmt_point_ci(new_dec['early_probing_saving_s0_to_m1a'], 4)} s "
        f"(占 S0 {_fmt_point_ci(new_dec['early_probing_saving_s0_to_m1a']['pct_of_s0'], 2, pct=True)})；"
        f"M1a→M1b 单投递增量 = {_fmt_point_ci(new_dec['single_delivery_increment_m1a_to_m1b'], 4)} s "
        f"(占 S0 {_fmt_point_ci(new_dec['single_delivery_increment_m1a_to_m1b']['pct_of_s0'], 2, pct=True)}，"
        f"占 M1a {_fmt_point_ci(new_dec['single_delivery_increment_m1a_to_m1b']['pct_of_m1a'], 2, pct=True)})；"
        f"early-probing share = {_fmt_s(new_dec['early_probing_share']['point'], 4)} "
        f"(CI {_fmt_ci(new_dec['early_probing_share']['ci95'], 4)})。"
    )
    L.append(
        f"- **归因判据（描述性）**: `{attribution['status']}` — {attribution['reason']}。"
    )
    L.append(
        f"- **完整性 gates**: 总体 `{overall['status']}`；PASS={overall['n_pass']}/{overall['n_hard_gates']}，"
        f"FAIL={overall['n_fail']}，INSUFFICIENT={overall['n_insufficient']}；"
        f"failed={overall['hard_failures'] or '[]'}，insufficient={overall['insufficient'] or '[]'}。"
    )
    L.append(
        "- **重要 caveat**: 新 M1a 与 T02 S0/M1b 同日但不同 campaign/时段、非随机交错；"
        "单投递增量含时段/队列漂移，不能全部归因于机制；旧窗口为旧默认/跨 campaign 类比。"
    )
    L.append("")

    # ---- 2. inputs & parameters -----------------------------------------
    L.append("## 2. 输入与参数 / Inputs & parameters")
    L.append("")
    L.append("| Input | Path | Rows (selected/expected) | Arms | Complete | SHA-256 (first 16) |")
    L.append("|---|---|---:|---|---|---|")
    for skey in ("m1a_addon", "t02_formal_real_lan", "t01_old_real_lan", "t02_old_real_lan"):
        inp = S["inputs"][skey]
        arm_str = ", ".join(f"{k}={v}" for k, v in sorted(inp["arms"].items()))
        L.append(
            f"| {_md_cell(inp['label'])} | `{_md_cell(inp['path'])}` | "
            f"{inp['n_selected']}/{inp['expected_total']} | {_md_cell(arm_str)} | "
            f"{inp['complete']} | `{inp['sha256'][:16]}` |"
        )
    L.append("")
    L.append(
        f"- **Bootstrap**: B={params['bootstrap_B']}，seed={params['seed']}；"
        f"{params['bootstrap_method']}。"
    )
    L.append(
        f"- **Raw pcap evidence**: enabled={params['pcap_evidence_enabled']}，"
        f"resolution={params['raw_evidence_resolution']}；"
        f"applicable rounds={S['raw_evidence']['applicable_rows']}，"
        f"pcap available={S['raw_evidence']['pcap_rounds_available']}，"
        f"source={S['raw_evidence']['evidence_source_overall']}。"
    )
    L.append(
        f"- **Expected counts**: {json.dumps(params['expected_arm_counts'], ensure_ascii=False, sort_keys=True)}；"
        f"add-on allow_partial={params['allow_partial']}。"
    )
    L.append("")

    # ---- 3. per-arm summaries -------------------------------------------
    L.append("## 3. 各臂摘要 / Per-arm summaries")
    L.append("")
    L.append(
        "| Arm | n (ok/total) | Success | Emails total (A/B) | e2e P50 [95% CI] | P95 | min–max | mean | "
        "hop1 P50 | hop2 P50 | early/fallback ok | P1 early max/mean | P1 all max/mean | evidence.both | errors |"
    )
    L.append("|---|---:|---:|---|---:|---:|---|---:|---:|---:|---|---:|---|---:|---|")
    for key, _, _, _ in ARM_DEFS:
        a = arms[key]
        ev = a["evidence"]
        ev_str = (
            f"{ev['n_both']}/{ev['n_rows']} ({ev['source']})"
            if ev["applicable"]
            else "n/a (S0)"
        )
        err_str = ", ".join(f"{k}:{v}" for k, v in a["error_code_counts"].items()) or "—"
        L.append(
            f"| `{key}`<br>{_md_cell(a['label'])} | {a['n_ok']}/{a['n_total']} | "
            f"{_fmt_pct((a['success_rate'] or 0) * 100)} | {a['emails']['total']} "
            f"({a['emails']['a_total']}/{a['emails']['b_total']}) | "
            f"{_fmt_s(a['e2e_quic_s']['p50'])} {_fmt_ci(a['e2e_quic_s']['boot_median_ci95'])} | "
            f"{_fmt_s(a['e2e_quic_s']['p95'])} | "
            f"{_fmt_s(a['e2e_quic_s']['min'])}–{_fmt_s(a['e2e_quic_s']['max'])} | "
            f"{_fmt_s(a['e2e_quic_s']['mean'])} | {_fmt_s(a['hop1_s']['p50'])} | "
            f"{_fmt_s(a['hop2_s']['p50'])} | "
            f"{a['early_path']['n_ok_early']}/{a['fallback']['n_ok']} | "
            f"{'—' if a['p1']['early']['max'] is None else a['p1']['early']['max']}/"
            f"{_fmt_s(a['p1']['early']['mean'], 3)} | "
            f"{'—' if a['p1']['per_round_total']['max'] is None else a['p1']['per_round_total']['max']}/"
            f"{_fmt_s(a['p1']['per_round_total']['mean'], 3)} | "
            f"{ev_str} | {_md_cell(err_str)} |"
        )
    L.append("")
    L.append(
        "Notes: e2e = A `bound` → client QUIC TLS complete (same definition as T01/T02); only ok rows "
        "enter e2e/hop summaries; emails/evidence/P1 counts cover all rows; `evidence.both` for S0 is n/a. "
        "P1 all max/mean includes fallback/S0 rows (S0 probe train grows with hop2; report only)."
    )
    L.append("")

    # ---- 4. comparisons --------------------------------------------------
    L.append("## 4. 对比 / Comparisons")
    L.append("")
    L.append(
        "| Comparison | Treatment / Baseline (n) | Medians T / B (s) | Diff T−B (95% CI) | "
        "Saving_s (95% CI) | Saving_pct (95% CI; denominator) | Note |"
    )
    L.append("|---|---|---|---:|---:|---:|---|")
    cmp_order = (
        "new_m1a_vs_t02_same_day_s0",
        "new_m1a_vs_t02_same_day_m1b",
        "new_m1b_vs_t02_same_day_s0",
        "old_t01_m1a_vs_t01_old_s0",
        "old_t02_m1b_vs_t02_old_s0",
        "old_t02_m1b_vs_t01_old_s0",
        "old_m1b_vs_old_m1a",
    )
    for ck in cmp_order:
        c = comparisons[ck]
        denom = c["saving_pct"].get("denominator_arm")
        s0_pct = c.get("saving_pct_of_s0") or {}
        s0_note = ""
        if s0_pct and s0_pct.get("denominator_arm") != denom:
            s0_note = (
                f" S0-denominated saving_pct_of_s0 = "
                f"{_fmt_point_ci(s0_pct, 2, pct=True)}."
            )
        L.append(
            f"| `{ck}` | {c['treatment']} / {c['baseline']} "
            f"({c['n_treatment']}/{c['n_baseline']}) | "
            f"{_fmt_s(c['median_treatment_s'])} / {_fmt_s(c['median_baseline_s'])} | "
            f"{_fmt_point_ci(c['median_diff_treatment_minus_baseline'], 4)} | "
            f"{_fmt_point_ci(c['saving_s'], 4)} | "
            f"{_fmt_point_ci(c['saving_pct'], 2, pct=True)} ({denom}) | "
            f"{_md_cell(c['note'] + s0_note)} |"
        )
    L.append("")
    L.append(
        "Labeling: `saving_s` = baseline median − treatment median (positive = treatment faster); "
        "`saving_pct` = saving_s / baseline median × 100. For `new_m1a_vs_t02_same_day_m1b`, "
        "treatment=T02 M1b, baseline=new M1a: `median_diff_treatment_minus_baseline = M1b−M1a`, "
        "`median_diff_baseline_minus_treatment = M1a−M1b`, and `saving_s = M1a−M1b` = single-delivery "
        "increment (positive = M1b faster). Its saving_pct denominator is the M1a median; the S0-based "
        "percentage of this increment is also exposed as `saving_pct_of_s0` (and in the decomposition). "
        "For old M1b vs old M1a: "
        "treatment=old T02 M1b, baseline=old T01 M1a; `M1b−M1a` and `M1a−M1b` are both reported."
    )
    L.append("")

    # ---- 5. decomposition ------------------------------------------------
    L.append("## 5. 分解 / Decomposition")
    L.append("")
    L.append(
        "`S0→M1b 总省幅 = S0→M1a（早探测）+ M1a→M1b（单投递增量）`；"
        "`early-probing share = (S0−M1a)/(S0−M1b)`；S0-based 百分比均以 S0 中位数为分母。"
    )
    L.append("")
    L.append("| Window | S0 P50 | M1a P50 | M1b P50 | Total S0→M1b | Early-probing S0→M1a | Single-delivery increment M1a→M1b | Early-probing share |")
    L.append("|---|---:|---:|---:|---|---|---|---:|")
    for wkey, wlabel in (("new_window", "New same-day"), ("old_window", "Old window (T01 S0 base)")):
        d = decomposition[wkey]
        p = d["e2e_p50_s"]
        L.append(
            f"| {wlabel} | {_fmt_s(p['s0'])} | {_fmt_s(p['m1a'])} | {_fmt_s(p['m1b'])} | "
            f"{_fmt_point_ci(d['total_saving_s0_to_m1b'], 4)} s; "
            f"{_fmt_point_ci(d['total_saving_s0_to_m1b']['pct_of_s0'], 2, pct=True)} of S0 | "
            f"{_fmt_point_ci(d['early_probing_saving_s0_to_m1a'], 4)} s; "
            f"{_fmt_point_ci(d['early_probing_saving_s0_to_m1a']['pct_of_s0'], 2, pct=True)} of S0 | "
            f"{_fmt_point_ci(d['single_delivery_increment_m1a_to_m1b'], 4)} s; "
            f"{_fmt_point_ci(d['single_delivery_increment_m1a_to_m1b']['pct_of_s0'], 2, pct=True)} of S0; "
            f"{_fmt_point_ci(d['single_delivery_increment_m1a_to_m1b']['pct_of_m1a'], 2, pct=True)} of M1a | "
            f"{_fmt_point_ci(d['early_probing_share'], 4)} |"
        )
    L.append("")
    L.append(
        f"- New window identity check: `S0−M1b = {_fmt_s(new_dec['identity_check']['total_saving_s'])} s` vs "
        f"`(S0−M1a)+(M1a−M1b) = {_fmt_s(new_dec['identity_check']['early_plus_increment_s'])} s`；"
        f"holds={new_dec['identity_check']['holds']}。"
    )
    L.append(
        f"- Old window identity check: `S0−M1b = {_fmt_s(old_dec['identity_check']['total_saving_s'])} s` vs "
        f"`(S0−M1a)+(M1a−M1b) = {_fmt_s(old_dec['identity_check']['early_plus_increment_s'])} s`；"
        f"holds={old_dec['identity_check']['holds']}。"
    )
    alt = old_dec["alternative_t02_old_s0_total"]
    L.append(
        f"- Old window T02-S0-based total: old T02 S0 P50={_fmt_s(alt['s0_p50_s'])} s → old T02 M1b "
        f"P50={_fmt_s(alt['m1b_p50_s'])} s: saving_s={_fmt_s(alt['saving_s'])} s "
        f"(CI {_fmt_ci(alt['saving_s_ci95'])}), saving_pct={_fmt_pct(alt['saving_pct'])} "
        f"(CI {_fmt_ci(alt['saving_pct_ci95'], 2)})。"
    )
    for nline in new_dec.get("notes", []):
        L.append(f"- New window note: {nline}")
    for nline in old_dec.get("notes", []):
        L.append(f"- Old window note: {nline}")
    L.append("")

    # ---- 6. criteria / gates --------------------------------------------
    L.append("## 6. 判据与 gates / Criteria & gates")
    L.append("")
    L.append("| Gate | Hard | Status | Observed | Requirement |")
    L.append("|---|---|---|---|---|")
    for g in gates:
        L.append(
            f"| {_md_cell(g['name'])} | {g['hard']} | **{g['status']}** | "
            f"{_md_cell(_gate_observed_md(g))} | {_md_cell(g['requirement'])} |"
        )
    L.append("")
    L.append(
        f"**Overall**: `{overall['status']}` — PASS={overall['n_pass']}，FAIL={overall['n_fail']}，"
        f"INSUFFICIENT={overall['n_insufficient']}，hard_failures={overall['hard_failures'] or '[]'}，"
        f"insufficient={overall['insufficient'] or '[]'}。{overall['note']}"
    )
    L.append("")
    L.append("### 归因判据（描述性，不设 p 值） / Attribution")
    L.append("")
    L.append(f"- **Status**: `{attribution['status']}`")
    L.append(f"- **Reason**: {attribution['reason']}")
    L.append(
        f"- **Criteria**: {attribution['criteria']}"
    )
    ao = attribution["observed"]
    L.append(
        f"- **Observed**: new M1a saving vs T02 S0 = {_fmt_pct(ao['new_m1a_saving_pct_vs_t02_s0'])} "
        f"({_fmt_s(ao['new_m1a_saving_vs_t02_s0_s'])} s)；early-probing share = "
        f"{_fmt_s(ao['early_probing_share'], 4)} (CI {_fmt_ci(ao['early_probing_share_ci95'], 4)})；"
        f"M1a−M1b = {_fmt_s(ao['median_diff_m1a_minus_m1b_s'])} s；M1b−M1a = "
        f"{_fmt_s(ao['median_diff_m1b_minus_m1a_s'])} s；single-delivery increment = "
        f"{_fmt_s(ao['single_delivery_increment_m1a_minus_m1b_s'])} s "
        f"(CI {_fmt_ci(ao['single_delivery_increment_ci95'])})，sign={attribution['single_delivery_increment']['sign']}。"
    )
    L.append(
        f"- **Single-delivery increment note**: {attribution['single_delivery_increment']['note']}"
    )
    L.append(
        f"- **Context**: old increment (T01 M1a→T02 M1b) = "
        f"{_fmt_s(attribution['context']['old_window_increment_m1a_minus_m1b_s'])} s；"
        f"new LAN reference increment (M1a→M1b) = "
        f"{_fmt_s(attribution['context']['lan_reference_increment_m1a_minus_m1b_s'])} s（机制参考，非真实邮箱）。"
    )
    L.append("")
    rob = S.get("robustness") or {}
    fr = rob.get("addon_first_round") or {}
    rr = rob.get("addon_rest_rounds") or {}
    co = rob.get("addon_clock_offset_ms") or {}
    L.append("### 稳健性边界（描述性） / Robustness notes")
    L.append("")
    L.append(
        f"- 冷启动检查 / first-round check: round {fr.get('round')} e2e={_fmt_s(fr.get('e2e_quic_s'))} s "
        f"(ok={fr.get('ok')}, early_used={fr.get('early_used')})；rounds 1–9 "
        f"(n={rr.get('n')}) e2e P50={_fmt_s(rr.get('e2e_p50_s'))} s，mean={_fmt_s(rr.get('e2e_mean_s'))} s。"
        " 仅描述性；首轮 n=1，无正式冷启动检验。"
    )
    L.append(
        f"- 时钟偏差 / clock offset (A−B, ms): n={co.get('n')}, min={_fmt_s(co.get('min'), 3)}, "
        f"P50={_fmt_s(co.get('p50'), 3)}, max={_fmt_s(co.get('max'), 3)}；每轮值见 JSON `arms.new_m1a_addon.per_round[].clock_offset_ms` 与 `robustness`。"
        " e2e 口径为 A 时钟 bound→QUIC 完成，时钟同步由 per_round udp_ntp 测量；未做正式 drift 检验。"
    )
    L.append(
        f"- 每轮 e2e/P1 已列于 JSON `robustness.addon_per_round_e2e_s` / `arms.new_m1a_addon.per_round`；"
        "失败/fallback 轮保留在分母并单列（见上表）。"
    )
    L.append("")

    # ---- 7. reference constants -----------------------------------------
    L.append("## 7. 受控 LAN/T03 参考常数 / Reference constants (context only)")
    L.append("")
    lan = refs["lan"]
    t03 = refs["t03"]
    L.append("| Reference | S0 P50 (s) | M1a P50 (s) | M1b P50 (s) | n per arm (S0/M1a/M1b) | Source / note |")
    L.append("|---|---:|---:|---:|---|---|")
    lan_n = lan.get("n_per_arm") or {}
    t03_n = t03.get("n_per_arm") or {}
    L.append(
        f"| {_md_cell(lan.get('label'))} | {_fmt_s((lan.get('e2e_p50_s') or {}).get('s0'))} | "
        f"{_fmt_s((lan.get('e2e_p50_s') or {}).get('m1a'))} | {_fmt_s((lan.get('e2e_p50_s') or {}).get('m1b'))} | "
        f"{lan_n.get('s0')}/{lan_n.get('m1a')}/{lan_n.get('m1b')} | "
        f"{_md_cell(lan.get('source'))}；{_md_cell(lan.get('note'))} |"
    )
    L.append(
        f"| {_md_cell(t03.get('label'))} | {_fmt_s((t03.get('e2e_p50_s') or {}).get('s0'))} | "
        f"{_fmt_s((t03.get('e2e_p50_s') or {}).get('m1a'))} | {_fmt_s((t03.get('e2e_p50_s') or {}).get('m1b'))} | "
        f"{t03_n.get('s0')}/{t03_n.get('m1a')}/{t03_n.get('m1b')} | "
        f"{_md_cell(t03.get('source'))}；hop1 P50={_fmt_s(t03.get('hop1_p50_s'))} s；{_md_cell(t03.get('note'))} |"
    )
    L.append("")
    L.append(
        f"- LAN total saving S0→M1b={_fmt_s(refs.get('lan_total_saving_s0_to_m1b_s'))} s；"
        f"LAN increment M1a−M1b={_fmt_s(refs.get('lan_increment_m1a_minus_m1b_s'))} s；"
        f"T03 A-reachable M1a−M1b={_fmt_s(refs.get('t03_a_reachable_m1a_minus_m1b_s'))} s。"
    )
    L.append(f"- {refs.get('usage_note')}")
    L.append("")

    # ---- 8. email accounting --------------------------------------------
    L.append("## 8. 邮件计数 / Email accounting")
    L.append("")
    ea = S["email_accounting"]
    L.append("| Item | Real emails |")
    L.append("|---|---:|")
    L.append(f"| New M1a add-on (expected {ea['m1a_addon_expected_real_emails']}) | {ea['m1a_addon_real_emails']} |")
    L.append(f"| T02 formal real-LAN (S0 10×2 + M1b 20×1) | {ea['t02_formal_real_lan_emails']} |")
    L.append(f"| Old T01 real-LAN subset (S0 12×2 + M1a 12×2) | {ea['old_t01_real_lan_emails']} |")
    L.append(f"| Old T02 real-LAN subset (S0 5×2 + M1b 7×1) | {ea['old_t02_real_lan_emails']} |")
    L.append(f"| Sum of four input JSONLs | {ea['sum_four_inputs_real_emails']} |")
    L.append("")
    L.append(f"- {ea['note']}")
    L.append("")

    # ---- 9. legacy consistency ------------------------------------------
    lc = criteria.get("legacy_consistency") or {}
    L.append("## 9. 与既有冻结摘要的一致性核对 / Legacy consistency (INFO)")
    L.append("")
    L.append(f"- {lc.get('note')}")
    L.append(
        f"- all_p50_match={lc.get('all_p50_match')}，all_saving_pct_match={lc.get('all_saving_pct_match')}"
    )
    for ck in lc.get("checks") or []:
        metric = ck.get("metric")
        if metric == "e2e_quic_s.p50":
            L.append(
                f"- `{ck['arm']}` e2e P50: published={_fmt_s(ck['published'], 6)} s, "
                f"recomputed={_fmt_s(ck['recomputed'], 6)} s, |diff|={ck['abs_diff']}, matches={ck['matches']}"
            )
        else:
            L.append(
                f"- `{ck['comparison']}` saving_pct: published={_fmt_pct(ck['published'])}, "
                f"recomputed={_fmt_pct(ck['recomputed'])}, |diff|={ck['abs_diff']}, matches={ck['matches']}"
            )
    L.append("")

    # ---- 10. caveats & limitations --------------------------------------
    L.append("## 10. 局限与注意事项 / Limitations & caveats")
    L.append("")
    L.append("### Caveats")
    for c in S["caveats"]:
        L.append(f"- {c}")
    L.append("")
    L.append("### Limitations")
    for item in S["limitations"]:
        L.append(f"- {item}")
    L.append("")
    if S.get("warnings"):
        L.append("### Warnings")
        for w in S["warnings"]:
            L.append(f"- {w}")
        L.append("")

    # ---- 11. reproduce ---------------------------------------------------
    L.append("## 11. 复现 / Reproduce")
    L.append("")
    L.append(
        "Deterministic by default (no timestamp unless `--generated-at` is given). "
        "Typical invocation (archive paths are the CLI defaults):"
    )
    L.append("")
    L.append("```bash")
    L.append(
        "python experiments/b1/t02_m1a_addon_analyze.py \\\n"
        "  --m1a-addon \"$T02/data/T02_m1a_rounds_formal_real_lan_addon.jsonl\" \\\n"
        "  --t02-real-lan \"$T02/data/T02_m1b_rounds_formal_real_lan.jsonl\" \\\n"
        "  --t01-real-lan \"$T01/data/T01_m1a_rounds_real_lan.jsonl\" \\\n"
        "  --t02-old-real-lan \"$T02/data/T02_m1b_rounds_real_lan.jsonl\" \\\n"
        "  --out-dir \"$T02/derived/formal/m1a_addon\" \\\n"
        "  --seed 20261225 --boot 10000"
    )
    L.append("```")
    L.append("")
    L.append(
        "Raw pcap evidence is auto-resolved from `<raw-archive>/{T02,T01}` via "
        "`derived.raw_secret_files`; pass `--raw-dir DIR` to override or `--no-pcap-evidence` to "
        "disable pcap parsing (evidence gate then INSUFFICIENT with JSONL proxy). Optional "
        "`--lan-summary PATH` / `--t03-summary PATH` override the documented reference constants. "
        "Use `--allow-partial` only to inspect an unfinished add-on; it marks the summary INCOMPLETE."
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
        raise AnalysisError(f"cannot write output {path}: {exc}") from exc


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=(
            "T02-M1A-ADDON analysis: new-default real-mail M1a early-probe add-on vs same-day "
            "T02 S0/M1b and old T01/T02 real-LAN; deterministic bootstrap, gates, JSON/MD summary. "
            "Read-only inputs; stdlib only."
        )
    )
    p.add_argument(
        "--m1a-addon",
        dest="m1a_addon",
        default=str(DEFAULT_M1A_ADDON),
        metavar="PATH",
        help=f"new M1a add-on JSONL (default: {DEFAULT_M1A_ADDON})",
    )
    p.add_argument(
        "--t02-real-lan",
        dest="t02_real_lan",
        default=str(DEFAULT_T02_REAL_LAN),
        metavar="PATH",
        help=f"T02 formal real-LAN JSONL, S0 10 + M1b 20 (default: {DEFAULT_T02_REAL_LAN})",
    )
    p.add_argument(
        "--t01-real-lan",
        dest="t01_real_lan",
        default=str(DEFAULT_T01_REAL_LAN),
        metavar="PATH",
        help=f"old T01 real-LAN JSONL, S0 12 + M1a 12 (default: {DEFAULT_T01_REAL_LAN})",
    )
    p.add_argument(
        "--t02-old-real-lan",
        dest="t02_old_real_lan",
        default=str(DEFAULT_T02_OLD_REAL_LAN),
        metavar="PATH",
        help=f"old T02 real-LAN JSONL, S0 5 + M1b 7 (default: {DEFAULT_T02_OLD_REAL_LAN})",
    )
    p.add_argument(
        "--out-dir",
        dest="out_dir",
        default=str(DEFAULT_OUT_DIR),
        metavar="DIR",
        help=f"output directory for {OUT_JSON_NAME} and {OUT_MD_NAME} (default: {DEFAULT_OUT_DIR})",
    )
    p.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_SEED,
        help=f"bootstrap seed (default {DEFAULT_SEED})",
    )
    p.add_argument(
        "--boot",
        "--bootstrap-b",
        dest="boot",
        type=int,
        default=DEFAULT_BOOT,
        help=f"bootstrap resamples B (default {DEFAULT_BOOT})",
    )
    p.add_argument(
        "--raw-dir",
        dest="raw_dirs",
        action="append",
        default=[],
        metavar="DIR",
        help=(
            "optional raw pcap root(s) for evidence.both; repeatable. When omitted, "
            "auto-resolves via derived.raw_secret_files under <raw-archive>/{T02,T01}"
        ),
    )
    p.add_argument(
        "--no-pcap-evidence",
        dest="no_pcap_evidence",
        action="store_true",
        help="skip optional pcap parsing; evidence.both=null and JSONL proxy reported separately",
    )
    p.add_argument(
        "--allow-partial",
        dest="allow_partial",
        action="store_true",
        help="allow add-on input with fewer than 10 rows (summary marked INCOMPLETE/INSUFFICIENT)",
    )
    p.add_argument(
        "--generated-at",
        dest="generated_at",
        default=None,
        metavar="TS",
        help=(
            "optional fixed timestamp string written to generated_at_utc; omit for deterministic "
            "output; 'auto' uses current UTC time"
        ),
    )
    p.add_argument(
        "--lan-summary",
        dest="lan_summary",
        default=None,
        metavar="PATH",
        help="optional LAN summary JSON overriding the documented LAN reference constants",
    )
    p.add_argument(
        "--t03-summary",
        dest="t03_summary",
        default=None,
        metavar="PATH",
        help="optional T03 summary JSON overriding the documented T03 A-reachable reference constants",
    )
    p.add_argument(
        "--quiet",
        action="store_true",
        help="suppress stdout summary (warnings still go to stderr)",
    )
    return p


def _config_from_args(args: argparse.Namespace) -> AnalysisConfig:
    if args.boot <= 0:
        raise AnalysisError(f"--boot must be > 0, got {args.boot}")
    raw_dirs = [Path(p).expanduser() for p in (args.raw_dirs or [])]
    for rd in raw_dirs:
        if not rd.exists():
            raise AnalysisError(f"--raw-dir does not exist: {rd}")
    lan_summary = Path(args.lan_summary).expanduser() if args.lan_summary else None
    t03_summary = Path(args.t03_summary).expanduser() if args.t03_summary else None
    return AnalysisConfig(
        m1a_addon=Path(args.m1a_addon).expanduser(),
        t02_real_lan=Path(args.t02_real_lan).expanduser(),
        t01_real_lan=Path(args.t01_real_lan).expanduser(),
        t02_old_real_lan=Path(args.t02_old_real_lan).expanduser(),
        out_dir=Path(args.out_dir).expanduser(),
        seed=int(args.seed),
        boot=int(args.boot),
        raw_dirs=raw_dirs,
        no_pcap_evidence=bool(args.no_pcap_evidence),
        allow_partial=bool(args.allow_partial),
        generated_at=_resolve_generated_at(args.generated_at),
        lan_summary=lan_summary,
        t03_summary=t03_summary,
    )


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        config = _config_from_args(args)
        summary, markdown = build_summary(config)
        json_path = config.out_dir / OUT_JSON_NAME
        md_path = config.out_dir / OUT_MD_NAME
        json_text = json.dumps(
            summary, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False
        ) + "\n"
        _write_text_atomic(json_path, json_text)
        _write_text_atomic(md_path, markdown)
    except AnalysisError as exc:
        print(f"[t02_m1a_addon_analyze] ERROR: {exc}", file=sys.stderr)
        return 2
    except (ValueError, TypeError, OSError) as exc:
        print(
            f"[t02_m1a_addon_analyze] ERROR: {type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        return 2

    for w in summary.get("warnings", []):
        print(f"[t02_m1a_addon_analyze] WARNING: {w}", file=sys.stderr)
    if not args.quiet:
        addon = summary["arms"]["new_m1a_addon"]
        s0 = summary["arms"]["t02_same_day_s0"]
        m1b = summary["arms"]["t02_same_day_m1b"]
        cmp_s0 = summary["comparisons"]["new_m1a_vs_t02_same_day_s0"]
        cmp_m1b = summary["comparisons"]["new_m1a_vs_t02_same_day_m1b"]
        new_dec = summary["decomposition"]["new_window"]
        overall = summary["criteria"]["overall"]
        print(
            "[t02_m1a_addon_analyze] inputs: "
            + ", ".join(
                f"{k}={S['n_selected']} rows"
                for k, S in summary["inputs"].items()
            )
        )
        print(
            f"[t02_m1a_addon_analyze] addon: n={addon['n_total']}, ok={addon['n_ok']}, "
            f"emails={addon['emails']['total']} (a={addon['emails']['a_total']}, b={addon['emails']['b_total']}), "
            f"evidence.both={addon['evidence']['n_both']}/{addon['n_total']} "
            f"(pcap={addon['evidence']['n_pcap_available']}/{addon['n_total']}), "
            f"P1 early max={addon['p1']['early']['max']}"
        )
        print(
            f"[t02_m1a_addon_analyze] e2e P50: addon={addon['e2e_quic_s']['p50']} s "
            f"(CI {addon['e2e_quic_s']['boot_median_ci95']}), same-day S0={s0['e2e_quic_s']['p50']} s, "
            f"same-day M1b={m1b['e2e_quic_s']['p50']} s"
        )
        print(
            f"[t02_m1a_addon_analyze] M1a vs S0: saving_s={cmp_s0['saving_s']['point']} s "
            f"(CI {cmp_s0['saving_s']['ci95']}), saving_pct={cmp_s0['saving_pct']['point']}% "
            f"(CI {cmp_s0['saving_pct']['ci95']}, denominator=S0 median)"
        )
        print(
            f"[t02_m1a_addon_analyze] M1a-M1b={cmp_m1b['median_diff_m1a_minus_m1b']['point']} s, "
            f"M1b-M1a={cmp_m1b['median_diff_m1b_minus_m1a']['point']} s, "
            f"increment={new_dec['single_delivery_increment_m1a_to_m1b']['point']} s, "
            f"early_probing_share={new_dec['early_probing_share']['point']}"
        )
        print(
            f"[t02_m1a_addon_analyze] gates: overall={overall['status']} "
            f"(PASS={overall['n_pass']}, FAIL={overall['n_fail']}, INSUFFICIENT={overall['n_insufficient']}); "
            f"attribution={summary['criteria']['attribution']['status']}"
        )
        print(
            f"[t02_m1a_addon_analyze] wrote: {config.out_dir / OUT_JSON_NAME}, "
            f"{config.out_dir / OUT_MD_NAME}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
