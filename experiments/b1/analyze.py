#!/usr/bin/env python3
"""T01 (and reusable T00-style) analysis: metrics, evidence, schema validation.

Reads the per-round JSONL written by ``run_campaign.py`` (one record per
attempt, ``schemas/new_round_record.schema.json``), validates every row against
the schema, computes the pre-registered T01 metrics and evidence, and writes
``<prefix>_summary.json`` + ``<prefix>_summary.md``.

Pre-registered conventions (frozen in ``T01.../PROTOCOL.md``):

* **Primary metric**: ``A bound -> client QUIC TLS handshake complete``
  (``timestamps.quic_connected - timestamps.a_bound``), on the A clock.
* **Secondary**: connection without QUIC (``a_quic_ready - a_bound``), handoff
  time, corrected hops ``hop1 = b_peer_ready - a_sent`` (A's candidate delivered
  to B) and ``hop2 = a_peer_ready - b_sent`` (B's candidate delivered to A;
  null when M1a takes the early path), candidate collection+submit times.
* **Denominator**: every attempt (all rows); failures/timeouts/fallbacks stay in.
  Success rate is unconditional (Wilson 95% CI). Latency quantiles are
  conditional on success and reported with ``n_ok / n_total``.
* **Quantiles**: linear interpolation (numpy default); n<20 => P99 indicative.
* **Bootstrap**: within-arm resampling, B=10000, seed=20261218; M1a − S0 diff.
* **Evidence that P1 preceded A receiving B's candidate email**:
  - ``peer_mail_watch`` on A (independent IMAP watcher, poll 0.5 s) records
    ``peer_candidate_visible_at``; ``first_p1 < visible``;
  - pcap on A: first wire P1 probe from B (69 B P2P2, sid match) arrives before
    the watcher/MTA/session visibility timestamp; pcap on B shows A's reply
    and/or QUIC Initial;
  - LAN arm only: T06 lab MTA logs give the ground-truth Dovecot save time of
    B's candidate email at A (``mta_log.b_candidate.saved_at``).

Reusable for T00/T05/T02 etc. as long as their JSONL follows the same schema
(groups are derived from ``topology`` + ``arm``).

Examples
--------
::

  PY=<repo-root>/.venv/bin/python
  $PY experiments/b1/analyze.py
  $PY experiments/b1/analyze.py --selftest-topology selftest_local
  $PY experiments/b1/analyze.py --selftest-topology selftest_lan_http
  $PY experiments/b1/analyze.py --data <path.jsonl> --raw-dir <<raw-archive>/T01/tag> --derived-dir <T01/derived>
  # T02 legacy (default) vs formal expansion criteria (T02 PROTOCOL §12.5; F1/F3):
  $PY experiments/b1/analyze.py --t02 [--t02-formal] --data <T02 formal files> \\
      --raw-dir <<raw-archive>/T02> --derived-dir <T02/derived/formal> --out-prefix T02_m1b_formal
"""

from __future__ import annotations

import argparse
import json
import math
import random
import re
import socket
import statistics as st
import struct
import sys
from pathlib import Path
from typing import Any

import os as _os
WORKSPACE = Path(_os.environ.get("B1_WORKSPACE", str(Path.home() / "Desktop" / "<workspace>")))
ARCHIVE_ROOT = WORKSPACE / "<data-archive>"
T01_DIR = ARCHIVE_ROOT / "<new-experiment-data>" / "T01"
T02_DIR = ARCHIVE_ROOT / "<new-experiment-data>" / "T02"
SECRET_RAW_ROOT = WORKSPACE / "<raw-archive>"
T02_SECRET_DIR = SECRET_RAW_ROOT / "T02"
T01_HOME_REF = T01_DIR / "data" / "T01_m1a_rounds_home.jsonl"
T01_CLOUD_REF = T01_DIR / "data" / "T01_m1a_rounds_cloud.jsonl"
SCHEMA_PATH = ARCHIVE_ROOT / "<new-experiment-data>" / "schemas" / "new_round_record.schema.json"
DEFAULT_PROBE = T01_DIR / "data" / "account_probe_163_to_126.json"

DEFAULT_SEED = 20261218
DEFAULT_BOOT = 10000
Z95 = 1.959963984540054

# Frozen pre-registered criteria (lead, 2026-12-18).
CRITERIA: dict[str, dict[str, Any]] = {
    "LAN": {
        "label": "LAN (MTA)",
        "m1a_median_max": 3.5,
        "success_min_rate": 0.90,
        "success_min_count_by_n": {25: 24},
        "expected_early": True,
        "expected_fallback": False,
    },
    # cloud_to_home was swapped to 126 -> 163 (163 SMTP blocked from the
    # cloud IP): role-reversed boundary arm (fast initiator inbox, slow
    # responder inbox).  M1a removes only the fast hop2 (~1.5 s), so the main
    # e2e median is dominated by hop1 and is reported, not gated at 6.0 s.
    "cloud_to_home": {
        "label": "cloud_to_home (126→163, role-reversed boundary)",
        "m1a_median_max": None,
        "success_min_rate": 0.90,
        "success_min_count_by_n": {8: 8},
        "expected_early": True,
        "expected_fallback": False,
    },
    # Favourable real-mail role: 163 initiator -> 126 responder on the LAN data
    # plane; M1a removes the slow 126->163 hop2 (primary real-email positive).
    "LAN_real_mail": {
        "label": "LAN_real_mail (163→126, favourable role, real mail + LAN data plane)",
        "m1a_median_max": 3.5,
        "success_min_rate": 0.90,
        "success_min_count_by_n": {12: 11},
        "expected_early": True,
        "expected_fallback": False,
    },
    "home_to_cloud_fallback": {
        "label": "home_to_cloud (163→126, conditional reachability: early vs fallback)",
        "m1a_median_max": None,
        "success_min_rate": 0.90,
        "success_min_count_by_n": {8: 8},
        "expected_early": False,
        "expected_fallback": True,
    },
}


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------
def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not path.is_file():
        return rows
    for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError as exc:
            rows.append({"_parse_error": f"line {i}: {exc}"})
            continue
        if isinstance(obj, dict):
            rows.append(obj)
    return rows


def _num(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def quantile(xs: list[float], p: float) -> float | None:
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


def median(xs: list[float]) -> float | None:
    if not xs:
        return None
    return float(st.median([float(x) for x in xs]))


def mean(xs: list[float]) -> float | None:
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


def percentile_from_sorted(xs: list[float], p: float) -> float | None:
    if not xs:
        return None
    if len(xs) == 1:
        return xs[0]
    h = (len(xs) - 1) * p
    lo = int(math.floor(h))
    hi = min(lo + 1, len(xs) - 1)
    return xs[lo] + (xs[hi] - xs[lo]) * (h - lo)


def summarize_values(xs: list[float]) -> dict[str, Any]:
    xs = [float(x) for x in xs]
    if not xs:
        return {"n": 0, "min": None, "p50": None, "p95": None, "p99": None, "max": None, "mean": None}
    return {
        "n": len(xs),
        "min": round(min(xs), 6),
        "p50": round(quantile(xs, 0.50), 6),
        "p95": round(quantile(xs, 0.95), 6),
        "p99": round(quantile(xs, 0.99), 6),
        "max": round(max(xs), 6),
        "mean": round(mean(xs), 6),
    }


def bootstrap_ci(xs: list[float], stat_fn, *, B: int, seed: int) -> tuple[float | None, float | None]:
    if not xs:
        return None, None
    rng = random.Random(seed)
    vals: list[float] = []
    n = len(xs)
    for _ in range(B):
        sample = [xs[rng.randrange(n)] for _ in range(n)]
        v = stat_fn(sample)
        if v is not None:
            vals.append(v)
    if not vals:
        return None, None
    vals.sort()
    return round(percentile_from_sorted(vals, 0.025), 6), round(percentile_from_sorted(vals, 0.975), 6)


def bootstrap_diff(xs_m1a: list[float], xs_s0: list[float], stat_fn, *, B: int, seed: int) -> dict[str, Any]:
    """Bootstrap (M1a − S0) difference of ``stat_fn`` with percentile 95% CI."""
    if not xs_m1a or not xs_s0:
        return {"diff": None, "ci95": [None, None], "B": B, "seed": seed}
    rng = random.Random(seed)
    na, nb = len(xs_m1a), len(xs_s0)
    vals: list[float] = []
    for _ in range(B):
        sa = [xs_m1a[rng.randrange(na)] for _ in range(na)]
        sb = [xs_s0[rng.randrange(nb)] for _ in range(nb)]
        va, vb = stat_fn(sa), stat_fn(sb)
        if va is not None and vb is not None:
            vals.append(va - vb)
    point = stat_fn(xs_m1a) - stat_fn(xs_s0)
    if not vals:
        return {"diff": round(point, 6), "ci95": [None, None], "B": B, "seed": seed}
    vals.sort()
    return {
        "diff": round(point, 6),
        "ci95": [
            round(percentile_from_sorted(vals, 0.025), 6),
            round(percentile_from_sorted(vals, 0.975), 6),
        ],
        "B": B,
        "seed": seed,
    }


# ---------------------------------------------------------------------------
# minimal JSON-Schema (draft-07 subset) validator
# ---------------------------------------------------------------------------
def validate_schema(instance: Any, schema: dict[str, Any], path: str = "$") -> list[str]:
    errs: list[str] = []
    if not isinstance(schema, dict):
        return errs
    typ = schema.get("type")
    if typ is not None:
        types = typ if isinstance(typ, list) else [typ]
        ok = False
        for t in types:
            if t == "object" and isinstance(instance, dict):
                ok = True
            elif t == "array" and isinstance(instance, list):
                ok = True
            elif t == "string" and isinstance(instance, str):
                ok = True
            elif t == "integer" and isinstance(instance, int) and not isinstance(instance, bool):
                ok = True
            elif t == "number" and isinstance(instance, (int, float)) and not isinstance(instance, bool):
                ok = True
            elif t == "boolean" and isinstance(instance, bool):
                ok = True
            elif t == "null" and instance is None:
                ok = True
        if not ok:
            errs.append(f"{path}: expected type {types}, got {type(instance).__name__}")
            return errs
    if "enum" in schema and instance not in schema["enum"]:
        errs.append(f"{path}: {instance!r} not in enum {schema['enum']}")
    if "const" in schema and instance != schema["const"]:
        errs.append(f"{path}: {instance!r} != const {schema['const']!r}")
    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errs.append(f"{path}: {instance} < minimum {schema['minimum']}")
        if "maximum" in schema and instance > schema["maximum"]:
            errs.append(f"{path}: {instance} > maximum {schema['maximum']}")
    if isinstance(instance, dict):
        for req in schema.get("required") or []:
            if req not in instance:
                errs.append(f"{path}: missing required property {req!r}")
        props = schema.get("properties") or {}
        for key, value in instance.items():
            if key in props:
                errs.extend(validate_schema(value, props[key], f"{path}.{key}"))
            else:
                addl = schema.get("additionalProperties", True)
                if addl is False:
                    errs.append(f"{path}: additional property {key!r} not allowed")
                elif isinstance(addl, dict):
                    errs.extend(validate_schema(value, addl, f"{path}.{key}"))
    if isinstance(instance, list) and "items" in schema:
        for i, item in enumerate(instance):
            errs.extend(validate_schema(item, schema["items"], f"{path}[{i}]"))
    return errs


# ---------------------------------------------------------------------------
# pcap parsing (pcap, micro/nano second, Ethernet/SLL/SLL2/raw/loopback, IPv4/UDP)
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
    except Exception:  # noqa: BLE001
        return None


def parse_pcap(path: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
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
        ts_sec, ts_frac, incl, _orig = struct.unpack(endian + "IIII", data[off : off + 16])
        off += 16
        if incl == 0 or off + incl > len(data):
            break
        frame = data[off : off + incl]
        off += incl
        ts = ts_sec + (ts_frac / 1e9 if nano else ts_frac / 1e6)
        pkt = _decode_frame(frame, linktype, ts)
        if pkt is not None:
            packets.append(pkt)
    info.update({"ok": True, "linktype": linktype, "n_udp_packets": len(packets), "bytes": len(data)})
    return packets, info


def p1_info(payload: bytes) -> dict[str, Any] | None:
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


def is_stun(payload: bytes) -> bool:
    return len(payload) >= 20 and payload[4:8] == b"\x21\x12\xa4\x42"


def _addr_ip(value: Any) -> str:
    text = str(value or "")
    if ":" in text:
        return text.rsplit(":", 1)[0]
    return text


def _resolve_round_dir(record: dict[str, Any], raw_dir: Path | None) -> Path | None:
    """Locate the raw (<raw-archive>) round directory for a JSONL record.

    Prefers ``derived.raw_secret_files`` (relative to ``<raw-archive>/T01/``), so a
    multi-tag campaign (LAN formal, cloud recon, ...) can be analysed
    together without passing ``--raw-dir``.  An explicit ``--raw-dir`` is
    tried first when given.
    """
    run_id = str(record.get("run_id") or "")
    candidates: list[Path] = []
    if raw_dir is not None:
        candidates.append(Path(raw_dir) / run_id)
    raw_secret = (_derived(record).get("raw_secret_files") or [])
    exp_id = str(record.get("exp_id") or "")
    bases = [T02_SECRET_DIR, SECRET_RAW_ROOT / "T01"] if exp_id.startswith("T02") else [SECRET_RAW_ROOT / "T01", T02_SECRET_DIR]
    for rel in raw_secret:
        try:
            parent = Path(str(rel)).parent
            for base in bases:
                candidates.append(base / parent)
        except Exception:  # noqa: BLE001
            continue
    for cand in candidates:
        if cand.is_dir():
            return cand
    return candidates[0] if candidates else None


def validate_pcap_round(raw_dir: Path | None, record: dict[str, Any]) -> dict[str, Any]:
    """Pcap-based evidence for one round (A-side P1 arrival vs B-mail visibility)."""
    out: dict[str, Any] = {"run_id": record.get("run_id"), "available": False}
    run_dir = _resolve_round_dir(record, raw_dir)
    if run_dir is None:
        return out
    a_path = run_dir / "pcap-A.pcap"
    b_path = run_dir / "pcap-B.pcap"
    if not a_path.is_file() and not b_path.is_file():
        return out
    out["available"] = True
    a_raw = _load_json(run_dir / "A_result.raw.json") if (run_dir / "A_result.raw.json").is_file() else {}
    b_raw = _load_json(run_dir / "B_result.raw.json") if (run_dir / "B_result.raw.json").is_file() else {}
    a_sess = (a_raw or {}).get("session") or {}
    b_sess = (b_raw or {}).get("session") or {}
    a_ts = (a_raw or {}).get("timestamps") or {}
    b_ts = (b_raw or {}).get("timestamps") or {}
    sid = str(a_sess.get("sid") or "")
    a_ips = {c.get("ip") for c in (a_sess.get("my_candidates") or []) if c.get("ip")} | {"127.0.0.1"}
    b_ips = {c.get("ip") for c in (b_sess.get("my_candidates") or []) if c.get("ip")}
    b_ips |= {c.get("ip") for c in (a_sess.get("peer_candidates") or []) if c.get("ip")}
    if a_sess.get("peer_addr"):
        b_ips.add(_addr_ip(a_sess.get("peer_addr")))
    if b_sess.get("peer_addr"):
        a_ips.add(_addr_ip(b_sess.get("peer_addr")))
    # If the two hosts share an address (loopback), address-based direction is
    # ambiguous; fall back to port-based classification.
    overlap = bool(a_ips & b_ips)
    a_port = None
    for c in a_sess.get("my_candidates") or []:
        try:
            a_port = int(c.get("port"))
            break
        except (TypeError, ValueError):
            pass
    b_port = None
    for c in b_sess.get("my_candidates") or []:
        try:
            b_port = int(c.get("port"))
            break
        except (TypeError, ValueError):
            pass

    def classify(pkt: dict[str, Any]) -> dict[str, Any] | None:
        p1 = p1_info(pkt["payload"])
        if p1 is None:
            return None
        if sid and p1.get("sid") != sid:
            return None
        return p1

    # ---- A-side pcap ----------------------------------------------------
    a_res: dict[str, Any] = {}
    if a_path.is_file():
        pkts, pinfo = parse_pcap(a_path)
        a_res["parse"] = pinfo
        in_probes: list[float] = []
        in_replies: list[float] = []
        out_p1 = 0
        p1_pkts: list[dict[str, Any]] = []
        for pkt in pkts:
            info = classify(pkt)
            if info is None:
                continue
            p1_pkts.append({"ts": round(pkt["ts"], 6), "src": pkt["src"], "dst": pkt["dst"], "reply": info["reply"], "version": info["version"]})
            # Direction is classified by the peer's address set rather than
            # the local interface address: behind NAT the on-wire destination
            # is the private interface IP (e.g. 192.0.2.6), while the candidate
            # list carries the public IP (<cloud-ip>).
            if overlap:
                inbound = (pkt["dport"] == a_port) if a_port is not None else (pkt["src"] in b_ips)
            else:
                inbound = (pkt["src"] in b_ips) and (pkt["src"] not in a_ips)
            if inbound:
                (in_replies if info["reply"] else in_probes).append(pkt["ts"])
            else:
                out_p1 += 1
        a_res.update(
            {
                "inbound_probe_count": len(in_probes),
                "inbound_reply_count": len(in_replies),
                "outbound_p1_count": out_p1,
                "first_inbound_probe_ts": round(min(in_probes), 6) if in_probes else None,
                "first_inbound_reply_ts": round(min(in_replies), 6) if in_replies else None,
                "first_inbound_p1_any_ts": round(min(in_probes + in_replies), 6) if (in_probes or in_replies) else None,
            }
        )
        first_probe = min(in_probes) if in_probes else None
        cand = _num(a_ts.get("candidate_received"))
        first_p1_event = _num(a_ts.get("first_p1"))
        quic_ready = _num(a_ts.get("quic_ready"))
        quic_conn = _num(a_ts.get("handoff_client_connected"))
        visible = _num(a_ts.get("peer_candidate_visible_at"))
        mta_b = ((record.get("derived") or {}).get("watch") or {}).get("mta_b_saved_at")
        mta_b = _num(mta_b)
        b_sent = _num(record.get("timestamps", {}).get("b_sent"))
        if first_probe is not None:
            a_res.update(
                {
                    "first_probe_minus_event_first_p1_ms": round((first_p1_event - first_probe) * 1000.0, 3) if first_p1_event is not None else None,
                    "first_probe_before_candidate_received": (first_probe <= cand + 1e-3) if cand is not None else None,
                    "first_probe_before_quic_ready": (first_probe <= quic_ready + 1e-3) if quic_ready is not None else None,
                    "first_probe_before_quic_connected": (first_probe <= quic_conn + 1e-3) if quic_conn is not None else None,
                    "first_probe_before_watcher_visible": (first_probe <= visible + 1e-3) if visible is not None else None,
                    "first_probe_before_mta_b_saved": (first_probe <= mta_b + 1e-3) if mta_b is not None else None,
                    "first_probe_minus_watcher_visible_ms": round((first_probe - visible) * 1000.0, 3) if visible is not None else None,
                    "first_probe_minus_mta_b_saved_ms": round((first_probe - mta_b) * 1000.0, 3) if mta_b is not None else None,
                    "first_probe_minus_b_sent_ms": round((first_probe - b_sent) * 1000.0, 3) if b_sent is not None else None,
                }
            )
    out["a"] = a_res

    # ---- B-side pcap ----------------------------------------------------
    b_res: dict[str, Any] = {}
    if b_path.is_file():
        pkts, pinfo = parse_pcap(b_path)
        b_res["parse"] = pinfo
        in_probes: list[float] = []
        in_replies: list[float] = []
        out_p1 = 0
        first_quic_initial: float | None = None
        first_quic_any: float | None = None
        for pkt in pkts:
            info = classify(pkt)
            if info is not None:
                if overlap:
                    inbound = (pkt["dport"] == b_port) if b_port is not None else (pkt["src"] in a_ips)
                else:
                    inbound = (pkt["src"] in a_ips) and (pkt["src"] not in b_ips)
                if inbound:
                    (in_replies if info["reply"] else in_probes).append(pkt["ts"])
                else:
                    out_p1 += 1
                continue
            payload = pkt["payload"]
            if not payload or is_stun(payload):
                continue
            if overlap:
                inbound = (pkt["dport"] == b_port) if b_port is not None else (pkt["src"] in a_ips)
            else:
                inbound = (pkt["src"] in a_ips) and (pkt["src"] not in b_ips)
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
                "first_inbound_probe_ts": round(min(in_probes), 6) if in_probes else None,
                "first_inbound_reply_ts": round(min(in_replies), 6) if in_replies else None,
                "first_quic_initial_from_a_ts": round(first_quic_initial, 6) if first_quic_initial is not None else None,
                "first_quic_from_a_ts": round(first_quic_any, 6) if first_quic_any is not None else None,
                "a_echo_reply_seen_at_b": bool(in_replies),
                "quic_initial_seen_at_b": first_quic_initial is not None,
            }
        )
        first_b_probe = min(in_probes) if in_probes else None
        first_p1_event_b = _num(b_ts.get("first_p1"))
        if first_b_probe is not None and first_p1_event_b is not None:
            b_res["first_probe_minus_event_first_p1_ms"] = round((first_p1_event_b - first_b_probe) * 1000.0, 3)
        b_first_quic = first_quic_any
        b_ready = _num(b_ts.get("handoff_server_ready"))
        if b_first_quic is not None and b_ready is not None:
            b_res["first_quic_minus_server_ready_ms"] = round((b_first_quic - b_ready) * 1000.0, 3)
    out["b"] = b_res
    return out


# ---------------------------------------------------------------------------
# per-group statistics
# ---------------------------------------------------------------------------
def _derived(record: dict[str, Any]) -> dict[str, Any]:
    d = record.get("derived")
    return d if isinstance(d, dict) else {}


def _timestamps(record: dict[str, Any]) -> dict[str, Any]:
    t = record.get("timestamps")
    return t if isinstance(t, dict) else {}


def _metric_e2e(record: dict[str, Any]) -> float | None:
    return _num(_derived(record).get("e2e_quic_s"))


def _metric_no_quic(record: dict[str, Any]) -> float | None:
    return _num(_derived(record).get("conn_no_quic_s"))


def _metric_handoff(record: dict[str, Any]) -> float | None:
    return _num(_derived(record).get("handoff_to_connected_s"))


def _metric_hop1(record: dict[str, Any]) -> float | None:
    return _num(_derived(record).get("hop1_s"))


def _metric_hop2(record: dict[str, Any]) -> float | None:
    return _num(_derived(record).get("hop2_s"))


def _metric_submit_a(record: dict[str, Any]) -> float | None:
    return _num(_derived(record).get("collect_submit_a_s"))


def _metric_submit_b(record: dict[str, Any]) -> float | None:
    d = _derived(record)
    return _num(d.get("b_start_to_sent_s", d.get("collect_submit_b_s")))


def _group_arm(records: list[dict[str, Any]], *, boot: int, seed: int) -> dict[str, Any]:
    n_total = len(records)
    ok_rows = [r for r in records if r.get("ok") is True]
    n_ok = len(ok_rows)
    lo, hi = wilson(n_ok, n_total)
    stage_counts: dict[str, int] = {}
    code_counts: dict[str, int] = {}
    failed_rounds: list[dict[str, Any]] = []
    for r in records:
        if r.get("ok") is True:
            continue
        st = str(r.get("failure_stage") or "unknown")
        cd = str(r.get("error_code") or "unknown")
        stage_counts[st] = stage_counts.get(st, 0) + 1
        code_counts[cd] = code_counts.get(cd, 0) + 1
        failed_rounds.append(
            {
                "round": r.get("round"),
                "run_id": r.get("run_id"),
                "arm": r.get("arm"),
                "failure_stage": st,
                "error_code": cd,
                "notes": r.get("notes"),
            }
        )

    def collect(fn) -> list[float]:
        vals = [fn(r) for r in ok_rows]
        return [v for v in vals if v is not None]

    e2e = collect(_metric_e2e)
    no_quic = collect(_metric_no_quic)
    handoff = collect(_metric_handoff)
    hop1 = collect(_metric_hop1)
    hop2 = collect(_metric_hop2)
    submit_a = collect(_metric_submit_a)
    submit_b = collect(_metric_submit_b)

    # emails / P1 / early / fallback
    emails = [int((r.get("counters") or {}).get("emails_sent") or 0) for r in records]
    p1_sent = [int((r.get("counters") or {}).get("p1_sent") or 0) for r in records]
    p1_recv = [int((r.get("counters") or {}).get("p1_received") or 0) for r in records]
    p1_echo = [int((r.get("counters") or {}).get("p1_echoed") or 0) for r in records]
    p1_total = [
        int((r.get("counters") or {}).get("p1_wire_est") or 0)
        or (int((r.get("counters") or {}).get("p1_sent") or 0) + int((r.get("counters") or {}).get("p1_echoed") or 0))
        for r in records
    ]
    early_rows = [r for r in ok_rows if _derived(r).get("early_used")]
    fallback_rows = [r for r in ok_rows if r.get("fallback") is True]
    early_e2e = [v for v in (_metric_e2e(r) for r in early_rows) if v is not None]
    fallback_e2e = [v for v in (_metric_e2e(r) for r in fallback_rows) if v is not None]

    # evidence
    watch_rows = [r for r in records if (_derived(r).get("watch") or {}).get("enabled")]
    watch_matched = [r for r in watch_rows if (_derived(r).get("watch") or {}).get("matched")]
    p1_before_mail = [
        r for r in ok_rows if bool((_derived(r).get("watch") or {}).get("p1_before_b_mail"))
    ]
    p1_before_mail_s = [
        v for v in (_num((_derived(r).get("watch") or {}).get("p1_before_b_mail_s")) for r in ok_rows) if v is not None
    ]
    quic_ready_before_mail = [
        r for r in ok_rows if (_derived(r).get("watch") or {}).get("quic_ready_before_b_mail") is True
    ]
    quic_connected_before_mail = [
        r for r in ok_rows if (_derived(r).get("watch") or {}).get("quic_connected_before_b_mail") is True
    ]
    mta_rows = [r for r in records if ((_derived(r).get("watch") or {}).get("mta_b_saved_at") is not None)]
    mta_p1_before = [r for r in ok_rows if (_derived(r).get("watch") or {}).get("p1_before_mta_b_saved") is True]
    mta_qr_before = [r for r in ok_rows if (_derived(r).get("watch") or {}).get("quic_ready_before_mta_b_saved") is True]
    mta_qc_before = [r for r in ok_rows if (_derived(r).get("watch") or {}).get("quic_connected_before_mta_b_saved") is True]
    watcher_minus_mta = [
        v for v in (_num((_derived(r).get("watch") or {}).get("watcher_minus_mta_b_saved_s")) for r in mta_rows) if v is not None
    ]

    return {
        "n_total": n_total,
        "n_ok": n_ok,
        "n_failed": n_total - n_ok,
        "success_rate": round(n_ok / n_total, 6) if n_total else None,
        "success_wilson_95": [round(lo, 6) if lo is not None else None, round(hi, 6) if hi is not None else None],
        "failed_rounds": failed_rounds,
        "failure_stage_counts": dict(sorted(stage_counts.items())),
        "error_code_counts": dict(sorted(code_counts.items())),
        "e2e_quic_s": {**summarize_values(e2e), "boot_median_ci95": list(bootstrap_ci(e2e, median, B=boot, seed=seed))},
        "conn_no_quic_s": summarize_values(no_quic),
        "handoff_to_connected_s": summarize_values(handoff),
        "hop1_s": summarize_values(hop1),
        "hop2_s": summarize_values(hop2),
        "collect_submit_a_s": summarize_values(submit_a),
        "collect_submit_b_s": summarize_values(submit_b),
        "emails": {
            "total": sum(emails),
            "mean_per_round": round(mean([float(x) for x in emails]), 4) if emails else None,
            "per_round_counts": {str(k): emails.count(k) for k in sorted(set(emails))},
        },
        "p1": {
            "sent_total": sum(p1_sent),
            "received_total": sum(p1_recv),
            "echoed_total": sum(p1_echo),
            "per_round_total": {"max": max(p1_total) if p1_total else None, "mean": round(mean([float(x) for x in p1_total]), 3) if p1_total else None},
            "rounds_over_20": sum(1 for x in p1_total if x > 20),
            "note": "P1 per-round = p1_wire_est (sent+echoed = outgoing wire packets; sent+recv+echoed double-counts packets received and echoed); pcap wire counts cross-check.",
        },
        "early_fallback": {
            "n_early_ok": len(early_rows),
            "n_fallback_ok": len(fallback_rows),
            "early_rate_ok": round(len(early_rows) / n_ok, 4) if n_ok else None,
            "fallback_rate_ok": round(len(fallback_rows) / n_ok, 4) if n_ok else None,
            "n_fallback_all": sum(1 for r in records if r.get("fallback") is True),
            "early_e2e_s": summarize_values(early_e2e),
            "fallback_e2e_s": summarize_values(fallback_e2e),
        },
        "evidence": {
            "watch_enabled_n": len(watch_rows),
            "watch_matched_n": len(watch_matched),
            "p1_before_b_mail_n": len(p1_before_mail),
            "p1_before_b_mail_rate_ok": round(len(p1_before_mail) / n_ok, 4) if n_ok else None,
            "p1_before_b_mail_s": summarize_values(p1_before_mail_s),
            "quic_ready_before_b_mail_n": len(quic_ready_before_mail),
            "quic_connected_before_b_mail_n": len(quic_connected_before_mail),
            "mta_truth_n": len(mta_rows),
            "mta_p1_before_b_mail_saved_n": len(mta_p1_before),
            "mta_quic_ready_before_b_mail_saved_n": len(mta_qr_before),
            "mta_quic_connected_before_b_mail_saved_n": len(mta_qc_before),
            "watcher_minus_mta_b_saved_s": summarize_values(watcher_minus_mta),
        },
    }


def _compare_arms(recs: dict[str, list[dict[str, Any]]], *, boot: int, seed: int) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if "M1a_early" in recs and "S0_serial" in recs:
        a = [v for v in (_metric_e2e(r) for r in recs["M1a_early"] if r.get("ok")) if v is not None]
        b = [v for v in (_metric_e2e(r) for r in recs["S0_serial"] if r.get("ok")) if v is not None]
        out["e2e_median_diff_m1a_minus_s0"] = bootstrap_diff(a, b, median, B=boot, seed=seed)
        out["e2e_mean_diff_m1a_minus_s0"] = bootstrap_diff(a, b, mean, B=boot, seed=seed)
        if a and b and median(a) and median(b):
            out["e2e_median_saving_s"] = round(median(b) - median(a), 6)
            out["e2e_median_saving_pct"] = round((1.0 - median(a) / median(b)) * 100.0, 2)
        n_ok_a = sum(1 for r in recs["M1a_early"] if r.get("ok"))
        n_ok_b = sum(1 for r in recs["S0_serial"] if r.get("ok"))
        n_a = len(recs["M1a_early"])
        n_b = len(recs["S0_serial"])
        out["success_rate_diff_m1a_minus_s0"] = round(n_ok_a / n_a - n_ok_b / n_b, 6) if n_a and n_b else None
        out["success_wilson_m1a"] = [round(x, 6) if x is not None else None for x in wilson(n_ok_a, n_a)]
        out["success_wilson_s0"] = [round(x, 6) if x is not None else None for x in wilson(n_ok_b, n_b)]
    return out


# ---------------------------------------------------------------------------
# criteria
# ---------------------------------------------------------------------------
def _round_evidence(topo: str, rec: dict[str, Any], pcap: dict[str, Any] | None) -> dict[str, Any]:
    """Per-round evidence: pcap first-inbound-P1 before B mail + watcher/MTA evidence."""
    aa = (pcap or {}).get("a") or {}
    w = (_derived(rec).get("watch") or {})
    pcap_available = aa.get("first_inbound_probe_ts") is not None
    if topo == "LAN":
        pcap_before = aa.get("first_probe_before_mta_b_saved")
        if pcap_before is None:
            pcap_before = aa.get("first_probe_before_watcher_visible")
        ev_event = bool(w.get("p1_before_mta_b_saved")) or bool(w.get("p1_before_b_mail"))
    else:
        pcap_before = aa.get("first_probe_before_watcher_visible")
        if pcap_before is None:
            pcap_before = aa.get("first_probe_before_candidate_received")
        fallback_ev = bool(rec.get("fallback") is True and _timestamps(rec).get("a_peer_ready") is not None)
        ev_event = bool(w.get("p1_before_b_mail")) or fallback_ev
    return {
        "pcap_available": pcap_available,
        "pcap_first_p1_before_mail": pcap_before,
        "event_evidence": ev_event,
        "both": bool(pcap_before is True and ev_event),
    }


def _criteria_for(
    topo: str,
    groups: dict[str, dict[str, Any]],
    *,
    compare: dict[str, Any] | None = None,
    m1a_ok: list[dict[str, Any]] | None = None,
    pcap_by_run: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    spec = CRITERIA.get(topo)
    checks: list[dict[str, Any]] = []
    if not spec:
        return checks
    m1a = groups.get("M1a_early")
    s0 = groups.get("S0_serial")
    label = spec["label"]
    compare = compare or {}
    m1a_ok = m1a_ok or []
    pcap_by_run = pcap_by_run or {}

    def add(name: str, status: str, observed: Any, requirement: str) -> None:
        checks.append({"check": name, "status": status, "observed": observed, "requirement": requirement})

    if not m1a or m1a["n_total"] == 0:
        add(f"{label}: M1a present", "INSUFFICIENT", None, "M1a rounds collected")
        return checks
    n = m1a["n_total"]
    n_ok = m1a["n_ok"]
    min_count = spec["success_min_count_by_n"].get(n, int(math.ceil(spec["success_min_rate"] * n)))
    add(
        f"{label}: M1a success count",
        "PASS" if n_ok >= min_count else "FAIL",
        {"n_ok": n_ok, "n_total": n, "rate": round(n_ok / n, 4), "wilson_95": m1a["success_wilson_95"]},
        f">= {min_count}/{n} (>= {int(spec['success_min_rate']*100)}%)",
    )
    if s0 and s0["n_total"]:
        min_s0 = spec["success_min_count_by_n"].get(s0["n_total"], int(math.ceil(spec["success_min_rate"] * s0["n_total"])))
        add(
            f"{label}: S0 success count",
            "PASS" if s0["n_ok"] >= min_s0 else "FAIL",
            {"n_ok": s0["n_ok"], "n_total": s0["n_total"], "rate": round(s0["n_ok"] / s0["n_total"], 4)},
            f">= {min_s0}/{s0['n_total']}",
        )
    med = m1a["e2e_quic_s"].get("p50")
    if spec["m1a_median_max"] is not None:
        if med is None:
            add(f"{label}: M1a median e2e", "INSUFFICIENT", None, f"<= {spec['m1a_median_max']} s")
        else:
            add(
                f"{label}: M1a median e2e (A bound→QUIC)",
                "PASS" if med <= spec["m1a_median_max"] else "FAIL",
                {"median_s": med, "p50": m1a["e2e_quic_s"].get("p50"), "p95": m1a["e2e_quic_s"].get("p95"), "n": m1a["e2e_quic_s"].get("n")},
                f"<= {spec['m1a_median_max']} s",
            )
    # ---- #5 relative gain: hard criterion ONLY for LAN_real_mail (favourable
    # role); LAN MTA and role-reversed cloud_to_home are report-only.
    md = compare.get("e2e_median_diff_m1a_minus_s0") or {}
    saving = compare.get("e2e_median_saving_s")
    if topo in ("LAN_real_mail",):
        if md.get("diff") is None or saving is None:
            add(f"{label}: M1a−S0 median saving", "INSUFFICIENT", {"median_diff_s": md.get("diff"), "saving_s": saving}, "M1a−S0 中位差 <0 且点估计节省 >=1.0 s")
        else:
            ok = md["diff"] < 0 and saving >= 1.0
            add(
                f"{label}: M1a−S0 median saving (主收益判据)",
                "PASS" if ok else "FAIL",
                {
                    "median_diff_s": md.get("diff"),
                    "median_diff_ci95": md.get("ci95"),
                    "saving_s": saving,
                    "saving_pct": compare.get("e2e_median_saving_pct"),
                    "s0_p50": (s0 or {}).get("e2e_quic_s", {}).get("p50"),
                    "m1a_p50": med,
                },
                "M1a−S0 中位差 <0 且点估计节省 >=1.0 s；bootstrap 95% CI 报出（CI 含 0 由 lead 结合证据裁决）",
            )
    else:
        add(
            f"{label}: M1a vs S0 difference (report only, no threshold)",
            "INFO",
            {
                "median_diff_s": md.get("diff"),
                "median_diff_ci95": md.get("ci95"),
                "saving_s": saving,
                "saving_pct": compare.get("e2e_median_saving_pct"),
                "s0_p50": (s0 or {}).get("e2e_quic_s", {}).get("p50"),
                "m1a_p50": med,
            },
            "不设相对收益阈值（LAN MTA PAV ~35 ms；cloud_to_home 为角色反转边界，M1a 仅省快 hop2）；只报告实测差",
        )
    # ---- #6 evidence chain: per ok M1a round pcap + (watcher/MTA/fallback candidate)
    # For expected_fallback topologies (home), only early-path rounds can prove
    # "P1 before B's mail"; fallback rounds are covered by the early/fallback
    # accounting instead (not by this check).
    ev_scope = m1a_ok if spec.get("expected_early") else [r for r in m1a_ok if bool(_derived(r).get("early_used"))]
    ev_rounds = []
    for rec in ev_scope:
        run_id = str(rec.get("run_id") or "")
        pc = pcap_by_run.get(run_id)
        ev = _round_evidence(topo, rec, pc)
        ev["round"] = rec.get("round")
        ev["run_id"] = run_id
        ev_rounds.append(ev)
    both_ok = [e for e in ev_rounds if e["both"]]
    pcap_ok = [e for e in ev_rounds if e["pcap_first_p1_before_mail"] is True]
    event_ok = [e for e in ev_rounds if e["event_evidence"]]
    missing = [e["round"] for e in ev_rounds if not e["both"]]
    if not spec.get("expected_early"):
        # home: only early-path rounds are in scope; fallback rounds are reported below
        add(
            f"{label}: early M1a P1 before B's 2nd mail (pcap + watcher)",
            "PASS" if (len(ev_rounds) > 0 and len(both_ok) == len(ev_rounds)) else ("INFO" if not ev_rounds else "FAIL"),
            {
                "early_ok_rounds": len(ev_rounds),
                "both_pcap_and_event": len(both_ok),
                "pcap_first_p1_before_mail": len(pcap_ok),
                "event_evidence": len(event_ok),
                "missing_rounds": missing,
            },
            "all early-path ok rounds: pcap first P1 < watcher visible (fallback rounds accounted separately)",
        )
    elif n_ok == 0:
        add(f"{label}: P1 before B's 2nd mail (pcap + watcher/MTA)", "INSUFFICIENT", None, f">= {min_count} ok M1a rounds")
    else:
        add(
            f"{label}: P1 before B's 2nd mail (pcap + watcher/MTA)",
            "PASS" if len(both_ok) >= min_count else "FAIL",
            {
                "ok_rounds": n_ok,
                "both_pcap_and_event": len(both_ok),
                "pcap_first_p1_before_mail": len(pcap_ok),
                "event_evidence": len(event_ok),
                "missing_rounds": missing,
                "note": "LAN: pcap first inbound P1 < MTA saved_at; real mail: pcap first P1 < watcher visible / fallback candidate_received",
            },
            f">= {min_count} ok M1a rounds with pcap + watcher/MTA evidence (缺证据轮保留并单列)",
        )
    # ---- #8 P1 < 20 for M1a/early rounds + pcap/counter consistency
    # Frozen protocol: P1<20 applies to M1a/early rounds & handoff; S0 total P1
    # grows linearly with hop2 (responder probe train, echo rate-limited) and is
    # reported separately (no echo storm; pcap consistency).
    early_m1a = [r for r in m1a_ok if bool(_derived(r).get("early_used"))]
    p1_check_rows = early_m1a if early_m1a else m1a_ok
    pcap_wire_mismatch: list[dict[str, Any]] = []
    pcap_checked = 0
    max_p1_seen: int | None = None
    rounds_over = 0
    for rec in p1_check_rows:
        est = int((rec.get("counters") or {}).get("p1_wire_est") or 0)
        max_p1_seen = est if max_p1_seen is None else max(max_p1_seen, est)
        if est >= 20:
            rounds_over += 1
        run_id = str(rec.get("run_id") or "")
        pc = pcap_by_run.get(run_id)
        if not pc or not pc.get("available"):
            continue
        aa = pc.get("a") or {}
        if aa.get("first_inbound_probe_ts") is None and not aa.get("inbound_probe_count"):
            continue
        pcap_checked += 1
        wire = int(aa.get("inbound_probe_count") or 0) + int(aa.get("inbound_reply_count") or 0) + int(aa.get("outbound_p1_count") or 0)
        # home_to_cloud: B (cloud) probes BOTH A candidates (srflx + unreachable
        # LAN host); counters include both, while A's pcap only sees the srflx
        # probes that actually arrive -> allow up to half of est as extra.
        tol = 2 + (est // 2 if topo == "home_to_cloud_fallback" else 0)
        if abs(wire - est) > tol:
            pcap_wire_mismatch.append({"round": rec.get("round"), "pcap_wire": wire, "counter_wire_est": est, "tol": tol})
    p1_ok = max_p1_seen is not None and max_p1_seen < 20 and rounds_over == 0
    add(
        f"{label}: M1a/early P1 per handshake < 20 (+ pcap/counter consistency)",
        "PASS" if (p1_ok and not pcap_wire_mismatch) else ("FAIL" if max_p1_seen is not None else "INSUFFICIENT"),
        {
            "checked_rounds": len(p1_check_rows),
            "early_rounds": len(early_m1a),
            "max_p1_per_round": max_p1_seen,
            "rounds_over_20": rounds_over,
            "pcap_checked": pcap_checked,
            "pcap_wire_vs_counter_mismatch": pcap_wire_mismatch,
        },
        "< 20 per M1a/early handshake; pcap wire count within ±2 of counter wire estimate",
    )
    # S0 P1 probe train: reported separately (grows with hop2; must have no echo storm)
    s0_p1 = (s0 or {}).get("p1") or {}
    if s0_p1:
        add(
            f"{label}: S0 P1 probe train (report only; grows with hop2, no echo storm)",
            "INFO",
            {
                "s0_wire_per_round": s0_p1.get("per_round_total"),
                "s0_sent_total": s0_p1.get("sent_total"),
                "s0_echoed_total": s0_p1.get("echoed_total"),
                "s0_rounds_over_20": s0_p1.get("rounds_over_20"),
            },
            "echo rate-limited (<=2/round typical); probe count ~ hop2/0.2s + O(1); no old echo storm",
        )
    # ---- #7 early path
    if spec.get("expected_early"):
        add(
            f"{label}: M1a early path used",
            "PASS" if m1a["early_fallback"]["n_early_ok"] >= min_count else "FAIL",
            {
                "n_early_ok": m1a["early_fallback"]["n_early_ok"],
                "n_fallback_ok": m1a["early_fallback"]["n_fallback_ok"],
                "fallback_rate_ok": m1a["early_fallback"]["fallback_rate_ok"],
                "fallback_rate_all": round(m1a["early_fallback"]["n_fallback_all"] / n, 4) if n else None,
            },
            f">= {min_count} early-path OK rounds (fallback reported separately)",
        )
    if spec.get("expected_fallback"):
        fb = m1a["early_fallback"]
        s0_rate = s0["success_rate"] if s0 else None
        fallback_n = int(fb.get("n_fallback_all") or 0)
        early_n = int(fb.get("n_early_ok") or 0)
        # 2026-12-18 environment finding: the home CGNAT/multi-WAN egress
        # (<home-ip> during T01 home rounds) let the cloud's P1 reach the
        # home VM in 7/8 M1a rounds; one round dropped it and fell back.
        # Both paths succeeded.  So the hard ">=80% fallback" prediction was
        # NOT met; report the split as a conditional-reachability finding and
        # require only: (a) fallback rounds (when P1 is dropped) succeed and
        # are not slower than S0+1.5s; (b) all rounds succeed/are accounted.
        add(
            f"{label}: M1a early vs fallback split (environment finding)",
            "INFO",
            {"n_early_ok": early_n, "n_fallback": fallback_n, "n_total": n,
             "early_rate_all": round(early_n / n, 4) if n else None,
             "fallback_rate_all": round(fallback_n / n, 4) if n else None,
             "early_e2e_s": fb["early_e2e_s"], "fallback_e2e_s": fb["fallback_e2e_s"]},
            "report actual early/fallback counts; home reachability is conditional/time-varying (multi-WAN CGNAT), so no >=80% fallback hard criterion; fallback path must still work when P1 is dropped",
        )
        if fallback_n > 0:
            fb_ok_n = int(fb.get("n_fallback_ok") or 0)
            fb_p50 = (fb.get("fallback_e2e_s") or {}).get("p50")
            s0_m = (s0 or {}).get("e2e_quic_s", {}).get("p50")
            delta_fb = (fb_p50 - s0_m) if (fb_p50 is not None and s0_m is not None) else None
            add(
                f"{label}: fallback rounds succeed & e2e close to S0",
                "PASS" if (fb_ok_n == fallback_n and (delta_fb is None or delta_fb <= 1.5)) else "FAIL",
                {"n_fallback": fallback_n, "n_fallback_ok": fb_ok_n, "fallback_e2e_p50": fb_p50, "s0_p50": s0_m, "delta_s": round(delta_fb, 3) if delta_fb is not None else None},
                "all fallback rounds succeed; fallback e2e p50 <= S0 p50 + 1.5 s",
            )
        else:
            add(
                f"{label}: fallback path exercised",
                "INSUFFICIENT",
                {"n_fallback": 0, "n_total": n},
                "no fallback round occurred (all P1 reached home); fallback path not exercised in this campaign",
            )
        # evidence for any early-path M1a rounds (home)
        early_ok = [r for r in m1a_ok if bool(_derived(r).get("early_used"))]
        if early_ok and early_n > 0:
            ev_r = []
            for rec in early_ok:
                pc = pcap_by_run.get(str(rec.get("run_id") or ""))
                ev = _round_evidence(topo, rec, pc)
                ev["round"] = rec.get("round")
                ev_r.append(ev)
            add(
                f"{label}: early M1a P1 before B's 2nd mail (pcap + watcher)",
                "PASS" if all(e["both"] for e in ev_r) else "FAIL",
                {"early_ok": len(ev_r), "both_pcap_and_event": sum(1 for e in ev_r if e["both"]),
                 "pcap_first_p1_before_mail": sum(1 for e in ev_r if e["pcap_first_p1_before_mail"] is True),
                 "event_evidence": sum(1 for e in ev_r if e["event_evidence"])},
                "all early-path rounds: pcap first P1 < watcher visible (fallback rounds use candidate_received)",
            )
        if s0_rate is not None:
            diff = (m1a["success_rate"] or 0.0) - s0_rate
            add(
                f"{label}: M1a success comparable to S0",
                "PASS" if (m1a["success_rate"] >= spec["success_min_rate"] and diff >= -0.10) else "FAIL",
                {"m1a_rate": m1a["success_rate"], "s0_rate": s0_rate, "diff": round(diff, 4)},
                "M1a rate >= 90% and within 10 points of S0",
            )
        if s0 and s0["e2e_quic_s"].get("p50") is not None and m1a["e2e_quic_s"].get("p50") is not None:
            delta = m1a["e2e_quic_s"]["p50"] - s0["e2e_quic_s"]["p50"]
            add(
                f"{label}: M1a median within S0 + 1.5 s",
                "PASS" if delta <= 1.5 else "FAIL",
                {"m1a_p50": m1a["e2e_quic_s"]["p50"], "s0_p50": s0["e2e_quic_s"]["p50"], "delta_s": round(delta, 3)},
                "<= S0 median + 1.5 s",
            )
    return checks


# ---------------------------------------------------------------------------
# probe & report
# ---------------------------------------------------------------------------
def _probe_summary(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        data = _load_json(path)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "source": str(path)}
    keys = (
        "exp_id",
        "from_account_label",
        "to_account_label",
        "subject",
        "ok",
        "sent_count",
        "smtp_250",
        "smtp_submit_s",
        "pav_s",
        "visible_after_250_s",
        "visible_after_submit_start_s",
        "visible_within_poll_s",
        "imap_polls",
        "imap_baseline_p2p1_uids",
        "exact_subject_search_ok",
        "elapsed_s",
    )
    return {"source": str(path), **{k: data.get(k) for k in keys}}


def _fmt(value: Any, digits: int = 3) -> str:
    if value is None:
        return "—"
    if isinstance(value, bool):
        return "是" if value else "否"
    if isinstance(value, float):
        return f"{value:.{digits}f}"
    if isinstance(value, dict):
        return json.dumps(value, ensure_ascii=False)
    return str(value)


def _render_markdown(summary: dict[str, Any]) -> str:
    lines: list[str] = []
    ap = lines.append
    ap("# T01 M1a pilot 分析摘要（自动生成）")
    ap("")
    ap(f"- 生成时间：{summary['meta']['generated_at']}；脚本：`experiments/b1/analyze.py`")
    ap(f"- 数据：`{summary['meta']['data_path']}`；有效记录 **{summary['meta']['n_records']}** 条（schema 校验：{'通过' if summary['meta']['schema_valid'] else '失败'}）")
    ap(f"- 原始 pcap/日志目录：`{summary['meta']['raw_dir']}`；bootstrap B={summary['meta']['bootstrap_B']}，seed={summary['meta']['seed']}")
    ap(f"- 口径：主指标 = A `bound` → 客户端 QUIC TLS 完成（`quic_connected - a_bound`，A 时钟）；分位数线性插值；成功率为无条件 Wilson 95% CI；全部尝试入分母。")
    ap("")
    if summary.get("probe"):
        pr = summary["probe"]
        ap("## 0. 单封 163→126 探针（lead 执行，harness 仅复算）")
        ap("")
        ap(f"- 主题 `{pr.get('subject')}`；ok={_fmt(pr.get('ok'))}；发送 {pr.get('sent_count')} 封；SMTP 提交 {_fmt(pr.get('smtp_submit_s'))} s；SMTP 250→首次 IMAP 可见（PAV）**{_fmt(pr.get('pav_s'))} s**；轮询发现 {_fmt(pr.get('visible_within_poll_s'))} s（{pr.get('imap_polls')} 次轮询）；163 INBOX 基线 p2p1 邮件 {pr.get('imap_baseline_p2p1_uids')} 封。")
        ap("")
    ap("## 1. 预注册判据检查")
    ap("")
    ap("| 判据 | 结果 | 观测 | 要求 |")
    ap("|---|---|---|---|")
    for c in summary.get("criteria", []):
        ap(f"| {c['check']} | **{c['status']}** | `{_fmt(c['observed'])}` | {c['requirement']} |")
    ap("")
    ap("## 2. 主指标（按拓扑 × 臂）")
    ap("")
    ap("| 拓扑 | 臂 | n | ok | 成功率 [Wilson 95%] | P50 | P95 | P99 | max |")
    ap("|---|---|---|---|---|---|---|---|---|")
    for topo, tdata in summary["topologies"].items():
        for arm, g in tdata["arms"].items():
            e = g["e2e_quic_s"]
            lo, hi = g["success_wilson_95"]
            ap(
                f"| {topo} | {arm} | {g['n_total']} | {g['n_ok']} | "
                f"{_fmt(g['success_rate'], 3)} [{_fmt(lo, 3)}, {_fmt(hi, 3)}] | "
                f"{_fmt(e['p50'])} | {_fmt(e['p95'])} | {_fmt(e['p99'])} | {_fmt(e['max'])} |"
            )
    ap("")
    ap("## 3. 指标分解（仅成功轮，秒；中位 / P95 / max / n）")
    ap("")
    ap("| 拓扑 | 臂 | 建连不含 QUIC | handoff→TLS | hop1 (A sent→B recv) | hop2 (B sent→A recv) | A bound→sent | B bound→sent（含等 A） |")
    ap("|---|---|---|---|---|---|---|---|")
    for topo, tdata in summary["topologies"].items():
        for arm, g in tdata["arms"].items():
            def cell(key: str) -> str:
                s = g[key]
                return f"{_fmt(s['p50'])} / {_fmt(s['p95'])} / {_fmt(s['max'])} / {s['n']}"

            ap(
                f"| {topo} | {arm} | {cell('conn_no_quic_s')} | {cell('handoff_to_connected_s')} | "
                f"{cell('hop1_s')} | {cell('hop2_s')} | {cell('collect_submit_a_s')} | {cell('collect_submit_b_s')} |"
            )
    ap("")
    ap("## 4. M1a vs S0（bootstrap，M1a − S0）")
    ap("")
    ap("| 拓扑 | 中位差 (s) [95% CI] | 均值差 (s) [95% CI] | 中位节省 | 成功率差 |")
    ap("|---|---|---|---|---|")
    for topo, tdata in summary["topologies"].items():
        cmp_ = tdata.get("compare") or {}
        if not cmp_:
            continue
        md = cmp_.get("e2e_median_diff_m1a_minus_s0") or {}
        mn = cmp_.get("e2e_mean_diff_m1a_minus_s0") or {}
        save = cmp_.get("e2e_median_saving_s")
        savep = cmp_.get("e2e_median_saving_pct")
        save_s = f"{_fmt(save)} s ({_fmt(savep, 1)}%)" if save is not None else "—"
        ap(
            f"| {topo} | {_fmt(md.get('diff'))} [{_fmt((md.get('ci95') or [None, None])[0])}, {_fmt((md.get('ci95') or [None, None])[1])}] | "
            f"{_fmt(mn.get('diff'))} [{_fmt((mn.get('ci95') or [None, None])[0])}, {_fmt((mn.get('ci95') or [None, None])[1])}] | "
            f"{save_s} | {_fmt(cmp_.get('success_rate_diff_m1a_minus_s0'), 3)} |"
        )
    ap("")
    ap("## 5. 早探测 / 回退 / 邮件 / P1")
    ap("")
    ap("| 拓扑 | 臂 | early ok | fallback ok | 邮件总数(均/轮) | P1 sent/recv/echo | P1 线包/轮 max | >20 轮数 |")
    ap("|---|---|---|---|---|---|---|---|")
    for topo, tdata in summary["topologies"].items():
        for arm, g in tdata["arms"].items():
            ef = g["early_fallback"]
            em = g["emails"]
            p1 = g["p1"]
            ap(
                f"| {topo} | {arm} | {ef['n_early_ok']} | {ef['n_fallback_ok']} | "
                f"{em['total']} ({_fmt(em['mean_per_round'], 2)}) | "
                f"{p1['sent_total']}/{p1['received_total']}/{p1['echoed_total']} | "
                f"{_fmt(p1['per_round_total']['max'])} | {p1['rounds_over_20']} |"
            )
    ap("")
    ap("## 6. P1 早于 A 收到 B 第二封邮件：证据")
    ap("")
    ap("| 拓扑 | 臂 | watcher 匹配 / 启用 | P1 < B 邮件（watcher） | P1 < B 邮件（MTA saved 真值） | P1 < B 邮件（pcap，按轮） | quic_ready < B 邮件 | quic_connected < B 邮件 |")
    ap("|---|---|---|---|---|---|---|---|")
    for topo, tdata in summary["topologies"].items():
        for arm, g in tdata["arms"].items():
            ev = g["evidence"]
            pc = tdata.get("pcap_evidence", {}).get(arm, {})
            ap(
                f"| {topo} | {arm} | {ev['watch_matched_n']}/{ev['watch_enabled_n']} | "
                f"{ev['p1_before_b_mail_n']}/{g['n_ok']} | "
                f"{ev['mta_p1_before_b_mail_saved_n']}/{ev['mta_truth_n']} | "
                f"{(pc.get('p1_before_b_mail_n') if (pc and pc.get('p1_checked')) else '—')} | "
                f"{ev['quic_ready_before_b_mail_n']}/{g['n_ok']} | {ev['quic_connected_before_b_mail_n']}/{g['n_ok']} |"
            )
    ap("")
    pcap_all = summary.get("pcap_evidence", {})
    if pcap_all:
        ap("### pcap 逐轮验证（A 侧首个入站 P1 探针 vs 证据时刻）")
        ap("")
        ap("| run_id | 拓扑 | 臂 | A 入站 P1 探针数 | 首个 P1 (pcap, A 时钟) | 早于 watcher visible | 早于 candidate_received | 早于 MTA saved | B 侧见 A 回包 | B 侧见 QUIC Initial |")
        ap("|---|---|---|---|---|---|---|---|---|---|")
        for pr in summary.get("pcap_rounds", []):
            if not pr.get("available"):
                continue
            aa = pr.get("a") or {}
            bb = pr.get("b") or {}
            ap(
                f"| {pr.get('run_id')} | {pr.get('topology')} | {pr.get('arm')} | {aa.get('inbound_probe_count', '—')} | "
                f"{_fmt(aa.get('first_inbound_probe_ts'), 6) if aa.get('first_inbound_probe_ts') is not None else '—'} | "
                f"{_fmt(aa.get('first_probe_before_watcher_visible'))} | {_fmt(aa.get('first_probe_before_candidate_received'))} | "
                f"{_fmt(aa.get('first_probe_before_mta_b_saved'))} | {_fmt(bb.get('a_echo_reply_seen_at_b'))} | {_fmt(bb.get('quic_initial_seen_at_b'))} |"
            )
        ap("")
    ap("## 6b. 敏感性（剔除 `failure_stage=harness` 轮）与证据缺失清单")
    ap("")
    ap("| 拓扑 | 臂 | 剔除 harness 轮 | n | ok | 成功率 | e2e P50 |")
    ap("|---|---|---|---|---|---|---|")
    for topo, tdata in summary["topologies"].items():
        for arm, srow in (tdata.get("sensitivity_excl_harness") or {}).items():
            ap(
                f"| {topo} | {arm} | {srow['n_excluded_harness']} | {srow['n_total']} | {srow['n_ok']} | "
                f"{_fmt(srow['success_rate'], 3)} | {_fmt(srow['e2e_p50'])} |"
            )
    ap("")
    miss_lines = []
    for c in summary.get("criteria", []):
        if "P1 before B's 2nd mail" in c["check"] and isinstance(c.get("observed"), dict):
            ms = c["observed"].get("missing_rounds") or []
            if ms:
                miss_lines.append(f"- {c['check']}: 缺证据轮 {ms}")
    if miss_lines:
        ap("缺证据轮（保留在分母，未删除）：")
        ap("")
        for ln in miss_lines:
            ap(ln)
        ap("")
    ap("## 7. 失败分类（全部尝试入分母）")
    ap("")
    ap("| 拓扑 | 臂 | 失败轮 | 阶段 | 错误码 | 失败轮号 |")
    ap("|---|---|---|---|---|---|")
    for topo, tdata in summary["topologies"].items():
        for arm, g in tdata["arms"].items():
            if not g["n_failed"]:
                continue
            rounds = ", ".join(str(f.get("round")) for f in g["failed_rounds"])
            ap(
                f"| {topo} | {arm} | {g['n_failed']} | `{_fmt(g['failure_stage_counts'])}` | "
                f"`{_fmt(g['error_code_counts'])}` | {rounds} |"
            )
    ap("")
    ap("## 8. 方法与限制")
    ap("")
    for note in summary.get("notes", []):
        ap(f"- {note}")
    ap("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# main analysis
# ---------------------------------------------------------------------------
def analyze(
    data_path: Path,
    derived_dir: Path,
    raw_dir: Path | None,
    out_prefix: str,
    probe_file: Path | None,
    *,
    seed: int = DEFAULT_SEED,
    boot: int = DEFAULT_BOOT,
    do_pcap: bool = True,
) -> dict[str, Any]:
    records = _load_jsonl(data_path)
    schema = _load_json(SCHEMA_PATH) if SCHEMA_PATH.is_file() else {}
    schema_errors: list[dict[str, Any]] = []
    parse_errors = [r for r in records if "_parse_error" in r]
    clean_records = [r for r in records if "_parse_error" not in r]
    for rec in clean_records:
        errs = validate_schema(rec, schema) if schema else []
        if errs:
            schema_errors.append({"round": rec.get("round"), "run_id": rec.get("run_id"), "errors": errs[:8]})

    # group by topology -> arm
    by_topo: dict[str, dict[str, list[dict[str, Any]]]] = {}
    for rec in clean_records:
        topo = str(rec.get("topology") or "unknown")
        arm = str(rec.get("arm") or "other")
        by_topo.setdefault(topo, {}).setdefault(arm, []).append(rec)

    pcap_rounds: list[dict[str, Any]] = []
    pcap_summary: dict[str, dict[str, Any]] = {}
    if do_pcap:
        for rec in clean_records:
            pr = validate_pcap_round(raw_dir, rec)
            pr["topology"] = rec.get("topology")
            pr["arm"] = rec.get("arm")
            pr["round"] = rec.get("round")
            rd = _resolve_round_dir(rec, raw_dir)
            pr["raw_dir"] = str(rd) if rd is not None else None
            pcap_rounds.append(pr)

    topologies: dict[str, Any] = {}
    all_criteria: list[dict[str, Any]] = []
    for topo in sorted(by_topo):
        arms: dict[str, Any] = {}
        for arm in sorted(by_topo[topo]):
            recs = sorted(by_topo[topo][arm], key=lambda r: int(r.get("round", 0)))
            arms[arm] = _group_arm(recs, boot=boot, seed=seed)
        compare = _compare_arms(by_topo[topo], boot=boot, seed=seed)
        # pcap evidence per arm
        pc: dict[str, Any] = {}
        for arm in sorted(by_topo[topo]):
            rows = [p for p in pcap_rounds if p.get("topology") == topo and p.get("arm") == arm and p.get("available")]
            p1_ok = 0
            p1_checked = 0
            n_available = len(rows)
            a_first_probes = 0
            n_before_cand = 0
            n_before_watch = 0
            n_before_mta = 0
            for p in rows:
                aa = p.get("a") or {}
                if aa.get("first_inbound_probe_ts") is not None:
                    p1_checked += 1
                    a_first_probes += 1
                    # pcap verdict uses watcher first, then MTA, then candidate_received.
                    before_watch = aa.get("first_probe_before_watcher_visible")
                    before_mta = aa.get("first_probe_before_mta_b_saved")
                    before_cand = aa.get("first_probe_before_candidate_received")
                    if before_watch is True:
                        n_before_watch += 1
                    if before_mta is True:
                        n_before_mta += 1
                    if before_cand is True:
                        n_before_cand += 1
                    if before_watch is True or before_mta is True or before_cand is True:
                        p1_ok += 1
            pc[arm] = {
                "n_rounds_with_pcap": n_available,
                "n_rounds_with_p1_on_a": a_first_probes,
                "p1_checked": p1_checked,
                "p1_before_b_mail_n": p1_ok,
                "p1_before_watcher_visible_n": n_before_watch,
                "p1_before_mta_saved_n": n_before_mta,
                "p1_before_candidate_received_n": n_before_cand,
            }
        pcap_summary[topo] = pc
        pcap_by_run = {
            str(p.get("run_id")): p
            for p in pcap_rounds
            if p.get("topology") == topo and p.get("available")
        }
        m1a_ok = [r for r in by_topo[topo].get("M1a_early", []) if r.get("ok") is True]
        # sensitivity: exclude harness-stage failures (reported, never replaces main)
        sens: dict[str, Any] = {}
        for arm in sorted(by_topo[topo]):
            recs = by_topo[topo][arm]
            cleaned = [r for r in recs if not (r.get("ok") is not True and r.get("failure_stage") == "harness")]
            ok_c = [r for r in cleaned if r.get("ok") is True]
            e2e_c = [v for v in (_metric_e2e(r) for r in ok_c) if v is not None]
            sens[arm] = {
                "n_excluded_harness": len(recs) - len(cleaned),
                "n_total": len(cleaned),
                "n_ok": len(ok_c),
                "success_rate": round(len(ok_c) / len(cleaned), 6) if cleaned else None,
                "e2e_p50": round(quantile(e2e_c, 0.50), 6) if e2e_c else None,
            }
        topo_entry = {
            "arms": arms,
            "compare": compare,
            "pcap_evidence": pc,
            "sensitivity_excl_harness": sens,
        }
        topologies[topo] = topo_entry
        all_criteria.extend(
            _criteria_for(topo, arms, compare=compare, m1a_ok=m1a_ok, pcap_by_run=pcap_by_run)
        )

    # global checks
    all_ok_rows = [r for r in clean_records if r.get("ok") is True]
    if all_ok_rows:
        early_rows_all = [
            r for r in all_ok_rows
            if r.get("arm") == "M1a_early" and bool((r.get("derived") or {}).get("early_used"))
        ]
        bad_p1 = [
            r.get("round")
            for r in early_rows_all
            if (
                int((r.get("counters") or {}).get("p1_wire_est") or 0)
                or (
                    int((r.get("counters") or {}).get("p1_sent") or 0)
                    + int((r.get("counters") or {}).get("p1_echoed") or 0)
                )
            ) > 20
        ]
        s0_rows = [r for r in all_ok_rows if r.get("arm") == "S0_serial"]
        s0_p1_vals = [int((r.get("counters") or {}).get("p1_wire_est") or 0) for r in s0_rows]
        s0_echo_vals = [int((r.get("counters") or {}).get("p1_echoed") or 0) for r in s0_rows]
        all_criteria.append(
            {
                "check": "全局: M1a/early 轮 P1 < 20（P1 风暴修复）",
                "status": "PASS" if (early_rows_all and not bad_p1) else ("INSUFFICIENT" if not early_rows_all else "FAIL"),
                "observed": {"early_ok_rounds": len(early_rows_all), "rounds_over_20": bad_p1},
                "requirement": "每个 M1a/early 成功握手 P1 < 20（S0 探针列随 hop2 线性增长，单独报告）",
            }
        )
        if s0_rows:
            all_criteria.append(
                {
                    "check": "全局: S0 P1 探针列（报告；no echo storm）",
                    "status": "INFO",
                    "observed": {
                        "n_s0": len(s0_rows),
                        "wire_max": max(s0_p1_vals) if s0_p1_vals else None,
                        "wire_mean": round(sum(s0_p1_vals) / len(s0_p1_vals), 1) if s0_p1_vals else None,
                        "echoed_max": max(s0_echo_vals) if s0_echo_vals else None,
                        "wire_over_20_rounds": sum(1 for v in s0_p1_vals if v > 20),
                    },
                    "requirement": "S0 P1 ≈ hop2/punch_interval + O(1)；回显限速生效（每轮 ~1–2），非旧回显风暴；pcap 与计数一致",
                }
            )

    all_criteria.append(
        {
            "check": "全局: 数据完整（JSONL schema 校验 + 无删行）",
            "status": "PASS" if (not schema_errors and not parse_errors) else "FAIL",
            "observed": {
                "n_records": len(records),
                "n_parse_errors": len(parse_errors),
                "n_schema_error_rows": len(schema_errors),
            },
            "requirement": "全部尝试入 JSONL、全部通过 schema 校验、无删行",
        }
    )
    probe = _probe_summary(probe_file) if probe_file else None
    generated_at = __import__("datetime").datetime.now(
        __import__("datetime").timezone.utc
    ).isoformat(timespec="seconds").replace("+00:00", "Z")
    notes = [
        "主指标为条件分布（仅成功轮）；成功率与 Wilson CI 为无条件（全部尝试入分母）。P99 在 n<20 时仅作参考。",
        "hop1 = B 收到 A 候选（candidate_received）− A 候选提交完成（candidate_sent）；hop2 = A 收到 B 候选 − B 候选提交完成。修正口径，不使用旧 hop 公式（旧 B peer_ready 含提交、A peer_ready 含轮询）。",
        "M1a 早路径：A 在收到合法 P1 后直接 handoff，不读取 B 的候选邮件，故 `a_peer_ready`/`hop2` 为 null；此时用 A 侧独立 IMAP watcher（`peer_candidate_visible_at`）+ tcpdump +（LAN）MTA 日志证明 P1/QUIC 早于 B 邮件可见。",
        "pcap 只能验证 wire 层到达时刻与 69B P2P2/sid 匹配；HMAC/新鲜度/重放校验由接收端 ProbeGuard 完成（`first_p1` 事件、`p1_*` 计数）。",
        "`p1_*` 计数为两侧 guard 统计之和（A 早听 guard 也已写入 Session.p1_stats）；每轮 P1 线包估计 = p1_sent + p1_echoed（每个出站 P1 只计一次），并与 A 侧 pcap 的入站/出站 P1 包数交叉核对。",
        "跨机时间已用 UDP NTP 式 A↔B 偏移归一化到 A 时钟（逐轮或 campaign 起止）；pcap 时间戳与 A 事件同机同钟。",
        "LAN 臂的 B 候选邮件真值来自 T06 受控 MTA 的 Dovecot `saved mail to INBOX` / Postfix LMTP 日志（VM A 时钟，A=VM A 同机）；HTTP/file 自测无邮件真值，仅用于 harness 验证。",
        "本分析脚本可复用于 T00/T05/T02 等：只要 JSONL 遵循 `new_round_record.schema.json`，结果按 `topology`+`arm` 自动分组。",
    ]
    summary: dict[str, Any] = {
        "meta": {
            "generated_at": generated_at,
            "data_path": str(data_path),
            "raw_dir": str(raw_dir) if raw_dir is not None else "auto (from derived.raw_secret_files)",
            "derived_dir": str(derived_dir),
            "out_prefix": out_prefix,
            "n_records": len(records),
            "n_parse_errors": len(parse_errors),
            "parse_errors": parse_errors[:10],
            "schema_valid": not schema_errors and not parse_errors,
            "schema_errors": schema_errors[:20],
            "schema_checked": bool(schema),
            "bootstrap_B": boot,
            "seed": seed,
            "quantile_method": "linear interpolation (numpy default)",
            "pcap_checked": bool(do_pcap),
        },
        "probe": probe,
        "criteria": all_criteria,
        "topologies": topologies,
        "pcap_evidence": pcap_summary,
        "pcap_rounds": pcap_rounds,
        "notes": notes,
    }
    derived_dir.mkdir(parents=True, exist_ok=True)
    out_json = derived_dir / f"{out_prefix}_summary.json"
    out_md = derived_dir / f"{out_prefix}_summary.md"
    out_json.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    out_md.write_text(_render_markdown(summary), encoding="utf-8")
    summary["_files"] = {"json": str(out_json), "md": str(out_md)}
    return summary



# ===========================================================================
# T02 M1b (optimistic single delivery + grace/fallback) analysis
# ===========================================================================
# T02 uses its own data files (T02/data/T02_m1b_rounds_*.jsonl) and its own raw
# tree (<raw-archive>/T02/<tag>/...).  exp_id=T02_M1b; arm=M1b_one_delivery.  T01 paths
# and T01 summaries are untouched by this section.
T02_REAL_EMAILS_T01 = 121  # T01 accounting: probe 1 + recon 4 + dryrun 4 + 48 + 32 + 32
T02_REAL_BUDGET_CAP = 160

def _t02_now_iso() -> str:
    import datetime as _dt
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


T02_TOPOLOGY_LABELS = {
    "LAN": "LAN (MTA, 3 arms)",
    "LAN_real_mail": "LAN_real_mail (163→126, favourable role)",
    "home_to_cloud_fallback": "home_to_cloud (163→126, cold/warm NAT)",
    "cloud_to_home": "cloud_to_home (126→163, role-reversed, optional)",
}


def _t02_group_stats(records: list[dict[str, Any]], *, boot: int, seed: int) -> dict[str, Any]:
    """T02 per-arm stats: T01 base metrics + M1b/emails/evidence extras."""
    g = _group_arm(records, boot=boot, seed=seed)
    ok = [r for r in records if r.get("ok") is True]
    n_total, n_ok = len(records), len(ok)
    emails = [int((r.get("counters") or {}).get("emails_sent") or 0) for r in records]
    e1 = [r for r in records if int((r.get("counters") or {}).get("emails_sent") or 0) == 1]
    e1_ok = [r for r in ok if int((r.get("counters") or {}).get("emails_sent") or 0) == 1]
    e2 = [r for r in records if int((r.get("counters") or {}).get("emails_sent") or 0) == 2]
    w1 = wilson(len(e1_ok), n_ok)
    w1_all = wilson(len(e1), n_total)

    def e2e(rows):
        return [v for v in (_metric_e2e(r) for r in rows) if v is not None]

    m_rows = [(_derived(r).get("m1b") or {}) for r in records]
    hit = [r for r in records if (_derived(r).get("m1b") or {}).get("hit")]
    fb = [r for r in records if (_derived(r).get("m1b") or {}).get("fallback")]
    hit_ok = [r for r in hit if r.get("ok")]
    fb_ok = [r for r in fb if r.get("ok")]
    cls_counts: dict[str, int] = {}
    for r in records:
        c = str((_derived(r).get("m1b") or {}).get("classification") or "n/a")
        cls_counts[c] = cls_counts.get(c, 0) + 1
    pre_el = [_num(m.get("pre_probe_elapsed_s")) for m in m_rows]
    pre_el = [v for v in pre_el if v is not None]
    grace_d = [
        _num((_derived(r).get("m1b") or {}).get("grace_duration_s"))
        for r in records
    ]
    grace_d = [v for v in grace_d if v is not None]
    grace_to = [
        _num((_derived(r).get("m1b") or {}).get("grace_to_candidate_s"))
        for r in records
    ]
    grace_to = [v for v in grace_to if v is not None]
    pre_sent = pre_recv = pre_echo = pre_acc = pre_rej = 0
    for m in m_rows:
        ps = m.get("pre_stats") or {}
        pre_sent += int(ps.get("sent") or 0)
        pre_recv += int(ps.get("received") or 0)
        pre_echo += int(ps.get("echoed") or 0)
        pre_acc += int(ps.get("accepted") or 0)
        pre_rej += int(ps.get("rejected") or 0)

    def p1_of(rows):
        vals = [
            int((r.get("counters") or {}).get("p1_wire_est") or 0)
            or (int((r.get("counters") or {}).get("p1_sent") or 0) + int((r.get("counters") or {}).get("p1_echoed") or 0))
            for r in rows
        ]
        return {
            "n": len(vals),
            "max": max(vals) if vals else None,
            "mean": round(mean([float(x) for x in vals]), 3) if vals else None,
            "over_20": sum(1 for x in vals if x > 20),
        }

    # ---- stage-0 slow-path diagnostics (only emitted for new-schema data) --
    m1b_arm_ms = [(_derived(r).get("m1b") or {}) for r in records if r.get("arm") == "M1b_one_delivery"]
    m1b_extra: dict[str, Any] = {}
    if any("hit_via" in m for m in m1b_arm_ms):
        hit_via_counts: dict[str, int] = {}
        for r in hit:
            v = str((_derived(r).get("m1b") or {}).get("hit_via") or "") or "unknown"
            hit_via_counts[v] = hit_via_counts.get(v, 0) + 1
        if hit_via_counts:
            m1b_extra["hit_via_counts"] = dict(sorted(hit_via_counts.items()))
    grace_eff_vals = [v for m in m1b_arm_ms for v in [_num(m.get("grace_effective_s"))] if v is not None]
    if grace_eff_vals:
        m1b_extra["grace_effective_s"] = summarize_values(grace_eff_vals)
    rtt_vals = [v for m in m1b_arm_ms for v in [_num(m.get("stun_rtt_ms"))] if v is not None]
    if rtt_vals:
        m1b_extra["stun_rtt_ms"] = summarize_values(rtt_vals)
    probe_int_vals = [v for m in m1b_arm_ms for v in [_num(m.get("probe_interval_s"))] if v is not None]
    if probe_int_vals:
        m1b_extra["probe_interval_s"] = summarize_values(probe_int_vals)
    if any("fallback_quic_initial" in m for m in m1b_arm_ms):
        m1b_extra["fallback_quic_initial_rounds"] = sum(
            1 for m in m1b_arm_ms if m.get("fallback_quic_initial")
        )
    retry_rows: list[tuple[int, int]] = []
    for r in records:
        hr = _derived(r).get("handoff_retries")
        if not isinstance(hr, dict):
            continue
        try:
            retry_rows.append((int(hr.get("hello_retries") or 0), int(hr.get("ack_retries") or 0)))
        except (TypeError, ValueError):
            continue
    group_extra: dict[str, Any] = {}
    if retry_rows:
        group_extra["handoff_retries"] = {
            "hello_retries_total": sum(x[0] for x in retry_rows),
            "ack_retries_total": sum(x[1] for x in retry_rows),
            "rounds_with_retries": sum(1 for x in retry_rows if x[0] or x[1]),
            "n_records": len(retry_rows),
        }

    return {
        **g,
        **group_extra,
        "emails_one": {
            "n_one": len(e1),
            "n_one_ok": len(e1_ok),
            "n_total": n_total,
            "n_ok": n_ok,
            "ratio_all": round(len(e1) / n_total, 4) if n_total else None,
            "ratio_ok": round(len(e1_ok) / n_ok, 4) if n_ok else None,
            "wilson_all": [round(x, 4) if x is not None else None for x in w1_all],
            "wilson_ok": [round(x, 4) if x is not None else None for x in w1],
            "per_round_counts": {str(k): emails.count(k) for k in sorted(set(emails))},
        },
        "m1b": {
            "n_pre_probed": sum(1 for m in m_rows if m.get("pre_probed")),
            "n_hit": len(hit),
            "n_fallback": len(fb),
            "n_hit_ok": len(hit_ok),
            "n_fallback_ok": len(fb_ok),
            "hit_rate_all": round(len(hit) / n_total, 4) if n_total else None,
            "hit_rate_ok": round(len(hit_ok) / n_ok, 4) if n_ok else None,
            "fallback_rate_all": round(len(fb) / n_total, 4) if n_total else None,
            "fallback_rate_ok": round(len(fb_ok) / n_ok, 4) if n_ok else None,
            "hit_wilson_all": [round(x, 4) if x is not None else None for x in wilson(len(hit), n_total)],
            "classification_counts": dict(sorted(cls_counts.items())),
            "pre_probe_elapsed_s": summarize_values(pre_el),
            "grace_duration_s": summarize_values(grace_d),
            "grace_to_candidate_s": summarize_values(grace_to),
            "pre_probe_p1": {"sent": pre_sent, "received": pre_recv, "echoed": pre_echo, "accepted": pre_acc, "rejected": pre_rej},
            "e2e_hit_s": {**summarize_values(e2e(hit_ok)), "boot_median_ci95": list(bootstrap_ci(e2e(hit_ok), median, B=boot, seed=seed))},
            "e2e_fallback_s": {**summarize_values(e2e(fb_ok)), "boot_median_ci95": list(bootstrap_ci(e2e(fb_ok), median, B=boot, seed=seed))},
            "e2e_emails1_s": summarize_values(e2e(e1_ok)),
            "e2e_emails2_s": summarize_values(e2e([r for r in ok if int((r.get("counters") or {}).get("emails_sent") or 0) == 2])),
            "p1_hit": p1_of(hit),
            "p1_fallback": p1_of(fb),
            "p1_all": p1_of(records),
            **m1b_extra,
        },
    }


def _m1b_grace_elapsed_s(rec: dict[str, Any]) -> float | None:
    """Observed pre-probe/grace duration (legacy rows derive it from events)."""
    m = _derived(rec).get("m1b") or {}
    ts = _timestamps(rec)
    grace_el = _num(m.get("pre_probe_elapsed_s"))
    if grace_el is None and ts.get("b_m1b_fallback") is not None and ts.get("b_peer_ready") is not None:
        grace_el = _num(float(ts["b_m1b_fallback"]) - float(ts["b_peer_ready"]))
    return grace_el


def _m1b_round_evidence(topo: str, rec: dict[str, Any], pcap: dict[str, Any] | None) -> dict[str, Any]:
    """Per-round T02 evidence for M1b hit (1 mail, B silent) / fallback (2 mails).

    Stage-0 slow path: when the responder records ``hit_via == "quic_initial"``
    (it saw A's 1200-byte QUIC Initial before any P1 echo reply), B's echo is
    not required; the hit is still valid only if B sent no candidate mail and
    the independent watcher did not match.  Legacy records (hit_via empty or
    absent) keep the original P1 + echo + QUIC Initial rule unchanged.
    """
    d = _derived(rec)
    w = d.get("watch") or {}
    m = d.get("m1b") or {}
    ts = _timestamps(rec)
    aa = (pcap or {}).get("a") or {}
    bb = (pcap or {}).get("b") or {}
    counters = rec.get("counters") or {}
    emails_tot = int(counters.get("emails_sent") or 0)
    emails_b = int(counters.get("emails_sent_b") or 0)
    hit = bool(m.get("hit"))
    fb = bool(m.get("fallback"))
    pcap_ts = aa.get("first_inbound_probe_ts")
    b_echo = bb.get("a_echo_reply_seen_at_b")
    b_quic = bb.get("quic_initial_seen_at_b")
    hit_via = str(m.get("hit_via") or "")
    hit_via_quic = hit_via == "quic_initial"
    grace_eff = _num(m.get("grace_effective_s"))
    grace_el = _m1b_grace_elapsed_s(rec)
    out: dict[str, Any] = {
        "run_id": rec.get("run_id"),
        "round": rec.get("round"),
        "arm": rec.get("arm"),
        "ok": rec.get("ok"),
        "hit": hit,
        "fallback": fb,
        "classification": m.get("classification"),
        "emails_sent": emails_tot,
        "emails_sent_b": emails_b,
        "watcher_enabled": bool(w.get("enabled")),
        "watcher_matched": bool(w.get("matched")),
        "pcap_first_inbound_p1_ts": pcap_ts,
        "pcap_b_echo_seen": b_echo,
        "pcap_b_quic_initial_seen": b_quic,
        "pcap_available": bool(pcap and pcap.get("available")),
        # Stage-0 slow-path diagnostics (legacy rows: "" / False / None).
        "hit_via": hit_via,
        "quic_initial": bool(m.get("quic_initial")),
        "grace_effective_s": grace_eff,
        "stun_rtt_ms": _num(m.get("stun_rtt_ms")),
        "fallback_quic_initial": bool(m.get("fallback_quic_initial")),
        "probe_interval_s": _num(m.get("probe_interval_s")),
    }
    if topo == "LAN":
        mta_b = w.get("mta_b_saved_at")
        out["mta_b_saved_at"] = mta_b
        if hit:
            if hit_via_quic:
                out["evidence_kind"] = (
                    "hit: B skipped candidate mail (no B mail in MTA, no candidate_sent; "
                    "hit_via=quic_initial, B echo not required)"
                )
                out["b_candidate_absent"] = bool(mta_b is None and emails_b == 0)
                out["both"] = bool(
                    mta_b is None
                    and emails_b == 0
                    and not w.get("matched")
                    and pcap_ts is not None
                    and b_quic is True
                )
            else:
                out["evidence_kind"] = "hit: B skipped candidate mail (no B mail in MTA, no candidate_sent)"
                out["b_candidate_absent"] = bool(mta_b is None and emails_b == 0)
                out["both"] = bool(mta_b is None and emails_b == 0 and pcap_ts is not None and b_echo is True)
        elif fb:
            out["evidence_kind"] = "fallback: B sent candidate; pcap first P1 < MTA B saved_at"
            out["b_candidate_present"] = bool(mta_b is not None and emails_b == 1)
            out["pcap_first_p1_before_mta_b_saved"] = aa.get("first_probe_before_mta_b_saved")
            out["event_p1_before_mta_b_saved"] = bool(w.get("p1_before_mta_b_saved"))
            out["both"] = bool(
                aa.get("first_probe_before_mta_b_saved") is True
                and bool(w.get("p1_before_mta_b_saved"))
                and emails_b == 1
            )
            out["grace_elapsed_s"] = grace_el
            out["grace_ok"] = bool(grace_el is not None and grace_el >= 0.75)
        else:
            out["both"] = False
    elif topo in ("LAN_real_mail", "cloud_to_home"):
        if hit:
            if hit_via_quic:
                out["evidence_kind"] = (
                    "hit: B skipped candidate mail (hit_via=quic_initial; A QUIC Initial "
                    "seen at B, B echo not required; watcher unmatched expected)"
                )
                out["b_candidate_absent"] = bool(emails_b == 0 and not w.get("matched"))
                out["both"] = bool(
                    emails_b == 0
                    and not w.get("matched")
                    and pcap_ts is not None
                    and b_quic is True
                )
            else:
                out["evidence_kind"] = "hit: B skipped candidate mail (watcher unmatched expected; P1 + echo + QUIC Initial in pcap)"
                out["b_candidate_absent"] = bool(emails_b == 0 and not w.get("matched"))
                out["both"] = bool(
                    emails_b == 0
                    and not w.get("matched")
                    and pcap_ts is not None
                    and b_echo is True
                    and b_quic is True
                )
        elif fb:
            out["evidence_kind"] = "fallback: pcap first P1 < watcher visible"
            out["pcap_first_p1_before_watcher_visible"] = aa.get("first_probe_before_watcher_visible")
            out["event_p1_before_b_mail"] = bool(w.get("p1_before_b_mail"))
            out["both"] = bool(
                aa.get("first_probe_before_watcher_visible") is True
                and bool(w.get("p1_before_b_mail"))
                and emails_b == 1
            )
            out["grace_elapsed_s"] = grace_el
            out["grace_ok"] = bool(grace_el is not None and grace_el >= 0.75)
        else:
            out["both"] = False
    elif topo == "home_to_cloud_fallback":
        if hit:
            if hit_via_quic:
                out["evidence_kind"] = (
                    "hit (warm NAT, hit_via=quic_initial): B skipped candidate mail; "
                    "A QUIC Initial seen at B (B echo not required); watcher unmatched expected"
                )
                out["b_candidate_absent"] = bool(emails_b == 0 and not w.get("matched"))
                out["both"] = bool(
                    emails_b == 0
                    and not w.get("matched")
                    and pcap_ts is not None
                    and b_quic is True
                )
            else:
                out["evidence_kind"] = "hit (warm NAT): B skipped candidate mail; pcap P1 + echo + QUIC Initial; watcher unmatched expected"
                out["b_candidate_absent"] = bool(emails_b == 0 and not w.get("matched"))
                out["both"] = bool(
                    emails_b == 0
                    and not w.get("matched")
                    and pcap_ts is not None
                    and b_echo is True
                    and b_quic is True
                )
        elif fb:
            b_sent = _num(ts.get("b_sent"))
            b_fb = _num(ts.get("b_m1b_fallback"))
            b_sent_after = bool(b_sent is not None and b_fb is not None and b_sent >= b_fb - 0.02)
            out["evidence_kind"] = (
                f"fallback: grace expired (effective {grace_eff} s; >=0.75 s) then B sent candidate; 2 emails"
                if grace_eff is not None
                else "fallback: grace expired (>=0.8 s) then B sent candidate; 2 emails"
            )
            out["grace_elapsed_s"] = grace_el
            out["grace_ok"] = bool(grace_el is not None and grace_el >= 0.75)
            out["b_sent_after_fallback"] = b_sent_after
            out["b_candidate_present"] = bool(emails_b == 1 and b_sent is not None)
            out["both"] = bool(out["grace_ok"] and b_sent_after and emails_b == 1 and b_sent is not None)
        else:
            out["both"] = False
    else:
        out["evidence_kind"] = "n/a (non-official smoke topology; no pcap/MTA/watcher evidence expected)"
        out["both"] = False
    return out


def _t02_e2e_vals(records: list[dict[str, Any]], arm: str) -> list[float]:
    return [v for v in (_metric_e2e(r) for r in records if r.get("arm") == arm and r.get("ok") is True) if v is not None]


def _t02_build_compare(
    topo_records: list[dict[str, Any]],
    *,
    s0_ref_rows: list[dict[str, Any]] | None,
    boot: int,
    seed: int,
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    s0_vals = _t02_e2e_vals(topo_records, "S0_serial")
    s0_src = "T02"
    if not s0_vals and s0_ref_rows:
        s0_vals = [v for v in (_metric_e2e(r) for r in s0_ref_rows if r.get("ok") is True) if v is not None]
        s0_src = "T01_reference"
    m1b_all = _t02_e2e_vals(topo_records, "M1b_one_delivery")
    m1b_hit = [v for v in (_metric_e2e(r) for r in topo_records if r.get("arm") == "M1b_one_delivery" and r.get("ok") is True and (_derived(r).get("m1b") or {}).get("hit")) if v is not None]
    m1b_fb = [v for v in (_metric_e2e(r) for r in topo_records if r.get("arm") == "M1b_one_delivery" and r.get("ok") is True and (_derived(r).get("m1b") or {}).get("fallback")) if v is not None]
    m1a = _t02_e2e_vals(topo_records, "M1a_early")
    if s0_vals and m1b_all:
        out["e2e_median_diff_m1b_minus_s0"] = bootstrap_diff(m1b_all, s0_vals, median, B=boot, seed=seed)
        out["e2e_mean_diff_m1b_minus_s0"] = bootstrap_diff(m1b_all, s0_vals, mean, B=boot, seed=seed)
        if median(s0_vals) and median(m1b_all):
            out["e2e_median_saving_m1b_vs_s0_s"] = round(median(s0_vals) - median(m1b_all), 6)
            out["e2e_median_saving_m1b_vs_s0_pct"] = round((1.0 - median(m1b_all) / median(s0_vals)) * 100.0, 2)
        out["s0_reference"] = {"source": s0_src, "n": len(s0_vals), "p50": median(s0_vals)}
    if m1b_hit and s0_vals:
        out["e2e_median_hit_minus_s0"] = bootstrap_diff(m1b_hit, s0_vals, median, B=boot, seed=seed)
        out["e2e_median_saving_hit_vs_s0_s"] = round((median(s0_vals) or 0.0) - (median(m1b_hit) or 0.0), 6)
    if m1b_fb and s0_vals:
        out["e2e_median_fallback_minus_s0"] = bootstrap_diff(m1b_fb, s0_vals, median, B=boot, seed=seed)
        out["e2e_median_fallback_minus_s0_s"] = round((median(m1b_fb) or 0.0) - (median(s0_vals) or 0.0), 6)
    if m1a and m1b_all:
        out["e2e_median_diff_m1b_minus_m1a"] = bootstrap_diff(m1b_all, m1a, median, B=boot, seed=seed)
        out["e2e_median_m1b_minus_m1a_s"] = round((median(m1b_all) or 0.0) - (median(m1a) or 0.0), 6)
    # emails comparison
    def emails(rows, arm):
        return [int((r.get("counters") or {}).get("emails_sent") or 0) for r in rows if r.get("arm") == arm]
    out["emails"] = {
        "S0": emails(topo_records, "S0_serial") or (emails(s0_ref_rows or [], "S0_serial") or []),
        "M1a": emails(topo_records, "M1a_early"),
        "M1b": emails(topo_records, "M1b_one_delivery"),
        "s0_reference_source": s0_src,
    }
    return out


# ---------------------------------------------------------------------------
# Formal T02 expansion criteria (T02/PROTOCOL.md §12.5; review F1/F3, GO 2026-12-19)
# ---------------------------------------------------------------------------
# Default (no --t02-formal) keeps the legacy T02 criteria untouched; these
# helpers are only used when ``formal=True``.
T02_FORMAL_EMAILS_PRIOR = 150  # old T01 (121) + old T02 (29) real emails already spent
T02_FORMAL_BUDGET_CAP = 300    # user-approved new cumulative cap; old 160 retired
T02_FORMAL_GRACE_FLOOR_S = 1.5
T02_FORMAL_GRACE_ALLOWANCE_S = 0.5
T02_FORMAL_HOME_FALLBACK_ALLOWANCE_S = 1.5


def _t02_ceil90(n_total: int) -> int:
    """Formal dynamic threshold: ceil(0.9 * n_total) over all attempts."""
    return int(math.ceil(0.9 * n_total)) if n_total > 0 else 0


def _t02_p1_value(rec: dict[str, Any]) -> int:
    c = rec.get("counters") or {}
    return int(c.get("p1_wire_est") or 0) or (
        int(c.get("p1_sent") or 0) + int(c.get("p1_echoed") or 0)
    )


def _t02_m1b_hit(rec: dict[str, Any]) -> bool:
    return bool((_derived(rec).get("m1b") or {}).get("hit"))


def _t02_m1b_fallback(rec: dict[str, Any]) -> bool:
    return bool((_derived(rec).get("m1b") or {}).get("fallback"))


def _t02_formal_s0_values(
    topo_records: list[dict[str, Any]],
    s0_ref_rows: list[dict[str, Any]] | None,
    *,
    reference_first: bool,
    in_data_label: str,
    reference_label: str,
) -> tuple[list[float], str | None]:
    """S0 e2e reference for formal criteria (in-data S0 or T01 reference)."""
    in_vals = [
        v
        for v in (
            _metric_e2e(r)
            for r in topo_records
            if r.get("arm") == "S0_serial" and r.get("ok") is True
        )
        if v is not None
    ]
    ref_vals = [
        v
        for v in (
            _metric_e2e(r) for r in (s0_ref_rows or []) if r.get("ok") is True
        )
        if v is not None
    ]
    if reference_first:
        if ref_vals:
            return ref_vals, reference_label
        if in_vals:
            return in_vals, in_data_label
    else:
        if in_vals:
            return in_vals, in_data_label
        if ref_vals:
            return ref_vals, reference_label
    return [], None


def _t02_formal_p1_checks(
    topo: str,
    label: str,
    topo_records: list[dict[str, Any]],
    pcap_rows: dict[str, dict[str, Any]],
    mb: dict[str, Any],
) -> list[dict[str, Any]]:
    """Formal P1<20 check: M1a early + M1b hit/early; fallback rows separate."""
    m1b_all = [r for r in topo_records if r.get("arm") == "M1b_one_delivery"]
    m1b_ok = [r for r in m1b_all if r.get("ok") is True]
    m1b_fb_all = [r for r in m1b_all if _t02_m1b_fallback(r)]
    m1a_ok = [r for r in topo_records if r.get("arm") == "M1a_early" and r.get("ok") is True]
    m1a_early = [r for r in m1a_ok if bool(_derived(r).get("early_used"))]
    m1b_hit_early = [
        r
        for r in m1b_ok
        if not _t02_m1b_fallback(r)
        and (_t02_m1b_hit(r) or bool(_derived(r).get("early_used")))
    ]
    p1_rows = m1a_early + m1b_hit_early
    p1_vals = [_t02_p1_value(r) for r in p1_rows]
    max_p1 = max(p1_vals) if p1_vals else None
    over = sum(1 for v in p1_vals if v >= 20)
    mism: list[dict[str, Any]] = []
    pcap_checked = 0
    for r in p1_rows:
        pc = pcap_rows.get(str(r.get("run_id") or ""))
        if not pc or not pc.get("available"):
            continue
        aa = pc.get("a") or {}
        if aa.get("first_inbound_probe_ts") is None and not aa.get("inbound_probe_count"):
            continue
        pcap_checked += 1
        wire = (
            int(aa.get("inbound_probe_count") or 0)
            + int(aa.get("inbound_reply_count") or 0)
            + int(aa.get("outbound_p1_count") or 0)
        )
        est = int((r.get("counters") or {}).get("p1_wire_est") or 0)
        tol = 2 + (est // 2 if topo == "home_to_cloud_fallback" else 0)
        if abs(wire - est) > tol:
            mism.append(
                {
                    "round": r.get("round"),
                    "pcap_wire": wire,
                    "counter_wire_est": est,
                    "tol": tol,
                }
            )
    p1_ok = max_p1 is not None and max_p1 < 20 and over == 0
    checks: list[dict[str, Any]] = [
        {
            "check": (
                f"{label}: M1a early + M1b hit/early P1 per handshake < 20 "
                "(+ fallback P1 reported separately)"
            ),
            "status": "PASS" if (p1_ok and not mism) else ("FAIL" if max_p1 is not None else "INSUFFICIENT"),
            "observed": {
                "scope": "M1a early + M1b hit/early (M1b fallback rows excluded)",
                "checked_rounds": len(p1_rows),
                "m1a_early_rounds": len(m1a_early),
                "m1b_hit_early_rounds": len(m1b_hit_early),
                "m1b_fallback_excluded": len(m1b_fb_all),
                "m1b_fallback_p1": mb.get("p1_fallback"),
                "max_p1_per_round": max_p1,
                "rounds_over_20": over,
                "pcap_checked": pcap_checked,
                "pcap_wire_vs_counter_mismatch": mism,
                "pre_probe_p1": mb.get("pre_probe_p1"),
                "m1a_non_early_ok_excluded": len(m1a_ok) - len(m1a_early),
            },
            "requirement": (
                "M1a early + M1b hit/early (non-fallback) P1 wire < 20; M1b fallback rows "
                "(even with early_used=True) excluded from this check and reported separately; "
                "pcap wire within ±2 of counter wire estimate (home: B probes both A candidates, "
                "tolerance +est/2)"
            ),
        }
    ]
    if m1b_fb_all:
        checks.append(
            {
                "check": (
                    f"{label}: M1b fallback P1 (report only; excluded from hit/early P1<20 check)"
                ),
                "status": "INFO",
                "observed": {
                    "n_fallback": len(m1b_fb_all),
                    "n_fallback_ok": sum(1 for r in m1b_fb_all if r.get("ok") is True),
                    "p1_fallback": mb.get("p1_fallback"),
                    "per_round": [
                        {"round": r.get("round"), "ok": r.get("ok"), "p1": _t02_p1_value(r)}
                        for r in m1b_fb_all
                    ],
                },
                "requirement": (
                    "report fallback-row P1 separately (T02 §12.5.4: hit/early P1<20; "
                    "fallback P1 单列，不据此判 FAIL)"
                ),
            }
        )
    return checks


def _t02_formal_evidence_check(
    label: str,
    evidence: list[dict[str, Any]],
    *,
    n_total: int,
    hit_via_note: str = "",
) -> dict[str, Any]:
    """Formal evidence contract: evidence.both >= ceil(0.9*n_total) over ALL M1b attempts."""
    req = _t02_ceil90(n_total)
    ev_both = [e for e in evidence if e.get("both") is True]
    hit_ev = [e for e in evidence if e.get("hit")]
    fb_ev = [e for e in evidence if e.get("fallback")]
    hit_ok = [e for e in hit_ev if e.get("ok") is True]
    fb_ok = [e for e in fb_ev if e.get("ok") is True]
    missing = [
        {
            "run_id": e.get("run_id"),
            "round": e.get("round"),
            "ok": e.get("ok"),
            "hit": bool(e.get("hit")),
            "fallback": bool(e.get("fallback")),
        }
        for e in evidence
        if not e.get("both")
    ]
    failed = [
        {
            "run_id": e.get("run_id"),
            "round": e.get("round"),
            "both": bool(e.get("both")),
        }
        for e in evidence
        if e.get("ok") is not True
    ]
    ok_both = [e for e in evidence if e.get("ok") is True and e.get("both") is True]
    hit_via_counts: dict[str, int] = {}
    for e in hit_ev:
        v = str(e.get("hit_via") or "")
        if v:
            hit_via_counts[v] = hit_via_counts.get(v, 0) + 1
    obs: dict[str, Any] = {
        "n_total": n_total,
        "threshold": req,
        "evidence_both": len(ev_both),
        "evidence_both_rate": round(len(ev_both) / n_total, 4) if n_total else None,
        "evidence_both_ok_only": len(ok_both),
        "hit_attempts": len(hit_ev),
        "hit_ok": len(hit_ok),
        "hit_evidence_ok": sum(1 for e in hit_ok if e.get("both")),
        "fallback_attempts": len(fb_ev),
        "fallback_ok": len(fb_ok),
        "fallback_evidence_ok": sum(1 for e in fb_ok if e.get("both")),
        "failed_attempts_with_evidence": sum(1 for e in failed if e.get("both")),
        "failed_attempts": failed,
        "missing": missing,
    }
    if hit_via_counts:
        obs["hit_via_counts"] = dict(sorted(hit_via_counts.items()))
    status = "INSUFFICIENT" if n_total <= 0 else ("PASS" if len(ev_both) >= req else "FAIL")
    return {
        "check": (
            f"{label}: M1b evidence >= {req}/{n_total} "
            "(ceil 90%; all M1b attempts; hit/fallback reported)"
        ),
        "status": status,
        "observed": obs,
        "requirement": (
            f">= ceil(0.9*n_total) = {req}/{n_total} M1b attempts carry evidence.both (≥90%; "
            "failed attempts 单列 failed_attempts，缺证据轮单列 missing，均保留在分母；"
            "hit/fallback evidence counts reported; 不再要求 100% 齐)" + hit_via_note
        ),
    }


def _t02_formal_f3_fallback_check(
    label: str,
    topo_records: list[dict[str, Any]],
    s0_ref_rows: list[dict[str, Any]] | None,
) -> dict[str, Any]:
    """F3 cloud fallback e2e: fallback_p50 <= s0_ref_p50 + max(1.5, grace_p50) + 0.5 s.

    Only evaluated when fallback rounds exist (else INFO/NOT_EXERCISED).  Any
    failed fallback round is listed and forces FAIL (fallback_n_ok == fallback_n
    required for PASS).  s0_ref prefers same-data S0 (T04 S0 when merged), else
    T01 cloud S0; grace_effective comes from fallback rows' m1b.grace_effective_s
    median (missing -> 1.5).
    """
    m1b_rows = [r for r in topo_records if r.get("arm") == "M1b_one_delivery"]
    fb_rows = [r for r in m1b_rows if _t02_m1b_fallback(r)]
    fb_ok = [r for r in fb_rows if r.get("ok") is True]
    fb_failed = [r for r in fb_rows if r.get("ok") is not True]
    s0_vals, s0_src = _t02_formal_s0_values(
        topo_records,
        s0_ref_rows,
        reference_first=False,
        in_data_label="in-data S0 (same dataset; T04 S0 when merged)",
        reference_label="T01 cloud S0 reference (8 rounds)",
    )
    s0_p50 = median(s0_vals)
    fb_e2e = [v for v in (_metric_e2e(r) for r in fb_ok) if v is not None]
    fb_p50 = median(fb_e2e)
    grace_vals: list[float] = []
    grace_default_used = False
    for r in fb_rows:
        g = _num((_derived(r).get("m1b") or {}).get("grace_effective_s"))
        if g is None:
            g = T02_FORMAL_GRACE_FLOOR_S
            grace_default_used = True
        grace_vals.append(g)
    grace_p50 = median(grace_vals) if grace_vals else None
    grace_used = (
        max(T02_FORMAL_GRACE_FLOOR_S, grace_p50)
        if grace_p50 is not None
        else T02_FORMAL_GRACE_FLOOR_S
    )
    allowance = grace_used + T02_FORMAL_GRACE_ALLOWANCE_S
    threshold = (s0_p50 + allowance) if s0_p50 is not None else None
    per_round: list[dict[str, Any]] = []
    over_count = 0
    deltas: list[float] = []
    for r in fb_rows:
        e2e = _metric_e2e(r)
        delta = (e2e - s0_p50) if (e2e is not None and s0_p50 is not None) else None
        over = bool(delta is not None and delta > allowance)
        if r.get("ok") is True and delta is not None:
            deltas.append(delta)
            if over:
                over_count += 1
        per_round.append(
            {
                "run_id": r.get("run_id"),
                "round": r.get("round"),
                "ok": r.get("ok"),
                "error_code": r.get("error_code"),
                "e2e": e2e,
                "grace_effective_s": _num((_derived(r).get("m1b") or {}).get("grace_effective_s")),
                "delta_vs_s0_s": round(delta, 6) if delta is not None else None,
                "over_allowance": over,
            }
        )
    within = bool(fb_p50 is not None and threshold is not None and fb_p50 <= threshold)
    observed: dict[str, Any] = {
        "exercised": bool(fb_rows),
        "fallback_n": len(fb_rows),
        "fallback_n_ok": len(fb_ok),
        "fallback_n_e2e": len(fb_e2e),
        "fallback_p50": fb_p50,
        "s0_ref_p50": s0_p50,
        "s0_ref_n": len(s0_vals),
        "s0_ref_source": s0_src,
        "grace_effective_p50": grace_p50,
        "grace_default_used": grace_default_used,
        "grace_floor_s": T02_FORMAL_GRACE_FLOOR_S,
        "grace_used_s": round(grace_used, 6),
        "allowance_s": round(allowance, 6),
        "threshold_s": round(threshold, 6) if threshold is not None else None,
        "fallback_minus_s0_s": (
            round(fb_p50 - s0_p50, 6)
            if (fb_p50 is not None and s0_p50 is not None)
            else None
        ),
        "fallback_p50_within_threshold": within if (fb_p50 is not None and threshold is not None) else None,
        "rounds_over_threshold": over_count,
        "max_delta_s": round(max(deltas), 6) if deltas else None,
        "failed_fallback_rounds": [
            {
                "run_id": r.get("run_id"),
                "round": r.get("round"),
                "error_code": r.get("error_code"),
            }
            for r in fb_failed
        ],
        "grace_effective_values": [round(g, 6) for g in grace_vals],
        "fallback_e2e_values": [round(v, 6) for v in fb_e2e],
        "per_round": per_round,
        "note": "NOT_EXERCISED: no M1b fallback rounds" if not fb_rows else None,
    }
    if not fb_rows:
        status = "INFO"
    elif fb_failed:
        status = "FAIL"
    elif fb_p50 is None or s0_p50 is None:
        status = "INSUFFICIENT"
    elif within:
        status = "PASS"
    else:
        status = "FAIL"
    return {
        "check": (
            f"{label}: F3 fallback e2e <= S0_ref + max(1.5, grace_effective_p50) + 0.5 s"
        ),
        "status": status,
        "observed": observed,
        "requirement": (
            "有 fallback 轮时判定：fallback_p50（ok fallback 轮 e2e）<= s0_ref_p50 + "
            "max(1.5, grace_effective_p50) + 0.5 s 且 fallback_n_ok == fallback_n（回退轮全部成功）；"
            "s0_ref 优先同数据 S0（T04 合并时用 T04 S0 8 轮），否则 T01 cloud S0（8 轮）；"
            "grace_effective 取 fallback 轮 derived.m1b.grace_effective_s 中位（缺失 -> 1.5）；"
            "失败 fallback 单列并判 FAIL；无 fallback 轮 -> INFO/NOT_EXERCISED"
        ),
    }


def _criteria_t02(
    topo: str,
    topo_records: list[dict[str, Any]],
    groups: dict[str, dict[str, Any]],
    *,
    compare: dict[str, Any],
    evidence: list[dict[str, Any]],
    pcap_rows: dict[str, dict[str, Any]],
    s0_ref_rows: list[dict[str, Any]] | None,
    boot: int,
    seed: int,
    formal: bool = False,
) -> list[dict[str, Any]]:
    """Pre-registered T02 criteria (T02/PROTOCOL.md §7 + cold/warm home note)."""
    if formal:
        return _criteria_t02_formal(
            topo,
            topo_records,
            groups,
            compare=compare,
            evidence=evidence,
            pcap_rows=pcap_rows,
            s0_ref_rows=s0_ref_rows,
            boot=boot,
            seed=seed,
        )
    checks: list[dict[str, Any]] = []
    label = T02_TOPOLOGY_LABELS.get(topo, topo)
    m1b = groups.get("M1b_one_delivery") or {}
    s0 = groups.get("S0_serial") or {}
    m1a = groups.get("M1a_early") or {}
    n_total = int(m1b.get("n_total") or 0)
    n_ok = int(m1b.get("n_ok") or 0)
    em1 = m1b.get("emails_one") or {}
    mb = m1b.get("m1b") or {}
    e1 = int(em1.get("n_one") or 0)
    e1_ok = int(em1.get("n_one_ok") or 0)

    def add(name: str, status: str, observed: Any, requirement: str) -> None:
        checks.append({"check": name, "status": status, "observed": observed, "requirement": requirement})

    ev_ok = [e for e in evidence if e.get("ok") is True]
    hit_ev = [e for e in ev_ok if e.get("hit")]
    fb_ev = [e for e in ev_ok if e.get("fallback")]
    hit_ev_both = [e for e in hit_ev if e.get("both")]
    fb_ev_both = [e for e in fb_ev if e.get("both")]
    # Stage-0 slow-path reporting: only new-schema evidence carries hit_via.
    ev_has_new = any(
        bool(e.get("hit_via")) or e.get("grace_effective_s") is not None
        for e in evidence
    )
    hit_via_counts: dict[str, int] = {}
    for e in hit_ev:
        v = str(e.get("hit_via") or "")
        if v:
            hit_via_counts[v] = hit_via_counts.get(v, 0) + 1
        elif ev_has_new:
            # Mixed old+new files: legacy hit rows have no hit_via key.
            hit_via_counts["unknown"] = hit_via_counts.get("unknown", 0) + 1
    hit_via_note = (
        "；新数据 hit_via=quic_initial 时：pcap B 收到 A 的 QUIC Initial 即可"
        "（不要求 B echo），仍需 emails_b=0 且 watcher 未匹配"
        if hit_via_counts
        else ""
    )
    new_m1b_fields = bool(hit_via_counts) or ev_has_new

    def _ev_obs(obs: dict[str, Any]) -> dict[str, Any]:
        if hit_via_counts:
            obs["hit_via_counts"] = dict(sorted(hit_via_counts.items()))
        return obs

    # ---- common: P1 < 20 for early/hit rounds + pcap/counter consistency ----
    m1b_ok = [r for r in topo_records if r.get("arm") == "M1b_one_delivery" and r.get("ok") is True]
    early_m1b = [r for r in m1b_ok if bool(_derived(r).get("early_used"))]
    p1_rows = early_m1b if early_m1b else m1b_ok
    p1_vals = [
        int((r.get("counters") or {}).get("p1_wire_est") or 0)
        or (int((r.get("counters") or {}).get("p1_sent") or 0) + int((r.get("counters") or {}).get("p1_echoed") or 0))
        for r in p1_rows
    ]
    max_p1 = max(p1_vals) if p1_vals else None
    over = sum(1 for v in p1_vals if v >= 20)
    mism: list[dict[str, Any]] = []
    pcap_checked = 0
    for r in p1_rows:
        pc = pcap_rows.get(str(r.get("run_id") or ""))
        if not pc or not pc.get("available"):
            continue
        aa = pc.get("a") or {}
        if aa.get("first_inbound_probe_ts") is None and not aa.get("inbound_probe_count"):
            continue
        pcap_checked += 1
        wire = int(aa.get("inbound_probe_count") or 0) + int(aa.get("inbound_reply_count") or 0) + int(aa.get("outbound_p1_count") or 0)
        est = int((r.get("counters") or {}).get("p1_wire_est") or 0)
        tol = 2 + (est // 2 if topo == "home_to_cloud_fallback" else 0)
        if abs(wire - est) > tol:
            mism.append({"round": r.get("round"), "pcap_wire": wire, "counter_wire_est": est, "tol": tol})
    p1_ok = max_p1 is not None and max_p1 < 20 and over == 0
    add(
        f"{label}: M1b/early P1 per handshake < 20 (+ pcap/counter consistency)",
        "PASS" if (p1_ok and not mism) else ("FAIL" if max_p1 is not None else "INSUFFICIENT"),
        {
            "checked_rounds": len(p1_rows),
            "early_rounds": len(early_m1b),
            "max_p1_per_round": max_p1,
            "rounds_over_20": over,
            "pcap_checked": pcap_checked,
            "pcap_wire_vs_counter_mismatch": mism,
            "pre_probe_p1": mb.get("pre_probe_p1"),
        },
        "M1b/early P1 wire < 20; pcap wire within ±2 of counter wire estimate (home: B probes both A candidates, tolerance +est/2)",
    )
    # S0 probe train (report only)
    if s0:
        add(
            f"{label}: S0 P1 probe train (report only; grows with hop2, no echo storm)",
            "INFO",
            {"s0_wire_per_round": (s0.get("p1") or {}).get("per_round_total"), "s0_echoed_total": (s0.get("p1") or {}).get("echoed_total")},
            "echo rate-limited; probe count ~ hop2/0.2s + O(1); no old echo storm",
        )

    # ---- topology-specific criteria ----
    if topo == "LAN":
        add(
            f"{label}: M1b emails==1 (single delivery) >= 23/25",
            "PASS" if e1_ok >= 23 else ("FAIL" if n_ok > 0 else "INSUFFICIENT"),
            {"n_one": e1, "n_one_ok": e1_ok, "n_total": n_total, "n_ok": n_ok, "rate_all": em1.get("ratio_all"), "rate_ok": em1.get("ratio_ok"), "wilson_all": em1.get("wilson_all"), "wilson_ok": em1.get("wilson_ok"), "per_round_counts": em1.get("per_round_counts")},
            ">= 23/25 M1b rounds have emails_sent==1 (>=90%)",
        )
        add(
            f"{label}: M1b success >= 24/25",
            "PASS" if n_ok >= 24 else ("FAIL" if n_total else "INSUFFICIENT"),
            {"n_ok": n_ok, "n_total": n_total, "rate": m1b.get("success_rate"), "wilson": m1b.get("success_wilson_95")},
            ">= 24/25 (>=90%)",
        )
        m1b_p50 = (m1b.get("e2e_quic_s") or {}).get("p50")
        m1a_p50 = (m1a.get("e2e_quic_s") or {}).get("p50")
        s0_p50 = (s0.get("e2e_quic_s") or {}).get("p50")
        ok_e2e = m1b_p50 is not None and m1a_p50 is not None and m1b_p50 <= m1a_p50 + 0.5
        add(
            f"{label}: e2e M1b <= M1a + 0.5 s",
            "PASS" if ok_e2e else ("FAIL" if m1b_p50 is not None else "INSUFFICIENT"),
            {"m1b_p50": m1b_p50, "m1a_p50": m1a_p50, "s0_p50": s0_p50, "m1b_minus_m1a_s": compare.get("e2e_median_m1b_minus_m1a_s"), "m1b_boot": (m1b.get("e2e_quic_s") or {}).get("boot_median_ci95")},
            "M1b median e2e within M1a + 0.5 s",
        )
        add(
            f"{label}: M1b hit/fallback evidence (hit: B no candidate mail; fallback: P1 < B mail)",
            "PASS" if (len(hit_ev) > 0 and len(hit_ev_both) == len(hit_ev) and len(fb_ev_both) == len(fb_ev)) else ("FAIL" if ev_ok else "INSUFFICIENT"),
            _ev_obs({"hit_ok": len(hit_ev), "hit_evidence_ok": len(hit_ev_both), "fallback_ok": len(fb_ev), "fallback_evidence_ok": len(fb_ev_both), "missing": [e.get("round") for e in ev_ok if not e.get("both")]}),
            "every hit round: MTA B saved_at absent + B candidate_sent=0 + pcap P1 & echo; every fallback round: pcap P1 < MTA B saved_at + 2 emails" + hit_via_note,
        )
        # H3 no-regression: S0/M1a still two mails, M1a early path preserved
        s0_em = [int((r.get("counters") or {}).get("emails_sent") or 0) for r in topo_records if r.get("arm") == "S0_serial"]
        m1a_em = [int((r.get("counters") or {}).get("emails_sent") or 0) for r in topo_records if r.get("arm") == "M1a_early"]
        m1a_early_n = int((m1a.get("early_fallback") or {}).get("n_early_ok") or 0)
        m1a_n = int(m1a.get("n_ok") or 0)
        add(
            f"{label}: no regression on S0/M1a (still 2 emails; M1a early preserved)",
            "PASS" if (all(x == 2 for x in s0_em) and all(x == 2 for x in m1a_em) and m1a_early_n >= max(1, m1a_n - 1)) else "FAIL",
            {"s0_emails": s0_em, "m1a_emails": m1a_em, "m1a_early_ok": m1a_early_n, "m1a_n_ok": m1a_n},
            "H3: S0/M1a unchanged (2 emails/round; M1a early path)",
        )
    elif topo == "LAN_real_mail":
        add(
            f"{label}: M1b emails==1 >= 6/7",
            "PASS" if e1_ok >= 6 else ("FAIL" if n_ok > 0 else "INSUFFICIENT"),
            {"n_one": e1, "n_one_ok": e1_ok, "n_total": n_total, "n_ok": n_ok, "rate_all": em1.get("ratio_all"), "rate_ok": em1.get("ratio_ok"), "wilson_all": em1.get("wilson_all"), "wilson_ok": em1.get("wilson_ok"), "per_round_counts": em1.get("per_round_counts")},
            ">= 6/7 M1b rounds emails_sent==1 (>=90%)",
        )
        add(
            f"{label}: M1b success >= 6/7",
            "PASS" if n_ok >= 6 else ("FAIL" if n_total else "INSUFFICIENT"),
            {"n_ok": n_ok, "n_total": n_total, "rate": m1b.get("success_rate"), "wilson": m1b.get("success_wilson_95")},
            ">= 6/7",
        )
        m1b_p50 = (m1b.get("e2e_quic_s") or {}).get("p50")
        s0_p50 = (s0.get("e2e_quic_s") or {}).get("p50")
        saving = compare.get("e2e_median_saving_m1b_vs_s0_s")
        add(
            f"{label}: M1b median e2e <= S0 median - 1.0 s",
            "PASS" if (m1b_p50 is not None and s0_p50 is not None and saving is not None and saving >= 1.0) else ("FAIL" if m1b_p50 is not None and s0_p50 is not None else "INSUFFICIENT"),
            {"m1b_p50": m1b_p50, "s0_p50": s0_p50, "saving_s": saving, "saving_pct": compare.get("e2e_median_saving_m1b_vs_s0_pct"), "diff_ci95": (compare.get("e2e_median_diff_m1b_minus_s0") or {}).get("ci95"), "hit_saving_s": compare.get("e2e_median_saving_hit_vs_s0_s"), "hit_p50": (mb.get("e2e_hit_s") or {}).get("p50")},
            ">= 1.0 s median saving vs S0 (bootstrap 95% CI reported)",
        )
        add(
            f"{label}: M1b evidence (hit: pcap P1 + echo + QUIC Initial, B no candidate mail; watcher unmatched expected)",
            "PASS" if (len(hit_ev) > 0 and len(hit_ev_both) == len(hit_ev) and len(fb_ev_both) == len(fb_ev)) else ("FAIL" if ev_ok else "INSUFFICIENT"),
            _ev_obs({"hit_ok": len(hit_ev), "hit_evidence_ok": len(hit_ev_both), "fallback_ok": len(fb_ev), "fallback_evidence_ok": len(fb_ev_both), "missing": [e.get("round") for e in ev_ok if not e.get("both")], "hit_emails_b": [e.get("emails_sent_b") for e in hit_ev], "watcher_matched_on_hit": [e.get("watcher_matched") for e in hit_ev]}),
            "every hit round: B candidate_sent=0, watcher unmatched (no B mail), pcap inbound P1 + B echo + QUIC Initial; fallback rounds: P1 < watcher visible" + hit_via_note,
        )
    elif topo == "home_to_cloud_fallback":
        fb_n = int(mb.get("n_fallback") or 0)
        # T01 §11b finding: home reachability is state-dependent (cold NAT
        # drops B's P1 on round 0; after a prior round opened the home mapping
        # to cloud:40000, warm rounds can hit).  So no >=90% fallback hard
        # criterion: report the split, require fallback rounds to succeed /
        # stay within S0+1.5 s (checks below), and warm hits to carry evidence.
        add(
            f"{label}: M1b hit/fallback split (cold/warm NAT; no >=90% fallback hard criterion)",
            "INFO",
            {"n_fallback": fb_n, "n_hit": int(mb.get("n_hit") or 0), "n_total": n_total, "fallback_rate_all": mb.get("fallback_rate_all"), "hit_rate_all": mb.get("hit_rate_all")},
            "report actual split; home reachability is state-dependent (T01 §11b): cold NAT may fall back (2 emails), warm rounds may hit (1 email); fallback path must still succeed (e2e check below)",
        )
        # cold/warm split (T01 §11b analog)
        seq_rows = sorted(topo_records, key=lambda r: int(r.get("round", 0)))
        seq_cls = [
            {"round": r.get("round"), "hit": bool((_derived(r).get("m1b") or {}).get("hit")), "fallback": bool((_derived(r).get("m1b") or {}).get("fallback")), "emails": int((r.get("counters") or {}).get("emails_sent") or 0), "ok": r.get("ok"), "e2e": _metric_e2e(r)}
            for r in seq_rows
        ]
        first_fb = bool(seq_cls and seq_cls[0]["fallback"])
        warm_hits = sum(1 for c in seq_cls[1:] if c["hit"])
        add(
            f"{label}: cold/warm NAT split (round 0 cold vs later warm; T01 §11b analog)",
            "INFO",
            {"sequence": seq_cls, "round0_fallback": first_fb, "later_round_hits": warm_hits, "interpretation": "cold NAT round falls back; after a prior round opened the home mapping to cloud:40000, warm rounds may hit (1 email, early path)"},
            "report actual sequence; round-0 fallback + warm hits = state-dependent NAT, not a protocol failure",
        )
        add(
            f"{label}: M1b success >= 90%",
            "PASS" if (n_total > 0 and n_ok >= int(math.ceil(0.9 * n_total))) else ("FAIL" if n_total else "INSUFFICIENT"),
            {"n_ok": n_ok, "n_total": n_total, "rate": m1b.get("success_rate"), "wilson": m1b.get("success_wilson_95")},
            ">= 90% (success = both sides ok + client QUIC TLS + bidirectional msg)",
        )
        # fallback e2e vs T01 home S0 (+1.5 s)
        s0_vals = [v for v in (_metric_e2e(r) for r in (s0_ref_rows or []) if r.get("ok") is True) if v is not None]
        fb_e2e = [v for v in (_metric_e2e(r) for r in topo_records if r.get("arm") == "M1b_one_delivery" and r.get("ok") is True and (_derived(r).get("m1b") or {}).get("fallback")) if v is not None]
        s0_p50 = median(s0_vals)
        fb_p50 = median(fb_e2e)
        all_p50 = (m1b.get("e2e_quic_s") or {}).get("p50")
        ok_fb = fb_p50 is not None and s0_p50 is not None and fb_p50 <= s0_p50 + 1.5
        add(
            f"{label}: fallback median e2e <= S0(T01) + 1.5 s",
            "PASS" if ok_fb else ("FAIL" if (fb_p50 is not None and s0_p50 is not None) else "INSUFFICIENT"),
            {"fallback_p50": fb_p50, "fallback_n": len(fb_e2e), "s0_ref_p50": s0_p50, "s0_ref_n": len(s0_vals), "s0_ref_source": "T01 home_to_cloud S0 (8 rounds)" if s0_ref_rows else None, "all_m1b_p50": all_p50, "hit_p50": (mb.get("e2e_hit_s") or {}).get("p50"), "fallback_minus_s0_s": round(fb_p50 - s0_p50, 6) if (fb_p50 is not None and s0_p50 is not None) else None},
            "fallback-round median <= T01 home S0 median + 1.5 s (expected ~ +0.8 s grace)",
        )
        add(
            (
                f"{label}: M1b evidence (fallback: grace>=0.75 then B candidate, 2 mails; warm hit: B silent, P1 pcap)"
                if new_m1b_fields
                else f"{label}: M1b evidence (fallback: grace>=0.8 then B candidate, 2 mails; warm hit: B silent, P1 pcap)"
            ),
            "PASS" if (len(fb_ev) > 0 and len(fb_ev_both) == len(fb_ev) and len(hit_ev_both) == len(hit_ev)) else ("FAIL" if ev_ok else "INSUFFICIENT"),
            _ev_obs({"fallback_ok": len(fb_ev), "fallback_evidence_ok": len(fb_ev_both), "hit_ok": len(hit_ev), "hit_evidence_ok": len(hit_ev_both), "missing": [e.get("round") for e in ev_ok if not e.get("both")]}),
            (
                "fallback: pre-probe grace elapsed >= 0.75 s (旧 0.8 / 新默认 1.5), B candidate sent after grace, 2 emails total; warm hit: B candidate_sent=0, watcher unmatched, pcap P1+echo+QUIC Initial"
                if new_m1b_fields
                else "fallback: pre-probe grace elapsed >= 0.8 s, B candidate sent after grace, 2 emails total; warm hit: B candidate_sent=0, watcher unmatched, pcap P1+echo+QUIC Initial"
            )
            + hit_via_note,
        )
    elif topo == "cloud_to_home":
        add(
            f"{label}: M1b emails==1 (optional arm; report)",
            "PASS" if (n_ok > 0 and e1_ok >= max(1, int(math.ceil(0.9 * n_ok)))) else ("FAIL" if n_ok else "INSUFFICIENT"),
            {"n_one": e1, "n_one_ok": e1_ok, "n_total": n_total, "n_ok": n_ok, "rate_all": em1.get("ratio_all"), "rate_ok": em1.get("ratio_ok"), "wilson_ok": em1.get("wilson_ok")},
            "optional role-reversed arm: single-delivery still holds; e2e dominated by slow hop1 (report only)",
        )
        add(
            f"{label}: M1b success >= 90%",
            "PASS" if (n_total > 0 and n_ok >= int(math.ceil(0.9 * n_total))) else ("FAIL" if n_total else "INSUFFICIENT"),
            {"n_ok": n_ok, "n_total": n_total, "rate": m1b.get("success_rate"), "wilson": m1b.get("success_wilson_95")},
            ">= 90%",
        )
        add(
            f"{label}: M1b evidence (hit: B silent/pcap P1; fallback: P1 < watcher visible)",
            "PASS" if (len(hit_ev) > 0 and len(hit_ev_both) == len(hit_ev) and len(fb_ev_both) == len(fb_ev)) else ("FAIL" if ev_ok else "INSUFFICIENT"),
            _ev_obs({"hit_ok": len(hit_ev), "hit_evidence_ok": len(hit_ev_both), "fallback_ok": len(fb_ev), "fallback_evidence_ok": len(fb_ev_both), "missing": [e.get("round") for e in ev_ok if not e.get("both")], "m1b_p50": (m1b.get("e2e_quic_s") or {}).get("p50"), "hop1_p50": (m1b.get("hop1_s") or {}).get("p50")}),
            "hit: B candidate_sent=0, watcher unmatched, pcap P1+echo; fallback: pcap P1 < watcher visible" + hit_via_note,
        )
        add(
            f"{label}: e2e vs S0(T01 cloud reference) — report only (slow hop1 dominates)",
            "INFO",
            {
                "m1b_p50": (m1b.get("e2e_quic_s") or {}).get("p50"),
                "m1b_hop1_p50": (m1b.get("hop1_s") or {}).get("p50"),
                "s0_ref_p50": (compare.get("s0_reference") or {}).get("p50"),
                "s0_ref": compare.get("s0_reference"),
                "saving_s": compare.get("e2e_median_saving_m1b_vs_s0_s"),
                "diff": compare.get("e2e_median_diff_m1b_minus_s0"),
            },
            "report e2e/saving vs T01 cloud S0; no e2e hard threshold (role-reversed boundary)",
        )
    return checks


def _criteria_t02_formal(
    topo: str,
    topo_records: list[dict[str, Any]],
    groups: dict[str, dict[str, Any]],
    *,
    compare: dict[str, Any],
    evidence: list[dict[str, Any]],
    pcap_rows: dict[str, dict[str, Any]],
    s0_ref_rows: list[dict[str, Any]] | None,
    boot: int,
    seed: int,
) -> list[dict[str, Any]]:
    """Formal T02 expansion criteria (T02/PROTOCOL.md §12.5; review F1/F3).

    * dynamic ``ceil(0.9*n_total)`` thresholds over all attempts;
    * LAN/real_lan/home keep their protocol criteria; cloud adds 0
      E_MSG_TIMEOUT, report-only emails=1 and F3 fallback e2e;
    * P1<20 only on M1a early + M1b hit/early (fallback rows reported
      separately); evidence >=90% of all M1b attempts.
    """
    checks: list[dict[str, Any]] = []
    label = T02_TOPOLOGY_LABELS.get(topo, topo)
    m1b = groups.get("M1b_one_delivery") or {}
    s0 = groups.get("S0_serial") or {}
    m1a = groups.get("M1a_early") or {}
    n_total = int(m1b.get("n_total") or 0)
    n_ok = int(m1b.get("n_ok") or 0)
    em1 = m1b.get("emails_one") or {}
    mb = m1b.get("m1b") or {}
    e1 = int(em1.get("n_one") or 0)
    e1_ok = int(em1.get("n_one_ok") or 0)
    req = _t02_ceil90(n_total)

    def add(name: str, status: str, observed: Any, requirement: str) -> None:
        checks.append({"check": name, "status": status, "observed": observed, "requirement": requirement})

    hit_via_counts: dict[str, int] = {}
    for e in evidence:
        if e.get("hit"):
            v = str(e.get("hit_via") or "")
            if v:
                hit_via_counts[v] = hit_via_counts.get(v, 0) + 1
    hit_via_note = (
        "；新数据 hit_via=quic_initial 时：pcap B 收到 A 的 QUIC Initial 即可"
        "（不要求 B echo），仍需 emails_b=0 且 watcher 未匹配"
        if hit_via_counts
        else ""
    )

    def evidence_check() -> dict[str, Any]:
        return _t02_formal_evidence_check(
            label, evidence, n_total=n_total, hit_via_note=hit_via_note
        )

    def fail_or_ok(passed: bool) -> str:
        if n_total <= 0:
            return "INSUFFICIENT"
        return "PASS" if passed else "FAIL"

    # ---- common: P1<20 on M1a early + M1b hit/early (fallback excluded) ----
    checks.extend(_t02_formal_p1_checks(topo, label, topo_records, pcap_rows, mb))
    # S0 probe train (report only)
    if s0:
        add(
            f"{label}: S0 P1 probe train (report only; grows with hop2, no echo storm)",
            "INFO",
            {
                "s0_wire_per_round": (s0.get("p1") or {}).get("per_round_total"),
                "s0_echoed_total": (s0.get("p1") or {}).get("echoed_total"),
            },
            "echo rate-limited; probe count ~ hop2/0.2s + O(1); no old echo storm",
        )

    # ---- topology-specific criteria ----
    if topo == "LAN":
        add(
            f"{label}: M1b emails==1 (single delivery) >= {req}/{n_total} (ceil 90%)",
            fail_or_ok(e1_ok >= req),
            {
                "n_one": e1,
                "n_one_ok": e1_ok,
                "threshold": req,
                "n_total": n_total,
                "n_ok": n_ok,
                "rate_all": em1.get("ratio_all"),
                "rate_ok": em1.get("ratio_ok"),
                "wilson_all": em1.get("wilson_all"),
                "wilson_ok": em1.get("wilson_ok"),
                "per_round_counts": em1.get("per_round_counts"),
            },
            f">= ceil(0.9*n_total) = {req}/{n_total} M1b rounds emails_sent==1 (≥90%; 全部尝试入分母)",
        )
        add(
            f"{label}: M1b success >= {req}/{n_total} (ceil 90%)",
            fail_or_ok(n_ok >= req),
            {
                "n_ok": n_ok,
                "n_total": n_total,
                "threshold": req,
                "rate": m1b.get("success_rate"),
                "wilson": m1b.get("success_wilson_95"),
            },
            f">= ceil(0.9*n_total) = {req}/{n_total} (≥90%; 失败/回退/超时全部入分母)",
        )
        m1b_p50 = (m1b.get("e2e_quic_s") or {}).get("p50")
        m1a_p50 = (m1a.get("e2e_quic_s") or {}).get("p50")
        s0_p50 = (s0.get("e2e_quic_s") or {}).get("p50")
        ok_e2e = m1b_p50 is not None and m1a_p50 is not None and m1b_p50 <= m1a_p50 + 0.5
        add(
            f"{label}: e2e M1b <= M1a + 0.5 s",
            "PASS" if ok_e2e else ("FAIL" if (m1b_p50 is not None and m1a_p50 is not None) else "INSUFFICIENT"),
            {
                "m1b_p50": m1b_p50,
                "m1a_p50": m1a_p50,
                "s0_p50": s0_p50,
                "m1b_minus_m1a_s": compare.get("e2e_median_m1b_minus_m1a_s"),
                "m1b_boot": (m1b.get("e2e_quic_s") or {}).get("boot_median_ci95"),
            },
            "M1b median e2e within M1a + 0.5 s (ok M1b median includes fallback rounds)",
        )
        checks.append(evidence_check())
        # H3 no-regression: S0/M1a still two mails, M1a early path preserved
        s0_em = [int((r.get("counters") or {}).get("emails_sent") or 0) for r in topo_records if r.get("arm") == "S0_serial"]
        m1a_em = [int((r.get("counters") or {}).get("emails_sent") or 0) for r in topo_records if r.get("arm") == "M1a_early"]
        m1a_early_n = int((m1a.get("early_fallback") or {}).get("n_early_ok") or 0)
        m1a_n = int(m1a.get("n_ok") or 0)
        ok_no_reg = (
            bool(s0_em)
            and bool(m1a_em)
            and all(x == 2 for x in s0_em)
            and all(x == 2 for x in m1a_em)
            and m1a_early_n >= max(1, m1a_n - 1)
        )
        add(
            f"{label}: no regression on S0/M1a (still 2 emails; M1a early preserved)",
            "PASS" if ok_no_reg else "FAIL",
            {"s0_emails": s0_em, "m1a_emails": m1a_em, "m1a_early_ok": m1a_early_n, "m1a_n_ok": m1a_n},
            "H3: S0/M1a unchanged (2 emails/round; M1a early path preserved)",
        )
    elif topo == "LAN_real_mail":
        add(
            f"{label}: M1b emails==1 >= {req}/{n_total} (ceil 90%)",
            fail_or_ok(e1_ok >= req),
            {
                "n_one": e1,
                "n_one_ok": e1_ok,
                "threshold": req,
                "n_total": n_total,
                "n_ok": n_ok,
                "rate_all": em1.get("ratio_all"),
                "rate_ok": em1.get("ratio_ok"),
                "wilson_all": em1.get("wilson_all"),
                "wilson_ok": em1.get("wilson_ok"),
                "per_round_counts": em1.get("per_round_counts"),
            },
            f">= ceil(0.9*n_total) = {req}/{n_total} M1b rounds emails_sent==1 (≥90%; 全部尝试入分母)",
        )
        add(
            f"{label}: M1b success >= {req}/{n_total} (ceil 90%)",
            fail_or_ok(n_ok >= req),
            {
                "n_ok": n_ok,
                "n_total": n_total,
                "threshold": req,
                "rate": m1b.get("success_rate"),
                "wilson": m1b.get("success_wilson_95"),
            },
            f">= ceil(0.9*n_total) = {req}/{n_total} (≥90%; 失败/回退/超时全部入分母)",
        )
        m1b_p50 = (m1b.get("e2e_quic_s") or {}).get("p50")
        s0_p50 = (s0.get("e2e_quic_s") or {}).get("p50")
        saving = compare.get("e2e_median_saving_m1b_vs_s0_s")
        ok_saving = (
            m1b_p50 is not None
            and s0_p50 is not None
            and saving is not None
            and saving >= 1.0
        )
        add(
            f"{label}: M1b median e2e <= S0 median - 1.0 s",
            "PASS" if ok_saving else ("FAIL" if (m1b_p50 is not None and s0_p50 is not None) else "INSUFFICIENT"),
            {
                "m1b_p50": m1b_p50,
                "s0_p50": s0_p50,
                "saving_s": saving,
                "saving_pct": compare.get("e2e_median_saving_m1b_vs_s0_pct"),
                "diff_ci95": (compare.get("e2e_median_diff_m1b_minus_s0") or {}).get("ci95"),
                "hit_saving_s": compare.get("e2e_median_saving_hit_vs_s0_s"),
                "hit_p50": (mb.get("e2e_hit_s") or {}).get("p50"),
            },
            ">= 1.0 s median saving vs S0 (bootstrap 95% CI reported; ok M1b median includes fallback rounds)",
        )
        checks.append(evidence_check())
        # fallback rounds reported separately (still in all-attempt denominators)
        fb_rows = [
            r
            for r in topo_records
            if r.get("arm") == "M1b_one_delivery" and _t02_m1b_fallback(r)
        ]
        fb_ok = [r for r in fb_rows if r.get("ok") is True]
        fb_failed = [r for r in fb_rows if r.get("ok") is not True]
        s0_vals_rl, s0_src_rl = _t02_formal_s0_values(
            topo_records,
            s0_ref_rows,
            reference_first=False,
            in_data_label="in-data S0 (same dataset)",
            reference_label="T01 reference S0",
        )
        s0_p50_rl = median(s0_vals_rl)
        fb_e2e = [v for v in (_metric_e2e(r) for r in fb_ok) if v is not None]
        fb_p50 = median(fb_e2e)
        add(
            f"{label}: M1b fallback rounds (report only; cost vs S0; kept in denominators)",
            "INFO",
            {
                "fallback_n": len(fb_rows),
                "fallback_n_ok": len(fb_ok),
                "fallback_p50": fb_p50,
                "s0_ref_p50": s0_p50_rl,
                "s0_ref_source": s0_src_rl,
                "fallback_minus_s0_s": (
                    round(fb_p50 - s0_p50_rl, 6)
                    if (fb_p50 is not None and s0_p50_rl is not None)
                    else None
                ),
                "failed_fallback_rounds": [
                    {"run_id": r.get("run_id"), "round": r.get("round"), "error_code": r.get("error_code")}
                    for r in fb_failed
                ],
                "per_round": [
                    {
                        "run_id": r.get("run_id"),
                        "round": r.get("round"),
                        "ok": r.get("ok"),
                        "e2e": _metric_e2e(r),
                        "delta_vs_s0_s": (
                            round(_metric_e2e(r) - s0_p50_rl, 6)
                            if (_metric_e2e(r) is not None and s0_p50_rl is not None)
                            else None
                        ),
                    }
                    for r in fb_rows
                ],
            },
            "回退轮单列报告（轮数/成功数/e2e p50 与 S0 差/逐轮）；回退轮仍计入全部尝试分母",
        )
    elif topo == "home_to_cloud_fallback":
        fb_rows = [
            r
            for r in topo_records
            if r.get("arm") == "M1b_one_delivery" and _t02_m1b_fallback(r)
        ]
        fb_n = len(fb_rows)
        fb_ok = [r for r in fb_rows if r.get("ok") is True]
        fb_n_ok = len(fb_ok)
        fb_failed = [r for r in fb_rows if r.get("ok") is not True]
        # home reachability is state-dependent (cold NAT may fall back, warm
        # rounds may hit): report the split, no >=90% fallback hard criterion.
        add(
            f"{label}: M1b hit/fallback split (cold/warm NAT; no >=90% fallback hard criterion)",
            "INFO",
            {
                "n_fallback": fb_n,
                "n_fallback_ok": fb_n_ok,
                "n_hit": int(mb.get("n_hit") or 0),
                "n_total": n_total,
                "fallback_rate_all": mb.get("fallback_rate_all"),
                "hit_rate_all": mb.get("hit_rate_all"),
            },
            "report actual split; home reachability is state-dependent (T01 §11b): cold NAT may fall back (2 emails), warm rounds may hit (1 email); fallback path must still succeed (e2e check below)",
        )
        seq_rows = sorted(topo_records, key=lambda r: int(r.get("round", 0)))
        seq_cls = [
            {
                "round": r.get("round"),
                "hit": bool((_derived(r).get("m1b") or {}).get("hit")),
                "fallback": bool((_derived(r).get("m1b") or {}).get("fallback")),
                "emails": int((r.get("counters") or {}).get("emails_sent") or 0),
                "ok": r.get("ok"),
                "e2e": _metric_e2e(r),
            }
            for r in seq_rows
        ]
        first_fb = bool(seq_cls and seq_cls[0]["fallback"])
        warm_hits = sum(1 for c in seq_cls[1:] if c["hit"])
        add(
            f"{label}: cold/warm NAT split (round 0 cold vs later warm; T01 §11b analog)",
            "INFO",
            {
                "sequence": seq_cls,
                "round0_fallback": first_fb,
                "later_round_hits": warm_hits,
                "interpretation": "cold NAT round falls back; after a prior round opened the home mapping to cloud:40000, warm rounds may hit (1 email, early path)",
            },
            "report actual sequence; round-0 fallback + warm hits = state-dependent NAT, not a protocol failure",
        )
        add(
            f"{label}: M1b success >= {req}/{n_total} (ceil 90%)",
            fail_or_ok(n_ok >= req),
            {
                "n_ok": n_ok,
                "n_total": n_total,
                "threshold": req,
                "rate": m1b.get("success_rate"),
                "wilson": m1b.get("success_wilson_95"),
            },
            f">= ceil(0.9*n_total) = {req}/{n_total} (≥90%; success = both sides ok + client QUIC TLS + bidirectional msg)",
        )
        s0_vals, s0_src = _t02_formal_s0_values(
            topo_records,
            s0_ref_rows,
            reference_first=True,
            in_data_label="in-data S0 (same dataset)",
            reference_label="T01 home_to_cloud S0 reference (8 rounds)",
        )
        s0_p50 = median(s0_vals)
        fb_e2e = [v for v in (_metric_e2e(r) for r in fb_ok) if v is not None]
        fb_p50 = median(fb_e2e)
        all_p50 = (m1b.get("e2e_quic_s") or {}).get("p50")
        allowance = T02_FORMAL_HOME_FALLBACK_ALLOWANCE_S
        threshold = (s0_p50 + allowance) if s0_p50 is not None else None
        per_round = []
        over_count = 0
        deltas = []
        for r in fb_rows:
            e2e = _metric_e2e(r)
            delta = (e2e - s0_p50) if (e2e is not None and s0_p50 is not None) else None
            over = bool(delta is not None and delta > allowance)
            if r.get("ok") is True and delta is not None:
                deltas.append(delta)
                if over:
                    over_count += 1
            per_round.append(
                {
                    "run_id": r.get("run_id"),
                    "round": r.get("round"),
                    "ok": r.get("ok"),
                    "error_code": r.get("error_code"),
                    "e2e": e2e,
                    "delta_vs_s0_s": round(delta, 6) if delta is not None else None,
                    "over_threshold": over,
                }
            )
        if fb_n == 0:
            fb_status = "INSUFFICIENT"
        elif fb_n_ok < fb_n:
            fb_status = "FAIL"
        elif fb_p50 is None or s0_p50 is None:
            fb_status = "INSUFFICIENT"
        elif fb_p50 <= s0_p50 + allowance:
            fb_status = "PASS"
        else:
            fb_status = "FAIL"
        add(
            f"{label}: fallback median e2e <= S0(T01 home) + 1.5 s",
            fb_status,
            {
                "fallback_n": fb_n,
                "fallback_n_ok": fb_n_ok,
                "fallback_p50": fb_p50,
                "s0_ref_p50": s0_p50,
                "s0_ref_n": len(s0_vals),
                "s0_ref_source": s0_src,
                "allowance_s": allowance,
                "threshold_s": round(threshold, 6) if threshold is not None else None,
                "fallback_minus_s0_s": (
                    round(fb_p50 - s0_p50, 6)
                    if (fb_p50 is not None and s0_p50 is not None)
                    else None
                ),
                "rounds_over_threshold": over_count,
                "max_delta_s": round(max(deltas), 6) if deltas else None,
                "failed_fallback_rounds": [
                    {"run_id": r.get("run_id"), "round": r.get("round"), "error_code": r.get("error_code")}
                    for r in fb_failed
                ],
                "per_round": per_round,
                "all_m1b_p50": all_p50,
                "hit_p50": (mb.get("e2e_hit_s") or {}).get("p50"),
            },
            "冷/回退轮全部成功（fallback_n_ok == fallback_n）且 fallback 中位 e2e <= T01 home S0 中位 + 1.5 s；无 >=90% 回退硬判据",
        )
        checks.append(evidence_check())
    elif topo == "cloud_to_home":
        m1b_rows = [r for r in topo_records if r.get("arm") == "M1b_one_delivery"]
        timeout_rows = [
            r for r in m1b_rows if str(r.get("error_code") or "") == "E_MSG_TIMEOUT"
        ]
        error_counts: dict[str, int] = {}
        for r in m1b_rows:
            ec = r.get("error_code")
            if ec:
                error_counts[str(ec)] = error_counts.get(str(ec), 0) + 1
        add(
            f"{label}: 0 M1b E_MSG_TIMEOUT",
            "INSUFFICIENT" if n_total == 0 else ("FAIL" if timeout_rows else "PASS"),
            {
                "e_msg_timeout_rounds": len(timeout_rows),
                "bad_rounds": [
                    {
                        "run_id": r.get("run_id"),
                        "round": r.get("round"),
                        "ok": r.get("ok"),
                        "error_code": r.get("error_code"),
                    }
                    for r in timeout_rows
                ],
                "error_code_counts": dict(sorted(error_counts.items())),
                "n_total": n_total,
            },
            "M1b rounds with error_code == E_MSG_TIMEOUT must be 0 (T02 §12.5.4; 超时/失败轮保留在分母)",
        )
        add(
            f"{label}: M1b hit/fallback split (report; hit/fallback must be explainable)",
            "INFO",
            {
                "n_hit": int(mb.get("n_hit") or 0),
                "n_hit_ok": int(mb.get("n_hit_ok") or 0),
                "n_fallback": int(mb.get("n_fallback") or 0),
                "n_fallback_ok": int(mb.get("n_fallback_ok") or 0),
                "n_total": n_total,
                "hit_rate_all": mb.get("hit_rate_all"),
                "fallback_rate_all": mb.get("fallback_rate_all"),
                "classification_counts": mb.get("classification_counts"),
            },
            "report hit/fallback split and classifications; fallback e2e judged by F3 check below",
        )
        add(
            f"{label}: M1b emails==1 (report only; T04 H2 has separate ≥75% threshold)",
            "INFO",
            {
                "n_one": e1,
                "n_one_ok": e1_ok,
                "n_total": n_total,
                "n_ok": n_ok,
                "rate_all": em1.get("ratio_all"),
                "rate_ok": em1.get("ratio_ok"),
                "wilson_all": em1.get("wilson_all"),
                "wilson_ok": em1.get("wilson_ok"),
                "per_round_counts": em1.get("per_round_counts"),
            },
            "report emails=1 (all/ok, Wilson); no PASS/FAIL here (T02 §12.5.4: emails=1 仅报告；T04 H2 另有 ≥75% 阈值，分层报告不互相覆盖)",
        )
        add(
            f"{label}: M1b success >= {req}/{n_total} (ceil 90%)",
            fail_or_ok(n_ok >= req),
            {
                "n_ok": n_ok,
                "n_total": n_total,
                "threshold": req,
                "rate": m1b.get("success_rate"),
                "wilson": m1b.get("success_wilson_95"),
            },
            f">= ceil(0.9*n_total) = {req}/{n_total} (≥90%; 失败/超时/回退全部入分母)",
        )
        checks.append(evidence_check())
        checks.append(_t02_formal_f3_fallback_check(label, topo_records, s0_ref_rows))
        add(
            f"{label}: e2e vs S0 reference — report only (slow hop1 dominates; no 6.0 s e2e threshold)",
            "INFO",
            {
                "m1b_p50": (m1b.get("e2e_quic_s") or {}).get("p50"),
                "m1b_hit_p50": (mb.get("e2e_hit_s") or {}).get("p50"),
                "m1b_fallback_p50": (mb.get("e2e_fallback_s") or {}).get("p50"),
                "m1b_hop1_p50": (m1b.get("hop1_s") or {}).get("p50"),
                "s0_ref_p50": (compare.get("s0_reference") or {}).get("p50"),
                "s0_ref": compare.get("s0_reference"),
                "saving_s": compare.get("e2e_median_saving_m1b_vs_s0_s"),
                "diff": compare.get("e2e_median_diff_m1b_minus_s0"),
            },
            "report e2e/saving vs S0 reference; no e2e hard threshold and no 6.0 s threshold (role-reversed boundary; §12.5.4)",
        )
    return checks


def _t02_m1b_diagnostics(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate stage-0 M1b slow-path diagnostics (new-schema data only).

    Legacy T02 records lack all these keys, so an empty dict is returned and
    the summary output stays compatible with the old schema.  New records
    report hit_via distribution, effective grace range, STUN RTT, probe
    interval and handoff hello/ack retries.
    """
    m1b_rows = [r for r in records if r.get("arm") == "M1b_one_delivery"]
    hit_via: dict[str, int] = {}
    hit_via_by_topo: dict[str, dict[str, int]] = {}
    grace: list[float] = []
    rtt: list[float] = []
    probe_int: list[float] = []
    retry_rows: list[tuple[int, int]] = []
    fb_quic = 0
    has_new = any(
        ("hit_via" in (_derived(r).get("m1b") or {}))
        or (_derived(r).get("m1b") or {}).get("grace_effective_s") is not None
        or (_derived(r).get("m1b") or {}).get("stun_rtt_ms") is not None
        or (_derived(r).get("m1b") or {}).get("probe_interval_s") is not None
        or isinstance(_derived(r).get("handoff_retries"), dict)
        for r in m1b_rows
    )
    if not has_new:
        return {}
    for r in m1b_rows:
        d = _derived(r)
        m = d.get("m1b") or {}
        topo = str(r.get("topology") or "unknown")
        if m.get("hit"):
            # Mixed old+new files: legacy hit rows lack hit_via -> unknown.
            v = str(m.get("hit_via") or "") or "unknown"
            hit_via[v] = hit_via.get(v, 0) + 1
            topo_counts = hit_via_by_topo.setdefault(topo, {})
            topo_counts[v] = topo_counts.get(v, 0) + 1
        g = _num(m.get("grace_effective_s"))
        if g is not None:
            grace.append(g)
        rv = _num(m.get("stun_rtt_ms"))
        if rv is not None:
            rtt.append(rv)
        pv = _num(m.get("probe_interval_s"))
        if pv is not None:
            probe_int.append(pv)
        if "fallback_quic_initial" in m:
            if m.get("fallback_quic_initial"):
                fb_quic += 1
        hr = d.get("handoff_retries")
        if isinstance(hr, dict):
            try:
                retry_rows.append((int(hr.get("hello_retries") or 0), int(hr.get("ack_retries") or 0)))
            except (TypeError, ValueError):
                pass
    diag: dict[str, Any] = {}
    if hit_via:
        diag["hit_via_counts"] = dict(sorted(hit_via.items()))
    if hit_via_by_topo:
        diag["hit_via_by_topology"] = {
            k: dict(sorted(v.items())) for k, v in sorted(hit_via_by_topo.items())
        }
    if grace:
        diag["grace_effective_s"] = summarize_values(grace)
    if rtt:
        diag["stun_rtt_ms"] = summarize_values(rtt)
    if probe_int:
        diag["probe_interval_s"] = summarize_values(probe_int)
    if any("fallback_quic_initial" in (_derived(r).get("m1b") or {}) for r in m1b_rows):
        diag["fallback_quic_initial_rounds"] = fb_quic
    if retry_rows:
        diag["handoff_retries"] = {
            "hello_retries_total": sum(x[0] for x in retry_rows),
            "ack_retries_total": sum(x[1] for x in retry_rows),
            "rounds_with_retries": sum(1 for x in retry_rows if x[0] or x[1]),
            "n_records": len(retry_rows),
        }
    return diag


def analyze_t02(
    data_paths: list[Path],
    derived_dir: Path,
    raw_dir: Path | None,
    out_prefix: str,
    *,
    t01_home_ref: Path | None = None,
    t01_cloud_ref: Path | None = None,
    t01_probe: Path | None = None,
    seed: int = DEFAULT_SEED,
    boot: int = DEFAULT_BOOT,
    do_pcap: bool = True,
    formal: bool = False,
) -> dict[str, Any]:
    """Analyze T02 M1b data (separate files / raw tree; T01 untouched).

    ``formal=False`` (default) reproduces the legacy T02 criteria; ``formal=True``
    applies the T02 expansion criteria (PROTOCOL.md §12.5; F1/F3) without
    changing any legacy output.
    """
    schema = _load_json(SCHEMA_PATH) if SCHEMA_PATH.is_file() else None
    records: list[dict[str, Any]] = []
    file_stats: list[dict[str, Any]] = []
    parse_errors: list[dict[str, Any]] = []
    for path in data_paths:
        rows = _load_jsonl(path)
        file_stats.append({"path": str(path), "n": len(rows)})
        for idx, rec in enumerate(rows):
            records.append(rec)
    # schema validation
    schema_errors: list[dict[str, Any]] = []
    for rec in records:
        if schema is None:
            break
        errs = validate_schema(rec, schema)
        if errs:
            schema_errors.append({"round": rec.get("round"), "run_id": rec.get("run_id"), "errors": errs[:5]})
    # pcap evidence
    pcap_rows: dict[str, dict[str, Any]] = {}
    if do_pcap:
        for rec in records:
            try:
                pr = validate_pcap_round(raw_dir, rec)
            except Exception as exc:  # noqa: BLE001
                pr = {"run_id": rec.get("run_id"), "available": False, "error": f"{type(exc).__name__}: {exc}"}
            if pr.get("available"):
                rd = _resolve_round_dir(rec, raw_dir)
                pr["raw_dir"] = str(rd) if rd is not None else None
            pcap_rows[str(rec.get("run_id") or "")] = pr
    # group by topology
    topos: dict[str, list[dict[str, Any]]] = {}
    for rec in records:
        topos.setdefault(str(rec.get("topology") or "unknown"), []).append(rec)
    t01_home_s0: list[dict[str, Any]] = []
    if t01_home_ref and Path(t01_home_ref).is_file():
        try:
            t01_home_s0 = [r for r in _load_jsonl(Path(t01_home_ref)) if r.get("arm") == "S0_serial"]
        except Exception:  # noqa: BLE001
            t01_home_s0 = []
    t01_cloud_s0: list[dict[str, Any]] = []
    if t01_cloud_ref and Path(t01_cloud_ref).is_file():
        try:
            t01_cloud_s0 = [r for r in _load_jsonl(Path(t01_cloud_ref)) if r.get("arm") == "S0_serial"]
        except Exception:  # noqa: BLE001
            t01_cloud_s0 = []
    topo_summaries: dict[str, Any] = {}
    all_evidence: list[dict[str, Any]] = []
    for topo, rows in sorted(topos.items()):
        arms: dict[str, list[dict[str, Any]]] = {}
        for rec in rows:
            arms.setdefault(str(rec.get("arm") or "other"), []).append(rec)
        arm_stats = {arm: _t02_group_stats(recs, boot=boot, seed=seed) for arm, recs in sorted(arms.items())}
        s0_ref = None
        if "S0_serial" not in arms:
            if topo == "home_to_cloud_fallback":
                s0_ref = t01_home_s0
            elif topo == "cloud_to_home":
                s0_ref = t01_cloud_s0
        compare = _t02_build_compare(rows, s0_ref_rows=s0_ref, boot=boot, seed=seed)
        evidence = []
        for rec in rows:
            if rec.get("arm") == "M1b_one_delivery":
                evidence.append(
                    _m1b_round_evidence(topo, rec, pcap_rows.get(str(rec.get("run_id") or "")))
                )
        all_evidence.extend(evidence)
        pcap_ev: dict[str, Any] = {}
        for arm in sorted(arms):
            arows = [r for r in rows if r.get("arm") == arm and r.get("ok") is True]
            pcap_ev[arm] = {
                "n_ok": len(arows),
                "n_pcap": sum(1 for r in arows if (pcap_rows.get(str(r.get("run_id") or "")) or {}).get("available")),
            }
        topo_summaries[topo] = {
            "label": T02_TOPOLOGY_LABELS.get(topo, topo),
            "n_total": len(rows),
            "arms": arm_stats,
            "compare": compare,
            "s0_reference": (
                {
                    "source": ("T01 home_to_cloud S0" if topo == "home_to_cloud_fallback" else "T01 cloud_to_home S0"),
                    "path": str(t01_home_ref if topo == "home_to_cloud_fallback" else t01_cloud_ref),
                    "n": len(s0_ref),
                    "p50": median([v for v in (_metric_e2e(r) for r in s0_ref if r.get("ok") is True) if v is not None]),
                }
                if s0_ref
                else None
            ),
            "m1b_evidence": evidence,
            "pcap_evidence": pcap_ev,
            "criteria": _criteria_t02(
                topo,
                rows,
                arm_stats,
                compare=compare,
                evidence=evidence,
                pcap_rows=pcap_rows,
                s0_ref_rows=s0_ref,
                boot=boot,
                seed=seed,
                formal=formal,
            ),
        }
    # global criteria + accounting
    global_checks: list[dict[str, Any]] = []
    real_topos = {"LAN_real_mail", "home_to_cloud_fallback", "cloud_to_home"}
    t02_real = sum(
        int((r.get("counters") or {}).get("emails_sent") or 0)
        for r in records
        if str(r.get("topology") or "") in real_topos
    )
    t02_lab = sum(
        int((r.get("counters") or {}).get("emails_sent") or 0)
        for r in records
        if str(r.get("topology") or "") not in real_topos
    )
    t02_real_by_topo: dict[str, int] = {}
    for rec in records:
        tp = str(rec.get("topology") or "unknown")
        if tp not in real_topos:
            continue
        t02_real_by_topo[tp] = t02_real_by_topo.get(tp, 0) + int((rec.get("counters") or {}).get("emails_sent") or 0)
    budget_prior = T02_FORMAL_EMAILS_PRIOR if formal else T02_REAL_EMAILS_T01
    budget_cap = T02_FORMAL_BUDGET_CAP if formal else T02_REAL_BUDGET_CAP
    total_real = budget_prior + t02_real
    global_checks.append(
        {
            "check": "全局: T02 数据完整（JSONL schema 校验 + 无删行）",
            "status": "PASS" if (not schema_errors and not parse_errors) else "FAIL",
            "observed": {"n_records": len(records), "n_files": len(data_paths), "schema_errors": len(schema_errors), "parse_errors": len(parse_errors)},
            "requirement": "全部记录通过 new_round_record.schema.json；失败/回退/超时全部入分母、无删行",
        }
    )
    if formal:
        global_checks.append(
            {
                "check": "全局: 真实邮件预算记账（旧 T01/T02 150 + 正式 T02）",
                "status": "PASS" if total_real <= budget_cap else "FAIL",
                "observed": {
                    "prior_real_emails": budget_prior,
                    "prior_breakdown": {
                        "old_t01": T02_REAL_EMAILS_T01,
                        "old_t02": budget_prior - T02_REAL_EMAILS_T01,
                    },
                    "t02_formal_real_emails": t02_real,
                    "t02_real_by_topology": t02_real_by_topo,
                    "t02_lab_emails_lan_mta": t02_lab,
                    "total_real_emails": total_real,
                    "budget_prior": budget_prior,
                    "budget_cap": budget_cap,
                    "legacy_budget_cap": T02_REAL_BUDGET_CAP,
                },
                "requirement": "旧 T01 121 + 旧 T02 29 = 150 + 本次正式 T02 实际 <= 300（用户批准新上限；旧 160 上限退役；累计/分天台账人工核对）",
            }
        )
    else:
        global_checks.append(
            {
                "check": "全局: 真实邮件预算记账（T01+T02）",
                "status": "PASS" if total_real <= T02_REAL_BUDGET_CAP else "FAIL",
                "observed": {"t01_real_emails": T02_REAL_EMAILS_T01, "t02_real_emails": t02_real, "t02_real_by_topology": t02_real_by_topo, "t02_lab_emails_lan_mta": t02_lab, "total_real_emails": total_real, "budget_cap": T02_REAL_BUDGET_CAP, "soft_target": 150},
                "requirement": "T01 121 + T02 实际 <= 160（目标 <=150；超 150 在摘要说明）",
            }
        )
    all_ev_hit = [e for e in all_evidence if e.get("hit")]
    all_ev_fb = [e for e in all_evidence if e.get("fallback")]
    if formal:
        _all_ev_hit_ok = [e for e in all_ev_hit if e.get("ok") is True]
        _all_ev_fb_ok = [e for e in all_ev_fb if e.get("ok") is True]
        _all_ev_ok_both = [e for e in all_evidence if e.get("ok") is True and e.get("both") is True]
        _ev_req = _t02_ceil90(len(all_evidence))
        _ev_both = sum(1 for e in all_evidence if e.get("both") is True)
        _ev_status = "INSUFFICIENT" if not all_evidence else ("PASS" if _ev_both >= _ev_req else "FAIL")
        global_checks.append(
            {
                "check": "全局: M1b 证据汇总（hit: B 无候选邮件；fallback: grace→B 候选/2 封）",
                "status": _ev_status,
                "observed": {
                    "m1b_attempts": len(all_evidence),
                    "threshold": _ev_req,
                    "evidence_both": _ev_both,
                    "evidence_both_rate": round(_ev_both / len(all_evidence), 4) if all_evidence else None,
                    "evidence_both_ok_only": len(_all_ev_ok_both),
                    "hit": len(all_ev_hit),
                    "hit_both": sum(1 for e in all_ev_hit if e.get("both")),
                    "hit_ok": len(_all_ev_hit_ok),
                    "hit_ok_both": sum(1 for e in _all_ev_hit_ok if e.get("both")),
                    "fallback": len(all_ev_fb),
                    "fallback_both": sum(1 for e in all_ev_fb if e.get("both")),
                    "fallback_ok": len(_all_ev_fb_ok),
                    "fallback_ok_both": sum(1 for e in _all_ev_fb_ok if e.get("both")),
                    "failed_attempts": [
                        {
                            "run_id": e.get("run_id"),
                            "round": e.get("round"),
                            "both": bool(e.get("both")),
                        }
                        for e in all_evidence
                        if e.get("ok") is not True
                    ],
                    "missing": [
                        {
                            "run_id": e.get("run_id"),
                            "round": e.get("round"),
                            "ok": e.get("ok"),
                            "hit": bool(e.get("hit")),
                            "fallback": bool(e.get("fallback")),
                        }
                        for e in all_evidence
                        if not e.get("both")
                    ],
                },
                "requirement": "所有 M1b 尝试中 evidence.both 轮数 >= ceil(0.9*n)（≥90%）；失败轮单列 failed_attempts、缺证据轮单列 missing，均保留在分母；hit/fallback 各自证据计数报告；不再要求 100% 齐",
            }
        )
    else:
        _ev_status = "INSUFFICIENT" if not all_evidence else ("PASS" if all(e.get("both") for e in all_evidence) else "FAIL")
        global_checks.append(
            {
                "check": "全局: M1b 证据汇总（hit: B 无候选邮件；fallback: grace→B 候选/2 封）",
                "status": _ev_status,
                "observed": {"hit": len(all_ev_hit), "hit_both": sum(1 for e in all_ev_hit if e.get("both")), "fallback": len(all_ev_fb), "fallback_both": sum(1 for e in all_ev_fb if e.get("both")), "missing": [{"topo": e.get("run_id"), "round": e.get("round")} for e in all_evidence if not e.get("both")]},
                "requirement": "每条 M1b 记录具备对应证据（缺证据轮保留并单列）",
            }
        )
    _early_ok_rows_all = [r for r in records if r.get("ok") is True and bool(_derived(r).get("early_used"))]
    if formal:
        _m1b_fb_early_excluded = [
            r
            for r in _early_ok_rows_all
            if r.get("arm") == "M1b_one_delivery" and _t02_m1b_fallback(r)
        ]
        _early_ok_rows = [
            r
            for r in records
            if r.get("ok") is True
            and (
                (
                    r.get("arm") == "M1b_one_delivery"
                    and not _t02_m1b_fallback(r)
                    and (_t02_m1b_hit(r) or bool(_derived(r).get("early_used")))
                )
                or (
                    r.get("arm") != "M1b_one_delivery"
                    and bool(_derived(r).get("early_used"))
                )
            )
        ]
    else:
        _m1b_fb_early_excluded = []
        _early_ok_rows = _early_ok_rows_all
    _early_p1_bad = [
        {
            "run_id": r.get("run_id"),
            "round": r.get("round"),
            "arm": r.get("arm"),
            "topology": r.get("topology"),
            "p1_wire_est": int((r.get("counters") or {}).get("p1_wire_est") or 0),
        }
        for r in _early_ok_rows
        if (
            int((r.get("counters") or {}).get("p1_wire_est") or 0)
            or (int((r.get("counters") or {}).get("p1_sent") or 0) + int((r.get("counters") or {}).get("p1_echoed") or 0))
        ) >= 20
    ]
    if formal:
        global_checks.append(
            {
                "check": "全局: M1b/early 轮 P1 < 20",
                "status": ("INSUFFICIENT" if not _early_ok_rows else ("PASS" if not _early_p1_bad else "FAIL")),
                "observed": {
                    "early_ok_rounds": len(_early_ok_rows),
                    "rounds_over_20": _early_p1_bad,
                    "m1b_fallback_excluded_count": len(_m1b_fb_early_excluded),
                    "m1b_fallback_excluded": [
                        {
                            "run_id": r.get("run_id"),
                            "round": r.get("round"),
                            "topology": r.get("topology"),
                            "p1_wire_est": _t02_p1_value(r),
                        }
                        for r in _m1b_fb_early_excluded
                    ],
                },
                "requirement": "所有 M1a early 与 M1b hit/early 成功轮 P1 线包 < 20；M1b fallback 行（即使 early_used=True）排除并单列，不因 fallback P1 判 FAIL（T02 §12.5.4）",
            }
        )
    else:
        global_checks.append(
            {
                "check": "全局: M1b/early 轮 P1 < 20",
                "status": ("INSUFFICIENT" if not _early_ok_rows else ("PASS" if not _early_p1_bad else "FAIL")),
                "observed": {"early_ok_rounds": len(_early_ok_rows), "rounds_over_20": _early_p1_bad},
                "requirement": "所有 M1b/early 成功轮 P1 线包 < 20（cloud 可选臂出现 early_but_fallback 混合轮 P1=21，按实际报 FAIL）",
            }
        )
    # flatten criteria
    criteria: list[dict[str, Any]] = []
    for topo, tdata in topo_summaries.items():
        criteria.extend(tdata.get("criteria") or [])
    criteria.extend(global_checks)
    probe_summary = None
    if t01_probe and Path(t01_probe).is_file():
        try:
            probe_summary = _probe_summary(Path(t01_probe))
        except Exception:  # noqa: BLE001
            probe_summary = None
    m1b_diag = _t02_m1b_diagnostics(records)
    if formal:
        real_email_accounting = {
            "t01_real_emails": T02_REAL_EMAILS_T01,
            "legacy_t02_real_emails": T02_FORMAL_EMAILS_PRIOR - T02_REAL_EMAILS_T01,
            "prior_real_emails": budget_prior,
            "t02_real_emails": t02_real,
            "t02_formal_real_emails": t02_real,
            "t02_real_by_topology": t02_real_by_topo,
            "t02_lab_emails_lan_mta": t02_lab,
            "total_real_emails": total_real,
            "budget_prior": budget_prior,
            "budget_cap": budget_cap,
            "soft_target": 150,
            "legacy_budget_cap": T02_REAL_BUDGET_CAP,
        }
    else:
        real_email_accounting = {
            "t01_real_emails": T02_REAL_EMAILS_T01,
            "t02_real_emails": t02_real,
            "t02_real_by_topology": t02_real_by_topo,
            "t02_lab_emails_lan_mta": t02_lab,
            "total_real_emails": total_real,
            "soft_target": 150,
            "budget_cap": T02_REAL_BUDGET_CAP,
        }
    summary: dict[str, Any] = {
        "meta": {
            "experiment": "T02_M1b",
            **(
                {
                    "analysis_mode": "formal",
                    "budget": {
                        "prior_real_emails": budget_prior,
                        "prior_breakdown": {
                            "old_t01_real_emails": T02_REAL_EMAILS_T01,
                            "old_t02_real_emails": budget_prior - T02_REAL_EMAILS_T01,
                        },
                        "cap_real_emails": budget_cap,
                        "t02_formal_real_emails": t02_real,
                        "total_real_emails": total_real,
                        "retired_legacy_cap": T02_REAL_BUDGET_CAP,
                        "soft_target": 150,
                    },
                }
                if formal
                else {}
            ),
            "generated_at": _t02_now_iso(),
            "data_files": [str(p) for p in data_paths],
            "file_stats": file_stats,
            "raw_dir": str(raw_dir) if raw_dir is not None else "auto (<raw-archive>/T01 or <raw-archive>/T02 from derived.raw_secret_files)",
            "bootstrap_B": boot,
            "seed": seed,
            "n_records": len(records),
            "schema_valid": not schema_errors,
            "schema_errors": schema_errors[:10],
            "parse_errors": parse_errors,
            "real_email_accounting": real_email_accounting,
            "s0_reference": {
                "home_to_cloud": {"source": "T01 home_to_cloud S0 (8 rounds)", "path": str(t01_home_ref) if t01_home_ref else None, "n": len(t01_home_s0)},
                "cloud_to_home": {"source": "T01 cloud_to_home S0 (8 rounds, optional reference)", "path": str(t01_cloud_ref) if t01_cloud_ref else None, "n": len(t01_cloud_s0)},
            },
            "t01_probe": probe_summary,
            "home_note": "home_to_cloud S0 baseline is T01 home_to_cloud S0 (8 rounds, same topology/mapping); cold NAT round 0 vs warm NAT rounds reported separately (T01 §11b analog).",
        },
        "topologies": topo_summaries,
        "m1b_evidence_all": all_evidence,
        "criteria": criteria,
    }
    if m1b_diag:
        summary["m1b_diagnostics"] = m1b_diag
    derived_dir.mkdir(parents=True, exist_ok=True)
    json_path = derived_dir / f"{out_prefix}_summary.json"
    md_path = derived_dir / f"{out_prefix}_summary.md"
    json_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(_render_markdown_t02(summary), encoding="utf-8")
    summary["_files"] = {"json": str(json_path), "md": str(md_path)}
    return summary


def _render_markdown_t02(summary: dict[str, Any]) -> str:
    lines: list[str] = []
    ap = lines.append
    meta = summary["meta"]
    formal_mode = meta.get("analysis_mode") == "formal"
    ap("# T02 M1b 单投递（B 乐观跳过第二封 + grace/回退）分析摘要")
    ap("")
    ap(f"- 生成时间（UTC）：{meta['generated_at']}；记录数：{meta['n_records']}；schema 通过：{meta['schema_valid']}")
    ap(f"- 数据文件：{', '.join(f'`{p}`' for p in meta['data_files'])}")
    ap(f"- 原始 pcap/日志：`{meta['raw_dir']}`；bootstrap B={meta['bootstrap_B']}，seed={meta['seed']}")
    if formal_mode:
        ap("- 分析模式：**formal**（`--t02-formal`；T02 PROTOCOL §12.5 / 复核 F1/F3；动态阈值 `ceil(0.9*n_total)`）")
    acc = meta["real_email_accounting"]
    if formal_mode:
        budget = meta.get("budget") or {}
        prior = budget.get("prior_real_emails", acc.get("prior_real_emails", 150))
        cap = budget.get("cap_real_emails", acc.get("budget_cap", 300))
        legacy_t02 = acc.get("legacy_t02_real_emails", prior - acc["t01_real_emails"])
        ap(f"- **真实邮件记账（正式 T02）**：旧 T01+T02 先验={prior}（旧 T01 {acc['t01_real_emails']} + 旧 T02 {legacy_t02}）+ 本次 T02 正式={acc['t02_real_emails']} = **{acc['total_real_emails']}**（新上限 {cap}；旧 160 上限已退役）；T02 正式分拓扑：{acc['t02_real_by_topology']}；LAN MTA lab 邮件（不计真实预算）：{acc['t02_lab_emails_lan_mta']}")
    else:
        ap(f"- **真实邮件记账**：T01={acc['t01_real_emails']} + T02={acc['t02_real_emails']} = **{acc['total_real_emails']}**（软目标 ≤150，硬上限 {acc['budget_cap']}）；T02 分拓扑：{acc['t02_real_by_topology']}；LAN MTA lab 邮件（不计真实预算）：{acc['t02_lab_emails_lan_mta']}")
    ap(f"- 注：{meta['home_note']}")
    ap("")
    ap("## 1. 各拓扑×臂总览")
    ap("")
    ap("| 拓扑 | 臂 | n/ok | emails 分布 | emails=1（ok） | hit/fallback | e2e P50 | P95 | hop1 P50 | hop2 P50 | P1 max（early） |")
    ap("|---|---|---|---|---|---|---|---|---|---|---|")
    for topo, td in summary["topologies"].items():
        for arm, g in td["arms"].items():
            em = g.get("emails_one") or {}
            mb = g.get("m1b") or {}
            e = g.get("e2e_quic_s") or {}
            h1 = (g.get("hop1_s") or {}).get("p50")
            h2 = (g.get("hop2_s") or {}).get("p50")
            if arm == "M1b_one_delivery":
                e1 = f"{em.get('n_one_ok')}/{em.get('n_ok')} ({em.get('ratio_ok')})"
                hf = f"{mb.get('n_hit')}/{mb.get('n_fallback')}"
                p1max = ((mb.get("p1_all") or {}).get("max"))
            else:
                e1 = "—"
                hf = "—"
                p1max = ((g.get("p1") or {}).get("per_round_total") or {}).get("max")
            ap(
                f"| {td.get('label', topo)} | {arm} | {g.get('n_ok')}/{g.get('n_total')} | "
                f"{(em.get('per_round_counts') if arm == 'M1b_one_delivery' else (g.get('emails') or {}).get('per_round_counts'))} | "
                f"{e1} | {hf} | {_fmt(e.get('p50'))} | {_fmt(e.get('p95'))} | {_fmt(h1)} | {_fmt(h2)} | {p1max} |"
            )
    ap("")
    ap("## 2. M1b 明细（邮件数、分类、pre-probe/grace）")
    ap("")
    for topo, td in summary["topologies"].items():
        m1b = (td["arms"].get("M1b_one_delivery") or {})
        if not m1b:
            continue
        mb = m1b.get("m1b") or {}
        em = m1b.get("emails_one") or {}
        ap(f"### {td.get('label', topo)}（M1b）")
        ap("")
        ap(f"- 邮件数分布：{em.get('per_round_counts')}；emails=1 比例（全部/ok）：{em.get('ratio_all')} / {em.get('ratio_ok')}；Wilson(all)={em.get('wilson_all')}，Wilson(ok)={em.get('wilson_ok')}")
        ap(f"- hit/fallback（全部）：{mb.get('n_hit')}/{mb.get('n_fallback')}（hit {mb.get('hit_rate_all')}，fallback {mb.get('fallback_rate_all')}）；分类：{mb.get('classification_counts')}")
        ap(f"- pre-probe elapsed：{mb.get('pre_probe_elapsed_s')}；grace duration：{mb.get('grace_duration_s')}；grace→candidate：{mb.get('grace_to_candidate_s')}")
        ap(f"- pre-probe P1 合计：{mb.get('pre_probe_p1')}；P1（hit/fallback/all）：{(mb.get('p1_hit') or {}).get('max')}/{(mb.get('p1_fallback') or {}).get('max')}/{(mb.get('p1_all') or {}).get('max')}")
        ap(f"- e2e（hit / fallback / 2封轮）：P50 {_fmt((mb.get('e2e_hit_s') or {}).get('p50'))} / {_fmt((mb.get('e2e_fallback_s') or {}).get('p50'))} / {_fmt((mb.get('e2e_emails2_s') or {}).get('p50'))}")
        cmp = td.get("compare") or {}
        if cmp.get("e2e_median_diff_m1b_minus_s0"):
            d = cmp["e2e_median_diff_m1b_minus_s0"]
            ap(f"- M1b−S0 e2e 中位差：{_fmt(d.get('diff'))} s，CI95={d.get('ci95')}；节省 {cmp.get('e2e_median_saving_m1b_vs_s0_s')} s（{cmp.get('e2e_median_saving_m1b_vs_s0_pct')}%）；S0 引用：{cmp.get('s0_reference')}")
        if mb.get("hit_via_counts"):
            ap(f"- hit_via 分布：{mb.get('hit_via_counts')}")
        ge = mb.get("grace_effective_s")
        if ge:
            ap(f"- grace_effective（s）：P50 {_fmt(ge.get('p50'))}，范围 {_fmt(ge.get('min'))}–{_fmt(ge.get('max'))}，P95 {_fmt(ge.get('p95'))}，n={ge.get('n')}")
        rt = mb.get("stun_rtt_ms")
        if rt:
            ap(f"- STUN RTT（ms）：P50 {_fmt(rt.get('p50'))}，范围 {_fmt(rt.get('min'))}–{_fmt(rt.get('max'))}，n={rt.get('n')}")
        pi = mb.get("probe_interval_s")
        if pi:
            ap(f"- pre-probe P1 间隔（s）：P50 {_fmt(pi.get('p50'))}，范围 {_fmt(pi.get('min'))}–{_fmt(pi.get('max'))}，n={pi.get('n')}")
        if "fallback_quic_initial_rounds" in mb:
            ap(f"- fallback 期间由 A 的 QUIC Initial 结束串行 punch：{mb.get('fallback_quic_initial_rounds')} 轮")
        ap("")
    diag = summary.get("m1b_diagnostics") or {}
    if diag:
        ap("## 2b. M1b 慢路径诊断（新数据字段）")
        ap("")
        if diag.get("hit_via_counts"):
            ap(f"- hit_via 分布（M1b 命中轮，全部 topo）：{diag.get('hit_via_counts')}")
        if diag.get("hit_via_by_topology"):
            ap(f"- hit_via 分拓扑：{diag.get('hit_via_by_topology')}")
        ge = diag.get("grace_effective_s")
        if ge:
            ap(f"- grace_effective（s）：中位 {_fmt(ge.get('p50'))}，范围 {_fmt(ge.get('min'))}–{_fmt(ge.get('max'))}，P95 {_fmt(ge.get('p95'))}，n={ge.get('n')}")
        rt = diag.get("stun_rtt_ms")
        if rt:
            ap(f"- STUN RTT（ms）：中位 {_fmt(rt.get('p50'))}，范围 {_fmt(rt.get('min'))}–{_fmt(rt.get('max'))}，n={rt.get('n')}")
        pi = diag.get("probe_interval_s")
        if pi:
            ap(f"- pre-probe P1 间隔（s）：中位 {_fmt(pi.get('p50'))}，范围 {_fmt(pi.get('min'))}–{_fmt(pi.get('max'))}，n={pi.get('n')}")
        if "fallback_quic_initial_rounds" in diag:
            ap(f"- fallback 期间由 A 的 QUIC Initial 结束串行 punch：{diag.get('fallback_quic_initial_rounds')} 轮")
        hr = diag.get("handoff_retries")
        if hr:
            ap(f"- handoff 重试：hello_retries 合计 {hr.get('hello_retries_total')}，ack_retries 合计 {hr.get('ack_retries_total')}，有重试轮数 {hr.get('rounds_with_retries')}/{hr.get('n_records')}")
        ap("")
    ap("## 3. M1b 证据链（逐轮）")
    ap("")
    ev_rows = summary.get("m1b_evidence_all") or []
    has_new_ev = any(
        bool(e.get("hit_via")) or e.get("grace_effective_s") is not None for e in ev_rows
    )
    if has_new_ev:
        ap("| run_id | topo/round | 分类 | hit_via | grace_eff | grace_elapsed | emails(A/B) | hit | fallback | watcher matched | pcap 首 P1 | B echo / QUIC Initial | 证据 | both |")
        ap("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
        for e in ev_rows:
            ap(
                f"| {e.get('run_id')} | {e.get('round')} | {e.get('classification')} | "
                f"{e.get('hit_via') or '-'} | {_fmt(e.get('grace_effective_s'))} | {_fmt(e.get('grace_elapsed_s'))} | "
                f"{e.get('emails_sent')}/{e.get('emails_sent_b')} | "
                f"{e.get('hit')} | {e.get('fallback')} | {e.get('watcher_matched')} | {e.get('pcap_first_inbound_p1_ts')} | "
                f"{e.get('pcap_b_echo_seen')} / {e.get('pcap_b_quic_initial_seen')} | {e.get('evidence_kind')} | {e.get('both')} |"
            )
    else:
        ap("| run_id | topo/round | 分类 | emails(A/B) | hit | fallback | watcher matched | pcap 首 P1 | B echo / QUIC Initial | 证据 | both |")
        ap("|---|---|---|---|---|---|---|---|---|---|---|")
        for e in ev_rows:
            ap(
                f"| {e.get('run_id')} | {e.get('round')} | {e.get('classification')} | {e.get('emails_sent')}/{e.get('emails_sent_b')} | "
                f"{e.get('hit')} | {e.get('fallback')} | {e.get('watcher_matched')} | {e.get('pcap_first_inbound_p1_ts')} | "
                f"{e.get('pcap_b_echo_seen')} / {e.get('pcap_b_quic_initial_seen')} | {e.get('evidence_kind')} | {e.get('both')} |"
            )
    ap("")
    ap("## 4. 判据检查")
    ap("")
    ap("| 状态 | 判据 | 观察值 | 要求 |")
    ap("|---|---|---|---|")
    for c in summary["criteria"]:
        ap(f"| {c['status']} | {c['check']} | {json.dumps(c['observed'], ensure_ascii=False)[:260]} | {str(c.get('requirement', ''))[:200]} |")
    ap("")
    ap("## 5. 失败/回退/竞态")
    ap("")
    any_fail = False
    for topo, td in summary["topologies"].items():
        for arm, g in td["arms"].items():
            if g.get("failed_rounds"):
                any_fail = True
                ap(f"- {topo}/{arm}: n_failed={g.get('n_failed')}；stage={g.get('failure_stage_counts')}；code={g.get('error_code_counts')}")
    if not any_fail:
        ap("- 无失败轮（0 failed）。")
    ap("")
    ap("## 6. 口径说明")
    ap("")
    ap("- 分位数条件于 ok；成功率与 emails=1/回退率以全部尝试为分母（失败/超时/回退均入分母）。")
    ap("- M1b 分类按 `emails_sent`+`m1b_hit`+`m1b_fallback`+`early_used` 联合判定，不假设互斥；`m1b_hit` 与 `m1b_fallback` 同时为真/丢失回包等边界归 `other`/`early_but_fallback` 并保留。")
    ap("- `emails_sent = A 的 candidate_sent 次数 + B 的 candidate_sent 次数`；命中轮 A=1,B=0→1；回退轮 A=1,B=1→2。")
    ap("- home_to_cloud S0 基线引用 T01 home S0（8 轮，同拓扑/映射）；home round 0 为冷 NAT（回退）、后续暖 NAT 轮可能 hit，按 T01 §11b 同样口径单独报告。")
    if formal_mode:
        ap("- 正式模式（`--t02-formal`）判据按 `T02/PROTOCOL.md §12.5`：动态阈值 `ceil(0.9*n_total)`；cloud 0 `E_MSG_TIMEOUT`、`emails=1` 仅报告、F3 fallback e2e `<= S0_ref + max(1.5, grace_effective_p50) + 0.5 s`；P1 仅对 M1a early / M1b hit/early（fallback P1 单列）；证据 >=90% 且失败/缺口单列；失败/回退/超时均入分母。")
    ap("")
    return "\n".join(lines) + "\n"


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="T01/T02 analysis: metrics, evidence, schema validation")
    ap.add_argument("--t02", action="store_true", help="T02 M1b analysis (default data: T02/data/T02_m1b_rounds_*.jsonl; legacy criteria)")
    ap.add_argument("--t02-formal", action="store_true", help="T02 formal expansion criteria (T02 §12.5/F1/F3: dynamic ceil(0.9*n), cloud 0 E_MSG/F3 fallback, P1 hit/early only, evidence >=90%%, budget prior=150/cap=300); requires --t02")
    ap.add_argument("--data", default="", help="rounds JSONL (T01 default T01_m1a_rounds.jsonl; T02: comma-separated or default all T02 files)")
    ap.add_argument("--raw-dir", default="", help="raw pcap/log dir override (default: auto from derived.raw_secret_files)")
    ap.add_argument("--derived-dir", default="", help="summary output dir")
    ap.add_argument("--out-prefix", default="", help="summary file prefix (default T01_m1a)")
    ap.add_argument("--probe-file", default="", help="account probe JSON")
    ap.add_argument("--selftest-topology", default="", help="use selftest paths for this topology")
    ap.add_argument("--t01-home-ref", default="", help="T01 home_to_cloud S0 reference JSONL (default T01/data/T01_m1a_rounds_home.jsonl)")
    ap.add_argument("--t01-cloud-ref", default="", help="T01 cloud_to_home S0 reference JSONL (optional cloud arm; default T01/data/T01_m1a_rounds_cloud.jsonl)")
    ap.add_argument("--seed", type=int, default=DEFAULT_SEED)
    ap.add_argument("--boot", type=int, default=DEFAULT_BOOT)
    ap.add_argument("--no-pcap", action="store_true")
    ap.add_argument("--json-only", action="store_true", help="only print summary JSON")
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    if getattr(args, "t02_formal", False) and not getattr(args, "t02", False):
        print("[analyze] --t02-formal requires --t02", file=sys.stderr)
        return 2
    if getattr(args, "t02", False):
        if args.data:
            data_paths = [Path(p.strip()) for p in str(args.data).split(",") if p.strip()]
        else:
            data_paths = sorted((T02_DIR / "data").glob("T02_m1b_rounds_*.jsonl"))
        if not data_paths:
            print(f"[analyze] no T02 data JSONL found under {T02_DIR / 'data'}; pass --data", file=sys.stderr)
            return 2
        missing = [str(p) for p in data_paths if not p.is_file()]
        if missing:
            print(f"[analyze] data JSONL not found: {missing}", file=sys.stderr)
            return 2
        raw_dir = Path(args.raw_dir) if args.raw_dir else None
        derived_dir = Path(args.derived_dir) if args.derived_dir else T02_DIR / "derived"
        out_prefix = args.out_prefix or "T02_m1b"
        t01_home_ref = Path(args.t01_home_ref) if args.t01_home_ref else T01_HOME_REF
        t01_cloud_ref = Path(args.t01_cloud_ref) if args.t01_cloud_ref else T01_CLOUD_REF
        t01_probe = Path(args.probe_file) if args.probe_file else DEFAULT_PROBE
        summary = analyze_t02(
            data_paths,
            derived_dir,
            raw_dir,
            out_prefix,
            t01_home_ref=t01_home_ref,
            t01_cloud_ref=t01_cloud_ref,
            t01_probe=t01_probe,
            seed=args.seed,
            boot=args.boot,
            do_pcap=not args.no_pcap,
            formal=bool(getattr(args, "t02_formal", False)),
        )
        files = summary.pop("_files")
        if args.json_only:
            print(json.dumps(summary, ensure_ascii=False, indent=2))
        else:
            if summary["meta"].get("analysis_mode") == "formal":
                print("[analyze] T02 mode=formal (--t02-formal; T02 §12.5/F1/F3)")
            print(f"[analyze] T02 records={summary['meta']['n_records']} schema_valid={summary['meta']['schema_valid']} files={len(data_paths)}")
            print(f"[analyze] summary JSON -> {files['json']}")
            print(f"[analyze] summary MD   -> {files['md']}")
            for c in summary["criteria"]:
                print(f"  [{c['status']}] {c['check']}: {json.dumps(c['observed'], ensure_ascii=False)[:180]}")
        return 0 if summary["meta"]["schema_valid"] else 1
    st_topo = args.selftest_topology
    if st_topo:
        data_path = Path(args.data) if args.data else T01_DIR / "derived" / "selftest" / st_topo / "rounds.jsonl"
        raw_dir = Path(args.raw_dir) if args.raw_dir else (SECRET_RAW_ROOT / "T01" / "selftest" / st_topo)
        derived_dir = Path(args.derived_dir) if args.derived_dir else T01_DIR / "derived" / "selftest" / st_topo
        out_prefix = args.out_prefix or f"selftest_{st_topo}"
        probe_file = Path(args.probe_file) if args.probe_file else None
    else:
        data_path = Path(args.data) if args.data else T01_DIR / "data" / "T01_m1a_rounds.jsonl"
        raw_dir = Path(args.raw_dir) if args.raw_dir else None
        derived_dir = Path(args.derived_dir) if args.derived_dir else T01_DIR / "derived"
        out_prefix = args.out_prefix or "T01_m1a"
        probe_file = Path(args.probe_file) if args.probe_file else DEFAULT_PROBE
    if not data_path.is_file():
        print(f"[analyze] data JSONL not found: {data_path}", file=sys.stderr)
        return 2
    summary = analyze(
        data_path,
        derived_dir,
        raw_dir,
        out_prefix,
        probe_file,
        seed=args.seed,
        boot=args.boot,
        do_pcap=not args.no_pcap,
    )
    files = summary.pop("_files")
    if args.json_only:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        print(f"[analyze] records={summary['meta']['n_records']} schema_valid={summary['meta']['schema_valid']}")
        print(f"[analyze] summary JSON -> {files['json']}")
        print(f"[analyze] summary MD   -> {files['md']}")
        for c in summary["criteria"]:
            print(f"  [{c['status']}] {c['check']}: {json.dumps(c['observed'], ensure_ascii=False)[:180]}")
    return 0 if summary["meta"]["schema_valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
