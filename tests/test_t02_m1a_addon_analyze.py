"""Unit tests for experiments/b1/t02_m1a_addon_analyze.py (T02-M1A-ADDON).

Synthetic fixtures only: no real archive data, no raw pcaps, no network or
mailbox access.  Covers:
* quantile/median/bootstrap helpers, saving_pct denominator semantics;
* M1a-vs-M1b / M1b-vs-M1a unambiguous labels and single-delivery increment;
* decomposition identity, early-probing share and old-window analogues;
* per-arm summaries (e2e CI, emails A/B, hop P50, early/fallback, P1, evidence);
* pcap + event evidence.both on synthetic pcaps, JSONL proxy fallback, and
  partial/missing pcap boundaries;
* completeness gates PASS/FAIL/INSUFFICIENT (success 9/10 vs 8/10, emails=2,
  evidence >=9/10, P1 early < 20, fallback exclusion, short inputs);
* deterministic JSON/MD, optional --generated-at, reference overrides;
* clear errors for missing/empty/malformed/wrong-arm/duplicate inputs and CLI
  entrypoint behaviour (no traceback, exit code 2).
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import math
import shutil
import socket
import statistics as st
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from experiments.b1 import t02_m1a_addon_analyze as m

REPO_ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = REPO_ROOT / "experiments" / "b1" / "t02_m1a_addon_analyze.py"

A_IP = "192.0.2.10"  # RFC 5737 documentation address (synthetic test fixture)
B_IP = "192.0.2.11"  # RFC 5737 documentation address (synthetic test fixture)
A_PORT = 40100
B_PORT = 40101

# e2e value sets chosen so medians / savings / shares are easy to verify.
ADDON_E2E = [1.8, 2.0, 2.2, 1.9, 2.1, 2.4, 1.7, 2.3, 1.85, 2.05]
T02_S0_E2E = [10.0, 10.2, 10.4, 10.6, 10.8, 11.0, 10.1, 10.3, 10.5, 10.7]
T02_M1B_E2E = [
    1.5, 1.55, 1.6, 1.6, 1.65, 1.65, 1.68, 1.69, 1.7, 1.7,
    1.7, 1.71, 1.72, 1.75, 1.78, 1.8, 1.82, 1.85, 1.9, 1.95,
]
T01_S0_E2E = [10.5, 10.6, 10.7, 10.8, 10.9, 10.95, 11.0, 11.05, 11.1, 11.15, 11.2, 11.3]
T01_M1A_E2E = [1.6, 1.7, 1.8, 1.9, 1.95, 2.0, 2.0, 2.05, 2.1, 2.2, 2.3, 2.5]
T02_OLD_S0_E2E = [10.7, 10.8, 10.9, 11.0, 11.1]
T02_OLD_M1B_E2E = [1.5, 1.6, 1.65, 1.7, 1.75, 1.8, 1.9]

COLLECTIONS = {
    "addon": "T02_m1a_real_lan_addon",
    "t02_m1b": "T02_formal_real_lan",
    "t01_m1a": "T01_m1a_real_lan",
    "t02_old_m1b": "T02_m1b_real_lan",
}


# ---------------------------------------------------------------------------
# small independent helpers
# ---------------------------------------------------------------------------
def _q(xs: list[float], p: float) -> float:
    ys = sorted(xs)
    n = len(ys)
    if n == 1:
        return ys[0]
    h = (n - 1) * p
    lo = int(math.floor(h))
    hi = min(lo + 1, n - 1)
    return ys[lo] + (ys[hi] - ys[lo]) * (h - lo)


def _write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n",
        encoding="utf-8",
    )


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _p1_payload(sid_hex: str, *, reply: bool = False) -> bytes:
    payload = (
        b"P2P2"
        + bytes.fromhex(sid_hex)
        + b"\x11" * 16
        + struct.pack("!Q", 1797630000000)
        + bytes([1 if reply else 0])
    )
    return payload + b"\x00" * (69 - len(payload))


def _udp_frame(
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    payload: bytes,
) -> bytes:
    udp_len = 8 + len(payload)
    ip_total = 20 + udp_len
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        ip_total,
        0,
        0,
        64,
        17,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    udp_header = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)
    eth = bytes.fromhex("020000000002") + bytes.fromhex("020000000001") + struct.pack("!H", 0x0800)
    return eth + ip_header + udp_header + payload


def _pcap_bytes(packets: list[tuple[float, bytes]]) -> bytes:
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for ts, frame in packets:
        sec = int(ts)
        usec = int(round((ts - sec) * 1e6))
        out += struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame
    return out


def _write_json(path: Path, obj: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# synthetic round builders
# ---------------------------------------------------------------------------
def _raw_secret_files(collection: str | None, run_id: str) -> list[str]:
    if not collection:
        return []
    base = f"{collection}/{run_id}"
    return [
        f"{base}/A_result.raw.json",
        f"{base}/B_result.raw.json",
        f"{base}/A_session.log.jsonl",
        f"{base}/B_session.log.jsonl",
        f"{base}/pcap-A.pcap",
        f"{base}/pcap-B.pcap",
    ]


def _make_row(
    *,
    source: str,
    arm: str,
    rnd: int,
    e2e: float,
    hop1: float,
    hop2: float | None,
    base: float,
    collection: str | None,
    exp_id: str,
    code_commit: str,
    ts_utc: str,
    emails_a: int | None = None,
    emails_b: int | None = None,
    p1_wire: int | None = None,
    early_used: bool | None = None,
    early_evidence: bool | None = None,
    fallback: bool = False,
    ok: bool = True,
    error_code: str | None = None,
    failure_stage: str | None = None,
    watch_p1_before: bool | None = None,
    watch_matched: bool | None = None,
    topology: str = "LAN_real_mail",
) -> dict:
    run_id = f"synth-{source}-r{rnd:03d}"
    if arm == m.ARM_S0:
        emails_a = 1 if emails_a is None else emails_a
        emails_b = 1 if emails_b is None else emails_b
        p1_wire = 45 if p1_wire is None else p1_wire
        early_used = False if early_used is None else early_used
        early_evidence = False if early_evidence is None else early_evidence
        watch_p1_before = False if watch_p1_before is None else watch_p1_before
        watch_matched = True if watch_matched is None else watch_matched
    elif arm == m.ARM_M1B:
        emails_a = 1 if emails_a is None else emails_a
        emails_b = 0 if emails_b is None else emails_b
        p1_wire = 2 if p1_wire is None else p1_wire
        early_used = True if early_used is None else early_used
        early_evidence = True if early_evidence is None else early_evidence
        watch_p1_before = False if watch_p1_before is None else watch_p1_before
        if watch_matched is None:
            watch_matched = False if not fallback else True
    else:  # M1A
        emails_a = 1 if emails_a is None else emails_a
        emails_b = 1 if emails_b is None else emails_b
        p1_wire = 2 if p1_wire is None else p1_wire
        early_used = True if early_used is None else early_used
        early_evidence = True if early_evidence is None else early_evidence
        watch_p1_before = True if watch_p1_before is None else watch_p1_before
        watch_matched = True if watch_matched is None else watch_matched

    a_bound = base + rnd * 20.0
    a_sent = a_bound + 0.4
    a_first_p1 = a_bound + 0.8
    a_quic_ready = a_bound + 0.9
    quic_connected = a_bound + e2e
    b_bound = a_bound - 8.0
    b_sent: float | None = None
    a_peer_ready: float | None = None
    visible: float | None = a_bound + max(e2e, 0.8) + 6.0
    if arm == m.ARM_S0:
        a_peer_ready = a_bound + hop1 + (hop2 or 0.0)
        b_sent = a_bound + hop1
        visible = a_peer_ready + 0.1
        a_first_p1 = a_bound + hop1 + 0.2
        a_quic_ready = a_bound + hop1 + 0.3
    elif arm == m.ARM_M1B:
        a_peer_ready = None
        b_sent = None
        visible = None
        a_first_p1 = a_bound + 0.8
        a_quic_ready = a_bound + 0.9
    elif fallback:
        # Early path failed: B's candidate mail was visible before A's P1.
        a_peer_ready = a_bound + hop1 + (hop2 or 0.0)
        b_sent = a_bound + hop1
        visible = a_bound + 0.6
        a_first_p1 = a_bound + hop1 + 0.2
        a_quic_ready = a_bound + hop1 + 0.3
        quic_connected = a_bound + e2e
    # For M1A early rows: a_peer_ready stays None; visible ~ e2e + 6 s.

    ts = {
        "a_bound": a_bound,
        "b_bound": b_bound,
        "a_sent": a_sent,
        "b_sent": b_sent,
        "a_peer_ready": a_peer_ready,
        "b_peer_ready": a_sent + hop1,
        "a_first_p1": a_first_p1,
        "b_first_p1": a_bound + 0.85,
        "a_punch_start": None,
        "b_punch_start": None,
        "a_quic_ready": a_quic_ready,
        "b_quic_ready": a_bound + 1.0,
        "quic_connected": quic_connected if ok else None,
        "file_done": None,
        "fallback_decided": None,
        "peer_candidate_visible_at": visible,
        "watch_ready_at": a_bound - 0.5,
        "a_early_listen": a_bound + 0.41,
    }
    total_emails = (emails_a or 0) + (emails_b or 0)
    m1b_info = None
    if arm == m.ARM_M1B:
        m1b_info = {
            "hit": bool(not fallback),
            "hit_raw": bool(not fallback),
            "fallback": bool(fallback),
            "fallback_raw": bool(fallback),
            "pre_probed": True,
            "fallback_used": bool(fallback),
            "fallback_reason": "",
            "pre_probe_elapsed_s": 0.0008,
            "pre_stats": {"sent": 1, "received": 1, "accepted": 1, "echoed": 0, "rejected": 0, "duplicates": 0},
            "emails_sent_a": emails_a,
            "emails_sent_b": emails_b,
            "emails_sent": total_emails,
            "classification": "hit_single" if not fallback else "fallback_two",
            "b_candidate_absent": bool(not fallback),
            "grace_duration_s": None,
            "grace_to_candidate_s": None,
            "pre_probe_to_hit_s": 0.001,
            "hit_via": "p1_reply" if not fallback else "",
            "quic_initial": False,
            "grace_effective_s": 1.5,
            "stun_rtt_ms": None,
            "fallback_quic_initial": False,
            "probe_interval_s": 0.2,
        }
    elif arm == m.ARM_M1A:
        m1b_info = {
            "hit": False,
            "hit_raw": False,
            "fallback": False,
            "fallback_raw": False,
            "pre_probed": False,
            "fallback_used": False,
            "emails_sent_a": emails_a,
            "emails_sent_b": emails_b,
            "emails_sent": total_emails,
            "classification": "",
            "b_candidate_absent": False,
            "hit_via": "",
        }

    derived = {
        "arm_kind": "serial" if arm == m.ARM_S0 else ("m1b" if arm == m.ARM_M1B else "early"),
        "early_used": bool(early_used),
        "early_evidence": bool(early_evidence),
        "fallback": bool(fallback),
        "e2e_quic_s": e2e if ok else None,
        "hop1_s": hop1,
        "hop2_s": hop2,
        "emails": {"a": emails_a, "b": emails_b, "total": total_emails},
        "p1": {},
        "watch": {
            "enabled": True,
            "matched": bool(watch_matched) if watch_matched is not None else False,
            "peer_candidate_visible_at": visible,
            "watch_ready_at": a_bound - 0.5,
            "p1_before_b_mail": bool(watch_p1_before),
            "p1_before_b_mail_s": (
                round(a_first_p1 - visible, 6)
                if (visible is not None and watch_p1_before)
                else None
            ),
            "quic_ready_before_b_mail": bool(early_used),
            "quic_connected_before_b_mail": bool(early_used),
            "p1_before_mta_b_saved": False,
            "mta_b_saved_at": None,
            "error": None,
        },
        "m1b": m1b_info,
        "errors": {
            "a": {"code": error_code, "stage": failure_stage, "error": None},
            "b": {"code": None, "stage": None, "error": None},
        },
        "raw_secret_files": _raw_secret_files(collection, run_id),
        "pcap": (
            {"A": {"captured": True, "bytes": 100}, "B": {"captured": True, "bytes": 100}}
            if collection
            else {}
        ),
    }
    if arm in (m.ARM_M1A, m.ARM_M1B):
        p1_sent, p1_recv, p1_echo = 1, 2, 1
    else:
        p1_sent = max(p1_wire - 1, 0)
        p1_recv = p1_wire
        p1_echo = 1 if p1_wire > 0 else 0
    counters = {
        "emails_sent": total_emails,
        "emails_sent_a": emails_a,
        "emails_sent_b": emails_b,
        "p1_sent": p1_sent,
        "p1_received": p1_recv,
        "p1_echoed": p1_echo,
        "p1_wire_est": p1_wire,
        "retries": 0,
    }
    return {
        "exp_id": exp_id,
        "round": rnd,
        "run_id": run_id,
        "arm": arm,
        "topology": topology,
        "role_a": "initiator",
        "role_b": "responder",
        "email_a": "<mailbox-163>",
        "email_b": "<mailbox-126>",
        "code_commit": code_commit,
        "ts_utc": ts_utc,
        "clock_offset_ms": round(0.5 + 0.01 * rnd, 3),
        "timestamps": ts,
        "counters": counters,
        "ok": ok,
        "error_code": error_code,
        "failure_stage": failure_stage,
        "fallback": bool(fallback),
        "notes": "",
        "raw_files": [],
        "derived": derived,
    }


def _write_raw_round(raw_root: Path, collection: str, row: dict) -> None:
    run_id = row["run_id"]
    rd = raw_root / collection / run_id
    rd.mkdir(parents=True, exist_ok=True)
    sid = hashlib.sha256(run_id.encode("utf-8")).hexdigest()[:32]
    ts = row["timestamps"]
    a_sess = {
        "sid": sid,
        "my_candidates": [{"ip": A_IP, "port": A_PORT, "kind": "host"}],
        "peer_candidates": [{"ip": B_IP, "port": B_PORT, "kind": "host"}],
        "peer_addr": f"{B_IP}:{B_PORT}",
        "return_code": 0,
    }
    b_sess = {
        "sid": sid,
        "my_candidates": [{"ip": B_IP, "port": B_PORT, "kind": "host"}],
        "peer_candidates": [{"ip": A_IP, "port": A_PORT, "kind": "host"}],
        "peer_addr": f"{A_IP}:{A_PORT}",
        "return_code": 0,
    }
    _write_json(
        rd / "A_result.raw.json",
        {"run_id": run_id, "round": row["round"], "arm": row["arm"], "session": a_sess, "timestamps": ts},
    )
    _write_json(
        rd / "B_result.raw.json",
        {"run_id": run_id, "round": row["round"], "arm": row["arm"], "session": b_sess, "timestamps": ts},
    )
    t_p1 = ts.get("a_first_p1") or (ts["a_bound"] + 0.8)
    t_echo = t_p1 + 0.001
    t_quic = t_p1 + 0.002
    a_packets = [
        (t_p1, _udp_frame(B_IP, B_PORT, A_IP, A_PORT, _p1_payload(sid, reply=False)))
    ]
    b_packets = [
        (t_echo, _udp_frame(A_IP, A_PORT, B_IP, B_PORT, _p1_payload(sid, reply=True))),
        (t_quic, _udp_frame(A_IP, A_PORT, B_IP, B_PORT, b"\xc0" + b"\x00" * 1199)),
    ]
    (rd / "pcap-A.pcap").write_bytes(_pcap_bytes(a_packets))
    (rd / "pcap-B.pcap").write_bytes(_pcap_bytes(b_packets))


def _build_fixture(
    root: Path,
    *,
    counts: dict[str, int] | None = None,
    mutate=None,
    write_raw: bool = True,
) -> dict:
    """Build a complete synthetic fixture; returns paths/rows/raw_root."""
    n = {
        "addon": 10,
        "t02_s0": 10,
        "t02_m1b": 20,
        "t01_m1a": 12,
        "t01_s0": 12,
        "t02_old_m1b": 7,
        "t02_old_s0": 5,
    }
    if counts:
        n.update(counts)
    rows: dict[str, list[dict]] = {}
    rows["addon"] = [
        _make_row(
            source="addon",
            arm=m.ARM_M1A,
            rnd=i,
            e2e=ADDON_E2E[i % len(ADDON_E2E)],
            hop1=1.2 + 0.01 * i,
            hop2=None,
            base=1797630000.0,
            collection=COLLECTIONS["addon"],
            exp_id="T02_M1b",
            code_commit="41fe2fb:5b0d2017ae80",
            ts_utc=f"2026-12-19T06:{i:02d}:00Z",
        )
        for i in range(n["addon"])
    ]
    rows["t02_s0"] = [
        _make_row(
            source="t02_s0",
            arm=m.ARM_S0,
            rnd=i,
            e2e=T02_S0_E2E[i % len(T02_S0_E2E)],
            hop1=1.2 + 0.01 * i,
            hop2=8.6 + 0.01 * i,
            base=1797618000.0,
            collection=None,
            exp_id="T02_M1b",
            code_commit="41fe2fb:5b0d2017ae80",
            ts_utc=f"2026-12-18T18:{i:02d}:00Z",
        )
        for i in range(n["t02_s0"])
    ]
    rows["t02_m1b"] = [
        _make_row(
            source="t02_m1b",
            arm=m.ARM_M1B,
            rnd=i,
            e2e=T02_M1B_E2E[i % len(T02_M1B_E2E)],
            hop1=1.2 + 0.005 * i,
            hop2=None,
            base=1797618000.0,
            collection=COLLECTIONS["t02_m1b"],
            exp_id="T02_M1b",
            code_commit="41fe2fb:5b0d2017ae80",
            ts_utc=f"2026-12-18T18:{i:02d}:00Z",
        )
        for i in range(n["t02_m1b"])
    ]
    rows["t01_m1a"] = [
        _make_row(
            source="t01_m1a",
            arm=m.ARM_M1A,
            rnd=i,
            e2e=T01_M1A_E2E[i % len(T01_M1A_E2E)],
            hop1=1.1 + 0.01 * i,
            hop2=None,
            base=1797538000.0,
            collection=COLLECTIONS["t01_m1a"],
            exp_id="T01_M1a",
            code_commit="bc887ab:b95d4d0b3007",
            ts_utc=f"2026-12-17T20:{i:02d}:00Z",
        )
        for i in range(n["t01_m1a"])
    ]
    rows["t01_s0"] = [
        _make_row(
            source="t01_s0",
            arm=m.ARM_S0,
            rnd=i,
            e2e=T01_S0_E2E[i % len(T01_S0_E2E)],
            hop1=1.1 + 0.01 * i,
            hop2=8.5 + 0.01 * i,
            base=1797538000.0,
            collection=None,
            exp_id="T01_M1a",
            code_commit="bc887ab:b95d4d0b3007",
            ts_utc=f"2026-12-17T20:{i:02d}:00Z",
        )
        for i in range(n["t01_s0"])
    ]
    rows["t02_old_m1b"] = [
        _make_row(
            source="t02_old_m1b",
            arm=m.ARM_M1B,
            rnd=i,
            e2e=T02_OLD_M1B_E2E[i % len(T02_OLD_M1B_E2E)],
            hop1=1.15 + 0.01 * i,
            hop2=None,
            base=1797540000.0,
            collection=COLLECTIONS["t02_old_m1b"],
            exp_id="T02_M1b",
            code_commit="a6980e8:3c051dce2c66",
            ts_utc=f"2026-12-17T22:{i:02d}:00Z",
        )
        for i in range(n["t02_old_m1b"])
    ]
    rows["t02_old_s0"] = [
        _make_row(
            source="t02_old_s0",
            arm=m.ARM_S0,
            rnd=i,
            e2e=T02_OLD_S0_E2E[i % len(T02_OLD_S0_E2E)],
            hop1=1.15 + 0.01 * i,
            hop2=8.4 + 0.01 * i,
            base=1797540000.0,
            collection=None,
            exp_id="T02_M1b",
            code_commit="a6980e8:3c051dce2c66",
            ts_utc=f"2026-12-17T22:{i:02d}:00Z",
        )
        for i in range(n["t02_old_s0"])
    ]
    if mutate is not None:
        mutate(rows)

    paths = {
        "addon": root / "T02_m1a_rounds_formal_real_lan_addon.jsonl",
        "t02_formal": root / "T02_m1b_rounds_formal_real_lan.jsonl",
        "t01_old": root / "T01_m1a_rounds_real_lan.jsonl",
        "t02_old": root / "T02_m1b_rounds_real_lan.jsonl",
    }
    _write_jsonl(
        paths["addon"],
        sorted(rows["addon"], key=lambda r: (r["round"], r["run_id"])),
    )
    _write_jsonl(
        paths["t02_formal"],
        sorted(rows["t02_s0"] + rows["t02_m1b"], key=lambda r: (r["arm"], r["round"], r["run_id"])),
    )
    _write_jsonl(
        paths["t01_old"],
        sorted(rows["t01_s0"] + rows["t01_m1a"], key=lambda r: (r["arm"], r["round"], r["run_id"])),
    )
    _write_jsonl(
        paths["t02_old"],
        sorted(rows["t02_old_s0"] + rows["t02_old_m1b"], key=lambda r: (r["arm"], r["round"], r["run_id"])),
    )

    raw_root = root / "raw"
    if write_raw:
        raw_root.mkdir(parents=True, exist_ok=True)
        for key in ("addon", "t02_m1b", "t01_m1a", "t02_old_m1b"):
            collection = COLLECTIONS[key]
            for row in rows[key]:
                if row.get("derived", {}).get("raw_secret_files"):
                    _write_raw_round(raw_root, collection, row)
    return {"paths": paths, "rows": rows, "raw_root": raw_root}


def _cli_args(
    paths: dict[str, Path],
    out_dir: Path,
    *,
    boot: int = 200,
    raw_dir: Path | None = None,
    extra: list[str] | None = None,
) -> list[str]:
    args = [
        "--m1a-addon",
        str(paths["addon"]),
        "--t02-real-lan",
        str(paths["t02_formal"]),
        "--t01-real-lan",
        str(paths["t01_old"]),
        "--t02-old-real-lan",
        str(paths["t02_old"]),
        "--out-dir",
        str(out_dir),
        "--boot",
        str(boot),
    ]
    if raw_dir is not None:
        args += ["--raw-dir", str(raw_dir)]
    if extra:
        args += list(extra)
    return args


def _run_main(argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = m.main(argv)
    return rc, out.getvalue(), err.getvalue()


# ---------------------------------------------------------------------------
# mutation helpers for gate tests
# ---------------------------------------------------------------------------
def _mark_failed(row: dict, *, code: str = "E_TEST_FAIL", stage: str = "test") -> None:
    row["ok"] = False
    row["error_code"] = code
    row["failure_stage"] = stage
    row["derived"]["e2e_quic_s"] = None
    row["timestamps"]["quic_connected"] = None
    row["derived"]["errors"] = {
        "a": {"code": code, "stage": stage, "error": "synthetic"},
        "b": {"code": None, "stage": None, "error": None},
    }
    row["derived"]["early_used"] = False
    row["derived"]["early_evidence"] = False
    row["derived"]["fallback"] = False
    row["fallback"] = False


def _mark_emails(row: dict, *, total: int, a: int, b: int) -> None:
    row["derived"]["emails"] = {"a": a, "b": b, "total": total}
    row["counters"]["emails_sent"] = total
    row["counters"]["emails_sent_a"] = a
    row["counters"]["emails_sent_b"] = b
    if isinstance(row["derived"].get("m1b"), dict):
        row["derived"]["m1b"]["emails_sent_a"] = a
        row["derived"]["m1b"]["emails_sent_b"] = b
        row["derived"]["m1b"]["emails_sent"] = total


def _mark_p1(row: dict, *, wire: int, sent: int | None = None, echo: int | None = None) -> None:
    row["counters"]["p1_wire_est"] = wire
    if sent is not None:
        row["counters"]["p1_sent"] = sent
    if echo is not None:
        row["counters"]["p1_echoed"] = echo


def _mark_fallback(row: dict) -> None:
    row["derived"]["fallback"] = True
    row["fallback"] = True
    row["derived"]["early_used"] = False
    row["derived"]["early_evidence"] = False
    row["derived"]["e2e_quic_s"] = 10.5
    row["timestamps"]["a_peer_ready"] = row["timestamps"]["a_bound"] + 9.0
    row["timestamps"]["b_sent"] = row["timestamps"]["a_bound"] + 0.5
    row["timestamps"]["quic_connected"] = row["timestamps"]["a_bound"] + 10.5
    row["timestamps"]["peer_candidate_visible_at"] = row["timestamps"]["a_bound"] + 0.6
    row["timestamps"]["a_first_p1"] = row["timestamps"]["a_bound"] + 0.8
    row["derived"]["watch"]["p1_before_b_mail"] = False
    _mark_p1(row, wire=50, sent=25, echo=25)


def _mark_evidence_false(row: dict) -> None:
    row["derived"]["watch"]["p1_before_b_mail"] = False


# ===========================================================================
# helper / math tests
# ===========================================================================
class HelperMathTest(unittest.TestCase):
    def test_quantile_median_mean_and_summary(self) -> None:
        self.assertIsNone(m.quantile([], 0.5))
        self.assertEqual(m.quantile([7.0], 0.5), 7.0)
        self.assertAlmostEqual(m.quantile([1.0, 2.0, 3.0, 4.0], 0.5), 2.5)
        self.assertAlmostEqual(m.quantile([1.0, 2.0, 3.0, 4.0], 0.95), 3.85)
        self.assertEqual(m.median([1.0, 2.0, 3.0, 4.0]), 2.5)
        self.assertAlmostEqual(m.mean([1.0, 2.0, 3.0, 4.0]), 2.5)
        self.assertIsNone(m.median([]))
        self.assertIsNone(m.mean([]))
        s = m.summarize_values([2.0, 1.0, 4.0, 3.0])
        self.assertEqual(s["n"], 4)
        self.assertEqual(s["min"], 1.0)
        self.assertEqual(s["p50"], 2.5)
        self.assertEqual(s["max"], 4.0)
        self.assertEqual(s["mean"], 2.5)
        empty = m.summarize_values([])
        self.assertEqual(empty["n"], 0)
        self.assertIsNone(empty["p50"])

    def test_wilson(self) -> None:
        lo, hi = m.wilson(10, 10)
        self.assertIsNotNone(lo)
        self.assertAlmostEqual(hi, 1.0)
        self.assertGreater(lo, 0.7)
        self.assertEqual(m.wilson(0, 0), (None, None))

    def test_bootstrap_median_ci_deterministic_and_bounds(self) -> None:
        xs = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0]
        a = m._bootstrap_median_ci(xs, B=300, seed=20261225)
        b = m._bootstrap_median_ci(xs, B=300, seed=20261225)
        self.assertEqual(a, b)
        self.assertEqual(len(a), 2)
        self.assertIsNotNone(a[0])
        self.assertIsNotNone(a[1])
        self.assertLessEqual(a[0], 3.5)
        self.assertGreaterEqual(a[1], 3.5)
        self.assertEqual(m._bootstrap_median_ci([], B=10, seed=1), [None, None])
        self.assertEqual(m._bootstrap_median_ci([2.0], B=10, seed=1), [2.0, 2.0])

    def test_bootstrap_compare_semantics_and_saving_math(self) -> None:
        # treatment medians 2.0 / baseline median 10.0 -> saving 8.0 (80% of S0).
        c = m._bootstrap_compare(
            [1.0, 2.0, 3.0],
            [8.0, 10.0, 12.0],
            treatment="treat",
            baseline="base",
            label="test",
            note="note",
            B=200,
            seed=20261225,
        )
        self.assertEqual(c["treatment"], "treat")
        self.assertEqual(c["baseline"], "base")
        self.assertEqual(c["median_treatment_s"], 2.0)
        self.assertEqual(c["median_baseline_s"], 10.0)
        self.assertEqual(c["median_diff_treatment_minus_baseline"]["point"], -8.0)
        self.assertEqual(c["median_diff_baseline_minus_treatment"]["point"], 8.0)
        self.assertEqual(c["saving_s"]["point"], 8.0)
        self.assertEqual(c["saving_pct"]["point"], 80.0)
        self.assertEqual(c["saving_pct"]["denominator_arm"], "base")
        self.assertEqual(c["saving_pct"]["denominator"], "median_baseline")
        # CI negation symmetry between diff directions.
        d_lo, d_hi = c["median_diff_treatment_minus_baseline"]["ci95"]
        r_lo, r_hi = c["median_diff_baseline_minus_treatment"]["ci95"]
        self.assertEqual(r_lo, -d_hi)
        self.assertEqual(r_hi, -d_lo)
        s_lo, s_hi = c["saving_s"]["ci95"]
        self.assertEqual(s_lo, -d_hi)
        self.assertEqual(s_hi, -d_lo)
        self.assertEqual(c["B"], 200)
        self.assertEqual(c["seed"], 20261225)
        # Empty arm: point/CI None, no exception.
        empty = m._bootstrap_compare([], [1.0, 2.0], treatment="t", baseline="b", label="l", note="n", B=10, seed=1)
        self.assertIsNone(empty["saving_s"]["point"])
        self.assertEqual(empty["saving_s"]["ci95"], [None, None])
        self.assertEqual(empty["n_treatment"], 0)

    def test_bootstrap_decomposition_identity_share_and_pct_denominator(self) -> None:
        s0 = [10.0, 10.5, 11.0, 10.2, 10.8]
        m1a = [1.8, 2.0, 2.2, 1.9, 2.1]
        m1b = [1.5, 1.6, 1.7, 1.8, 1.9]
        d = m._bootstrap_decomposition(
            s0,
            m1a,
            m1b,
            label="test",
            s0_arm="s0",
            m1a_arm="m1a",
            m1b_arm="m1b",
            notes=["n"],
            B=200,
            seed=20261225,
        )
        # medians: s0=10.5, m1a=2.0, m1b=1.7.
        self.assertEqual(d["e2e_p50_s"], {"s0": 10.5, "m1a": 2.0, "m1b": 1.7})
        self.assertEqual(d["total_saving_s0_to_m1b"]["point"], 8.8)
        self.assertEqual(d["early_probing_saving_s0_to_m1a"]["point"], 8.5)
        self.assertEqual(d["single_delivery_increment_m1a_to_m1b"]["point"], 0.3)
        self.assertTrue(d["identity_check"]["holds"])
        self.assertEqual(d["identity_check"]["abs_error"], 0.0)
        self.assertAlmostEqual(d["early_probing_share"]["point"], 8.5 / 8.8, places=4)
        self.assertAlmostEqual(
            d["early_probing_saving_s0_to_m1a"]["pct_of_s0"]["point"],
            round(8.5 / 10.5 * 100, 2),
        )
        self.assertAlmostEqual(
            d["single_delivery_increment_m1a_to_m1b"]["pct_of_s0"]["point"],
            round(0.3 / 10.5 * 100, 2),
        )
        self.assertAlmostEqual(
            d["single_delivery_increment_m1a_to_m1b"]["pct_of_m1a"]["point"],
            round(0.3 / 2.0 * 100, 2),
        )
        self.assertEqual(d["total_saving_s0_to_m1b"]["denominator"], "S0 median")
        self.assertEqual(d["B"], 200)
        self.assertEqual(d["seed"], 20261225)
        # Empty arm -> zeros/None, no exception.
        empty = m._bootstrap_decomposition([], m1a, m1b, label="e", s0_arm="s", m1a_arm="a", m1b_arm="b", notes=[], B=5, seed=1)
        self.assertIsNone(empty["total_saving_s0_to_m1b"]["point"])
        self.assertFalse(empty["identity_check"]["holds"])

    def test_p1_info(self) -> None:
        sid = "0123456789abcdef0123456789abcdef"
        info = m._p1_info(_p1_payload(sid, reply=True))
        self.assertEqual(info["version"], 2)
        self.assertEqual(info["sid"], sid)
        self.assertTrue(info["reply"])
        self.assertEqual(info["len"], 69)
        info2 = m._p1_info(_p1_payload(sid, reply=False))
        self.assertFalse(info2["reply"])
        v1 = b"P2P1" + bytes.fromhex(sid) + b"\x22" * 8 + b"\x00" * 8
        self.assertEqual(len(v1), 36)
        info3 = m._p1_info(v1)
        self.assertEqual(info3["version"], 1)
        self.assertIsNone(info3["reply"])
        self.assertIsNone(m._p1_info(b"not a p1"))

    def test_pcap_parse_roundtrip(self) -> None:
        sid = "fedcba9876543210fedcba9876543210"
        frame = _udp_frame(A_IP, A_PORT, B_IP, B_PORT, _p1_payload(sid, reply=False))
        data = _pcap_bytes([(123.5, frame)])
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "pcap-A.pcap"
            p.write_bytes(data)
            pkts, info = m._parse_pcap(p)
        self.assertTrue(info["ok"])
        self.assertEqual(info["linktype"], 1)
        self.assertEqual(len(pkts), 1)
        pkt = pkts[0]
        self.assertEqual(pkt["src"], A_IP)
        self.assertEqual(pkt["dst"], B_IP)
        self.assertEqual(pkt["sport"], A_PORT)
        self.assertEqual(pkt["dport"], B_PORT)
        self.assertAlmostEqual(pkt["ts"], 123.5, places=3)
        self.assertEqual(m._p1_info(pkt["payload"])["sid"], sid)

    def test_validate_pcap_round_evidence_bits(self) -> None:
        sid = "aabbccddeeff00112233445566778899"
        t0 = 1797630000.0
        ts = {
            "a_bound": t0,
            "a_first_p1": t0 + 0.8,
            "a_quic_ready": t0 + 0.9,
            "a_peer_ready": None,
            "quic_connected": t0 + 2.0,
            "peer_candidate_visible_at": t0 + 8.0,
            "b_sent": None,
            "b_peer_ready": t0 + 0.6,
        }
        prep = m._prepare_row(
            _make_row(
                source="addon",
                arm=m.ARM_M1A,
                rnd=0,
                e2e=2.0,
                hop1=1.0,
                hop2=None,
                base=t0,
                collection=COLLECTIONS["addon"],
                exp_id="T02_M1b",
                code_commit="c",
                ts_utc="2026-12-19T06:00:00Z",
            ),
            source_key="m1a_addon",
            line_no=1,
            label="test",
        )
        with tempfile.TemporaryDirectory() as td:
            raw_root = Path(td) / "raw"
            _write_raw_round(raw_root, COLLECTIONS["addon"], _make_row(
                source="addon", arm=m.ARM_M1A, rnd=0, e2e=2.0, hop1=1.0, hop2=None,
                base=t0, collection=COLLECTIONS["addon"], exp_id="T02_M1b",
                code_commit="c", ts_utc="2026-12-19T06:00:00Z",
            ))
            run_dir = raw_root / COLLECTIONS["addon"] / "synth-addon-r000"
            pcap = m._validate_pcap_round(run_dir, prep)
        self.assertTrue(pcap["available"])
        aa = pcap["a"]
        self.assertIsNotNone(aa["first_inbound_probe_ts"])
        self.assertAlmostEqual(aa["first_inbound_probe_ts"], t0 + 0.8, places=3)
        self.assertTrue(aa["first_probe_before_watcher_visible"])
        bb = pcap["b"]
        self.assertTrue(bb["a_echo_reply_seen_at_b"])
        self.assertTrue(bb["quic_initial_seen_at_b"])
        # No raw result JSON -> heuristic direction still finds A probe / B echo+QUIC.
        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td) / "r"
            run_dir.mkdir()
            sid2 = hashlib.sha256(b"heuristic").hexdigest()[:32]
            (run_dir / "pcap-A.pcap").write_bytes(
                _pcap_bytes([(t0 + 0.8, _udp_frame(B_IP, B_PORT, A_IP, A_PORT, _p1_payload(sid2, reply=False)))])
            )
            (run_dir / "pcap-B.pcap").write_bytes(
                _pcap_bytes([
                    (t0 + 0.9, _udp_frame(A_IP, A_PORT, B_IP, B_PORT, _p1_payload(sid2, reply=True))),
                    (t0 + 0.95, _udp_frame(A_IP, A_PORT, B_IP, B_PORT, b"\xc0" + b"\x00" * 1199)),
                ])
            )
            pcap2 = m._validate_pcap_round(run_dir, prep)
        self.assertTrue(pcap2["available"])
        self.assertIsNotNone(pcap2["a"]["first_inbound_probe_ts"])
        self.assertTrue(pcap2["b"]["a_echo_reply_seen_at_b"])
        self.assertTrue(pcap2["b"]["quic_initial_seen_at_b"])

    def test_prepare_row_schema_fallbacks_and_unknown_arm(self) -> None:
        # T01/T02 variant: no arm top-level -> inferred from derived.arm_kind;
        # e2e/hop/emails/p1 fall back to timestamps/counters; early flags inferred.
        t0 = 1000.0
        rec = {
            "round": 3,
            "run_id": "variant-row",
            "topology": "LAN_real_mail",
            "timestamps": {
                "a_bound": t0,
                "quic_connected": t0 + 2.5,
                "a_sent": t0 + 0.4,
                "b_peer_ready": t0 + 1.5,
                "a_peer_ready": None,
                "a_first_p1": t0 + 0.8,
                "a_quic_ready": t0 + 0.9,
            },
            "counters": {"emails_sent": 2, "emails_sent_a": 1, "emails_sent_b": 1, "p1_sent": 1, "p1_echoed": 1},
            "ok": True,
            "derived": {"arm_kind": "early", "early_used": True, "watch": {"p1_before_b_mail": True}},
        }
        prep = m._prepare_row(rec, source_key="t01_old_real_lan", line_no=1, label="test")
        self.assertEqual(prep["arm"], m.ARM_M1A)
        self.assertEqual(prep["e2e"], 2.5)
        self.assertAlmostEqual(prep["hop1"], 1.1)
        self.assertIsNone(prep["hop2"])
        self.assertEqual(prep["emails_total"], 2)
        self.assertEqual(prep["p1_wire"], 2)
        self.assertTrue(prep["early_used"])
        self.assertTrue(prep["early_evidence"])  # inferred from timestamps
        self.assertFalse(prep["fallback"])

        # T02-variant: derived entirely absent, arm top-level present.
        rec2 = {
            "round": 0,
            "run_id": "variant-no-derived",
            "arm": "M1b_one_delivery",
            "timestamps": {
                "a_bound": t0,
                "quic_connected": t0 + 1.7,
                "a_first_p1": t0 + 0.8,
                "a_quic_ready": t0 + 0.9,
                "a_peer_ready": None,
            },
            "counters": {"emails_sent": 1, "emails_sent_a": 1, "emails_sent_b": 0, "p1_wire_est": 2},
            "ok": True,
        }
        prep2 = m._prepare_row(rec2, source_key="t02_formal_real_lan", line_no=2, label="test")
        self.assertEqual(prep2["arm"], m.ARM_M1B)
        self.assertAlmostEqual(prep2["e2e"], 1.7)
        self.assertTrue(prep2["m1b_hit"])
        self.assertFalse(prep2["m1b_fallback"])
        self.assertEqual(prep2["emails_b"], 0)

        # Failed row with error in derived.errors but none top-level.
        rec3 = {
            "round": 1,
            "run_id": "variant-failed",
            "arm": "M1a_early",
            "ok": False,
            "derived": {"arm_kind": "early", "errors": {"a": {"code": "E_X", "stage": "s"}}},
        }
        prep3 = m._prepare_row(rec3, source_key="m1a_addon", line_no=3, label="test")
        self.assertFalse(prep3["ok"])
        self.assertEqual(prep3["error_code"], "E_X")
        self.assertEqual(prep3["failure_stage"], "s")

        # Unknown arm / missing round / missing run_id -> clear AnalysisError.
        with self.assertRaises(m.AnalysisError):
            m._prepare_row({"round": 0, "run_id": "x", "arm": "mystery", "derived": {}}, source_key="s", line_no=1, label="l")
        with self.assertRaises(m.AnalysisError):
            m._prepare_row({"run_id": "x", "arm": "M1a_early", "derived": {}}, source_key="s", line_no=1, label="l")
        with self.assertRaises(m.AnalysisError):
            m._prepare_row({"round": 0, "arm": "M1a_early", "derived": {}}, source_key="s", line_no=1, label="l")

    def test_split_by_arm_and_duplicates(self) -> None:
        rows = [
            {"arm": m.ARM_M1A, "round": 0, "run_id": "a", "line_no": 1},
            {"arm": m.ARM_S0, "round": 0, "run_id": "b", "line_no": 2},
            {"arm": m.ARM_S0, "round": 1, "run_id": "c", "line_no": 3},
        ]
        sel, ignored = m._split_by_arm(rows, [m.ARM_M1A, m.ARM_S0], label="t")
        self.assertEqual(len(sel[m.ARM_M1A]), 1)
        self.assertEqual(len(sel[m.ARM_S0]), 2)
        self.assertEqual(ignored, {})
        # Extra arm (e.g. M1b in a T01 file) is ignored when not strict; unknown is tolerated too.
        sel2, ignored2 = m._split_by_arm(rows, [m.ARM_M1A], label="t")
        self.assertEqual(ignored2, {m.ARM_S0: 2})
        with self.assertRaises(m.AnalysisError):
            m._split_by_arm(rows, [m.ARM_M1B], label="t")
        with self.assertRaises(m.AnalysisError):
            m._split_by_arm(rows, [m.ARM_M1A], label="t", strict_single_arm=True)
        # Duplicate run_id always fatal; duplicate round only strict.
        w: list[str] = []
        with self.assertRaises(m.AnalysisError):
            m._check_duplicates(
                [
                    {"arm": m.ARM_M1A, "round": 0, "run_id": "dup", "line_no": 1},
                    {"arm": m.ARM_S0, "round": 1, "run_id": "dup", "line_no": 2},
                ],
                label="t",
                strict_round=False,
                warnings=w,
            )
        m._check_duplicates(
            [
                {"arm": m.ARM_M1A, "round": 0, "run_id": "a", "line_no": 1},
                {"arm": m.ARM_S0, "round": 0, "run_id": "b", "line_no": 2},
            ],
            label="t",
            strict_round=False,
            warnings=w,
        )
        # Same round across different arms is legitimate (e.g. T02 S0 0-9 + M1b 0-19).
        self.assertFalse(any("duplicate round 0" in x for x in w))
        m._check_duplicates(
            [
                {"arm": m.ARM_M1A, "round": 0, "run_id": "a1", "line_no": 1},
                {"arm": m.ARM_M1A, "round": 0, "run_id": "a2", "line_no": 2},
            ],
            label="t",
            strict_round=False,
            warnings=w,
        )
        self.assertTrue(any("duplicate round 0" in x for x in w))


# ===========================================================================
# full synthetic fixture tests
# ===========================================================================
class FullFixtureTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def _fixture(self, name: str = "fx", **kwargs) -> dict:
        root = self.tmp / name
        root.mkdir(parents=True, exist_ok=True)
        return _build_fixture(root, **kwargs)

    def _run(
        self,
        fx: dict,
        out_name: str = "out",
        *,
        boot: int | None = 200,
        extra: list[str] | None = None,
        raw: bool = True,
    ) -> tuple[int, str, str, Path]:
        out_dir = self.tmp / out_name
        args = _cli_args(
            fx["paths"],
            out_dir,
            boot=200 if boot is None else boot,
            raw_dir=fx["raw_root"] if raw else None,
            extra=extra,
        )
        if boot is None:
            # Let the script use its own default B (10000).
            i = args.index("--boot")
            del args[i : i + 2]
        rc, out, err = _run_main(args)
        return rc, out, err, out_dir

    def _summary(self, out_dir: Path) -> dict:
        return json.loads((out_dir / m.OUT_JSON_NAME).read_text(encoding="utf-8"))

    # ---- full run ------------------------------------------------------
    def test_full_synthetic_run_values_gates_and_outputs(self) -> None:
        fx = self._fixture()
        # Use the real default bootstrap (B=10000) once to exercise the default path.
        rc, out, err, out_dir = self._run(fx, boot=None, raw=True)
        self.assertEqual(rc, 0, msg=f"stderr={err}")
        self.assertEqual(err, "")
        json_path = out_dir / m.OUT_JSON_NAME
        md_path = out_dir / m.OUT_MD_NAME
        self.assertTrue(json_path.is_file())
        self.assertTrue(md_path.is_file())
        self.assertIn("wrote:", out)
        self.assertIn("gates: overall=PASS", out)
        S = self._summary(out_dir)

        # Schema / parameters
        self.assertEqual(S["schema"], m.SCHEMA_NAME)
        self.assertEqual(S["schema_version"], m.SCHEMA_VERSION)
        self.assertEqual(S["analysis"], "T02-M1A-ADDON")
        self.assertEqual(S["parameters"]["seed"], 20261225)
        self.assertEqual(S["parameters"]["bootstrap_B"], 10000)
        self.assertEqual(S["parameters"]["addon_expected_rounds"], 10)
        self.assertFalse(S["parameters"]["allow_partial"])
        self.assertTrue(S["parameters"]["pcap_evidence_enabled"])
        self.assertNotIn("generated_at_utc", S)

        # Inputs: SHA-256, counts, completeness
        for skey, pkey in (
            ("m1a_addon", "addon"),
            ("t02_formal_real_lan", "t02_formal"),
            ("t01_old_real_lan", "t01_old"),
            ("t02_old_real_lan", "t02_old"),
        ):
            inp = S["inputs"][skey]
            self.assertEqual(inp["sha256"], _sha256(fx["paths"][pkey]))
            self.assertTrue(inp["complete"])
            self.assertEqual(inp["n_rows"], inp["expected_total"])
        self.assertEqual(S["inputs"]["m1a_addon"]["arms"], {"M1a_early": 10})
        self.assertEqual(
            S["inputs"]["t02_formal_real_lan"]["arms"],
            {"M1b_one_delivery": 20, "S0_serial": 10},
        )

        # Per-arm summaries
        arms = S["arms"]
        a = arms["new_m1a_addon"]
        self.assertEqual(a["n_total"], 10)
        self.assertEqual(a["n_ok"], 10)
        self.assertEqual(a["success_rate"], 1.0)
        self.assertEqual(a["emails"]["total"], 20)
        self.assertEqual(a["emails"]["a_total"], 10)
        self.assertEqual(a["emails"]["b_total"], 10)
        self.assertEqual(a["emails"]["emails2_n"], 10)
        self.assertEqual(a["emails"]["per_round_counts"], {"2": 10})
        self.assertEqual(a["e2e_quic_s"]["n"], 10)
        self.assertAlmostEqual(a["e2e_quic_s"]["p50"], 2.025)
        self.assertAlmostEqual(a["e2e_quic_s"]["min"], 1.7)
        self.assertAlmostEqual(a["e2e_quic_s"]["max"], 2.4)
        self.assertAlmostEqual(a["e2e_quic_s"]["mean"], 2.03)
        self.assertAlmostEqual(a["e2e_quic_s"]["p95"], _q(ADDON_E2E, 0.95))
        lo, hi = a["e2e_quic_s"]["boot_median_ci95"]
        self.assertIsNotNone(lo)
        self.assertIsNotNone(hi)
        self.assertLessEqual(lo, 2.025)
        self.assertGreaterEqual(hi, 2.025)
        self.assertAlmostEqual(a["hop1_s"]["p50"], 1.245)
        self.assertIsNone(a["hop2_s"]["p50"])
        self.assertEqual(a["early_path"]["n_ok_early"], 10)
        self.assertEqual(a["early_path"]["n_ok_early_evidence"], 10)
        self.assertEqual(a["fallback"]["n_all"], 0)
        self.assertEqual(a["p1"]["early"]["max"], 2)
        self.assertEqual(a["p1"]["early"]["mean"], 2.0)
        self.assertEqual(a["p1"]["early"]["violations_ge_20"], [])
        self.assertEqual(a["p1"]["sent_total"], 10)  # A sends 0, B sends 1 per M1a row
        self.assertEqual(a["evidence"]["n_both"], 10)
        self.assertEqual(a["evidence"]["n_pcap_available"], 10)
        self.assertEqual(a["evidence"]["source"], "pcap+row_events")
        self.assertTrue(a["evidence"]["applicable"])
        self.assertEqual(a["error_code_counts"], {})
        self.assertEqual(len(a["per_round"]), 10)

        s0 = arms["t02_same_day_s0"]
        self.assertEqual(s0["n_total"], 10)
        self.assertAlmostEqual(s0["e2e_quic_s"]["p50"], 10.45)
        self.assertAlmostEqual(s0["e2e_quic_s"]["max"], 11.0)
        self.assertEqual(s0["emails"]["total"], 20)
        self.assertEqual(s0["emails"]["a_total"], 10)
        self.assertEqual(s0["emails"]["b_total"], 10)
        self.assertEqual(s0["p1"]["per_round_total"]["max"], 45)
        self.assertEqual(s0["p1"]["per_round_total"]["mean"], 45.0)
        self.assertAlmostEqual(s0["hop2_s"]["p50"], 8.645)
        self.assertEqual(s0["early_path"]["n_ok_early"], 0)
        self.assertFalse(s0["evidence"]["applicable"])
        self.assertIsNone(s0["evidence"]["both_rate_total"])

        m1b = arms["t02_same_day_m1b"]
        self.assertEqual(m1b["n_total"], 20)
        self.assertAlmostEqual(m1b["e2e_quic_s"]["p50"], 1.7)
        self.assertEqual(m1b["emails"]["total"], 20)
        self.assertEqual(m1b["emails"]["a_total"], 20)
        self.assertEqual(m1b["emails"]["b_total"], 0)
        self.assertEqual(m1b["emails"]["emails2_n"], 0)
        self.assertEqual(m1b["emails"]["emails1_n"], 20)
        self.assertEqual(m1b["evidence"]["n_both"], 20)
        self.assertEqual(m1b["early_path"]["n_ok_early"], 20)

        self.assertAlmostEqual(arms["t01_old_m1a"]["e2e_quic_s"]["p50"], 2.0)
        self.assertAlmostEqual(arms["t01_old_s0"]["e2e_quic_s"]["p50"], 10.975)
        self.assertAlmostEqual(arms["t02_old_m1b"]["e2e_quic_s"]["p50"], 1.7)
        self.assertAlmostEqual(arms["t02_old_s0"]["e2e_quic_s"]["p50"], 10.9)
        self.assertEqual(arms["t01_old_m1a"]["evidence"]["n_both"], 12)
        self.assertEqual(arms["t02_old_m1b"]["evidence"]["n_both"], 7)
        self.assertFalse(arms["t01_old_s0"]["evidence"]["applicable"])

        # Comparisons: M1a vs S0, saving_pct denominator = S0 median.
        c_s0 = S["comparisons"]["new_m1a_vs_t02_same_day_s0"]
        self.assertEqual(c_s0["treatment"], "new_m1a_addon")
        self.assertEqual(c_s0["baseline"], "t02_same_day_s0")
        self.assertAlmostEqual(c_s0["saving_s"]["point"], 8.425)
        self.assertAlmostEqual(c_s0["median_diff_treatment_minus_baseline"]["point"], -8.425)
        self.assertAlmostEqual(c_s0["median_diff_m1a_minus_s0"]["point"], -8.425)
        self.assertEqual(c_s0["saving_pct"]["point"], 80.62)
        self.assertEqual(c_s0["saving_pct"]["denominator_arm"], "t02_same_day_s0")
        self.assertEqual(c_s0["saving_pct_of_s0"]["point"], 80.62)
        lo, hi = c_s0["saving_s"]["ci95"]
        self.assertLessEqual(lo, 8.425)
        self.assertGreaterEqual(hi, 8.425)
        self.assertLessEqual(c_s0["median_diff_treatment_minus_baseline"]["ci95"][0], -8.425)
        self.assertGreaterEqual(c_s0["median_diff_treatment_minus_baseline"]["ci95"][1], -8.425)

        # Comparisons: M1a vs M1b, both directions unambiguous.
        c_m1b = S["comparisons"]["new_m1a_vs_t02_same_day_m1b"]
        self.assertEqual(c_m1b["treatment"], "t02_same_day_m1b")
        self.assertEqual(c_m1b["baseline"], "new_m1a_addon")
        self.assertEqual(c_m1b["n_treatment"], 20)
        self.assertEqual(c_m1b["n_baseline"], 10)
        self.assertAlmostEqual(c_m1b["median_treatment_s"], 1.7)
        self.assertAlmostEqual(c_m1b["median_baseline_s"], 2.025)
        self.assertAlmostEqual(c_m1b["median_diff_m1a_minus_m1b"]["point"], 0.325)
        self.assertAlmostEqual(c_m1b["median_diff_m1b_minus_m1a"]["point"], -0.325)
        self.assertAlmostEqual(c_m1b["median_diff_baseline_minus_treatment"]["point"], 0.325)
        self.assertAlmostEqual(c_m1b["median_diff_treatment_minus_baseline"]["point"], -0.325)
        self.assertAlmostEqual(c_m1b["single_delivery_increment_s"]["point"], 0.325)
        self.assertAlmostEqual(c_m1b["saving_s"]["point"], 0.325)
        self.assertEqual(c_m1b["saving_pct"]["point"], 16.05)
        self.assertEqual(c_m1b["saving_pct"]["denominator_arm"], "new_m1a_addon")
        # S0-denominated percentage of the increment comes from the decomposition.
        self.assertEqual(c_m1b["saving_pct_of_s0"]["point"], 3.11)
        self.assertEqual(c_m1b["saving_pct_of_s0"]["denominator_arm"], "t02_same_day_s0")
        self.assertEqual(c_m1b["increment_pct_of_s0_from_decomposition"]["point"], 3.11)
        # M1b-M1a CI is the exact negation of M1a-M1b CI.
        d_lo, d_hi = c_m1b["median_diff_m1a_minus_m1b"]["ci95"]
        r_lo, r_hi = c_m1b["median_diff_m1b_minus_m1a"]["ci95"]
        self.assertEqual(r_lo, -d_hi)
        self.assertEqual(r_hi, -d_lo)

        # Remaining comparisons
        c_ref = S["comparisons"]["new_m1b_vs_t02_same_day_s0"]
        self.assertAlmostEqual(c_ref["saving_s"]["point"], 8.75)
        self.assertEqual(c_ref["saving_pct"]["point"], 83.73)
        self.assertEqual(c_ref["saving_pct"]["denominator_arm"], "t02_same_day_s0")
        c_old_t01 = S["comparisons"]["old_t01_m1a_vs_t01_old_s0"]
        self.assertAlmostEqual(c_old_t01["saving_s"]["point"], 8.975)
        self.assertEqual(c_old_t01["saving_pct"]["point"], 81.78)
        self.assertEqual(c_old_t01["saving_pct"]["denominator_arm"], "t01_old_s0")
        c_old_t02 = S["comparisons"]["old_t02_m1b_vs_t02_old_s0"]
        self.assertAlmostEqual(c_old_t02["saving_s"]["point"], 9.2)
        self.assertEqual(c_old_t02["saving_pct"]["point"], 84.4)
        self.assertEqual(c_old_t02["saving_pct"]["denominator_arm"], "t02_old_s0")
        c_old_cross = S["comparisons"]["old_t02_m1b_vs_t01_old_s0"]
        self.assertAlmostEqual(c_old_cross["saving_s"]["point"], 9.275)
        self.assertEqual(c_old_cross["saving_pct"]["point"], 84.51)
        self.assertEqual(c_old_cross["saving_pct"]["denominator_arm"], "t01_old_s0")
        c_old_m1b_m1a = S["comparisons"]["old_m1b_vs_old_m1a"]
        self.assertEqual(c_old_m1b_m1a["treatment"], "t02_old_m1b")
        self.assertEqual(c_old_m1b_m1a["baseline"], "t01_old_m1a")
        self.assertAlmostEqual(c_old_m1b_m1a["median_diff_m1b_minus_m1a"]["point"], -0.3)
        self.assertAlmostEqual(c_old_m1b_m1a["median_diff_m1a_minus_m1b"]["point"], 0.3)
        self.assertAlmostEqual(c_old_m1b_m1a["saving_s"]["point"], 0.3)
        self.assertEqual(c_old_m1b_m1a["saving_pct"]["point"], 15.0)
        self.assertEqual(c_old_m1b_m1a["saving_pct"]["denominator_arm"], "t01_old_m1a")
        self.assertEqual(c_old_m1b_m1a["saving_pct_of_s0"]["denominator_arm"], "t01_old_s0")
        self.assertEqual(c_old_m1b_m1a["saving_pct_of_s0"]["point"], 2.73)

        # Decomposition
        nd = S["decomposition"]["new_window"]
        self.assertEqual(nd["e2e_p50_s"], {"s0": 10.45, "m1a": 2.025, "m1b": 1.7})
        self.assertEqual(nd["total_saving_s0_to_m1b"]["point"], 8.75)
        self.assertEqual(nd["total_saving_s0_to_m1b"]["pct_of_s0"]["point"], 83.73)
        self.assertEqual(nd["early_probing_saving_s0_to_m1a"]["point"], 8.425)
        self.assertEqual(nd["early_probing_saving_s0_to_m1a"]["pct_of_s0"]["point"], 80.62)
        self.assertEqual(nd["single_delivery_increment_m1a_to_m1b"]["point"], 0.325)
        self.assertEqual(nd["single_delivery_increment_m1a_to_m1b"]["pct_of_s0"]["point"], 3.11)
        self.assertEqual(nd["single_delivery_increment_m1a_to_m1b"]["pct_of_m1a"]["point"], 16.05)
        self.assertAlmostEqual(nd["early_probing_share"]["point"], 0.9629)
        self.assertTrue(nd["identity_check"]["holds"])
        self.assertEqual(nd["identity_check"]["abs_error"], 0.0)
        self.assertEqual(nd["B"], 10000)
        self.assertEqual(nd["seed"], 20261225)
        od = S["decomposition"]["old_window"]
        self.assertEqual(od["e2e_p50_s"], {"s0": 10.975, "m1a": 2.0, "m1b": 1.7})
        self.assertEqual(od["total_saving_s0_to_m1b"]["point"], 9.275)
        self.assertEqual(od["early_probing_saving_s0_to_m1a"]["point"], 8.975)
        self.assertEqual(od["single_delivery_increment_m1a_to_m1b"]["point"], 0.3)
        self.assertAlmostEqual(od["early_probing_share"]["point"], 0.9677)
        self.assertTrue(od["identity_check"]["holds"])
        alt = od["alternative_t02_old_s0_total"]
        self.assertAlmostEqual(alt["saving_s"], 9.2)
        self.assertEqual(alt["saving_pct"], 84.4)

        # Gates / overall / attribution
        gates = S["criteria"]["gates"]
        by_name = {g["name"]: g for g in gates}
        self.assertEqual(S["criteria"]["overall"]["status"], "PASS")
        self.assertEqual(S["criteria"]["overall"]["n_hard_gates"], 7)
        self.assertEqual(S["criteria"]["overall"]["n_pass"], 7)
        self.assertEqual(S["criteria"]["overall"]["n_fail"], 0)
        self.assertEqual(S["criteria"]["overall"]["n_insufficient"], 0)
        self.assertTrue(S["criteria"]["overall"]["expected_10_of_10_success"])
        for gname in (
            "addon completeness (expected 10 rounds)",
            "comparison inputs completeness (T02 formal + old T01/T02)",
            "success",
            "early path >= 9/10",
            "emails == 2 (all 10 rounds)",
            "evidence.both (pcap + event) >= 9/10",
            "P1 early < 20",
        ):
            self.assertEqual(by_name[gname]["status"], "PASS", msg=gname)
            self.assertTrue(by_name[gname]["hard"], msg=gname)
        self.assertEqual(by_name["fallback rounds (report only)"]["status"], "INFO")
        self.assertFalse(by_name["fallback rounds (report only)"]["hard"])
        attr = S["criteria"]["attribution"]
        self.assertEqual(attr["status"], "SUPPORTS_EARLY_PROBING")
        self.assertAlmostEqual(attr["observed"]["new_m1a_saving_pct_vs_t02_s0"], 80.62)
        self.assertAlmostEqual(attr["observed"]["early_probing_share"], 0.9629)
        self.assertAlmostEqual(attr["observed"]["single_delivery_increment_m1a_minus_m1b_s"], 0.325)
        self.assertEqual(attr["single_delivery_increment"]["sign"], "m1b_faster")
        self.assertAlmostEqual(attr["context"]["old_window_increment_m1a_minus_m1b_s"], 0.3)
        self.assertAlmostEqual(attr["context"]["lan_reference_increment_m1a_minus_m1b_s"], 0.06698)

        # Descriptive robustness / boundary checks
        rob = S["robustness"]
        self.assertEqual(rob["addon_first_round"]["round"], 0)
        self.assertAlmostEqual(rob["addon_first_round"]["e2e_quic_s"], 1.8)
        self.assertEqual(rob["addon_rest_rounds"]["n"], 9)
        self.assertEqual(len(rob["addon_per_round_e2e_s"]), 10)
        self.assertEqual(rob["addon_clock_offset_ms"]["n"], 10)
        self.assertAlmostEqual(rob["addon_clock_offset_ms"]["min"], 0.5)
        self.assertAlmostEqual(rob["addon_clock_offset_ms"]["p50"], 0.545)
        self.assertAlmostEqual(rob["addon_clock_offset_ms"]["max"], 0.59)
        self.assertEqual(len(rob["per_round_p1"]), 10)
        self.assertTrue(all(x["p1_wire_est"] == 2 for x in rob["per_round_p1"]))
        self.assertEqual(a["per_round"][0]["clock_offset_ms"], 0.5)

        # Evidence / raw metadata
        raw_meta = S["raw_evidence"]
        self.assertEqual(raw_meta["applicable_rows"], 49)
        self.assertEqual(raw_meta["pcap_rounds_available"], 49)
        self.assertEqual(raw_meta["pcap_rounds_missing"], 0)
        self.assertEqual(raw_meta["evidence_source_overall"], "pcap+row_events")
        self.assertEqual(raw_meta["by_arm"]["new_m1a_addon"]["pcap_available"], 10)
        self.assertEqual(raw_meta["by_arm"]["t02_same_day_m1b"]["pcap_available"], 20)
        self.assertEqual(raw_meta["by_arm"]["t01_old_m1a"]["pcap_available"], 12)
        self.assertEqual(raw_meta["by_arm"]["t02_old_m1b"]["pcap_available"], 7)

        # Reference constants (defaults)
        refs = S["reference_constants"]
        self.assertFalse(refs["lan"]["overridden"])
        self.assertEqual(refs["lan"]["e2e_p50_s"], {"s0": 0.282475, "m1a": 0.237559, "m1b": 0.170579})
        self.assertEqual(refs["lan"]["n_per_arm"], {"s0": 30, "m1a": 30, "m1b": 30})
        self.assertFalse(refs["t03"]["overridden"])
        self.assertEqual(refs["t03"]["e2e_p50_s"], {"s0": 2.498983, "m1a": 0.898711, "m1b": 0.896292})
        self.assertEqual(refs["t03"]["hop1_p50_s"], 0.897352)
        self.assertAlmostEqual(refs["lan_increment_m1a_minus_m1b_s"], 0.06698)
        self.assertAlmostEqual(refs["lan_total_saving_s0_to_m1b_s"], 0.111896)

        # Email accounting
        ea = S["email_accounting"]
        self.assertEqual(ea["m1a_addon_real_emails"], 20)
        self.assertEqual(ea["t02_formal_real_lan_emails"], 40)
        self.assertEqual(ea["old_t01_real_lan_emails"], 48)
        self.assertEqual(ea["old_t02_real_lan_emails"], 17)
        self.assertEqual(ea["sum_four_inputs_real_emails"], 125)
        self.assertTrue(ea["m1a_addon_within_expected_emails"])

        # Legacy consistency is INFO only (synthetic medians differ from archive).
        lc = S["criteria"]["legacy_consistency"]
        self.assertEqual(lc["status"], "INFO")
        self.assertFalse(lc["all_p50_match"])
        self.assertEqual(len(lc["checks"]), 9)

        # Limitations / caveats
        self.assertGreaterEqual(len(S["limitations"]), 8)
        self.assertGreaterEqual(len(S["caveats"]), 6)
        joined = " ".join(S["caveats"] + S["limitations"]).lower()
        for kw in ("campaign", "interleav", "old", "descriptive", "pcap"):
            self.assertIn(kw, joined)

    def test_deterministic_json_and_md_and_generated_at_optional(self) -> None:
        fx = self._fixture()
        rc1, _, err1, out1 = self._run(fx, "det1", boot=300)
        rc2, _, err2, out2 = self._run(fx, "det2", boot=300)
        self.assertEqual((rc1, rc2), (0, 0), msg=f"{err1}\n{err2}")
        j1 = (out1 / m.OUT_JSON_NAME).read_bytes()
        j2 = (out2 / m.OUT_JSON_NAME).read_bytes()
        md1 = (out1 / m.OUT_MD_NAME).read_bytes()
        md2 = (out2 / m.OUT_MD_NAME).read_bytes()
        self.assertEqual(j1, j2)
        self.assertEqual(md1, md2)
        S = json.loads(j1)
        self.assertNotIn("generated_at_utc", S)
        self.assertNotIn("generated_at_utc", S["parameters"])

        rc3, _, _, out3 = self._run(
            fx, "det3", boot=100, extra=["--generated-at", "2026-12-19T00:00:00Z"]
        )
        self.assertEqual(rc3, 0)
        S3 = self._summary(out3)
        self.assertEqual(S3["generated_at_utc"], "2026-12-19T00:00:00Z")
        self.assertEqual(S3["parameters"]["generated_at_utc"], "2026-12-19T00:00:00Z")
        self.assertIn("generated_at_utc", (out3 / m.OUT_MD_NAME).read_text(encoding="utf-8"))

    def test_md_content(self) -> None:
        fx = self._fixture()
        rc, _, err, out_dir = self._run(fx, "md", boot=100)
        self.assertEqual(rc, 0, msg=err)
        md = (out_dir / m.OUT_MD_NAME).read_text(encoding="utf-8")
        for needle in (
            "# T02-M1A-ADDON 分析摘要",
            "## 2. 输入与参数",
            "## 3. 各臂摘要",
            "## 4. 对比",
            "## 5. 分解",
            "## 6. 判据与 gates",
            "## 7. 受控 LAN/T03 参考常数",
            "## 8. 邮件计数",
            "## 10. 局限与注意事项",
            "稳健性边界",
            "SUPPORTS_EARLY_PROBING",
            "new_m1a_vs_t02_same_day_s0",
            "new_m1a_vs_t02_same_day_m1b",
            "M1a−M1b",
            "M1b−M1a",
            "saving_pct_of_s0",
            "分母",
            "非随机交错",
            "不同 campaign",
            "evidence.both",
            "P1 early < 20",
        ):
            self.assertIn(needle, md, msg=f"missing MD needle: {needle!r}")
        # Synthetic numeric findings appear in the readable summary.
        self.assertIn("2.0250", md)
        self.assertIn("80.62%", md)
        self.assertIn("0.3250", md)

    def test_pcap_evidence_per_round_and_raw_meta(self) -> None:
        fx = self._fixture()
        rc, _, err, out_dir = self._run(fx, "ev", boot=50)
        self.assertEqual(rc, 0, msg=err)
        S = self._summary(out_dir)
        a = S["arms"]["new_m1a_addon"]
        self.assertEqual(len(a["evidence"]["per_round"]), 10)
        for pr in a["evidence"]["per_round"]:
            self.assertTrue(pr["pcap_available"])
            self.assertTrue(pr["both"])
            self.assertEqual(pr["kind"], "early")
            self.assertIsNotNone(pr["pcap_first_inbound_p1_ts"])
            self.assertTrue(pr["pcap_first_probe_before_watcher_visible"])
        m1b_ev = S["arms"]["t02_same_day_m1b"]["evidence"]
        self.assertEqual(m1b_ev["n_both"], 20)
        self.assertTrue(all(pr["kind"] == "hit" for pr in m1b_ev["per_round"]))
        self.assertTrue(all(pr["pcap_b_echo_seen"] and pr["pcap_b_quic_initial_seen"] for pr in m1b_ev["per_round"]))
        self.assertEqual(S["arms"]["t01_old_m1a"]["evidence"]["n_both"], 12)
        self.assertEqual(S["arms"]["t02_old_m1b"]["evidence"]["n_both"], 7)

    def test_no_pcap_evidence_mode(self) -> None:
        fx = self._fixture()
        rc, _, err, out_dir = self._run(
            fx, "nopcap", boot=50, extra=["--no-pcap-evidence"]
        )
        self.assertEqual(rc, 0, msg=err)
        self.assertIn("--no-pcap-evidence", err)
        self.assertIn("evidence.both is null", err)
        S = self._summary(out_dir)
        self.assertFalse(S["raw_evidence"]["pcap_enabled"])
        self.assertEqual(S["raw_evidence"]["pcap_rounds_available"], 0)
        self.assertEqual(S["raw_evidence"]["evidence_source_overall"], "disabled (jsonl_proxy only)")
        a_ev = S["arms"]["new_m1a_addon"]["evidence"]
        self.assertEqual(a_ev["n_pcap_available"], 0)
        self.assertEqual(a_ev["n_both"], 0)
        # JSONL proxy still sees the expected early evidence in the rows.
        self.assertEqual(a_ev["n_jsonl_proxy_true"], 10)
        self.assertEqual(a_ev["source"], "disabled (jsonl_proxy only)")
        self.assertTrue(all(pr["both"] is None for pr in a_ev["per_round"]))
        gates = {g["name"]: g for g in S["criteria"]["gates"]}
        eg = gates["evidence.both (pcap + event) >= 9/10"]
        self.assertEqual(eg["status"], "INSUFFICIENT")
        self.assertEqual(eg["observed"]["n_jsonl_proxy_true"], 10)
        self.assertEqual(S["criteria"]["overall"]["status"], "INCOMPLETE")
        self.assertEqual(S["criteria"]["overall"]["n_fail"], 0)
        self.assertIn("evidence.both (pcap + event) >= 9/10", S["criteria"]["overall"]["insufficient"])
        # No-pcap mode should not warn about missing raw pcap directories; it warns about disabled pcap.
        self.assertIn("--no-pcap-evidence", err)

    def test_pcap_partial_missing_boundary(self) -> None:
        # Remove 1 add-on raw dir: pcap available 9/10, both 9/10 -> PASS (threshold 9).
        fx = self._fixture("partial1")
        shutil.rmtree(fx["raw_root"] / COLLECTIONS["addon"] / "synth-addon-r000")
        rc, _, err, out_dir = self._run(fx, "partial1_out", boot=50)
        self.assertEqual(rc, 0, msg=err)
        S = self._summary(out_dir)
        a_ev = S["arms"]["new_m1a_addon"]["evidence"]
        self.assertEqual(a_ev["n_pcap_available"], 9)
        self.assertEqual(a_ev["n_both"], 9)
        self.assertEqual(a_ev["source"], "mixed")
        gates = {g["name"]: g for g in S["criteria"]["gates"]}
        self.assertEqual(gates["evidence.both (pcap + event) >= 9/10"]["status"], "PASS")
        self.assertEqual(S["criteria"]["overall"]["status"], "PASS")
        self.assertIn("raw pcap available for 48/49", err)

        # Remove 2 add-on raw dirs: only 8 pcap-verifiable -> evidence gate INSUFFICIENT.
        fx2 = self._fixture("partial2")
        shutil.rmtree(fx2["raw_root"] / COLLECTIONS["addon"] / "synth-addon-r000")
        shutil.rmtree(fx2["raw_root"] / COLLECTIONS["addon"] / "synth-addon-r001")
        rc2, _, err2, out_dir2 = self._run(fx2, "partial2_out", boot=50)
        self.assertEqual(rc2, 0, msg=err2)
        S2 = self._summary(out_dir2)
        a_ev2 = S2["arms"]["new_m1a_addon"]["evidence"]
        self.assertEqual(a_ev2["n_pcap_available"], 8)
        self.assertEqual(a_ev2["n_both"], 8)
        gates2 = {g["name"]: g for g in S2["criteria"]["gates"]}
        eg2 = gates2["evidence.both (pcap + event) >= 9/10"]
        self.assertEqual(eg2["status"], "INSUFFICIENT")
        self.assertEqual(S2["criteria"]["overall"]["status"], "INCOMPLETE")
        self.assertEqual(S2["criteria"]["overall"]["n_fail"], 0)

    def test_success_9_of_10_passes_and_8_of_10_fails(self) -> None:
        def mutate9(rows):
            _mark_failed(rows["addon"][0])

        fx9 = self._fixture("s9", mutate=mutate9)
        rc, _, err, out_dir = self._run(fx9, "s9_out", boot=50)
        self.assertEqual(rc, 0, msg=err)
        S = self._summary(out_dir)
        gates = {g["name"]: g for g in S["criteria"]["gates"]}
        self.assertEqual(S["arms"]["new_m1a_addon"]["n_ok"], 9)
        self.assertEqual(S["arms"]["new_m1a_addon"]["n_failed"], 1)
        self.assertEqual(S["arms"]["new_m1a_addon"]["error_code_counts"], {"E_TEST_FAIL": 1})
        self.assertEqual(S["arms"]["new_m1a_addon"]["failure_stage_counts"], {"test": 1})
        self.assertEqual(gates["success"]["status"], "PASS")
        self.assertEqual(gates["early path >= 9/10"]["status"], "PASS")
        self.assertEqual(gates["early path >= 9/10"]["observed"]["n_ok_early"], 9)
        self.assertFalse(gates["success"]["observed"]["expected_10_of_10"])
        self.assertEqual(gates["success"]["observed"]["threshold"], 9)
        self.assertEqual(gates["emails == 2 (all 10 rounds)"]["status"], "PASS")
        self.assertEqual(gates["evidence.both (pcap + event) >= 9/10"]["status"], "PASS")
        self.assertEqual(gates["evidence.both (pcap + event) >= 9/10"]["observed"]["n_both"], 9)
        self.assertEqual(gates["P1 early < 20"]["status"], "PASS")
        self.assertEqual(S["criteria"]["overall"]["status"], "PASS")
        self.assertEqual(len(S["arms"]["new_m1a_addon"]["failed_rounds"]), 1)
        self.assertEqual(S["arms"]["new_m1a_addon"]["failed_rounds"][0]["error_code"], "E_TEST_FAIL")

        def mutate8(rows):
            _mark_failed(rows["addon"][0], code="E_A", stage="s1")
            _mark_failed(rows["addon"][1], code="E_B", stage="s2")

        fx8 = self._fixture("s8", mutate=mutate8)
        rc8, _, err8, out_dir8 = self._run(fx8, "s8_out", boot=50)
        self.assertEqual(rc8, 0, msg=err8)
        S8 = self._summary(out_dir8)
        gates8 = {g["name"]: g for g in S8["criteria"]["gates"]}
        self.assertEqual(S8["arms"]["new_m1a_addon"]["n_ok"], 8)
        self.assertEqual(gates8["success"]["status"], "FAIL")
        self.assertEqual(gates8["early path >= 9/10"]["status"], "FAIL")
        self.assertEqual(gates8["evidence.both (pcap + event) >= 9/10"]["status"], "FAIL")
        self.assertEqual(S8["criteria"]["overall"]["status"], "FAIL")
        self.assertIn("success", S8["criteria"]["overall"]["hard_failures"])
        self.assertEqual(S8["arms"]["new_m1a_addon"]["error_code_counts"], {"E_A": 1, "E_B": 1})

    def test_emails_gate_fail(self) -> None:
        def mutate(rows):
            _mark_emails(rows["addon"][0], total=1, a=1, b=0)

        fx = self._fixture("emails", mutate=mutate)
        rc, _, err, out_dir = self._run(fx, "emails_out", boot=50)
        self.assertEqual(rc, 0, msg=err)
        S = self._summary(out_dir)
        gates = {g["name"]: g for g in S["criteria"]["gates"]}
        self.assertEqual(gates["success"]["status"], "PASS")
        eg = gates["emails == 2 (all 10 rounds)"]
        self.assertEqual(eg["status"], "FAIL")
        self.assertEqual(eg["observed"]["n_emails2"], 9)
        self.assertEqual(eg["observed"]["rounds_not_2"], [0])
        self.assertEqual(eg["observed"]["emails_total"], 19)
        self.assertEqual(S["arms"]["new_m1a_addon"]["emails"]["total"], 19)
        self.assertEqual(S["arms"]["new_m1a_addon"]["emails"]["b_total"], 9)
        self.assertEqual(S["criteria"]["overall"]["status"], "FAIL")
        self.assertIn("emails == 2 (all 10 rounds)", S["criteria"]["overall"]["hard_failures"])

    def test_evidence_gate_fail(self) -> None:
        def mutate(rows):
            _mark_evidence_false(rows["addon"][0])
            _mark_evidence_false(rows["addon"][1])

        fx = self._fixture("evfail", mutate=mutate)
        rc, _, err, out_dir = self._run(fx, "evfail_out", boot=50)
        self.assertEqual(rc, 0, msg=err)
        S = self._summary(out_dir)
        gates = {g["name"]: g for g in S["criteria"]["gates"]}
        eg = gates["evidence.both (pcap + event) >= 9/10"]
        self.assertEqual(eg["status"], "FAIL")
        self.assertEqual(eg["observed"]["n_both"], 8)
        self.assertEqual(eg["observed"]["n_pcap_available"], 10)
        self.assertEqual(eg["observed"]["missing_rounds"], [0, 1])
        self.assertEqual(S["arms"]["new_m1a_addon"]["evidence"]["missing_rounds"], [0, 1])
        self.assertEqual(S["criteria"]["overall"]["status"], "FAIL")
        self.assertIn("evidence.both (pcap + event) >= 9/10", S["criteria"]["overall"]["hard_failures"])

    def test_p1_gate_fail(self) -> None:
        def mutate(rows):
            _mark_p1(rows["addon"][0], wire=25, sent=20, echo=5)

        fx = self._fixture("p1fail", mutate=mutate)
        rc, _, err, out_dir = self._run(fx, "p1fail_out", boot=50)
        self.assertEqual(rc, 0, msg=err)
        S = self._summary(out_dir)
        gates = {g["name"]: g for g in S["criteria"]["gates"]}
        pg = gates["P1 early < 20"]
        self.assertEqual(pg["status"], "FAIL")
        self.assertEqual(pg["observed"]["violations_ge_20"], [0])
        self.assertEqual(pg["observed"]["max_p1_per_round"], 25)
        self.assertEqual(S["criteria"]["overall"]["status"], "FAIL")
        self.assertIn("P1 early < 20", S["criteria"]["overall"]["hard_failures"])

    def test_fallback_row_excluded_from_p1_gate_and_9_of_10_evidence_passes(self) -> None:
        def mutate(rows):
            _mark_fallback(rows["addon"][0])

        fx = self._fixture("fallback", mutate=mutate)
        rc, _, err, out_dir = self._run(fx, "fallback_out", boot=50)
        self.assertEqual(rc, 0, msg=err)
        S = self._summary(out_dir)
        a = S["arms"]["new_m1a_addon"]
        self.assertEqual(a["fallback"]["n_all"], 1)
        self.assertEqual(a["fallback"]["n_ok"], 1)
        self.assertEqual(a["early_path"]["n_ok_early"], 9)
        self.assertEqual(a["p1"]["early"]["max"], 2)
        self.assertEqual(a["p1"]["fallback"]["max"], 50)
        self.assertEqual(a["p1"]["per_round_total"]["max"], 50)
        self.assertEqual(a["evidence"]["n_both"], 9)
        self.assertEqual(a["evidence"]["missing_rounds"], [0])
        gates = {g["name"]: g for g in S["criteria"]["gates"]}
        self.assertEqual(gates["success"]["status"], "PASS")
        self.assertEqual(gates["early path >= 9/10"]["status"], "PASS")
        self.assertEqual(gates["early path >= 9/10"]["observed"]["n_ok_early"], 9)
        self.assertEqual(gates["emails == 2 (all 10 rounds)"]["status"], "PASS")
        self.assertEqual(gates["evidence.both (pcap + event) >= 9/10"]["status"], "PASS")
        self.assertEqual(gates["evidence.both (pcap + event) >= 9/10"]["observed"]["n_both"], 9)
        pg = gates["P1 early < 20"]
        self.assertEqual(pg["status"], "PASS")
        self.assertEqual(pg["observed"]["early_ok_rounds"], 9)
        self.assertEqual(pg["observed"]["violations_ge_20"], [])
        self.assertEqual(pg["observed"]["fallback_ok_rounds"], 1)
        self.assertEqual(pg["observed"]["fallback_max_p1"], 50)
        fb = gates["fallback rounds (report only)"]
        self.assertEqual(fb["status"], "INFO")
        self.assertEqual(fb["observed"]["n_fallback_all"], 1)
        self.assertEqual(fb["observed"]["rounds"], [0])
        self.assertEqual(S["criteria"]["overall"]["status"], "PASS")
        # Attribution still dominated by early probing (M1a median ~2.0 vs S0 10.45).
        self.assertEqual(S["criteria"]["attribution"]["status"], "SUPPORTS_EARLY_PROBING")

    def test_short_addon_error_by_default_and_allow_partial(self) -> None:
        fx = self._fixture("short", counts={"addon": 3})
        rc, _, err, out_dir = self._run(fx, "short_err", boot=50)
        self.assertEqual(rc, 2)
        self.assertIn("expected 10 rows, found 3", err)
        self.assertIn("--allow-partial", err)
        self.assertFalse((out_dir / m.OUT_JSON_NAME).exists())
        self.assertFalse((out_dir / m.OUT_MD_NAME).exists())

        rc2, _, err2, out_dir2 = self._run(
            fx, "short_ok", boot=50, extra=["--allow-partial"]
        )
        self.assertEqual(rc2, 0, msg=err2)
        S = self._summary(out_dir2)
        self.assertEqual(S["arms"]["new_m1a_addon"]["n_total"], 3)
        self.assertFalse(S["inputs"]["m1a_addon"]["complete"])
        self.assertTrue(S["parameters"]["allow_partial"])
        gates = {g["name"]: g for g in S["criteria"]["gates"]}
        for gname in (
            "addon completeness (expected 10 rounds)",
            "success",
            "early path >= 9/10",
            "emails == 2 (all 10 rounds)",
            "evidence.both (pcap + event) >= 9/10",
            "P1 early < 20",
        ):
            self.assertEqual(gates[gname]["status"], "INSUFFICIENT", msg=gname)
        self.assertEqual(gates["comparison inputs completeness (T02 formal + old T01/T02)"]["status"], "PASS")
        self.assertEqual(S["criteria"]["overall"]["status"], "INCOMPLETE")
        self.assertEqual(S["criteria"]["overall"]["n_fail"], 0)
        self.assertEqual(len(S["criteria"]["overall"]["insufficient"]), 6)
        self.assertIn("--allow-partial", err2)
        md = (out_dir2 / m.OUT_MD_NAME).read_text(encoding="utf-8")
        self.assertIn("INCOMPLETE", md)
        self.assertIn("INSUFFICIENT", md)

    def test_short_t02_inputs_mark_incomplete(self) -> None:
        fx = self._fixture("short_t02", counts={"t02_s0": 2, "t02_m1b": 3})
        rc, _, err, out_dir = self._run(fx, "short_t02_out", boot=50)
        self.assertEqual(rc, 0, msg=err)
        S = self._summary(out_dir)
        self.assertFalse(S["inputs"]["t02_formal_real_lan"]["complete"])
        self.assertEqual(S["inputs"]["t02_formal_real_lan"]["arms"], {"M1b_one_delivery": 3, "S0_serial": 2})
        self.assertEqual(S["comparisons"]["new_m1a_vs_t02_same_day_s0"]["n_baseline"], 2)
        self.assertEqual(S["comparisons"]["new_m1a_vs_t02_same_day_m1b"]["n_treatment"], 3)
        gates = {g["name"]: g for g in S["criteria"]["gates"]}
        cg = gates["comparison inputs completeness (T02 formal + old T01/T02)"]
        self.assertEqual(cg["status"], "INSUFFICIENT")
        self.assertEqual(S["criteria"]["overall"]["status"], "INCOMPLETE")
        self.assertIn("expected", err)

    def test_non_addon_schema_variants_old_t01_missing_derived(self) -> None:
        # Old T01 M1a rows re-analysed from a T01-variant schema: no derived
        # object, no raw_secret_files -> arm from top-level arm, e2e/hop/emails
        # from timestamps/counters, evidence JSONL proxy unavailable.
        def mutate(rows):
            for row in rows["t01_m1a"]:
                row.pop("derived", None)

        fx = self._fixture("variant", mutate=mutate)
        rc, _, err, out_dir = self._run(fx, "variant_out", boot=50)
        self.assertEqual(rc, 0, msg=err)
        S = self._summary(out_dir)
        old_m1a = S["arms"]["t01_old_m1a"]
        self.assertEqual(old_m1a["n_ok"], 12)
        self.assertAlmostEqual(old_m1a["e2e_quic_s"]["p50"], 2.0)
        self.assertAlmostEqual(old_m1a["hop1_s"]["p50"], 1.155)
        self.assertEqual(old_m1a["emails"]["total"], 24)
        self.assertEqual(old_m1a["p1"]["per_round_total"]["max"], 2)
        self.assertTrue(old_m1a["evidence"]["applicable"])
        self.assertEqual(old_m1a["evidence"]["n_pcap_available"], 0)
        self.assertEqual(old_m1a["evidence"]["n_jsonl_proxy_true"], 0)
        self.assertEqual(old_m1a["evidence"]["source"], "row_fields_only (jsonl_proxy)")
        self.assertIn("mixed", S["raw_evidence"]["evidence_source_overall"])
        # Old window comparisons still recompute from timestamp fallbacks.
        self.assertAlmostEqual(S["comparisons"]["old_t01_m1a_vs_t01_old_s0"]["saving_s"]["point"], 8.975)
        self.assertEqual(S["criteria"]["overall"]["status"], "PASS")

    def test_reference_constant_overrides(self) -> None:
        fx = self._fixture("refs")
        lan_path = self.tmp / "lan_summary.json"
        _write_json(
            lan_path,
            {
                "topologies": {
                    "LAN": {
                        "arms": {
                            "M1a_early": {"n_total": 3, "e2e_quic_s": {"p50": 0.25}},
                            "M1b_one_delivery": {"n_total": 3, "e2e_quic_s": {"p50": 0.18}},
                            "S0_serial": {"n_total": 3, "e2e_quic_s": {"p50": 0.30}},
                        }
                    }
                }
            },
        )
        t03_path = self.tmp / "t03_summary.json"
        _write_json(
            t03_path,
            {
                "rounds": [
                    {"ok": True, "arm": "M1a_early", "cell": "public_to_public", "e2e_s": 0.9},
                    {"ok": True, "arm": "M1a_early", "cell": "fullcone_to_adf", "e2e_s": 0.8},
                    {"ok": True, "arm": "M1b_one_delivery", "cell": "public_to_public", "e2e_s": 0.88},
                    {"ok": True, "arm": "M1b_one_delivery", "cell": "fullcone_to_adf", "e2e_s": 0.84},
                    {"ok": True, "arm": "S0_serial", "cell": "public_to_public", "e2e_s": 2.5},
                    {"ok": True, "arm": "M1a_early", "cell": "adf_to_public", "e2e_s": 2.6},
                ],
                "evidence": {"hop1_s": {"p50": 0.897}},
            },
        )
        rc, _, err, out_dir = self._run(
            fx,
            "refs_out",
            boot=50,
            extra=["--lan-summary", str(lan_path), "--t03-summary", str(t03_path)],
        )
        self.assertEqual(rc, 0, msg=err)
        S = self._summary(out_dir)
        refs = S["reference_constants"]
        self.assertTrue(refs["lan"]["overridden"])
        self.assertEqual(refs["lan"]["sha256"], _sha256(lan_path))
        self.assertEqual(refs["lan"]["e2e_p50_s"], {"s0": 0.3, "m1a": 0.25, "m1b": 0.18})
        self.assertEqual(refs["lan"]["n_per_arm"], {"s0": 3, "m1a": 3, "m1b": 3})
        self.assertAlmostEqual(refs["lan_increment_m1a_minus_m1b_s"], 0.07)
        self.assertAlmostEqual(refs["lan_total_saving_s0_to_m1b_s"], 0.12)
        self.assertTrue(refs["t03"]["overridden"])
        self.assertEqual(refs["t03"]["sha256"], _sha256(t03_path))
        # A-reachable cells only (adf_to_public excluded); medians of 2 values.
        self.assertEqual(refs["t03"]["e2e_p50_s"], {"s0": 2.5, "m1a": 0.85, "m1b": 0.86})
        self.assertEqual(refs["t03"]["n_per_arm"], {"s0": 1, "m1a": 2, "m1b": 2})
        self.assertEqual(refs["t03"]["hop1_p50_s"], 0.897)
        # Attribution context picks up the overridden LAN increment.
        self.assertAlmostEqual(
            S["criteria"]["attribution"]["context"]["lan_reference_increment_m1a_minus_m1b_s"], 0.07
        )

        # Bad override paths -> clear exit 2 errors.
        rc_bad, _, err_bad, _ = self._run(
            fx, "refs_bad", boot=10, extra=["--lan-summary", str(self.tmp / "nope.json")]
        )
        self.assertEqual(rc_bad, 2)
        self.assertIn("not found", err_bad)
        rc_bad2, _, err_bad2, _ = self._run(
            fx, "refs_bad2", boot=10, extra=["--t03-summary", str(self.tmp / "nope2.json")]
        )
        self.assertEqual(rc_bad2, 2)
        self.assertIn("not found", err_bad2)

    # ---- error handling -------------------------------------------------
    def test_missing_files_errors(self) -> None:
        fx = self._fixture("missing")
        cases = [
            ("addon", "--m1a-addon"),
            ("t02_formal", "--t02-real-lan"),
            ("t01_old", "--t01-real-lan"),
            ("t02_old", "--t02-old-real-lan"),
        ]
        for key, flag in cases:
            with self.subTest(key=key):
                missing_path = self.tmp / f"missing_{key}.jsonl"
                paths = dict(fx["paths"])
                paths[key] = missing_path
                out_dir = self.tmp / f"missing_{key}_out"
                args = _cli_args(paths, out_dir, boot=10, raw_dir=fx["raw_root"])
                rc, _, err = _run_main(args)
                self.assertEqual(rc, 2)
                self.assertIn("ERROR", err)
                self.assertIn("not found", err)
                self.assertIn(f"missing_{key}.jsonl", err)
                self.assertNotIn("Traceback", err)
                self.assertFalse((out_dir / m.OUT_JSON_NAME).exists())

    def test_empty_and_malformed_json_errors(self) -> None:
        fx = self._fixture("badjson")
        # Empty add-on file.
        empty_path = fx["paths"]["addon"]
        empty_path.write_text("", encoding="utf-8")
        rc, _, err, out_dir = self._run(fx, "empty_out", boot=10)
        self.assertEqual(rc, 2)
        self.assertIn("empty JSONL", err)
        self.assertNotIn("Traceback", err)
        self.assertFalse((out_dir / m.OUT_JSON_NAME).exists())

        # Malformed line in T02 formal file.
        fx2 = self._fixture("malformed")
        t02_path = fx2["paths"]["t02_formal"]
        text = t02_path.read_text(encoding="utf-8")
        t02_path.write_text(text + "{not valid json\n", encoding="utf-8")
        rc2, _, err2, out_dir2 = self._run(fx2, "malformed_out", boot=10)
        self.assertEqual(rc2, 2)
        self.assertIn("invalid JSON", err2)
        self.assertIn("T02 formal real-LAN", err2)
        self.assertNotIn("Traceback", err2)
        self.assertFalse((out_dir2 / m.OUT_JSON_NAME).exists())
        # Non-object JSON line.
        fx3 = self._fixture("nonobj")
        fx3["paths"]["addon"].write_text('[1, 2, 3]\n', encoding="utf-8")
        rc3, _, err3, _ = self._run(fx3, "nonobj_out", boot=10)
        self.assertEqual(rc3, 2)
        self.assertIn("not a JSON object", err3)

    def test_missing_arm_wrong_arm_and_duplicate_errors(self) -> None:
        fx = self._fixture("armmiss")
        # T02 formal without M1b rows.
        t02_rows = fx["rows"]["t02_s0"] + fx["rows"]["t02_m1b"]
        _write_jsonl(
            fx["paths"]["t02_formal"],
            [r for r in t02_rows if r["arm"] != m.ARM_M1B],
        )
        rc, _, err, _ = self._run(fx, "armmiss_out", boot=10)
        self.assertEqual(rc, 2)
        self.assertIn("M1b_one_delivery", err)
        self.assertIn("0 rows", err)

        # Old T02 without S0 rows.
        fx2 = self._fixture("armmiss2")
        _write_jsonl(
            fx2["paths"]["t02_old"],
            [r for r in fx2["rows"]["t02_old_s0"] + fx2["rows"]["t02_old_m1b"] if r["arm"] != m.ARM_S0],
        )
        rc2, _, err2, _ = self._run(fx2, "armmiss2_out", boot=10)
        self.assertEqual(rc2, 2)
        self.assertIn("S0_serial", err2)

        # Wrong arm inside add-on file.
        fx3 = self._fixture("wrongarm")
        bad = dict(fx3["rows"]["addon"][0])
        bad["arm"] = m.ARM_S0
        bad["derived"] = dict(bad["derived"], arm_kind="serial")
        _write_jsonl(fx3["paths"]["addon"], [bad] + fx3["rows"]["addon"][1:])
        rc3, _, err3, _ = self._run(fx3, "wrongarm_out", boot=10)
        self.assertEqual(rc3, 2)
        self.assertIn("expected only", err3)
        self.assertIn("S0_serial", err3)

        # Duplicate round in add-on file.
        fx4 = self._fixture("dupround")
        dup = dict(fx4["rows"]["addon"][1])
        dup["round"] = 0
        _write_jsonl(fx4["paths"]["addon"], [fx4["rows"]["addon"][0], dup] + fx4["rows"]["addon"][2:])
        rc4, _, err4, _ = self._run(fx4, "dupround_out", boot=10)
        self.assertEqual(rc4, 2)
        self.assertIn("duplicate round 0", err4)

        # Duplicate run_id in T02 formal file.
        fx5 = self._fixture("dupid")
        dup_row = dict(fx5["rows"]["t02_s0"][0])
        dup_row["round"] = 99
        _write_jsonl(
            fx5["paths"]["t02_formal"],
            fx5["rows"]["t02_s0"] + fx5["rows"]["t02_m1b"] + [dup_row],
        )
        rc5, _, err5, _ = self._run(fx5, "dupid_out", boot=10)
        self.assertEqual(rc5, 2)
        self.assertIn("duplicate run_id", err5)

    def test_boot_zero_and_missing_raw_dir_errors(self) -> None:
        fx = self._fixture("argerr")
        rc, _, err, _ = self._run(fx, "boot0", boot=0)
        self.assertEqual(rc, 2)
        self.assertIn("--boot must be > 0", err)
        rc2, _, err2, _ = self._run(
            fx, "rawmissing", boot=10, extra=["--raw-dir", str(self.tmp / "does_not_exist")]
        )
        self.assertEqual(rc2, 2)
        self.assertIn("--raw-dir does not exist", err2)

    def test_cli_defaults_and_help(self) -> None:
        p = m.build_parser()
        ns = p.parse_args([])
        self.assertEqual(ns.seed, 20261225)
        self.assertEqual(ns.boot, 10000)
        self.assertTrue(str(ns.m1a_addon).endswith("T02_m1a_rounds_formal_real_lan_addon.jsonl"))
        self.assertTrue(str(ns.t02_real_lan).endswith("T02_m1b_rounds_formal_real_lan.jsonl"))
        self.assertTrue(str(ns.t01_real_lan).endswith("T01_m1a_rounds_real_lan.jsonl"))
        self.assertTrue(str(ns.t02_old_real_lan).endswith("T02_m1b_rounds_real_lan.jsonl"))
        self.assertTrue(str(ns.out_dir).endswith("derived/formal/m1a_addon"))
        self.assertFalse(ns.allow_partial)
        self.assertFalse(ns.no_pcap_evidence)
        self.assertIsNone(ns.generated_at)
        self.assertIsNone(ns.lan_summary)
        self.assertIsNone(ns.t03_summary)
        # --bootstrap-b alias
        self.assertEqual(p.parse_args(["--bootstrap-b", "123"]).boot, 123)

    def test_subprocess_cli_entrypoint(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(MODULE_PATH), "--help"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        for needle in ("--m1a-addon", "--t02-real-lan", "--t01-real-lan", "--t02-old-real-lan", "--out-dir", "--seed", "--boot", "--raw-dir", "--no-pcap-evidence", "--allow-partial", "--generated-at", "--lan-summary", "--t03-summary"):
            self.assertIn(needle, proc.stdout)

        fx = self._fixture("subproc")
        out_dir = self.tmp / "subproc_out"
        args = _cli_args(fx["paths"], out_dir, boot=50, raw_dir=fx["raw_root"])
        proc2 = subprocess.run(
            [sys.executable, str(MODULE_PATH), *args],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(proc2.returncode, 0, msg=proc2.stderr)
        self.assertTrue((out_dir / m.OUT_JSON_NAME).is_file())
        self.assertTrue((out_dir / m.OUT_MD_NAME).is_file())
        self.assertIn("gates: overall=PASS", proc2.stdout)

        # Missing input via subprocess: clear stderr, exit 2, no traceback, no files.
        bad_out = self.tmp / "subproc_bad"
        bad_args = _cli_args(fx["paths"], bad_out, boot=10)
        bad_args[bad_args.index("--m1a-addon") + 1] = str(self.tmp / "missing_addon.jsonl")
        proc3 = subprocess.run(
            [sys.executable, str(MODULE_PATH), *bad_args],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(proc3.returncode, 2)
        self.assertIn("[t02_m1a_addon_analyze] ERROR:", proc3.stderr)
        self.assertNotIn("Traceback", proc3.stderr)
        self.assertFalse((bad_out / m.OUT_JSON_NAME).exists())


if __name__ == "__main__":
    unittest.main()
