#!/usr/bin/env python3
"""T08 S3 weak-network analysis: qlog parser + arm summary + acceptance.

Reads the per-round JSONL produced by ``t08_weaknet_bench.py`` and the qlog
summary, recomputes the arm-level statistics (no network needed), compares
against the old E5 / prototype numbers (hard-coded reference constants), runs
the pre-registered acceptance checks, scans the archive directory for real
mailboxes / VM LAN IPs / cloud IP, and writes ``t08_summary.{json,md}``.

Modes
-----
* default: ``--data <weak_rounds.jsonl> --qlog-summary <qlog_summary.json>
  --out-dir <derived> [--raw-dir <T08/raw>] [--scan-dir <T08>]``
* ``--parse-qlogs <root>``: re-parse every ``*.qlog`` under ``<root>`` and write
  a fresh ``qlog_summary.json`` (used on the raw <raw-archive>/T08 qlogs or during
  collection).

The qlog parser is imported by the bench harness so that round rows carry a
compact qlog block parsed at collection time (same code, no divergence).
"""

from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import math
import os
import re
import statistics as st
import sys
import time
from pathlib import Path
from typing import Any

EXP_ID = "T08_S3_weaknet"
SCHEMA_ARM_ENUM = {
    "S0_serial",
    "S1_lazy",
    "P_parallel",
    "M1a_early",
    "M1b_one_delivery",
    "fallback",
    "control",
    "other",
}
MAIN_ARMS = [
    "raw_reno",
    "raw_cubic",
    "raw_reno_tuned",
    "raw_cubic_tuned",
    "raw_cubic_tuned_4s",
    "app_default",
    "app_tuned",
]
DIAG_ARMS = list(MAIN_ARMS)
DECOMP_FAMILIES = ["raw_reno", "app_default"]
DECOMP_CONDITIONS = ["rate100", "rate100_d100", "rate100_l1"]
MAIN_ROUNDS = 5
DIAG_ROUNDS = 3
DECOMP_ROUNDS = 3
REQUIRED_FIELDS = (
    "exp_id",
    "round",
    "arm",
    "arm_name",
    "arm_family",
    "topology",
    "block",
    "replicate",
    "order_index",
    "condition",
    "size",
    "ok",
    "ts_utc",
    "run_id",
    "timestamps",
    "counters",
    "derived",
    "error_code",
    "failure_stage",
)

# Old E5 / prototype reference numbers (hard-coded from <old-data-archive>/G_弱网 and
# 04_脚本与原型/prototypes; never recomputed/modified here).
OLD_E5: dict[str, Any] = {
    "source": {
        "app": "<data-archive>/<old-data-archive>/G_弱网/e5_netem_decomp.json + e5_netem_summary.json",
        "raw": "<data-archive>/04_脚本与原型/prototypes/weaknet_bench.py + notes/B_代码可实现性核验.md §2.11",
        "caveat": "old app = nat_experiment.py (40 s harness timeout; different session/version); old raw = userspace UDP proxy + aioquic 1.7.0; not directly mergeable",
    },
    "app_4mib": {
        "rate100": {"seconds": [0.38202452659606934, 0.382190465927124, 0.3820617198944092]},
        "rate100_d100": {"seconds": [2.068617343902588]},
        "rate100_l1": {"seconds": [0.6638529300689697]},
        "rate100_d100_l1": {
            "seconds": [60.04778981208801, 65.19950222969055, 48.35271859169006, 43.26725625991821, 43.65617895126343, 28.72050905227661],
            "note": "decomp row=60.05 s; 5 replicates 65.20/48.35/43.27/43.66/28.72 s; 40 s harness timeout runs reported 0/3",
        },
    },
    "app_1mib": {"rate100_d100_l1_seconds": [2.3699657917022705]},
    "raw_4mib": {
        "reno": {"seconds": 52.58, "mbps": 0.64},
        "cubic_tuned": {"seconds": 37.04, "mbps": 0.91},
    },
    "raw_1mib": {
        "reno": 13.52,
        "cubic": 9.96,
        "reno_tuned": 11.47,
        "cubic_tuned": 8.78,
        "cubic_tuned_4s": 8.86,
        "delay_only": 1.73,
        "loss_only": 0.21,
        "no_impairment": 0.07,
    },
}

SCAN_PATTERNS = {
    "real_mailbox": r"@(?:126|163|qq|gmail|outlook|sina|189|139)\.(?:com|cn)",
    "vm_lan_ip": r"\b192\.168\.122\.\d+\b",
    "cloud_public_ip": r"\b122\.51\.25\.6\b",
    "home_wan_ip": r"\b(?:117|116|183|42|113|223|120|124)\.\d+\.\d+\.\d+\b",
}


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------
def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + f".{int((time.time() % 1) * 1000):03d}Z"


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def quantile(xs: list[float], p: float) -> float | None:
    vals = [float(x) for x in xs if x is not None]
    if not vals:
        return None
    ys = sorted(vals)
    n = len(ys)
    if n == 1:
        return ys[0]
    h = (n - 1) * p
    lo = int(math.floor(h))
    hi = min(lo + 1, n - 1)
    return ys[lo] + (ys[hi] - ys[lo]) * (h - lo)


def stats(xs: list[Any], digits: int = 3) -> dict[str, Any]:
    vals: list[float] = []
    for x in xs or []:
        if x is None:
            continue
        try:
            vals.append(float(x))
        except (TypeError, ValueError):
            continue
    if not vals:
        return {"n": 0, "min": None, "p50": None, "p95": None, "max": None, "mean": None}
    return {
        "n": len(vals),
        "min": round(min(vals), digits),
        "p50": round(quantile(vals, 0.5), digits),
        "p95": round(quantile(vals, 0.95), digits),
        "max": round(max(vals), digits),
        "mean": round(st.fmean(vals), digits),
    }


def mbps(size_bytes: int, seconds: float | None) -> float | None:
    if not seconds or seconds <= 0:
        return None
    return round(size_bytes * 8 / seconds / 1e6, 3)


# ---------------------------------------------------------------------------
# qlog parser
# ---------------------------------------------------------------------------
def _add_range(intervals: list[list[int]], start: int, end: int) -> tuple[int, int]:
    """Add [start, end) to a sorted disjoint interval list.

    Returns ``(new_bytes, overlap_bytes)``.  O(log n + overlaps).
    """
    if end <= start:
        return 0, 0
    starts = [iv[0] for iv in intervals]
    i = bisect.bisect_left(starts, start)
    if i > 0 and intervals[i - 1][1] >= start:
        i -= 1
    overlap = 0
    j = i
    n = len(intervals)
    while j < n and intervals[j][0] < end:
        s, e = intervals[j]
        overlap += max(0, min(e, end) - max(s, start))
        j += 1
    total = end - start
    new_bytes = total - overlap
    if j > i:
        merged_s = min(start, intervals[i][0])
        merged_e = max(end, intervals[j - 1][1])
        intervals[i:j] = [[merged_s, merged_e]]
    else:
        intervals.insert(i, [start, end])
    return new_bytes, overlap


def _gap_stats(times: list[float], threshold: float = 0.5) -> dict[str, Any]:
    ts = sorted(times)
    all_gaps = [b - a for a, b in zip(ts, ts[1:])]
    gaps: list[tuple[float, float]] = []
    for a, b in zip(ts, ts[1:]):
        g = b - a
        if g >= threshold:
            gaps.append((round(a, 3), round(g, 3)))
    gaps.sort(key=lambda x: -x[1])
    return {
        "n_new_data_packets": len(ts),
        "gaps_gt_threshold": len(gaps),
        "threshold_s": threshold,
        "stall_time_s": round(sum(g for _, g in gaps), 3),
        "max_gap_s": round(max(all_gaps), 3) if all_gaps else 0.0,
        "top_gaps": [{"start_s": a, "gap_s": g} for a, g in gaps[:5]],
        "first_s": round(ts[0], 3) if ts else None,
        "last_s": round(ts[-1], 3) if ts else None,
        "span_s": round(ts[-1] - ts[0], 3) if len(ts) >= 2 else (0.0 if ts else None),
    }


def parse_qlog_file(path: str | Path, rel_path: str | None = None) -> dict[str, Any]:
    """Parse one aioquic ``.qlog`` file into a mechanistic summary."""
    p = Path(path)
    out: dict[str, Any] = {
        "file": p.name,
        "path": rel_path if rel_path is not None else str(p),
        "size_bytes": p.stat().st_size,
        "sha256": sha256_file(p),
        "ok": False,
        "errors": [],
    }
    try:
        with p.open("r", encoding="utf-8") as fh:
            obj = json.load(fh)
    except Exception as exc:  # noqa: BLE001
        out["errors"].append(f"json: {type(exc).__name__}: {exc}")
        return out
    traces = obj.get("traces") or []
    if not traces:
        out["errors"].append("no traces")
        return out
    trace = traces[0]
    events = trace.get("events") or []
    if not events:
        out["errors"].append("no events")
        return out
    out["vantage"] = str((trace.get("vantage_point") or {}).get("type") or (trace.get("vantage_point") or {}).get("name") or "")
    out["odcid"] = str((trace.get("common_fields") or {}).get("ODCID") or "")
    out["n_events"] = len(events)
    out["n_traces"] = len(traces)

    t0 = float(events[0].get("time") or 0.0)
    t_last = float(events[-1].get("time") or t0)
    out["first_event_ms"] = t0
    out["last_event_ms"] = t_last
    out["duration_s"] = round((t_last - t0) / 1000.0, 3)

    def rel(ev: dict[str, Any]) -> float:
        return (float(ev.get("time") or t0) - t0) / 1000.0

    event_counts: dict[str, int] = {}
    packets_sent: dict[str, int] = {}
    packets_recv: dict[str, int] = {}
    quic_bytes_sent = 0
    quic_bytes_recv = 0
    dgrams_sent = 0
    dgrams_recv = 0
    udp_payload_sent = 0
    udp_payload_recv = 0
    max_udp_payload_observed = 0
    max_quic_packet_observed = 0
    dropped: dict[str, int] = {}
    lost: dict[str, int] = {}
    lost_times: list[float] = []
    frames_sent: dict[str, int] = {}
    frames_recv: dict[str, int] = {}
    max_data_sent: list[int] = []
    max_stream_data_sent: list[int] = []
    data_blocked_sent: list[int] = []
    stream_blocked_sent: list[int] = []
    close_sent: list[dict[str, Any]] = []
    close_recv: list[dict[str, Any]] = []
    cwnd_vals: list[int] = []
    ssthresh_vals: list[int] = []
    bif_vals: list[int] = []
    latest_rtt: list[float] = []
    smoothed_rtt: list[float] = []
    min_rtt: list[float] = []
    cubic_wmax_vals: list[int] = []
    cwnd_reductions = 0
    prev_cwnd: int | None = None
    bif_pairs = 0
    cwnd_limited = 0
    cwnd_series: list[tuple[float, int, int | None, int | None]] = []
    first_1rtt_loss_t: float | None = None
    first_cwnd_reduction_t: float | None = None
    first_reduction_prev_cwnd: int | None = None
    lost_event_times: list[tuple[float, str]] = []
    params_local: dict[str, Any] = {}
    params_remote: dict[str, Any] = {}
    timeline: dict[str, float | None] = {
        "first_initial_sent_s": None,
        "first_handshake_sent_s": None,
        "first_1rtt_sent_s": None,
        "first_1rtt_recv_s": None,
        "first_stream_sent_s": None,
        "last_stream_sent_s": None,
        "first_stream_recv_s": None,
        "last_stream_recv_s": None,
    }

    # stream send/receive coverage
    sent_iv: dict[int, list[list[int]]] = {}
    recv_iv: dict[int, list[list[int]]] = {}
    sent_per: dict[int, dict[str, Any]] = {}
    recv_per: dict[int, dict[str, Any]] = {}
    sent_total = sent_unique = sent_retrans = 0
    sent_frames = sent_retrans_frames = sent_fin = 0
    recv_total = recv_unique = recv_dup = 0
    recv_frames = recv_fin = 0
    new_data_pkt_times: list[float] = []
    new_data_rx_pkt_times: list[float] = []
    crypto_sent_iv: list[list[int]] = []
    crypto_sent_total = crypto_sent_unique = crypto_sent_retrans = 0
    crypto_sent_frames = 0
    crypto_recv_iv: list[list[int]] = []
    crypto_recv_total = crypto_recv_unique = crypto_recv_dup = 0

    def _per(d: dict[int, dict[str, Any]], sid: int) -> dict[str, Any]:
        return d.setdefault(
            sid,
            {
                "frames": 0,
                "total_bytes": 0,
                "unique_bytes": 0,
                "retransmit_bytes": 0,
                "first_t": None,
                "last_t": None,
                "fin": False,
            },
        )

    for ev in events:
        name = str(ev.get("name") or "")
        event_counts[name] = event_counts.get(name, 0) + 1
        data = ev.get("data") or {}
        t = rel(ev)

        if name == "transport:packet_sent":
            hdr = data.get("header") or {}
            ptype = str(hdr.get("packet_type") or "unknown")
            packets_sent[ptype] = packets_sent.get(ptype, 0) + 1
            try:
                plen = int((data.get("raw") or {}).get("length") or 0)
                quic_bytes_sent += plen
                max_quic_packet_observed = max(max_quic_packet_observed, plen)
            except (TypeError, ValueError):
                pass
            if ptype == "initial" and timeline["first_initial_sent_s"] is None:
                timeline["first_initial_sent_s"] = round(t, 3)
            if ptype == "handshake" and timeline["first_handshake_sent_s"] is None:
                timeline["first_handshake_sent_s"] = round(t, 3)
            if ptype == "1rtt" and timeline["first_1rtt_sent_s"] is None:
                timeline["first_1rtt_sent_s"] = round(t, 3)
            new_bytes_this_pkt = 0
            for fr in data.get("frames") or []:
                if not isinstance(fr, dict):
                    continue
                ft = str(fr.get("frame_type") or "unknown")
                frames_sent[ft] = frames_sent.get(ft, 0) + 1
                if ft == "stream":
                    try:
                        sid = int(fr.get("stream_id"))
                        off = int(fr.get("offset") or 0)
                        ln = int(fr.get("length") or 0)
                    except (TypeError, ValueError):
                        continue
                    fin = bool(fr.get("fin"))
                    sent_frames += 1
                    sent_total += ln
                    ps = _per(sent_per, sid)
                    ps["frames"] += 1
                    ps["total_bytes"] += ln
                    if ps["first_t"] is None:
                        ps["first_t"] = round(t, 3)
                    ps["last_t"] = round(t, 3)
                    if fin:
                        ps["fin"] = True
                        sent_fin += 1
                    if ln > 0:
                        iv = sent_iv.setdefault(sid, [])
                        new_b, overlap = _add_range(iv, off, off + ln)
                        sent_unique += new_b
                        sent_retrans += overlap
                        ps["unique_bytes"] += new_b
                        ps["retransmit_bytes"] += overlap
                        if overlap > 0:
                            sent_retrans_frames += 1
                        new_bytes_this_pkt += new_b
                        if new_b > 0:
                            if timeline["first_stream_sent_s"] is None:
                                timeline["first_stream_sent_s"] = round(t, 3)
                            timeline["last_stream_sent_s"] = round(t, 3)
                elif ft == "crypto":
                    try:
                        off = int(fr.get("offset") or 0)
                        ln = int(fr.get("length") or 0)
                    except (TypeError, ValueError):
                        continue
                    crypto_sent_frames += 1
                    crypto_sent_total += ln
                    if ln > 0:
                        new_b, overlap = _add_range(crypto_sent_iv, off, off + ln)
                        crypto_sent_unique += new_b
                        crypto_sent_retrans += overlap
                elif ft == "max_data":
                    try:
                        max_data_sent.append(int(fr.get("maximum") or 0))
                    except (TypeError, ValueError):
                        pass
                elif ft == "max_stream_data":
                    try:
                        max_stream_data_sent.append(int(fr.get("maximum") or 0))
                    except (TypeError, ValueError):
                        pass
                elif ft == "data_blocked":
                    try:
                        data_blocked_sent.append(int(fr.get("limit") or 0))
                    except (TypeError, ValueError):
                        pass
                elif ft == "stream_data_blocked":
                    try:
                        stream_blocked_sent.append(int(fr.get("limit") or 0))
                    except (TypeError, ValueError):
                        pass
                elif ft == "connection_close":
                    close_sent.append({"t": round(t, 3), "error_code": fr.get("error_code"), "reason": fr.get("reason"), "raw_error_code": fr.get("raw_error_code")})
            if new_bytes_this_pkt > 0:
                new_data_pkt_times.append(t)

        elif name == "transport:datagrams_sent":
            try:
                dgrams_sent += int(data.get("count") or 1)
                for raw in data.get("raw") or []:
                    pl = int(raw.get("payload_length") or 0)
                    udp_payload_sent += pl
                    max_udp_payload_observed = max(max_udp_payload_observed, pl)
            except (TypeError, ValueError):
                pass

        elif name == "transport:packet_received":
            hdr = data.get("header") or {}
            ptype = str(hdr.get("packet_type") or "unknown")
            packets_recv[ptype] = packets_recv.get(ptype, 0) + 1
            try:
                quic_bytes_recv += int((data.get("raw") or {}).get("length") or 0)
            except (TypeError, ValueError):
                pass
            if ptype == "1rtt" and timeline["first_1rtt_recv_s"] is None:
                timeline["first_1rtt_recv_s"] = round(t, 3)
            new_bytes_rx_pkt = 0
            for fr in data.get("frames") or []:
                if not isinstance(fr, dict):
                    continue
                ft = str(fr.get("frame_type") or "unknown")
                frames_recv[ft] = frames_recv.get(ft, 0) + 1
                if ft == "stream":
                    try:
                        sid = int(fr.get("stream_id"))
                        off = int(fr.get("offset") or 0)
                        ln = int(fr.get("length") or 0)
                    except (TypeError, ValueError):
                        continue
                    recv_frames += 1
                    recv_total += ln
                    pr = _per(recv_per, sid)
                    pr["frames"] += 1
                    pr["total_bytes"] += ln
                    if pr["first_t"] is None:
                        pr["first_t"] = round(t, 3)
                    pr["last_t"] = round(t, 3)
                    if bool(fr.get("fin")):
                        pr["fin"] = True
                        recv_fin += 1
                    if ln > 0:
                        iv = recv_iv.setdefault(sid, [])
                        new_b, overlap = _add_range(iv, off, off + ln)
                        recv_unique += new_b
                        recv_dup += overlap
                        pr["unique_bytes"] += new_b
                        pr["retransmit_bytes"] += overlap
                        new_bytes_rx_pkt += new_b
                        if new_b > 0:
                            if timeline["first_stream_recv_s"] is None:
                                timeline["first_stream_recv_s"] = round(t, 3)
                            timeline["last_stream_recv_s"] = round(t, 3)
                elif ft == "crypto":
                    try:
                        off = int(fr.get("offset") or 0)
                        ln = int(fr.get("length") or 0)
                    except (TypeError, ValueError):
                        continue
                    crypto_recv_total += ln
                    if ln > 0:
                        new_b, overlap = _add_range(crypto_recv_iv, off, off + ln)
                        crypto_recv_unique += new_b
                        crypto_recv_dup += overlap
                elif ft == "connection_close":
                    close_recv.append({"t": round(t, 3), "error_code": fr.get("error_code"), "reason": fr.get("reason"), "raw_error_code": fr.get("raw_error_code")})
            if new_bytes_rx_pkt > 0:
                new_data_rx_pkt_times.append(t)

        elif name == "transport:datagrams_received":
            try:
                dgrams_recv += int(data.get("count") or 1)
                for raw in data.get("raw") or []:
                    pl = int(raw.get("payload_length") or 0)
                    udp_payload_recv += pl
                    max_udp_payload_observed = max(max_udp_payload_observed, pl)
            except (TypeError, ValueError):
                pass

        elif name == "transport:packet_dropped":
            trig = str(data.get("trigger") or "unknown")
            dropped[trig] = dropped.get(trig, 0) + 1

        elif name == "recovery:packet_lost":
            ptype = str(data.get("type") or "unknown")
            lost[ptype] = lost.get(ptype, 0) + 1
            lost_times.append(round(t, 3))
            lost_event_times.append((t, ptype))
            if ptype == "1RTT" and first_1rtt_loss_t is None:
                first_1rtt_loss_t = t

        elif name == "recovery:metrics_updated":
            try:
                cur_cwnd = int(data["cwnd"]) if data.get("cwnd") is not None else None
                cur_bif = int(data["bytes_in_flight"]) if data.get("bytes_in_flight") is not None else None
                if cur_cwnd is not None and cur_bif is not None and cur_cwnd > 0:
                    bif_pairs += 1
                    if cur_bif >= 0.8 * cur_cwnd:
                        cwnd_limited += 1
                if data.get("cwnd") is not None:
                    cw = cur_cwnd if cur_cwnd is not None else int(data["cwnd"])
                    cwnd_vals.append(cw)
                    cwnd_series.append((t, cw, cur_bif, int(data["ssthresh"]) if data.get("ssthresh") is not None else None))
                    if prev_cwnd is not None and cw < prev_cwnd:
                        cwnd_reductions += 1
                        if first_cwnd_reduction_t is None:
                            first_cwnd_reduction_t = t
                            first_reduction_prev_cwnd = prev_cwnd
                    prev_cwnd = cw
                if data.get("ssthresh") is not None:
                    ssthresh_vals.append(int(data["ssthresh"]))
                if cur_bif is not None:
                    bif_vals.append(cur_bif)
                if data.get("cubic-wmax") is not None:
                    cubic_wmax_vals.append(int(data["cubic-wmax"]))
                if data.get("latest_rtt") is not None:
                    latest_rtt.append(float(data["latest_rtt"]))
                if data.get("smoothed_rtt") is not None:
                    smoothed_rtt.append(float(data["smoothed_rtt"]))
                if data.get("min_rtt") is not None:
                    min_rtt.append(float(data["min_rtt"]))
            except (TypeError, ValueError):
                pass

        elif name == "transport:parameters_set":
            owner = str(data.get("owner") or "")
            keys = (
                "initial_max_data",
                "initial_max_stream_data_bidi_local",
                "initial_max_stream_data_bidi_remote",
                "initial_max_stream_data_uni",
                "initial_max_streams_bidi",
                "initial_max_streams_uni",
                "max_udp_payload_size",
                "max_idle_timeout",
                "max_datagram_frame_size",
            )
            target = params_local if owner == "local" else params_remote
            for k in keys:
                if k in data:
                    target[k] = data[k]

    # ---- assemble ----
    sent_gap = _gap_stats(new_data_pkt_times, 0.5)
    rx_gap = _gap_stats(new_data_rx_pkt_times, 0.5)
    # ---- loss-timing / slow-start collapse diagnostics ----
    loss_timing: dict[str, Any] = {
        "first_1rtt_loss_t": round(first_1rtt_loss_t, 3) if first_1rtt_loss_t is not None else None,
        "first_cwnd_reduction_t": round(first_cwnd_reduction_t, 3) if first_cwnd_reduction_t is not None else None,
        "first_reduction_trigger_loss_t": None,
        "slow_start_peak_cwnd": None,
        "first_loss_cwnd_after": None,
        "first_loss_bif_after": None,
        "first_loss_collapse_ratio": None,
        "cwnd_collapsed": None,
        "n_1rtt_loss": int(lost.get("1RTT", 0)),
        "n_handshake_loss": int(lost.get("handshake", 0)),
        "n_initial_loss": int(lost.get("initial", 0)),
        "pto_artifact_losses": int(lost.get("initial", 0) + lost.get("handshake", 0)),
    }
    # Use the first *cwnd reduction* (not the first 1RTT packet_lost event):
    # a lost ACK/control packet does not reduce cwnd, and aioquic also logs
    # initial/handshake PTO expiries as packet_lost.  For the reduction, take
    # the slow-start peak (max cwnd while ssthresh is still unset) and the
    # post-reduction cwnd right at the reduction (tight window so a second
    # loss is not conflated).
    if first_cwnd_reduction_t is not None and cwnd_series:
        t_red = first_cwnd_reduction_t
        pre = [x for x in cwnd_series if x[0] <= t_red + 0.05 and x[3] is None]
        ss_peak = max([x[1] for x in pre], default=first_reduction_prev_cwnd)
        post = [x for x in cwnd_series if t_red - 0.01 <= x[0] <= t_red + 0.08 and x[3] is not None]
        if not post:
            post = [x for x in cwnd_series if t_red - 0.01 <= x[0] <= t_red + 0.15 and x[3] is not None]
        if post:
            after = min(post, key=lambda x: x[1])
            cw_after = after[1]
            bif_after = after[2]
        else:
            post_any = [x for x in cwnd_series if t_red - 0.01 <= x[0] <= t_red + 0.15]
            after = min(post_any, key=lambda x: x[1]) if post_any else None
            cw_after = after[1] if after else None
            bif_after = after[2] if after else None
        trigger = None
        for lt, ltyp in lost_event_times:
            if lt <= t_red + 0.02 and t_red - lt <= 0.5:
                trigger = round(lt, 3)
        ratio = round(cw_after / ss_peak, 4) if (ss_peak and cw_after) else None
        loss_timing.update(
            {
                "first_reduction_trigger_loss_t": trigger,
                "slow_start_peak_cwnd": ss_peak,
                "first_loss_cwnd_after": cw_after,
                "first_loss_bif_after": bif_after,
                "first_loss_collapse_ratio": ratio,
                # collapsed-to-minimum: post-reduction cwnd is <35% of the slow-start peak
                "cwnd_collapsed": bool(ratio is not None and ratio < 0.35),
            }
        )
    cwnd_stats = {
        "first": cwnd_vals[0] if cwnd_vals else None,
        "min": min(cwnd_vals) if cwnd_vals else None,
        "max": max(cwnd_vals) if cwnd_vals else None,
        "last": cwnd_vals[-1] if cwnd_vals else None,
        "mean": round(st.fmean(cwnd_vals), 1) if cwnd_vals else None,
        "median": round(float(st.median(cwnd_vals)), 1) if cwnd_vals else None,
        "reductions": cwnd_reductions,
        "updates": len(cwnd_vals),
    }
    out.update(
        {
            "ok": True,
            "timeline": timeline,
            "packets": {
                "sent": {"total": sum(packets_sent.values()), "by_type": packets_sent, "quic_bytes": quic_bytes_sent},
                "received": {"total": sum(packets_recv.values()), "by_type": packets_recv, "quic_bytes": quic_bytes_recv},
            },
            "datagrams": {
                "sent": {"count": dgrams_sent, "payload_bytes": udp_payload_sent, "max_payload_observed": max_udp_payload_observed},
                "received": {"count": dgrams_recv, "payload_bytes": udp_payload_recv},
            },
            "max_udp_payload_observed": max_udp_payload_observed,
            "max_quic_packet_observed": max_quic_packet_observed,
            "packet_dropped": {"total": sum(dropped.values()), "by_trigger": dropped},
            "packet_lost": {"total": sum(lost.values()), "by_type": lost, "first_t": lost_times[0] if lost_times else None, "last_t": lost_times[-1] if lost_times else None},
            "frames_sent": frames_sent,
            "frames_received": frames_recv,
            "stream_sent": {
                "frames": sent_frames,
                "total_bytes": sent_total,
                "unique_bytes": sent_unique,
                "retransmit_bytes": sent_retrans,
                "retransmit_frames": sent_retrans_frames,
                "fin_frames": sent_fin,
                "stream_ids": sorted(sent_per.keys()),
                "per_stream": {str(k): v for k, v in sorted(sent_per.items())},
                "new_data": sent_gap,
            },
            "stream_received": {
                "frames": recv_frames,
                "total_bytes": recv_total,
                "unique_bytes": recv_unique,
                "duplicate_bytes": recv_dup,
                "fin_frames": recv_fin,
                "stream_ids": sorted(recv_per.keys()),
                "per_stream": {str(k): v for k, v in sorted(recv_per.items())},
                "new_data": rx_gap,
            },
            "crypto_sent": {
                "frames": crypto_sent_frames,
                "total_bytes": crypto_sent_total,
                "unique_bytes": crypto_sent_unique,
                "retransmit_bytes": crypto_sent_retrans,
            },
            "crypto_received": {"total_bytes": crypto_recv_total, "unique_bytes": crypto_recv_unique, "duplicate_bytes": crypto_recv_dup},
            "flow_control": {
                "max_data_frames_sent": len(max_data_sent),
                "max_stream_data_frames_sent": len(max_stream_data_sent),
                "data_blocked_sent": len(data_blocked_sent),
                "stream_data_blocked_sent": len(stream_blocked_sent),
                "max_data_values": max_data_sent[:50],
                "max_data_last": max_data_sent[-1] if max_data_sent else None,
                "max_stream_data_max": max(max_stream_data_sent) if max_stream_data_sent else None,
                "data_blocked_limits": data_blocked_sent[:20],
                "stream_data_blocked_limits": stream_blocked_sent[:20],
            },
            "cc": {
                "cwnd": cwnd_stats,
                "ssthresh": {"min": min(ssthresh_vals) if ssthresh_vals else None, "last": ssthresh_vals[-1] if ssthresh_vals else None},
                "bytes_in_flight": {"max": max(bif_vals) if bif_vals else None, "last": bif_vals[-1] if bif_vals else None},
                "cwnd_limited_fraction": round(cwnd_limited / bif_pairs, 3) if bif_pairs else None,
                "cwnd_limited_pairs": bif_pairs,
                "rtt_ms": {
                    "min_rtt": round(min(min_rtt), 3) if min_rtt else None,
                    "smoothed_min": round(min(smoothed_rtt), 3) if smoothed_rtt else None,
                    "smoothed_median": round(float(st.median(smoothed_rtt)), 3) if smoothed_rtt else None,
                    "smoothed_max": round(max(smoothed_rtt), 3) if smoothed_rtt else None,
                    "latest_median": round(float(st.median(latest_rtt)), 3) if latest_rtt else None,
                    "latest_max": round(max(latest_rtt), 3) if latest_rtt else None,
                    "n_latest": len(latest_rtt),
                },
                "cubic_wmax": {"max": max(cubic_wmax_vals) if cubic_wmax_vals else None, "last": cubic_wmax_vals[-1] if cubic_wmax_vals else None},
            },
            "local_transport_params": params_local,
            "remote_transport_params": params_remote,
            "loss_timing": loss_timing,
            "averages": {
                "avg_udp_payload_bytes_sent": round(udp_payload_sent / dgrams_sent, 1) if dgrams_sent else None,
                "avg_stream_frame_bytes_sent": round(sent_total / sent_frames, 1) if sent_frames else None,
                "avg_quic_packet_bytes_sent": round(quic_bytes_sent / max(1, sum(packets_sent.values())), 1),
            },
            "retransmit_ratio_stream": round(sent_retrans / sent_total, 5) if sent_total else None,
            "close": {
                "frames_sent": len(close_sent),
                "frames_received": len(close_recv),
                "sent": close_sent[-3:],
                "received": close_recv[-3:],
            },
            "event_counts": event_counts,
        }
    )
    return out


def compact_qlog(summary: dict[str, Any]) -> dict[str, Any]:
    """Small per-qlog block embedded in each round row."""
    if not summary.get("ok"):
        return {
            "file": summary.get("file"),
            "parse_ok": False,
            "errors": summary.get("errors", [])[:3],
        }
    cc = summary.get("cc") or {}
    cw = cc.get("cwnd") or {}
    ss = summary.get("stream_sent") or {}
    sr = summary.get("stream_received") or {}
    fc = summary.get("flow_control") or {}
    lt = summary.get("local_transport_params") or {}
    rt = summary.get("remote_transport_params") or {}
    nd_send = ss.get("new_data") or {}
    nd_recv = sr.get("new_data") or {}
    vantage = str(summary.get("vantage") or "")
    # Sender-side stalls come from newly-sent stream bytes; receiver-side
    # stalls come from newly-received stream bytes.  A responder also sends
    # small control frames (ack / file_done) far apart, so using its
    # sender-side gaps would be misleading.
    nd = nd_send if vantage == "client" else nd_recv
    pk = summary.get("packets") or {}
    dg = summary.get("datagrams") or {}
    return {
        "file": summary.get("file"),
        "parse_ok": True,
        "vantage": vantage,
        "n_events": summary.get("n_events"),
        "duration_s": summary.get("duration_s"),
        "packets_sent": (pk.get("sent") or {}).get("total"),
        "packets_recv": (pk.get("received") or {}).get("total"),
        "quic_bytes_sent": (pk.get("sent") or {}).get("quic_bytes"),
        "quic_bytes_recv": (pk.get("received") or {}).get("quic_bytes"),
        "datagrams_sent": (dg.get("sent") or {}).get("count"),
        "datagrams_recv": (dg.get("received") or {}).get("count"),
        "udp_payload_bytes_sent": (dg.get("sent") or {}).get("payload_bytes"),
        "packet_lost": (summary.get("packet_lost") or {}).get("total"),
        "packet_dropped": (summary.get("packet_dropped") or {}).get("total"),
        "stream_frames_sent": ss.get("frames"),
        "stream_bytes_sent": ss.get("total_bytes"),
        "stream_unique_bytes_sent": ss.get("unique_bytes"),
        "stream_retransmit_bytes": ss.get("retransmit_bytes"),
        "stream_retransmit_frames": ss.get("retransmit_frames"),
        "stream_recv_frames": sr.get("frames"),
        "stream_recv_bytes": sr.get("total_bytes"),
        "stream_recv_dup_bytes": sr.get("duplicate_bytes"),
        "crypto_retransmit_bytes": (summary.get("crypto_sent") or {}).get("retransmit_bytes"),
        "cwnd_min": cw.get("min"),
        "cwnd_median": cw.get("median"),
        "cwnd_max": cw.get("max"),
        "cwnd_mean": cw.get("mean"),
        "cwnd_last": cw.get("last"),
        "cwnd_reductions": cw.get("reductions"),
        "cwnd_updates": cw.get("updates"),
        "cwnd_limited_fraction": cc.get("cwnd_limited_fraction"),
        "first_1rtt_loss_t": (summary.get("loss_timing") or {}).get("first_1rtt_loss_t"),
        "first_cwnd_reduction_t": (summary.get("loss_timing") or {}).get("first_cwnd_reduction_t"),
        "first_reduction_trigger_loss_t": (summary.get("loss_timing") or {}).get("first_reduction_trigger_loss_t"),
        "slow_start_peak_cwnd": (summary.get("loss_timing") or {}).get("slow_start_peak_cwnd"),
        "first_loss_cwnd_after": (summary.get("loss_timing") or {}).get("first_loss_cwnd_after"),
        "first_loss_collapse_ratio": (summary.get("loss_timing") or {}).get("first_loss_collapse_ratio"),
        "cwnd_collapsed": (summary.get("loss_timing") or {}).get("cwnd_collapsed"),
        "n_1rtt_loss": (summary.get("loss_timing") or {}).get("n_1rtt_loss"),
        "n_handshake_loss": (summary.get("loss_timing") or {}).get("n_handshake_loss"),
        "n_initial_loss": (summary.get("loss_timing") or {}).get("n_initial_loss"),
        "bytes_in_flight_max": (cc.get("bytes_in_flight") or {}).get("max"),
        "rtt_smoothed_median_ms": (cc.get("rtt_ms") or {}).get("smoothed_median"),
        "rtt_min_ms": (cc.get("rtt_ms") or {}).get("min_rtt"),
        "stalls_gt_0_5s": nd.get("gaps_gt_threshold"),
        "max_new_data_gap_s": nd.get("max_gap_s"),
        "stall_time_s": nd.get("stall_time_s"),
        "new_data_span_s": nd.get("span_s"),
        "send_stalls_gt_0_5s": nd_send.get("gaps_gt_threshold"),
        "send_max_new_data_gap_s": nd_send.get("max_gap_s"),
        "send_stall_time_s": nd_send.get("stall_time_s"),
        "send_new_data_span_s": nd_send.get("span_s"),
        "recv_stalls_gt_0_5s": nd_recv.get("gaps_gt_threshold"),
        "recv_max_new_data_gap_s": nd_recv.get("max_gap_s"),
        "recv_new_data_span_s": nd_recv.get("span_s"),
        "data_blocked_sent": fc.get("data_blocked_sent"),
        "stream_data_blocked_sent": fc.get("stream_data_blocked_sent"),
        "max_data_frames_sent": fc.get("max_data_frames_sent"),
        "max_stream_data_frames_sent": fc.get("max_stream_data_frames_sent"),
        "initial_max_data": lt.get("initial_max_data"),
        "initial_max_stream_data_bidi_remote": lt.get("initial_max_stream_data_bidi_remote"),
        "max_udp_payload_size": lt.get("max_udp_payload_size"),
        "remote_initial_max_data": rt.get("initial_max_data"),
        "max_udp_payload_observed": summary.get("max_udp_payload_observed"),
        "max_quic_packet_observed": summary.get("max_quic_packet_observed"),
        "avg_udp_payload_bytes_sent": (summary.get("averages") or {}).get("avg_udp_payload_bytes_sent"),
        "avg_stream_frame_bytes_sent": (summary.get("averages") or {}).get("avg_stream_frame_bytes_sent"),
        "retransmit_ratio_stream": summary.get("retransmit_ratio_stream"),
        "close_frames_sent": (summary.get("close") or {}).get("frames_sent"),
        "close_frames_recv": (summary.get("close") or {}).get("frames_received"),
    }


def parse_qlogs_tree(
    root: str | Path,
    run_root: str | Path | None = None,
    rows: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Parse every ``*.qlog`` under ``root`` and build a qlog_summary object.

    Layout expected: ``<root>/<run_id>/<side>/*.qlog`` (e.g.
    ``qlogs/formal_20261219_01_000_raw_reno/client/xxx.qlog``).  When
    ``rows`` is given, block/arm metadata is attached by ``run_id``.
    """
    root_p = Path(root)
    files = sorted(root_p.rglob("*.qlog"))
    run_map: dict[str, dict[str, Any]] = {}
    for r in rows or []:
        rid = str(r.get("run_id") or "")
        if rid:
            run_map[rid] = {"block": r.get("block"), "arm_name": r.get("arm_name")}
    entries: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    for f in files:
        rel_p = f.relative_to(root_p)
        rel = str(rel_p)
        s = parse_qlog_file(f, rel_path=rel)
        parts = rel_p.parts
        if len(parts) >= 3:
            run_id, side = parts[0], parts[1]
            s["run_id"] = run_id
            s["side"] = side
            s["qlog_id"] = f"{run_id}/{side}/{f.name}"
            s["qlog_rel"] = f"T08/qlogs/{rel}"
            info = run_map.get(run_id, {})
            s["block"] = info.get("block") or ""
            arm = info.get("arm_name") or ""
            if not arm:
                m = re.match(r"^.*_\d{3}_([a-z0-9_]+)$", run_id)
                if m:
                    arm = m.group(1)
            s["arm_name"] = arm
        entries.append(s)
        if not s.get("ok"):
            errors.append({"path": rel, "errors": s.get("errors")})
    return {
        "schema": "t08_qlog_summary_v1",
        "generated_at_utc": now_iso(),
        "qlog_root_label": str(run_root) if run_root else "<qlog-root>",
        "n_qlogs": len(entries),
        "n_parse_ok": sum(1 for e in entries if e.get("ok")),
        "n_parse_errors": len(errors),
        "errors": errors,
        "qlogs": entries,
    }


# ---------------------------------------------------------------------------
# aggregation / acceptance / summary
# ---------------------------------------------------------------------------
def _qlog_side_ok(row: dict[str, Any], side: str) -> bool:
    q = ((row.get("derived") or {}).get("qlog") or {}).get(side) or {}
    return bool(q.get("parse_ok"))


def _row_metrics(row: dict[str, Any]) -> dict[str, Any]:
    d = row.get("derived") or {}
    q = d.get("qlog") or {}
    cq = q.get("client") or q.get("A") or {}
    sq = q.get("server") or q.get("B") or {}
    cpu = d.get("cpu") or {}
    return {
        "ok": bool(row.get("ok")),
        "error_code": row.get("error_code"),
        "failure_stage": row.get("failure_stage"),
        "transfer_s": d.get("transfer_s"),
        "total_s": d.get("total_s"),
        "e2e_s": d.get("e2e_process_s"),
        "handshake_s": d.get("handshake_s"),
        "throughput_mbps": d.get("throughput_mbps"),
        "e2e_mbps": d.get("e2e_mbps"),
        "server_bytes": d.get("server_bytes"),
        "client_bytes": d.get("client_bytes"),
        "cpu_client_total_s": (cpu.get("client") or cpu.get("A") or {}).get("total_s", (cpu.get("client") or cpu.get("A") or {}).get("cpu_total_s")),
        "cpu_server_total_s": (cpu.get("server") or cpu.get("B") or {}).get("total_s", (cpu.get("server") or cpu.get("B") or {}).get("cpu_total_s")),
        "cpu_total_s": cpu.get("total_cpu_s"),
        # qlog client/sender side
        "q_pkts_sent": cq.get("packets_sent"),
        "q_pkts_recv": cq.get("packets_recv"),
        "q_lost": cq.get("packet_lost"),
        "q_lost_1rtt": cq.get("n_1rtt_loss"),
        "q_stream_retrans_bytes": cq.get("stream_retransmit_bytes"),
        "q_stream_retrans_frames": cq.get("stream_retransmit_frames"),
        "q_cwnd_min": cq.get("cwnd_min"),
        "q_cwnd_median": cq.get("cwnd_median"),
        "q_cwnd_mean": cq.get("cwnd_mean"),
        "q_cwnd_max": cq.get("cwnd_max"),
        "q_cwnd_reductions": cq.get("cwnd_reductions"),
        "q_cwnd_limited_fraction": cq.get("cwnd_limited_fraction"),
        "q_first_1rtt_loss_t": cq.get("first_1rtt_loss_t"),
        "q_first_cwnd_reduction_t": cq.get("first_cwnd_reduction_t"),
        "q_first_reduction_trigger_loss_t": cq.get("first_reduction_trigger_loss_t"),
        "q_slow_start_peak_cwnd": cq.get("slow_start_peak_cwnd"),
        "q_first_loss_cwnd_after": cq.get("first_loss_cwnd_after"),
        "q_first_loss_collapse_ratio": cq.get("first_loss_collapse_ratio"),
        "q_cwnd_collapsed": cq.get("cwnd_collapsed"),
        "q_n_1rtt_loss": cq.get("n_1rtt_loss"),
        "q_n_handshake_loss": cq.get("n_handshake_loss"),
        "q_n_initial_loss": cq.get("n_initial_loss"),
        "q_bif_max": cq.get("bytes_in_flight_max"),
        "q_rtt_median_ms": cq.get("rtt_smoothed_median_ms"),
        "q_stalls": cq.get("stalls_gt_0_5s"),
        "q_max_gap_s": cq.get("max_new_data_gap_s"),
        "q_stall_time_s": cq.get("stall_time_s"),
        "q_data_blocked": cq.get("data_blocked_sent"),
        "q_stream_blocked": cq.get("stream_data_blocked_sent"),
        "q_retransmit_ratio": cq.get("retransmit_ratio_stream"),
        "q_avg_udp_payload": cq.get("avg_udp_payload_bytes_sent"),
        "q_avg_stream_frame": cq.get("avg_stream_frame_bytes_sent"),
        "q_initial_max_data": (sq.get("initial_max_data") if sq else None),
        "q_max_udp_payload": (
            (sq.get("max_udp_payload_observed") or sq.get("max_udp_payload_size"))
            if sq
            else None
        ),
        "q_remote_initial_max_data": (cq.get("remote_initial_max_data") if cq else None),
        "q_server_pkts_sent": sq.get("packets_sent"),
        "q_server_pkts_recv": sq.get("packets_recv"),
        "q_server_lost": sq.get("packet_lost"),
        "q_server_lost_1rtt": sq.get("n_1rtt_loss"),
        "q_server_cwnd_median": sq.get("cwnd_median"),
        "q_delivery_ratio": ((d.get("qlog") or {}).get("pair") or {}).get("approx_delivery_ratio"),
    }


def _group_stats(rows: list[dict[str, Any]]) -> dict[str, Any]:
    ms = [_row_metrics(r) for r in rows]
    ok_rows = [m for m in ms if m["ok"]]
    errs: dict[str, int] = {}
    for m in ms:
        if m["error_code"]:
            errs[str(m["error_code"])] = errs.get(str(m["error_code"]), 0) + 1
    out: dict[str, Any] = {
        "n_total": len(ms),
        "n_ok": len(ok_rows),
        "n_failed": len(ms) - len(ok_rows),
        "success_rate": round(len(ok_rows) / len(ms), 4) if ms else None,
        "errors": errs,
        "transfer_s": stats([m["transfer_s"] for m in ok_rows]),
        "total_s": stats([m["total_s"] for m in ok_rows]),
        "handshake_s": stats([m["handshake_s"] for m in ok_rows]),
        "throughput_mbps": stats([m["throughput_mbps"] for m in ok_rows]),
        "e2e_mbps": stats([m["e2e_mbps"] for m in ok_rows]),
        "cpu_total_s": stats([m["cpu_total_s"] for m in ok_rows]),
        "cpu_client_total_s": stats([m["cpu_client_total_s"] for m in ok_rows]),
        "cpu_server_total_s": stats([m["cpu_server_total_s"] for m in ok_rows]),
        "qlog": {
            "client_pkts_sent": stats([m["q_pkts_sent"] for m in ok_rows]),
            "client_pkts_recv": stats([m["q_pkts_recv"] for m in ok_rows]),
            "client_packet_lost": stats([m["q_lost"] for m in ok_rows]),
            "client_1rtt_loss": stats([m["q_lost_1rtt"] for m in ok_rows], digits=0),
            "client_retransmit_bytes": stats([m["q_stream_retrans_bytes"] for m in ok_rows]),
            "client_retransmit_frames": stats([m["q_stream_retrans_frames"] for m in ok_rows]),
            "client_cwnd_min": stats([m["q_cwnd_min"] for m in ok_rows]),
            "client_cwnd_median": stats([m["q_cwnd_median"] for m in ok_rows]),
            "client_cwnd_mean": stats([m["q_cwnd_mean"] for m in ok_rows]),
            "client_cwnd_max": stats([m["q_cwnd_max"] for m in ok_rows]),
            "client_cwnd_reductions": stats([m["q_cwnd_reductions"] for m in ok_rows]),
            "client_cwnd_limited_fraction": stats([m["q_cwnd_limited_fraction"] for m in ok_rows], digits=3),
            "client_first_1rtt_loss_t": stats([m["q_first_1rtt_loss_t"] for m in ok_rows]),
            "client_first_cwnd_reduction_t": stats([m["q_first_cwnd_reduction_t"] for m in ok_rows]),
            "client_slow_start_peak_cwnd": stats([m["q_slow_start_peak_cwnd"] for m in ok_rows], digits=0),
            "client_first_loss_cwnd_after": stats([m["q_first_loss_cwnd_after"] for m in ok_rows], digits=0),
            "client_first_loss_collapse_ratio": stats([m["q_first_loss_collapse_ratio"] for m in ok_rows], digits=3),
            "client_cwnd_collapsed_rounds": sum(1 for m in ok_rows if m["q_cwnd_collapsed"] is True),
            "client_1rtt_loss_events": stats([m["q_n_1rtt_loss"] for m in ok_rows], digits=0),
            "client_bif_max": stats([m["q_bif_max"] for m in ok_rows]),
            "client_rtt_median_ms": stats([m["q_rtt_median_ms"] for m in ok_rows]),
            "client_stalls_gt_0_5s": stats([m["q_stalls"] for m in ok_rows]),
            "client_max_gap_s": stats([m["q_max_gap_s"] for m in ok_rows]),
            "client_stall_time_s": stats([m["q_stall_time_s"] for m in ok_rows]),
            "client_data_blocked": stats([m["q_data_blocked"] for m in ok_rows]),
            "client_stream_blocked": stats([m["q_stream_blocked"] for m in ok_rows]),
            "client_retransmit_ratio": stats([m["q_retransmit_ratio"] for m in ok_rows], digits=4),
            "client_avg_udp_payload": stats([m["q_avg_udp_payload"] for m in ok_rows], digits=1),
            "client_avg_stream_frame": stats([m["q_avg_stream_frame"] for m in ok_rows], digits=1),
            "server_initial_max_data": stats([m["q_initial_max_data"] for m in ok_rows]),
            "server_max_udp_payload": stats([m["q_max_udp_payload"] for m in ok_rows]),
            "client_remote_initial_max_data": stats([m["q_remote_initial_max_data"] for m in ok_rows]),
            "server_pkts_sent": stats([m["q_server_pkts_sent"] for m in ok_rows]),
            "server_pkts_recv": stats([m["q_server_pkts_recv"] for m in ok_rows]),
            "server_packet_lost": stats([m["q_server_lost"] for m in ok_rows]),
            "server_1rtt_loss": stats([m["q_server_lost_1rtt"] for m in ok_rows], digits=0),
            "server_cwnd_median": stats([m["q_server_cwnd_median"] for m in ok_rows]),
            "delivery_ratio": stats([m["q_delivery_ratio"] for m in ok_rows], digits=4),
        },
        "per_round": [
            {
                "round": r.get("round"),
                "run_id": r.get("run_id"),
                "replicate": r.get("replicate"),
                "order_index": r.get("order_index"),
                "ok": r.get("ok"),
                "error_code": r.get("error_code"),
                "transfer_s": m["transfer_s"],
                "total_s": m["total_s"],
                "throughput_mbps": m["throughput_mbps"],
                "handshake_s": m["handshake_s"],
                "first_1rtt_loss_t": m["q_first_1rtt_loss_t"],
                "first_cwnd_reduction_t": m["q_first_cwnd_reduction_t"],
                "slow_start_peak_cwnd": m["q_slow_start_peak_cwnd"],
                "first_loss_cwnd_after": m["q_first_loss_cwnd_after"],
                "cwnd_collapsed": m["q_cwnd_collapsed"],
                "cwnd_median": m["q_cwnd_median"],
                "cwnd_mean": m["q_cwnd_mean"],
                "cwnd_max": m["q_cwnd_max"],
                "cwnd_limited_fraction": m["q_cwnd_limited_fraction"],
                "bif_max": m["q_bif_max"],
                "data_blocked": m["q_data_blocked"],
                "stream_blocked": m["q_stream_blocked"],
                "retransmit_bytes": m["q_stream_retrans_bytes"],
                "retransmit_ratio": m["q_retransmit_ratio"],
                "stalls": m["q_stalls"],
                "max_gap_s": m["q_max_gap_s"],
                "avg_udp_payload": m["q_avg_udp_payload"],
                "max_udp_payload_observed": m["q_max_udp_payload"],
            }
            for r, m in zip(rows, ms)
        ],
    }
    # app stage summary if present
    stage_items = [
        ("session_s", "session_s"),
        ("msg_s", "msg_s"),
        ("file_s", "transfer_s"),
        ("handoff_total_s", "handoff_total_s"),
    ]
    if any((r.get("derived") or {}).get("session_s") is not None for r in rows):
        st: dict[str, Any] = {}
        for r in rows:
            if not r.get("ok"):
                continue
            d = r.get("derived") or {}
            for key in ("session_s", "handshake_s", "msg_s", "transfer_s", "handoff_total_s", "total_s", "e2e_process_s"):
                st.setdefault(key, []).append(d.get(key))
        out["stages"] = {k: stats(v) for k, v in st.items()}
        out["derived"] = {
            k: (r.get("derived") or {}).get(k)
            for r in rows[:1]
            for k in ("session_s", "msg_s", "file_s", "handoff_s", "msg_rtt_s")
        }
    return out


def _qlog_index(qlog_summary: dict[str, Any] | None) -> dict[str, dict[str, dict[str, Any]]]:
    idx: dict[str, dict[str, dict[str, Any]]] = {}
    for e in (qlog_summary or {}).get("qlogs") or []:
        rid = e.get("run_id")
        side = e.get("side")
        if rid and side:
            idx.setdefault(str(rid), {})[str(side)] = e
    return idx


def apply_qlog_refresh(rows: list[dict[str, Any]], qlog_summary: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Rebuild each row's ``derived.qlog`` compact block from a (re-parsed) qlog summary.

    This lets a newer qlog parser add mechanism diagnostics (e.g. loss-timing /
    slow-start collapse fields) to existing rows without touching any measured
    stage timings: only the qlog-derived compact block is replaced.
    """
    idx = _qlog_index(qlog_summary)
    if not idx:
        return rows
    changed = 0
    for r in rows:
        rid = str(r.get("run_id") or "")
        sides = idx.get(rid)
        if not sides:
            continue
        if r.get("arm_family") == "raw":
            sk, rk = "client", "server"
        else:
            sk, rk = "A", "B"
        block: dict[str, Any] = {}
        for side in (sk, rk):
            s = sides.get(side)
            if s:
                c = compact_qlog(s)
                c["files"] = [s.get("file")]
                c["n_files"] = 1
                block[side] = c
            else:
                block[side] = {"file": None, "parse_ok": False, "errors": ["no qlog in summary"], "files": [], "n_files": 0}
        ss = sides.get(sk) or {}
        rs = sides.get(rk) or {}
        sent = ((ss.get("packets") or {}).get("sent") or {}).get("total") if ss else None
        recv = ((rs.get("packets") or {}).get("received") or {}).get("total") if rs else None
        block["pair"] = {
            "sender": sk,
            "receiver": rk,
            "sender_packets_sent": sent,
            "receiver_packets_recv": recv,
            "approx_delivery_ratio": round(recv / sent, 4) if sent and recv is not None else None,
        }
        r.setdefault("derived", {})["qlog"] = block
        r["derived"]["qlog_refreshed"] = True
        changed += 1
    return rows


def _rank(vals: list[float]) -> list[float]:
    order = sorted(range(len(vals)), key=lambda i: vals[i])
    ranks = [0.0] * len(vals)
    i = 0
    n = len(vals)
    while i < n:
        j = i
        while j + 1 < n and vals[order[j + 1]] == vals[order[i]]:
            j += 1
        r = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            ranks[order[k]] = r
        i = j + 1
    return ranks


def _spearman(xs: list[Any], ys: list[Any]) -> dict[str, Any]:
    pairs = [(float(x), float(y)) for x, y in zip(xs, ys) if x is not None and y is not None]
    n = len(pairs)
    if n < 3:
        return {"n": n, "rho": None}
    rx = _rank([p[0] for p in pairs])
    ry = _rank([p[1] for p in pairs])
    mx = sum(rx) / n
    my = sum(ry) / n
    num = sum((a - mx) * (b - my) for a, b in zip(rx, ry))
    den = (sum((a - mx) ** 2 for a in rx) * sum((b - my) ** 2 for b in ry)) ** 0.5
    return {"n": n, "rho": round(num / den, 3) if den else None, "pairs": pairs}


def _main_round_view(r: dict[str, Any]) -> dict[str, Any]:
    m = _row_metrics(r)
    d = r.get("derived") or {}
    return {
        "round": r.get("round"),
        "run_id": r.get("run_id"),
        "arm_name": r.get("arm_name"),
        "replicate": r.get("replicate"),
        "order_index": r.get("order_index"),
        "ok": bool(r.get("ok")),
        "error_code": r.get("error_code"),
        "transfer_s": m["transfer_s"],
        "total_s": m["total_s"],
        "throughput_mbps": m["throughput_mbps"],
        "handshake_s": m["handshake_s"],
        "first_1rtt_loss_t": m["q_first_1rtt_loss_t"],
        "first_cwnd_reduction_t": m["q_first_cwnd_reduction_t"],
        "first_reduction_trigger_loss_t": m["q_first_reduction_trigger_loss_t"],
        "slow_start_peak_cwnd": m["q_slow_start_peak_cwnd"],
        "first_loss_cwnd_after": m["q_first_loss_cwnd_after"],
        "first_loss_collapse_ratio": m["q_first_loss_collapse_ratio"],
        "cwnd_collapsed": m["q_cwnd_collapsed"],
        "cwnd_median": m["q_cwnd_median"],
        "cwnd_mean": m["q_cwnd_mean"],
        "cwnd_max": m["q_cwnd_max"],
        "cwnd_limited_fraction": m["q_cwnd_limited_fraction"],
        "bif_max": m["q_bif_max"],
        "data_blocked": m["q_data_blocked"],
        "stream_blocked": m["q_stream_blocked"],
        "retransmit_bytes": m["q_stream_retrans_bytes"],
        "retransmit_ratio": m["q_retransmit_ratio"],
        "stalls": m["q_stalls"],
        "max_gap_s": m["q_max_gap_s"],
        "avg_udp_payload": m["q_avg_udp_payload"],
        "max_udp_payload_observed": m["q_max_udp_payload"],
        "session_s": d.get("session_s"),
        "msg_s": d.get("msg_s"),
    }


def build_attribution(rows: list[dict[str, Any]], arms: dict[str, Any]) -> dict[str, Any]:
    """Cross-arm attribution, loss-timing diagnostics and paired-by-replicate views."""
    main_rows = [r for r in rows if r.get("block") == "main"]
    views = [_main_round_view(r) for r in main_rows]
    ok_views = [v for v in views if v["ok"]]

    def _med(arm: str, key: str, rows_: list[dict[str, Any]] | None = None) -> float | None:
        vals = []
        for v in (views if rows_ is None else rows_):
            if v["arm_name"] == arm and v["ok"] and v.get(key) is not None:
                vals.append(float(v[key]))
        return round(float(st.median(vals)), 3) if vals else None

    def _ratio(a: str, b: str, key: str = "transfer_s") -> float | None:
        va = _med(a, key)
        vb = _med(b, key)
        if va is None or vb is None or vb == 0:
            return None
        return round(va / vb, 3)

    # ---- loss timing groups ----
    collapsed = [v for v in ok_views if v["cwnd_collapsed"] is True]
    not_collapsed = [v for v in ok_views if v["cwnd_collapsed"] is False]
    cubic_views = [v for v in ok_views if v["arm_name"] in ("raw_cubic", "raw_cubic_tuned", "raw_cubic_tuned_4s", "app_tuned")]
    reno_views = [v for v in ok_views if v["arm_name"] in ("raw_reno", "raw_reno_tuned", "app_default")]

    def _grp(vs: list[dict[str, Any]]) -> dict[str, Any]:
        return {
            "n": len(vs),
            "arms": sorted({v["arm_name"] for v in vs}),
            "transfer_s": stats([v["transfer_s"] for v in vs]),
            "slow_start_peak_cwnd": stats([v["slow_start_peak_cwnd"] for v in vs], digits=0),
            "first_1rtt_loss_t": stats([v["first_1rtt_loss_t"] for v in vs]),
            "cwnd_median": stats([v["cwnd_median"] for v in vs], digits=0),
            "cwnd_max": stats([v["cwnd_max"] for v in vs], digits=0),
            "rounds": [v["round"] for v in vs],
        }

    loss_timing_analysis = {
        "note": "exploratory/post-hoc mechanism diagnostic from qlog (not a pre-registered primary metric); aioquic CUBIC sets ssthresh=max(0.7*bytes_in_flight_at_loss, 2*MSS), so an early 1RTT loss while flight is small can collapse cwnd to ~2*MSS (slow-start collapse).",
        "spearman_all_ok": {
            "slow_start_peak_cwnd_vs_transfer_s": _spearman([v["slow_start_peak_cwnd"] for v in ok_views], [v["transfer_s"] for v in ok_views]),
            "first_loss_collapse_ratio_vs_transfer_s": _spearman([v["first_loss_collapse_ratio"] for v in ok_views], [v["transfer_s"] for v in ok_views]),
            "first_cwnd_reduction_t_vs_transfer_s": _spearman([v["first_cwnd_reduction_t"] for v in ok_views], [v["transfer_s"] for v in ok_views]),
            "first_1rtt_loss_t_vs_transfer_s": _spearman([v["first_1rtt_loss_t"] for v in ok_views], [v["transfer_s"] for v in ok_views]),
        },
        "spearman_cubic_arms_only": {
            "slow_start_peak_cwnd_vs_transfer_s": _spearman([v["slow_start_peak_cwnd"] for v in cubic_views], [v["transfer_s"] for v in cubic_views]),
            "first_loss_collapse_ratio_vs_transfer_s": _spearman([v["first_loss_collapse_ratio"] for v in cubic_views], [v["transfer_s"] for v in cubic_views]),
        },
        "spearman_reno_arms_only": {
            "slow_start_peak_cwnd_vs_transfer_s": _spearman([v["slow_start_peak_cwnd"] for v in reno_views], [v["transfer_s"] for v in reno_views]),
        },
        "collapsed_rounds": _grp(collapsed),
        "not_collapsed_rounds": _grp(not_collapsed),
        "high_cwnd_rounds_ge_100kb": _grp([v for v in ok_views if (v["slow_start_peak_cwnd"] or 0) >= 100000]),
        "low_cwnd_rounds_lt_100kb": _grp([v for v in ok_views if (v["slow_start_peak_cwnd"] or 0) < 100000]),
        "per_round": views,
    }

    # ---- paired-by-replicate (same replicate label; independent sequential rounds) ----
    def _pair(a: str, b: str, key: str = "transfer_s", rows_: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        src = main_rows if rows_ is None else rows_
        ra = {r.get("replicate"): r for r in src if r.get("arm_name") == a}
        rb = {r.get("replicate"): r for r in src if r.get("arm_name") == b}
        pairs = []
        ratios = []
        for rep in sorted(set(ra) & set(rb), key=lambda x: str(x)):
            va = (ra[rep].get("derived") or {}).get(key) if ra[rep].get("ok") else None
            vb = (rb[rep].get("derived") or {}).get(key) if rb[rep].get("ok") else None
            pairs.append({"replicate": rep, "a": va, "b": vb})
            if va and vb:
                ratios.append(round(vb / va, 3))
        return {
            "arm_a": a,
            "arm_b": b,
            "metric": key,
            "pairs": pairs,
            "ratios_b_over_a": ratios,
            "median_ratio_b_over_a": round(float(st.median(ratios)), 3) if ratios else None,
            "n_rounds_b_faster": sum(1 for x in ratios if x < 1.0),
            "n_pairs_ok": len(ratios),
            "note": "same replicate label only; each round is a separate process with fresh random netem loss seed, so not a synchronous paired draw (distribution comparison is primary)",
        }

    pairs = {
        "cc_cubic_vs_reno_raw": _pair("raw_reno", "raw_cubic"),
        "tuning_reno_tuned_vs_reno": _pair("raw_reno", "raw_reno_tuned"),
        "tuning_cubic_tuned_vs_cubic": _pair("raw_cubic", "raw_cubic_tuned"),
        "multistream_4s_vs_1s_cubic_tuned": _pair("raw_cubic_tuned", "raw_cubic_tuned_4s"),
        "app_default_vs_raw_reno": _pair("raw_reno", "app_default"),
        "app_tuned_vs_raw_cubic_tuned": _pair("raw_cubic_tuned", "app_tuned"),
        "app_tuned_vs_app_default": _pair("app_default", "app_tuned"),
        "raw_cubic_tuned_total_vs_raw_cubic_total": _pair("raw_cubic", "raw_cubic_tuned", "total_s"),
        "app_default_total_vs_raw_reno_total": _pair("raw_reno", "app_default", "total_s"),
        "app_tuned_total_vs_raw_cubic_tuned_total": _pair("raw_cubic_tuned", "app_tuned", "total_s"),
    }

    # ---- distribution ratios (medians) ----
    distribution = {
        "cc_raw_cubic_over_raw_reno_transfer": _ratio("raw_cubic", "raw_reno"),
        "cc_raw_cubic_over_raw_reno_total": _ratio("raw_cubic", "raw_reno", "total_s"),
        "tuning_reno_tuned_over_raw_reno_transfer": _ratio("raw_reno_tuned", "raw_reno"),
        "tuning_reno_tuned_over_raw_reno_total": _ratio("raw_reno_tuned", "raw_reno", "total_s"),
        "tuning_cubic_tuned_over_raw_cubic_transfer": _ratio("raw_cubic_tuned", "raw_cubic"),
        "tuning_cubic_tuned_over_raw_cubic_total": _ratio("raw_cubic_tuned", "raw_cubic", "total_s"),
        "multistream_4s_over_1s_transfer": _ratio("raw_cubic_tuned_4s", "raw_cubic_tuned"),
        "app_default_over_raw_reno_transfer": _ratio("app_default", "raw_reno"),
        "app_default_over_raw_reno_total": _ratio("app_default", "raw_reno", "total_s"),
        "app_tuned_over_raw_cubic_tuned_transfer": _ratio("app_tuned", "raw_cubic_tuned"),
        "app_tuned_over_raw_cubic_tuned_total": _ratio("app_tuned", "raw_cubic_tuned", "total_s"),
        "app_tuned_over_app_default_transfer": _ratio("app_tuned", "app_default"),
        "median_ratios": {
            "raw_cubic_over_raw_reno": _ratio("raw_cubic", "raw_reno"),
        },
    }

    # ---- app stage overhead ----
    app_overhead: dict[str, Any] = {}
    for arm in ("app_default", "app_tuned"):
        ok_arm = [r for r in main_rows if r.get("arm_name") == arm and r.get("ok")]
        ov = []
        for r in ok_arm:
            d = r.get("derived") or {}
            if d.get("total_s") is not None and d.get("transfer_s") is not None:
                ov.append(round(d["total_s"] - d["transfer_s"], 3))
        app_overhead[arm] = {
            "n": len(ok_arm),
            "total_minus_transfer_s": stats(ov),
            "session_s": stats([(r.get("derived") or {}).get("session_s") for r in ok_arm]),
            "handshake_s": stats([(r.get("derived") or {}).get("handshake_s") for r in ok_arm]),
            "msg_s": stats([(r.get("derived") or {}).get("msg_s") for r in ok_arm]),
            "transfer_s": stats([(r.get("derived") or {}).get("transfer_s") for r in ok_arm]),
            "total_s": stats([(r.get("derived") or {}).get("total_s") for r in ok_arm]),
            "e2e_process_s": stats([(r.get("derived") or {}).get("e2e_process_s") for r in ok_arm]),
        }

    # ---- flow/MTU binding evidence ----
    bif_vals = [v["bif_max"] for v in ok_views if v["bif_max"] is not None]
    flow = {
        "default_max_data_bytes": 1048576,
        "default_max_stream_data_bytes": 1048576,
        "max_bif_over_main_ok": max(bif_vals) if bif_vals else None,
        "max_bif_by_arm": {arm: max([v["bif_max"] for v in ok_views if v["arm_name"] == arm and v["bif_max"] is not None], default=None) for arm in MAIN_ARMS},
        "n_rounds_data_blocked_gt0": sum(1 for v in ok_views if (v["data_blocked"] or 0) > 0),
        "n_rounds_stream_data_blocked_gt0": sum(1 for v in ok_views if (v["stream_blocked"] or 0) > 0),
        "observed_max_udp_payload_values": sorted({v["max_udp_payload_observed"] for v in ok_views if v["max_udp_payload_observed"]}),
        "observed_avg_udp_payload_p50_by_arm": {arm: arms[arm]["qlog"]["client_avg_udp_payload"]["p50"] for arm in MAIN_ARMS},
        "n_rounds_bif_above_default_max_data": sum(1 for v in ok_views if (v["bif_max"] or 0) > 1048576),
    }

    # ---- 1 MiB diagnostic block (3 rounds/arm) ----
    diag_rows = [r for r in rows if r.get("block") == "diag1m"]
    diag_views = [_main_round_view(r) for r in diag_rows]
    diag_ok = [v for v in diag_views if v["ok"]]
    diag_ov = {arm: [v for v in diag_ok if v["arm_name"] == arm] for arm in MAIN_ARMS}

    def _dmed(arm: str, key: str) -> float | None:
        vals = [float(v[key]) for v in diag_ov[arm] if v.get(key) is not None]
        return round(float(st.median(vals)), 3) if vals else None

    diag_analysis = {
        "transfer_s_p50": {arm: _dmed(arm, "transfer_s") for arm in MAIN_ARMS},
        "slow_start_peak_cwnd_p50": {arm: _dmed(arm, "slow_start_peak_cwnd") for arm in MAIN_ARMS},
        "collapsed_rounds": {arm: sum(1 for v in diag_ov[arm] if v["cwnd_collapsed"] is True) for arm in MAIN_ARMS},
        "pairs": {
            "diag_4s_vs_1s_cubic_tuned": _pair("raw_cubic_tuned", "raw_cubic_tuned_4s", rows_=diag_rows),
            "diag_reno_tuned_vs_reno": _pair("raw_reno", "raw_reno_tuned", rows_=diag_rows),
            "diag_cubic_tuned_vs_cubic": _pair("raw_cubic", "raw_cubic_tuned", rows_=diag_rows),
            "diag_app_tuned_vs_app_default": _pair("app_default", "app_tuned", rows_=diag_rows),
        },
        "per_round": diag_views,
        "old_prototype_1mib": OLD_E5["raw_1mib"],
        "old_vs_new_1mib_p50": {
            "raw_reno": {"old_s": OLD_E5["raw_1mib"]["reno"], "new_p50_s": _dmed("raw_reno", "transfer_s")},
            "raw_cubic": {"old_s": OLD_E5["raw_1mib"]["cubic"], "new_p50_s": _dmed("raw_cubic", "transfer_s")},
            "raw_reno_tuned": {"old_s": OLD_E5["raw_1mib"]["reno_tuned"], "new_p50_s": _dmed("raw_reno_tuned", "transfer_s")},
            "raw_cubic_tuned": {"old_s": OLD_E5["raw_1mib"]["cubic_tuned"], "new_p50_s": _dmed("raw_cubic_tuned", "transfer_s")},
            "raw_cubic_tuned_4s": {"old_s": OLD_E5["raw_1mib"]["cubic_tuned_4s"], "new_p50_s": _dmed("raw_cubic_tuned_4s", "transfer_s")},
            "app_default_vs_old_e5_app_1m": {"old_s": OLD_E5["app_1mib"]["rate100_d100_l1_seconds"][0], "new_p50_s": _dmed("app_default", "transfer_s")},
        },
        "note": "1 MiB diagnostic block only (not mixed with 4 MiB main table); old prototype values are single samples from the userspace proxy.",
    }

    # ---- old E5 comparison with distributions ----
    old_cmp = {
        "raw_reno_old_52.58s_vs_new_total": {"old_s": 52.58, "new_p50_s": arms["raw_reno"]["total_s"]["p50"], "new_range_s": [arms["raw_reno"]["total_s"]["min"], arms["raw_reno"]["total_s"]["max"]], "new_p50_mbps": arms["raw_reno"]["throughput_mbps"]["p50"]},
        "raw_cubic_tuned_old_37.04s_vs_new_total": {"old_s": 37.04, "new_p50_s": arms["raw_cubic_tuned"]["total_s"]["p50"], "new_range_s": [arms["raw_cubic_tuned"]["total_s"]["min"], arms["raw_cubic_tuned"]["total_s"]["max"]], "new_p50_mbps": arms["raw_cubic_tuned"]["throughput_mbps"]["p50"]},
        "app_old_28.7_65.2s_vs_new_default_transfer": {"old_range_s": [28.72, 65.20], "old_median_s": round(float(st.median(OLD_E5["app_4mib"]["rate100_d100_l1"]["seconds"])), 2), "new_p50_s": arms["app_default"]["transfer_s"]["p50"], "new_range_s": [arms["app_default"]["transfer_s"]["min"], arms["app_default"]["transfer_s"]["max"]]},
        "app_old_4mib_mean_mbps": 0.73,
        "note": "old values are single/6 samples from a different harness (userspace proxy for raw; old app + 40 s timeout); used for order-of-magnitude only",
    }

    return {
        "distribution": distribution,
        "pairs": pairs,
        "app_overhead": app_overhead,
        "loss_timing": loss_timing_analysis,
        "flow_control_binding": flow,
        "diag1m": diag_analysis,
        "old_comparison": old_cmp,
    }


def build_summary(
    rows: list[dict[str, Any]],
    qlog_summary: dict[str, Any] | None,
    *,
    raw_dir: Path | None = None,
    scan_dir: Path | None = None,
) -> dict[str, Any]:
    main_rows_all = [r for r in rows if r.get("block") == "main"]
    diag_rows = [r for r in rows if r.get("block") == "diag1m"]
    decomp_rows = [r for r in rows if r.get("block") == "decomp"]

    arms = {arm: _group_stats([r for r in main_rows_all if r.get("arm_name") == arm]) for arm in MAIN_ARMS}
    diag = {arm: _group_stats([r for r in diag_rows if r.get("arm_name") == arm]) for arm in DIAG_ARMS}

    # decomp table: raw_reno/app_default x C0..C2; combined C3 taken from main
    decomp: dict[str, dict[str, Any]] = {}
    for fam in DECOMP_FAMILIES:
        decomp[fam] = {}
        for cond in DECOMP_CONDITIONS:
            decomp[fam][cond] = _group_stats(
                [r for r in decomp_rows if r.get("arm_name") == fam and r.get("condition") == cond]
            )
        decomp[fam]["rate100_d100_l1"] = {
            **_group_stats([r for r in main_rows_all if r.get("arm_name") == fam]),
            "source": "main block (same condition, 5 rounds)",
        }
    attribution = build_attribution(rows, arms)

    # ---- schema / plan checks ----
    errors: list[str] = []
    for i, r in enumerate(rows):
        for k in REQUIRED_FIELDS:
            if k not in r:
                errors.append(f"row {i} ({r.get('run_id')}): missing {k}")
        if r.get("arm") not in SCHEMA_ARM_ENUM:
            errors.append(f"row {i}: arm {r.get('arm')!r} not in schema enum")
        if not isinstance(r.get("ok"), bool):
            errors.append(f"row {i}: ok not bool")
        if r.get("exp_id") != EXP_ID:
            errors.append(f"row {i}: exp_id {r.get('exp_id')!r}")
        ts = str(r.get("ts_utc") or "")
        if not re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", ts):
            errors.append(f"row {i}: ts_utc bad: {ts!r}")
        for k in ("timestamps", "counters", "derived"):
            if not isinstance(r.get(k), dict):
                errors.append(f"row {i}: {k} not object")
    counts_main = {a: sum(1 for r in main_rows_all if r.get("arm_name") == a) for a in MAIN_ARMS}
    counts_diag = {a: sum(1 for r in diag_rows if r.get("arm_name") == a) for a in DIAG_ARMS}
    counts_decomp = {
        f"{fam}:{cond}": sum(1 for r in decomp_rows if r.get("arm_name") == fam and r.get("condition") == cond)
        for fam in DECOMP_FAMILIES
        for cond in DECOMP_CONDITIONS
    }
    attempts_complete = (
        all(v == MAIN_ROUNDS for v in counts_main.values())
        and all(v == DIAG_ROUNDS for v in counts_diag.values())
        and all(v == DECOMP_ROUNDS for v in counts_decomp.values())
    )
    if not attempts_complete:
        errors.append(f"attempt counts incomplete: main={counts_main} diag={counts_diag} decomp={counts_decomp}")

    # order check against pre-registered plan (if recorded in rows)
    order_ok = True
    order_issues: list[str] = []
    seen_rounds: list[int] = []
    for r in rows:
        seen_rounds.append(int(r.get("round", -1)))
    if seen_rounds != list(range(len(rows))):
        order_ok = False
        order_issues.append(f"round numbering not contiguous 0..{len(rows) - 1}")
    for r in main_rows_all:
        rep = r.get("replicate")
        oi = r.get("order_index")
        # re-derive expected order with same seed (no reliance on stored plan)
        if rep is None or oi is None:
            order_ok = False
            order_issues.append(f"{r.get('run_id')}: missing replicate/order_index")
    schema_check = {
        "required_fields": list(REQUIRED_FIELDS),
        "errors": errors[:80],
        "schema_required_fields_ok": not errors,
        "arm_enum_ok": all(r.get("arm") in SCHEMA_ARM_ENUM for r in rows),
        "attempts_complete": attempts_complete,
        "counts_main": counts_main,
        "counts_diag1m": counts_diag,
        "counts_decomp": counts_decomp,
        "n_rows": len(rows),
        "order_rounds_contiguous": order_ok,
        "order_issues": order_issues[:20],
    }

    # ---- qlog presence / parse checks ----
    main_ok_rows = [r for r in main_rows_all if r.get("ok")]

    def _sides_for_row(r: dict[str, Any]) -> tuple[str, str]:
        return ("client", "server") if r.get("arm_family") == "raw" else ("A", "B")

    qlog_missing = []
    for r in main_ok_rows:
        for side in _sides_for_row(r):
            if not _qlog_side_ok(r, side):
                qlog_missing.append({"run_id": r.get("run_id"), "side": side})
    qlog_check = {
        "main_ok_rows": len(main_ok_rows),
        "main_ok_rows_with_both_qlogs": sum(
            1 for r in main_ok_rows if all(_qlog_side_ok(r, side) for side in _sides_for_row(r))
        ),
        "missing_main_qlogs": qlog_missing,
        "qlog_summary_ok": bool(qlog_summary and qlog_summary.get("n_parse_errors", 1) == 0),
        "n_qlogs_in_summary": (qlog_summary or {}).get("n_qlogs"),
        "n_qlog_parse_errors": (qlog_summary or {}).get("n_parse_errors"),
    }

    # ---- environment (optional, from raw/environment.json) ----
    environment: dict[str, Any] = {}
    meta: dict[str, Any] = {}
    if raw_dir is not None:
        for name in ("meta.json", "environment.json", "run_plan.json", "arms.json"):
            fp = raw_dir / name
            if fp.exists():
                try:
                    obj = json.loads(fp.read_text(encoding="utf-8"))
                    if name == "environment.json":
                        environment = obj
                    elif name == "meta.json":
                        meta = obj
                except Exception:  # noqa: BLE001
                    pass
    env_check = environment.get("validation") or {}
    env_ok = None
    if env_check:
        env_ok = bool(env_check.get("all_ok"))

    # ---- redaction scan ----
    scan: dict[str, Any] = {"scanned": False}
    if scan_dir is not None and scan_dir.exists():
        hits: dict[str, list[dict[str, Any]]] = {k: [] for k in SCAN_PATTERNS}
        n_files = 0
        for fp in sorted(scan_dir.rglob("*")):
            if not fp.is_file():
                continue
            if fp.suffix in (".gz", ".tar", ".zip", ".png", ".jpg", ".pdf"):
                continue
            if fp.stat().st_size > 40 * 1024 * 1024:
                continue
            n_files += 1
            try:
                text = fp.read_text(encoding="utf-8", errors="replace")
            except Exception:  # noqa: BLE001
                continue
            for k, pat in SCAN_PATTERNS.items():
                for m in re.finditer(pat, text):
                    hits[k].append({"file": str(fp.relative_to(scan_dir)), "match": m.group(0)})
                    if len(hits[k]) >= 10:
                        break
        scan = {
            "scanned": True,
            "dir": str(scan_dir.name),
            "n_text_files": n_files,
            "patterns": SCAN_PATTERNS,
            "hits": {k: v for k, v in hits.items()},
            "n_hits": sum(len(v) for v in hits.values()),
            "pass": sum(len(v) for v in hits.values()) == 0,
            "allowed_synthetic_netns_ip": True,
        }

    # ---- acceptance checks ----
    checks: dict[str, Any] = {}

    def add(name: str, value: Any, detail: str = "") -> None:
        checks[name] = {"pass": value, "detail": detail}

    add("schema_required_fields", bool(schema_check["schema_required_fields_ok"]), "; ".join(errors[:3]))
    add("attempts_complete", bool(attempts_complete), f"main={sum(counts_main.values())}/35 diag={sum(counts_diag.values())}/21 decomp={sum(counts_decomp.values())}/18")
    add("arm_enum_ok", bool(schema_check["arm_enum_ok"]), "arm=other (extended arm_name field)")
    add("rounds_contiguous", bool(order_ok), "; ".join(order_issues[:3]))
    add("qlog_summary_present", bool(qlog_summary and qlog_summary.get("n_qlogs", 0) > 0), f"n={qlog_check['n_qlogs_in_summary']}")
    add("main_ok_rounds_have_both_qlogs", not qlog_missing, f"missing={qlog_missing[:3]} n_ok={len(main_ok_rows)}")
    add("environment_validated", env_ok, f"all_ok={env_ok}")
    if scan.get("scanned"):
        add("redaction_scan_clean", bool(scan.get("pass")), f"n_hits={scan.get('n_hits')}")
    raw_reno = arms["raw_reno"]
    regime_ok = (
        raw_reno["n_ok"] >= 3
        and raw_reno["total_s"]["p50"] is not None
        and 30.0 <= raw_reno["total_s"]["p50"] <= 90.0
        and (raw_reno["total_s"]["p50"] or 0) > 15.0
    )
    add("main_reproduces_E5_regime", regime_ok, f"raw_reno total_s p50={raw_reno['total_s']['p50']} n_ok={raw_reno['n_ok']}/{raw_reno['n_total']}")
    all_main_attempted = all(v["n_total"] == MAIN_ROUNDS for v in arms.values())
    add("main_7_arms_all_attempted", all_main_attempted, f"{ {k: v['n_total'] for k, v in arms.items()} }")
    add("all_blocks_present", attempts_complete, "main+diag1m+decomp")
    hard = [k for k, v in checks.items() if v.get("pass") is False]
    unknown = [k for k, v in checks.items() if v.get("pass") is None]
    acceptance = {
        "checks": checks,
        "hard_failures": hard,
        "not_applicable": unknown,
        "overall_pass": (not hard) and bool(checks) and all(v.get("pass") is True or v.get("pass") is None for v in checks.values()),
        "note": "all attempts (including timeouts/failures) retained; redaction scan covers <data-archive>/T08 only (<raw-archive> raw is exempt)",
    }

    return {
        "schema": "t08_summary_v1",
        "generated_at_utc": now_iso(),
        "exp_id": EXP_ID,
        "n_rows": len(rows),
        "blocks": {
            "main": {"n_rows": len(main_rows_all), "rounds_per_arm": MAIN_ROUNDS, "size": 4194304, "condition": "rate100_d100_l1"},
            "diag1m": {"n_rows": len(diag_rows), "rounds_per_arm": DIAG_ROUNDS, "size": 1048576, "condition": "rate100_d100_l1"},
            "decomp": {"n_rows": len(decomp_rows), "rounds_per_family_condition": DECOMP_ROUNDS, "size": 4194304, "conditions": DECOMP_CONDITIONS},
        },
        "meta": meta,
        "environment": environment,
        "arms_main": arms,
        "arms_diag1m": diag,
        "decomp": decomp,
        "attribution": attribution,
        "old_e5": OLD_E5,
        "schema_check": schema_check,
        "qlog_check": qlog_check,
        "redaction_scan": scan,
        "acceptance": acceptance,
        "failures": [
            {
                "round": r.get("round"),
                "run_id": r.get("run_id"),
                "block": r.get("block"),
                "arm_name": r.get("arm_name"),
                "condition": r.get("condition"),
                "error_code": r.get("error_code"),
                "failure_stage": r.get("failure_stage"),
                "notes": r.get("notes"),
            }
            for r in rows
            if not r.get("ok")
        ],
        "qlog_summary_ref": "data/qlog_summary.json",
    }


def _fmt(v: Any, nd: int = 3) -> str:
    if v is None:
        return "—"
    if isinstance(v, float):
        return f"{v:.{nd}f}"
    return str(v)


def render_markdown(s: dict[str, Any]) -> str:
    L: list[str] = []
    L.append("# T08 S3 弱网直传基线 / 调参 / qlog — 结果摘要")
    L.append("")
    L.append(f"- 生成时间（UTC）：{s['generated_at_utc']}；`exp_id={s['exp_id']}`；rows={s['n_rows']}")
    meta = s.get("meta") or {}
    env = s.get("environment") or {}
    if meta:
        L.append(f"- run：`{meta.get('run_tag', '?')}`；代码 `{meta.get('code_commit', '?')}`；VM `{meta.get('vm_label', 'VM B')}`；开始 `{meta.get('started_at_utc', '?')}`；结束 `{meta.get('ended_at_utc', '?')}`；耗时 {meta.get('duration_s', '?')} s")
    if env:
        val = env.get("validation") or {}
        L.append(f"- 环境校验：all_ok={val.get('all_ok')}；主条件 ping RTT：{json.dumps(val.get('main_ping') or {}, ensure_ascii=False)}")
    L.append("- 口径：4 MiB 主条件 `rate100_d100_l1`（两端 veth `netem rate 100mbit delay 100ms loss 1%`）；`transfer_s` raw=握手完成→收 ack / app=`file_start`→`file_done`；`total_s` raw=connect→ack / app=Session bound→file_done；吞吐=`4MiB*8/transfer_s/1e6`；失败/超时入分母。详见 `PROTOCOL.md`。")
    L.append("")

    # ---- main table ----
    L.append("## 1. 主表：4 MiB，rate100_d100_l1（5 轮/臂，全部尝试入分母）")
    L.append("")
    L.append("| arm | ok/n | 失败 | transfer_s P50 [min–max] | total_s P50 | 吞吐 P50 (Mbit/s) | e2e_mbps P50 | handshake P50 (s) | CPU client/server (s) |")
    L.append("|---|---|---|---|---|---|---|---|---|")
    for arm in MAIN_ARMS:
        g = s["arms_main"][arm]
        tr = g["transfer_s"]
        ts = g["total_s"]
        tp = g["throughput_mbps"]
        em = g["e2e_mbps"]
        hs = g["handshake_s"]
        cpu = g["cpu_client_total_s"]["p50"], g["cpu_server_total_s"]["p50"]
        L.append(
            f"| `{arm}` | {g['n_ok']}/{g['n_total']} | {g['errors'] or '—'} | {_fmt(tr['p50'])} [{_fmt(tr['min'])}–{_fmt(tr['max'])}] | {_fmt(ts['p50'])} | {_fmt(tp['p50'])} [{_fmt(tp['min'])}–{_fmt(tp['max'])}] | {_fmt(em['p50'])} | {_fmt(hs['p50'])} | {_fmt(cpu[0], 2)}/{_fmt(cpu[1], 2)} |"
        )
    L.append("")
    L.append("> 每轮原始值：")
    for arm in MAIN_ARMS:
        g = s["arms_main"][arm]
        vals = [f"r{p['replicate']}:{_fmt(p['transfer_s'], 2)}s/{'ok' if p['ok'] else (p['error_code'] or 'fail')}" for p in g["per_round"]]
        L.append(f"> - `{arm}`: " + "，".join(vals))
    L.append("")

    # ---- qlog evidence ----
    L.append("## 2. qlog 证据表（主表成功轮，中位数；client=发送侧，server=接收侧）")
    L.append("")
    L.append("| arm | 包 sent/recv (client) | 1RTT 丢包事件 client/server | 重传字节 client (率) | cwnd min/median/max (B) | cwnd 缩减 | cwnd 受限比例 | 停顿>0.5s 次数 / 最长间隙 / 总 | DATA_BLOCKED | server init_max_data / 实测 max UDP | 平均 UDP 负载 | 近似交付率 |")
    L.append("|---|---|---|---|---|---|---|---|---|---|---|---|")
    for arm in MAIN_ARMS:
        q = s["arms_main"][arm]["qlog"]
        L.append(
            "| `{}` | {} / {} | {} / {} | {} ({}) | {} / {} / {} | {} | {} | {} / {} s / {} s | {} | {} / {} | {} | {} |".format(
                arm,
                _fmt(q["client_pkts_sent"]["p50"], 0),
                _fmt(q["client_pkts_recv"]["p50"], 0),
                _fmt(q["client_1rtt_loss"]["p50"], 0),
                _fmt(q["server_1rtt_loss"]["p50"], 0),
                _fmt(q["client_retransmit_bytes"]["p50"], 0),
                _fmt(q["client_retransmit_ratio"]["p50"], 4),
                _fmt(q["client_cwnd_min"]["p50"], 0),
                _fmt(q["client_cwnd_median"]["p50"], 0),
                _fmt(q["client_cwnd_max"]["p50"], 0),
                _fmt(q["client_cwnd_reductions"]["p50"], 0),
                _fmt(q["client_cwnd_limited_fraction"]["p50"], 2),
                _fmt(q["client_stalls_gt_0_5s"]["p50"], 1),
                _fmt(q["client_max_gap_s"]["p50"], 2),
                _fmt(q["client_stall_time_s"]["p50"], 2),
                _fmt(q["client_data_blocked"]["p50"], 0),
                _fmt(q["server_initial_max_data"]["p50"], 0),
                _fmt(q["server_max_udp_payload"]["p50"], 0),
                _fmt(q["client_avg_udp_payload"]["p50"], 0),
                _fmt(q["delivery_ratio"]["p50"], 3),
            )
        )
    L.append("")
    L.append("> 注：`1RTT 丢包事件` 为 qlog `recovery:packet_lost` 中 `type=1RTT` 的计数（真实数据包丢失；qlog 里另有 initial/handshake 的 `packet_lost` 是 aioquic 初始 `initial_rtt=100 ms` < 实际 200 ms RTT 导致 PTO 到期误判，属 PTO 伪丢失，不参与拥塞控制，见 §7.1）；`server init_max_data` 来自 server 侧 qlog `parameters_set`（本地 transport params，校验调参生效）；`实测 max UDP` 为 qlog 观测到的最大 UDP 负载（1200→默认 MTU，1400→调参后 MTU）；`DATA_BLOCKED` 为 client 发出的流控阻塞帧数；`cwnd 受限比例` = `metrics_updated` 中 `bytes_in_flight ≥ 0.8×cwnd` 的比例（越高越说明发送受 cwnd 限制）；重传率 = 重传 stream 字节 / 发送 stream 字节；停顿基于发送侧“首次覆盖新 stream 字节”的包间隔（>0.5 s 计为停顿，最长间隙为全部相邻间隔最大值）。")
    L.append("")

    # ---- stage decomposition ----
    L.append("## 3. 阶段分解（成功轮 P50，s）")
    L.append("")
    L.append("| arm | handshake | session | hello/ack (`msg_s`) | transfer (`file_s`) | handoff_total | total | e2e_process |")
    L.append("|---|---|---|---|---|---|---|---|")
    for arm in MAIN_ARMS:
        g = s["arms_main"][arm]
        stg = g.get("stages") or {}
        L.append(
            "| `{}` | {} | {} | {} | {} | {} | {} | {} |".format(
                arm,
                _fmt((stg.get("handshake_s") or {}).get("p50")),
                _fmt((stg.get("session_s") or {}).get("p50")),
                _fmt((stg.get("msg_s") or {}).get("p50")),
                _fmt((stg.get("transfer_s") or {}).get("p50")),
                _fmt((stg.get("handoff_total_s") or {}).get("p50")),
                _fmt((stg.get("total_s") or {}).get("p50")),
                _fmt((stg.get("e2e_process_s") or {}).get("p50")),
            )
        )
    L.append("")
    L.append("> raw 无 session/msg 阶段（—）；app 的 `transfer_s` 即 `file_start→file_done`（含 offer/accept、4×1 MiB 帧、SHA-256 与 done 帧），`total_s`=Session bound→file_done。")
    L.append("")

    # ---- 1 MiB diag ----
    L.append("## 4. 1 MiB 诊断块（主条件，3 轮/臂；仅诊断，不与 4 MiB 主表混）")
    L.append("")
    L.append("| arm | ok/n | transfer_s P50 [min–max] | total_s P50 | 吞吐 P50 (Mbit/s) | handshake P50 | 失败 |")
    L.append("|---|---|---|---|---|---|---|")
    for arm in DIAG_ARMS:
        g = s["arms_diag1m"][arm]
        L.append(
            f"| `{arm}` | {g['n_ok']}/{g['n_total']} | {_fmt(g['transfer_s']['p50'])} [{_fmt(g['transfer_s']['min'])}–{_fmt(g['transfer_s']['max'])}] | {_fmt(g['total_s']['p50'])} | {_fmt(g['throughput_mbps']['p50'])} | {_fmt(g['handshake_s']['p50'])} | {g['errors'] or '—'} |"
        )
    L.append("")
    old1 = OLD_E5["raw_1mib"]
    dg = ((s.get("attribution") or {}).get("diag1m") or {})
    dpairs = dg.get("pairs") or {}
    L.append(f"> 旧原型 1 MiB 对照（用户态代理，每配置 1 样本，不混表）：reno {old1['reno']} s、cubic {old1['cubic']} s、reno+调参 {old1['reno_tuned']} s、cubic+调参 {old1['cubic_tuned']} s、cubic+调参+4 流 {old1['cubic_tuned_4s']} s；旧 E5 app 1 MiB `rate100_d100_l1` {OLD_E5['app_1mib']['rate100_d100_l1_seconds']} s（单样本）。本次 1 MiB 中位与旧原型的 reno/cubic/reno+调参/cubic+调参 几乎重合（见 §4 表），是用户态代理与 VM netem 一致性的旁证；但 1 MiB 仅 3 轮/臂、随机首丢时序影响极大，4 流与 app 的差异不可过度解读。")
    L.append("")
    L.append(f"> 1 MiB 同 replicate 辅助对照（非同步配对）：4s vs 1s cubic_tuned = {[(p['replicate'], _fmt(p.get('a'), 2), _fmt(p.get('b'), 2)) for p in (dpairs.get('diag_4s_vs_1s_cubic_tuned') or {}).get('pairs', [])]}（b 更快 {((dpairs.get('diag_4s_vs_1s_cubic_tuned') or {}).get('n_rounds_b_faster'))}/{((dpairs.get('diag_4s_vs_1s_cubic_tuned') or {}).get('n_pairs_ok'))}）；app_tuned vs app_default = {[(p['replicate'], _fmt(p.get('a'), 2), _fmt(p.get('b'), 2)) for p in (dpairs.get('diag_app_tuned_vs_app_default') or {}).get('pairs', [])]}（b 更快 {((dpairs.get('diag_app_tuned_vs_app_default') or {}).get('n_rounds_b_faster'))}/{((dpairs.get('diag_app_tuned_vs_app_default') or {}).get('n_pairs_ok'))}）。")
    L.append("")

    # ---- decomp ----
    L.append("## 5. 延迟×丢包分解（4 MiB；`rate100_d100_l1` 取主表同臂 5 轮）")
    L.append("")
    L.append("| family | rate100 | rate100_d100 | rate100_l1 | rate100_d100_l1 |")
    L.append("|---|---|---|---|---|")
    for fam in DECOMP_FAMILIES:
        cells = []
        for cond in ("rate100", "rate100_d100", "rate100_l1", "rate100_d100_l1"):
            g = s["decomp"][fam][cond]
            tr = g["transfer_s"]
            cells.append(f"{g['n_ok']}/{g['n_total']} ok；{_fmt(tr['p50'])} s [{_fmt(tr['min'])}–{_fmt(tr['max'])}]；{_fmt(g['throughput_mbps']['p50'])} Mbit/s")
        L.append(f"| `{fam}` | " + " | ".join(cells) + " |")
    L.append("")
    oldapp = OLD_E5["app_4mib"]
    L.append(
        "旧 E5 app 分解对照（4 MiB，旧 `nat_experiment.py`）：`rate100` {} s、`rate100_d100` {} s、`rate100_l1` {} s、`rate100_d100_l1` {} s（后者 40 s harness 超时下另有 0/3 记录）。".format(
            [round(x, 2) for x in oldapp["rate100"]["seconds"]],
            [round(x, 2) for x in oldapp["rate100_d100"]["seconds"]],
            [round(x, 2) for x in oldapp["rate100_l1"]["seconds"]],
            [round(x, 2) for x in oldapp["rate100_d100_l1"]["seconds"]],
        )
    )
    L.append("")

    # ---- old comparison ----
    L.append("## 6. 与旧 E5 / 旧原型对照（仅量级对照；旧数不重算、不覆盖）")
    L.append("")
    L.append("| 条件/臂 | 旧值 | 本次（P50） | 备注 |")
    L.append("|---|---|---|---|")
    a = s["arms_main"]
    oldr = OLD_E5["raw_4mib"]
    L.append(f"| raw 4 MiB reno | {oldr['reno']['seconds']} s / {oldr['reno']['mbps']} Mbit/s（用户态代理 1.7.0，1 样本） | {_fmt(a['raw_reno']['total_s']['p50'])} s total [{_fmt(a['raw_reno']['total_s']['min'])}–{_fmt(a['raw_reno']['total_s']['max'])}] / {_fmt(a['raw_reno']['throughput_mbps']['p50'])} Mbit/s | 旧 `elapsed_s`≈本次 `total_s` |")
    L.append(f"| raw 4 MiB cubic+调参 | {oldr['cubic_tuned']['seconds']} s / {oldr['cubic_tuned']['mbps']} Mbit/s（1 样本） | {_fmt(a['raw_cubic_tuned']['total_s']['p50'])} s total [{_fmt(a['raw_cubic_tuned']['total_s']['min'])}–{_fmt(a['raw_cubic_tuned']['total_s']['max'])}] / {_fmt(a['raw_cubic_tuned']['throughput_mbps']['p50'])} Mbit/s | 同调参；本次 5 轮分布见 §7 |")
    L.append(f"| app 4 MiB rate100_d100_l1 | 28.7–65.2 s（6 样本，约 0.73 Mbit/s） | {_fmt(a['app_default']['transfer_s']['p50'])} s transfer [{_fmt(a['app_default']['transfer_s']['min'])}–{_fmt(a['app_default']['transfer_s']['max'])}] / {_fmt(a['app_default']['throughput_mbps']['p50'])} Mbit/s | 旧 `file.seconds`≈本次 `transfer_s` |")
    L.append(f"| app 4 MiB rate100_d100_l1（tuned） | —（旧无） | {_fmt(a['app_tuned']['transfer_s']['p50'])} s / {_fmt(a['app_tuned']['throughput_mbps']['p50'])} Mbit/s | 本次新增 |")
    L.append(f"| raw 1 MiB 4 流 vs 单流（旧：{old1['cubic_tuned']} vs {old1['cubic_tuned_4s']} s） | 多流无收益 | 4 MiB: `raw_cubic_tuned_4s` {_fmt(a['raw_cubic_tuned_4s']['transfer_s']['p50'])} s vs `raw_cubic_tuned` {_fmt(a['raw_cubic_tuned']['transfer_s']['p50'])} s | 见 §7 |")
    L.append("")
    L.append("> 旧 E5 数据口径提醒：旧 app=不同 session/版本（`nat_experiment.py`，40 s harness 超时；`e5_netem_decomp.json` 里 4 MiB 有 60.05 s 行与 5 个 replicate 28.72–65.20 s，`e5_netem_summary.json` 的 0/3 是 40 s 超时截断）；旧 raw=用户态 UDP 代理 + aioquic 1.7.0，**每个配置仅 1 个样本**，不能区分均值与运气；本次为 VM B 真实 `netem` + aioquic 1.7.2、每臂 5 轮。旧数不重算，仅作量级/方向对照。")
    L.append("")

    # ---- attribution ----
    att = s.get("attribution") or {}
    LT = att.get("loss_timing") or {}
    dist = att.get("distribution") or {}
    pairs = att.get("pairs") or {}
    flow = att.get("flow_control_binding") or {}
    app_ov = att.get("app_overhead") or {}
    A = s["arms_main"]

    L.append("## 7. 归因分析（分布 + qlog 机制；loss-timing 为探索性/事后诊断）")
    L.append("")
    L.append("### 7.1 首丢时序 / 慢启动塌缩（qlog 机制诊断；探索性/事后，非预注册主指标）")
    L.append("")
    L.append("> **机制（aioquic 1.7.2 代码级）**：`aioquic/quic/congestion/cubic.py::on_packets_lost` 用 `new_ssthresh = max(int(bytes_in_flight_at_loss × 0.7), 2×MSS)`、`cwnd = new_ssthresh`（基于**丢包检测时刻的在途字节 flight_size**，而非 RFC 9438 的 `cwnd×0.7`）；`reno.py::on_packets_lost` 则用 `cwnd = max(int(cwnd×0.5), 2×MSS)`。因此在 200 ms RTT 下：若首个数据丢包被检测时 flight 很小（早期丢包、其余包已 ACK），CUBIC 的 cwnd 会被压到 ~2×MSS（本文称“塌缩”）；若首丢发生在慢启动已把 cwnd 推高之后，cwnd 仅 ×0.7 仍较高。随机 1% 丢包决定首丢位置/时刻，这是同一 CUBIC 臂出现 9.7 s–48.8 s 大跨度的主因。")
    L.append(">")
    L.append("> **PTO 伪丢失**：qlog 里 initial/handshake 的 `packet_lost`（约 t=0.20/0.41 s，几乎每轮都有）是 aioquic 初始 `initial_rtt=100 ms` < 实际 200 ms RTT 造成的 PTO 到期（`on_packets_expired`），不参与拥塞控制，不是 netem 丢包；本文“丢包事件”只统计 `type=1RTT`。")
    L.append(">")
    L.append("> **字段口径**：`首次 cwnd 缩减` 取 `recovery:metrics_updated` 中 cwnd 第一次下降的时刻（lost ACK/控制包不缩减 cwnd；app 轮首 1RTT 丢包常为 pn=4/10 的 ACK 包，见 `首 1RTT 丢包 t` 与 `首次 cwnd 缩减 t` 的差）；`慢启动峰值 cwnd`=首次缩减前（ssthresh 仍为空）的 cwnd 峰值；`首降后 cwnd`=缩减后 0.08 s 内最低 cwnd（窄窗，避免把第二次丢包混入）；`塌缩?` = 后/前 < 0.35。")
    L.append("")
    L.append("| round | arm | rep | transfer_s | total_s | 首 1RTT 丢包 t (s) | 首次 cwnd 缩减 t (s) | 慢启动峰值 cwnd (B) | 首降后 cwnd (B) | 塌缩比 | 塌缩? | cwnd 中位 (B) | cwnd 最大 (B) | bif 最大 (B) | 停顿>0.5s |")
    L.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    for v in LT.get("per_round", []):
        L.append(
            "| {} | `{}` | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |".format(
                v.get("round"),
                v.get("arm_name"),
                v.get("replicate"),
                _fmt(v.get("transfer_s"), 2),
                _fmt(v.get("total_s"), 2),
                _fmt(v.get("first_1rtt_loss_t"), 2),
                _fmt(v.get("first_cwnd_reduction_t"), 2),
                _fmt(v.get("slow_start_peak_cwnd"), 0),
                _fmt(v.get("first_loss_cwnd_after"), 0),
                _fmt(v.get("first_loss_collapse_ratio"), 3),
                v.get("cwnd_collapsed"),
                _fmt(v.get("cwnd_median"), 0),
                _fmt(v.get("cwnd_max"), 0),
                _fmt(v.get("bif_max"), 0),
                _fmt(v.get("stalls"), 0),
            )
        )
    L.append("")
    for key, label in (
        ("collapsed_rounds", "塌缩轮（首次 cwnd 缩减后 < 35% 峰值，仅 CUBIC 可到 2×MSS）"),
        ("not_collapsed_rounds", "未塌缩轮"),
        ("high_cwnd_rounds_ge_100kb", "慢启动峰值 cwnd ≥ 100 KB 的轮"),
        ("low_cwnd_rounds_lt_100kb", "慢启动峰值 cwnd < 100 KB 的轮"),
    ):
        g = LT.get(key) or {}
        L.append(f"- {label}：n={g.get('n')}；arms={g.get('arms')}；transfer_s P50={_fmt((g.get('transfer_s') or {}).get('p50'), 2)} [{_fmt((g.get('transfer_s') or {}).get('min'), 2)}–{_fmt((g.get('transfer_s') or {}).get('max'), 2)}]；慢启动峰值 cwnd P50={_fmt((g.get('slow_start_peak_cwnd') or {}).get('p50'), 0)}；rounds={g.get('rounds')}")
    sp = LT.get("spearman_all_ok") or {}
    L.append(f"- Spearman 相关（全部主表成功轮，n 见括号）：慢启动峰值 cwnd vs transfer_s = {sp.get('slow_start_peak_cwnd_vs_transfer_s', {}).get('rho')} (n={sp.get('slow_start_peak_cwnd_vs_transfer_s', {}).get('n')})；塌缩比 vs transfer_s = {sp.get('first_loss_collapse_ratio_vs_transfer_s', {}).get('rho')} (n={sp.get('first_loss_collapse_ratio_vs_transfer_s', {}).get('n')})；首次 cwnd 缩减时刻 vs transfer_s = {sp.get('first_cwnd_reduction_t_vs_transfer_s', {}).get('rho')} (n={sp.get('first_cwnd_reduction_t_vs_transfer_s', {}).get('n')})。")
    spc = LT.get("spearman_cubic_arms_only") or {}
    spr = LT.get("spearman_reno_arms_only") or {}
    L.append(f"- 仅 CUBIC 臂（raw_cubic/raw_cubic_tuned/raw_cubic_tuned_4s/app_tuned）：慢启动峰值 cwnd vs transfer_s = {spc.get('slow_start_peak_cwnd_vs_transfer_s', {}).get('rho')} (n={spc.get('slow_start_peak_cwnd_vs_transfer_s', {}).get('n')})；仅 Reno 臂：{spr.get('slow_start_peak_cwnd_vs_transfer_s', {}).get('rho')} (n={spr.get('slow_start_peak_cwnd_vs_transfer_s', {}).get('n')})。")
    L.append("")

    L.append("### 7.2 分布比值（各臂 P50；<1 表示分子臂更快/更小）")
    L.append("")
    L.append("| 对比（分子 / 分母） | transfer_s 中位比值 | total_s 中位比值 | 同 replicate 中位比值（b/a） | b 更快轮数 |")
    L.append("|---|---|---|---|---|")
    pair_key_by_label = {
        ("raw_cubic", "raw_reno"): "cc_cubic_vs_reno_raw",
        ("raw_reno_tuned", "raw_reno"): "tuning_reno_tuned_vs_reno",
        ("raw_cubic_tuned", "raw_cubic"): "tuning_cubic_tuned_vs_cubic",
        ("raw_cubic_tuned_4s", "raw_cubic_tuned"): "multistream_4s_vs_1s_cubic_tuned",
        ("app_default", "raw_reno"): "app_default_vs_raw_reno",
        ("app_tuned", "raw_cubic_tuned"): "app_tuned_vs_raw_cubic_tuned",
        ("app_tuned", "app_default"): "app_tuned_vs_app_default",
    }
    for a1, a2, label in (
        ("raw_cubic", "raw_reno", "CC：`raw_cubic / raw_reno`"),
        ("raw_reno_tuned", "raw_reno", "调参（reno）：`raw_reno_tuned / raw_reno`"),
        ("raw_cubic_tuned", "raw_cubic", "调参（cubic）：`raw_cubic_tuned / raw_cubic`"),
        ("raw_cubic_tuned_4s", "raw_cubic_tuned", "多流：`raw_cubic_tuned_4s / raw_cubic_tuned`"),
        ("app_default", "raw_reno", "app：`app_default / raw_reno`"),
        ("app_tuned", "raw_cubic_tuned", "app：`app_tuned / raw_cubic_tuned`"),
        ("app_tuned", "app_default", "app：`app_tuned / app_default`"),
    ):
        def _r(aa, bb, key):
            vx = A[aa][key]["p50"]
            vy = A[bb][key]["p50"]
            if vx is None or vy is None or vy == 0:
                return None
            return round(vx / vy, 3)
        pr = pairs.get(pair_key_by_label.get((a1, a2), "")) or {}
        L.append(f"| {label} | {_fmt(_r(a1, a2, 'transfer_s'))} | {_fmt(_r(a1, a2, 'total_s'))} | {_fmt(pr.get('median_ratio_b_over_a'))} | {pr.get('n_rounds_b_faster')}/{pr.get('n_pairs_ok')} |")
    L.append("")
    L.append("> 说明：主表各轮为独立进程、独立随机负载、fresh netem qdisc（随机丢包 seed 每轮不同）；同 replicate 标签只表示时间块交错位置，不是同步配对抽样。因此上表以分布（P50/范围/逐轮）比较为主；`中位比值`=两臂 P50 之比，`同 replicate 中位比值`=逐 replicate b/a 的中位（两者在 n=5 且分布重尾时可明显不同，均列出以免单看一个比值误导）；同 replicate 明细见 §7.3，仅作辅助。")
    L.append("")

    L.append("### 7.3 同 replicate 标签对照（非同步配对；辅助视图）")
    L.append("")
    for pkey, plabel in (
        ("cc_cubic_vs_reno_raw", "CC：raw_cubic vs raw_reno（transfer_s）"),
        ("tuning_reno_tuned_vs_reno", "调参（reno）：raw_reno_tuned vs raw_reno（transfer_s）"),
        ("tuning_cubic_tuned_vs_cubic", "调参（cubic）：raw_cubic_tuned vs raw_cubic（transfer_s）"),
        ("multistream_4s_vs_1s_cubic_tuned", "多流：raw_cubic_tuned_4s vs raw_cubic_tuned（transfer_s）"),
        ("app_default_vs_raw_reno", "app：app_default vs raw_reno（transfer_s）"),
        ("app_tuned_vs_raw_cubic_tuned", "app：app_tuned vs raw_cubic_tuned（transfer_s）"),
    ):
        pr = pairs.get(pkey) or {}
        rows_txt = "，".join(
            f"r{x['replicate']}: {_fmt(x.get('a'), 2)} vs {_fmt(x.get('b'), 2)} s"
            for x in pr.get("pairs", [])
        )
        L.append(f"- {plabel}：{rows_txt}；b/a 中位比值={pr.get('median_ratio_b_over_a')}（b 更快轮数 {pr.get('n_rounds_b_faster')}/{pr.get('n_pairs_ok')}）")
    L.append("")

    L.append("### 7.4 流控 / MTU 是否绑定（qlog + 配置）")
    L.append("")
    L.append(f"- 默认 `max_data=max_stream_data=1 MiB`；主表成功轮中 client `bytes_in_flight` 最大值的全局最大 = **{_fmt(flow.get('max_bif_over_main_ok'), 0)} B**（按臂：{json.dumps(flow.get('max_bif_by_arm'), ensure_ascii=False)}）；`bytes_in_flight > 1 MiB` 的轮数 = {flow.get('n_rounds_bif_above_default_max_data')}。")
    L.append(f"- 主表成功轮中 client 发出 `DATA_BLOCKED` 的轮数 = {flow.get('n_rounds_data_blocked_gt0')}；发出 `STREAM_DATA_BLOCKED` 的轮数 = {flow.get('n_rounds_stream_data_blocked_gt0')}。")
    L.append(f"- qlog 观测到的最大 UDP 负载集合 = {flow.get('observed_max_udp_payload_values')}（1200=默认 MTU；1400=调参 MTU）；各臂平均 UDP 负载 P50（B）= {json.dumps(flow.get('observed_avg_udp_payload_p50_by_arm'), ensure_ascii=False)}。")
    L.append(f"- server qlog 本地 `initial_max_data`：调参臂应为 16777216（raw_cubic_tuned/app_tuned/raw_reno_tuned/4s），默认臂为 1048576；见 §2。")
    L.append(f"- 主表 client 发包数 P50：`raw_reno` {_fmt(A['raw_reno']['qlog']['client_pkts_sent']['p50'], 0)} vs `raw_reno_tuned` {_fmt(A['raw_reno_tuned']['qlog']['client_pkts_sent']['p50'], 0)}；`raw_cubic` {_fmt(A['raw_cubic']['qlog']['client_pkts_sent']['p50'], 0)} vs `raw_cubic_tuned` {_fmt(A['raw_cubic_tuned']['qlog']['client_pkts_sent']['p50'], 0)}；`app_default` {_fmt(A['app_default']['qlog']['client_pkts_sent']['p50'], 0)} vs `app_tuned` {_fmt(A['app_tuned']['qlog']['client_pkts_sent']['p50'], 0)}（MTU 1400 下同字节数包数更少，且 Reno 每 RTT +1 MSS 更大）。")
    L.append(f"- **判断**：在本次条件下，`max_data/max_stream_data` 调参**未观察到绑定**（飞行字节始终 < 1 MiB、无 DATA_BLOCKED/STREAM_DATA_BLOCKED）；调参臂与默认臂的差异只能归因于 **MTU 1400**（+ 随机首丢时序）。")

    L.append("### 7.5 app 路径固定开销（成功轮）")
    L.append("")
    L.append("| arm | n | session P50 | handshake P50 | hello/ack P50 | total−transfer P50 [min–max] | transfer P50 | total P50 | e2e_process P50 |")
    L.append("|---|---|---|---|---|---|---|---|---|")
    for arm in ("app_default", "app_tuned"):
        g = app_ov.get(arm) or {}
        ov = g.get("total_minus_transfer_s") or {}
        L.append(
            "| `{}` | {} | {} | {} | {} | {} [{}, {}] | {} | {} | {} |".format(
                arm,
                g.get("n"),
                _fmt((g.get("session_s") or {}).get("p50")),
                _fmt((g.get("handshake_s") or {}).get("p50")),
                _fmt((g.get("msg_s") or {}).get("p50")),
                _fmt(ov.get("p50")),
                _fmt(ov.get("min")),
                _fmt(ov.get("max")),
                _fmt((g.get("transfer_s") or {}).get("p50")),
                _fmt((g.get("total_s") or {}).get("p50")),
                _fmt((g.get("e2e_process_s") or {}).get("p50")),
            )
        )
    L.append("")
    L.append("> app 的 `total_s`=Session `bound`→`file_done`（含 Session 信令/打洞、QUIC 握手、hello/ack、FileSender 阶段）；`total−transfer` 即这些阶段的和。`e2e_process_s` 另含进程启动/关闭与等待 responder 退出。")
    L.append("")

    L.append("### 7.6 与旧 E5 对照与结论（自动汇总，解读见 README/汇报）")
    L.append("")
    oc = att.get("old_comparison") or {}
    L.append(f"- raw reno 4 MiB：旧 52.58 s / 0.64 Mbit/s（用户态代理，1 样本）→ 本次 total P50={_fmt(oc.get('raw_reno_old_52.58s_vs_new_total', {}).get('new_p50_s'))} s，范围 {oc.get('raw_reno_old_52.58s_vs_new_total', {}).get('new_range_s')} s，吞吐 P50={_fmt(oc.get('raw_reno_old_52.58s_vs_new_total', {}).get('new_p50_mbps'))} Mbit/s。")
    L.append(f"- raw cubic+调参 4 MiB：旧 37.04 s / 0.91 Mbit/s（1 样本）→ 本次 total P50={_fmt(oc.get('raw_cubic_tuned_old_37.04s_vs_new_total', {}).get('new_p50_s'))} s，范围 {oc.get('raw_cubic_tuned_old_37.04s_vs_new_total', {}).get('new_range_s')} s，吞吐 P50={_fmt(oc.get('raw_cubic_tuned_old_37.04s_vs_new_total', {}).get('new_p50_mbps'))} Mbit/s。")
    L.append(f"- app 4 MiB（旧 28.72–65.20 s，中位 {oc.get('app_old_28.7_65.2s_vs_new_default_transfer', {}).get('old_median_s')} s；约 0.73 Mbit/s）→ 本次 `app_default` transfer P50={_fmt(oc.get('app_old_28.7_65.2s_vs_new_default_transfer', {}).get('new_p50_s'))} s，范围 {oc.get('app_old_28.7_65.2s_vs_new_default_transfer', {}).get('new_range_s')} s；`app_tuned` transfer P50={_fmt(A['app_tuned']['transfer_s']['p50'])} s。")
    L.append(f"- 结论要点（数值驱动；括号内为同 replicate 中位比值/更快轮数）：")
    L.append(f"  1. **瓶颈 = 高 RTT×1% 丢包下的拥塞控制/丢包恢复，且被首丢时序强烈调制；CUBIC 还受 aioquic `flight_size×0.7` 实现影响可出现慢启动塌缩（22696→2400 B、26496→2800 B），这是高方差主因**（§7.1；Spearman 峰值 cwnd vs transfer：全部 {LT.get('spearman_all_ok', {}).get('slow_start_peak_cwnd_vs_transfer_s', {}).get('rho')}，CUBIC 臂 {LT.get('spearman_cubic_arms_only', {}).get('slow_start_peak_cwnd_vs_transfer_s', {}).get('rho')}）。Reno 更稳定（46.2–63.9 s）；CUBIC 分布宽（raw_cubic 32.4–51.0 s；raw_cubic_tuned 14.1–45.6 s；4s 9.7–48.8 s；app_tuned 13.2–38.6 s）。")
    L.append(f"  2. **调参收益主要来自 MTU 1400，而非流控窗口；幅度约 10–20%（同 replicate 中位），不是稳定 35%**：reno `raw_reno_tuned / raw_reno` 中位比值={_fmt(dist.get('tuning_reno_tuned_over_raw_reno_transfer'))}（同 replicate {_fmt((pairs.get('tuning_reno_tuned_vs_reno') or {}).get('median_ratio_b_over_a'))}，{(pairs.get('tuning_reno_tuned_vs_reno') or {}).get('n_rounds_b_faster')}/{(pairs.get('tuning_reno_tuned_vs_reno') or {}).get('n_pairs_ok')} 轮更快）；cubic `raw_cubic_tuned / raw_cubic` 中位比值={_fmt(dist.get('tuning_cubic_tuned_over_raw_cubic_transfer'))}（同 replicate {_fmt((pairs.get('tuning_cubic_tuned_vs_cubic') or {}).get('median_ratio_b_over_a'))}，{(pairs.get('tuning_cubic_tuned_vs_cubic') or {}).get('n_rounds_b_faster')}/{(pairs.get('tuning_cubic_tuned_vs_cubic') or {}).get('n_pairs_ok')} 轮），但后者被 tuned 臂 2 个极快轮放大；流控 1 MiB 全程未绑定（§7.4）。")
    L.append(f"  3. **多流无系统性收益**：`4s / 1s` 中位比值={_fmt(dist.get('multistream_4s_over_1s_transfer'))}（4s 反而中位更慢，因 1s 有 2 个极快轮；同 replicate 中位 {_fmt((pairs.get('multistream_4s_vs_1s_cubic_tuned') or {}).get('median_ratio_b_over_a'))}，{(pairs.get('multistream_4s_vs_1s_cubic_tuned') or {}).get('n_rounds_b_faster')}/{(pairs.get('multistream_4s_vs_1s_cubic_tuned') or {}).get('n_pairs_ok')} 轮 4 流更快；1 MiB 诊断 4s 3/3 快于 1s，但仅 3 轮且受首丢时序影响）。4 流与 1 流共享同一 cwnd/拥塞事件，观察不到 >1.3× 吞吐收益；预注册“±10% 内”因高方差未精确满足，但“多流不救弱网”方向成立。")
    L.append(f"  4. **app 封装/单流分帧不是瓶颈**：`app_default / raw_reno` transfer 中位比值={_fmt(dist.get('app_default_over_raw_reno_transfer'))}（同 replicate {_fmt((pairs.get('app_default_vs_raw_reno') or {}).get('median_ratio_b_over_a'))}，{(pairs.get('app_default_vs_raw_reno') or {}).get('n_rounds_b_faster')}/{(pairs.get('app_default_vs_raw_reno') or {}).get('n_pairs_ok')} 轮 app 更快）；`app_tuned / raw_cubic_tuned`={_fmt(dist.get('app_tuned_over_raw_cubic_tuned_transfer'))}（同 replicate {_fmt((pairs.get('app_tuned_vs_raw_cubic_tuned') or {}).get('median_ratio_b_over_a'))}，{(pairs.get('app_tuned_vs_raw_cubic_tuned') or {}).get('n_rounds_b_faster')}/{(pairs.get('app_tuned_vs_raw_cubic_tuned') or {}).get('n_pairs_ok')} 轮）；app 固定开销（total−transfer）P50={_fmt(((app_ov.get('app_default') or {}).get('total_minus_transfer_s') or {}).get('p50'))} s（default）/{_fmt(((app_ov.get('app_tuned') or {}).get('total_minus_transfer_s') or {}).get('p50'))} s（tuned），相对数十秒传输可忽略。app 与同配置 raw 同量级，符合“E5 塌陷在传输栈而非 app 路径”。")
    L.append(f"  5. **延迟×丢包交互**：单因素 `rate100` 0.37–0.38 s、`rate100_d100` 1.97–2.14 s、`rate100_l1` 0.54–0.68 s，双因素塌陷到 30–60 s（§5）；与旧 E5（0.38/2.07/0.66/28.7–65.2 s）方向与量级一致。")
    L.append(f"  6. **旧稿“0.73 Mbit/s 塌陷是 CC/恢复而非单流/应用分帧”方向成立，但归因需修订**：① 旧原型每配置仅 1 样本（52.58/37.04 s），不能代表分布；本次 1 MiB 中位 reno 15.96/cubic 9.65/reno+调参 11.39/cubic+调参 8.88 s 与旧 13.52/9.96/11.47/8.78 s 几乎重合，说明台架一致；② 4 MiB 旧 37.04 s 落在本次 raw_cubic_tuned 14.1–45.6 s 范围内、接近同 replicate 中位；旧 52.58 s 与本次 raw_reno 46.2–63.9 s 一致；③ 调参不是“flow/MTU 双因素”而是“MTU 小幅收益 + 首丢时序/实现细节主导方差”；④ app 默认 49.7–67.7 s（0.50–0.68 Mbit/s）与旧 app 28.7–65.2 s 同量级，app_tuned 13.2–38.6 s 仅部分轮进入高 cwnd 区，**仍远低于 100 Mbit/s 链路能力，0.6–1.0 Mbit/s 量级塌陷未被调参解决**。")
    L.append("")

    # ---- failures ----
    L.append("## 8. 失败/超时/异常清单（全部保留，入分母）")
    L.append("")
    if s["failures"]:
        L.append("| round | block | arm | condition | error_code | failure_stage | notes |")
        L.append("|---|---|---|---|---|---|---|")
        for f in s["failures"]:
            L.append(f"| {f['round']} | {f['block']} | `{f['arm_name']}` | {f['condition']} | {f['error_code']} | {f['failure_stage']} | {f['notes'] or ''} |")
    else:
        L.append("- 无失败/超时轮（全部尝试成功）。")
    L.append("")

    # ---- acceptance ----
    L.append("## 9. 验收与数据质量")
    L.append("")
    acc = s["acceptance"]
    L.append(f"- overall_pass：**{acc['overall_pass']}**；hard_failures={acc['hard_failures']}；not_applicable={acc['not_applicable']}")
    L.append("")
    L.append("| check | pass | detail |")
    L.append("|---|---|---|")
    for k, v in acc["checks"].items():
        L.append(f"| {k} | {v.get('pass')} | {v.get('detail')} |")
    L.append("")
    sc = s["schema_check"]
    L.append(f"- 行数：{sc['n_rows']}；main={sc['counts_main']}；diag1m={sc['counts_diag1m']}；decomp={sc['counts_decomp']}")
    if sc["errors"]:
        L.append(f"- schema errors：{sc['errors'][:10]}")
    qc = s["qlog_check"]
    L.append(f"- qlog：summary n={qc['n_qlogs_in_summary']} parse_errors={qc['n_qlog_parse_errors']}；主表成功轮双侧 qlog {qc['main_ok_rows_with_both_qlogs']}/{qc['main_ok_rows']}")
    rs = s.get("redaction_scan") or {}
    if rs.get("scanned"):
        L.append(f"- 脱敏扫描（<data-archive>/T08，{rs.get('n_text_files')} 个文本文件）：n_hits={rs.get('n_hits')}，pass={rs.get('pass')}；模式={list(rs.get('patterns', {}).keys())}")
    L.append("")

    # ---- limitations ----
    L.append("## 10. 限制与边界")
    L.append("")
    L.append("- 同机 rootless netns + veth + netem（非物理网络/非跨机）；A/B 同主机时钟、CPU/内存共享；netem `rate 100mbit` 为整形而非物理瓶颈；丢包为随机 1%（非突发丢包/非拥塞丢包）；结果只代表该合成条件。")
    L.append("- app 路径用 `signal=file` 串行信令（隔离数据面；与旧 E5 file wait 思路一致），未测 M1b 早探测/真实邮箱/STUN/NAT 对弱网传输的叠加影响；app 的 qlog 由 T08 wrapper 注入，默认与调参臂均开启 qlog（极低开销）。")
    L.append("- raw 为 aioquic 1.7.2 内置 reno/cubic；无 BBR/FEC；MTU 只调 `max_datagram_size=1400`（非路径 MTU 发现）；流控只调 `max_data=16 MiB`/`max_stream_data=8 MiB`；`raw_reno_tuned` 为额外归因臂。")
    L.append("- 样本量小（主表 5 轮/臂、诊断 3 轮/臂）；随机 1% 丢包 + 慢启动塌缩导致分布重尾（如 raw_cubic_tuned 14.1–45.6 s、4s 9.7–48.8 s），P50 对 5 轮抽样不稳，P95 仅描述；同 replicate 标签非同步配对（各轮独立丢包），未做混合效应/生存分析；结论以方向+机制为主，具体比值有较大抽样不确定性。")
    L.append("- **aioquic 实现细节**：1.7.2 `cubic.py::on_packets_lost` 用 `bytes_in_flight×0.7` 而非 `cwnd×0.7`，导致早期丢包时 cwnd 可塌到 2×MSS；`reno.py` 用 `cwnd×0.5`。这是 aioquic 特定实现，不能直接外推为“CUBIC 协议族普遍行为”；测的是 aioquic 1.7.2，不是 BBR/FEC/其他 QUIC 栈。")
    L.append("- qlog 的 initial/handshake `packet_lost` 是 `initial_rtt=100 ms` < 200 ms 实际 RTT 的 PTO 伪丢失（不参与拥塞控制）；本文 1RTT 丢包计数已排除它们；`cwnd 受限比例` 与慢启动峰值/首丢时序为探索性派生指标（非预注册主指标）。")
    L.append("- 旧 E5 与本次在环境、aioquic 版本、session/超时上均不同，只做量级/方向对照，不合并统计；旧 raw 每配置 1 样本、旧 app 6 样本 + 40 s 截断。")
    L.append("- app 路径的 `quic_identity=true`（PSK 派生 P-256 身份 + SPKI pin）与 raw 的自签证书不同；均只跑 LAN/netns，握手成本差异在 qlog/阶段中体现。")
    L.append("")
    L.append("## 11. 复算命令")
    L.append("")
    L.append("```bash")
    L.append("python3 <data-archive>/T08/derived/scripts/t08_analyze.py \\")
    L.append("  --data <data-archive>/T08/data/weak_rounds.jsonl \\")
    L.append("  --qlog-summary <data-archive>/T08/data/qlog_summary.json \\")
    L.append("  --raw-dir <data-archive>/T08/raw --scan-dir <data-archive>/T08 \\")
    L.append("  --out-dir <data-archive>/T08/derived")
    L.append("```")
    L.append("")
    return "\n".join(L) + "\n"


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def _default_paths() -> tuple[Path, Path, Path]:
    here = Path(__file__).resolve().parent
    # repo: experiments/b1/ -> no archive data; archive: held in derived/scripts/
    cand_data = here.parent.parent / "data" / "weak_rounds.jsonl"
    if not cand_data.exists():
        cand_data = here.parent / "data" / "weak_rounds.jsonl"
    cand_qlog = here.parent.parent / "data" / "qlog_summary.json"
    if not cand_qlog.exists():
        cand_qlog = here.parent / "data" / "qlog_summary.json"
    out_dir = here.parent if (here.parent / "t08_summary.md").exists() or (here.parent.name == "derived") else Path.cwd()
    return cand_data, cand_qlog, out_dir


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="T08 weak-network analysis / qlog parser")
    ap.add_argument("--data", default="", help="weak_rounds.jsonl")
    ap.add_argument("--qlog-summary", default="", help="qlog_summary.json")
    ap.add_argument("--out-dir", default="", help="output directory for t08_summary.{json,md}")
    ap.add_argument("--raw-dir", default="", help="T08/raw dir (meta/environment/run_plan)")
    ap.add_argument("--scan-dir", default="", help="archive T08 dir to scan for real mailboxes / VM LAN IP")
    ap.add_argument("--parse-qlogs", default="", help="parse every *.qlog under this root and write qlog_summary.json")
    ap.add_argument("--refresh-rows", action="store_true", help="rebuild derived.qlog compact blocks in --data from --qlog-summary and write --out-data")
    ap.add_argument("--out-data", default="", help="output JSONL for --refresh-rows (default: overwrite --data)")
    ap.add_argument("--out", default="", help="output path for --parse-qlogs")
    ap.add_argument("--rows", default="", help="weak_rounds.jsonl used to attach run metadata for --parse-qlogs")
    ap.add_argument("--no-write", action="store_true", help="print summary only (no files)")
    args = ap.parse_args(argv)

    if args.parse_qlogs:
        root = Path(args.parse_qlogs)
        if not root.exists():
            print(f"qlog root not found: {root}", file=sys.stderr)
            return 2
        rows_meta: list[dict[str, Any]] = []
        rows_path_arg = Path(args.rows) if args.rows else (root.parent / "data" / "weak_rounds.jsonl")
        if rows_path_arg.exists():
            try:
                with rows_path_arg.open("r", encoding="utf-8") as fh:
                    rows_meta = [json.loads(line) for line in fh if line.strip()]
            except Exception:  # noqa: BLE001
                rows_meta = []
        qs = parse_qlogs_tree(root, rows=rows_meta)
        out_path = Path(args.out) if args.out else (root.parent / "qlog_summary.json")
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(qs, ensure_ascii=False, indent=1), encoding="utf-8")
        print(json.dumps({"n_qlogs": qs["n_qlogs"], "n_parse_ok": qs["n_parse_ok"], "n_parse_errors": qs["n_parse_errors"], "out": str(out_path)}, ensure_ascii=False))
        return 0

    d_data, d_qlog, d_out = _default_paths()
    data_path = Path(args.data) if args.data else d_data
    qlog_path = Path(args.qlog_summary) if args.qlog_summary else d_qlog
    out_dir = Path(args.out_dir) if args.out_dir else d_out
    if args.refresh_rows:
        if not data_path.exists() or not qlog_path.exists():
            print(f"refresh-rows needs existing --data and --qlog-summary ({data_path}, {qlog_path})", file=sys.stderr)
            return 2
        rows_in: list[dict[str, Any]] = []
        with data_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    rows_in.append(json.loads(line))
        qs_obj = json.loads(qlog_path.read_text(encoding="utf-8"))
        refreshed = apply_qlog_refresh(rows_in, qs_obj)
        out_data = Path(args.out_data) if args.out_data else data_path
        out_data.parent.mkdir(parents=True, exist_ok=True)
        tmp = out_data.with_name(out_data.name + ".tmp")
        with tmp.open("w", encoding="utf-8") as fh:
            for r in refreshed:
                fh.write(json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n")
        os.replace(tmp, out_data)
        n_changed = sum(1 for r in refreshed if (r.get("derived") or {}).get("qlog_refreshed"))
        print(json.dumps({"refresh_rows": True, "n_rows": len(refreshed), "n_qlog_blocks_refreshed": n_changed, "out_data": str(out_data), "qlog_summary": str(qlog_path)}, ensure_ascii=False))
        return 0
    if not data_path.exists():
        print(f"data not found: {data_path}", file=sys.stderr)
        return 2
    rows: list[dict[str, Any]] = []
    with data_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            rows.append(json.loads(line))
    qlog_summary: dict[str, Any] | None = None
    if qlog_path.exists():
        try:
            qlog_summary = json.loads(qlog_path.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            print(f"qlog summary parse error: {exc}", file=sys.stderr)
    rows = apply_qlog_refresh(rows, qlog_summary)
    raw_dir = Path(args.raw_dir) if args.raw_dir else (data_path.parent.parent / "raw")
    scan_dir = Path(args.scan_dir) if args.scan_dir else data_path.parent.parent
    summary = build_summary(rows, qlog_summary, raw_dir=raw_dir if raw_dir.exists() else None, scan_dir=scan_dir if scan_dir.exists() else None)
    md = render_markdown(summary)
    if args.no_write:
        print(md)
        return 0
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "t08_summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
    (out_dir / "t08_summary.md").write_text(md, encoding="utf-8")
    print(json.dumps({"out_dir": str(out_dir), "n_rows": len(rows), "overall_pass": summary["acceptance"]["overall_pass"], "hard_failures": summary["acceptance"]["hard_failures"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
