#!/usr/bin/env python3
"""M1b slow-path simulator: real Session + real QUIC handoff over a local UDP proxy.

Motivation
----------
In the T02 ``cloud_to_home`` optional arm (126 initiator -> 163 responder over a
slow cloud->home path), the M1b responder pre-probe grace of 0.8 s was too
short and the ``early_but_fallback`` race exhausted A's 8 s message timeout
(``E_MSG_TIMEOUT`` in round 3; 21 P1 datagrams in round 1).  This script
reproduces that regime on localhost *without real mailboxes, STUN, or any
external network*:

* **Signalling** uses real :class:`p2p.signal.file.FileChannel` files in a
  per-round shared directory.  Candidate visibility is delayed at the receiver
  to emulate hop1 (A's candidate mail visible to B, 5-6 s) and hop2 (B's
  candidate mail visible to A, ~1.5 s); the receiver also models the IMAP poll
  blocking time (``--a-poll-block`` / ``--b-poll-block``).
* **Data plane** uses a user-space UDP relay (``UdpProxy``) with per-direction
  one-way delay, jitter, independent/burst/blackout loss and an optional
  forced pre-probe miss (``--force-fallback``).  It carries both P1/P2P2 probes
  and real QUIC datagrams.
* **Sessions** are real :class:`p2p.session.Session` threads.  Each side starts
  its real QUIC handoff (:func:`remote_probe._run_handoff`) *immediately* when
  its own Session returns, so A's early handoff client and B's fallback / slow
  server race exactly as in T02 (instead of running both sessions to completion
  before starting QUIC).
* **A/B socket addresses**: each session binds a private real port
  (``A_real`` / ``B_real`` via a ``bind_udp`` override) while advertising a
  proxy public port (A advertises ``PA``; B advertises ``PB``).  The proxy uses
  two sockets, each both ingress for one direction and egress for the other:

      A_real --(to PB)--> PB recv --(from PA)--> B_real   # B sees source PA
      B_real --(to PA)--> PA recv --(from PB)--> A_real   # A sees source PB

  Hence A sees the peer source as ``PB`` (B's advertised candidate) and B sees
  ``PA`` (A's candidate): the same source/candidate mapping as a real NAT, and
  neither side ever sees its own advertised candidate as the source (so the
  ``avoid`` sets in ``Session``/``punch`` behave normally).

Outputs
-------
``<out-dir>/rounds.jsonl`` (one record per attempt, retained even on failure),
``<out-dir>/summary.json``, ``<out-dir>/summary.md``, ``<out-dir>/config.json``
and per-round logs (``logs/<run_id>/A.jsonl``, ``B.jsonl``, ``proxy.jsonl``).
Round records are compatible with
``<data-archive>/<new-experiment-data>/schemas/new_round_record.schema.json`` and carry
the fields requested by the stage-0 task (``counters``/``timestamps``/
``derived`` plus top-level convenience fields).

Safety
------
No SMTP/IMAP/WAN traffic: ``stun_servers=()``, ``signal=file``, all sockets
bind ``127.0.0.1`` and the only sockets opened are the two real UDP sockets,
two proxy sockets and local files.  The PSK is generated per round and never
written to outputs.

Usage examples
--------------
Baseline (pre-fix c3738a6, grace 0.8):
    .venv/bin/python experiments/b1/m1b_slowpath_sim.py \
        --arm both --rounds 24 --out-dir /tmp/m1b_sim_baseline \
        --m1b-grace 0.8 --m1b-grace-max 0.8 --m1b-grace-adaptive off \
        --message-timeout 8 --m1b-probe-interval 0.1

Post-fix (working tree, adaptive grace; note 1.5/2.5):
    .venv/bin/python experiments/b1/m1b_slowpath_sim.py \
        --arm both --rounds 24 --out-dir /tmp/m1b_sim_fixed \
        --m1b-grace 1.5 --m1b-grace-max 2.5 --m1b-probe-interval 0.2 \
        --stun-rtt-ms 300 --message-timeout 8

Forced fallback (no pre-probe reply; verifies fallback cost and 0 timeouts):
    .venv/bin/python experiments/b1/m1b_slowpath_sim.py \
        --arm M1b_one_delivery --rounds 20 --out-dir /tmp/m1b_sim_forcefallback \
        --force-fallback
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import dataclasses
import hashlib
import heapq
import json
import math
import os
import random
import re
import select
import shutil
import socket
import statistics as st
import sys
import threading
import time
import traceback
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# repo / import setup: always run the p2p + remote_probe code of *this* tree
# ---------------------------------------------------------------------------
SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
for _p in (str(REPO_ROOT), str(SCRIPT_DIR)):
    if _p in sys.path:
        sys.path.remove(_p)
    sys.path.insert(0, _p)

import p2p  # noqa: E402
import p2p.session as p2p_session  # noqa: E402
import remote_probe as rp  # noqa: E402
from p2p.config import Config  # noqa: E402
from p2p.signal.file import FileChannel  # noqa: E402

EXP_ID = "T02_M1b_slowpath_sim"
TOPOLOGY = "cloud_to_home_sim"
ARMS = ("S0_serial", "M1b_one_delivery")
ALLOWED_ARMS = ARMS + ("both",)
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
# Required top-level fields (task + schema + lead clarification).
REQUIRED_FIELDS = (
    "exp_id",
    "round",
    "arm",
    "topology",
    "ok",
    "ts_utc",
    "run_id",
    "failure_stage",
    "error_code",
    "e2e_s",
    "a_bound",
    "b_bound",
    "a_quic_connected",
    "b_handoff_ready",
    "emails_sent",
    "m1b_hit",
    "m1b_fallback",
    "m1b_hit_via",
    "early_used",
    "grace_effective_s",
    "hello_retries",
    "ack_retries",
    "p1_stats",
    "error",
    "elapsed_s",
    "timestamps",
    "counters",
    "derived",
)

# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + f".{int((time.time() % 1) * 1000):03d}Z"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _stable_rng(*parts: Any) -> random.Random:
    digest = hashlib.sha256("|".join(str(p) for p in parts).encode("utf-8")).digest()
    return random.Random(int.from_bytes(digest[:8], "big"))


def quantile(xs: list[float], p: float) -> float | None:
    """Linear-interpolation quantile (numpy default), matching analyze.py."""
    if not xs:
        return None
    ys = sorted(float(x) for x in xs)
    n = len(ys)
    if n == 1:
        return ys[0]
    h = (n - 1) * p
    lo = int(math.floor(h))
    hi = min(lo + 1, n - 1)
    return ys[lo] + (ys[hi] - ys[lo]) * (h - lo)


def summarize_values(xs: list[float]) -> dict[str, Any]:
    vals = [float(x) for x in xs if x is not None]
    if not vals:
        return {"n": 0, "min": None, "p50": None, "p95": None, "p99": None, "max": None, "mean": None}
    return {
        "n": len(vals),
        "min": round(min(vals), 6),
        "p50": round(quantile(vals, 0.50), 6),
        "p95": round(quantile(vals, 0.95), 6),
        "p99": round(quantile(vals, 0.99), 6),
        "max": round(max(vals), 6),
        "mean": round(st.fmean(vals), 6),
    }


def wilson(k: int, n: int, z: float = 1.959963984540054) -> list[float] | None:
    if n <= 0:
        return None
    p = k / n
    denom = 1.0 + z * z / n
    center = (p + z * z / (2.0 * n)) / denom
    half = z * math.sqrt(p * (1.0 - p) / n + z * z / (4.0 * n * n)) / denom
    return [round(max(0.0, center - half), 6), round(min(1.0, center + half), 6)]


def _safe_float(value: Any) -> float | None:
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def code_info() -> dict[str, Any]:
    """Identify the p2p/remote_probe tree actually imported + archive provenance."""
    commit = ""
    dirty = False
    try:
        import subprocess

        commit = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=REPO_ROOT, capture_output=True, text=True, timeout=10
        ).stdout.strip()
        status = subprocess.run(
            ["git", "status", "--porcelain", "--untracked-files=no", "--", "p2p"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=10,
        ).stdout
        dirty = bool(status.strip())
    except Exception:  # noqa: BLE001
        pass
    origin_file = REPO_ROOT / ".m1b_sim_origin"
    origin = ""
    if origin_file.is_file():
        try:
            origin = origin_file.read_text(encoding="utf-8").strip()
        except OSError:
            origin = ""
    marker_commit = ""
    for line in origin.splitlines():
        if line.startswith("commit="):
            marker_commit = line.split("=", 1)[1].strip()
    digest = hashlib.sha256()
    files: list[tuple[str, Path]] = []
    for sub in ("p2p", "experiments/b1"):
        base = REPO_ROOT / sub
        if not base.exists():
            continue
        for path in sorted(base.rglob("*.py")):
            if "__pycache__" in path.parts:
                continue
            rel = path.relative_to(REPO_ROOT).as_posix()
            if sub == "experiments/b1" and path.name == "m1b_slowpath_sim.py":
                continue
            files.append((rel, path))
    for rel, path in files:
        try:
            digest.update(rel.encode("utf-8") + b"\0" + hashlib.sha256(path.read_bytes()).digest())
        except OSError:
            continue
    sim_path = SCRIPT_DIR / "m1b_slowpath_sim.py"
    sim_sha = _sha256_file(sim_path) if sim_path.is_file() else ""
    commit_used = commit or marker_commit or "unknown"
    return {
        "repo_root": str(REPO_ROOT),
        "p2p_file": str(Path(p2p.__file__).resolve()),
        "remote_probe_file": str(Path(rp.__file__).resolve()),
        "simulator_path": str(sim_path),
        "simulator_sha256": sim_sha,
        "code_commit": commit_used,
        "code_dirty": dirty,
        "archive_origin": origin,
        "code_digest": digest.hexdigest(),
        "code_digest_short": digest.hexdigest()[:12],
        "code_commit_label": f"{commit_used[:7]}{'+dirty' if dirty else ''}:{digest.hexdigest()[:12]}",
        "n_files": len(files),
    }


# ---------------------------------------------------------------------------
# delayed file channel (real FileChannel files + visibility delay + poll block)
# ---------------------------------------------------------------------------
class DelayedFileChannel:
    """FileChannel-compatible channel whose messages become visible after delay.

    Files are written exactly like :class:`p2p.signal.file.FileChannel` (so the
    real file signal path is exercised), but the receiver ignores envelopes
    until ``envelope.ts + delay_s <= now``.  ``poll_block_s`` models a slow
    IMAP poll / inbox scan at the receiver: each ``recv`` call blocks for that
    long before reading, delaying socket checks on the A early-listen path.
    """

    def __init__(
        self,
        shared_dir: str | Path,
        self_name: str,
        peer_name: str,
        *,
        delay_s: float,
        poll_block_s: float = 0.0,
    ):
        self._base = FileChannel(shared_dir, self_name, peer_name)
        self.shared_dir = str(shared_dir)
        self.self_name = self_name
        self.peer_name = peer_name
        self.delay_s = max(0.0, float(delay_s))
        self.poll_block_s = max(0.0, float(poll_block_s))
        self.root = self._base.root
        self.out = self._base.out
        self.inp = self._base.inp
        self.recv_calls = 0
        self.sent = 0

    def send(self, sid: str, seq: int, blob: bytes) -> None:
        self._base.send(sid, seq, blob)
        self.sent += 1

    def recv(self, sid: str, after: int) -> list[tuple[int, bytes]]:
        self.recv_calls += 1
        if self.poll_block_s > 0:
            time.sleep(self.poll_block_s)
        out: list[tuple[int, bytes]] = []
        now = time.time()
        for path in sorted(self.inp.glob("*.json")):
            try:
                rec = json.loads(path.read_text(encoding="utf-8"))
                seq = int(rec["seq"])
                if seq <= after:
                    continue
                if sid and rec.get("sid") not in ("", sid):
                    continue
                ts = float(rec.get("ts", 0.0))
                if ts + self.delay_s > now:
                    continue
                out.append((seq, base64.b64decode(rec["blob"])))
            except (OSError, ValueError, KeyError, TypeError):
                continue
        out.sort(key=lambda item: item[0])
        return out

    def close(self) -> None:
        return None


# ---------------------------------------------------------------------------
# user-space UDP relay
# ---------------------------------------------------------------------------
def _p1_info(data: bytes) -> tuple[bool, bool]:
    """Return (is_p1, is_reply) for a datagram payload."""
    if data.startswith(b"P2P2") and len(data) >= 45:
        # P2P2 | sid(16) | nonce(16) | ts(8) | flags(1) | lease(8) | tag(16)
        return True, bool(data[44] & 0x01)
    if data.startswith(b"P2P1"):
        return True, False
    return False, False


def _parse_blackout(spec: str | None) -> list[tuple[float, float]]:
    """Parse ``offset_ms:duration_ms[,offset_ms:duration_ms...]`` -> seconds."""
    if not spec:
        return []
    out: list[tuple[float, float]] = []
    for part in str(spec).split(","):
        part = part.strip()
        if not part:
            continue
        try:
            off_s, dur_s = part.split(":", 1)
            start = max(0.0, float(off_s) / 1000.0)
            dur = max(0.0, float(dur_s) / 1000.0)
        except ValueError as exc:
            raise SystemExit(f"bad blackout spec {part!r}; expected offset_ms:duration_ms") from exc
        if dur > 0:
            out.append((start, start + dur))
    return out


class _Impairment:
    """Per-direction data-plane impairment parameters (all seconds)."""

    def __init__(
        self,
        *,
        oneway_s: float,
        jitter_s: float,
        loss: float,
        burst_loss: float,
        burst_duration_s: float,
        large_loss: float,
        large_bytes: int,
        blackouts: list[tuple[float, float]],
    ):
        self.oneway_s = max(0.0, float(oneway_s))
        self.jitter_s = max(0.0, float(jitter_s))
        self.loss = min(1.0, max(0.0, float(loss)))
        self.burst_loss = min(1.0, max(0.0, float(burst_loss)))
        self.burst_duration_s = max(0.0, float(burst_duration_s))
        self.large_loss = min(1.0, max(0.0, float(large_loss)))
        self.large_bytes = max(1, int(large_bytes))
        self.blackouts = list(blackouts)

    def as_dict(self) -> dict[str, Any]:
        return {
            "oneway_ms": round(self.oneway_s * 1000.0, 3),
            "jitter_ms": round(self.jitter_s * 1000.0, 3),
            "loss": round(self.loss, 6),
            "burst_loss": round(self.burst_loss, 6),
            "burst_duration_ms": round(self.burst_duration_s * 1000.0, 3),
            "large_loss": round(self.large_loss, 6),
            "large_bytes": self.large_bytes,
            "blackouts_ms": [[round(a * 1000.0, 3), round(b * 1000.0, 3)] for a, b in self.blackouts],
        }


class UdpProxy(threading.Thread):
    """Two-socket user-space UDP relay with delay/jitter/loss and tracing.

    Sockets:
      * ``a_sock`` bound to ``PA`` (A's advertised candidate): receives B->A
        packets from B_real and transmits A->B packets to B_real.
      * ``b_sock`` bound to ``PB`` (B's advertised candidate): receives A->B
        packets from A_real and transmits B->A packets to A_real.
    """

    def __init__(
        self,
        a_sock: socket.socket,
        b_sock: socket.socket,
        a_real: tuple[str, int],
        b_real: tuple[str, int],
        imp_ab: _Impairment,
        imp_ba: _Impairment,
        *,
        seed: int,
        force_fallback: bool = False,
        force_fallback_mode: str = "replies",
        force_fallback_window_s: float = 0.0,
        round_t0: float = 0.0,
        trace_limit: int = 20000,
    ):
        super().__init__(name="m1b-udp-proxy", daemon=True)
        self.a_sock = a_sock
        self.b_sock = b_sock
        self.a_real = (str(a_real[0]), int(a_real[1]))
        self.b_real = (str(b_real[0]), int(b_real[1]))
        self.imp = {"ab": imp_ab, "ba": imp_ba}
        self.rng = {"ab": _stable_rng("proxy", seed, "ab"), "ba": _stable_rng("proxy", seed, "ba")}
        self.force_fallback = bool(force_fallback)
        self.force_fallback_mode = str(force_fallback_mode)
        self.force_fallback_window_s = max(0.0, float(force_fallback_window_s))
        self.round_t0 = float(round_t0)
        self._stop = threading.Event()
        self._heap: list[tuple[float, int, int, bytes, tuple[str, int], dict[str, Any]]] = []
        self._seq = 0
        self._burst_until = {"ab": 0.0, "ba": 0.0}
        self._pre_start_wall: float | None = None
        self.trace: list[dict[str, Any]] = []
        self._trace_limit = int(trace_limit)
        self.stats: dict[str, Any] = {
            "ab": self._empty_stats(),
            "ba": self._empty_stats(),
            "unexpected": 0,
            "pending_at_stop": 0,
            "started_at": None,
            "stopped_at": None,
        }

    @staticmethod
    def _empty_stats() -> dict[str, Any]:
        return {
            "rx": 0,
            "tx": 0,
            "dropped": 0,
            "bytes_rx": 0,
            "bytes_tx": 0,
            "p1_rx": 0,
            "p1_dropped": 0,
            "p1_tx": 0,
            "large_rx": 0,
            "large_dropped": 0,
            "large_tx": 0,
            "drop_reasons": {},
            "send_errors": 0,
            "bursts_started": 0,
        }

    def _rec(self, direction: str, item: str, reason: str = "") -> None:
        bucket = self.stats[direction]
        bucket[item] = int(bucket.get(item, 0)) + 1
        if reason:
            reasons = bucket["drop_reasons"]
            reasons[reason] = int(reasons.get(reason, 0)) + 1

    def _trace(self, entry: dict[str, Any]) -> None:
        if len(self.trace) < self._trace_limit:
            self.trace.append(entry)

    def _drop(self, direction: str, data: bytes, now_mono: float, now_wall: float, reason: str, meta: dict[str, Any]) -> None:
        self.stats[direction]["dropped"] += 1
        self.stats[direction]["drop_reasons"][reason] = int(
            self.stats[direction]["drop_reasons"].get(reason, 0)
        ) + 1
        if meta["is_p1"]:
            self.stats[direction]["p1_dropped"] += 1
        if meta["large"]:
            self.stats[direction]["large_dropped"] += 1
        self._trace(
            {
                "t": round(now_wall, 6),
                "mono": round(now_mono, 6),
                "rel": round(now_wall - self.round_t0, 6),
                "dir": direction,
                "len": len(data),
                "p1": meta["is_p1"],
                "p1_reply": meta["p1_reply"],
                "quic": meta["quic"],
                "action": "drop",
                "reason": reason,
            }
        )

    def _handle(self, sock: socket.socket, data: bytes, addr: tuple[str, int]) -> None:
        now_mono = time.monotonic()
        now_wall = time.time()
        src = (str(addr[0]), int(addr[1]))
        if sock is self.a_sock:
            if src != self.b_real:
                self.stats["unexpected"] += 1
                return
            direction = "ba"
            out_idx = 1  # send via b_sock (PB) to a_real
            dest = self.a_real
        elif sock is self.b_sock:
            if src != self.a_real:
                self.stats["unexpected"] += 1
                return
            direction = "ab"
            out_idx = 0  # send via a_sock (PA) to b_real
            dest = self.b_real
        else:
            self.stats["unexpected"] += 1
            return

        imp = self.imp[direction]
        rng = self.rng[direction]
        is_p1, is_reply = _p1_info(data)
        meta = {
            "is_p1": is_p1,
            "p1_reply": is_reply,
            "quic": not is_p1,
            "large": len(data) >= imp.large_bytes,
        }
        st_d = self.stats[direction]
        st_d["rx"] += 1
        st_d["bytes_rx"] += len(data)
        if is_p1:
            st_d["p1_rx"] += 1
        if meta["large"]:
            st_d["large_rx"] += 1

        # ---- forced pre-probe miss (fallback verification) ----------------
        if self.force_fallback:
            if direction == "ba" and is_p1 and not is_reply:
                if self._pre_start_wall is None:
                    self._pre_start_wall = now_wall
            in_window = (
                self._pre_start_wall is not None
                and now_wall < self._pre_start_wall + self.force_fallback_window_s
            )
            if in_window:
                if direction == "ab" and is_p1 and is_reply and self.force_fallback_mode in ("replies", "both"):
                    self._drop(direction, data, now_mono, now_wall, "force_fallback_reply", meta)
                    return
                if direction == "ba" and is_p1 and not is_reply and self.force_fallback_mode in ("probes", "both"):
                    self._drop(direction, data, now_mono, now_wall, "force_fallback_probe", meta)
                    return

        # ---- deterministic blackout windows (relative to round_t0) --------
        rel = now_wall - self.round_t0
        for start, end in imp.blackouts:
            if start <= rel < end:
                self._drop(direction, data, now_mono, now_wall, "blackout", meta)
                return

        # ---- time-based burst blackout (stateful, seeded) ------------------
        if now_mono < self._burst_until[direction]:
            self._drop(direction, data, now_mono, now_wall, "burst", meta)
            return
        if imp.burst_loss > 0 and rng.random() < imp.burst_loss:
            self._burst_until[direction] = now_mono + max(imp.burst_duration_s, 1e-6)
            st_d["bursts_started"] += 1
            self._drop(direction, data, now_mono, now_wall, "burst", meta)
            return

        # ---- independent loss (large-packet extra then base) -------------
        if imp.large_loss > 0 and meta["large"] and rng.random() < imp.large_loss:
            self._drop(direction, data, now_mono, now_wall, "large_loss", meta)
            return
        if imp.loss > 0 and rng.random() < imp.loss:
            self._drop(direction, data, now_mono, now_wall, "loss", meta)
            return

        # ---- schedule delivery with one-way delay + uniform jitter --------
        delay = imp.oneway_s
        if imp.jitter_s > 0:
            delay += rng.uniform(0.0, imp.jitter_s)
        deliver_mono = now_mono + delay
        self._seq += 1
        heapq.heappush(self._heap, (deliver_mono, self._seq, out_idx, data, dest, {"dir": direction, "t": now_wall, "len": len(data), "is_p1": is_p1, "large": meta["large"]}))
        self._trace(
            {
                "t": round(now_wall, 6),
                "mono": round(now_mono, 6),
                "rel": round(rel, 6),
                "dir": direction,
                "len": len(data),
                "p1": is_p1,
                "p1_reply": is_reply,
                "quic": not is_p1,
                "action": "deliver",
                "delay_ms": round(delay * 1000.0, 3),
                "deliver_rel": round(rel + delay, 6),
            }
        )

    def run(self) -> None:
        socks = [self.a_sock, self.b_sock]
        self.stats["started_at"] = time.time()
        while not self._stop.is_set():
            now = time.monotonic()
            while self._heap and self._heap[0][0] <= now:
                _deliver, _seq, out_idx, data, dest, meta = heapq.heappop(self._heap)
                out_sock = socks[out_idx]
                try:
                    out_sock.sendto(data, dest)
                except OSError:
                    self.stats[meta["dir"]]["send_errors"] += 1
                    continue
                bucket = self.stats[meta["dir"]]
                bucket["tx"] += 1
                bucket["bytes_tx"] += len(data)
                if meta["is_p1"]:
                    bucket["p1_tx"] += 1
                if meta["large"]:
                    bucket["large_tx"] += 1
            timeout = 0.005
            if self._heap:
                timeout = max(0.0, min(timeout, self._heap[0][0] - time.monotonic()))
            try:
                ready, _, _ = select.select(socks, [], [], timeout)
            except (OSError, ValueError):
                break
            for sock in ready:
                while True:
                    try:
                        data, addr = sock.recvfrom(65535)
                    except (BlockingIOError, InterruptedError):
                        break
                    except OSError:
                        break
                    self._handle(sock, data, addr)
        self.stats["pending_at_stop"] = len(self._heap)
        self.stats["stopped_at"] = time.time()

    def stop(self) -> None:
        self._stop.set()


# ---------------------------------------------------------------------------
# Session subclass + socket binding override
# ---------------------------------------------------------------------------
class SimSession(p2p_session.Session):
    """Session whose signalling channel is delayed file I/O and whose RTT can be injected."""

    def __init__(
        self,
        cfg: Config,
        *,
        channel_factory,
        stun_rtt_s: float | None = None,
    ):
        super().__init__(cfg)
        self._sim_channel_factory = channel_factory
        self._sim_stun_rtt_s = stun_rtt_s
        self.gui = True

    def _channel(self):
        return self._sim_channel_factory()

    def _collect_candidates(self) -> None:
        super()._collect_candidates()
        if self._sim_stun_rtt_s is not None:
            # The simulator has no real STUN (stun_servers=()); inject the
            # configured path RTT so adaptive grace can use it on new code.
            self.stun_rtt_s = float(self._sim_stun_rtt_s)
            if hasattr(self, "_effective_m1b_grace"):
                try:
                    self.m1b_grace_effective = float(self._effective_m1b_grace())
                except Exception:  # noqa: BLE001
                    pass


_BIND_LOCK = threading.Lock()
_BIND_MAP: dict[int, socket.socket] = {}
_ORIG_BIND_UDP = p2p_session.bind_udp


def _sim_bind_udp(host: str, port: int) -> socket.socket:
    """Return a pre-bound real socket when ``port`` is a simulated public port."""
    with _BIND_LOCK:
        sock = _BIND_MAP.pop(int(port), None)
    if sock is not None:
        return sock
    return _ORIG_BIND_UDP(host, port)


def _bind_loopback_ephemeral() -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.setblocking(False)
    return sock


# ---------------------------------------------------------------------------
# Config building
# ---------------------------------------------------------------------------
def build_config_obj(cfg_dict: dict[str, Any]) -> tuple[Config, list[str]]:
    """Build a p2p Config from our cfg dict.

    Unknown/new Config fields present in ``cfg_dict`` (e.g. ``m1b_grace_max``,
    ``m1b_grace_adaptive``, ``m1b_probe_interval``, ``early_quic_delay``) are
    passed through automatically when the imported Config defines them, so
    this stays compatible with stage-0 fixes without editing remote_probe.
    """
    fields = {f.name for f in dataclasses.fields(Config)}
    signal_mode = str(cfg_dict.get("signal") or "file")
    kw: dict[str, Any] = {
        "name": str(cfg_dict.get("name") or cfg_dict.get("side") or "A"),
        "peer": str(cfg_dict.get("peer") or ("B" if cfg_dict.get("side") == "A" else "A")),
        "port": int(cfg_dict["port"]),
        "role": str(cfg_dict.get("role") or ("initiator" if cfg_dict.get("side") == "A" else "responder")),
        "signal_mode": signal_mode,
        "host": str(cfg_dict.get("host") or "127.0.0.1"),
        "advertise_host": str(cfg_dict.get("advertise_host") or "127.0.0.1"),
        "log_dir": str(cfg_dict.get("log_dir") or "./state/logs"),
        "keepalive": float(cfg_dict.get("keepalive", 0.0)),
        "punch_window": float(cfg_dict.get("punch_window", 15.0)),
        "punch_interval": float(cfg_dict.get("punch_interval", 0.2)),
        "signal_timeout": float(cfg_dict.get("signal_timeout", 45.0)),
        "replay_window": float(cfg_dict.get("replay_window", 120.0)),
        "stun_servers": tuple(cfg_dict.get("stun_servers", ())),
        "stun_timeout": float(cfg_dict.get("stun_timeout", 2.0)),
        "apdm_early_exit": bool(cfg_dict.get("apdm_early_exit", True)),
        "imap_poll_interval": float(cfg_dict.get("imap_poll_interval", 0.5)),
        "imap_uid_cache": bool(cfg_dict.get("imap_uid_cache", True)),
        "imap_baseline": bool(cfg_dict.get("imap_baseline", True)),
        "quic_handoff": bool(cfg_dict.get("quic_handoff", True)),
        "quic_idle_timeout": float(cfg_dict.get("quic_idle_timeout", 30.0)),
        "quic_ping_interval": float(cfg_dict.get("quic_ping_interval", 0.0)),
        "quic_ca_file": str(cfg_dict.get("quic_ca_file") or ""),
        "quic_pin_sha256": str(cfg_dict.get("quic_pin_sha256") or ""),
        "lease_ttl": float(cfg_dict.get("lease_ttl", 45.0)),
        "lazy_refresh": bool(cfg_dict.get("lazy_refresh", False)),
        "early_probe": bool(cfg_dict.get("early_probe", False)),
        "m1b_optimistic": bool(cfg_dict.get("m1b_optimistic", False)),
        "m1b_grace": float(cfg_dict.get("m1b_grace", 0.0)),
        "early_quic_delay": float(cfg_dict.get("early_quic_delay", 0.0)),
        "p1_freshness": float(cfg_dict.get("p1_freshness", 5.0)),
        "p1_rate_limit": float(cfg_dict.get("p1_rate_limit", 0.5)),
        "p1_v2": bool(cfg_dict.get("p1_v2", True)),
        "responder_listen": float(cfg_dict.get("responder_listen", 0.0)),
        "quic_identity": bool(cfg_dict.get("quic_identity", True)),
        "my_email": str(cfg_dict.get("my_email") or ""),
        "peer_email": str(cfg_dict.get("peer_email") or ""),
        "imap_host": str(cfg_dict.get("imap_host") or ""),
        "imap_user": str(cfg_dict.get("imap_user") or ""),
        "imap_password": str(cfg_dict.get("imap_password") or ""),
        "imap_port": int(cfg_dict.get("imap_port", 993)),
        "imap_ca_file": str(cfg_dict.get("imap_ca_file") or ""),
        "smtp_host": str(cfg_dict.get("smtp_host") or ""),
        "smtp_port": int(cfg_dict.get("smtp_port", 465)),
        "smtp_starttls": bool(cfg_dict.get("smtp_starttls", False)),
        "smtp_ca_file": str(cfg_dict.get("smtp_ca_file") or ""),
        "folder": str(cfg_dict.get("folder") or "INBOX"),
    }
    if signal_mode == "file":
        kw["shared_dir"] = str(cfg_dict["shared_dir"])
    # Pass through any extra Config fields we know about (stage-0 fix fields etc.).
    for key, value in cfg_dict.items():
        if key in fields and key not in kw and key != "_psk":
            kw[key] = value
    kw = {k: v for k, v in kw.items() if k in fields}
    params_used: list[str] = []
    obj = Config(**kw)
    obj._psk = base64.b64decode(str(cfg_dict["psk_b64"]))
    return obj, params_used


def _extra_config_fields(cfg_dict: dict[str, Any]) -> dict[str, Any]:
    fields = {f.name for f in dataclasses.fields(Config)}
    wanted = (
        "m1b_grace",
        "m1b_grace_max",
        "m1b_grace_adaptive",
        "m1b_probe_interval",
        "early_quic_delay",
        "stun_rtt_ms",
    )
    return {k: (k in fields) for k in wanted}


def build_side_cfg(
    args: argparse.Namespace,
    *,
    side: str,
    round_idx: int,
    arm: str,
    run_id: str,
    port_public: int,
    log_dir: str,
    shared_dir: str,
    psk_b64: str,
) -> dict[str, Any]:
    other = "B" if side == "A" else "A"
    is_m1b = arm == "M1b_one_delivery"
    early = arm in ("M1a_early", "M1b_one_delivery")
    cfg: dict[str, Any] = {
        "run_id": run_id,
        "round": round_idx,
        "arm": arm,
        "topology": TOPOLOGY,
        "side": side,
        "role": "initiator" if side == "A" else "responder",
        "name": side,
        "peer": other,
        "port": int(port_public),
        "host": "127.0.0.1",
        "advertise_host": "127.0.0.1",
        "log_dir": log_dir,
        "psk_b64": psk_b64,
        "signal": "file",
        "shared_dir": shared_dir,
        # session knobs (matching T02 / run_campaign.py arm config)
        "early_probe": bool(early),
        "m1b_optimistic": bool(is_m1b and side == "B"),
        "m1b_grace": float(args.m1b_grace) if is_m1b else 0.0,
        "m1b_grace_max": float(args.m1b_grace_max) if is_m1b else 0.0,
        "m1b_grace_adaptive": bool(args.m1b_grace_adaptive) if is_m1b else False,
        "m1b_probe_interval": float(args.m1b_probe_interval),
        "early_quic_delay": float(args.early_quic_delay),
        "lazy_refresh": False,
        "lease_ttl": 45.0,
        "p1_freshness": 5.0,
        "p1_rate_limit": 0.5,
        "p1_v2": True,
        "responder_listen": 0.0,
        "punch_window": float(args.punch_window),
        "punch_interval": float(args.punch_interval),
        "signal_timeout": float(args.signal_timeout),
        "replay_window": 120.0,
        "stun_servers": [],  # never contact real STUN
        "stun_timeout": 2.0,
        "stun_rtt_ms": float(args.stun_rtt_ms) if args.stun_rtt_ms is not None else None,
        "apdm_early_exit": True,
        "imap_poll_interval": float(args.imap_poll_interval),
        "imap_uid_cache": True,
        "imap_baseline": True,
        "keepalive": 0.0,
        "quic_handoff": True,
        "quic_identity": True,
        "quic_idle_timeout": float(args.quic_idle_timeout),
        "quic_ping_interval": 0.0,
        "quic_ca_file": "",
        "quic_pin_sha256": "",
        "handoff_timeout": float(args.handoff_timeout),
        "message_timeout": float(args.message_timeout),
        "message_retry_interval": float(args.message_retry_interval),
        "linger": float(args.linger),
        "client_linger": float(args.client_linger),
        "file_bytes": 0,
        "file_timeout": 20.0,
        "session_wall_timeout": float(args.signal_timeout) + float(args.punch_window) + 20.0 + 2.0,
        "delete_config": True,
        "mailbox_placeholder": f"<mailbox-{side}>",
        "peer_mailbox_placeholder": f"<mailbox-{other}>",
    }
    return cfg


# ---------------------------------------------------------------------------
# per-side worker: Session thread + immediate real QUIC handoff
# ---------------------------------------------------------------------------
class SideRunner(threading.Thread):
    def __init__(self, side: str, sess: SimSession, cfg_dict: dict[str, Any], redactor: Any):
        super().__init__(name=f"m1b-side-{side}", daemon=True)
        self.side = side
        self.sess = sess
        self.cfg_dict = cfg_dict
        self.redactor = redactor
        self.rc: int | None = None
        self.exception: str | None = None
        self.traceback_text: str | None = None
        self.session_started: float | None = None
        self.session_ended: float | None = None
        self.handoff: dict[str, Any] | None = None
        self.handoff_started: float | None = None
        self.handoff_ended: float | None = None

    def run(self) -> None:
        self.session_started = time.time()
        try:
            self.rc = self.sess.run()
        except BaseException as exc:  # noqa: BLE001 - report every failure
            self.exception = f"{type(exc).__name__}: {exc}"
            self.traceback_text = traceback.format_exc()[-2000:]
        finally:
            self.session_ended = time.time()
        # Start the real QUIC handoff *immediately* when this side's session
        # returns, exactly like the per-host remote_probe process.  A early
        # client and B slow/fallback server therefore race naturally.
        if (
            self.rc == 0
            and bool(self.cfg_dict.get("quic_handoff", True))
            and getattr(self.sess, "sock", None) is not None
        ):
            self.handoff_started = time.time()
            try:
                self.handoff = asyncio.run(rp._run_handoff(self.cfg_dict, self.sess, self.redactor))
            except BaseException as exc:  # noqa: BLE001
                self.handoff = {
                    "attempted": True,
                    "ok": False,
                    "stage": "handoff",
                    "error_code": "E_HANDOFF_EXCEPTION",
                    "error": f"{type(exc).__name__}: {exc}",
                    "times": {},
                    "p1_stats": {},
                    "messages": [],
                }
            self.handoff_ended = time.time()


# ---------------------------------------------------------------------------
# round execution
# ---------------------------------------------------------------------------
def _side_failure(
    runner: SideRunner,
    ts: dict[str, Any],
    events: list[dict],
    role: str,
    *,
    round_timed_out: bool,
) -> tuple[bool, str | None, str | None, str | None, str | None]:
    """Return (ok, stage, code, detail, exception_text) for one side."""
    if round_timed_out and runner.rc is None:
        return False, "harness", "E_ROUND_TIMEOUT", "round watchdog expired", runner.exception
    session_ok = runner.exception is None and runner.rc == 0
    if not session_ok:
        stage, code, detail = rp._classify_session_failure(
            runner.rc, runner.exception, ts, events, role
        )
        return False, stage, code, detail or runner.exception, runner.exception
    ho = runner.handoff or {}
    if not ho.get("attempted"):
        return False, "handoff", "E_HANDOFF_NOT_ATTEMPTED", "session ok but handoff not attempted", None
    if ho.get("ok"):
        return True, None, None, None, None
    return (
        False,
        ho.get("stage") or "handoff",
        ho.get("error_code") or "E_HANDOFF",
        ho.get("error"),
        runner.exception,
    )


def _count_retries(
    trace: list[dict[str, Any]],
    *,
    direction: str,
    since_wall: float | None,
    until_wall: float | None,
    min_bytes: int = 55,
    max_bytes: int = 160,
) -> tuple[int, int]:
    """Estimate QUIC app-message packet count/retries in one direction.

    Counts non-P1 datagrams observed by the proxy (delivered or dropped) after
    the relevant message was sent, restricted to the size band typical of a
    single 1-RTT stream message (hello=~70 B, ack=~68 B; retransmits/coalesced
    ACKs ~60-120 B).  ACK-only datagrams (<55 B), 1200 B Initial/Handshake
    padding, and large close/handshake datagrams (>160 B) are excluded.  The
    first counted packet is the original hello/ack; extras are retransmissions
    (possibly coalesced with ACKs).  This is an approximation because 1-RTT
    framing is encrypted; both packet counts and the derived retry estimate
    are recorded so the estimate can be audited.
    """
    if since_wall is None:
        return 0, 0
    count = 0
    for rec in trace:
        if rec.get("dir") != direction:
            continue
        if rec.get("p1"):
            continue
        length = int(rec.get("len") or 0)
        if length < min_bytes or length > max_bytes:
            continue
        t = float(rec.get("t") or 0.0)
        if t + 0.02 < since_wall:
            continue
        if until_wall is not None and t > until_wall + 0.5:
            continue
        count += 1
    return count, max(0, count - 1)


def run_round(
    args: argparse.Namespace,
    *,
    round_idx: int,
    arm: str,
    arm_round: int,
    out_dir: Path,
    code_meta: dict[str, Any],
) -> dict[str, Any]:
    is_m1b = arm == "M1b_one_delivery"
    short = "m1b" if is_m1b else "s0"
    run_id = f"r{round_idx:03d}-sim-{short}-{int(time.time() * 1000)}"
    round_dir = out_dir / "logs" / run_id
    round_dir.mkdir(parents=True, exist_ok=True)
    shared_dir = round_dir / "shared"
    shared_dir.mkdir(parents=True, exist_ok=True)
    log_dir_a = round_dir / "logs-A"
    log_dir_b = round_dir / "logs-B"

    rng = _stable_rng("round", args.seed, round_idx, arm)
    hop1_eff = max(0.0, float(args.hop1) + (rng.uniform(0.0, args.hop_jitter) if args.hop_jitter > 0 else 0.0))
    hop2_eff = max(0.0, float(args.hop2) + (rng.uniform(0.0, args.hop_jitter) if args.hop_jitter > 0 else 0.0))
    psk_b64 = base64.b64encode(os.urandom(32)).decode("ascii")

    # ---- sockets: proxy public PA/PB + session real RA/RB ----------------
    pub_a = _bind_loopback_ephemeral()
    pub_b = _bind_loopback_ephemeral()
    real_a = _bind_loopback_ephemeral()
    real_b = _bind_loopback_ephemeral()
    pa_port = int(pub_a.getsockname()[1])
    pb_port = int(pub_b.getsockname()[1])
    ra_port = int(real_a.getsockname()[1])
    rb_port = int(real_b.getsockname()[1])
    a_real = ("127.0.0.1", ra_port)
    b_real = ("127.0.0.1", rb_port)

    # register bind_udp overrides keyed by the advertised (public) ports
    with _BIND_LOCK:
        _BIND_MAP[pa_port] = real_a
        _BIND_MAP[pb_port] = real_b

    # ---- impairment -------------------------------------------------------
    oneway_common = float(args.oneway_ms)
    jitter_common = float(args.jitter_ms)
    loss_common = float(args.loss)
    burst_common = float(args.burst_loss)
    burst_dur_common = float(args.burst_duration_ms)
    imp_ab = _Impairment(
        oneway_s=(args.oneway_ab_ms if args.oneway_ab_ms is not None else oneway_common) / 1000.0,
        jitter_s=(args.jitter_ab_ms if args.jitter_ab_ms is not None else jitter_common) / 1000.0,
        loss=(args.loss_ab if args.loss_ab is not None else loss_common),
        burst_loss=(args.burst_loss_ab if args.burst_loss_ab is not None else burst_common),
        burst_duration_s=(args.burst_duration_ab_ms if args.burst_duration_ab_ms is not None else burst_dur_common) / 1000.0,
        large_loss=float(args.large_loss_ab),
        large_bytes=int(args.large_bytes),
        blackouts=_parse_blackout(args.blackout_ab),
    )
    imp_ba = _Impairment(
        oneway_s=(args.oneway_ba_ms if args.oneway_ba_ms is not None else oneway_common) / 1000.0,
        jitter_s=(args.jitter_ba_ms if args.jitter_ba_ms is not None else jitter_common) / 1000.0,
        loss=(args.loss_ba if args.loss_ba is not None else loss_common),
        burst_loss=(args.burst_loss_ba if args.burst_loss_ba is not None else burst_common),
        burst_duration_s=(args.burst_duration_ba_ms if args.burst_duration_ba_ms is not None else burst_dur_common) / 1000.0,
        large_loss=float(args.large_loss_ba),
        large_bytes=int(args.large_bytes),
        blackouts=_parse_blackout(args.blackout_ba),
    )
    force_window_s = (
        float(args.force_fallback_window_ms) / 1000.0
        if args.force_fallback_window_ms is not None
        else (float(args.m1b_grace) + 0.15)
    )
    force_fb_effective = bool(args.force_fallback and is_m1b)
    proxy = UdpProxy(
        pub_a,
        pub_b,
        a_real,
        b_real,
        imp_ab,
        imp_ba,
        seed=rng.randrange(1 << 60),
        force_fallback=force_fb_effective,
        force_fallback_mode=str(args.force_fallback_mode),
        force_fallback_window_s=force_window_s,
    )

    # ---- channels + sessions ---------------------------------------------
    chan_a = DelayedFileChannel(shared_dir, "A", "B", delay_s=hop2_eff, poll_block_s=args.a_poll_block)
    chan_b = DelayedFileChannel(shared_dir, "B", "A", delay_s=hop1_eff, poll_block_s=args.b_poll_block)
    cfg_a = build_side_cfg(
        args,
        side="A",
        round_idx=round_idx,
        arm=arm,
        run_id=run_id,
        port_public=pa_port,
        log_dir=str(log_dir_a),
        shared_dir=str(shared_dir),
        psk_b64=psk_b64,
    )
    cfg_b = build_side_cfg(
        args,
        side="B",
        round_idx=round_idx,
        arm=arm,
        run_id=run_id,
        port_public=pb_port,
        log_dir=str(log_dir_b),
        shared_dir=str(shared_dir),
        psk_b64=psk_b64,
    )
    redactor_a = rp.Redactor(cfg_a)
    redactor_b = rp.Redactor(cfg_b)
    events_a: list[dict] = []
    events_b: list[dict] = []
    lock_a = threading.Lock()
    lock_b = threading.Lock()
    sess_a: SimSession | None = None
    sess_b: SimSession | None = None
    runner_a: SideRunner | None = None
    runner_b: SideRunner | None = None
    round_timed_out = False
    round_t0 = 0.0
    t_round_start = time.time()
    proxy_started = False

    try:
        cfg_obj_a, _ = build_config_obj(cfg_a)
        cfg_obj_b, _ = build_config_obj(cfg_b)
        stun_rtt_s = (float(args.stun_rtt_ms) / 1000.0) if args.stun_rtt_ms is not None else None

        def sink_a(kind: str, payload: dict) -> None:
            with lock_a:
                events_a.append({"t": time.time(), "mono": time.monotonic(), "kind": str(kind), "payload": rp._jsonable(payload)})

        def sink_b(kind: str, payload: dict) -> None:
            with lock_b:
                events_b.append({"t": time.time(), "mono": time.monotonic(), "kind": str(kind), "payload": rp._jsonable(payload)})

        sess_a = SimSession(cfg_obj_a, channel_factory=lambda: chan_a, stun_rtt_s=stun_rtt_s)
        sess_a.event_sink = sink_a
        sess_b = SimSession(cfg_obj_b, channel_factory=lambda: chan_b, stun_rtt_s=stun_rtt_s)
        sess_b.event_sink = sink_b

        runner_b = SideRunner("B", sess_b, cfg_b, redactor_b)
        runner_a = SideRunner("A", sess_a, cfg_a, redactor_a)

        proxy.start()
        proxy_started = True
        runner_b.start()
        t_b_start = time.time()
        if args.stagger > 0:
            time.sleep(float(args.stagger))
        round_t0 = time.time()
        proxy.round_t0 = round_t0
        runner_a.start()

        deadline = time.time() + float(args.round_timeout)
        for runner in (runner_a, runner_b):
            runner.join(max(0.0, deadline - time.time()))
        if runner_a.is_alive() or runner_b.is_alive():
            round_timed_out = True
            for runner in (runner_a, runner_b):
                try:
                    runner.sess.stop()
                except Exception:  # noqa: BLE001
                    pass
            for runner in (runner_a, runner_b):
                runner.join(4.0)
    finally:
        if proxy_started:
            proxy.stop()
            proxy.join(2.0)
        # remove any unclaimed bind override sockets + close all round sockets
        with _BIND_LOCK:
            for key in (pa_port, pb_port):
                leftover = _BIND_MAP.pop(key, None)
                if leftover is not None:
                    try:
                        leftover.close()
                    except OSError:
                        pass
        for sock in (real_a, real_b, pub_a, pub_b):
            try:
                sock.close()
            except OSError:
                pass

    t_round_end = time.time()
    if runner_a is None or runner_b is None or sess_a is None or sess_b is None:
        raise RuntimeError("round failed before sessions started")

    # ---- collect evidence --------------------------------------------------
    logs_a, _ = rp._read_session_logs(cfg_a, sess_a)
    logs_b, _ = rp._read_session_logs(cfg_b, sess_b)
    ts_a = rp._extract_timestamps(events_a, logs_a)
    ts_b = rp._extract_timestamps(events_b, logs_b)
    snap_a = rp._session_snapshot(sess_a)
    snap_b = rp._session_snapshot(sess_b)
    ho_a = runner_a.handoff or {"attempted": False, "ok": False, "stage": None, "error_code": None, "error": None, "times": {}, "p1_stats": {}}
    ho_b = runner_b.handoff or {"attempted": False, "ok": False, "stage": None, "error_code": None, "error": None, "times": {}, "p1_stats": {}}
    htimes_a = ho_a.get("times") or {}
    htimes_b = ho_b.get("times") or {}

    a_ok, a_stage, a_code, a_detail, a_exc = _side_failure(
        runner_a, ts_a, events_a, "initiator", round_timed_out=round_timed_out
    )
    b_ok, b_stage, b_code, b_detail, b_exc = _side_failure(
        runner_b, ts_b, events_b, "responder", round_timed_out=round_timed_out
    )
    ok = bool(a_ok and b_ok)
    if ok:
        failure_stage = error_code = None
        error = None
    elif not a_ok:
        failure_stage, error_code, error = a_stage, a_code, a_detail or a_exc
    else:
        failure_stage, error_code, error = b_stage, b_code, b_detail or b_exc

    # ---- timestamps on the shared localhost clock -------------------------
    a_bound = ts_a.get("bound")
    b_bound = ts_b.get("bound")
    a_sent = ts_a.get("candidate_sent")
    b_sent = ts_b.get("candidate_sent")
    a_peer_ready = ts_a.get("candidate_received")
    b_peer_ready = ts_b.get("candidate_received")
    quic_connected_at = _safe_float(htimes_a.get("quic_connected"))
    hello_sent_at = _safe_float(htimes_a.get("hello_sent"))
    msg_ack_at = _safe_float(htimes_a.get("msg_ack"))
    b_handoff_ready_at = _safe_float(htimes_b.get("server_ready"))
    b_msg_received_at = _safe_float(htimes_b.get("msg_received"))
    b_ack_sent_at = _safe_float(htimes_b.get("ack_sent"))
    fallback_decided = ts_b.get("fallback_decided") or ts_b.get("m1b_fallback")
    m1b_pre_ts = ts_b.get("m1b_pre_probe")
    m1b_hit_ts = ts_b.get("m1b_hit")
    m1b_fb_ts = ts_b.get("m1b_fallback")
    grace_duration = None
    if m1b_pre_ts is not None and m1b_fb_ts is not None:
        grace_duration = round(float(m1b_fb_ts) - float(m1b_pre_ts), 6)

    # ---- emails / M1b fields ----------------------------------------------
    a_emails = int(snap_a.get("emails_sent") or 0)
    b_emails = int(snap_b.get("emails_sent") or 0)
    if a_emails == 0:
        a_emails = sum(1 for e in events_a if e.get("kind") == "event" and (e.get("payload") or {}).get("name") == "candidate_sent")
    if b_emails == 0:
        b_emails = sum(1 for e in events_b if e.get("kind") == "event" and (e.get("payload") or {}).get("name") == "candidate_sent")
    emails_sent = a_emails + b_emails

    b_pre_probed = bool(snap_b.get("m1b_pre_probed"))
    m1b_hit_raw = bool(snap_b.get("m1b_hit"))
    m1b_fb_raw = bool(snap_b.get("m1b_fallback"))
    if is_m1b:
        # T02 effective classification (keeps both raw and effective values).
        m1b_hit = bool(m1b_hit_raw or (ok and b_emails == 0 and a_emails == 1))
        m1b_fallback = bool(m1b_fb_raw or b_emails > 0)
    else:
        m1b_hit = False
        m1b_fallback = False
    early_used = bool(snap_a.get("early_used")) if arm != "S0_serial" else False
    if not early_used and arm != "S0_serial":
        # infer from timestamps if event missing
        early_used = bool(a_peer_ready is None and ts_a.get("first_p1") is not None and ts_a.get("quic_ready") is not None)
    early_but_fallback = bool(is_m1b and early_used and m1b_fallback)
    hit_via = ""
    if is_m1b and m1b_hit:
        hit_via = str(getattr(sess_b, "m1b_hit_via", "") or "")
        if not hit_via:
            hit_via = "quic_initial" if bool(getattr(sess_b, "m1b_quic_initial", False)) else "p1_reply"
    grace_effective = None
    if is_m1b:
        grace_effective = getattr(sess_b, "m1b_grace_effective", None)
        if grace_effective is None:
            grace_effective = float(args.m1b_grace)
        grace_effective = round(float(grace_effective), 6)
    else:
        grace_effective = 0.0

    # classification following T02 analyze.py conventions
    if arm == "S0_serial":
        m1b_class = "s0_serial"
    elif not ok:
        m1b_class = "failed"
    elif m1b_hit and b_emails == 0 and emails_sent == 1:
        m1b_class = "hit_single"
    elif m1b_fallback and b_emails >= 1:
        m1b_class = "early_but_fallback" if early_used else "fallback_two"
    elif m1b_hit:
        m1b_class = "hit_single"
    else:
        m1b_class = "other"

    # ---- e2e / derived -----------------------------------------------------
    e2e_s = None
    if a_bound is not None and quic_connected_at is not None:
        e2e_s = round(float(quic_connected_at) - float(a_bound), 6)
    e2e_msg_s = None
    if a_bound is not None and msg_ack_at is not None:
        e2e_msg_s = round(float(msg_ack_at) - float(a_bound), 6)
    hop1 = None
    if a_sent is not None and b_peer_ready is not None:
        hop1 = round(float(b_peer_ready) - float(a_sent), 6)
    hop2 = None
    if b_sent is not None and a_peer_ready is not None:
        hop2 = round(float(a_peer_ready) - float(b_sent), 6)
    pre_probe_elapsed = _safe_float(snap_b.get("m1b_pre_elapsed"))
    handshake_s = _safe_float((ho_a.get("handshake_s") if ho_a.get("ok") or quic_connected_at else None))
    msg_rtt_s = _safe_float(ho_a.get("msg_rtt_s"))
    b_handshake_s = _safe_float(ho_b.get("handshake_s"))
    b_handoff_wait_s = None
    if htimes_b.get("start") is not None and b_handoff_ready_at is not None:
        b_handoff_wait_s = round(b_handoff_ready_at - float(htimes_b["start"]), 6)
    conn_no_quic_s = None
    if a_bound is not None and ts_a.get("quic_ready") is not None:
        conn_no_quic_s = round(float(ts_a["quic_ready"]) - float(a_bound), 6)
    handoff_to_connected_s = None
    if ts_a.get("quic_ready") is not None and quic_connected_at is not None:
        handoff_to_connected_s = round(quic_connected_at - float(ts_a["quic_ready"]), 6)

    # ---- P1 stats ----------------------------------------------------------
    p1_a_sess = {k: int(v) for k, v in (dict(snap_a.get("p1_stats") or {})).items() if isinstance(v, (int, float))}
    p1_b_sess = {k: int(v) for k, v in (dict(snap_b.get("p1_stats") or {})).items() if isinstance(v, (int, float))}
    p1_a_ho = {k: int(v) for k, v in (dict(ho_a.get("p1_stats") or {})).items() if isinstance(v, (int, float))}
    p1_b_ho = {k: int(v) for k, v in (dict(ho_b.get("p1_stats") or {})).items() if isinstance(v, (int, float))}
    p1_total: dict[str, int] = {}
    for part in (p1_a_sess, p1_a_ho, p1_b_sess, p1_b_ho):
        for k, v in part.items():
            p1_total[k] = p1_total.get(k, 0) + int(v)
    for key in ("sent", "received", "accepted", "echoed", "rejected", "duplicates"):
        p1_total.setdefault(key, 0)
    p1_wire_est = int(p1_total.get("sent", 0)) + int(p1_total.get("echoed", 0))
    p1_stats = {
        "total": p1_total,
        "wire_est": p1_wire_est,
        "A": {"session": p1_a_sess, "handoff": p1_a_ho},
        "B": {"session": p1_b_sess, "handoff": p1_b_ho},
    }

    # ---- retries -----------------------------------------------------------
    # New code (stage-0 fix) returns exact application-level retry counters
    # from _run_handoff; older code (HEAD c3738a6) does not, so fall back to a
    # proxy-trace estimate based on post-message QUIC datagram counts.
    trace = list(proxy.trace)
    hello_tx, hello_est = _count_retries(trace, direction="ab", since_wall=hello_sent_at, until_wall=runner_a.handoff_ended)
    ack_tx, ack_est = _count_retries(trace, direction="ba", since_wall=b_ack_sent_at, until_wall=runner_b.handoff_ended)
    ho_hello_retries = ho_a.get("hello_retries")
    ho_ack_retries = ho_b.get("ack_retries")
    if isinstance(ho_hello_retries, (int, float)):
        hello_retries = int(ho_hello_retries)
        hello_retries_source = "handoff"
    else:
        hello_retries = int(hello_est)
        hello_retries_source = "proxy_estimate"
    if isinstance(ho_ack_retries, (int, float)):
        ack_retries = int(ho_ack_retries)
        ack_retries_source = "handoff"
    else:
        ack_retries = int(ack_est)
        ack_retries_source = "proxy_estimate"
    if ho_a.get("message_stats", {}).get("client_hello_sends") is not None:
        hello_tx = int(ho_a["message_stats"]["client_hello_sends"])
    if ho_b.get("message_stats", {}).get("server_ack_sends") is not None:
        ack_tx = int(ho_b["message_stats"]["server_ack_sends"])
    # Also count A->B QUIC datagrams before connection (client handshake retransmissions)
    handshake_ab_pkts = sum(
        1
        for r in trace
        if r.get("dir") == "ab" and not r.get("p1") and (quic_connected_at is None or float(r.get("t") or 0.0) <= quic_connected_at + 0.02)
    )
    handshake_ba_pkts = sum(
        1
        for r in trace
        if r.get("dir") == "ba" and not r.get("p1") and (b_handoff_ready_at is None or float(r.get("t") or 0.0) <= b_handoff_ready_at + 0.02)
    )

    # ---- proxy stats & trace file -----------------------------------------
    proxy_stats = proxy.stats
    try:
        proxy_trace_path = round_dir / "proxy.jsonl"
        with proxy_trace_path.open("w", encoding="utf-8") as fh:
            for rec in trace:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except OSError:
        trace = []
    try:
        (round_dir / "A_result.json").write_text(
            json.dumps(
                {
                    "session_events": events_a,
                    "timestamps": ts_a,
                    "session_snapshot": snap_a,
                    "handoff": ho_a,
                    "runner": {"rc": runner_a.rc, "exception": runner_a.exception, "session_started": runner_a.session_started, "session_ended": runner_a.session_ended, "handoff_started": runner_a.handoff_started, "handoff_ended": runner_a.handoff_ended},
                },
                ensure_ascii=False,
                indent=1,
            ),
            encoding="utf-8",
        )
        (round_dir / "B_result.json").write_text(
            json.dumps(
                {
                    "session_events": events_b,
                    "timestamps": ts_b,
                    "session_snapshot": snap_b,
                    "handoff": ho_b,
                    "runner": {"rc": runner_b.rc, "exception": runner_b.exception, "session_started": runner_b.session_started, "session_ended": runner_b.session_ended, "handoff_started": runner_b.handoff_started, "handoff_ended": runner_b.handoff_ended},
                },
                ensure_ascii=False,
                indent=1,
            ),
            encoding="utf-8",
        )
    except OSError:
        pass
    shutil.rmtree(shared_dir, ignore_errors=True)

    # ---- assemble record ---------------------------------------------------
    elapsed_s = round(t_round_end - t_round_start, 6)
    a_connected = bool(quic_connected_at is not None)
    b_ready = bool(b_handoff_ready_at is not None)
    ts_utc = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t_round_start)) + f".{int((t_round_start % 1) * 1000):03d}Z"

    timestamps = {
        "a_bound": a_bound,
        "b_bound": b_bound,
        "a_sent": a_sent,
        "b_sent": b_sent,
        "a_peer_ready": a_peer_ready,
        "b_peer_ready": b_peer_ready,
        "a_first_p1": ts_a.get("first_p1"),
        "b_first_p1": ts_b.get("first_p1"),
        "a_punch_start": ts_a.get("punch_start"),
        "b_punch_start": ts_b.get("punch_start"),
        "a_quic_ready": ts_a.get("quic_ready"),
        "b_quic_ready": ts_b.get("quic_ready"),
        "quic_connected": quic_connected_at,
        "b_handoff_ready": b_handoff_ready_at,
        "a_msg_ack": msg_ack_at,
        "b_msg_received": b_msg_received_at,
        "b_ack_sent": b_ack_sent_at,
        "fallback_decided": fallback_decided,
        "a_early_listen": ts_a.get("early_listen"),
        "b_m1b_pre_probe": m1b_pre_ts,
        "b_m1b_hit": m1b_hit_ts,
        "b_m1b_fallback": m1b_fb_ts,
        "b_fallback_decided": ts_b.get("fallback_decided"),
        "a_handoff_start": _safe_float(htimes_a.get("start")),
        "b_handoff_start": _safe_float(htimes_b.get("start")),
    }
    counters = {
        "msgs_sent_a": a_emails,
        "msgs_sent_b": b_emails,
        "emails_sent": emails_sent,
        "emails_sent_a": a_emails,
        "emails_sent_b": b_emails,
        "p1_sent": int(p1_total.get("sent", 0)),
        "p1_received": int(p1_total.get("received", 0)),
        "p1_accepted": int(p1_total.get("accepted", 0)),
        "p1_echoed": int(p1_total.get("echoed", 0)),
        "p1_rejected": int(p1_total.get("rejected", 0)),
        "p1_duplicates": int(p1_total.get("duplicates", 0)),
        "p1_wire_est": p1_wire_est,
        "retries": int(hello_retries + ack_retries),
        "hello_retries": int(hello_retries),
        "ack_retries": int(ack_retries),
        "hello_retries_source": hello_retries_source,
        "ack_retries_source": ack_retries_source,
        "hello_retries_proxy_estimate": int(hello_est),
        "ack_retries_proxy_estimate": int(ack_est),
        "hello_tx_packets": int(hello_tx),
        "ack_tx_packets": int(ack_tx),
        "candidates_received_a": int(a_peer_ready is not None),
        "candidates_received_b": int(b_peer_ready is not None),
        "proxy_ab_rx": int(proxy_stats["ab"]["rx"]),
        "proxy_ab_dropped": int(proxy_stats["ab"]["dropped"]),
        "proxy_ba_rx": int(proxy_stats["ba"]["rx"]),
        "proxy_ba_dropped": int(proxy_stats["ba"]["dropped"]),
    }
    derived = {
        "e2e_s": e2e_s,
        "e2e_quic_s": e2e_s,
        "e2e_msg_s": e2e_msg_s,
        "conn_no_quic_s": conn_no_quic_s,
        "handoff_to_connected_s": handoff_to_connected_s,
        "quic_handshake_s": handshake_s,
        "b_quic_handshake_s": b_handshake_s,
        "b_handoff_wait_s": b_handoff_wait_s,
        "msg_rtt_s": msg_rtt_s,
        "hop1_s": hop1,
        "hop2_s": hop2,
        "m1b_pre_probe_elapsed_s": pre_probe_elapsed,
        "m1b_grace_effective_s": grace_effective,
        "m1b_grace_duration_s": grace_duration,
        "m1b_hit": bool(m1b_hit),
        "m1b_fallback": bool(m1b_fallback),
        "m1b_hit_via": hit_via,
        "m1b_classification": m1b_class,
        "early_used": bool(early_used),
        "early_but_fallback": bool(early_but_fallback),
        "hello_retries": int(hello_retries),
        "ack_retries": int(ack_retries),
        "hello_retries_source": hello_retries_source,
        "ack_retries_source": ack_retries_source,
        "hello_retries_proxy_estimate": int(hello_est),
        "ack_retries_proxy_estimate": int(ack_est),
        "hello_tx_packets": int(hello_tx),
        "ack_tx_packets": int(ack_tx),
        "handshake_ab_packets": int(handshake_ab_pkts),
        "handshake_ba_packets": int(handshake_ba_pkts),
        "p1_wire_est": p1_wire_est,
        "expected_emails": 1 if (is_m1b and m1b_hit and not m1b_fallback) else 2,
    }
    a_session_info = {
        "return_code": runner_a.rc,
        "exception": runner_a.exception,
        "session_started": runner_a.session_started,
        "session_ended": runner_a.session_ended,
        "elapsed_s": round((runner_a.session_ended or 0.0) - (runner_a.session_started or 0.0), 6),
        "early_used": bool(snap_a.get("early_used")),
        "emails_sent": a_emails,
        "p1_stats": p1_a_sess,
        "my_candidates": snap_a.get("my_candidates"),
        "peer_candidates": snap_a.get("peer_candidates"),
        "peer_addr": snap_a.get("peer_addr"),
        "handoff": bool(snap_a.get("handoff")),
    }
    b_session_info = {
        "return_code": runner_b.rc,
        "exception": runner_b.exception,
        "session_started": runner_b.session_started,
        "session_ended": runner_b.session_ended,
        "elapsed_s": round((runner_b.session_ended or 0.0) - (runner_b.session_started or 0.0), 6),
        "m1b_pre_probed": b_pre_probed,
        "m1b_hit": bool(m1b_hit_raw),
        "m1b_fallback": bool(m1b_fb_raw),
        "m1b_fallback_reason": str(snap_b.get("m1b_fallback_reason") or ""),
        "m1b_pre_elapsed": pre_probe_elapsed,
        "m1b_pre_stats": dict(snap_b.get("m1b_pre_stats") or {}),
        "m1b_grace_effective": grace_effective,
        "m1b_hit_via": str(getattr(sess_b, "m1b_hit_via", "") or ""),
        "m1b_quic_initial": bool(getattr(sess_b, "m1b_quic_initial", False)),
        "fallback_quic_initial": bool(getattr(sess_b, "fallback_quic_initial", False)),
        "stun_rtt_ms": (
            round(float(sess_b.stun_rtt_s) * 1000.0, 3)
            if getattr(sess_b, "stun_rtt_s", None) is not None
            else None
        ),
        "emails_sent": b_emails,
        "p1_stats": p1_b_sess,
        "my_candidates": snap_b.get("my_candidates"),
        "peer_candidates": snap_b.get("peer_candidates"),
        "peer_addr": snap_b.get("peer_addr"),
        "handoff": bool(snap_b.get("handoff")),
    }
    a_handoff_info = {
        "attempted": bool(ho_a.get("attempted")),
        "ok": bool(ho_a.get("ok")),
        "stage": ho_a.get("stage"),
        "error_code": ho_a.get("error_code"),
        "error": ho_a.get("error"),
        "quic_connected": bool(ho_a.get("quic_connected")),
        "handshake_s": ho_a.get("handshake_s"),
        "msg_rtt_s": ho_a.get("msg_rtt_s"),
        "times": htimes_a,
        "p1_stats": p1_a_ho,
        "identity_mode": ho_a.get("identity_mode"),
        "spki_pin_verified": ho_a.get("spki_pin_verified"),
        "message_stats": ho_a.get("message_stats"),
        "hello_retries": ho_a.get("hello_retries"),
        "ack_retries": ho_a.get("ack_retries"),
    }
    b_handoff_info = {
        "attempted": bool(ho_b.get("attempted")),
        "ok": bool(ho_b.get("ok")),
        "stage": ho_b.get("stage"),
        "error_code": ho_b.get("error_code"),
        "error": ho_b.get("error"),
        "server_ready": bool(ho_b.get("server_ready")),
        "handshake_s": ho_b.get("handshake_s"),
        "times": htimes_b,
        "p1_stats": p1_b_ho,
        "identity_mode": ho_b.get("identity_mode"),
        "spki_verified": ho_b.get("spki_pin_verified"),
        "message_stats": ho_b.get("message_stats"),
        "hello_retries": ho_b.get("hello_retries"),
        "ack_retries": ho_b.get("ack_retries"),
    }
    proxy_params = {
        "ab": imp_ab.as_dict(),
        "ba": imp_ba.as_dict(),
        "force_fallback": bool(force_fb_effective),
        "force_fallback_requested": bool(args.force_fallback),
        "force_fallback_mode": str(args.force_fallback_mode),
        "force_fallback_window_ms": round(force_window_s * 1000.0, 3),
        "hop1_nominal_s": round(float(args.hop1), 6),
        "hop2_nominal_s": round(float(args.hop2), 6),
        "hop1_effective_delay_s": round(hop1_eff, 6),
        "hop2_effective_delay_s": round(hop2_eff, 6),
        "poll_block_a_s": round(float(args.a_poll_block), 6),
        "poll_block_b_s": round(float(args.b_poll_block), 6),
    }

    # human-readable note
    note_parts: list[str] = []
    if arm == "M1b_one_delivery":
        note_parts.append(f"m1b={m1b_class}")
        if m1b_hit:
            note_parts.append(f"hit_via={hit_via or 'p1_reply'}")
        if m1b_fallback:
            note_parts.append(f"fallback_reason={snap_b.get('m1b_fallback_reason') or 'unknown'}")
        if early_but_fallback:
            note_parts.append("early_but_fallback")
        note_parts.append(f"grace={grace_effective}")
    else:
        note_parts.append("s0_serial")
    if a_connected:
        note_parts.append(f"A_connected={'%.3f' % e2e_s if e2e_s is not None else '?'}s")
    else:
        note_parts.append("A_not_connected")
    if b_ready:
        wait = f"{b_handoff_wait_s:.3f}s" if b_handoff_wait_s is not None else "?"
        note_parts.append(f"B_server_ready(+{wait})")
    else:
        note_parts.append("B_server_not_ready")
    if not ok:
        note_parts.append(f"FAIL {failure_stage}/{error_code}")
    if round_timed_out:
        note_parts.append("round_timeout")

    record: dict[str, Any] = {
        "exp_id": EXP_ID,
        "round": int(round_idx),
        "arm_round": int(arm_round),
        "run_id": run_id,
        "arm": arm,
        "topology": TOPOLOGY,
        "role_a": "initiator",
        "role_b": "responder",
        "nat_a": "eim_sim",
        "nat_b": "eim_sim",
        "filter_a": "none_sim",
        "filter_b": "none_sim",
        "email_a": "<mailbox-A>",
        "email_b": "<mailbox-B>",
        "code_commit": code_meta.get("code_commit_label") or "",
        "code_digest": code_meta.get("code_digest") or "",
        "dep_versions": rp._versions(cfg_a),
        "ts_utc": ts_utc,
        "clock_offset_ms": 0.0,
        "timestamps": timestamps,
        "counters": counters,
        "ok": ok,
        "error_code": error_code,
        "failure_stage": failure_stage,
        "fallback": bool(m1b_fallback),
        "error": error,
        "notes": "; ".join(note_parts),
        "raw_files": [
            f"logs/{run_id}/A.jsonl",
            f"logs/{run_id}/B.jsonl",
            f"logs/{run_id}/proxy.jsonl",
            f"logs/{run_id}/A_result.json",
            f"logs/{run_id}/B_result.json",
        ],
        "derived": derived,
        # ---- top-level convenience fields requested by the stage-0 task ----
        "e2e_s": e2e_s,
        "a_bound": a_bound,
        "b_bound": b_bound,
        "a_quic_connected": a_connected,
        "b_handoff_ready": b_ready,
        "a_quic_connected_at": quic_connected_at,
        "b_handoff_ready_at": b_handoff_ready_at,
        "emails_sent": emails_sent,
        "a_emails_sent": a_emails,
        "b_emails_sent": b_emails,
        "m1b_hit": bool(m1b_hit),
        "m1b_fallback": bool(m1b_fallback),
        "m1b_hit_via": hit_via,
        "m1b_classification": m1b_class,
        "early_used": bool(early_used),
        "early_but_fallback": bool(early_but_fallback),
        "grace_effective_s": grace_effective,
        "hello_retries": int(hello_retries),
        "ack_retries": int(ack_retries),
        "p1_stats": p1_stats,
        "elapsed_s": elapsed_s,
        # ---- evidence bundles ------------------------------------------------
        "a_session": a_session_info,
        "b_session": b_session_info,
        "a_handoff": a_handoff_info,
        "b_handoff": b_handoff_info,
        "proxy_stats": proxy_stats,
        "params": proxy_params,
    }
    return record


# ---------------------------------------------------------------------------
# summary / acceptance checks
# ---------------------------------------------------------------------------
def _row_fallback_e2e(row: dict[str, Any]) -> float | None:
    if row.get("arm") != "M1b_one_delivery":
        return None
    if not row.get("ok"):
        return None
    if row.get("m1b_fallback") or row.get("m1b_classification") in ("early_but_fallback", "fallback_two"):
        return _safe_float(row.get("e2e_s"))
    return None


def _group_stats(rows: list[dict[str, Any]], arm: str, s0_rows: list[dict[str, Any]]) -> dict[str, Any]:
    arm_rows = [r for r in rows if r.get("arm") == arm]
    n = len(arm_rows)
    ok_rows = [r for r in arm_rows if r.get("ok")]
    n_ok = len(ok_rows)
    e2e_ok = [r["e2e_s"] for r in ok_rows if r.get("e2e_s") is not None]
    e2e_connected = [r["e2e_s"] for r in arm_rows if r.get("e2e_s") is not None]
    e2e_msg_ok = [r["derived"].get("e2e_msg_s") for r in ok_rows if r["derived"].get("e2e_msg_s") is not None]
    failure_stage_counts: dict[str, int] = {}
    error_code_counts: dict[str, int] = {}
    for r in arm_rows:
        if r.get("failure_stage"):
            failure_stage_counts[r["failure_stage"]] = failure_stage_counts.get(r["failure_stage"], 0) + 1
        if r.get("error_code"):
            error_code_counts[r["error_code"]] = error_code_counts.get(r["error_code"], 0) + 1
    failed_rounds = [
        {
            "round": r.get("round"),
            "arm_round": r.get("arm_round"),
            "run_id": r.get("run_id"),
            "failure_stage": r.get("failure_stage"),
            "error_code": r.get("error_code"),
            "error": r.get("error"),
            "e2e_s": r.get("e2e_s"),
            "a_quic_connected": r.get("a_quic_connected"),
            "b_handoff_ready": r.get("b_handoff_ready"),
            "m1b_hit": r.get("m1b_hit"),
            "m1b_fallback": r.get("m1b_fallback"),
            "early_used": r.get("early_used"),
            "emails_sent": r.get("emails_sent"),
            "notes": r.get("notes"),
        }
        for r in arm_rows
        if not r.get("ok")
    ]
    emails_counts: dict[str, int] = {}
    for r in arm_rows:
        key = str(r.get("emails_sent"))
        emails_counts[key] = emails_counts.get(key, 0) + 1
    n_one = sum(1 for r in arm_rows if r.get("emails_sent") == 1)
    n_one_ok = sum(1 for r in arm_rows if r.get("ok") and r.get("emails_sent") == 1)
    m1b_rows = arm_rows if arm == "M1b_one_delivery" else []
    e2e_hit = [r["e2e_s"] for r in m1b_rows if r.get("ok") and r.get("m1b_hit") and r.get("e2e_s") is not None]
    fb_rows = [r for r in m1b_rows if r.get("m1b_fallback") or r.get("m1b_classification") in ("early_but_fallback", "fallback_two")]
    fb_ok_rows = [r for r in fb_rows if r.get("ok")]
    e2e_fb_ok = [r["e2e_s"] for r in fb_ok_rows if r.get("e2e_s") is not None]
    e2e_fb_all_connected = [r["e2e_s"] for r in fb_rows if r.get("e2e_s") is not None]
    e2e_emails1 = [r["e2e_s"] for r in ok_rows if r.get("emails_sent") == 1 and r.get("e2e_s") is not None]
    e2e_emails2 = [r["e2e_s"] for r in ok_rows if r.get("emails_sent") == 2 and r.get("e2e_s") is not None]
    class_counts: dict[str, int] = {}
    for r in m1b_rows:
        cls = str(r.get("m1b_classification") or "unknown")
        class_counts[cls] = class_counts.get(cls, 0) + 1
    hit_via_counts: dict[str, int] = {}
    for r in m1b_rows:
        if r.get("m1b_hit"):
            via = str(r.get("m1b_hit_via") or "p1_reply")
            hit_via_counts[via] = hit_via_counts.get(via, 0) + 1
    fallback_reasons: dict[str, int] = {}
    for r in m1b_rows:
        if r.get("m1b_fallback"):
            reason = str((r.get("b_session") or {}).get("m1b_fallback_reason") or "unknown")
            fallback_reasons[reason] = fallback_reasons.get(reason, 0) + 1
    grace_vals = [
        r["grace_effective_s"]
        for r in m1b_rows
        if r.get("grace_effective_s") is not None and (r.get("m1b_hit") or r.get("m1b_fallback"))
    ]
    grace_dur_vals = [
        r["derived"].get("m1b_grace_duration_s")
        for r in m1b_rows
        if r["derived"].get("m1b_grace_duration_s") is not None
    ]
    pre_probe_vals = [
        r["derived"].get("m1b_pre_probe_elapsed_s")
        for r in m1b_rows
        if r["derived"].get("m1b_pre_probe_elapsed_s") is not None
    ]
    hop1_vals = [r["derived"].get("hop1_s") for r in arm_rows if r["derived"].get("hop1_s") is not None]
    hop2_vals = [r["derived"].get("hop2_s") for r in arm_rows if r["derived"].get("hop2_s") is not None]
    handshake_vals = [r["derived"].get("quic_handshake_s") for r in arm_rows if r["derived"].get("quic_handshake_s") is not None]
    msg_rtt_vals = [r["derived"].get("msg_rtt_s") for r in arm_rows if r["derived"].get("msg_rtt_s") is not None]
    hello_retry_vals = [r["hello_retries"] for r in arm_rows if r.get("hello_retries") is not None]
    ack_retry_vals = [r["ack_retries"] for r in arm_rows if r.get("ack_retries") is not None]
    p1_wire = [int(r["derived"].get("p1_wire_est") or 0) for r in arm_rows]
    p1_totals = {"sent": 0, "received": 0, "accepted": 0, "echoed": 0, "rejected": 0, "duplicates": 0}
    for r in arm_rows:
        tot = ((r.get("p1_stats") or {}).get("total") or {})
        for k in p1_totals:
            p1_totals[k] += int(tot.get(k, 0) or 0)
    # proxy observed loss
    proxy_tot = {"ab_rx": 0, "ab_dropped": 0, "ba_rx": 0, "ba_dropped": 0}
    for r in arm_rows:
        ps = r.get("proxy_stats") or {}
        proxy_tot["ab_rx"] += int(((ps.get("ab") or {}).get("rx")) or 0)
        proxy_tot["ab_dropped"] += int(((ps.get("ab") or {}).get("dropped")) or 0)
        proxy_tot["ba_rx"] += int(((ps.get("ba") or {}).get("rx")) or 0)
        proxy_tot["ba_dropped"] += int(((ps.get("ba") or {}).get("dropped")) or 0)
    proxy_rates = {
        "ab_loss_observed": round(proxy_tot["ab_dropped"] / proxy_tot["ab_rx"], 4) if proxy_tot["ab_rx"] else None,
        "ba_loss_observed": round(proxy_tot["ba_dropped"] / proxy_tot["ba_rx"], 4) if proxy_tot["ba_rx"] else None,
        "ab_rx": proxy_tot["ab_rx"],
        "ab_dropped": proxy_tot["ab_dropped"],
        "ba_rx": proxy_tot["ba_rx"],
        "ba_dropped": proxy_tot["ba_dropped"],
    }

    out: dict[str, Any] = {
        "arm": arm,
        "n_total": n,
        "n_ok": n_ok,
        "n_failed": n - n_ok,
        "success_rate": round(n_ok / n, 6) if n else None,
        "success_wilson_95": wilson(n_ok, n),
        "failed_rounds": failed_rounds,
        "failure_stage_counts": failure_stage_counts,
        "error_code_counts": error_code_counts,
        "e_msg_timeout_count": int(error_code_counts.get("E_MSG_TIMEOUT", 0)),
        "emails": {
            "total": sum(int(r.get("emails_sent") or 0) for r in arm_rows),
            "per_round_counts": emails_counts,
            "n_one": n_one,
            "n_one_ok": n_one_ok,
            "ratio_all": round(n_one / n, 6) if n else None,
            "ratio_ok": round(n_one_ok / n_ok, 6) if n_ok else None,
            "wilson_all": wilson(n_one, n),
        },
        "e2e_s": summarize_values(e2e_ok),
        "e2e_connected_all": summarize_values(e2e_connected),
        "e2e_msg_s": summarize_values(e2e_msg_ok),
        "e2e_hit_s": summarize_values(e2e_hit),
        "e2e_fallback_s": summarize_values(e2e_fb_ok),
        "e2e_fallback_connected_all": summarize_values(e2e_fb_all_connected),
        "e2e_emails1_s": summarize_values(e2e_emails1),
        "e2e_emails2_s": summarize_values(e2e_emails2),
        "hop1_s": summarize_values(hop1_vals),
        "hop2_s": summarize_values(hop2_vals),
        "quic_handshake_s": summarize_values(handshake_vals),
        "msg_rtt_s": summarize_values(msg_rtt_vals),
        "hello_retries": summarize_values(hello_retry_vals),
        "ack_retries": summarize_values(ack_retry_vals),
        "p1": {
            **p1_totals,
            "wire_est_total": int(sum(p1_wire)),
            "per_round_wire_est": summarize_values([float(x) for x in p1_wire]),
            "rounds_over_20": sum(1 for x in p1_wire if x > 20),
        },
        "proxy": proxy_rates,
        "m1b": {
            "n_pre_probed": sum(1 for r in m1b_rows if bool((r.get("b_session") or {}).get("m1b_pre_probed"))),
            "n_hit": sum(1 for r in m1b_rows if r.get("m1b_hit")),
            "n_fallback": sum(1 for r in m1b_rows if r.get("m1b_fallback")),
            "n_early_used": sum(1 for r in m1b_rows if r.get("early_used")),
            "n_early_but_fallback": sum(1 for r in m1b_rows if r.get("early_but_fallback")),
            "n_early_but_fallback_ok": sum(1 for r in m1b_rows if r.get("early_but_fallback") and r.get("ok")),
            "n_hit_ok": sum(1 for r in m1b_rows if r.get("m1b_hit") and r.get("ok")),
            "n_fallback_ok": sum(1 for r in m1b_rows if r.get("m1b_fallback") and r.get("ok")),
            "hit_rate_all": round(sum(1 for r in m1b_rows if r.get("m1b_hit")) / len(m1b_rows), 6) if m1b_rows else None,
            "fallback_rate_all": round(sum(1 for r in m1b_rows if r.get("m1b_fallback")) / len(m1b_rows), 6) if m1b_rows else None,
            "classification_counts": class_counts,
            "hit_via_counts": hit_via_counts,
            "fallback_reasons": fallback_reasons,
            "grace_effective_s": summarize_values(grace_vals),
            "grace_duration_s": summarize_values(grace_dur_vals),
            "pre_probe_elapsed_s": summarize_values(pre_probe_vals),
            "pre_probe_p1": {
                "sent": sum(int(((r.get("b_session") or {}).get("m1b_pre_stats") or {}).get("sent", 0) or 0) for r in m1b_rows),
                "received": sum(int(((r.get("b_session") or {}).get("m1b_pre_stats") or {}).get("received", 0) or 0) for r in m1b_rows),
                "echoed": sum(int(((r.get("b_session") or {}).get("m1b_pre_stats") or {}).get("echoed", 0) or 0) for r in m1b_rows),
                "accepted": sum(int(((r.get("b_session") or {}).get("m1b_pre_stats") or {}).get("accepted", 0) or 0) for r in m1b_rows),
                "rejected": sum(int(((r.get("b_session") or {}).get("m1b_pre_stats") or {}).get("rejected", 0) or 0) for r in m1b_rows),
            },
        },
    }

    # ---- fallback / hit vs S0 comparison ----------------------------------
    if arm == "M1b_one_delivery":
        s0_e2e = [r["e2e_s"] for r in s0_rows if r.get("ok") and r.get("e2e_s") is not None]
        s0_stats = summarize_values(s0_e2e)
        fb_rows_all = fb_rows
        fb_e2e_ok = [r["e2e_s"] for r in fb_rows_all if r.get("ok") and r.get("e2e_s") is not None]
        fb_e2e_conn = [r["e2e_s"] for r in fb_rows_all if r.get("e2e_s") is not None]
        fb_compare: dict[str, Any] = {
            "s0_n_ok": len(s0_e2e),
            "s0_e2e_s": s0_stats,
            "m1b_fallback_n_ok": len(fb_e2e_ok),
            "m1b_fallback_e2e_s": summarize_values(fb_e2e_ok),
            "m1b_fallback_e2e_connected_all_s": summarize_values(fb_e2e_conn),
            "criterion": "fallback e2e <= S0 p50 + 1.5 s",
            "pass": None,
            "deltas_vs_s0_p50_s": [],
        }
        if s0_stats["n"] and fb_e2e_ok:
            s0_p50 = s0_stats["p50"]
            deltas = [round(x - s0_p50, 6) for x in fb_e2e_ok]
            fb_compare["deltas_vs_s0_p50_s"] = deltas
            fb_compare["max_delta_s"] = max(deltas)
            fb_compare["min_delta_s"] = min(deltas)
            fb_compare["within_plus_1_5s"] = all(d <= 1.5 + 1e-9 for d in deltas)
            fb_compare["pass"] = bool(fb_compare["within_plus_1_5s"])
            fb_compare["per_round"] = [
                {
                    "round": r.get("round"),
                    "arm_round": r.get("arm_round"),
                    "e2e_s": r.get("e2e_s"),
                    "delta_vs_s0_p50_s": round(float(r["e2e_s"]) - s0_p50, 6),
                    "classification": r.get("m1b_classification"),
                }
                for r in fb_rows_all
                if r.get("ok") and r.get("e2e_s") is not None
            ]
        out["fallback_e2e_vs_S0"] = fb_compare
        # hit / overall e2e comparison vs S0
        hit_e2e = [r["e2e_s"] for r in m1b_rows if r.get("ok") and r.get("m1b_hit") and r.get("e2e_s") is not None]
        all_e2e = [r["e2e_s"] for r in ok_rows if r.get("e2e_s") is not None]
        compare: dict[str, Any] = {
            "s0_e2e_s": s0_stats,
            "m1b_all_e2e_s": summarize_values(all_e2e),
            "m1b_hit_e2e_s": summarize_values(hit_e2e),
        }
        if s0_stats["n"] and all_e2e:
            s0_med = s0_stats["p50"]
            compare["m1b_median_minus_s0_median_s"] = round(quantile(all_e2e, 0.5) - s0_med, 6)
            compare["m1b_median_saving_vs_s0_s"] = round(s0_med - quantile(all_e2e, 0.5), 6)
        if s0_stats["n"] and hit_e2e:
            compare["hit_median_minus_s0_median_s"] = round(quantile(hit_e2e, 0.5) - s0_stats["p50"], 6)
            compare["hit_median_saving_vs_s0_s"] = round(s0_stats["p50"] - quantile(hit_e2e, 0.5), 6)
        out["compare_vs_S0"] = compare
    return out


def _schema_check(rows: list[dict[str, Any]], *, expected_arms: list[str], expected_rounds: int) -> dict[str, Any]:
    errors: list[str] = []
    if not rows:
        errors.append("no rows")
    for i, row in enumerate(rows):
        for key in REQUIRED_FIELDS:
            if key not in row:
                errors.append(f"row {i} {row.get('run_id')}: missing field {key}")
        if row.get("arm") not in SCHEMA_ARM_ENUM:
            errors.append(f"row {i}: arm {row.get('arm')!r} not in schema enum")
        if row.get("topology") != TOPOLOGY:
            errors.append(f"row {i}: unexpected topology {row.get('topology')!r}")
        if not isinstance(row.get("ok"), bool):
            errors.append(f"row {i}: ok is not bool")
        try:
            ts = str(row.get("ts_utc") or "")
            if not re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", ts):
                errors.append(f"row {i}: ts_utc not ISO8601: {ts!r}")
        except Exception:  # noqa: BLE001
            errors.append(f"row {i}: ts_utc invalid")
        if not isinstance(row.get("timestamps"), dict) or not isinstance(row.get("counters"), dict) or not isinstance(row.get("derived"), dict):
            errors.append(f"row {i}: timestamps/counters/derived must be objects")
        for key in ("e2e_s", "a_bound", "b_bound", "grace_effective_s"):
            val = row.get(key)
            if val is not None and not isinstance(val, (int, float)):
                errors.append(f"row {i}: {key} must be number|null")
        for key in ("hello_retries", "ack_retries", "emails_sent"):
            if not isinstance(row.get(key), int):
                errors.append(f"row {i}: {key} must be int")
    per_arm: dict[str, int] = {}
    for row in rows:
        per_arm[str(row.get("arm"))] = per_arm.get(str(row.get("arm")), 0) + 1
    expected_counts = {arm: int(expected_rounds) for arm in expected_arms}
    attempts_complete = per_arm == expected_counts
    if not attempts_complete:
        errors.append(f"attempt counts {per_arm} != expected {expected_counts}")
    return {
        "schema_required_fields_ok": not errors,
        "required_fields": list(REQUIRED_FIELDS),
        "arm_enum_ok": all(r.get("arm") in SCHEMA_ARM_ENUM for r in rows),
        "topology_ok": all(r.get("topology") == TOPOLOGY for r in rows),
        "ts_utc_ok": all(isinstance(r.get("ts_utc"), str) and bool(re.match(r"^\d{4}-\d{2}-\d{2}T", str(r.get("ts_utc")))) for r in rows),
        "attempts_complete": attempts_complete,
        "attempts_per_arm": per_arm,
        "expected_per_arm": expected_counts,
        "errors": errors[:100],
    }


def _whitelist_check(rows: list[dict[str, Any]], params: dict[str, Any], psk_values: list[str] | None = None) -> dict[str, Any]:
    """No secrets / real mailboxes / external test network in the records."""
    text = json.dumps(rows, ensure_ascii=False)
    checks: dict[str, Any] = {
        "no_psk_in_output": True,
        "no_real_mailbox_domains": True,
        "only_loopback_targets": True,
        "stun_disabled": True,
        "signal_mode_file_only": True,
    }
    for psk in psk_values or []:
        if psk and psk in text:
            checks["no_psk_in_output"] = False
    if re.search(r"@(?:126|163|qq|gmail|outlook|sina|189|139)\.(?:com|cn)", text, re.IGNORECASE):
        checks["no_real_mailbox_domains"] = False
    # Scan explicit network targets/configs.
    for row in rows:
        for side in ("a_session", "b_session"):
            s = row.get(side) or {}
            for c in (s.get("my_candidates") or []) + (s.get("peer_candidates") or []):
                if not isinstance(c, dict) or c.get("ip") not in ("127.0.0.1", "::1", "localhost", None):
                    checks["only_loopback_targets"] = False
    if params.get("stun_servers") not in ([], (), None):
        checks["stun_disabled"] = False
    if params.get("signal") != "file":
        checks["signal_mode_file_only"] = False
    checks["pass"] = all(bool(v) for k, v in checks.items() if k != "pass")
    return checks


def build_acceptance(arms: dict[str, Any], rows: list[dict[str, Any]], schema: dict[str, Any], whitelist: dict[str, Any]) -> dict[str, Any]:
    m1b = arms.get("M1b_one_delivery")
    s0 = arms.get("S0_serial")
    checks: dict[str, Any] = {}

    def add(name: str, value: Any, detail: str = "") -> None:
        checks[name] = {"pass": value, "detail": detail}

    add("schema_required_fields", bool(schema.get("schema_required_fields_ok")), "; ".join(schema.get("errors", [])[:3]))
    add("attempts_complete", bool(schema.get("attempts_complete")), f"per_arm={schema.get('attempts_per_arm')}")
    add("whitelist_no_secrets_or_real_mail", bool(whitelist.get("pass")), "see whitelist_check")
    if m1b is not None:
        add("m1b_success_rate_ge_95pct", m1b["success_rate"] is not None and m1b["success_rate"] >= 0.95, f"success={m1b['success_rate']} (n={m1b['n_total']})")
        add("m1b_zero_E_MSG_TIMEOUT", m1b["e_msg_timeout_count"] == 0, f"count={m1b['e_msg_timeout_count']}")
        hit_bad = [
            r.get("run_id")
            for r in rows
            if r.get("arm") == "M1b_one_delivery" and r.get("m1b_hit") and r.get("emails_sent") != 1
        ]
        add("m1b_hit_implies_single_email", not hit_bad, f"bad={hit_bad[:5]}")
        fb_bad = [
            r.get("run_id")
            for r in rows
            if r.get("arm") == "M1b_one_delivery" and r.get("m1b_fallback") and r.get("b_emails_sent", 0) < 1
        ]
        add("m1b_fallback_implies_B_email", not fb_bad, f"bad={fb_bad[:5]}")
        unclassified = [
            r.get("run_id")
            for r in rows
            if r.get("arm") == "M1b_one_delivery" and r.get("m1b_classification") in (None, "", "other")
        ]
        add("m1b_all_rounds_explainable", not unclassified, f"unclassified={unclassified[:5]}")
        fb_cmp = m1b.get("fallback_e2e_vs_S0") or {}
        if s0 is not None and fb_cmp.get("pass") is not None:
            add(
                "fallback_e2e_le_S0_p50_plus_1p5s",
                bool(fb_cmp.get("pass")),
                f"max_delta={fb_cmp.get('max_delta_s')}s deltas={fb_cmp.get('deltas_vs_s0_p50_s')}",
            )
        else:
            add("fallback_e2e_le_S0_p50_plus_1p5s", None, "needs S0_serial arm in same run and >=1 ok fallback round")
        add(
            "m1b_at_least_20_rounds",
            m1b["n_total"] >= 20,
            f"n={m1b['n_total']}",
        )
    if s0 is not None:
        add("s0_success_rate_ge_95pct", s0["success_rate"] is not None and s0["success_rate"] >= 0.95, f"success={s0['success_rate']} (n={s0['n_total']})")
        add("s0_at_least_10_rounds", s0["n_total"] >= 10, f"n={s0['n_total']}")
        add("s0_no_early_used", all(not r.get("early_used") for r in rows if r.get("arm") == "S0_serial"), "S0 must be non-early")
        add("s0_emails_two", all(r.get("emails_sent") == 2 for r in rows if r.get("arm") == "S0_serial"), "S0 must send 2 candidate emails")
    hard = [k for k, v in checks.items() if v.get("pass") is False]
    unknown = [k for k, v in checks.items() if v.get("pass") is None]
    return {
        "checks": checks,
        "hard_failures": hard,
        "not_applicable": unknown,
        "overall_pass": (not hard) and bool(checks) and all(v.get("pass") is True or v.get("pass") is None for v in checks.values()),
        "target": "post-fix: >=20 M1b rounds, >=10-20 S0, success >=95%, 0 E_MSG_TIMEOUT, fallback e2e <= S0 p50 + 1.5 s, hit/fallback explainable",
    }


def build_summary(
    rows: list[dict[str, Any]],
    *,
    args: argparse.Namespace,
    code_meta: dict[str, Any],
    started_at: float,
    ended_at: float,
    psk_values: list[str] | None = None,
) -> dict[str, Any]:
    expected_arms = ["S0_serial", "M1b_one_delivery"] if args.arm == "both" else [args.arm]
    s0_rows = [r for r in rows if r.get("arm") == "S0_serial"]
    arms = {arm: _group_stats(rows, arm, s0_rows) for arm in expected_arms}
    schema = _schema_check(rows, expected_arms=expected_arms, expected_rounds=int(args.rounds))
    params = {
        "cmdline": sys.argv,
        "seed": args.seed,
        "rounds": args.rounds,
        "arm": args.arm,
        "out_dir": str(Path(args.out_dir).resolve()),
        "hop1_s": args.hop1,
        "hop2_s": args.hop2,
        "hop_jitter_s": args.hop_jitter,
        "stagger_s": args.stagger,
        "imap_poll_interval_s": args.imap_poll_interval,
        "a_poll_block_s": args.a_poll_block,
        "b_poll_block_s": args.b_poll_block,
        "oneway_ms": args.oneway_ms,
        "jitter_ms": args.jitter_ms,
        "oneway_ab_ms": args.oneway_ab_ms,
        "oneway_ba_ms": args.oneway_ba_ms,
        "jitter_ab_ms": args.jitter_ab_ms,
        "jitter_ba_ms": args.jitter_ba_ms,
        "loss": args.loss,
        "loss_ab": args.loss_ab,
        "loss_ba": args.loss_ba,
        "burst_loss": args.burst_loss,
        "burst_loss_ab": args.burst_loss_ab,
        "burst_loss_ba": args.burst_loss_ba,
        "burst_duration_ms": args.burst_duration_ms,
        "burst_duration_ab_ms": args.burst_duration_ab_ms,
        "burst_duration_ba_ms": args.burst_duration_ba_ms,
        "large_loss_ab": args.large_loss_ab,
        "large_loss_ba": args.large_loss_ba,
        "large_bytes": args.large_bytes,
        "blackout_ab": args.blackout_ab,
        "blackout_ba": args.blackout_ba,
        "m1b_grace_s": args.m1b_grace,
        "m1b_grace_max_s": args.m1b_grace_max,
        "m1b_grace_adaptive": bool(args.m1b_grace_adaptive),
        "m1b_probe_interval_s": args.m1b_probe_interval,
        "early_quic_delay_s": args.early_quic_delay,
        "stun_rtt_ms": args.stun_rtt_ms,
        "message_timeout_s": args.message_timeout,
        "message_retry_interval_s": args.message_retry_interval,
        "handoff_timeout_s": args.handoff_timeout,
        "punch_window_s": args.punch_window,
        "punch_interval_s": args.punch_interval,
        "signal_timeout_s": args.signal_timeout,
        "linger_s": args.linger,
        "client_linger_s": args.client_linger,
        "round_timeout_s": args.round_timeout,
        "force_fallback": bool(args.force_fallback),
        "force_fallback_mode": args.force_fallback_mode,
        "force_fallback_window_ms": args.force_fallback_window_ms,
        "stun_servers": [],
        "signal": "file",
        "host": "127.0.0.1",
        "advertise_host": "127.0.0.1",
        "no_real_mail": True,
    }
    whitelist = _whitelist_check(rows, params, psk_values=psk_values)
    acceptance = build_acceptance(arms, rows, schema, whitelist)
    cfg_fields = {f.name for f in dataclasses.fields(Config)}
    requested_cfg = (
        "m1b_grace",
        "m1b_grace_max",
        "m1b_grace_adaptive",
        "m1b_probe_interval",
        "early_quic_delay",
        "stun_rtt_ms",
    )
    cfg_support = {key: (key in cfg_fields) for key in requested_cfg}
    return {
        "exp_id": EXP_ID,
        "topology": TOPOLOGY,
        "label": str(getattr(args, "label", "") or ""),
        "generated_at": _now_iso(),
        "started_at": round(started_at, 6),
        "ended_at": round(ended_at, 6),
        "duration_s": round(ended_at - started_at, 6),
        "code": code_meta,
        "params": params,
        "arms": arms,
        "n_rows": len(rows),
        "schema_check": schema,
        "whitelist_check": whitelist,
        "acceptance": acceptance,
        "config_support": {
            "requested_m1b_probe_interval_s": args.m1b_probe_interval,
            "config_fields_present": cfg_support,
            "note": (
                "Fields absent from the imported p2p.config.Config are ignored. "
                "HEAD c3738a6 has none of m1b_grace_max/m1b_grace_adaptive/m1b_probe_interval "
                "(grace 0.8 s and pre-probe interval 0.1 s are hardcoded); stage-0 fixed code supports them."
            ),
        },
    }


def _fmt_stats(st: dict[str, Any]) -> str:
    if not st or not st.get("n"):
        return "n=0"
    return "{n} 个: p50={p50} p95={p95} min={min} max={max}".format(**st)


def render_summary_md(summary: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append(f"# M1b slow-path simulator summary — {summary.get('exp_id')}")
    lines.append("")
    lines.append(f"- generated_at: {summary.get('generated_at')}")
    lines.append(f"- topology: `{summary.get('topology')}`; rows: {summary.get('n_rows')}; duration: {summary.get('duration_s')} s")
    code = summary.get("code") or {}
    lines.append(f"- code: repo=`{code.get('repo_root')}`, commit=`{code.get('code_commit')}` dirty={code.get('code_dirty')}, digest=`{code.get('code_digest_short')}`")
    if code.get("archive_origin"):
        lines.append(f"- archive origin: `{code.get('archive_origin').splitlines()[0]}`")
    params = summary.get("params") or {}
    lines.append("")
    lines.append("## 参数（实际使用）")
    lines.append("")
    lines.append("```json")
    lines.append(
        json.dumps(
            {
                k: params[k]
                for k in (
                    "seed",
                    "rounds",
                    "arm",
                    "hop1_s",
                    "hop2_s",
                    "hop_jitter_s",
                    "a_poll_block_s",
                    "b_poll_block_s",
                    "oneway_ms",
                    "jitter_ms",
                    "loss",
                    "loss_ab",
                    "loss_ba",
                    "burst_loss",
                    "burst_loss_ab",
                    "burst_loss_ba",
                    "burst_duration_ms",
                    "large_loss_ab",
                    "large_loss_ba",
                    "large_bytes",
                    "blackout_ab",
                    "blackout_ba",
                    "m1b_grace_s",
                    "m1b_grace_max_s",
                    "m1b_grace_adaptive",
                    "m1b_probe_interval_s",
                    "stun_rtt_ms",
                    "message_timeout_s",
                    "message_retry_interval_s",
                    "force_fallback",
                    "force_fallback_mode",
                )
                if k in params
            },
            ensure_ascii=False,
            indent=1,
        )
    )
    lines.append("```")
    lines.append("")
    lines.append("## 每臂汇总")
    lines.append("")
    lines.append("| arm | n/ok | success | E_MSG_TIMEOUT | e2e p50 (p95) | hit/fallback | early_but_fallback | emails=1 | p1 wire max |")
    lines.append("|---|---|---|---|---|---|---|---|---|")
    for arm, g in (summary.get("arms") or {}).items():
        e2e = g.get("e2e_s") or {}
        m1b = g.get("m1b") or {}
        lines.append(
            "| {arm} | {ok}/{n} | {sr} | {to} | {p50} ({p95}) | {hit}/{fb} | {ebf} | {one}/{n} | {p1max} |".format(
                arm=arm,
                n=g.get("n_total"),
                ok=g.get("n_ok"),
                sr=g.get("success_rate"),
                to=g.get("e_msg_timeout_count"),
                p50=e2e.get("p50"),
                p95=e2e.get("p95"),
                hit=m1b.get("n_hit"),
                fb=m1b.get("n_fallback"),
                ebf=m1b.get("n_early_but_fallback"),
                one=(g.get("emails") or {}).get("n_one"),
                p1max=(g.get("p1") or {}).get("per_round_wire_est", {}).get("max"),
            )
        )
    lines.append("")
    for arm, g in (summary.get("arms") or {}).items():
        lines.append(f"### {arm}")
        lines.append("")
        lines.append(f"- 成功 {g.get('n_ok')}/{g.get('n_total')}（Wilson {g.get('success_wilson_95')}）；失败 stage={g.get('failure_stage_counts')}，code={g.get('error_code_counts')}")
        lines.append(f"- e2e(ok): {_fmt_stats(g.get('e2e_s'))}；e2e(all connected): {_fmt_stats(g.get('e2e_connected_all'))}")
        lines.append(f"- hop1: {_fmt_stats(g.get('hop1_s'))}；hop2: {_fmt_stats(g.get('hop2_s'))}；handshake: {_fmt_stats(g.get('quic_handshake_s'))}；msg_rtt: {_fmt_stats(g.get('msg_rtt_s'))}")
        lines.append(f"- P1 total={ {k: (g.get('p1') or {}).get(k) for k in ('sent','received','accepted','echoed','rejected','duplicates')} }；wire_est_total={(g.get('p1') or {}).get('wire_est_total')}；per_round={_fmt_stats((g.get('p1') or {}).get('per_round_wire_est'))}；over20={(g.get('p1') or {}).get('rounds_over_20')}")
        lines.append(f"- proxy observed: {g.get('proxy')}")
        if arm == "M1b_one_delivery":
            m1b = g.get("m1b") or {}
            lines.append(f"- M1b: pre_probed={m1b.get('n_pre_probed')} hit={m1b.get('n_hit')} fallback={m1b.get('n_fallback')} early_used={m1b.get('n_early_used')} early_but_fallback={m1b.get('n_early_but_fallback')} (ok={m1b.get('n_early_but_fallback_ok')})")
            lines.append(f"- M1b classification={m1b.get('classification_counts')}; hit_via={m1b.get('hit_via_counts')}; fallback_reasons={m1b.get('fallback_reasons')}")
            lines.append(f"- grace_effective: {_fmt_stats(m1b.get('grace_effective_s'))}；grace_duration(measured): {_fmt_stats(m1b.get('grace_duration_s'))}；pre_probe_elapsed: {_fmt_stats(m1b.get('pre_probe_elapsed_s'))}")
            lines.append(f"- pre_probe P1: {m1b.get('pre_probe_p1')}")
            fb = g.get("fallback_e2e_vs_S0") or {}
            lines.append(f"- fallback vs S0: {json.dumps(fb, ensure_ascii=False)}")
            lines.append(f"- compare vs S0: {json.dumps(g.get('compare_vs_S0') or {}, ensure_ascii=False)}")
            if g.get("failed_rounds"):
                lines.append("- 失败轮：")
                for fr in g["failed_rounds"]:
                    lines.append(f"  - round {fr.get('round')} ({fr.get('run_id')}): {fr.get('failure_stage')}/{fr.get('error_code')} hit={fr.get('m1b_hit')} fallback={fr.get('m1b_fallback')} early={fr.get('early_used')} emails={fr.get('emails_sent')} e2e={fr.get('e2e_s')} notes={fr.get('notes')}")
        lines.append("")
    acc = summary.get("acceptance") or {}
    lines.append("## 验收 / 白名单检查")
    lines.append("")
    lines.append(f"- overall_pass: **{acc.get('overall_pass')}**；hard_failures={acc.get('hard_failures')}；not_applicable={acc.get('not_applicable')}")
    for name, item in (acc.get("checks") or {}).items():
        lines.append(f"- `{name}`: pass={item.get('pass')} — {item.get('detail')}")
    lines.append("")
    lines.append("## Schema / 白名单")
    lines.append("")
    lines.append(f"- schema: required_ok={ (summary.get('schema_check') or {}).get('schema_required_fields_ok') }, attempts_complete={ (summary.get('schema_check') or {}).get('attempts_complete') }")
    if (summary.get("schema_check") or {}).get("errors"):
        lines.append(f"- schema errors: {(summary.get('schema_check') or {}).get('errors')[:10]}")
    lines.append(f"- whitelist: {json.dumps(summary.get('whitelist_check') or {}, ensure_ascii=False)}")
    cs = summary.get("config_support") or {}
    lines.append(f"- config_support: {json.dumps(cs, ensure_ascii=False)}")
    lines.append("")
    lines.append("## 逐轮结果")
    lines.append("")
    # The per-round table is appended by the caller (render_rounds_table).
    return "\n".join(lines) + "\n"


def render_rounds_table(rows: list[dict[str, Any]]) -> str:
    lines = ["| round | arm | ok | e2e_s | emails | m1b_class | hit/fallback | early | error | notes |", "|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        lines.append(
            "| {round} | {arm} | {ok} | {e2e} | {emails} | {cls} | {hit}/{fb} | {early} | {err} | {notes} |".format(
                round=r.get("round"),
                arm=r.get("arm"),
                ok=r.get("ok"),
                e2e=("" if r.get("e2e_s") is None else f"{r['e2e_s']:.3f}"),
                emails=r.get("emails_sent"),
                cls=r.get("m1b_classification"),
                hit=int(bool(r.get("m1b_hit"))),
                fb=int(bool(r.get("m1b_fallback"))),
                early=int(bool(r.get("early_used"))),
                err=("" if not r.get("error_code") else f"{r.get('failure_stage')}/{r.get('error_code')}"),
                notes=str(r.get("notes") or "").replace("|", "/"),
            )
        )
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="M1b slow-path simulator (localhost Session + real QUIC handoff + user-space UDP proxy)",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    # experiment shape
    ap.add_argument("--rounds", type=int, default=24, help="rounds per arm")
    ap.add_argument("--arm", choices=ALLOWED_ARMS, default="both", help="arm(s) to run")
    ap.add_argument("--seed", type=int, default=20261218)
    ap.add_argument("--out-dir", default="/tmp/m1b_sim_out")
    ap.add_argument("--label", default="", help="free-form label saved into summary/config")
    ap.add_argument("--overwrite", action="store_true", help="replace existing rounds.jsonl in out-dir")
    ap.add_argument("--summarize-only", action="store_true", help="regenerate summary from existing rounds.jsonl")
    # delayed file signalling (hop visibility)
    ap.add_argument("--hop1", type=float, default=5.5, help="nominal A candidate -> B visible delay (s)")
    ap.add_argument("--hop2", type=float, default=1.1, help="nominal B candidate -> A visible delay (s)")
    ap.add_argument("--hop-jitter", type=float, default=0.2, help="extra uniform 0..jitter per hop per round")
    ap.add_argument("--stagger", type=float, default=1.0, help="B session starts first, A after this delay (s)")
    ap.add_argument("--imap-poll-interval", type=float, default=0.5)
    ap.add_argument("--a-poll-block", type=float, default=0.15, help="A IMAP poll blocking per recv call (s); delays early-probe socket checks")
    ap.add_argument("--b-poll-block", type=float, default=0.0, help="B IMAP poll blocking per recv call (s)")
    # data plane
    ap.add_argument("--oneway-ms", type=float, default=100.0, help="base one-way delay both directions")
    ap.add_argument("--jitter-ms", type=float, default=100.0, help="extra uniform jitter 0..jitter per packet")
    ap.add_argument("--oneway-ab-ms", type=float, default=None)
    ap.add_argument("--oneway-ba-ms", type=float, default=None)
    ap.add_argument("--jitter-ab-ms", type=float, default=None)
    ap.add_argument("--jitter-ba-ms", type=float, default=None)
    ap.add_argument("--loss", type=float, default=0.0, help="independent per-packet loss (both directions)")
    ap.add_argument("--loss-ab", type=float, default=None, help="A->B independent loss (overrides --loss)")
    ap.add_argument("--loss-ba", type=float, default=None, help="B->A independent loss (overrides --loss)")
    ap.add_argument("--burst-loss", type=float, default=0.0, help="per-packet probability to start a blackout (both dirs)")
    ap.add_argument("--burst-loss-ab", type=float, default=None)
    ap.add_argument("--burst-loss-ba", type=float, default=None)
    ap.add_argument("--burst-duration-ms", type=float, default=2000.0, help="blackout duration once started")
    ap.add_argument("--burst-duration-ab-ms", type=float, default=None)
    ap.add_argument("--burst-duration-ba-ms", type=float, default=None)
    ap.add_argument("--large-loss-ab", type=float, default=0.0, help="extra A->B loss for datagrams >= --large-bytes")
    ap.add_argument("--large-loss-ba", type=float, default=0.0)
    ap.add_argument("--large-bytes", type=int, default=500)
    ap.add_argument("--blackout-ab", default=None, help="deterministic A->B blackout(s): offset_ms:duration_ms[,...] relative to A start")
    ap.add_argument("--blackout-ba", default=None)
    ap.add_argument("--force-fallback", "--drop-echo-replies", "--cold-nat", dest="force_fallback", action="store_true", help="force B's pre-probe to miss A's reply (fallback verification)")
    ap.add_argument("--force-fallback-mode", choices=("replies", "probes", "both"), default="replies")
    ap.add_argument("--force-fallback-window-ms", type=float, default=None, help="default: m1b_grace*1000 + 150")
    # M1b / handoff / timing knobs
    ap.add_argument("--m1b-grace", type=float, default=0.8)
    ap.add_argument("--m1b-grace-max", type=float, default=2.5)
    ap.add_argument("--m1b-grace-adaptive", action=argparse.BooleanOptionalAction, default=True)
    ap.add_argument("--m1b-probe-interval", type=float, default=0.1, help="requested pre-probe interval (baseline 0.1; post-fix 0.2)")
    ap.add_argument("--early-quic-delay", type=float, default=0.0)
    ap.add_argument("--stun-rtt-ms", type=float, default=300.0, help="injected path RTT for adaptive grace (0 disables; no real STUN)")
    ap.add_argument("--message-timeout", type=float, default=8.0)
    ap.add_argument("--message-retry-interval", type=float, default=1.0, help="hello/ack retry interval passed to fixed _run_handoff (ignored by HEAD)")
    ap.add_argument("--handoff-timeout", type=float, default=15.0)
    ap.add_argument("--punch-window", type=float, default=15.0)
    ap.add_argument("--punch-interval", type=float, default=0.2)
    ap.add_argument("--signal-timeout", type=float, default=45.0)
    ap.add_argument("--quic-idle-timeout", type=float, default=30.0)
    ap.add_argument("--linger", type=float, default=1.5)
    ap.add_argument("--client-linger", type=float, default=0.15)
    ap.add_argument("--round-timeout", type=float, default=50.0)
    return ap.parse_args(argv)


def _plan_sequence(arms: list[str], rounds: int, seed: int) -> list[tuple[int, str, int]]:
    """Return [(global_round, arm, arm_round), ...]."""
    out: list[tuple[int, str, int]] = []
    if len(arms) == 1:
        for i in range(rounds):
            out.append((i, arms[0], i))
        return out
    rng = _stable_rng("plan", seed, ",".join(arms), rounds)
    per_arm = {a: 0 for a in arms}
    g = 0
    for _ in range(rounds):
        order = list(arms)
        rng.shuffle(order)
        for arm in order:
            out.append((g, arm, per_arm[arm]))
            per_arm[arm] += 1
            g += 1
    return out


def _write_json(path: Path, obj: Any) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    rows_path = out_dir / "rounds.jsonl"
    summary_path = out_dir / "summary.json"
    md_path = out_dir / "summary.md"
    config_path = out_dir / "config.json"
    code_meta = code_info()
    started_at = time.time()
    psk_values: list[str] = []
    expected_arms = ["S0_serial", "M1b_one_delivery"] if args.arm == "both" else [args.arm]

    if args.summarize_only:
        if not rows_path.is_file():
            print(f"[error] no rounds.jsonl in {out_dir}", file=sys.stderr)
            return 2
        rows = [json.loads(line) for line in rows_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        cfg_path = out_dir / "config.json"
        if cfg_path.is_file():
            try:
                saved = json.loads(cfg_path.read_text(encoding="utf-8"))
                for k, v in (saved.get("args") or {}).items():
                    if hasattr(args, k) and k not in ("summarize_only",):
                        setattr(args, k, v)
            except Exception:  # noqa: BLE001
                pass
        summary = build_summary(rows, args=args, code_meta=code_meta, started_at=started_at, ended_at=time.time(), psk_values=psk_values)
        _write_json(summary_path, summary)
        md = render_summary_md(summary) + "\n" + render_rounds_table(rows)
        md_path.write_text(md, encoding="utf-8")
        print(f"[summary] {md_path} ({len(rows)} rows)")
        return 0

    if rows_path.exists() and rows_path.stat().st_size > 0 and not args.overwrite:
        print(
            f"[error] {rows_path} already exists; use --overwrite or a fresh --out-dir",
            file=sys.stderr,
        )
        return 2

    # safety assertions: local only, no real mail/STUN/network
    assert args.signal_timeout > 0 and args.message_timeout > 0
    assert args.hop1 >= 0 and args.hop2 >= 0
    if args.m1b_grace_max < args.m1b_grace:
        args.m1b_grace_max = args.m1b_grace
    # patch Session.bind_udp for the whole run (restored in finally)
    p2p_session.bind_udp = _sim_bind_udp

    sequence = _plan_sequence(expected_arms, int(args.rounds), int(args.seed))
    print(
        f"[sim] exp={EXP_ID} arms={expected_arms} rounds/arm={args.rounds} total={len(sequence)} seed={args.seed} "
        f"out={out_dir}",
        flush=True,
    )
    print(
        f"[sim] code={code_meta['code_commit_label']} repo={code_meta['repo_root']} p2p={code_meta['p2p_file']}",
        flush=True,
    )
    print(
        f"[sim] grace={args.m1b_grace}/{args.m1b_grace_max} adaptive={args.m1b_grace_adaptive} probe_interval={args.m1b_probe_interval} "
        f"message_timeout={args.message_timeout} hop1={args.hop1} hop2={args.hop2} "
        f"oneway={args.oneway_ms}ms jitter={args.jitter_ms}ms loss={args.loss} loss_ab={args.loss_ab} loss_ba={args.loss_ba} "
        f"burst={args.burst_loss} burst_dur={args.burst_duration_ms}ms force_fallback={args.force_fallback}",
        flush=True,
    )

    run_meta = {
        "exp_id": EXP_ID,
        "label": args.label,
        "started_at": _now_iso(),
        "code": code_meta,
        "args": vars(args),
        "out_dir": str(out_dir),
        "note": "localhost only; real Session + real QUIC handoff over user-space UDP proxy; no real mailboxes/STUN/network",
    }
    _write_json(config_path, run_meta)

    rows: list[dict[str, Any]] = []
    try:
        with rows_path.open("w", encoding="utf-8") as fh:
            for global_round, arm, arm_round in sequence:
                record = run_round(
                    args,
                    round_idx=global_round,
                    arm=arm,
                    arm_round=arm_round,
                    out_dir=out_dir,
                    code_meta=code_meta,
                )
                rows.append(record)
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
                e2e = record.get("e2e_s")
                print(
                    f"[round {global_round:03d}] arm={arm} ok={record['ok']} e2e={('%.3f' % e2e) if e2e is not None else 'None'} "
                    f"emails={record['emails_sent']} m1b_hit={record['m1b_hit']} fb={record['m1b_fallback']} "
                    f"early={record['early_used']} err={record['failure_stage']}/{record['error_code']} "
                    f"p1_wire={record['p1_stats']['wire_est']} elapsed={record['elapsed_s']:.2f}s",
                    flush=True,
                )
    finally:
        p2p_session.bind_udp = _ORIG_BIND_UDP

    ended_at = time.time()
    summary = build_summary(rows, args=args, code_meta=code_meta, started_at=started_at, ended_at=ended_at, psk_values=psk_values)
    _write_json(summary_path, summary)
    md = render_summary_md(summary) + "\n" + render_rounds_table(rows)
    md_path.write_text(md, encoding="utf-8")
    print(f"[summary] {summary_path}", flush=True)
    print(f"[summary] {md_path}", flush=True)
    acc = summary.get("acceptance") or {}
    print(f"[acceptance] overall_pass={acc.get('overall_pass')} hard_failures={acc.get('hard_failures')}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
