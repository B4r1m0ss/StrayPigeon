#!/usr/bin/env python3
"""T08 S3 weak-network bench: raw aioquic vs app path under VM netem + qlog.

One script, three faces:

* **orchestrator** (default): bootstraps a rootless user+mount+net namespace
  (``unshare -Urnm``), creates two netns ``t08a`` (A: raw client / app
  initiator) and ``t08b`` (B: raw server / app responder) connected by a veth
  pair, applies per-direction ``netem`` before every round, runs the
  pre-registered interleaved arm schedule, records per-round JSONL rows (all
  attempts, including timeouts/failures), parses the qlogs into a compact
  per-round block and ``qlog_summary.json``, and writes meta/environment files.
* **raw-server** / **raw-client**: internal roles executed by the orchestrator
  inside the respective netns (``ip netns exec t08a|t08b``).  They implement the
  raw aioquic transfer exactly in the spirit of the old
  ``prototypes/weaknet_bench.py`` (one ack on stream 0 after all streams end).
* **app path**: the orchestrator launches ``t08_app_runner.py`` in each netns;
  that wrapper runs the real ``experiments/b1/remote_probe.py`` (Session +
  PunchQuic handoff + FileSender/FileReceiver) and monkeypatches the aioquic
  configuration factories for qlog/tuned parameters.

Safety: no real mailboxes, no STUN, no external network; signal=file only;
per-round random PSK for the app path (never written to outputs); netns
addresses are synthetic ``192.0.2.88/2``.  The VM's LAN IP is never recorded
here (only in the raw <raw-archive>/T08 logs when present in remote_probe output).

Usage (on the VM, from a disk directory such as ``~/t08``):

    ~/stray/.venv/bin/python ~/t08/stray/experiments/b1/t08_weaknet_bench.py \\
        --smoke --run-dir ~/t08/smoke_$(date +%Y%m%d_%H%M%S)

    ~/stray/.venv/bin/python ~/t08/stray/experiments/b1/t08_weaknet_bench.py \\
        --run-dir ~/t08/formal_$(date +%Y%m%d_%H%M%S)

The orchestrator re-execs itself under ``unshare -Urnm`` unless ``--inside`` /
``--no-unshare`` is given; ``--inside`` runs the netns setup in the current
namespace (must be a rootless userns where /run can be made a tmpfs).
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import json
import os
import random
import re
import resource
import secrets
import shutil
import signal
import socket
import statistics as st
import subprocess
import sys
import time
import traceback
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
for _p in (str(REPO_ROOT), str(SCRIPT_DIR)):
    if _p in sys.path:
        sys.path.remove(_p)
    sys.path.insert(0, _p)

import t08_analyze as t08a  # noqa: E402

EXP_ID = "T08_S3_weaknet"
ALPN = "stray-pigeon/1"
RAW_PORT = 41000
APP_PORT_A = 40100
APP_PORT_B = 40101
NS_A = "t08a"
NS_B = "t08b"
DEV_A = "t08va"
DEV_B = "t08vb"

NETEM: dict[str, list[str]] = {
    "rate100": ["rate", "100mbit"],
    "rate100_d100": ["rate", "100mbit", "delay", "100ms"],
    "rate100_l1": ["rate", "100mbit", "loss", "1%"],
    "rate100_d100_l1": ["rate", "100mbit", "delay", "100ms", "loss", "1%"],
}
NETEM_SPEC: dict[str, str] = {
    "rate100": "rate 100mbit",
    "rate100_d100": "rate 100mbit delay 100ms",
    "rate100_l1": "rate 100mbit loss 1%",
    "rate100_d100_l1": "rate 100mbit delay 100ms loss 1%",
}
# expected ping avg-ms window per condition (after ARP warm-up)
PING_EXPECT: dict[str, tuple[float, float]] = {
    "rate100": (0.0, 30.0),
    "rate100_l1": (0.0, 30.0),
    "rate100_d100": (170.0, 290.0),
    "rate100_d100_l1": (170.0, 290.0),
}

MIB = 1024 * 1024
ARMS: dict[str, dict[str, Any]] = {
    "raw_reno": {
        "family": "raw", "cc": "reno", "streams": 1,
        "max_data": 1 * MIB, "max_stream_data": 1 * MIB, "max_datagram_size": 1200,
        "tuning": "none", "label": "raw aioquic, reno, default flow/MTU",
    },
    "raw_cubic": {
        "family": "raw", "cc": "cubic", "streams": 1,
        "max_data": 1 * MIB, "max_stream_data": 1 * MIB, "max_datagram_size": 1200,
        "tuning": "none", "label": "raw aioquic, cubic, default flow/MTU",
    },
    "raw_reno_tuned": {
        "family": "raw", "cc": "reno", "streams": 1,
        "max_data": 16 * MIB, "max_stream_data": 8 * MIB, "max_datagram_size": 1400,
        "tuning": "flow_mtu", "label": "raw aioquic, reno + flow/MTU tuned (attribution arm)",
    },
    "raw_cubic_tuned": {
        "family": "raw", "cc": "cubic", "streams": 1,
        "max_data": 16 * MIB, "max_stream_data": 8 * MIB, "max_datagram_size": 1400,
        "tuning": "flow_mtu", "label": "raw aioquic, cubic + flow/MTU tuned",
    },
    "raw_cubic_tuned_4s": {
        "family": "raw", "cc": "cubic", "streams": 4,
        "max_data": 16 * MIB, "max_stream_data": 8 * MIB, "max_datagram_size": 1400,
        "tuning": "flow_mtu", "label": "raw aioquic, cubic + flow/MTU tuned, 4 streams",
    },
    "app_default": {
        "family": "app", "cc": "reno", "streams": 1,
        "max_data": 1 * MIB, "max_stream_data": 1 * MIB, "max_datagram_size": 1200,
        "tuning": "none", "label": "app Session+PunchQuic+FileSender, aioquic defaults (+qlog)",
    },
    "app_tuned": {
        "family": "app", "cc": "cubic", "streams": 1,
        "max_data": 16 * MIB, "max_stream_data": 8 * MIB, "max_datagram_size": 1400,
        "tuning": "tuned", "label": "app Session+PunchQuic+FileSender, cubic+flow/MTU tuned",
    },
}
MAIN_ARMS = ["raw_reno", "raw_cubic", "raw_reno_tuned", "raw_cubic_tuned", "raw_cubic_tuned_4s", "app_default", "app_tuned"]
DECOMP_FAMILIES = ["raw_reno", "app_default"]
DECOMP_CONDITIONS = ["rate100", "rate100_d100", "rate100_l1"]
SMOKE_ARMS = ["raw_reno", "raw_cubic", "app_default", "app_tuned"]

SCHEMA_TIMESTAMP_KEYS = [
    "a_bound", "b_bound", "a_sent", "b_sent", "a_peer_ready", "b_peer_ready",
    "a_first_p1", "b_first_p1", "a_punch_start", "b_punch_start",
    "a_quic_ready", "b_quic_ready", "quic_connected", "file_done", "fallback_decided",
    "a_msg_ack", "b_msg_received", "b_ack_sent", "b_handoff_ready",
]

_ENV: dict[str, str] = {}
_STOP = False
_CHILDREN: list[subprocess.Popen] = []


# ---------------------------------------------------------------------------
# tiny helpers
# ---------------------------------------------------------------------------
def now_utc() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + f".{int((time.time() % 1) * 1000):03d}Z"


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _write_json(path: Path, obj: Any, *, indent: int | None = 1) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=indent) if indent else json.dumps(obj, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    os.replace(tmp, path)


def _read_json(path: Path, default: Any = None) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return default


def _mbps(size: int, seconds: float | None) -> float | None:
    if not seconds or seconds <= 0:
        return None
    return round(size * 8 / seconds / 1e6, 3)


def _rusage() -> dict[str, Any]:
    r = resource.getrusage(resource.RUSAGE_SELF)
    return {
        "user_s": round(r.ru_utime, 6),
        "sys_s": round(r.ru_stime, 6),
        "total_s": round(r.ru_utime + r.ru_stime, 6),
        "maxrss_kb": int(r.ru_maxrss),
    }


def _run(cmd: list[str], *, timeout: float = 30.0, check: bool = False) -> subprocess.CompletedProcess:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=_ENV)
    except subprocess.TimeoutExpired as exc:
        if check:
            raise RuntimeError(f"timeout running {' '.join(cmd)}") from exc
        return subprocess.CompletedProcess(cmd, 124, (exc.stdout or "") if isinstance(exc.stdout, str) else "", f"timeout: {exc}")
    if check and r.returncode != 0:
        raise RuntimeError(f"cmd failed ({r.returncode}): {' '.join(cmd)}: {r.stderr.strip()[:400]}")
    return r


def _parse_ping(out: str, rc: int) -> dict[str, Any]:
    m = re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received", out)
    rtt = re.search(r"min/avg/max(?:/mdev)? = ([\d.]+)/([\d.]+)/([\d.]+)", out)
    return {
        "returncode": rc,
        "transmitted": int(m.group(1)) if m else None,
        "received": int(m.group(2)) if m else None,
        "rtt_min_ms": float(rtt.group(1)) if rtt else None,
        "rtt_avg_ms": float(rtt.group(2)) if rtt else None,
        "rtt_max_ms": float(rtt.group(3)) if rtt else None,
        "raw_tail": out.strip().splitlines()[-2:] if out.strip() else [],
    }


def _flush_leftover_traces(logger: Any) -> list[str]:
    written: list[str] = []
    for trace in list(getattr(logger, "_traces", []) or []):
        try:
            odcid = trace.to_dict()["common_fields"]["ODCID"]
            logger.end_trace(trace)
            written.append(odcid + ".qlog")
        except Exception:  # noqa: BLE001
            pass
    return written


# ---------------------------------------------------------------------------
# raw benchmark roles (run inside a netns via `ip netns exec`)
# ---------------------------------------------------------------------------
async def _raw_server_main(args: argparse.Namespace) -> int:
    from aioquic.asyncio import serve
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import ConnectionTerminated, HandshakeCompleted, StreamDataReceived
    from aioquic.quic.logger import QuicFileLogger

    from p2p.quic_transport import make_self_signed_cert

    qdir = Path(args.qlog_dir)
    qdir.mkdir(parents=True, exist_ok=True)
    rdir = Path(args.result).parent
    rdir.mkdir(parents=True, exist_ok=True)
    certdir = rdir / "certs"
    certdir.mkdir(parents=True, exist_ok=True)

    result: dict[str, Any] = {
        "role": "raw-server",
        "ok": False,
        "error_code": None,
        "failure_stage": None,
        "error": None,
        "size": args.size,
        "streams": args.streams,
        "cc": args.cc,
        "max_data": args.max_data,
        "max_stream_data": args.max_stream_data,
        "max_datagram_size": args.max_datagram_size,
        "bytes_received": 0,
        "streams_ended": 0,
        "stream_ids": [],
        "timed_out": False,
        "times": {},
        "qlog_dir": str(qdir),
        "qlog_files": [],
        "flush_leftover_traces": [],
    }
    t_ready = time.time()
    r0 = _rusage()
    logger = None
    server = None
    state: dict[str, Any] = {
        "done": asyncio.Event(),
        "closed": asyncio.Event(),
        "proto": None,
        "bytes": 0,
        "fin": set(),
        "stream_ids": set(),
        "first_packet_t": None,
        "handshake_t": None,
        "first_byte_t": None,
        "last_byte_t": None,
        "ack_sent": False,
        "ack_sent_t": None,
    }

    class RawServerProtocol(QuicConnectionProtocol):
        def __init__(self, *a: Any, **kw: Any) -> None:
            super().__init__(*a, **kw)
            state["proto"] = self

        def datagram_received(self, data: bytes, addr: Any) -> None:
            if state["first_packet_t"] is None:
                state["first_packet_t"] = time.time()
            super().datagram_received(data, addr)

        def quic_event_received(self, event: Any) -> None:
            if isinstance(event, HandshakeCompleted):
                state["handshake_t"] = time.time()
            elif isinstance(event, StreamDataReceived):
                now = time.time()
                if event.data:
                    state["bytes"] += len(event.data)
                    if state["first_byte_t"] is None:
                        state["first_byte_t"] = now
                    state["last_byte_t"] = now
                state["stream_ids"].add(event.stream_id)
                if event.end_stream:
                    state["fin"].add(event.stream_id)
                    if len(state["fin"]) >= args.streams and not state["ack_sent"]:
                        state["ack_sent"] = True
                        state["ack_sent_t"] = time.time()
                        # ack on client-initiated bidirectional stream 0
                        self._quic.send_stream_data(0, b"ack", end_stream=False)
                        self.transmit()
                        state["done"].set()
            elif isinstance(event, ConnectionTerminated):
                state["closed"].set()

    try:
        logger = QuicFileLogger(str(qdir))
        conf = QuicConfiguration(is_client=False, alpn_protocols=[ALPN], idle_timeout=30.0)
        conf.congestion_control_algorithm = args.cc
        conf.max_data = args.max_data
        conf.max_stream_data = args.max_stream_data
        conf.max_datagram_size = args.max_datagram_size
        conf.quic_logger = logger
        cert, key = make_self_signed_cert(certdir, common_name="localhost")
        conf.load_cert_chain(str(cert), str(key))
        server = await serve(args.host, args.port, configuration=conf, create_protocol=lambda *a, **kw: RawServerProtocol(*a, **kw))
        result["times"]["ready_wall"] = t_ready
        if args.ready_file:
            _write_json(Path(args.ready_file), {"pid": os.getpid(), "port": args.port, "t_ready": t_ready, "qlog_dir": str(qdir)})
        try:
            await asyncio.wait_for(state["done"].wait(), timeout=args.max_wait)
        except asyncio.TimeoutError:
            result["timed_out"] = True
        # Wait briefly for the client's CONNECTION_CLOSE so aioquic ends the
        # trace (and writes the server qlog) naturally.
        try:
            await asyncio.wait_for(state["closed"].wait(), timeout=8.0)
        except asyncio.TimeoutError:
            pass
        proto = state.get("proto")
        if proto is not None and not state["closed"].is_set():
            try:
                proto.close()
            except Exception:  # noqa: BLE001
                pass
            try:
                await asyncio.wait_for(state["closed"].wait(), timeout=3.5)
            except asyncio.TimeoutError:
                pass
    except Exception as exc:  # noqa: BLE001
        result.update(error_code="E_SERVER_START" if server is None else "E_SERVER", failure_stage="server", error=f"{type(exc).__name__}: {exc}")
    finally:
        if server is not None:
            try:
                server.close()
            except Exception:  # noqa: BLE001
                pass
        await asyncio.sleep(0.1)
        if logger is not None:
            result["flush_leftover_traces"] = _flush_leftover_traces(logger)
        result["qlog_files"] = sorted(p.name for p in qdir.glob("*.qlog"))
        r1 = _rusage()
        result["cpu"] = {
            "user_s": round(r1["user_s"] - r0["user_s"], 6),
            "sys_s": round(r1["sys_s"] - r0["sys_s"], 6),
            "total_s": round(r1["total_s"] - r0["total_s"], 6),
            "maxrss_kb": r1["maxrss_kb"],
        }
        result["times"]["end_wall"] = time.time()
        if state["first_packet_t"] is not None:
            result["times"]["first_packet_wall"] = state["first_packet_t"]
        if state["handshake_t"] is not None:
            result["times"]["handshake_wall"] = state["handshake_t"]
            if state["first_packet_t"] is not None:
                result["handshake_s"] = round(state["handshake_t"] - state["first_packet_t"], 6)
        if state["first_byte_t"] is not None:
            result["times"]["first_byte_wall"] = state["first_byte_t"]
            result["first_byte_s"] = round(state["first_byte_t"] - t_ready, 6)
        if state["last_byte_t"] is not None:
            result["times"]["last_byte_wall"] = state["last_byte_t"]
            result["last_byte_s"] = round(state["last_byte_t"] - t_ready, 6)
        if state["ack_sent_t"] is not None:
            result["times"]["ack_sent_wall"] = state["ack_sent_t"]
        result["total_s"] = round(time.time() - t_ready, 6)
        result["bytes_received"] = int(state["bytes"])
        result["streams_ended"] = len(state["fin"])
        result["stream_ids"] = sorted(state["stream_ids"])
        result["ack_sent"] = bool(state["ack_sent"])
        if result.get("error_code") is None:
            if result["timed_out"]:
                result["error_code"] = "E_TIMEOUT"
                result["failure_stage"] = "transfer" if state["handshake_t"] is not None else "handshake"
            elif state["bytes"] != args.size or len(state["fin"]) < args.streams or not state["ack_sent"]:
                result["error_code"] = "E_BYTES_MISMATCH"
                result["failure_stage"] = "transfer"
            else:
                result["ok"] = True
        result["ok"] = bool(result["ok"] and state["bytes"] == args.size and len(state["fin"]) >= args.streams and state["ack_sent"])
        _write_json(Path(args.result), result)
        print(json.dumps({"role": "raw-server", "ok": result["ok"], "bytes": result["bytes_received"], "qlog_files": result["qlog_files"], "cpu_total_s": result["cpu"]["total_s"]}), flush=True)
    return 0 if result["ok"] else 1


async def _raw_client_main(args: argparse.Namespace) -> int:
    from aioquic.asyncio import connect
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import ConnectionTerminated, StreamDataReceived
    from aioquic.quic.logger import QuicFileLogger

    qdir = Path(args.qlog_dir)
    qdir.mkdir(parents=True, exist_ok=True)
    rdir = Path(args.result).parent
    rdir.mkdir(parents=True, exist_ok=True)

    result: dict[str, Any] = {
        "role": "raw-client",
        "ok": False,
        "error_code": None,
        "failure_stage": None,
        "error": None,
        "size": args.size,
        "streams": args.streams,
        "cc": args.cc,
        "max_data": args.max_data,
        "max_stream_data": args.max_stream_data,
        "max_datagram_size": args.max_datagram_size,
        "bytes_queued": 0,
        "stream_ids": [],
        "ack_received": False,
        "times": {},
        "qlog_dir": str(qdir),
        "qlog_files": [],
        "flush_leftover_traces": [],
    }
    state: dict[str, Any] = {"hs_done": False, "proto": None, "events": []}
    logger = None

    class RawClientProtocol(QuicConnectionProtocol):
        def __init__(self, *a: Any, **kw: Any) -> None:
            super().__init__(*a, **kw)
            self.acked = False
            state["proto"] = self

        def quic_event_received(self, event: Any) -> None:
            if isinstance(event, StreamDataReceived):
                if event.data == b"ack":
                    self.acked = True
            elif isinstance(event, ConnectionTerminated):
                state["events"].append(("term", event.error_code, event.reason_phrase))

    r0 = _rusage()
    t0_wall = time.time()
    t0 = time.perf_counter()
    result["times"]["start_wall"] = t0_wall
    t_hs_perf: float | None = None
    t_sent_perf: float | None = None
    err: str | None = None
    try:
        logger = QuicFileLogger(str(qdir))
        conf = QuicConfiguration(is_client=True, alpn_protocols=[ALPN], server_name="localhost", verify_mode=0, idle_timeout=30.0)
        conf.congestion_control_algorithm = args.cc
        conf.max_data = args.max_data
        conf.max_stream_data = args.max_stream_data
        conf.max_datagram_size = args.max_datagram_size
        conf.quic_logger = logger

        async def flow() -> None:
            nonlocal t_hs_perf, t_sent_perf
            async with connect(args.host, args.port, configuration=conf, create_protocol=lambda *a, **kw: RawClientProtocol(*a, **kw)) as proto:
                cp = proto
                t_hs_perf = time.perf_counter()
                result["times"]["handshake_wall"] = time.time()
                result["handshake_s"] = round(t_hs_perf - t0, 6)
                state["hs_done"] = True
                payload = os.urandom(args.size)
                chunk = args.size // args.streams
                total = 0
                sids: list[int] = []
                for k in range(args.streams):
                    sid = cp._quic.get_next_available_stream_id()
                    part = payload[k * chunk : (k + 1) * chunk] if k < args.streams - 1 else payload[k * chunk :]
                    cp._quic.send_stream_data(sid, part, end_stream=True)
                    total += len(part)
                    sids.append(sid)
                cp.transmit()
                t_sent_perf = time.perf_counter()
                result["times"]["send_wall"] = time.time()
                result["bytes_queued"] = total
                result["stream_ids"] = sids
                deadline = t0 + args.timeout
                while not cp.acked and time.perf_counter() < deadline:
                    await asyncio.sleep(0.01)
                result["ack_received"] = bool(cp.acked)
                result["times"]["ack_wall"] = time.time()
                now_p = time.perf_counter()
                result["send_s"] = round(t_sent_perf - t_hs_perf, 6)
                result["ack_wait_s"] = round(now_p - t_sent_perf, 6)
                result["transfer_s"] = round(now_p - t_hs_perf, 6)
                result["total_s"] = round(now_p - t0, 6)

        try:
            await asyncio.wait_for(flow(), timeout=args.timeout + 30.0)
        except asyncio.TimeoutError:
            err = "client overall timeout"
    except Exception as exc:  # noqa: BLE001
        err = f"{type(exc).__name__}: {exc}"
    result["times"]["end_wall"] = time.time()
    if logger is not None:
        result["flush_leftover_traces"] = _flush_leftover_traces(logger)
        result["qlog_files"] = sorted(p.name for p in qdir.glob("*.qlog"))
    r1 = _rusage()
    result["cpu"] = {
        "user_s": round(r1["user_s"] - r0["user_s"], 6),
        "sys_s": round(r1["sys_s"] - r0["sys_s"], 6),
        "total_s": round(r1["total_s"] - r0["total_s"], 6),
        "maxrss_kb": r1["maxrss_kb"],
    }
    result["elapsed_wall_s"] = round(time.time() - t0_wall, 6)
    if "total_s" not in result:
        result["total_s"] = round(time.perf_counter() - t0, 6)
    if state["hs_done"] and "transfer_s" not in result:
        result["transfer_s"] = round(time.perf_counter() - (t_hs_perf or t0), 6)
    if result["ack_received"] and result["bytes_queued"] == args.size:
        result["ok"] = True
        result["error_code"] = None
        result["failure_stage"] = None
    else:
        result["ok"] = False
        if err and "timeout" not in err.lower() and not state["hs_done"]:
            result["error_code"] = "E_HANDSHAKE"
            result["failure_stage"] = "handshake"
        elif not state["hs_done"]:
            result["error_code"] = "E_HANDSHAKE"
            result["failure_stage"] = "handshake"
            result["error"] = err
        else:
            result["error_code"] = "E_TIMEOUT"
            result["failure_stage"] = "transfer"
            result["error"] = err
    _write_json(Path(args.result), result)
    print(json.dumps({"role": "raw-client", "ok": result["ok"], "error_code": result["error_code"], "transfer_s": result.get("transfer_s"), "total_s": result.get("total_s"), "qlog_files": result["qlog_files"], "cpu_total_s": result["cpu"]["total_s"]}), flush=True)
    return 0 if result["ok"] else 1


# ---------------------------------------------------------------------------
# netns / netem management (orchestrator, inside rootless userns)
# ---------------------------------------------------------------------------
def _setup_namespaces(args: argparse.Namespace) -> dict[str, Any]:
    _run(["mount", "--make-rprivate", "/"], check=True, timeout=15)
    _run(["mount", "-t", "tmpfs", "tmpfs", "/run"], check=True, timeout=15)
    Path("/run/netns").mkdir(parents=True, exist_ok=True)
    for ns in (NS_A, NS_B):
        _run(["ip", "netns", "del", ns], timeout=10)
    _run(["ip", "netns", "add", NS_A], check=True, timeout=15)
    _run(["ip", "netns", "add", NS_B], check=True, timeout=15)
    _run(["ip", "link", "add", DEV_A, "type", "veth", "peer", "name", DEV_B], check=True, timeout=15)
    _run(["ip", "link", "set", DEV_A, "netns", NS_A], check=True, timeout=15)
    _run(["ip", "link", "set", DEV_B, "netns", NS_B], check=True, timeout=15)
    for ns, dev, ip in ((NS_A, DEV_A, args.netns_a_ip), (NS_B, DEV_B, args.netns_b_ip)):
        _run(["ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up"], check=True)
        _run(["ip", "netns", "exec", ns, "ip", "addr", "add", f"{ip}/24", "dev", dev], check=True)
        _run(["ip", "netns", "exec", ns, "ip", "link", "set", dev, "up"], check=True)
    # verify plain connectivity before netem is applied
    r = _run(["ip", "netns", "exec", NS_A, "ping", "-c", "1", "-W", "2", args.netns_b_ip], timeout=10)
    return {
        "ns_a": NS_A,
        "ns_b": NS_B,
        "dev_a": DEV_A,
        "dev_b": DEV_B,
        "ip_a": args.netns_a_ip,
        "ip_b": args.netns_b_ip,
        "mtu": 1500,
        "baseline_ping_ok": r.returncode == 0,
        "baseline_ping": _parse_ping(r.stdout, r.returncode),
    }


def _cleanup_namespaces() -> None:
    for ns in (NS_A, NS_B):
        try:
            _run(["ip", "netns", "del", ns], timeout=8)
        except Exception:  # noqa: BLE001
            pass


def _qdisc_add(cond: str) -> dict[str, Any]:
    spec = NETEM[cond]
    for ns, dev in ((NS_A, DEV_A), (NS_B, DEV_B)):
        _run(["ip", "netns", "exec", ns, "tc", "qdisc", "del", "dev", dev, "root"], timeout=10)
        _run(["ip", "netns", "exec", ns, "tc", "qdisc", "add", "dev", dev, "root", "netem", *spec], check=True, timeout=10)
    return _qdisc_show(cond)


def _qdisc_show(cond: str) -> dict[str, Any]:
    out: dict[str, Any] = {"condition": cond, "spec": NETEM_SPEC[cond], "a": "", "b": "", "seeds": {}}
    for key, ns, dev in (("a", NS_A, DEV_A), ("b", NS_B, DEV_B)):
        r = _run(["ip", "netns", "exec", ns, "tc", "qdisc", "show", "dev", dev], timeout=10)
        s = r.stdout.strip()
        out[key] = s
        m = re.search(r"seed (\d+)", s)
        if m:
            out["seeds"][key] = int(m.group(1))
    return out


def _ping(ns_from: str, target: str, count: int = 5, interval: float = 0.3) -> dict[str, Any]:
    r = _run(["ip", "netns", "exec", ns_from, "ping", "-c", str(count), "-i", str(interval), "-W", "3", target], timeout=25)
    return _parse_ping(r.stdout, r.returncode)


def _warm_arp(args: argparse.Namespace) -> None:
    # one quick ping from B to A resolves ARP on both sides
    _run(["ip", "netns", "exec", NS_B, "ping", "-c", "2", "-i", "0.2", "-W", "2", args.netns_a_ip], timeout=12)


def _validate_condition(cond: str, args: argparse.Namespace) -> dict[str, Any]:
    expect_lo, expect_hi = PING_EXPECT[cond]
    _qdisc_add(cond)
    _warm_arp(args)
    pings: dict[str, Any] = {}
    ok = True
    for label, ns, target in (("b_to_a", NS_B, args.netns_a_ip), ("a_to_b", NS_A, args.netns_b_ip)):
        sample = None
        for attempt in range(2):
            sample = _ping(ns, target, count=5, interval=0.3)
            if (
                sample.get("received") is not None
                and sample["received"] >= 4
                and sample.get("rtt_avg_ms") is not None
                and expect_lo <= sample["rtt_avg_ms"] <= expect_hi
            ):
                break
        pings[label] = sample
        if not (
            sample
            and sample.get("received") is not None
            and sample["received"] >= 4
            and sample.get("rtt_avg_ms") is not None
            and expect_lo <= sample["rtt_avg_ms"] <= expect_hi
        ):
            ok = False
    return {
        "condition": cond,
        "spec": NETEM_SPEC[cond],
        "expect_rtt_ms": [expect_lo, expect_hi],
        "pings": pings,
        "qdisc": _qdisc_show(cond),
        "ok": ok,
    }


# ---------------------------------------------------------------------------
# plan construction (pre-registered seeds/orders, mirrors PROTOCOL.md)
# ---------------------------------------------------------------------------
def _perm_orders(arms: list[str], rounds: int, seed: int) -> list[list[str]]:
    rng = random.Random(seed)
    out: list[list[str]] = []
    for _ in range(rounds):
        order = list(arms)
        rng.shuffle(order)
        out.append(order)
    return out


def build_plan(args: argparse.Namespace) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    plan: list[dict[str, Any]] = []
    blocks: dict[str, Any] = {}
    if args.smoke:
        for i, arm in enumerate(SMOKE_ARMS):
            plan.append(
                {
                    "block": "smoke",
                    "replicate": 0,
                    "order_index": i,
                    "arm_name": arm,
                    "condition": "rate100_d100_l1",
                    "size": 4 * MIB,
                    "timeout": args.timeout_main,
                }
            )
        blocks["smoke"] = {"arms": SMOKE_ARMS, "rounds": 1, "condition": "rate100_d100_l1", "size": 4 * MIB, "seed": None}
        return plan, blocks

    want = [b.strip() for b in (args.blocks or "main,diag1m,decomp").split(",") if b.strip()]
    if "main" in want:
        orders = _perm_orders(MAIN_ARMS, args.main_rounds, args.seed_main)
        for r, order in enumerate(orders):
            for oi, arm in enumerate(order):
                plan.append(
                    {
                        "block": "main",
                        "replicate": r,
                        "order_index": oi,
                        "arm_name": arm,
                        "condition": "rate100_d100_l1",
                        "size": 4 * MIB,
                        "timeout": args.timeout_main,
                    }
                )
        blocks["main"] = {"arms": MAIN_ARMS, "rounds": args.main_rounds, "condition": "rate100_d100_l1", "size": 4 * MIB, "seed": args.seed_main, "orders": orders}
    if "diag1m" in want:
        arms = list(MAIN_ARMS)
        orders = _perm_orders(arms, args.diag_rounds, args.seed_diag)
        for r, order in enumerate(orders):
            for oi, arm in enumerate(order):
                plan.append(
                    {
                        "block": "diag1m",
                        "replicate": r,
                        "order_index": oi,
                        "arm_name": arm,
                        "condition": "rate100_d100_l1",
                        "size": 1 * MIB,
                        "timeout": args.timeout_diag,
                    }
                )
        blocks["diag1m"] = {"arms": arms, "rounds": args.diag_rounds, "condition": "rate100_d100_l1", "size": 1 * MIB, "seed": args.seed_diag, "orders": orders}
    if "decomp" in want:
        items = [f"{fam}:{cond}" for fam in DECOMP_FAMILIES for cond in DECOMP_CONDITIONS]
        orders = _perm_orders(items, args.decomp_rounds, args.seed_decomp)
        for r, order in enumerate(orders):
            for oi, item in enumerate(order):
                fam, cond = item.split(":")
                plan.append(
                    {
                        "block": "decomp",
                        "replicate": r,
                        "order_index": oi,
                        "arm_name": fam,
                        "condition": cond,
                        "size": 4 * MIB,
                        "timeout": args.timeout_decomp,
                    }
                )
        blocks["decomp"] = {
            "families": DECOMP_FAMILIES,
            "conditions": DECOMP_CONDITIONS,
            "rounds": args.decomp_rounds,
            "size": 4 * MIB,
            "seed": args.seed_decomp,
            "orders": orders,
        }
    return plan, blocks


# ---------------------------------------------------------------------------
# orchestrator: per-round helpers
# ---------------------------------------------------------------------------
def _open_log(path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    return path.open("w", encoding="utf-8")


def _wait_file(path: Path, timeout: float, proc: subprocess.Popen | None = None) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if path.exists():
            return True
        if proc is not None and proc.poll() is not None:
            return path.exists()
        time.sleep(0.05)
    return path.exists()


def _popen(cmd: list[str], stdout_path: Path, stderr_path: Path) -> subprocess.Popen:
    fout = _open_log(stdout_path)
    ferr = _open_log(stderr_path)
    p = subprocess.Popen(cmd, stdout=fout, stderr=ferr, stdin=subprocess.DEVNULL, env=_ENV, start_new_session=True)
    p._t08_files = (fout, ferr)  # type: ignore[attr-defined]
    _CHILDREN.append(p)
    return p


def _close_proc_files(p: subprocess.Popen) -> None:
    for f in getattr(p, "_t08_files", ()):  # type: ignore[attr-defined]
        try:
            f.close()
        except Exception:  # noqa: BLE001
            pass


def _stop_proc(p: subprocess.Popen | None, *, grace: float = 5.0) -> None:
    if p is None:
        return
    if p.poll() is None:
        try:
            p.terminate()
        except Exception:  # noqa: BLE001
            pass
        try:
            p.wait(timeout=grace)
        except Exception:  # noqa: BLE001
            try:
                p.kill()
            except Exception:  # noqa: BLE001
                pass
            try:
                p.wait(timeout=3.0)
            except Exception:  # noqa: BLE001
                pass
    _close_proc_files(p)
    if p in _CHILDREN:
        try:
            _CHILDREN.remove(p)
        except ValueError:
            pass


def _collect_side_qlogs(ctx: dict[str, Any], run_id: str, item: dict[str, Any], side: str, side_dir: Path) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    files = sorted(side_dir.glob("*.qlog"))
    summaries: list[dict[str, Any]] = []
    qlog_root: Path = ctx["qlog_root"]
    for f in files:
        try:
            rel = str(f.relative_to(qlog_root))
        except ValueError:
            rel = f.name
        s = t08a.parse_qlog_file(f, rel_path=rel)
        s["run_id"] = run_id
        s["block"] = item["block"]
        s["arm_name"] = item["arm_name"]
        s["side"] = side
        s["qlog_id"] = f"{run_id}/{side}/{f.name}"
        s["qlog_rel"] = f"T08/{rel}"
        ctx["qlog_entries"].append(s)
        summaries.append(s)
    primary = max(summaries, key=lambda s: s.get("n_events") or 0) if summaries else None
    compact = t08a.compact_qlog(primary) if primary is not None else {"file": None, "parse_ok": False, "errors": ["no qlog file"]}
    compact["files"] = [s.get("file") for s in summaries]
    compact["n_files"] = len(summaries)
    return primary, compact


def _build_qlog_block(
    ctx: dict[str, Any],
    run_id: str,
    item: dict[str, Any],
    dirs: dict[str, Path],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Parse qlogs for all sides; returns (block for row, qlog meta)."""
    block: dict[str, Any] = {}
    summaries: dict[str, dict[str, Any] | None] = {}
    for side, d in dirs.items():
        prim, compact = _collect_side_qlogs(ctx, run_id, item, side, d)
        summaries[side] = prim
        block[side] = compact
    sides = list(dirs.keys())
    sender_key, receiver_key = sides[0], sides[1]
    s_send = summaries.get(sender_key) or {}
    s_recv = summaries.get(receiver_key) or {}
    sent_total = (s_send.get("packets") or {}).get("sent", {}).get("total") if s_send else None
    recv_total = (s_recv.get("packets") or {}).get("received", {}).get("total") if s_recv else None
    block["pair"] = {
        "sender": sender_key,
        "receiver": receiver_key,
        "sender_packets_sent": sent_total,
        "receiver_packets_recv": recv_total,
        "approx_delivery_ratio": round(recv_total / sent_total, 4) if sent_total and recv_total is not None else None,
    }
    return block, {"sides": block, "pair": block["pair"]}


def _run_raw_round(ctx: dict[str, Any], item: dict[str, Any], seq: int) -> dict[str, Any]:
    args: argparse.Namespace = ctx["args"]
    arm_name = item["arm_name"]
    arm = ARMS[arm_name]
    run_id = f"{ctx['run_tag']}_{seq:03d}_{arm_name}"
    rdir = ctx["rounds_root"] / run_id
    rdir.mkdir(parents=True, exist_ok=True)
    qroot = ctx["qlog_root"] / run_id
    q_cli = qroot / "client"
    q_srv = qroot / "server"
    q_cli.mkdir(parents=True, exist_ok=True)
    q_srv.mkdir(parents=True, exist_ok=True)
    netem_meta = _qdisc_add(item["condition"])
    _warm_arp(args)
    t_start_wall = time.time()
    ts_utc = now_utc()
    timeout = float(item["timeout"])
    max_wait = timeout + 30.0
    py = ctx["python"]
    bench = str(ctx["bench_script"])
    base = [py, "-u", bench, "--stray-root", str(ctx["stray_root"])]
    common = [
        "--size", str(item["size"]),
        "--streams", str(arm["streams"]),
        "--cc", arm["cc"],
        "--max-data", str(arm["max_data"]),
        "--max-stream-data", str(arm["max_stream_data"]),
        "--max-datagram-size", str(arm["max_datagram_size"]),
    ]
    srv_cmd = ["ip", "netns", "exec", NS_B, *base, "--role", "raw-server", "--host", "0.0.0.0", "--port", str(RAW_PORT), *common, "--qlog-dir", str(q_srv), "--result", str(rdir / "server_result.json"), "--ready-file", str(rdir / "ready.json"), "--max-wait", str(max_wait)]
    cli_cmd = ["ip", "netns", "exec", NS_A, *base, "--role", "raw-client", "--host", args.netns_b_ip, "--port", str(RAW_PORT), *common, "--qlog-dir", str(q_cli), "--result", str(rdir / "client_result.json"), "--timeout", str(timeout)]

    srv_proc: subprocess.Popen | None = None
    cli_proc: subprocess.Popen | None = None
    srv_terminated = False
    cli_terminated = False
    srv_ready_ok = False
    notes: list[str] = []
    try:
        srv_proc = _popen(srv_cmd, rdir / "server.stdout.log", rdir / "server.stderr.log")
        srv_ready_ok = _wait_file(rdir / "ready.json", 45.0, srv_proc)
        if not srv_ready_ok:
            notes.append("server not ready within 45 s")
        else:
            cli_proc = _popen(cli_cmd, rdir / "client.stdout.log", rdir / "client.stderr.log")
            try:
                cli_proc.wait(timeout=timeout + 60.0)
            except subprocess.TimeoutExpired:
                cli_terminated = True
                notes.append("client hard-killed after timeout+60 s")
                _stop_proc(cli_proc, grace=5.0)
            t_cli_end = time.time()
            # Give the server time to observe close and flush its qlog/result.
            srv_deadline = time.time() + 25.0
            while time.time() < srv_deadline and srv_proc.poll() is None:
                time.sleep(0.1)
            if srv_proc.poll() is None:
                srv_terminated = True
                notes.append("server terminated after client end + 25 s")
                _stop_proc(srv_proc, grace=5.0)
    except Exception as exc:  # noqa: BLE001
        notes.append(f"raw round exception: {type(exc).__name__}: {exc}")
    finally:
        _stop_proc(cli_proc)
        _stop_proc(srv_proc)
    t_end_wall = time.time()

    cli = _read_json(rdir / "client_result.json", {}) or {}
    srv = _read_json(rdir / "server_result.json", {}) or {}
    cli_missing = not bool(cli)
    srv_missing = not bool(srv)
    qlog_block, qlog_meta = _build_qlog_block(ctx, run_id, item, {"client": q_cli, "server": q_srv})

    size = int(item["size"])
    bytes_ok = (srv.get("bytes_received") == size) and (cli.get("bytes_queued") == size)
    ok = bool(cli.get("ok")) and bool(srv.get("ok")) and bytes_ok and not cli_terminated and not srv_terminated
    error_code = None
    failure_stage = None
    error_detail = None
    if not ok:
        if cli_missing and srv_missing:
            error_code, failure_stage = "E_HARNESS", "harness"
            error_detail = "; ".join(notes) or "no client/server result"
        elif srv_missing or not srv_ready_ok:
            error_code, failure_stage = "E_SERVER", "server"
            error_detail = "; ".join(notes) or "server result missing"
        elif cli_missing:
            error_code, failure_stage = "E_HARNESS", "harness"
            error_detail = "; ".join(notes) or "client result missing"
        else:
            error_code = cli.get("error_code") or srv.get("error_code") or "E_FAILED"
            failure_stage = cli.get("failure_stage") or srv.get("failure_stage") or "transfer"
            error_detail = cli.get("error") or srv.get("error")
    if cli_terminated and ok:
        ok = False
    times = cli.get("times") or {}
    timestamps = {k: None for k in SCHEMA_TIMESTAMP_KEYS}
    timestamps.update(
        {
            "a_bound": times.get("start_wall"),
            "a_quic_ready": times.get("handshake_wall"),
            "quic_connected": times.get("handshake_wall"),
            "file_done": times.get("ack_wall"),
        }
    )
    c_cpu = cli.get("cpu") or {}
    s_cpu = srv.get("cpu") or {}
    total_cpu = None
    if c_cpu.get("total_s") is not None or s_cpu.get("total_s") is not None:
        total_cpu = round((c_cpu.get("total_s") or 0.0) + (s_cpu.get("total_s") or 0.0), 6)
    derived = {
        "handshake_s": cli.get("handshake_s") if not cli_terminated else cli.get("handshake_s"),
        "send_s": cli.get("send_s"),
        "ack_wait_s": cli.get("ack_wait_s"),
        "transfer_s": cli.get("transfer_s") if (ok and not cli_terminated) else (None if cli_terminated else cli.get("transfer_s")),
        "total_s": cli.get("total_s") if (ok and not cli_terminated) else (None if cli_terminated else cli.get("total_s")),
        "throughput_mbps": _mbps(size, cli.get("transfer_s")) if ok else None,
        "e2e_mbps": _mbps(size, cli.get("total_s")) if ok else None,
        "client_bytes": cli.get("bytes_queued"),
        "server_bytes": srv.get("bytes_received"),
        "streams_ended": srv.get("streams_ended"),
        "ack_sent": srv.get("ack_sent"),
        "server_handshake_s": srv.get("handshake_s"),
        "server_first_byte_s": srv.get("first_byte_s"),
        "server_last_byte_s": srv.get("last_byte_s"),
        "server_total_s": srv.get("total_s"),
        "cpu": {
            "client": c_cpu,
            "server": s_cpu,
            "total_cpu_s": total_cpu,
        },
        "wall_s": round(t_end_wall - t_start_wall, 3),
        "qlog": qlog_block,
        "client_error": cli.get("error"),
        "server_error": srv.get("error"),
        "notes": notes,
    }
    row: dict[str, Any] = {
        "exp_id": EXP_ID,
        "round": seq,
        "arm": "other",
        "arm_name": arm_name,
        "arm_family": "raw",
        "topology": f"vm_netns_netem_{item['condition']}",
        "block": item["block"],
        "replicate": item["replicate"],
        "order_index": item["order_index"],
        "condition": item["condition"],
        "size": size,
        "streams": arm["streams"],
        "cc": arm["cc"],
        "tuning": arm["tuning"],
        "max_data": arm["max_data"],
        "max_stream_data": arm["max_stream_data"],
        "max_datagram_size": arm["max_datagram_size"],
        "role_a": "initiator (raw aioquic client)",
        "role_b": "responder (raw aioquic server)",
        "nat_a": "none",
        "nat_b": "none",
        "filter_a": "none",
        "filter_b": "none",
        "email_a": "<no-mailbox>",
        "email_b": "<no-mailbox>",
        "code_commit": args.code_commit,
        "dep_versions": ctx["dep_versions"],
        "ts_utc": ts_utc,
        "clock_offset_ms": 0.0,
        "timestamps": timestamps,
        "counters": {
            "msgs_sent_a": 0,
            "msgs_sent_b": 0,
            "p1_sent": 0,
            "p1_received": 0,
            "p1_echoed": 0,
            "retries": 0,
        },
        "ok": bool(ok),
        "error_code": error_code,
        "failure_stage": failure_stage,
        "fallback": False,
        "error": error_detail,
        "notes": "; ".join(notes),
        "raw_files": [
            f"T08/raw_rounds/{run_id}/client_result.json",
            f"T08/raw_rounds/{run_id}/server_result.json",
        ]
        + [f"T08/qlogs/{run_id}/client/{f}" for f in (cli.get("qlog_files") or [])]
        + [f"T08/qlogs/{run_id}/server/{f}" for f in (srv.get("qlog_files") or [])],
        "derived": derived,
        "run_id": run_id,
        "started_at_utc": ts_utc,
        "ended_at_utc": now_utc(),
        "wall_s": round(t_end_wall - t_start_wall, 3),
        "netem": netem_meta,
        "qlog_meta": qlog_meta,
        "server_terminated": srv_terminated,
        "client_terminated": cli_terminated,
    }
    return row


# ---------------------------------------------------------------------------
# app path round
# ---------------------------------------------------------------------------
def _app_config(args: argparse.Namespace, *, run_id: str, seq: int, item: dict[str, Any], side: str, role: str, port: int, advertise: str, log_dir: Path, shared_dir: Path, psk_b64: str, timeout: float, arm_name: str, tuning: str) -> dict[str, Any]:
    return {
        "run_id": run_id,
        "round": seq,
        "arm": arm_name,
        "topology": f"vm_netns_netem_{item['condition']}",
        "side": side,
        "role": role,
        "name": side,
        "peer": "B" if side == "A" else "A",
        "port": port,
        "host": "0.0.0.0",
        "advertise_host": advertise,
        "log_dir": str(log_dir),
        "psk_b64": psk_b64,
        "signal": "file",
        "shared_dir": str(shared_dir),
        # serial signaling (S0-equivalent): no early probe / M1b optimistic skip
        "early_probe": False,
        "m1b_optimistic": False,
        "m1b_grace": 0.0,
        "m1b_grace_max": 2.5,
        "m1b_grace_adaptive": True,
        "m1b_probe_interval": 0.2,
        "early_quic_delay": 0.0,
        "lazy_refresh": False,
        "lease_ttl": 45.0,
        "p1_freshness": 5.0,
        "p1_rate_limit": 0.5,
        "p1_v2": True,
        "responder_listen": 0.0,
        "punch_window": float(args.punch_window),
        "punch_interval": 0.2,
        "signal_timeout": float(args.signal_timeout),
        "replay_window": 120.0,
        "stun_servers": [],
        "stun_timeout": 2.0,
        "apdm_early_exit": True,
        "imap_poll_interval": 0.05,
        "imap_uid_cache": True,
        "imap_baseline": True,
        "keepalive": 0.0,
        "watch_peer_mail": False,
        "watch_after_handoff": 0.0,
        "watch_max_total": 0.0,
        "watch_ready_timeout": 0.0,
        "quic_handoff": True,
        "quic_identity": True,
        "quic_idle_timeout": 30.0,
        "quic_ping_interval": 0.0,
        "quic_ca_file": "",
        "quic_pin_sha256": "",
        "handoff_timeout": float(args.handoff_timeout),
        "message_timeout": float(args.message_timeout),
        "message_retry_interval": 1.0,
        "linger": 1.5,
        "client_linger": 0.15,
        "file_bytes": int(item["size"]),
        "file_timeout": float(timeout),
        "session_wall_timeout": float(args.session_wall_timeout),
        "delete_config": True,
        "code_commit": args.code_commit,
        "code_digest": "",
        "mailbox_placeholder": "<no-mailbox>",
        "peer_mailbox_placeholder": "<no-mailbox>",
        "t08_tuning": tuning,
    }


def _sanitize_config(cfg: dict[str, Any]) -> dict[str, Any]:
    out = dict(cfg)
    out.pop("psk_b64", None)
    return out


def _stage_app_result(res: dict[str, Any]) -> dict[str, Any]:
    """Extract stage timings from one side's remote_probe result."""
    handoff = res.get("handoff") or {}
    ht = handoff.get("times") or {}
    sess = res.get("session") or {}
    ts = res.get("timestamps") or {}
    t08 = res.get("t08") or {}
    wrapper = t08.get("wrapper") or {}
    cpu = {
        "user_s": wrapper.get("cpu_user_s"),
        "sys_s": wrapper.get("cpu_sys_s"),
        "total_s": wrapper.get("cpu_total_s"),
        "maxrss_kb": wrapper.get("maxrss_kb"),
    }
    return {
        "ok": bool(res.get("ok")),
        "error_code": res.get("error_code"),
        "failure_stage": res.get("failure_stage"),
        "error": res.get("error"),
        "session": {
            "return_code": sess.get("return_code"),
            "started": sess.get("started"),
            "ended": sess.get("ended"),
            "elapsed_s": sess.get("elapsed_s"),
            "handoff": sess.get("handoff"),
        },
        "handoff": {
            "attempted": handoff.get("attempted"),
            "ok": handoff.get("ok"),
            "stage": handoff.get("stage"),
            "error_code": handoff.get("error_code"),
            "handshake_s": handoff.get("handshake_s"),
            "msg_rtt_s": handoff.get("msg_rtt_s"),
            "identity_mode": handoff.get("identity_mode"),
            "spki_pin_verified": handoff.get("spki_pin_verified"),
            "hello_retries": handoff.get("hello_retries"),
            "ack_retries": handoff.get("ack_retries"),
            "times": ht,
            "p1_stats": handoff.get("p1_stats") or {},
            "file": handoff.get("file"),
        },
        "file": res.get("file"),
        "timestamps": ts,
        "counters": res.get("counters") or {},
        "m1b": res.get("m1b") or {},
        "cpu": cpu,
        "effective_config": t08.get("effective_config"),
        "config_factory_calls": t08.get("config_factory_calls") or [],
        "qlog_files": t08.get("qlog_files") or [],
        "qlog_flushed_unclosed_traces": t08.get("qlog_flushed_unclosed_traces") or [],
        "wrapper_wall_s": wrapper.get("wall_s"),
        "elapsed_s": res.get("elapsed_s"),
        "run_id": res.get("run_id"),
    }


def _run_app_round(ctx: dict[str, Any], item: dict[str, Any], seq: int) -> dict[str, Any]:
    args: argparse.Namespace = ctx["args"]
    arm_name = item["arm_name"]
    arm = ARMS[arm_name]
    tuning = arm["tuning"]
    run_id = f"{ctx['run_tag']}_{seq:03d}_{arm_name}"
    rdir = ctx["rounds_root"] / run_id
    rdir.mkdir(parents=True, exist_ok=True)
    shared = rdir / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    qroot = ctx["qlog_root"] / run_id
    q_a = qroot / "A"
    q_b = qroot / "B"
    q_a.mkdir(parents=True, exist_ok=True)
    q_b.mkdir(parents=True, exist_ok=True)
    timeout = float(item["timeout"])
    netem_meta = _qdisc_add(item["condition"])
    _warm_arp(args)
    t_start_wall = time.time()
    ts_utc = now_utc()
    psk_b64 = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    cfg_a = _app_config(args, run_id=run_id, seq=seq, item=item, side="A", role="initiator", port=APP_PORT_A, advertise=args.netns_a_ip, log_dir=rdir / "logs-A", shared_dir=shared, psk_b64=psk_b64, timeout=timeout, arm_name=arm_name, tuning=tuning)
    cfg_b = _app_config(args, run_id=run_id, seq=seq, item=item, side="B", role="responder", port=APP_PORT_B, advertise=args.netns_b_ip, log_dir=rdir / "logs-B", shared_dir=shared, psk_b64=psk_b64, timeout=timeout, arm_name=arm_name, tuning=tuning)
    # keep sanitized config copies in the round dir (no PSK), actual configs 0600 & deleted by probe
    _write_json(rdir / "A_config.json", _sanitize_config(cfg_a))
    _write_json(rdir / "B_config.json", _sanitize_config(cfg_b))
    cfg_a_path = rdir / "A_config.secret.json"
    cfg_b_path = rdir / "B_config.secret.json"
    for p, c in ((cfg_a_path, cfg_a), (cfg_b_path, cfg_b)):
        p.write_text(json.dumps(c), encoding="utf-8")
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass

    runner = str(ctx["app_runner_script"])
    py = ctx["python"]
    base = [py, "-u", runner, "--stray-root", str(ctx["stray_root"]), "--tuning", tuning]
    # hard timeout for A: session + handshake + message + file + margin
    a_hard = float(args.session_wall_timeout) + float(args.handoff_timeout) + float(args.message_timeout) + timeout + 45.0
    cmd_b = ["ip", "netns", "exec", NS_B, *base, "--config", str(cfg_b_path), "--out", str(rdir / "B_result.json"), "--qlog-dir", str(q_b)]
    cmd_a = ["ip", "netns", "exec", NS_A, *base, "--config", str(cfg_a_path), "--out", str(rdir / "A_result.json"), "--qlog-dir", str(q_a)]
    proc_a: subprocess.Popen | None = None
    proc_b: subprocess.Popen | None = None
    a_terminated = False
    b_terminated = False
    notes: list[str] = []
    try:
        proc_b = _popen(cmd_b, rdir / "B.stdout.log", rdir / "B.stderr.log")
        time.sleep(0.8)
        if proc_b.poll() is not None:
            notes.append(f"responder exited early rc={proc_b.returncode}")
        proc_a = _popen(cmd_a, rdir / "A.stdout.log", rdir / "A.stderr.log")
        try:
            proc_a.wait(timeout=a_hard)
        except subprocess.TimeoutExpired:
            a_terminated = True
            notes.append(f"initiator hard-killed after {a_hard:.0f} s")
            _stop_proc(proc_a, grace=5.0)
        # wait for responder to finish (it may linger up to message_timeout waiting for close)
        b_deadline = time.time() + float(args.message_timeout) + 20.0
        while time.time() < b_deadline and proc_b.poll() is None:
            time.sleep(0.1)
        if proc_b.poll() is None:
            b_terminated = True
            notes.append("responder terminated after initiator end + msg_timeout+20 s")
            _stop_proc(proc_b, grace=5.0)
    except Exception as exc:  # noqa: BLE001
        notes.append(f"app round exception: {type(exc).__name__}: {exc}")
    finally:
        _stop_proc(proc_a)
        _stop_proc(proc_b)
        for p in (cfg_a_path, cfg_b_path):
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass
    t_end_wall = time.time()

    res_a = _read_json(rdir / "A_result.json", {}) or {}
    res_b = _read_json(rdir / "B_result.json", {}) or {}
    a_missing = not bool(res_a)
    b_missing = not bool(res_b)
    sa = _stage_app_result(res_a) if res_a else {}
    sb = _stage_app_result(res_b) if res_b else {}
    qlog_block, qlog_meta = _build_qlog_block(ctx, run_id, item, {"A": q_a, "B": q_b})

    size = int(item["size"])
    a_file = (res_a.get("file") or {}) if res_a else {}
    b_file = (res_b.get("file") or {}) if res_b else {}
    file_ok = bool(a_file.get("ok")) and bool(b_file.get("ok")) and int(b_file.get("received") or 0) == 1 and int(a_file.get("bytes") or 0) == size and int(b_file.get("bytes") or 0) == size
    ok = bool(res_a.get("ok")) and bool(res_b.get("ok")) and file_ok and not a_terminated and not b_terminated
    error_code = None
    failure_stage = None
    error_detail = None
    if not ok:
        if a_missing and b_missing:
            error_code, failure_stage = "E_HARNESS", "harness"
            error_detail = "; ".join(notes) or "no A/B result"
        elif a_missing:
            error_code, failure_stage = "E_HARNESS", "harness"
            error_detail = "; ".join(notes) or "A result missing"
        elif b_missing:
            error_code, failure_stage = "E_SERVER", "server"
            error_detail = "; ".join(notes) or "B result missing"
        elif not res_a.get("ok"):
            error_code = res_a.get("error_code") or "E_FAILED"
            failure_stage = res_a.get("failure_stage") or "handoff"
            error_detail = res_a.get("error")
        elif not res_b.get("ok"):
            error_code = res_b.get("error_code") or "E_FAILED"
            failure_stage = res_b.get("failure_stage") or "handoff"
            error_detail = res_b.get("error")
        else:
            error_code, failure_stage = "E_FILE", "file"
            error_detail = "file completion check failed"

    # ---- stage timings (A side clock; single process) ----
    a_ts = sa.get("timestamps") or {}
    b_ts = sb.get("timestamps") or {}
    a_ht = (sa.get("handoff") or {}).get("times") or {}
    b_ht = (sb.get("handoff") or {}).get("times") or {}
    a_sess = sa.get("session") or {}
    b_sess = sb.get("session") or {}
    session_s = a_sess.get("elapsed_s")
    handshake_s = (sa.get("handoff") or {}).get("handshake_s")
    msg_s = None
    if a_ht.get("msg_ack") is not None and a_ht.get("quic_connected") is not None:
        msg_s = round(a_ht["msg_ack"] - a_ht["quic_connected"], 6)
    msg_rtt_s = (sa.get("handoff") or {}).get("msg_rtt_s")
    file_s = None
    if a_ht.get("file_done") is not None and a_ht.get("file_start") is not None:
        file_s = round(a_ht["file_done"] - a_ht["file_start"], 6)
    handoff_total_s = None
    if a_ht.get("end") is not None and a_ht.get("start") is not None:
        handoff_total_s = round(a_ht["end"] - a_ht["start"], 6)
    total_s = None
    if a_ht.get("file_done") is not None and a_sess.get("started") is not None:
        total_s = round(a_ht["file_done"] - a_sess["started"], 6)
    e2e_process_s = res_a.get("elapsed_s") if res_a else None
    b_file_window_s = None
    if b_ht.get("file_done") is not None and b_ht.get("msg_received") is not None:
        b_file_window_s = round(b_ht["file_done"] - b_ht["msg_received"], 6)
    b_handoff_total_s = None
    if b_ht.get("end") is not None and b_ht.get("start") is not None:
        b_handoff_total_s = round(b_ht["end"] - b_ht["start"], 6)

    timestamps = {k: None for k in SCHEMA_TIMESTAMP_KEYS}
    timestamps.update(
        {
            "a_bound": a_ts.get("bound"),
            "b_bound": b_ts.get("bound"),
            "a_sent": a_ts.get("candidate_sent"),
            "b_sent": b_ts.get("candidate_sent"),
            "a_peer_ready": a_ts.get("peer_ready_state"),
            "b_peer_ready": b_ts.get("peer_ready_state"),
            "a_first_p1": a_ts.get("first_p1"),
            "b_first_p1": b_ts.get("first_p1"),
            "a_punch_start": a_ts.get("punch_start"),
            "b_punch_start": b_ts.get("punch_start"),
            "a_quic_ready": a_ts.get("quic_ready"),
            "b_quic_ready": b_ts.get("quic_ready"),
            "quic_connected": a_ht.get("quic_connected"),
            "file_done": a_ht.get("file_done"),
            "fallback_decided": None,
            "a_msg_ack": a_ht.get("msg_ack"),
            "b_msg_received": b_ht.get("msg_received"),
            "b_ack_sent": b_ht.get("ack_sent"),
            "b_handoff_ready": b_ht.get("server_ready"),
        }
    )

    # counters: combine P1 guard stats as old rows did (sum of both sides)
    ca = sa.get("counters") or {}
    cb = sb.get("counters") or {}
    def _sum(key: str) -> int:
        return int(ca.get(key) or 0) + int(cb.get(key) or 0)

    counters = {
        "msgs_sent_a": 0,
        "msgs_sent_b": 0,
        "p1_sent": _sum("p1_sent"),
        "p1_received": _sum("p1_received"),
        "p1_accepted": _sum("p1_accepted"),
        "p1_echoed": _sum("p1_echoed"),
        "p1_rejected": _sum("p1_rejected"),
        "p1_duplicates": _sum("p1_duplicates"),
        "retries": int((sa.get("handoff") or {}).get("hello_retries") or 0) + int((sa.get("handoff") or {}).get("ack_retries") or 0) + int((sb.get("handoff") or {}).get("ack_retries") or 0),
        "hello_retries": int((sa.get("handoff") or {}).get("hello_retries") or 0),
        "ack_retries": int((sa.get("handoff") or {}).get("ack_retries") or 0) + int((sb.get("handoff") or {}).get("ack_retries") or 0),
        "candidates_received": int(ca.get("candidates_received") or 0) + int(cb.get("candidates_received") or 0),
        "emails_sent": 0,
    }

    cpu_a = sa.get("cpu") or {}
    cpu_b = sb.get("cpu") or {}
    total_cpu = None
    if cpu_a.get("total_s") is not None or cpu_b.get("total_s") is not None:
        total_cpu = round((cpu_a.get("total_s") or 0.0) + (cpu_b.get("total_s") or 0.0), 6)
    derived = {
        "session_s": session_s,
        "handshake_s": handshake_s,
        "msg_s": msg_s,
        "msg_rtt_s": msg_rtt_s,
        "transfer_s": file_s if (ok and not a_terminated and not b_terminated) else (None if (a_terminated or b_terminated) else file_s),
        "total_s": total_s if (ok and not a_terminated and not b_terminated) else (None if (a_terminated or b_terminated) else total_s),
        "handoff_total_s": handoff_total_s,
        "e2e_process_s": e2e_process_s,
        "throughput_mbps": _mbps(size, file_s) if ok else None,
        "e2e_mbps": _mbps(size, total_s) if ok else None,
        "a_file": a_file,
        "b_file": b_file,
        "b_session_s": b_sess.get("elapsed_s"),
        "b_handshake_s": (sb.get("handoff") or {}).get("handshake_s"),
        "b_msg_s": round(b_ht["ack_sent"] - b_ht["msg_received"], 6) if b_ht.get("ack_sent") is not None and b_ht.get("msg_received") is not None else None,
        "b_file_window_s": b_file_window_s,
        "b_handoff_total_s": b_handoff_total_s,
        "hello_retries": counters["hello_retries"],
        "ack_retries": counters["ack_retries"],
        "identity_mode": (sa.get("handoff") or {}).get("identity_mode"),
        "spki_pin_verified": (sa.get("handoff") or {}).get("spki_pin_verified"),
        "effective_config": {
            "A": sa.get("effective_config"),
            "B": sb.get("effective_config"),
        },
        "cpu": {
            "A": cpu_a,
            "B": cpu_b,
            "total_cpu_s": total_cpu,
        },
        "wall_s": round(t_end_wall - t_start_wall, 3),
        "qlog": qlog_block,
        "a_error": sa.get("error"),
        "b_error": sb.get("error"),
        "notes": notes,
    }
    raw_files = [
        f"T08/raw_rounds/{run_id}/A_result.json",
        f"T08/raw_rounds/{run_id}/B_result.json",
        f"T08/raw_rounds/{run_id}/A_config.json",
        f"T08/raw_rounds/{run_id}/B_config.json",
    ]
    for side_dir, side in ((q_a, "A"), (q_b, "B")):
        for f in sorted(side_dir.glob("*.qlog")):
            raw_files.append(f"T08/qlogs/{run_id}/{side}/{f.name}")
    row: dict[str, Any] = {
        "exp_id": EXP_ID,
        "round": seq,
        "arm": "other",
        "arm_name": arm_name,
        "arm_family": "app",
        "topology": f"vm_netns_netem_{item['condition']}",
        "block": item["block"],
        "replicate": item["replicate"],
        "order_index": item["order_index"],
        "condition": item["condition"],
        "size": size,
        "streams": 1,
        "cc": arm["cc"],
        "tuning": arm["tuning"],
        "max_data": arm["max_data"],
        "max_stream_data": arm["max_stream_data"],
        "max_datagram_size": arm["max_datagram_size"],
        "role_a": "initiator (Session + PunchQuic handoff + FileSender)",
        "role_b": "responder (Session + PunchQuic handoff + FileReceiver)",
        "nat_a": "none",
        "nat_b": "none",
        "filter_a": "none",
        "filter_b": "none",
        "email_a": "<no-mailbox>",
        "email_b": "<no-mailbox>",
        "code_commit": args.code_commit,
        "dep_versions": ctx["dep_versions"],
        "ts_utc": ts_utc,
        "clock_offset_ms": 0.0,
        "timestamps": timestamps,
        "counters": counters,
        "ok": bool(ok),
        "error_code": error_code,
        "failure_stage": failure_stage,
        "fallback": False,
        "error": error_detail,
        "notes": "; ".join(notes),
        "raw_files": raw_files,
        "derived": derived,
        "run_id": run_id,
        "started_at_utc": ts_utc,
        "ended_at_utc": now_utc(),
        "wall_s": round(t_end_wall - t_start_wall, 3),
        "netem": netem_meta,
        "qlog_meta": qlog_meta,
        "app_protocol": {
            "signal": "file",
            "serial_signaling": True,
            "file_bytes": size,
            "file_timeout_s": timeout,
            "handoff_timeout_s": float(args.handoff_timeout),
            "message_timeout_s": float(args.message_timeout),
            "signal_timeout_s": float(args.signal_timeout),
            "punch_window_s": float(args.punch_window),
            "quic_identity": True,
            "qlog": "injected via monkeypatched client_configuration/server_configuration",
        },
        "server_terminated": b_terminated,
        "client_terminated": a_terminated,
    }
    return row


def _run_round(ctx: dict[str, Any], item: dict[str, Any], seq: int) -> dict[str, Any]:
    if ARMS[item["arm_name"]]["family"] == "raw":
        return _run_raw_round(ctx, item, seq)
    return _run_app_round(ctx, item, seq)


# ---------------------------------------------------------------------------
# orchestrator main
# ---------------------------------------------------------------------------
def _host_snapshot() -> dict[str, Any]:
    info: dict[str, Any] = {}
    try:
        info["kernel"] = os.uname().release
        info["nproc"] = os.cpu_count()
    except Exception:  # noqa: BLE001
        pass
    try:
        info["mem_total_mb"] = round(int(Path("/proc/meminfo").read_text().split()[1]) / 1024.0, 1)
    except Exception:  # noqa: BLE001
        pass
    try:
        info["load_avg"] = [round(x, 3) for x in os.getloadavg()]
    except Exception:  # noqa: BLE001
        pass
    return info


def _dep_versions() -> dict[str, str]:
    versions: dict[str, str] = {"python": sys.version.split()[0]}
    for dist in ("aioquic", "cryptography"):
        try:
            from importlib.metadata import version

            versions[dist] = version(dist)
        except Exception:  # noqa: BLE001
            versions[dist] = ""
    return versions


def _orchestrate(args: argparse.Namespace) -> int:
    global _STOP
    assert args.run_dir, "--run-dir is required"
    run_dir = Path(os.path.expanduser(args.run_dir)).resolve()
    run_dir.mkdir(parents=True, exist_ok=True)
    run_tag = run_dir.name
    data_dir = run_dir / "data"
    raw_dir = run_dir / "raw"
    rounds_root = run_dir / "rounds"
    qlog_root = run_dir / "qlogs"
    for d in (data_dir, raw_dir, rounds_root, qlog_root):
        d.mkdir(parents=True, exist_ok=True)

    python = os.path.abspath(args.python) if args.python else os.path.abspath(sys.executable)
    stray_root = Path(args.stray_root).resolve() if args.stray_root else REPO_ROOT
    bench_script = Path(__file__).resolve()
    app_runner = SCRIPT_DIR / "t08_app_runner.py"
    if not app_runner.exists():
        raise RuntimeError(f"missing app runner: {app_runner}")
    if not (stray_root / "p2p" / "quic_transport.py").exists():
        raise RuntimeError(f"stray root has no p2p/: {stray_root}")

    plan, blocks = build_plan(args)
    started_wall = time.time()
    started_utc = now_utc()
    meta: dict[str, Any] = {
        "exp_id": EXP_ID,
        "run_tag": run_tag,
        "mode": "smoke" if args.smoke else "formal",
        "code_commit": args.code_commit,
        "code_digest": "",
        "vm_label": "VM B",
        "python": "<venv-python>",
        "stray_root": "<stray-root>",
        "scripts": {
            "t08_weaknet_bench.py": _sha256_file(bench_script),
            "t08_app_runner.py": _sha256_file(app_runner) if app_runner.exists() else "",
            "t08_analyze.py": _sha256_file(SCRIPT_DIR / "t08_analyze.py") if (SCRIPT_DIR / "t08_analyze.py").exists() else "",
        },
        "started_at_utc": started_utc,
        "seeds": {"main": args.seed_main, "diag1m": args.seed_diag, "decomp": args.seed_decomp},
        "rounds": {"main": args.main_rounds, "diag1m": args.diag_rounds, "decomp": args.decomp_rounds},
        "timeouts": {
            "main": args.timeout_main,
            "diag1m": args.timeout_diag,
            "decomp": args.timeout_decomp,
            "handoff": args.handoff_timeout,
            "message": args.message_timeout,
            "signal": args.signal_timeout,
            "punch_window": args.punch_window,
            "session_wall": args.session_wall_timeout,
        },
        "netem": NETEM_SPEC,
        "netns": {"ns_a": NS_A, "ns_b": NS_B, "ip_a": args.netns_a_ip, "ip_b": args.netns_b_ip, "note": "synthetic netns-internal IPs; VM LAN IP not recorded"},
        "host": _host_snapshot(),
        "dep_versions": _dep_versions(),
        "plan": plan,
        "blocks": blocks,
        "args": {
            "smoke": bool(args.smoke),
            "blocks": args.blocks,
            "main_rounds": args.main_rounds,
            "diag_rounds": args.diag_rounds,
            "decomp_rounds": args.decomp_rounds,
            "seed_main": args.seed_main,
            "seed_diag": args.seed_diag,
            "seed_decomp": args.seed_decomp,
        },
    }
    rows_path = data_dir / "weak_rounds.jsonl"
    qlog_summary_path = data_dir / "qlog_summary.json"
    env_path = raw_dir / "environment.json"
    meta_path = raw_dir / "meta.json"
    _write_json(raw_dir / "arms.json", {"arms": ARMS, "main_arms": MAIN_ARMS, "decomp_families": DECOMP_FAMILIES, "decomp_conditions": DECOMP_CONDITIONS, "smoke_arms": SMOKE_ARMS})
    _write_json(raw_dir / "run_plan.json", {"plan": plan, "blocks": blocks, "seeds": meta["seeds"]})
    _write_json(meta_path, meta)

    # ---- namespaces ----
    ns_info = _setup_namespaces(args)
    log(f"namespaces ready: {ns_info['ip_a']} <-> {ns_info['ip_b']} baseline_ping_ok={ns_info['baseline_ping_ok']}")
    environment: dict[str, Any] = {
        "vm_label": "VM B",
        "host": _host_snapshot(),
        "dep_versions": _dep_versions(),
        "netns": ns_info,
        "netem_specs": NETEM_SPEC,
        "ping_expect_ms": PING_EXPECT,
        "validation": {"all_ok": False, "checks": []},
    }
    ctx: dict[str, Any] = {
        "args": args,
        "run_dir": run_dir,
        "run_tag": run_tag,
        "python": python,
        "stray_root": stray_root,
        "bench_script": bench_script,
        "app_runner_script": app_runner,
        "rounds_root": rounds_root,
        "qlog_root": qlog_root,
        "qlog_entries": [],
        "dep_versions": meta["dep_versions"],
        "args_ns": args,
    }

    # ---- validation per block/condition ----
    conditions_to_check: list[str] = []
    for item in plan:
        if item["condition"] not in conditions_to_check:
            conditions_to_check.append(item["condition"])
    validations: list[dict[str, Any]] = []
    all_ok = True
    try:
        for cond in conditions_to_check:
            v = _validate_condition(cond, args)
            validations.append(v)
            all_ok = all_ok and bool(v["ok"])
            p = v["pings"]
            log(f"validate {cond}: ok={v['ok']} b->a avg={p['b_to_a'].get('rtt_avg_ms')} a->b avg={p['a_to_b'].get('rtt_avg_ms')} qdisc={v['qdisc']['a']}")
        environment["validation"] = {"all_ok": all_ok, "checks": validations, "main_ping": next((v["pings"] for v in validations if v["condition"] == "rate100_d100_l1"), None)}
        _write_json(env_path, environment)
        if not all_ok:
            log("ENVIRONMENT VALIDATION FAILED; stopping before collecting main data (see environment.json)")
            return 3

        # ---- run rounds ----
        rows: list[dict[str, Any]] = []
        total = len(plan)
        for seq, item in enumerate(plan):
            if _STOP:
                log("stop requested; aborting remaining rounds")
                break
            t_round = time.time()
            log(f"[{seq + 1}/{total}] {item['block']} r{item['replicate']}#{item['order_index']} {item['arm_name']} size={item['size']} cond={item['condition']}")
            try:
                row = _run_round(ctx, item, seq)
            except Exception as exc:  # noqa: BLE001
                tb = traceback.format_exc()[-1500:]
                row = {
                    "exp_id": EXP_ID,
                    "round": seq,
                    "arm": "other",
                    "arm_name": item["arm_name"],
                    "arm_family": ARMS[item["arm_name"]]["family"],
                    "topology": f"vm_netns_netem_{item['condition']}",
                    "block": item["block"],
                    "replicate": item["replicate"],
                    "order_index": item["order_index"],
                    "condition": item["condition"],
                    "size": item["size"],
                    "streams": ARMS[item["arm_name"]]["streams"],
                    "cc": ARMS[item["arm_name"]]["cc"],
                    "tuning": ARMS[item["arm_name"]]["tuning"],
                    "max_data": ARMS[item["arm_name"]]["max_data"],
                    "max_stream_data": ARMS[item["arm_name"]]["max_stream_data"],
                    "max_datagram_size": ARMS[item["arm_name"]]["max_datagram_size"],
                    "role_a": "",
                    "role_b": "",
                    "nat_a": "none",
                    "nat_b": "none",
                    "email_a": "<no-mailbox>",
                    "email_b": "<no-mailbox>",
                    "code_commit": args.code_commit,
                    "dep_versions": meta["dep_versions"],
                    "ts_utc": now_utc(),
                    "clock_offset_ms": 0.0,
                    "timestamps": {k: None for k in SCHEMA_TIMESTAMP_KEYS},
                    "counters": {"msgs_sent_a": 0, "msgs_sent_b": 0, "p1_sent": 0, "p1_received": 0, "p1_echoed": 0, "retries": 0},
                    "ok": False,
                    "error_code": "E_HARNESS",
                    "failure_stage": "harness",
                    "fallback": False,
                    "error": f"{type(exc).__name__}: {exc}",
                    "notes": "round raised in orchestrator; " + tb.splitlines()[-1][:200],
                    "raw_files": [],
                    "derived": {"wall_s": None, "notes": [tb[-500:]]},
                    "run_id": f"{run_tag}_{seq:03d}_{item['arm_name']}",
                    "started_at_utc": now_utc(),
                    "ended_at_utc": now_utc(),
                    "wall_s": None,
                    "netem": {},
                    "qlog_meta": {},
                }
            rows.append(row)
            # incremental append (JSONL, all attempts)
            with rows_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            # incremental qlog summary
            qs = {
                "schema": "t08_qlog_summary_v1",
                "generated_at_utc": now_utc(),
                "run_tag": run_tag,
                "n_qlogs": len(ctx["qlog_entries"]),
                "n_parse_ok": sum(1 for e in ctx["qlog_entries"] if e.get("ok")),
                "n_parse_errors": sum(1 for e in ctx["qlog_entries"] if not e.get("ok")),
                "errors": [{"qlog_id": e.get("qlog_id"), "errors": e.get("errors")} for e in ctx["qlog_entries"] if not e.get("ok")],
                "qlogs": ctx["qlog_entries"],
            }
            _write_json(qlog_summary_path, qs)
            q = (row.get("derived") or {}).get("qlog") or {}
            cq = q.get("client") or q.get("A") or {}
            log(
                f"    ok={row['ok']} err={row['error_code']} transfer={((row.get('derived') or {}).get('transfer_s'))} "
                f"total={((row.get('derived') or {}).get('total_s'))} mbps={((row.get('derived') or {}).get('throughput_mbps'))} "
                f"lost={(cq or {}).get('packet_lost')} retrans={((cq or {}).get('stream_retransmit_bytes'))} "
                f"stalls={((cq or {}).get('stalls_gt_0_5s'))} wall={row.get('wall_s')}s"
            )
            meta["progress"] = {"done": seq + 1, "total": total, "last_run_id": row["run_id"], "updated_at_utc": now_utc()}
            _write_json(meta_path, meta)

        # ---- finalize ----
        ended_wall = time.time()
        meta["ended_at_utc"] = now_utc()
        meta["duration_s"] = round(ended_wall - started_wall, 1)
        meta["n_rows"] = len(rows)
        meta["n_ok"] = sum(1 for r in rows if r.get("ok"))
        meta["n_failed"] = sum(1 for r in rows if not r.get("ok"))
        meta["host_after"] = _host_snapshot()
        meta["progress"] = {"done": len(rows), "total": total, "updated_at_utc": now_utc()}
        _write_json(meta_path, meta)
        environment["load_after"] = _host_snapshot().get("load_avg")
        _write_json(env_path, environment)
        log(f"done: rows={len(rows)} ok={meta['n_ok']} failed={meta['n_failed']} duration={meta['duration_s']}s")
        return 0
    finally:
        _cleanup_namespaces()
        for p in list(_CHILDREN):
            _stop_proc(p)


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="T08 weak-network bench (raw aioquic vs app path, VM netem + qlog)")
    ap.add_argument("--role", choices=["orchestrator", "raw-server", "raw-client"], default="orchestrator")
    ap.add_argument("--inside", action="store_true", help="already inside the rootless userns; run netns setup here")
    ap.add_argument("--no-unshare", action="store_true", help="do not re-exec under unshare (debug; must be able to create netns)")
    ap.add_argument("--run-dir", default="", help="run directory on VM disk (e.g. ~/t08/formal_<ts>)")
    ap.add_argument("--smoke", action="store_true", help="engineering smoke plan (4 rounds, not formal data)")
    ap.add_argument("--blocks", default="", help="comma list: main,diag1m,decomp (default all)")
    ap.add_argument("--python", default="", help="python interpreter for child processes (default sys.executable)")
    ap.add_argument("--stray-root", default="", help="repo/deployed root containing p2p/ and experiments/b1")
    ap.add_argument("--netns-a-ip", default="192.0.2.88")
    ap.add_argument("--netns-b-ip", default="192.0.2.89")
    ap.add_argument("--main-rounds", type=int, default=5)
    ap.add_argument("--diag-rounds", type=int, default=3)
    ap.add_argument("--decomp-rounds", type=int, default=3)
    ap.add_argument("--seed-main", type=int, default=20261219)
    ap.add_argument("--seed-diag", type=int, default=20261220)
    ap.add_argument("--seed-decomp", type=int, default=20261221)
    ap.add_argument("--timeout-main", type=float, default=240.0)
    ap.add_argument("--timeout-diag", type=float, default=180.0)
    ap.add_argument("--timeout-decomp", type=float, default=240.0)
    ap.add_argument("--handoff-timeout", type=float, default=60.0)
    ap.add_argument("--message-timeout", type=float, default=30.0)
    ap.add_argument("--signal-timeout", type=float, default=20.0)
    ap.add_argument("--punch-window", type=float, default=8.0)
    ap.add_argument("--session-wall-timeout", type=float, default=60.0)
    ap.add_argument("--code-commit", default="7a264e4")
    # internal raw role args
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--size", type=int, default=0)
    ap.add_argument("--streams", type=int, default=1)
    ap.add_argument("--cc", default="reno")
    ap.add_argument("--max-data", type=int, default=1 * MIB)
    ap.add_argument("--max-stream-data", type=int, default=1 * MIB)
    ap.add_argument("--max-datagram-size", type=int, default=1200)
    ap.add_argument("--qlog-dir", default="")
    ap.add_argument("--result", default="")
    ap.add_argument("--ready-file", default="")
    ap.add_argument("--max-wait", type=float, default=300.0)
    ap.add_argument("--timeout", type=float, default=240.0)
    return ap.parse_args(argv)


def _bootstrapped_argv(argv: list[str]) -> list[str]:
    """Strip --inside/--no-unshare when re-execing, keep everything else."""
    out = [a for a in argv if a not in ("--inside", "--no-unshare")]
    return out


def main(argv: list[str] | None = None) -> int:
    global _ENV, _STOP
    if argv is None:
        argv = sys.argv[1:]
    args = _parse_args(argv)

    _ENV = dict(os.environ)
    _ENV["PATH"] = "/usr/sbin:/sbin:" + _ENV.get("PATH", "")

    if args.role == "raw-server":
        if args.stray_root:
            root = str(Path(args.stray_root).resolve())
            if root not in sys.path:
                sys.path.insert(0, root)
            if str(SCRIPT_DIR) not in sys.path:
                sys.path.insert(0, str(SCRIPT_DIR))
        return asyncio.run(_raw_server_main(args))
    if args.role == "raw-client":
        if args.stray_root:
            root = str(Path(args.stray_root).resolve())
            if root not in sys.path:
                sys.path.insert(0, root)
            if str(SCRIPT_DIR) not in sys.path:
                sys.path.insert(0, str(SCRIPT_DIR))
        return asyncio.run(_raw_client_main(args))

    # orchestrator: bootstrap rootless userns+netns unless already inside
    if not args.no_unshare and not args.inside and os.environ.get("T08_INSIDE") != "1":
        env = dict(os.environ)
        env["T08_INSIDE"] = "1"
        env["PATH"] = "/usr/sbin:/sbin:" + env.get("PATH", "")
        cmd = ["unshare", "-Urnm", sys.executable, str(Path(__file__).resolve()), "--inside", *_bootstrapped_argv(argv)]
        try:
            os.execvpe("unshare", cmd, env)
        except Exception as exc:  # noqa: BLE001
            print(f"failed to bootstrap rootless netns via unshare: {exc}", file=sys.stderr, flush=True)
            return 2

    def _handler(signum: int, _frame: Any) -> None:
        global _STOP
        _STOP = True

    try:
        signal.signal(signal.SIGINT, _handler)
        signal.signal(signal.SIGTERM, _handler)
    except Exception:  # noqa: BLE001
        pass
    return _orchestrate(args)


if __name__ == "__main__":
    sys.exit(main())
