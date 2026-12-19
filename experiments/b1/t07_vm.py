#!/usr/bin/env python3
"""T07-VM: real LAN VM-pair security attacks + pcap evidence for T07.

Runs the VM-level scenarios that complement the local ``sec_attacks.py``
matrix (batch1-3):

1. QUIC identity pinning over the LAN: same-PSK derived server (normal), rogue
   random-key server, wrong-PSK derived server, flipped SPKI pin.
2. P1 v2 over the LAN: valid probe/echo, replay, forged HMAC, wrong nonce,
   expired ts, wrong sid, 1000-packet forged storm; plus live PunchQuic
   handoff with/without residual P1 storm and forged P1 without fake
   "connected".
3. Candidate-mail on-path attacks over a controlled HTTP rendezvous (same
   PSK-sealed CANDIDATE envelopes as the mail channel): tampered AEAD,
   wrong PSK, stale timestamp, wrong/old sid, mixed attacks + valid candidate,
   and a normal Session control.
4. Full PunchQuic handoff pin mismatch: VM A client vs VM B rogue/wrong-PSK
   server, recording client pin failure, server ``wait_connected`` outcome,
   application messages and close; normal same-PSK handoff as control.

Modes
-----
``--mode selftest`` (default): runs the exact same worker/orchestration code
on loopback (127.0.0.1) with local subprocess workers; no SSH, no pcap, no
archive writes (outputs go to ``/tmp/t07_vm_selftest`` unless overridden).
This validates scenario logic before touching the VMs.

``--mode run --allow-vm``: deploys a private code copy to VM A / VM B under a
dedicated base (``~/b1/t07vm``, does not touch the T01 deployment), starts
sudo tcpdump per scenario on ports 42000-42010 + TCP 42008, runs workers over
SSH, fetches raw pcaps into ``<raw-archive>/T07/``, writes
sanitized ``data/sec_attacks_vm.jsonl`` + ``derived/t07_vm_summary.json`` +
``raw/`` summaries.  Requires an explicit VM gap from the lead; the script
refuses to run without ``--allow-vm``.

``--mode worker --role ... --config ... --result ...``: internal worker
executed locally or on a VM (never needs SSH).

Safety: only own lab VMs (<vm-a-ip> / <vm-b-ip>), loopback or LAN,
no real mail providers, no cloud/firewall changes.  Synthetic test PSKs are
passed via 0600 config files and deleted after each worker; never archived.
Reported IPs are placeholders (``<lan-ip-A>`` etc.), cert/SPKI only by prefix.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import contextlib
import datetime
import hashlib
import json
import os
import platform
import re
import secrets
import shlex
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cryptography import x509  # noqa: E402

from p2p.quic_identity import (  # noqa: E402
    derive_identity,
    spki_pin_for_psk,
    spki_sha256_for_cert,
    write_identity_files,
)

WORKSPACE = Path(
    os.environ.get("B1_WORKSPACE", str(Path.home() / "Desktop" / "<workspace>"))
)
ARCHIVE_ROOT = WORKSPACE / "<data-archive>"
T07_DIR = (
    ARCHIVE_ROOT
    / "<new-experiment-data>"
    / "T07"
)
RAW13_ROOT = WORKSPACE / "<raw-archive>"
T07_RAW13 = RAW13_ROOT / "T07"
SENSITIVE_DIR = (
    WORKSPACE
    / "<secret-root>"
)
DEFAULT_VM_CREDS = SENSITIVE_DIR / "creds" / "<vm-creds-file>"
DEFAULT_KEY = Path.home() / ".ssh" / "<ssh-key>"
DEFAULT_REPO = ROOT
SELFTEST_ROOT = Path("/tmp/t07_vm_selftest")

# Dedicated deployment base on the VMs (separate from harness's ~/b1/stray so
# an in-flight T01 campaign is never touched).
HOSTS: dict[str, dict[str, Any]] = {
    "A": {
        "label": "vmA",
        "ssh": "<vm-user-a>@<vm-a-ip>",
        "lan_ip": "<vm-a-ip>",
        "base": "/home/<vm-user-a>/b1/t07vm",
        "python": "/home/<vm-user-a>/stray/.venv/bin/python",
        "tmp": "/tmp/b1/t07vm",
        "sudo": True,
        "cred_key": "<vm-host-a>",
    },
    "B": {
        "label": "vmB",
        "ssh": "<vm-user-b>@<vm-b-ip>",
        "lan_ip": "<vm-b-ip>",
        "base": "/home/<vm-user-b>/b1/t07vm",
        "python": "/home/<vm-user-b>/stray/.venv/bin/python",
        "tmp": "/tmp/b1/t07vm",
        "sudo": True,
        "cred_key": "<vm-host-b>",
    },
}

# Independent UDP/TCP ports (avoid 40000-40010, 40100/40101, 41100/41101).
PORTS = {
    "quic_normal": 42000,
    "quic_attack": 42001,
    "p1_victim": 42003,
    "p1_attacker": 42004,
    "punch_attack": 42005,
    "punch_client": 42006,
    "punch_normal": 42007,
    "rdv": 42008,
    "session_a": 42009,
    "session_b": 42010,
}
PCAP_FILTER = "udp portrange 42000-42010 or tcp port 42008"

SCHEMA_VM = "b1.t07.vm_attacks.v1"
RUN_ID_DEFAULT = time.strftime("%Y%m%d_%H%M%S")


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def _now_utc() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _now_iso() -> str:
    return _now_utc().isoformat(timespec="seconds")


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(str(text))


def _short_err(exc: BaseException, limit: int = 160) -> str:
    return f"{type(exc).__name__}: {exc}"[:limit]


def _atomic_write_json(path: str | Path, obj: Any) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(p.suffix + f".tmp{os.getpid()}")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, sort_keys=True), encoding="utf-8")
    os.replace(tmp, p)


def _atomic_write_text(path: str | Path, text: str) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(p.suffix + f".tmp{os.getpid()}")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, p)


def _touch(path: str | Path | None) -> None:
    if not path:
        return
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("ready\n", encoding="utf-8")


def _wait_stop(stop_file: str | None, duration: float) -> None:
    deadline = time.time() + float(duration)
    while time.time() < deadline:
        if stop_file and Path(stop_file).exists():
            return
        time.sleep(0.05)


def _free_udp_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])
    finally:
        s.close()


def _host_ip_map(lan_ip_a: str, lan_ip_b: str) -> dict[str, str]:
    mapping = {
        lan_ip_a: "<lan-ip-A>",
        lan_ip_b: "<lan-ip-B>",
        "<lan-ip>": "<host-ip>",
    }
    return mapping


def _sanitize_obj(obj: Any, ip_map: dict[str, str]) -> Any:
    if isinstance(obj, dict):
        return {str(k): _sanitize_obj(v, ip_map) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_sanitize_obj(v, ip_map) for v in obj]
    if isinstance(obj, str):
        out = obj
        for ip, placeholder in ip_map.items():
            if ip and ip in out:
                out = out.replace(ip, placeholder)
        out = re.sub(r"\b192\.168\.122\.\d+\b", "<lan-ip>", out)
        return out
    return obj


def _sanitize_text(text: str, ip_map: dict[str, str]) -> str:
    return _sanitize_obj(text, ip_map)


_SANITIZE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key", re.compile(r"BEGIN [A-Z ]*PRIVATE KEY")),
    ("psk_secret_key", re.compile(r'"psk"\s*:')),
    ("password_value", re.compile(r'"password"\s*:\s*"(?!test-password"|")')),
    (
        "real_email",
        re.compile(r"@(?!example\.invalid)[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    ),
    (
        "private_ip",
        re.compile(r"\b(?:10|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d+\.\d+\b"),
    ),
    (
        "non_loopback_ipv4",
        re.compile(r"\b(?!127\.0\.0\.1\b)(?:\d{1,3}\.){3}\d{1,3}\b"),
    ),
)


def _scan_texts(texts: dict[str, str]) -> dict[str, Any]:
    hits: list[dict[str, str]] = []
    for name, text in texts.items():
        for pattern_name, pattern in _SANITIZE_PATTERNS:
            for match in pattern.finditer(text):
                start = max(0, match.start() - 25)
                hits.append(
                    {
                        "file": name,
                        "pattern": pattern_name,
                        "sample": text[start : match.end() + 25].replace("\n", " ")[:90],
                    }
                )
                if len(hits) >= 20:
                    break
            if len(hits) >= 20:
                break
    return {
        "ok": not hits,
        "files_scanned": len(texts),
        "patterns": [name for name, _ in _SANITIZE_PATTERNS],
        "hits": hits,
    }


def _freeze_psk() -> bytes:
    return secrets.token_bytes(32)


def _build_candidate_blob(
    psk_seal: bytes,
    sid: str,
    seq: int,
    *,
    ts: float | None = None,
    msg_sid: str | None = None,
    bob_ip: str = "127.0.0.1",
    bob_port: int = PORTS["session_b"],
    name: str = "bob",
) -> bytes:
    """Build a CANDIDATE envelope exactly like Session._send_candidate."""
    from p2p.candidate import Candidate
    from p2p.keyexchange import KeyPair, seal_signal

    keypair = KeyPair.generate()
    now = time.time()
    candidate = Candidate(
        family="ipv4",
        ip=bob_ip,
        port=bob_port,
        kind="host",
        lease_id=secrets.token_hex(8),
        obtained_at=now,
        expires_at=now + 45.0,
        mapping="unknown",
    )
    env_sid = msg_sid if msg_sid is not None else sid
    msg = {
        "type": "CANDIDATE",
        "name": name,
        "instance": secrets.token_hex(8),
        "sid": env_sid,
        "ts": now if ts is None else ts,
        "candidates": [candidate.to_dict()],
        "nat": "unknown",
        "pub": keypair.public_b64(),
        "nonce": secrets.token_hex(16),
        "caps": ["p1v2"],
    }
    keypair.close()
    plain = json.dumps(msg).encode("utf-8")
    envelope = seal_signal(psk_seal, env_sid, seq, "CANDIDATE", plain)
    return json.dumps(envelope).encode("utf-8")


def _flip_spki_pin(pin: str) -> str:
    return pin[:-1] + format(int(pin[-1], 16) ^ 0x1, "x")


# ---------------------------------------------------------------------------
# Worker: HTTP rendezvous server (same protocol as HttpRendezvousChannel)
# ---------------------------------------------------------------------------
def _worker_rdv_server(cfg: dict[str, Any]) -> dict[str, Any]:
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import parse_qs, urlparse

    token = str(cfg.get("token") or "")
    t0 = time.time()
    messages: list[dict[str, Any]] = []
    lock = threading.Lock()

    def _add(sid: str, seq: int, sender: str, to: str, blob: str) -> None:
        with lock:
            messages.append(
                {
                    "sid": sid,
                    "seq": seq,
                    "sender": sender,
                    "to": to,
                    "blob": blob,
                    "t": time.time(),
                }
            )

    def _get(sid: str, after: int, to: str) -> list[dict[str, Any]]:
        with lock:
            out = []
            for item in messages:
                if sid and item["sid"] != sid:
                    continue
                if item["seq"] <= after:
                    continue
                if to and item.get("to") and item["to"] != to:
                    continue
                out.append(dict(item))
            return out

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _json(self, code: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _authorized(self) -> bool:
            return not token or self.headers.get("X-RDV-Token", "") == token

        def do_POST(self) -> None:  # noqa: N802
            if urlparse(self.path).path != "/send":
                self._json(404, {"error": "not found"})
                return
            if not self._authorized():
                self._json(403, {"error": "forbidden"})
                return
            try:
                n = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(n).decode("utf-8"))
                sid = str(body["sid"])
                seq = int(body["seq"])
                sender = str(body.get("sender", ""))
                to = str(body.get("to", ""))
                blob = str(body["blob"])
                if not sid or len(blob) > 131072:
                    raise ValueError("bad message")
            except Exception as exc:  # noqa: BLE001
                self._json(400, {"error": f"bad request: {exc}"})
                return
            _add(sid, seq, sender, to, blob)
            self._json(200, {"ok": True})

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path == "/health":
                self._json(200, {"ok": True, "n": len(messages)})
                return
            if parsed.path != "/recv":
                self._json(404, {"error": "not found"})
                return
            if not self._authorized():
                self._json(403, {"error": "forbidden"})
                return
            try:
                q = parse_qs(parsed.query)
                sid = q.get("sid", [""])[0]
                after = int(q.get("after", ["0"])[0])
                to = q.get("to", [""])[0]
            except Exception as exc:  # noqa: BLE001
                self._json(400, {"error": f"bad request: {exc}"})
                return
            self._json(200, {"messages": _get(sid, after, to)})

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True

    bind_host = str(cfg.get("bind_host") or "0.0.0.0")
    port = int(cfg["port"])
    srv = Server((bind_host, port), Handler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    _touch(cfg.get("ready_file"))
    _wait_stop(cfg.get("stop_file"), float(cfg.get("duration", 120.0)))
    srv.shutdown()
    srv.server_close()
    with lock:
        meta = [
            {
                "sid_prefix": item["sid"][:8],
                "seq": item["seq"],
                "sender": item["sender"],
                "to": item["to"],
                "blob_len": len(item["blob"]),
                "blob_sha256_prefix": hashlib.sha256(item["blob"].encode()).hexdigest()[:12],
                "t": round(item["t"] - t0, 3),
            }
            for item in messages
        ]
    return {"port": port, "messages": meta, "message_count": len(meta)}


# ---------------------------------------------------------------------------
# Worker: QUIC server/client (QuicSessionManager path, scenario 1)
# ---------------------------------------------------------------------------
async def _worker_quic_server(cfg: dict[str, Any]) -> dict[str, Any]:
    from p2p.quic_transport import (
        QuicSessionManager,
        make_self_signed_cert,
        server_configuration,
    )

    mode = str(cfg.get("mode") or "normal")
    psk = _b64d(cfg["psk_b64"])
    workdir = Path(cfg.get("workdir") or "/tmp/t07vm-worker")
    workdir.mkdir(parents=True, exist_ok=True)
    if mode == "normal":
        ident = derive_identity(psk)
        cert_path, key_path = write_identity_files(ident, workdir / "identity")
        cert_obj = ident.cert
    elif mode == "wrong_psk":
        ident = derive_identity(_b64d(cfg["psk2_b64"]))
        cert_path, key_path = write_identity_files(ident, workdir / "identity2")
        cert_obj = ident.cert
    else:
        cert_path, key_path = make_self_signed_cert(workdir / "rogue")
        cert_obj = x509.load_pem_x509_certificate(cert_path.read_bytes())
    t0 = time.time()
    states: list[dict[str, Any]] = []
    messages: list[dict[str, Any]] = []
    manager = QuicSessionManager(
        on_message=lambda _sid, data: messages.append(
            {
                "t_ms": round((time.time() - t0) * 1000.0, 1),
                "len": len(data),
                "text": data.decode("utf-8", "replace")[:80],
            }
        ),
        on_state=lambda _sid, state: states.append(
            {"t_ms": round((time.time() - t0) * 1000.0, 1), "state": str(state)}
        ),
    )
    port = int(cfg["port"])
    await manager.start_server(
        str(cfg.get("bind_host") or "0.0.0.0"),
        port,
        server_configuration(cert_path, key_path, idle_timeout=10.0),
    )
    _touch(cfg.get("ready_file"))
    deadline = time.time() + float(cfg.get("wait_timeout", 2.5))
    while time.time() < deadline:
        if mode == "normal" and messages:
            await asyncio.sleep(0.25)
            break
        await asyncio.sleep(0.05)
    await manager.close()
    return {
        "mode": mode,
        "port": port,
        "states": states,
        "messages": messages,
        "closed_count": sum(1 for item in states if item["state"] == "closed"),
        "server_spki_prefix": spki_sha256_for_cert(cert_obj)[:16],
        "elapsed_ms": round((time.time() - t0) * 1000.0, 1),
    }


async def _worker_quic_client(cfg: dict[str, Any]) -> dict[str, Any]:
    from p2p.quic_transport import QuicSessionManager, client_configuration

    pin = str(cfg["pin_sha256"])
    t0 = time.time()
    manager = QuicSessionManager(spki_pin_sha256=pin)
    result: dict[str, Any] = {
        "connected": False,
        "pin_failed": False,
        "error": "",
        "connect_ms": None,
        "payload_sent": False,
        "expected_pin_prefix": pin[:16],
        "server_host": str(cfg["server_host"]),
        "server_port": int(cfg["server_port"]),
    }
    try:
        session = await asyncio.wait_for(
            manager.connect(
                "t07vm",
                str(cfg["server_host"]),
                int(cfg["server_port"]),
                client_configuration(idle_timeout=10.0),
            ),
            timeout=float(cfg.get("timeout", 6.0)),
        )
        result["connect_ms"] = round((time.time() - t0) * 1000.0, 1)
        result["connected"] = True
        result["pin_failed"] = bool(session.protocol.pin_failed)
        result["peer_spki_prefix"] = session.protocol.peer_spki_sha256[:16]
        payload = str(cfg.get("payload", "t07vm-quic-hello")).encode("utf-8")
        await session.send_bytes(payload)
        result["payload_sent"] = True
        await asyncio.sleep(0.2)
    except ConnectionError as exc:
        result["connect_ms"] = round((time.time() - t0) * 1000.0, 1)
        result["error"] = str(exc)
    finally:
        await manager.close()
    result["elapsed_ms"] = round((time.time() - t0) * 1000.0, 1)
    return result


# ---------------------------------------------------------------------------
# Worker: P1 guard / sender (scenario 2)
# ---------------------------------------------------------------------------
def _worker_p1_guard(cfg: dict[str, Any]) -> dict[str, Any]:
    from p2p.punch import ProbeGuard

    psk = _b64d(cfg["psk_b64"])
    guard = ProbeGuard(
        psk,
        str(cfg["sid"]),
        my_nonce=str(cfg["my_nonce"]),
        peer_nonce=str(cfg["peer_nonce"]),
        freshness=float(cfg.get("freshness", 5.0)),
        rate_limit=float(cfg.get("rate_limit", 0.5)),
        lease_id=str(cfg.get("lease", "")),
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((str(cfg.get("bind_host") or "0.0.0.0"), int(cfg["port"])))
    sock.settimeout(0.05)
    t0 = time.time()
    _touch(cfg.get("ready_file"))
    decisions: list[dict[str, Any]] = []
    reason_counts: dict[str, int] = {}
    echoes = 0
    received = 0
    stop_file = cfg.get("stop_file")
    deadline = time.time() + float(cfg.get("duration", 15.0))
    while time.time() < deadline and not (stop_file and Path(stop_file).exists()):
        try:
            data, addr = sock.recvfrom(2048)
        except socket.timeout:
            continue
        except OSError:
            break
        received += 1
        decision = guard.on_datagram(data, addr, now=time.time())
        if decision is None:
            reason = str(guard.last_reject or "non_p1")
            reason_counts[reason] = reason_counts.get(reason, 0) + 1
            if len(decisions) < 40:
                decisions.append(
                    {
                        "t_ms": round((time.time() - t0) * 1000.0, 1),
                        "accepted": False,
                        "reason": reason,
                    }
                )
            continue
        echo_sent = False
        if decision.echo is not None:
            try:
                sock.sendto(decision.echo, addr)
                echoes += 1
                echo_sent = True
            except OSError:
                pass
        if len(decisions) < 40:
            decisions.append(
                {
                    "t_ms": round((time.time() - t0) * 1000.0, 1),
                    "accepted": True,
                    "kind": decision.kind,
                    "echo_sent": echo_sent,
                }
            )
    sock.close()
    return {
        "port": int(cfg["port"]),
        "stats": dict(guard.stats),
        "received_packets": received,
        "echoes_sent": echoes,
        "decisions": decisions,
        "decision_count": len(decisions),
        "reason_counts": reason_counts,
        "last_reject": guard.last_reject,
        "elapsed_ms": round((time.time() - t0) * 1000.0, 1),
    }


def _worker_p1_sender(cfg: dict[str, Any]) -> dict[str, Any]:
    from p2p.punch import make_probe_v2, parse_probe_v2

    psk = _b64d(cfg["psk_b64"])
    sid = str(cfg["sid"])
    lease = str(cfg.get("lease") or secrets.token_hex(8))
    victim_nonce = str(cfg["victim_nonce"])
    my_nonce = str(cfg.get("my_nonce") or secrets.token_hex(16))
    mode = str(cfg["mode"])
    count = int(cfg.get("count", 1))
    interval = float(cfg.get("interval_ms", 5.0)) / 1000.0
    target = (str(cfg["target_host"]), int(cfg["target_port"]))
    tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    tx.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tx.bind((str(cfg.get("bind_host") or "0.0.0.0"), int(cfg.get("local_port", 0))))
    tx.settimeout(0.05)
    t0 = time.time()
    echoes: list[tuple[bytes, tuple[str, int], float]] = []
    sent = 0

    def send(raw: bytes) -> bool:
        nonlocal sent
        try:
            tx.sendto(raw, target)
            sent += 1
            return True
        except OSError:
            return False

    def drain(duration: float) -> None:
        end = time.time() + duration
        while time.time() < end:
            try:
                data, addr = tx.recvfrom(2048)
                echoes.append((data, addr, time.time() - t0))
            except socket.timeout:
                continue
            except OSError:
                break

    notes: list[dict[str, Any]] = []
    if mode == "valid":
        raw = make_probe_v2(sid, lease, psk, victim_nonce, ts=time.time())
        send(raw)
        drain(0.7)
        replies = []
        for data, _addr, _t in echoes:
            try:
                probe = parse_probe_v2(
                    data,
                    psk,
                    sid=sid,
                    accepted_nonces={victim_nonce, my_nonce},
                    freshness=5.0,
                )
            except Exception:  # noqa: BLE001
                probe = None
            replies.append(
                {
                    "valid": probe is not None,
                    "reply": bool(probe.reply) if probe is not None else False,
                    "nonce_prefix": probe.nonce[:8] if probe is not None else "",
                    "len": len(data),
                }
            )
        notes = replies
    elif mode == "replay":
        raw = make_probe_v2(sid, lease, psk, victim_nonce, ts=time.time())
        send(raw)
        drain(0.3)
        first_echoes = len(echoes)
        for _ in range(count):
            send(raw)
            time.sleep(0.005)
        drain(0.5)
        notes = [
            {"first_echo_packets": first_echoes, "total_echo_packets": len(echoes)}
        ]
    elif mode in ("forged", "wrong_nonce", "stale", "wrong_sid"):
        for i in range(count):
            ts = time.time() - 60.0 if mode == "stale" else time.time()
            nonce = secrets.token_hex(16) if mode == "wrong_nonce" else victim_nonce
            use_sid = secrets.token_hex(16) if mode == "wrong_sid" else sid
            raw = make_probe_v2(use_sid, lease, psk, nonce, ts=ts)
            if mode == "forged":
                buf = bytearray(raw)
                buf[-1] ^= 0x01
                raw = bytes(buf)
            send(raw)
            if interval:
                time.sleep(interval)
        drain(0.5)
    elif mode in ("storm_forged", "mixed_attack"):
        base = make_probe_v2(sid, lease, psk, victim_nonce, ts=time.time())
        for i in range(count):
            if mode == "storm_forged":
                buf = bytearray(base)
                buf[-1] = (buf[-1] + 1 + (i % 250)) & 0xFF
                buf[-2] = (buf[-2] + (i >> 8)) & 0xFF
                raw = bytes(buf)
            else:
                kind = i % 3
                if kind == 0:
                    buf = bytearray(base)
                    buf[-1] ^= 0x01
                    raw = bytes(buf)
                elif kind == 1:
                    raw = make_probe_v2(sid, lease, psk, victim_nonce, ts=time.time() - 60.0)
                else:
                    raw = make_probe_v2(
                        sid, lease, psk, secrets.token_hex(16), ts=time.time()
                    )
            send(raw)
            if interval:
                time.sleep(interval)
        drain(0.6)
    else:
        raise ValueError(f"unknown p1-sender mode {mode}")
    tx.close()
    return {
        "mode": mode,
        "sent": sent,
        "target_port": int(cfg["target_port"]),
        "echo_packets": len(echoes),
        "notes": notes,
        "elapsed_ms": round((time.time() - t0) * 1000.0, 1),
    }


# ---------------------------------------------------------------------------
# Worker: PunchQuic server/client (scenarios 2/4)
# ---------------------------------------------------------------------------
async def _worker_punch_server(cfg: dict[str, Any]) -> dict[str, Any]:
    from p2p.quic_punch import PunchQuicServer
    from p2p.quic_transport import make_self_signed_cert, server_configuration

    mode = str(cfg.get("mode") or "normal")
    workdir = Path(cfg.get("workdir") or "/tmp/t07vm-worker")
    workdir.mkdir(parents=True, exist_ok=True)
    psk = _b64d(cfg["psk_b64"])
    server_psk = _b64d(cfg["psk2_b64"]) if mode == "wrong_psk" else psk
    if mode == "normal":
        ident = derive_identity(psk)
        cert_path, key_path = write_identity_files(ident, workdir / "identity")
        cert_obj = ident.cert
    elif mode == "wrong_psk":
        ident = derive_identity(server_psk)
        cert_path, key_path = write_identity_files(ident, workdir / "identity2")
        cert_obj = ident.cert
    else:
        cert_path, key_path = make_self_signed_cert(workdir / "rogue")
        cert_obj = x509.load_pem_x509_certificate(cert_path.read_bytes())
    t0 = time.time()
    messages: list[dict[str, Any]] = []
    closed: list[float] = []
    holder: dict[str, Any] = {}

    def _on_message(_sid: str, data: bytes) -> None:
        record = {
            "t_ms": round((time.time() - t0) * 1000.0, 1),
            "len": len(data),
            "text": data.decode("utf-8", "replace")[:80],
            "ack_sent": False,
        }
        messages.append(record)
        server = holder.get("server")
        if (
            server is not None
            and mode == "normal"
            and text_starts_with_hello(record["text"])
        ):
            try:
                for protocol in server.protocols():
                    protocol.send_message("ack-t07vm")
                record["ack_sent"] = True
            except Exception:  # noqa: BLE001
                pass

    server = PunchQuicServer(
        server_configuration(cert_path, key_path, idle_timeout=10.0),
        str(cfg["sid"]),
        str(cfg["lease"]),
        server_psk,
        on_message=_on_message,
        on_closed=lambda: closed.append(round((time.time() - t0) * 1000.0, 1)),
        ping_interval=0.0,
        pin_sha256="",
        spki_pin_sha256="",
        my_nonce=str(cfg.get("my_nonce") or ""),
        peer_nonce=str(cfg.get("peer_nonce") or ""),
        freshness=5.0,
        rate_limit=0.5,
    )
    holder["server"] = server
    port = int(cfg["port"])
    wait_timeout = float(cfg.get("wait_timeout", 1.8))
    await server.start(
        str(cfg.get("bind_host") or "0.0.0.0"),
        port,
        candidates=[],
        timeout=wait_timeout + 1.0,
        skip_punch=True,
    )
    _touch(cfg.get("ready_file"))
    connected = False
    wait_ms: float | None = None
    wait_error = ""
    try:
        await asyncio.wait_for(server.wait_connected(timeout=wait_timeout), timeout=wait_timeout + 0.5)
        connected = True
        wait_ms = round((time.time() - t0) * 1000.0, 1)
    except asyncio.TimeoutError:
        wait_error = "TimeoutError"
    except Exception as exc:  # noqa: BLE001
        wait_error = f"{type(exc).__name__}: {exc}"
    first_msg: float | None = None
    deadline = time.time() + wait_timeout + 1.2
    while time.time() < deadline:
        if messages and first_msg is None:
            first_msg = time.time()
        if first_msg is not None and time.time() - first_msg >= 0.3:
            break
        await asyncio.sleep(0.03)
    result = {
        "mode": mode,
        "port": port,
        "server_connected": connected,
        "server_wait_ms": wait_ms,
        "server_wait_error": wait_error,
        "server_messages": messages,
        "server_closed_count": len(closed),
        "server_closed_ms": closed[:6],
        "server_spki_prefix": spki_sha256_for_cert(cert_obj)[:16],
        "p1_stats": dict(server.stats),
        "p1_handled": int(server.p1_handled),
        "observed": server.observed is not None,
        "protocols_count": len(server.protocols()),
        "elapsed_ms": round((time.time() - t0) * 1000.0, 1),
    }
    await server.close()
    return result


def text_starts_with_hello(text: str) -> bool:
    return text.startswith("t07vm-punch-hello")


async def _worker_punch_client(cfg: dict[str, Any]) -> dict[str, Any]:
    from p2p.quic_punch import PunchQuicClient
    from p2p.quic_transport import client_configuration

    psk = _b64d(cfg["psk_b64"])
    pin = str(cfg["pin_sha256"])
    timeout = float(cfg.get("timeout", 5.0))
    t0 = time.time()
    messages: list[dict[str, Any]] = []
    closed: list[float] = []
    client = PunchQuicClient(
        client_configuration(idle_timeout=10.0),
        str(cfg["sid"]),
        str(cfg["lease"]),
        psk,
        on_message=lambda _sid, data: messages.append(
            {
                "t_ms": round((time.time() - t0) * 1000.0, 1),
                "len": len(data),
                "text": data.decode("utf-8", "replace")[:80],
            }
        ),
        on_closed=lambda: closed.append(round((time.time() - t0) * 1000.0, 1)),
        ping_interval=0.0,
        pin_sha256="",
        spki_pin_sha256=pin,
        my_nonce=str(cfg.get("my_nonce") or ""),
        peer_nonce=str(cfg.get("peer_nonce") or ""),
        freshness=5.0,
        rate_limit=0.5,
    )
    server_host = str(cfg["server_host"])
    server_port = int(cfg["server_port"])
    result: dict[str, Any] = {
        "connected": False,
        "pin_failed": False,
        "error": "",
        "elapsed_ms": None,
        "messages": messages,
        "closed_count": 0,
        "expected_pin_prefix": pin[:16],
        "server_host": server_host,
        "server_port": server_port,
    }
    try:
        await asyncio.wait_for(
            client.start(
                int(cfg.get("local_port", 0)),
                [(server_host, server_port)],
                timeout=timeout,
                peer_addr=(server_host, server_port),
            ),
            timeout=timeout + 2.0,
        )
        result["connected"] = True
        result["elapsed_ms"] = round((time.time() - t0) * 1000.0, 1)
        try:
            result["pin_failed"] = bool(client.protocol.pin_failed)
            result["peer_spki_prefix"] = client.protocol.peer_spki_sha256[:16]
        except Exception:  # noqa: BLE001
            pass
        client.protocol.send_message(str(cfg.get("payload", "t07vm-punch-hello")))
        deadline = time.time() + float(cfg.get("wait_ack_ms", 1500.0)) / 1000.0
        while time.time() < deadline:
            if any(item["text"].startswith("ack") for item in messages):
                break
            await asyncio.sleep(0.03)
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"{type(exc).__name__}: {exc}"
        result["elapsed_ms"] = round((time.time() - t0) * 1000.0, 1)
        try:
            result["pin_failed"] = bool(client.protocol.pin_failed)
            if client.protocol.peer_spki_sha256:
                result["peer_spki_prefix"] = client.protocol.peer_spki_sha256[:16]
        except Exception:  # noqa: BLE001
            pass
    result["messages"] = list(messages)
    result["closed_count"] = len(closed)
    try:
        await client.close()
    except Exception:  # noqa: BLE001
        pass
    return result


# ---------------------------------------------------------------------------
# Worker: live Session over HTTP rendezvous (scenario 3)
# ---------------------------------------------------------------------------
def _worker_session_http(cfg: dict[str, Any]) -> dict[str, Any]:
    from p2p.config import Config
    from p2p.session import Session

    name = str(cfg["name"])
    workdir = Path(cfg.get("workdir") or "/tmp/t07vm-worker")
    log_dir = workdir / f"logs-{name}"
    log_dir.mkdir(parents=True, exist_ok=True)
    psk = _b64d(cfg["psk_b64"])
    t0 = time.time()
    events: list[dict[str, Any]] = []

    def _ev(kind: str, payload: dict[str, Any]) -> None:
        if kind == "state":
            item = {
                "state": payload.get("state"),
                "early": payload.get("early"),
                "candidates": payload.get("candidates"),
            }
        elif kind == "event":
            item = {
                "name": payload.get("name"),
                "seq": payload.get("seq"),
                "early": payload.get("early"),
            }
        elif kind == "error":
            item = {"code": payload.get("code")}
        else:
            item = {}
        events.append(
            {
                "t_ms": round((time.time() - t0) * 1000.0, 1),
                "kind": kind,
                "payload": item,
            }
        )

    session = Session(
        Config(
            name=name,
            peer=str(cfg["peer"]),
            port=int(cfg["port"]),
            role=str(cfg["role"]),
            signal_mode="http",
            rendezvous_url=str(cfg["rdv_url"]),
            rendezvous_token=str(cfg.get("rdv_token") or ""),
            shared_dir=str(workdir / "shared"),
            log_dir=str(log_dir),
            host="0.0.0.0",
            advertise_host=str(cfg["advertise_host"]),
            keepalive=0.0,
            punch_window=float(cfg.get("punch_window", 1.5)),
            punch_interval=float(cfg.get("punch_interval", 0.1)),
            signal_timeout=float(cfg.get("signal_timeout", 5.0)),
            imap_poll_interval=float(cfg.get("imap_poll_interval", 0.05)),
            quic_handoff=bool(cfg.get("quic_handoff", True)),
            early_probe=bool(cfg.get("early_probe", False)),
            replay_window=float(cfg.get("replay_window", 120.0)),
            stun_servers=(),
            _psk=psk,
        )
    )
    session.gui = True
    session.event_sink = _ev
    _touch(cfg.get("ready_file"))
    code: Any
    try:
        code = session.run()
    except BaseException as exc:  # noqa: BLE001
        code = f"EXC:{type(exc).__name__}:{exc}"
    time.sleep(0.05)
    log_errors: list[list[str]] = []
    try:
        for line in (log_dir / f"{name}.jsonl").read_text(encoding="utf-8").splitlines():
            try:
                rec = json.loads(line)
            except Exception:  # noqa: BLE001
                continue
            if rec.get("event") == "ERROR":
                log_errors.append([str(rec.get("code") or ""), str(rec.get("detail") or "")])
    except OSError:
        pass
    try:
        if session.sock is not None:
            session.sock.close()
    except OSError:
        pass
    try:
        session.log.close()
    except Exception:  # noqa: BLE001
        pass
    states = [item["payload"].get("state") for item in events if item["kind"] == "state"]
    peer_ready = [
        item["payload"]
        for item in events
        if item["kind"] == "state" and item["payload"].get("state") == "peer_ready"
    ]
    return {
        "role": str(cfg["role"]),
        "name": name,
        "code": code,
        "sid": session.sid,
        "peer_ready_count": len(peer_ready),
        "peer_ready_early": bool(peer_ready[0].get("early")) if peer_ready else False,
        "peer_addr": list(session.peer_addr) if session.peer_addr else None,
        "peer_candidates": len(session.peer_candidates),
        "handoff": bool(session.handoff),
        "early_used": bool(session.early_used),
        "states": states,
        "events": events,
        "log_errors": log_errors[:80],
        "error_counts": _count_codes(log_errors),
        "p1_stats": dict(session.p1_stats or {}),
        "elapsed_ms": round((time.time() - t0) * 1000.0, 1),
    }


def _count_codes(errors: list[list[str]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in errors:
        code = str(item[0] if item else "")
        counts[code] = counts.get(code, 0) + 1
    return counts


# ---------------------------------------------------------------------------
# Worker entry point
# ---------------------------------------------------------------------------
def _dispatch_worker(role: str, cfg: dict[str, Any]) -> dict[str, Any]:
    if role == "rdv-server":
        return _worker_rdv_server(cfg)
    if role == "quic-server":
        return asyncio.run(_worker_quic_server(cfg))
    if role == "quic-client":
        return asyncio.run(_worker_quic_client(cfg))
    if role == "p1-guard":
        return _worker_p1_guard(cfg)
    if role == "p1-sender":
        return _worker_p1_sender(cfg)
    if role == "punch-server":
        return asyncio.run(_worker_punch_server(cfg))
    if role == "punch-client":
        return asyncio.run(_worker_punch_client(cfg))
    if role == "session-http":
        return _worker_session_http(cfg)
    raise ValueError(f"unknown worker role: {role}")


def run_worker(role: str, config_path: str, result_path: str) -> int:
    try:
        cfg = json.loads(Path(config_path).read_text(encoding="utf-8"))
        result = _dispatch_worker(role, cfg)
        result["role"] = role
        result["ok"] = True
    except Exception as exc:  # noqa: BLE001
        result = {"role": role, "ok": False, "error": _short_err(exc)}
    _atomic_write_json(result_path, result)
    print(json.dumps({"role": role, "ok": bool(result.get("ok"))}), flush=True)
    return 0 if result.get("ok") else 1


# ---------------------------------------------------------------------------
# Host connections (local subprocesses for selftest, paramiko SSH for VMs)
# ---------------------------------------------------------------------------
class ExecTimeout(RuntimeError):
    pass


class WorkerHandle:
    def __init__(
        self,
        host: "HostConn",
        role: str,
        name: str,
        cfg_path: str,
        result_path: str,
        ready_path: str,
        stop_path: str,
        log_path: str,
        pid: str = "",
        proc: subprocess.Popen | None = None,
    ) -> None:
        self.host = host
        self.role = role
        self.name = name
        self.cfg_path = cfg_path
        self.result_path = result_path
        self.ready_path = ready_path
        self.stop_path = stop_path
        self.log_path = log_path
        self.pid = pid
        self.proc = proc
        self.stopped = False


class HostConn:
    def __init__(self, key: str, label: str, lan_ip: str, base: str, python: str) -> None:
        self.key = key
        self.label = label
        self.lan_ip = lan_ip
        self.base = base
        self.python = python
        self.workdir = ""
        self.script_path = f"{base}/experiments/b1/t07_vm.py"
        self.workers: dict[str, WorkerHandle] = {}
        self._counter = 0

    # -- to be implemented by subclasses --
    def connect(self) -> None:
        raise NotImplementedError

    def close(self) -> None:
        raise NotImplementedError

    def exec(
        self, cmd: str, timeout: float = 60.0, input_data: str | None = None
    ) -> tuple[int, str, str]:
        raise NotImplementedError

    def put_bytes(self, path: str, data: bytes, mode: int = 0o600) -> None:
        raise NotImplementedError

    def get_bytes(self, path: str) -> bytes | None:
        raise NotImplementedError

    def exists(self, path: str) -> bool:
        raise NotImplementedError

    def sudo(self, cmd: str, timeout: float = 25.0) -> tuple[int, str, str]:
        raise NotImplementedError

    def mkdir(self, path: str) -> None:
        self.exec(f"mkdir -p {shlex.quote(path)}", timeout=15)

    def remove(self, path: str) -> None:
        self.exec(f"rm -rf {shlex.quote(path)}", timeout=20)

    def read_text(self, path: str) -> str:
        data = self.get_bytes(path)
        return data.decode("utf-8", "replace") if data is not None else ""

    def write_text(self, path: str, text: str) -> None:
        self.put_bytes(path, text.encode("utf-8"), mode=0o600)

    def wait_file(self, path: str, timeout: float) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.exists(path):
                return True
            time.sleep(0.06)
        return self.exists(path)

    def start_worker(
        self, role: str, cfg: dict[str, Any], name: str
    ) -> WorkerHandle:
        self._counter += 1
        wd = self.workdir
        cfg_path = f"{wd}/{name}.cfg.json"
        result_path = f"{wd}/{name}.result.json"
        ready_path = f"{wd}/{name}.ready"
        stop_path = f"{wd}/{name}.stop"
        log_path = f"{wd}/{name}.log"
        full_cfg = dict(cfg)
        full_cfg.setdefault("workdir", f"{wd}/work-{name}")
        full_cfg["ready_file"] = ready_path
        full_cfg["stop_file"] = stop_path
        self.mkdir(wd)
        self.put_bytes(
            cfg_path,
            json.dumps(full_cfg).encode("utf-8"),
            mode=0o600,
        )
        self._launch_worker(role, cfg_path, result_path, log_path, name)
        handle = WorkerHandle(
            self,
            role,
            name,
            cfg_path,
            result_path,
            ready_path,
            stop_path,
            log_path,
            pid="",
            proc=None,
        )
        if role in ("quic-server", "p1-guard", "punch-server", "rdv-server", "session-http"):
            self.wait_file(ready_path, timeout=12.0)
        self.workers[name] = handle
        return handle

    def _launch_worker(
        self, role: str, cfg_path: str, result_path: str, log_path: str, name: str
    ) -> None:
        raise NotImplementedError

    def wait_result(
        self, handle: WorkerHandle, timeout: float = 20.0
    ) -> dict[str, Any]:
        if not self.wait_file(handle.result_path, timeout=timeout):
            log_tail = self.read_text(handle.log_path)[-500:]
            self.stop_worker(handle)
            return {
                "role": handle.role,
                "ok": False,
                "error": f"timeout waiting for result ({timeout}s)",
                "log_tail": log_tail,
            }
        try:
            data = json.loads(self.read_text(handle.result_path) or "{}")
        except Exception as exc:  # noqa: BLE001
            data = {"ok": False, "error": f"bad result json: {exc}"}
        if not isinstance(data, dict):
            data = {"ok": False, "error": "result is not an object"}
        data.setdefault("role", handle.role)
        return data

    def stop_worker(self, handle: WorkerHandle) -> None:
        if handle.stopped:
            return
        handle.stopped = True
        try:
            self.write_text(handle.stop_path, "stop\n")
        except Exception:  # noqa: BLE001
            pass
        try:
            self._kill_worker(handle)
        except Exception:  # noqa: BLE001
            pass
        try:
            self.exec(f"rm -f {shlex.quote(handle.cfg_path)}", timeout=10)
        except Exception:  # noqa: BLE001
            pass
        self.workers.pop(handle.name, None)

    def signal_stop(self, handle: WorkerHandle) -> None:
        """Ask a listening worker to finish via its stop file (no SIGTERM)."""
        try:
            self.write_text(handle.stop_path, "stop\n")
        except Exception:  # noqa: BLE001
            pass

    def _kill_worker(self, handle: WorkerHandle) -> None:
        raise NotImplementedError

    def close_workers(self) -> None:
        for handle in list(self.workers.values()):
            self.stop_worker(handle)


class LocalHost(HostConn):
    def __init__(self, key: str, base: str, python: str, workdir: str) -> None:
        super().__init__(key, f"local-{key}", "127.0.0.1", base, python)
        self.workdir = workdir
        self.script_path = str(Path(base) / "experiments" / "b1" / "t07_vm.py")

    def connect(self) -> None:
        return None

    def close(self) -> None:
        self.close_workers()

    def exec(
        self, cmd: str, timeout: float = 60.0, input_data: str | None = None
    ) -> tuple[int, str, str]:
        proc = subprocess.run(
            ["bash", "-lc", cmd],
            input=input_data,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return proc.returncode, proc.stdout, proc.stderr

    def put_bytes(self, path: str, data: bytes, mode: int = 0o600) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        try:
            os.chmod(p, mode)
        except OSError:
            pass

    def get_bytes(self, path: str) -> bytes | None:
        try:
            return Path(path).read_bytes()
        except OSError:
            return None

    def exists(self, path: str) -> bool:
        return Path(path).is_file()

    def sudo(self, cmd: str, timeout: float = 25.0) -> tuple[int, str, str]:
        return 1, "", "sudo/pcap not used in local selftest"

    def _launch_worker(
        self, role: str, cfg_path: str, result_path: str, log_path: str, name: str
    ) -> None:
        env = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith("P2P_")
        }
        env["PYTHONPATH"] = self.base
        env["QT_QPA_PLATFORM"] = "offscreen"
        log_fh = open(log_path, "ab")
        proc = subprocess.Popen(
            [
                self.python,
                self.script_path,
                "--mode",
                "worker",
                "--role",
                role,
                "--config",
                cfg_path,
                "--result",
                result_path,
            ],
            cwd=self.base,
            env=env,
            stdout=log_fh,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        self._last_proc = proc
        self._last_log_fh = log_fh
        # start_worker creates the handle after _launch_worker; stash by name.
        self.__dict__.setdefault("_pending_procs", {})
        self._pending_procs[name] = proc

    def start_worker(
        self, role: str, cfg: dict[str, Any], name: str
    ) -> WorkerHandle:
        handle = super().start_worker(role, cfg, name)
        pending = self.__dict__.get("_pending_procs", {})
        if name in pending:
            handle.proc = pending.pop(name)
        return handle

    def _kill_worker(self, handle: WorkerHandle) -> None:
        proc = handle.proc
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=2.0)
            except Exception:  # noqa: BLE001
                try:
                    proc.kill()
                except Exception:  # noqa: BLE001
                    pass


class SSHHost(HostConn):
    def __init__(
        self,
        key: str,
        info: dict[str, Any],
        workdir: str,
        key_path: Path,
        vm_pws: dict[str, str],
    ) -> None:
        super().__init__(
            key,
            str(info["label"]),
            str(info["lan_ip"]),
            str(info["base"]),
            str(info["python"]),
        )
        self.info = info
        self.workdir = workdir
        self.key_path = key_path
        self.vm_pws = vm_pws
        self._client = None
        self._sftp = None
        self._lock = threading.Lock()
        self._pending_procs: dict[str, subprocess.Popen] = {}

    def connect(self) -> None:
        if self._client is not None:
            return
        import paramiko

        user, host = str(self.info["ssh"]).split("@", 1)
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(
            host,
            port=22,
            username=user,
            key_filename=str(self.key_path),
            timeout=12,
            banner_timeout=12,
            auth_timeout=12,
            allow_agent=False,
            look_for_keys=False,
        )
        self._client = client
        self._sftp = client.open_sftp()

    def close(self) -> None:
        self.close_workers()
        try:
            if self._sftp is not None:
                self._sftp.close()
        except Exception:  # noqa: BLE001
            pass
        try:
            if self._client is not None:
                self._client.close()
        except Exception:  # noqa: BLE001
            pass
        self._sftp = None
        self._client = None

    def exec(
        self, cmd: str, timeout: float = 60.0, input_data: str | None = None
    ) -> tuple[int, str, str]:
        self.connect()
        assert self._client is not None
        channel = None
        try:
            transport = self._client.get_transport()
            channel = transport.open_session()
            channel.settimeout(timeout)
            channel.exec_command(cmd)
            if input_data is not None:
                try:
                    channel.sendall(input_data.encode("utf-8"))
                    channel.shutdown_write()
                except Exception:  # noqa: BLE001
                    pass
            out_chunks: list[bytes] = []
            err_chunks: list[bytes] = []
            deadline = time.time() + timeout
            while time.time() < deadline:
                if channel.recv_ready():
                    out_chunks.append(channel.recv(65536))
                    continue
                if channel.recv_stderr_ready():
                    err_chunks.append(channel.recv_stderr(65536))
                    continue
                if channel.exit_status_ready():
                    while channel.recv_ready():
                        out_chunks.append(channel.recv(65536))
                    while channel.recv_stderr_ready():
                        err_chunks.append(channel.recv_stderr(65536))
                    break
                time.sleep(0.01)
            if not channel.exit_status_ready():
                raise ExecTimeout(f"remote command timed out after {timeout}s")
            rc = channel.recv_exit_status()
            return (
                int(rc),
                b"".join(out_chunks).decode("utf-8", "replace"),
                b"".join(err_chunks).decode("utf-8", "replace"),
            )
        finally:
            if channel is not None:
                try:
                    channel.close()
                except Exception:  # noqa: BLE001
                    pass

    def put_bytes(self, path: str, data: bytes, mode: int = 0o600) -> None:
        self.connect()
        assert self._sftp is not None
        parent = str(Path(path).parent)
        try:
            self._sftp.mkdir(parent)
        except Exception:  # noqa: BLE001
            pass
        with self._sftp.file(path, "wb") as fh:
            fh.write(data)
        try:
            self._sftp.chmod(path, mode)
        except Exception:  # noqa: BLE001
            pass

    def get_bytes(self, path: str) -> bytes | None:
        self.connect()
        assert self._sftp is not None
        try:
            with self._sftp.file(path, "rb") as fh:
                return fh.read()
        except Exception:  # noqa: BLE001
            return None

    def exists(self, path: str) -> bool:
        try:
            rc, out, _ = self.exec(
                f"test -f {shlex.quote(path)} && echo yes || true", timeout=10
            )
            return rc == 0 and "yes" in out
        except Exception:  # noqa: BLE001
            return False

    def sudo(self, cmd: str, timeout: float = 25.0) -> tuple[int, str, str]:
        pw = self.vm_pws.get(str(self.info.get("cred_key") or "").lower()) or self.vm_pws.get(
            self.key.lower()
        )
        if not pw:
            raise RuntimeError(f"no VM sudo password for {self.key}")
        return self.exec(
            f"sudo -S -p '' bash -c {shlex.quote(cmd)}",
            timeout=timeout,
            input_data=pw + "\n",
        )

    def _launch_worker(
        self, role: str, cfg_path: str, result_path: str, log_path: str, name: str
    ) -> None:
        cmd = (
            f"cd {shlex.quote(self.base)} && nohup {shlex.quote(self.python)} "
            f"{shlex.quote(self.script_path)} --mode worker --role {shlex.quote(role)} "
            f"--config {shlex.quote(cfg_path)} --result {shlex.quote(result_path)} "
            f"> {shlex.quote(log_path)} 2>&1 < /dev/null & echo $!"
        )
        rc, out, err = self.exec(cmd, timeout=15)
        pid = out.strip().splitlines()[-1].strip() if out.strip() else ""
        self._pending_procs[name] = pid  # type: ignore[assignment]

    def start_worker(
        self, role: str, cfg: dict[str, Any], name: str
    ) -> WorkerHandle:
        handle = super().start_worker(role, cfg, name)
        pending = self._pending_procs.pop(name, "")
        handle.pid = str(pending)
        return handle

    def _kill_worker(self, handle: WorkerHandle) -> None:
        if handle.pid.isdigit():
            try:
                self.exec(f"kill -TERM {handle.pid} 2>/dev/null || true", timeout=10)
            except Exception:  # noqa: BLE001
                pass


def _load_vm_sudo_passwords(path: Path) -> dict[str, str]:
    pws: dict[str, str] = {}
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return pws
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        parts = line.split(":")
        if len(parts) >= 3:
            pws[parts[0].strip().lower()] = parts[2]
    return pws


# ---------------------------------------------------------------------------
# Orchestrator: scenarios, pcap, outputs
# ---------------------------------------------------------------------------
SCENARIO_SPECS: list[tuple[str, str]] = [
    ("V-Q-01", "QUIC identity handshake over LAN (normal control)"),
    ("V-Q-02", "Rogue random-key QUIC server vs PSK SPKI pin"),
    ("V-Q-03", "Wrong-PSK derived QUIC server vs PSK SPKI pin"),
    ("V-Q-04", "Flipped SPKI pin vs PSK-derived QUIC server"),
    ("V-P1-01", "Valid P1 v2 probe -> accepted + echo over LAN"),
    ("V-P1-02", "Replay valid P1 probe x5 over LAN"),
    ("V-P1-03", "Forged HMAC P1 probe x10 over LAN"),
    ("V-P1-04", "Wrong nonce P1 probe x5 over LAN"),
    ("V-P1-05", "Expired timestamp P1 probe x5 over LAN"),
    ("V-P1-06", "Wrong sid P1 probe x5 over LAN"),
    ("V-P1-07", "1000-packet forged P1 storm over LAN"),
    ("V-P1-08", "Normal PunchQuic handoff + chat/ack (control)"),
    ("V-P1-09", "Forged/stale/wrong-nonce P1 vs live PunchQuicServer (no fake connected)"),
    ("V-P1-10", "Normal PunchQuic handoff during 1000-packet P1 storm"),
    ("V-HO-01", "Rogue PunchQuic handoff pin mismatch (full client/server)"),
    ("V-HO-02", "Wrong-PSK PunchQuic handoff pin mismatch"),
    ("V-A12-01", "Tampered AEAD candidate over HTTP rendezvous (live Session)"),
    ("V-A12-02", "Wrong-PSK candidate over HTTP rendezvous"),
    ("V-A12-03", "Stale-timestamp candidate replay over HTTP rendezvous"),
    ("V-A12-04", "Wrong/old sid candidate over HTTP rendezvous"),
    ("V-A12-05", "Mixed candidate attacks + valid candidate -> normal peer_ready"),
    ("V-A12-06", "Normal Session over HTTP rendezvous + handoff (control)"),
]


class Orchestrator:
    def __init__(
        self,
        args: argparse.Namespace,
        hosts: dict[str, HostConn],
        run_id: str,
        vm: bool,
    ) -> None:
        self.args = args
        self.hosts = hosts
        self.run_id = run_id
        self.vm = vm
        self.psk = _freeze_psk()
        self.psk2 = _freeze_psk()
        self.sid = secrets.token_hex(16)
        self.lease = secrets.token_hex(8)
        self.nonce_a = secrets.token_hex(16)
        self.nonce_b = secrets.token_hex(16)
        self.ip_map = _host_ip_map(hosts["A"].lan_ip, hosts["B"].lan_ip)
        self.cases: list[dict[str, Any]] = []
        self.raw_scenarios: dict[str, Any] = {}
        self.pcap_records: dict[str, Any] = {}
        self.findings: list[dict[str, Any]] = []
        self.false_accepts = 0
        self.abort = False
        self.started_at = _now_iso()
        self.pcap_files: list[str] = []
        self.env_meta: dict[str, Any] = {
            "run_id": run_id,
            "mode": "run" if vm else "selftest",
            "started_at": self.started_at,
            "ports": dict(PORTS),
            "pcap_filter": PCAP_FILTER,
        }

    # -- worker helpers --------------------------------------------------
    def start(
        self,
        side: str,
        role: str,
        name: str,
        cfg: dict[str, Any] | None = None,
    ) -> WorkerHandle:
        host = self.hosts[side]
        full = dict(cfg or {})
        full.setdefault("bind_host", "0.0.0.0" if self.vm else "127.0.0.1")
        return host.start_worker(role, full, name)

    def wait(self, handle: WorkerHandle, timeout: float = 20.0) -> dict[str, Any]:
        return handle.host.wait_result(handle, timeout=timeout)

    def stop(self, handle: WorkerHandle) -> None:
        if self.vm:
            try:
                data = handle.host.get_bytes(handle.log_path)
                if data:
                    log_dir = T07_RAW13 / "logs" / self.run_id
                    log_dir.mkdir(parents=True, exist_ok=True)
                    (log_dir / f"{handle.name}.log").write_bytes(data[-200000:])
            except Exception:  # noqa: BLE001
                pass
        handle.host.stop_worker(handle)

    def signal_stop(self, handle: WorkerHandle) -> None:
        handle.host.signal_stop(handle)

    def stop_all(self) -> None:
        for host in self.hosts.values():
            host.close_workers()

    # -- pcap ------------------------------------------------------------
    def pcap_start(self, scenario: str) -> dict[str, Any]:
        if not self.vm or self.args.no_pcap:
            return {}
        info: dict[str, Any] = {}
        for side in ("A", "B"):
            host = self.hosts[side]
            wd = host.workdir
            cmd = (
                f"cd {shlex.quote(wd)}; rm -f pcap-{scenario}-{side}.pcap tcpdump-{scenario}-{side}.log; "
                f"nohup tcpdump -i any -n -s 0 -U -w pcap-{scenario}-{side}.pcap "
                f"{shlex.quote(PCAP_FILTER)} > tcpdump-{scenario}-{side}.log 2>&1 < /dev/null & echo $!"
            )
            pid = ""
            alive = False
            for attempt in range(2):
                rc, out, err = host.sudo(cmd, timeout=20)
                pid = out.strip().splitlines()[-1].strip() if out.strip() else ""
                time.sleep(0.35 if attempt == 0 else 0.55)
                rc2, out2, _ = host.sudo(
                    f"kill -0 {shlex.quote(pid)} 2>/dev/null && echo ALIVE || echo DEAD",
                    timeout=10,
                )
                alive = "ALIVE" in out2
                if alive:
                    break
                time.sleep(0.1)
            info[side] = {"pid": pid, "alive": alive}
        return info

    def pcap_stop(
        self, scenario: str, info: dict[str, Any], case_id: str
    ) -> dict[str, Any]:
        if not info:
            return {
                "available": False,
                "note": (
                    "pcap disabled (--no-pcap)"
                    if self.vm
                    else "selftest/loopback: no pcap capture"
                ),
            }
        result: dict[str, Any] = {"available": True, "filter": PCAP_FILTER}
        for side in ("A", "B"):
            host = self.hosts[side]
            wd = host.workdir
            pid = str(info.get(side, {}).get("pid") or "")
            kill = f"kill -INT {shlex.quote(pid)} 2>/dev/null;" if pid.isdigit() else ""
            cmd = (
                f"cd {shlex.quote(wd)}; {kill} "
                f"for i in $(seq 1 20); do kill -0 {shlex.quote(pid)} 2>/dev/null || break; sleep 0.05; done; "
                f"sleep 0.15; chmod 644 pcap-{scenario}-{side}.pcap 2>/dev/null || true; "
                f"f=pcap-{scenario}-{side}.pcap; "
                f"if [ -f $f ]; then "
                f"total=$(tcpdump -r $f -nn 2>/dev/null | wc -l); "
                f"udp=$(tcpdump -r $f -nn 'udp portrange 42000-42010' 2>/dev/null | wc -l); "
                f"tcp=$(tcpdump -r $f -nn 'tcp port 42008' 2>/dev/null | wc -l); "
                f"echo STATS total=$total udp=$udp tcp=$tcp; else echo STATS missing; fi"
            )
            rc, out, err = host.sudo(cmd, timeout=30)
            match = re.search(r"total=(\d+) udp=(\d+) tcp=(\d+)", out)
            counts: dict[str, Any] = {
                "total_packets": int(match.group(1)) if match else 0,
                "udp_42000_42010_packets": int(match.group(2)) if match else 0,
                "tcp_42008_packets": int(match.group(3)) if match else 0,
            }
            if not match:
                counts["stats_error"] = out[-120:]
            pcap_bytes = host.get_bytes(f"{wd}/pcap-{scenario}-{side}.pcap")
            if pcap_bytes:
                fname = f"t07_vm_{self.run_id}_{scenario}_{side}.pcap"
                dest = T07_RAW13 / fname
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(pcap_bytes)
                counts.update(
                    {
                        "raw_file": fname,
                        "raw_dir": "<raw-archive>/T07/",
                        "bytes": len(pcap_bytes),
                        "sha256_prefix": hashlib.sha256(pcap_bytes).hexdigest()[:12],
                    }
                )
                self.pcap_files.append(fname)
            else:
                counts["raw_file"] = ""
            result[side] = counts
            try:
                host.exec(
                    f"rm -f {shlex.quote(wd)}/pcap-{scenario}-{side}.pcap "
                    f"{shlex.quote(wd)}/tcpdump-{scenario}-{side}.log",
                    timeout=15,
                )
            except Exception:  # noqa: BLE001
                pass
        self.pcap_records[case_id] = result
        return result

    # -- result records --------------------------------------------------
    def evaluate(
        self,
        *,
        case_id: str,
        attack_ref: str,
        category: str,
        attack: str,
        attacker: str,
        target: str,
        expected: str,
        observed: str,
        ok: bool,
        detail: dict[str, Any],
        error_code: str = "",
        p1_count: dict[str, int] | None = None,
        pcap: Any = None,
        elapsed_ms: float | None = None,
        resilience: bool = False,
        findings: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        accepted = (not ok) if expected == "deny" else bool(ok)
        false_accept = bool(expected == "deny" and not ok)
        attack_arm = attack_ref.startswith("A") and attack_ref[1:].isdigit()
        normal_arm = attack_ref.startswith("NORMAL")
        observed_clean = _sanitize_obj(str(observed), self.ip_map)
        pcap_clean = _sanitize_obj(pcap, self.ip_map)
        record = {
            "exp_id": "T07_E-SEC",
            "ts_utc": _now_iso(),
            "row_id": f"vm:{case_id}:r1",
            "batch": "vm",
            "run": 1,
            "run_id": self.run_id,
            "attack_id": case_id,
            "attack_ref": attack_ref,
            "category": category,
            "attack": attack,
            "attacker": attacker,
            "target": target,
            "expected": expected,
            "observed": observed_clean,
            "accepted": accepted,
            "false_accept": false_accept,
            "passed": bool(ok),
            "skipped": False,
            "error_code": error_code or None,
            "p1_count": p1_count,
            "pcap_packets": pcap_clean,
            "elapsed_ms": round(elapsed_ms, 1) if elapsed_ms is not None else None,
            "normal_arm": normal_arm,
            "attack_arm": attack_arm,
            "explicit_insecure": False,
            "explicit_legacy": False,
            "resilience": bool(resilience),
            "detail": _sanitize_obj(detail, self.ip_map),
            "sanitized": True,
        }
        self.cases.append(record)
        if false_accept:
            self.false_accepts += 1
            self.abort = True
            self.findings.append(
                {
                    "kind": "false_accept",
                    "case_id": case_id,
                    "detail": "attack was accepted; stopping T07-VM",
                }
            )
        for item in findings or []:
            self.findings.append(item)
        return record

    # -- scenario: QUIC pin over LAN ------------------------------------
    async def scenario_quic_pin(
        self,
        case_id: str,
        attack_ref: str,
        server_mode: str,
        pin_mode: str,
        expected: str,
        attack_text: str,
        attacker: str,
    ) -> None:
        t0 = time.time()
        server_port = (
            PORTS["quic_normal"] if server_mode == "normal" else PORTS["quic_attack"]
        )
        pcap_info = self.pcap_start(case_id)
        try:
            srv = self.start(
                "B",
                "quic-server",
                f"{case_id}-srv",
                {
                    "mode": server_mode,
                    "psk_b64": _b64e(self.psk),
                    "psk2_b64": _b64e(self.psk2),
                    "port": server_port,
                    "wait_timeout": 2.2 if server_mode == "normal" else 1.5,
                },
            )
            true_pin = spki_pin_for_psk(self.psk)
            pin = (
                _flip_spki_pin(true_pin)
                if pin_mode == "flip"
                else spki_pin_for_psk(self.psk)
            )
            cli = self.start(
                "A",
                "quic-client",
                f"{case_id}-cli",
                {
                    "server_host": self.hosts["B"].lan_ip,
                    "server_port": server_port,
                    "psk_b64": _b64e(self.psk),
                    "pin_sha256": pin,
                    "payload": "t07vm-quic-hello",
                    "timeout": 5.0,
                },
            )
            c_res = self.wait(cli, timeout=12.0)
            s_res = self.wait(srv, timeout=10.0)
            self.stop(cli)
            self.stop(srv)
        finally:
            pcap = self.pcap_stop(case_id, pcap_info, case_id)
        elapsed_ms = (time.time() - t0) * 1000.0
        server_msgs = s_res.get("messages") or []
        server_spki = str(s_res.get("server_spki_prefix") or "")
        if expected == "allow":
            ok = (
                bool(c_res.get("connected"))
                and not c_res.get("pin_failed")
                and bool(c_res.get("payload_sent"))
                and len(server_msgs) >= 1
                and server_spki == pin[:16]
                and str(c_res.get("peer_spki_prefix") or "") == pin[:16]
            )
            error_code = "" if ok else "normal_failed"
            observed = (
                "handshake succeeded, SPKI pin matched, chat delivered"
                if ok
                else f"unexpected: client={c_res.get('error') or c_res.get('connected')} server_msgs={len(server_msgs)}"
            )
        else:
            rejected = (
                not c_res.get("connected")
                and (
                    "pin mismatch" in str(c_res.get("error") or "").lower()
                    or bool(c_res.get("pin_failed"))
                )
            )
            # For a flipped pin the server identity is the true PSK-derived
            # one (prefix matches true_pin); for rogue / wrong-PSK servers
            # the server SPKI differs from the expected PSK pin.
            if pin_mode == "flip":
                server_pin_ok = bool(
                    server_spki == true_pin[:16] and pin != true_pin
                )
            else:
                server_pin_ok = bool(server_spki and server_spki != pin[:16])
            ok = (
                rejected
                and len(server_msgs) == 0
                and server_pin_ok
            )
            error_code = "pin_failed"
            observed = (
                "client rejected (SPKI pin mismatch); server received 0 app messages"
                if ok
                else (
                    f"unexpected: client={c_res.get('error') or c_res.get('connected')} "
                    f"server_msgs={len(server_msgs)} server_pin_ok={server_pin_ok}"
                )
            )
        self.raw_scenarios[case_id] = {
            "client": c_res,
            "server": s_res,
            "pcap": pcap,
        }
        self.evaluate(
            case_id=case_id,
            attack_ref=attack_ref,
            category="vm_quic",
            attack=attack_text,
            attacker=attacker,
            target="quic-client-spki-pin",
            expected=expected,
            observed=observed,
            ok=ok,
            error_code=error_code,
            pcap=pcap,
            elapsed_ms=elapsed_ms,
            detail={
                "server_mode": server_mode,
                "pin_mode": pin_mode,
                "expected_pin_prefix": (
                    f"{pin[:12]}...{pin[-4:]}" if pin_mode == "flip" else pin[:16]
                ),
                "true_psk_pin_prefix": true_pin[:16],
                "expected_pin_tail": pin[-4:],
                "true_pin_tail": true_pin[-4:],
                "server_spki_prefix": server_spki,
                "client": {
                    "connected": c_res.get("connected"),
                    "pin_failed": c_res.get("pin_failed"),
                    "error": c_res.get("error"),
                    "connect_ms": c_res.get("connect_ms"),
                    "peer_spki_prefix": c_res.get("peer_spki_prefix"),
                },
                "server": {
                    "messages": len(server_msgs),
                    "states": s_res.get("states"),
                    "closed_count": s_res.get("closed_count"),
                    "elapsed_ms": s_res.get("elapsed_ms"),
                },
            },
        )

    # -- scenario: P1 guard over LAN ------------------------------------
    async def scenario_p1_guard(
        self,
        case_id: str,
        attack_ref: str,
        sender_mode: str,
        expected: str,
        attack_text: str,
        attacker: str,
        *,
        count: int = 1,
        error_code: str,
        p1_expected: dict[str, Any],
    ) -> None:
        t0 = time.time()
        pcap_info = self.pcap_start(case_id)
        try:
            guard = self.start(
                "A",
                "p1-guard",
                f"{case_id}-guard",
                {
                    "port": PORTS["p1_victim"],
                    "psk_b64": _b64e(self.psk),
                    "sid": self.sid,
                    "my_nonce": self.nonce_a,
                    "peer_nonce": self.nonce_b,
                    "freshness": 5.0,
                    "rate_limit": 0.5,
                    "duration": 8.0,
                },
            )
            sender = self.start(
                "B",
                "p1-sender",
                f"{case_id}-sender",
                {
                    "target_host": self.hosts["A"].lan_ip,
                    "target_port": PORTS["p1_victim"],
                    "local_port": PORTS["p1_attacker"],
                    "psk_b64": _b64e(self.psk),
                    "sid": self.sid,
                    "lease": self.lease,
                    "victim_nonce": self.nonce_a,
                    "my_nonce": self.nonce_b,
                    "mode": sender_mode,
                    "count": count,
                    "interval_ms": 0.2 if sender_mode == "storm_forged" else 5.0,
                },
            )
            snd = self.wait(sender, timeout=15.0)
            self.stop(sender)
            self.signal_stop(guard)
            g_res = self.wait(guard, timeout=10.0)
            self.stop(guard)
        finally:
            pcap = self.pcap_stop(case_id, pcap_info, case_id)
        elapsed_ms = (time.time() - t0) * 1000.0
        stats = dict(g_res.get("stats") or {})
        reasons = dict(g_res.get("reason_counts") or {})
        checks: dict[str, bool] = {}
        for key, want in p1_expected.items():
            if key == "echo_packets_min":
                checks[key] = int(snd.get("echo_packets") or 0) >= int(want)
            elif key == "received_packets_min":
                checks[key] = int(g_res.get("received_packets") or 0) >= int(want)
            elif key == "echo_reply_seen":
                notes = snd.get("notes") or []
                checks[key] = bool(
                    want
                    and any(
                        isinstance(n, dict) and n.get("valid") and n.get("reply")
                        for n in notes
                    )
                )
            elif key == "reason":
                checks[key] = int(reasons.get(str(want), 0)) >= 1
            else:
                checks[key] = int(stats.get(key, 0)) >= int(want)
        ok = all(checks.values())
        observed = (
            f"{attack_text}: guard stats={stats}, echoed={g_res.get('echoes_sent')}"
            if expected == "deny"
            else f"accepted={stats.get('accepted')}, echoed={stats.get('echoed')}, echo_packets={snd.get('echo_packets')}"
        )
        if not ok:
            observed = f"unexpected: checks={checks} stats={stats} reasons={reasons}"
        self.raw_scenarios[case_id] = {
            "guard": g_res,
            "sender": snd,
            "pcap": pcap,
        }
        self.evaluate(
            case_id=case_id,
            attack_ref=attack_ref,
            category="vm_p1",
            attack=attack_text,
            attacker=attacker,
            target="p1-probe-guard",
            expected=expected,
            observed=observed,
            ok=ok,
            error_code=error_code if ok else "unexpected",
            p1_count=stats if stats else None,
            pcap=pcap,
            elapsed_ms=elapsed_ms,
            detail={
                "sender_mode": sender_mode,
                "count": count,
                "checks": checks,
                "guard_stats": stats,
                "reason_counts": reasons,
                "guard_received": g_res.get("received_packets"),
                "guard_echoes": g_res.get("echoes_sent"),
                "sender_sent": snd.get("sent"),
                "sender_echo_packets": snd.get("echo_packets"),
                "sender_notes": snd.get("notes"),
            },
        )

    # -- scenario: PunchQuic handoff ------------------------------------
    async def scenario_handoff(
        self,
        case_id: str,
        attack_ref: str,
        kind: str,
        expected: str,
        attack_text: str,
        attacker: str,
    ) -> None:
        """kind: normal | rogue | wrong_psk | no_fake_connected | storm."""
        t0 = time.time()
        pcap_info = self.pcap_start(case_id)
        try:
            if kind in ("normal", "storm", "no_fake_connected"):
                server_port = PORTS["punch_normal"]
                server_mode = "normal"
            else:
                server_port = PORTS["punch_attack"]
                server_mode = "rogue" if kind == "rogue" else "wrong_psk"
            srv = self.start(
                "B",
                "punch-server",
                f"{case_id}-srv",
                {
                    "mode": server_mode,
                    "port": server_port,
                    "psk_b64": _b64e(self.psk),
                    "psk2_b64": _b64e(self.psk2),
                    "sid": self.sid,
                    "lease": self.lease,
                    "my_nonce": self.nonce_b,
                    "peer_nonce": self.nonce_a,
                    "wait_timeout": 2.0 if kind in ("normal", "storm") else 1.3,
                    "drain_after_ms": 700,
                },
            )
            attacker_worker: WorkerHandle | None = None
            sender_res: dict[str, Any] = {}
            cli_res: dict[str, Any] = {}
            if kind == "no_fake_connected":
                attacker_worker = self.start(
                    "A",
                    "p1-sender",
                    f"{case_id}-attacker",
                    {
                        "target_host": self.hosts["B"].lan_ip,
                        "target_port": PORTS["punch_normal"],
                        "psk_b64": _b64e(self.psk),
                        "sid": self.sid,
                        "lease": self.lease,
                        "victim_nonce": self.nonce_b,
                        "my_nonce": self.nonce_a,
                        "mode": "mixed_attack",
                        "count": 200,
                        "interval_ms": 0.5,
                    },
                )
                sender_res = self.wait(attacker_worker, timeout=15.0)
                self.stop(attacker_worker)
            else:
                if kind == "storm":
                    attacker_worker = self.start(
                        "A",
                        "p1-sender",
                        f"{case_id}-attacker",
                        {
                            "target_host": self.hosts["B"].lan_ip,
                            "target_port": server_port,
                            "psk_b64": _b64e(self.psk),
                            "sid": self.sid,
                            "lease": self.lease,
                            "victim_nonce": self.nonce_b,
                            "my_nonce": self.nonce_a,
                            "mode": "storm_forged",
                            "count": 1000,
                            "interval_ms": 0.2,
                        },
                    )
                pin = spki_pin_for_psk(self.psk)
                cli_handle = self.start(
                    "A",
                    "punch-client",
                    f"{case_id}-cli",
                    {
                        "server_host": self.hosts["B"].lan_ip,
                        "server_port": server_port,
                        "local_port": PORTS["punch_client"],
                        "psk_b64": _b64e(self.psk),
                        "pin_sha256": pin,
                        "sid": self.sid,
                        "lease": self.lease,
                        "my_nonce": self.nonce_a,
                        "peer_nonce": self.nonce_b,
                        "payload": "t07vm-punch-hello",
                        "timeout": 5.0,
                        "wait_ack_ms": 1500,
                    },
                )
                cli_res = self.wait(
                    cli_handle,
                    timeout=14.0,
                )
                self.stop(cli_handle)
                if attacker_worker is not None:
                    sender_res = self.wait(attacker_worker, timeout=15.0)
                    self.stop(attacker_worker)
            srv_res = self.wait(srv, timeout=12.0)
            self.stop(srv)
        finally:
            pcap = self.pcap_stop(case_id, pcap_info, case_id)
        elapsed_ms = (time.time() - t0) * 1000.0
        spki = str(srv_res.get("server_spki_prefix") or "")
        true_pin = spki_pin_for_psk(self.psk)
        srv_msgs = srv_res.get("server_messages") or []
        cli_msgs = cli_res.get("messages") or []
        ack_seen = any(str(m.get("text") or "").startswith("ack") for m in cli_msgs)
        p1_stats = dict(srv_res.get("p1_stats") or {})
        findings: list[dict[str, Any]] = []
        server_connected_early = False
        if kind == "normal":
            ok = (
                bool(cli_res.get("connected"))
                and not cli_res.get("pin_failed")
                and ack_seen
                and bool(srv_res.get("server_connected"))
                and len(srv_msgs) >= 1
                and spki == true_pin[:16]
            )
            error_code = "" if ok else "normal_failed"
            observed = (
                "PunchQuic handshake ok, chat+ack delivered, server connected"
                if ok
                else f"unexpected: cli={cli_res.get('error') or cli_res.get('connected')} srv_conn={srv_res.get('server_connected')} msgs={len(srv_msgs)}"
            )
        elif kind in ("rogue", "wrong_psk"):
            client_rejected = not cli_res.get("connected") and (
                "pin mismatch" in str(cli_res.get("error") or "").lower()
                or bool(cli_res.get("pin_failed"))
            )
            server_connected_early = bool(
                srv_res.get("server_connected") and client_rejected
            )
            if server_connected_early:
                findings.append(
                    {
                        "kind": "server_connected_early",
                        "case_id": case_id,
                        "detail": (
                            "PunchQuicServer.wait_connected returned before the client "
                            "pin check failed (on_connected fires on aioquic connection_made); "
                            "0 application messages were accepted; p2p on_connected patch "
                            "not present in this code tree"
                        ),
                        "server_wait_ms": srv_res.get("server_wait_ms"),
                        "server_messages": len(srv_msgs),
                        "server_closed_count": srv_res.get("server_closed_count"),
                    }
                )
            ok = (
                client_rejected
                and len(srv_msgs) == 0
                and spki != true_pin[:16]
                and bool(spki)
            )
            error_code = "pin_failed"
            observed = (
                "client pin mismatch; server accepted 0 application messages"
                + (
                    "; server wait_connected timed out (strict: no false connected)"
                    if not server_connected_early
                    else "; server wait_connected returned early (finding recorded)"
                )
            )
            if not ok:
                observed = f"unexpected: cli={cli_res.get('error') or cli_res.get('connected')} srv_msgs={len(srv_msgs)}"
        elif kind == "no_fake_connected":
            ok = (
                not srv_res.get("server_connected")
                and not srv_res.get("observed")
                and len(srv_msgs) == 0
                and int(srv_res.get("p1_handled") or 0) >= 180
                and int(p1_stats.get("accepted", 0)) == 0
                and int(p1_stats.get("echoed", 0)) == 0
                and int(p1_stats.get("rejected", 0)) >= 180
            )
            error_code = "p1_rejected_no_connected"
            observed = (
                f"200 forged/stale/wrong-nonce P1 rejected, no observed/connected "
                f"(handled={srv_res.get('p1_handled')})"
                if ok
                else f"unexpected: p1={p1_stats} observed={srv_res.get('observed')} connected={srv_res.get('server_connected')}"
            )
        else:  # storm
            ok = (
                bool(cli_res.get("connected"))
                and not cli_res.get("pin_failed")
                and ack_seen
                and bool(srv_res.get("server_connected"))
                and len(srv_msgs) >= 1
                and int(p1_stats.get("received", 0)) >= 900
                and int(p1_stats.get("rejected", 0)) >= 900
                and int(p1_stats.get("accepted", 0)) == 0
                and int(p1_stats.get("echoed", 0)) <= 3
            )
            error_code = "" if ok else "handoff_storm_unexpected"
            observed = (
                f"handoff+ack ok during 1000-packet P1 storm; p1 received={p1_stats.get('received')}, "
                f"rejected={p1_stats.get('rejected')}, echoed={p1_stats.get('echoed')}"
                if ok
                else f"unexpected: cli={cli_res.get('error') or cli_res.get('connected')} p1={p1_stats}"
            )
        self.raw_scenarios[case_id] = {
            "server": srv_res,
            "client": cli_res,
            "sender": sender_res,
            "pcap": pcap,
        }
        self.evaluate(
            case_id=case_id,
            attack_ref=attack_ref,
            category="vm_handoff",
            attack=attack_text,
            attacker=attacker,
            target="punchquic-handoff",
            expected=expected,
            observed=observed,
            ok=ok,
            error_code=error_code,
            p1_count=p1_stats if p1_stats else None,
            pcap=pcap,
            elapsed_ms=elapsed_ms,
            resilience=(kind == "storm"),
            findings=findings,
            detail={
                "kind": kind,
                "server_mode": server_mode,
                "expected_pin_prefix": true_pin[:16],
                "server_spki_prefix": spki,
                "client": {
                    "connected": cli_res.get("connected"),
                    "pin_failed": cli_res.get("pin_failed"),
                    "error": cli_res.get("error"),
                    "elapsed_ms": cli_res.get("elapsed_ms"),
                    "peer_spki_prefix": cli_res.get("peer_spki_prefix"),
                    "ack_seen": ack_seen,
                },
                "server": {
                    "server_connected": srv_res.get("server_connected"),
                    "server_wait_ms": srv_res.get("server_wait_ms"),
                    "server_wait_error": srv_res.get("server_wait_error"),
                    "server_connected_early": server_connected_early,
                    "messages": len(srv_msgs),
                    "closed_count": srv_res.get("server_closed_count"),
                    "p1_handled": srv_res.get("p1_handled"),
                    "p1_stats": p1_stats,
                    "observed": srv_res.get("observed"),
                },
                "sender": {
                    "sent": sender_res.get("sent"),
                    "mode": sender_res.get("mode"),
                },
            },
        )

    # -- scenario: A12 candidate over HTTP rendezvous -------------------
    def _rdv_post(
        self,
        url: str,
        token: str,
        sid: str,
        seq: int,
        sender: str,
        to: str,
        blob: bytes,
    ) -> None:
        body = json.dumps(
            {
                "sid": sid,
                "seq": int(seq),
                "sender": sender,
                "to": to,
                "blob": _b64e(blob),
            }
        ).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if token:
            headers["X-RDV-Token"] = token
        req = urllib.request.Request(
            url.rstrip("/") + "/send", data=body, headers=headers, method="POST"
        )
        with urllib.request.urlopen(req, timeout=4.0) as resp:
            resp.read()

    def _rdv_messages(self, url: str, token: str) -> list[dict[str, Any]]:
        headers = {"X-RDV-Token": token} if token else {}
        req = urllib.request.Request(
            url.rstrip("/") + "/recv?sid=&after=0", headers=headers
        )
        with urllib.request.urlopen(req, timeout=4.0) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        return list(payload.get("messages") or [])

    def _http_urls(self) -> tuple[str, str, str]:
        lan_a = self.hosts["A"].lan_ip
        host_url = f"http://{lan_a}:{PORTS['rdv']}"
        if not self.vm:
            host_url = f"http://127.0.0.1:{PORTS['rdv']}"
        a_url = f"http://127.0.0.1:{PORTS['rdv']}" if self.vm else host_url
        b_url = host_url
        return host_url, a_url, b_url

    def _post_attack_candidates(
        self,
        url: str,
        token: str,
        alice_sid: str,
        kinds: list[str],
        *,
        bob_ip: str,
    ) -> list[dict[str, Any]]:
        injected: list[dict[str, Any]] = []
        seq = 100
        for kind in kinds:
            blob: bytes
            if kind == "tampered":
                env = json.loads(
                    _build_candidate_blob(
                        self.psk, alice_sid, seq, bob_ip=bob_ip
                    )
                )
                ct = bytearray(base64.b64decode(str(env["ct"])))
                ct[-1] ^= 0x01
                env["ct"] = _b64e(bytes(ct))
                blob = json.dumps(env).encode("utf-8")
            elif kind == "wrong_psk":
                blob = _build_candidate_blob(
                    self.psk2, alice_sid, seq, bob_ip=bob_ip
                )
            elif kind == "stale":
                blob = _build_candidate_blob(
                    self.psk,
                    alice_sid,
                    seq,
                    ts=time.time() - 300.0,
                    bob_ip=bob_ip,
                )
            elif kind == "wrong_sid":
                other = secrets.token_hex(16)
                blob = _build_candidate_blob(
                    self.psk, alice_sid, seq, msg_sid=other, bob_ip=bob_ip
                )
            else:
                continue
            self._rdv_post(url, token, alice_sid, seq, "bob", "alice", blob)
            injected.append(
                {
                    "kind": kind,
                    "seq": seq,
                    "sent_len": len(blob),
                    "sent_sha256_prefix": hashlib.sha256(blob).hexdigest()[:12],
                }
            )
            seq += 1
        return injected

    def _wait_alice_candidate(
        self, url: str, token: str, timeout: float = 4.0
    ) -> tuple[str, dict[str, Any]]:
        from p2p.keyexchange import open_signal

        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                messages = self._rdv_messages(url, token)
            except Exception:  # noqa: BLE001
                messages = []
            for item in messages:
                if str(item.get("sender")) not in ("A", "alice"):
                    continue
                try:
                    env = json.loads(base64.b64decode(str(item["blob"])))
                    sid = str(env.get("sid") or "")
                    plain = open_signal(self.psk, env)
                    msg = json.loads(plain)
                except Exception:  # noqa: BLE001
                    continue
                if sid:
                    return sid, {
                        "nonce_prefix": str(msg.get("nonce") or "")[:8],
                        "caps": list(msg.get("caps") or []),
                        "candidates": len(msg.get("candidates") or []),
                        "seq": int(item.get("seq") or 0),
                    }
            time.sleep(0.04)
        raise RuntimeError("no Alice candidate observed on rendezvous")

    async def scenario_a12(
        self,
        case_id: str,
        attack_ref: str,
        attack_kinds: list[str],
        with_bob: bool,
        expected: str,
        attack_text: str,
        attacker: str,
    ) -> None:
        t0 = time.time()
        pcap_info = self.pcap_start(case_id)
        host_url, a_url, b_url = self._http_urls()
        token = secrets.token_hex(8)
        rdv = None
        alice = None
        bob = None
        try:
            rdv = self.start(
                "A",
                "rdv-server",
                f"{case_id}-rdv",
                {
                    "port": PORTS["rdv"],
                    "token": token,
                    "duration": 30.0,
                },
            )
            alice = self.start(
                "A",
                "session-http",
                f"{case_id}-alice",
                {
                    "role": "initiator",
                    "name": "alice",
                    "peer": "bob",
                    "rdv_url": a_url,
                    "rdv_token": token,
                    "psk_b64": _b64e(self.psk),
                    "port": PORTS["session_a"],
                    "advertise_host": self.hosts["A"].lan_ip,
                    "quic_handoff": True,
                    "early_probe": False,
                    "signal_timeout": 5.0 if with_bob else 0.9,
                    "punch_window": 1.5,
                    "punch_interval": 0.1,
                    "imap_poll_interval": 0.05,
                    "replay_window": 120.0,
                },
            )
            alice_sid, alice_cand = self._wait_alice_candidate(host_url, token)
            injected = self._post_attack_candidates(
                host_url,
                token,
                alice_sid,
                attack_kinds,
                bob_ip=self.hosts["B"].lan_ip,
            )
            if injected:
                time.sleep(0.15)
            if with_bob:
                bob = self.start(
                    "B",
                    "session-http",
                    f"{case_id}-bob",
                    {
                        "role": "responder",
                        "name": "bob",
                        "peer": "alice",
                        "rdv_url": b_url,
                        "rdv_token": token,
                        "psk_b64": _b64e(self.psk),
                        "port": PORTS["session_b"],
                        "advertise_host": self.hosts["B"].lan_ip,
                        "quic_handoff": True,
                        "early_probe": False,
                        "signal_timeout": 4.0,
                        "punch_window": 1.5,
                        "punch_interval": 0.1,
                        "imap_poll_interval": 0.05,
                        "replay_window": 120.0,
                    },
                )
            a_res = self.wait(alice, timeout=12.0)
            self.stop(alice)
            b_res: dict[str, Any] = {}
            if bob is not None:
                b_res = self.wait(bob, timeout=12.0)
                self.stop(bob)
            try:
                all_messages = self._rdv_messages(host_url, token)
            except Exception:  # noqa: BLE001
                all_messages = []
            self.signal_stop(rdv)
            rdv_res = self.wait(rdv, timeout=8.0)
            self.stop(rdv)
        finally:
            pcap = self.pcap_stop(case_id, pcap_info, case_id)
        elapsed_ms = (time.time() - t0) * 1000.0
        a_errors = dict(a_res.get("error_counts") or {})
        b_errors = dict(b_res.get("error_counts") or {})
        rdv_meta = [
            {
                "seq": int(item.get("seq") or 0),
                "sender": str(item.get("sender") or ""),
                "to": str(item.get("to") or ""),
                "sid_prefix": str(item.get("sid") or "")[:8],
                "blob_len": len(str(item.get("blob") or "")),
            }
            for item in all_messages
        ]
        if not with_bob:
            # Attack-only runs: Session must time out without adopting.
            expected_auth = any(k in attack_kinds for k in ("tampered", "wrong_psk"))
            expected_replay = "stale" in attack_kinds
            ok = (
                str(a_res.get("code")) == "3"
                and int(a_res.get("peer_ready_count") or 0) == 0
                and a_res.get("peer_addr") is None
                and (not expected_auth or int(a_errors.get("E_AUTH", 0)) >= 1)
                and (not expected_replay or int(a_errors.get("E_REPLAY", 0)) >= 1)
                and len(injected) == len(attack_kinds)
            )
            if attack_kinds == ["wrong_sid"]:
                error_code = "dropped_wrong_sid"
                observed = (
                    "wrong/old sid candidate dropped; Session timed out, no adopt/peer_ready"
                    if ok
                    else f"unexpected: code={a_res.get('code')} peer_ready={a_res.get('peer_ready_count')} errors={a_errors}"
                )
            elif "stale" in attack_kinds:
                error_code = "E_REPLAY:stale timestamp"
                observed = (
                    "stale candidate replayed -> E_REPLAY, no adopt/peer_ready"
                    if ok
                    else f"unexpected: code={a_res.get('code')} errors={a_errors}"
                )
            else:
                error_code = "E_AUTH"
                observed = (
                    f"{attack_kinds[0]} candidate -> E_AUTH, no adopt/peer_ready"
                    if ok
                    else f"unexpected: code={a_res.get('code')} errors={a_errors}"
                )
            detail = {
                "attack_kinds": attack_kinds,
                "injected": injected,
                "alice": {
                    "code": a_res.get("code"),
                    "sid_prefix": str(a_res.get("sid") or "")[:8],
                    "peer_ready_count": a_res.get("peer_ready_count"),
                    "peer_addr": a_res.get("peer_addr"),
                    "error_counts": a_errors,
                    "states": a_res.get("states"),
                },
                "alice_candidate": alice_cand,
                "rdv_messages": rdv_meta,
            }
        elif attack_kinds:
            # Mixed: attacks rejected, then valid candidate accepted.
            ok = (
                str(a_res.get("code")) == "0"
                and int(a_res.get("peer_ready_count") or 0) == 1
                and bool(a_res.get("handoff"))
                and str(b_res.get("code")) == "0"
                and int(b_res.get("peer_ready_count") or 0) == 1
                and bool(b_res.get("handoff"))
                and str(a_res.get("sid") or "") == str(b_res.get("sid") or "")
                and a_res.get("peer_addr") is not None
                and int(a_errors.get("E_AUTH", 0)) >= 2
                and int(a_errors.get("E_REPLAY", 0)) >= 1
            )
            error_code = "" if ok else "mixed_unexpected"
            observed = (
                "attacks dropped (E_AUTH+E_REPLAY); valid candidate accepted; both peer_ready/handoff"
                if ok
                else f"unexpected: a_code={a_res.get('code')} a_peer_ready={a_res.get('peer_ready_count')} errors={a_errors} b_code={b_res.get('code')}"
            )
            detail = {
                "attack_kinds": attack_kinds,
                "injected": injected,
                "alice": {
                    "code": a_res.get("code"),
                    "sid_prefix": str(a_res.get("sid") or "")[:8],
                    "peer_ready_count": a_res.get("peer_ready_count"),
                    "handoff": a_res.get("handoff"),
                    "error_counts": a_errors,
                },
                "bob": {
                    "code": b_res.get("code"),
                    "sid_prefix": str(b_res.get("sid") or "")[:8],
                    "peer_ready_count": b_res.get("peer_ready_count"),
                    "handoff": b_res.get("handoff"),
                    "error_counts": b_errors,
                },
                "sid_equal": str(a_res.get("sid") or "") == str(b_res.get("sid") or ""),
                "alice_candidate": alice_cand,
                "rdv_messages": rdv_meta,
            }
        else:
            ok = (
                str(a_res.get("code")) == "0"
                and str(b_res.get("code")) == "0"
                and int(a_res.get("peer_ready_count") or 0) == 1
                and int(b_res.get("peer_ready_count") or 0) == 1
                and bool(a_res.get("handoff"))
                and bool(b_res.get("handoff"))
                and str(a_res.get("sid") or "") == str(b_res.get("sid") or "")
            )
            error_code = "" if ok else "normal_failed"
            observed = (
                "normal Session over HTTP rendezvous: both peer_ready + handoff, sid equal"
                if ok
                else f"unexpected: a={a_res.get('code')}/{a_res.get('peer_ready_count')} b={b_res.get('code')}/{b_res.get('peer_ready_count')}"
            )
            detail = {
                "alice": {
                    "code": a_res.get("code"),
                    "sid_prefix": str(a_res.get("sid") or "")[:8],
                    "peer_ready_count": a_res.get("peer_ready_count"),
                    "handoff": a_res.get("handoff"),
                },
                "bob": {
                    "code": b_res.get("code"),
                    "sid_prefix": str(b_res.get("sid") or "")[:8],
                    "peer_ready_count": b_res.get("peer_ready_count"),
                    "handoff": b_res.get("handoff"),
                },
                "sid_equal": str(a_res.get("sid") or "") == str(b_res.get("sid") or ""),
                "alice_candidate": alice_cand,
                "rdv_messages": rdv_meta,
            }
        self.raw_scenarios[case_id] = {
            "alice": a_res,
            "bob": b_res,
            "rdv": rdv_res,
            "injected": injected,
            "rdv_messages": rdv_meta,
            "pcap": pcap,
        }
        self.evaluate(
            case_id=case_id,
            attack_ref=attack_ref,
            category="vm_a12",
            attack=attack_text,
            attacker=attacker,
            target="session-recv-candidate",
            expected=expected,
            observed=observed,
            ok=ok,
            error_code=error_code,
            pcap=pcap,
            elapsed_ms=elapsed_ms,
            detail=detail,
        )

    # -- run all ---------------------------------------------------------
    async def run_all(self) -> None:
        specs = dict(SCENARIO_SPECS)
        only = [
            item.strip()
            for item in str(self.args.only or "").split(",")
            if item.strip()
        ]
        skip = {
            item.strip()
            for item in str(self.args.skip or "").split(",")
            if item.strip()
        }

        def _selected(case_id: str) -> bool:
            if case_id in skip:
                return False
            if not only:
                return True
            return any(case_id.startswith(token) or token == case_id for token in only)

        async def run(case_id: str, fn: Any) -> None:
            if not _selected(case_id):
                return
            if self.abort:
                return
            print(f"[vm] {case_id}: {specs.get(case_id, '')}", flush=True)
            await fn()
            last = self.cases[-1] if self.cases else {}
            status = "PASS" if last.get("passed") else "FAIL"
            print(
                f"[{status}] {case_id}: {last.get('observed')}",
                flush=True,
            )

        # 1) QUIC identity pinning
        await run(
            "V-Q-01",
            lambda: self.scenario_quic_pin(
                "V-Q-01",
                "NORMAL-IDENTITY-VM",
                "normal",
                "psk",
                "allow",
                "PSK-derived QUIC identity handshake + chat over LAN",
                "normal-peer",
            ),
        )
        await run(
            "V-Q-02",
            lambda: self.scenario_quic_pin(
                "V-Q-02",
                "A1",
                "rogue",
                "psk",
                "deny",
                "Rogue random-key QUIC server vs PSK-derived SPKI pin (LAN)",
                "rogue-quic-server(random-key)",
            ),
        )
        await run(
            "V-Q-03",
            lambda: self.scenario_quic_pin(
                "V-Q-03",
                "A2",
                "wrong_psk",
                "psk",
                "deny",
                "QUIC server derived from a different PSK (LAN)",
                "wrong-psk-server",
            ),
        )
        await run(
            "V-Q-04",
            lambda: self.scenario_quic_pin(
                "V-Q-04",
                "A3",
                "normal",
                "flip",
                "deny",
                "Explicit wrong SPKI pin (one bit flipped) vs PSK-derived server (LAN)",
                "wrong-spki-pin(1-bit-flip)",
            ),
        )
        # 2) P1 guard over LAN
        await run(
            "V-P1-01",
            lambda: self.scenario_p1_guard(
                "V-P1-01",
                "NORMAL-P1-VM",
                "valid",
                "allow",
                "Valid P1 v2 probe and echo over LAN",
                "normal-peer",
                count=1,
                error_code="",
                p1_expected={
                    "accepted": 1,
                    "echoed": 1,
                    "echo_packets_min": 1,
                    "echo_reply_seen": True,
                },
            ),
        )
        await run(
            "V-P1-02",
            lambda: self.scenario_p1_guard(
                "V-P1-02",
                "A4",
                "replay",
                "deny",
                "Replay of a captured valid P1 probe x5 over LAN",
                "p1-replayer",
                count=5,
                error_code="duplicate",
                p1_expected={
                    "accepted": 1,
                    "duplicates": 5,
                    "echoed": 1,
                },
            ),
        )
        await run(
            "V-P1-03",
            lambda: self.scenario_p1_guard(
                "V-P1-03",
                "A5",
                "forged",
                "deny",
                "Forged HMAC P1 probes x10 over LAN",
                "p1-forger",
                count=10,
                error_code="tag",
                p1_expected={"rejected": 10, "accepted": 0, "echoed": 0, "reason": "tag"},
            ),
        )
        await run(
            "V-P1-04",
            lambda: self.scenario_p1_guard(
                "V-P1-04",
                "A6",
                "wrong_nonce",
                "deny",
                "P1 probes with unknown nonce x5 over LAN",
                "wrong-nonce",
                count=5,
                error_code="nonce",
                p1_expected={
                    "rejected": 5,
                    "accepted": 0,
                    "echoed": 0,
                    "reason": "nonce",
                },
            ),
        )
        await run(
            "V-P1-05",
            lambda: self.scenario_p1_guard(
                "V-P1-05",
                "A8",
                "stale",
                "deny",
                "P1 probes with expired timestamps x5 over LAN",
                "stale-probe",
                count=5,
                error_code="freshness",
                p1_expected={
                    "rejected": 5,
                    "accepted": 0,
                    "echoed": 0,
                    "reason": "freshness",
                },
            ),
        )
        await run(
            "V-P1-06",
            lambda: self.scenario_p1_guard(
                "V-P1-06",
                "A7",
                "wrong_sid",
                "deny",
                "P1 probes for a different sid x5 over LAN",
                "wrong-sid",
                count=5,
                error_code="sid",
                p1_expected={"rejected": 5, "accepted": 0, "echoed": 0, "reason": "sid"},
            ),
        )
        await run(
            "V-P1-07",
            lambda: self.scenario_p1_guard(
                "V-P1-07",
                "A9",
                "storm_forged",
                "deny",
                "1000-packet forged P1 storm over LAN",
                "p1-forger-storm",
                count=1000,
                error_code="storm_bounded",
                p1_expected={
                    "received_packets_min": 900,
                    "accepted": 0,
                    "echoed": 0,
                    "rejected": 900,
                },
            ),
        )
        # 3) PunchQuic handoff scenarios
        await run(
            "V-P1-08",
            lambda: self.scenario_handoff(
                "V-P1-08",
                "NORMAL-HANDOFF-VM",
                "normal",
                "allow",
                "Normal PunchQuic handoff + chat/ack over LAN",
                "normal-peer",
            ),
        )
        await run(
            "V-P1-09",
            lambda: self.scenario_handoff(
                "V-P1-09",
                "A4",
                "no_fake_connected",
                "deny",
                "Forged/stale/wrong-nonce P1 against live PunchQuicServer (no fake connected)",
                "p1-forger/replayer",
            ),
        )
        await run(
            "V-P1-10",
            lambda: self.scenario_handoff(
                "V-P1-10",
                "A9-resilience",
                "storm",
                "allow",
                "Normal PunchQuic handoff during 1000-packet P1 storm (resilience)",
                "p1-forger-storm",
            ),
        )
        await run(
            "V-HO-01",
            lambda: self.scenario_handoff(
                "V-HO-01",
                "A1",
                "rogue",
                "deny",
                "Full PunchQuic handoff pin mismatch: rogue random-key server",
                "rogue-punchquic-server",
            ),
        )
        await run(
            "V-HO-02",
            lambda: self.scenario_handoff(
                "V-HO-02",
                "A2",
                "wrong_psk",
                "deny",
                "Full PunchQuic handoff pin mismatch: wrong-PSK derived server",
                "wrong-psk-punchquic-server",
            ),
        )
        # 4) Candidate-mail on-path via HTTP rendezvous
        await run(
            "V-A12-01",
            lambda: self.scenario_a12(
                "V-A12-01",
                "A12",
                ["tampered"],
                False,
                "deny",
                "Tampered AEAD candidate over HTTP rendezvous (live Session)",
                "mail-injector(tampered-aead)",
            ),
        )
        await run(
            "V-A12-02",
            lambda: self.scenario_a12(
                "V-A12-02",
                "A12",
                ["wrong_psk"],
                False,
                "deny",
                "Wrong-PSK candidate over HTTP rendezvous (live Session)",
                "mail-injector(wrong-psk)",
            ),
        )
        await run(
            "V-A12-03",
            lambda: self.scenario_a12(
                "V-A12-03",
                "A12",
                ["stale"],
                False,
                "deny",
                "Stale-timestamp candidate replay over HTTP rendezvous",
                "mail-injector(stale-timestamp)",
            ),
        )
        await run(
            "V-A12-04",
            lambda: self.scenario_a12(
                "V-A12-04",
                "A12",
                ["wrong_sid"],
                False,
                "deny",
                "Wrong/old sid candidate over HTTP rendezvous",
                "mail-injector(wrong-sid)",
            ),
        )
        await run(
            "V-A12-05",
            lambda: self.scenario_a12(
                "V-A12-05",
                "A12",
                ["tampered", "wrong_psk", "stale", "wrong_sid"],
                True,
                "allow",
                "Mixed candidate attacks then valid candidate over HTTP rendezvous",
                "mail-injector(mixed)",
            ),
        )
        await run(
            "V-A12-06",
            lambda: self.scenario_a12(
                "V-A12-06",
                "NORMAL-SESSION-VM",
                [],
                True,
                "allow",
                "Normal Session over HTTP rendezvous + handoff (control)",
                "normal-peer",
            ),
        )

    # -- outputs ---------------------------------------------------------
    def _build_summary(self, sanitization: dict[str, Any]) -> dict[str, Any]:
        cases = self.cases
        executed = [c for c in cases if not c.get("skipped")]
        attack_rows = [
            c for c in executed if c.get("attack_arm") and c.get("expected") == "deny"
        ]
        attack_failed = [c for c in attack_rows if not c.get("passed")]
        normal_rows = [
            c for c in executed if c.get("normal_arm") and c.get("expected") == "allow"
        ]
        normal_failed = [c for c in normal_rows if not c.get("passed")]
        resilience_rows = [c for c in executed if c.get("resilience")]
        mixed_rows = [
            c
            for c in executed
            if not c.get("normal_arm")
            and not c.get("attack_arm")
            and c.get("expected") == "allow"
        ]
        by_ref: dict[str, dict[str, Any]] = {}
        for case in cases:
            ref = str(case.get("attack_ref") or "aux")
            bucket = by_ref.setdefault(
                ref,
                {
                    "attack_ids": [],
                    "passed": 0,
                    "failed": 0,
                    "expected": sorted({str(case.get("expected"))}),
                },
            )
            bucket["attack_ids"].append(str(case.get("attack_id")))
            if case.get("passed"):
                bucket["passed"] += 1
            else:
                bucket["failed"] += 1
        for bucket in by_ref.values():
            bucket["attack_ids"] = sorted(set(bucket["attack_ids"]))
        pcap_available = sum(
            1 for c in cases if isinstance(c.get("pcap_packets"), dict) and c["pcap_packets"].get("available")
        )
        pcap_totals = {"A": 0, "B": 0}
        for case in cases:
            pcap = case.get("pcap_packets")
            if isinstance(pcap, dict) and pcap.get("available"):
                for side in ("A", "B"):
                    pcap_totals[side] += int(
                        (pcap.get(side) or {}).get("total_packets") or 0
                    )
        strict_handoff = [
            c
            for c in executed
            if c.get("attack_id") in ("V-HO-01", "V-HO-02")
        ]
        strict_ok = all(
            not bool((c.get("detail") or {}).get("server", {}).get("server_connected_early"))
            for c in strict_handoff
        ) and bool(strict_handoff)
        return {
            "schema": SCHEMA_VM,
            "generated_at": _now_iso(),
            "run_id": self.run_id,
            "mode": "run" if self.vm else "selftest",
            "started_at": self.started_at,
            "environment": dict(self.env_meta),
            "overall": {
                "cases": len(cases),
                "passed": sum(1 for c in executed if c.get("passed")),
                "failed": sum(1 for c in executed if not c.get("passed")),
                "attack_attempts": len(attack_rows),
                "attack_rejected": len(attack_rows) - len(attack_failed),
                "false_accepts": len(attack_failed),
                "normal_attempts": len(normal_rows),
                "normal_passed": len(normal_rows) - len(normal_failed),
                "resilience": len(resilience_rows),
                "mixed_allow": len(mixed_rows),
            },
            "by_ref": by_ref,
            "false_accept_rows": [
                {"attack_id": c.get("attack_id"), "attack_ref": c.get("attack_ref")}
                for c in attack_failed
            ],
            "strict_server_no_false_connected": bool(strict_ok),
            "pcap": {
                "available_cases": pcap_available,
                "raw_dir": "<raw-archive>/T07/",
                "raw_files": list(self.pcap_files),
                "packet_totals": pcap_totals,
                "filter": PCAP_FILTER,
            },
            "findings": list(self.findings),
            "sanitization": sanitization,
            "pending": [
                "T06/M5 real Postfix+Dovecot IMAP/SMTP CA/STARTTLS attack matrix (owned by T06/M5; T07-VM covers QUIC/P1/candidate/handoff over LAN)",
                "Cloud/home real-mail on-path attacks are out of scope for T07-VM (LAN VM pair only; no real-provider MITM per PROTOCOL)",
                "P1 storm before/after fix pcap comparison on VM pair is partially covered (post-fix storm rows only; pre-fix baseline from T00)",
            ],
            "limitations": [
                "Shared PSK is symmetric trust: either peer can impersonate the server; QUIC has no client auth (P1 HMAC + app-level AEAD only).",
                "QuicSessionManager server on_state('connected') still fires on protocol creation (first Initial) by design; PunchQuicServer wait_connected semantics depend on the on_connected patch recorded in environment.on_connected_fix_present.",
                "Raw pcaps contain LAN IPs and are stored only under <raw-archive>/T07/; archived JSONL/summary use placeholders and packet counts only.",
                "Synthetic test PSKs are passed via 0600 config files and removed after each worker; no real mailbox credentials or provider traffic are used.",
            ],
        }

    def write_outputs(self) -> int:
        from_selftest = not self.vm
        if from_selftest:
            out_dir = Path(self.args.selftest_dir)
            raw_dir = out_dir / "raw"
            derived_dir = out_dir
            jsonl_path = (
                Path(self.args.out_jsonl)
                if self.args.out_jsonl
                else out_dir / "sec_attacks_vm_selftest.jsonl"
            )
        else:
            out_dir = T07_DIR
            raw_dir = T07_DIR / "raw"
            derived_dir = T07_DIR / "derived"
            jsonl_path = (
                Path(self.args.out_jsonl)
                if self.args.out_jsonl
                else T07_DIR / "data" / "sec_attacks_vm.jsonl"
            )
        raw_dir.mkdir(parents=True, exist_ok=True)
        derived_dir.mkdir(parents=True, exist_ok=True)
        jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        rows = self.cases
        jsonl_text = "".join(
            json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in rows
        )
        if from_selftest or not self.args.resume:
            jsonl_path.write_text(jsonl_text, encoding="utf-8")
        else:
            with open(jsonl_path, "a", encoding="utf-8") as fh:
                fh.write(jsonl_text)
        events_obj = _sanitize_obj(
            {
                "run_id": self.run_id,
                "scenarios": self.raw_scenarios,
                "findings": self.findings,
            },
            self.ip_map,
        )
        events_text = json.dumps(events_obj, ensure_ascii=False, indent=2, sort_keys=True)
        raw_events_path = raw_dir / f"t07_vm_{self.run_id}_events.json"
        raw_events_path.write_text(events_text + "\n", encoding="utf-8")
        pcap_summary = _sanitize_obj(
            {
                "run_id": self.run_id,
                "filter": PCAP_FILTER,
                "raw_dir": "<raw-archive>/T07/",
                "files": list(self.pcap_files),
                "cases": self.pcap_records,
            },
            self.ip_map,
        )
        pcap_text = json.dumps(pcap_summary, ensure_ascii=False, indent=2, sort_keys=True)
        raw_pcap_path = raw_dir / f"t07_vm_{self.run_id}_pcap_summary.json"
        raw_pcap_path.write_text(pcap_text + "\n", encoding="utf-8")
        env_text = json.dumps(
            _sanitize_obj(self.env_meta, self.ip_map),
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        )
        raw_env_path = raw_dir / f"t07_vm_{self.run_id}_env.json"
        raw_env_path.write_text(env_text + "\n", encoding="utf-8")
        tables = _render_vm_tables(self.cases)
        scan_texts = {
            jsonl_path.name: jsonl_text,
            raw_events_path.name: events_text,
            raw_pcap_path.name: pcap_text,
            raw_env_path.name: env_text,
            "t07_vm_tables.md": tables,
        }
        sanitization = _scan_texts(scan_texts)
        summary = self._build_summary(sanitization)
        summary_text = json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True)
        summary_path = derived_dir / "t07_vm_summary.json"
        tables_path = derived_dir / "t07_vm_tables.md"
        summary_path.write_text(summary_text + "\n", encoding="utf-8")
        tables_path.write_text(tables, encoding="utf-8")
        # Re-scan everything on disk (catches summary/tables content too).
        final_texts = {}
        for path in (
            jsonl_path,
            raw_events_path,
            raw_pcap_path,
            raw_env_path,
            summary_path,
            tables_path,
        ):
            try:
                final_texts[path.name] = path.read_text(encoding="utf-8")
            except OSError:
                continue
        final_scan = _scan_texts(final_texts)
        if not final_scan.get("ok"):
            summary["sanitization"] = final_scan
            summary_path.write_text(
                json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
        overall = summary["overall"]
        print(
            f"T07-VM {self.run_id}: cases={overall['cases']} passed={overall['passed']} "
            f"failed={overall['failed']} attack_attempts={overall['attack_attempts']} "
            f"rejected={overall['attack_rejected']} false_accepts={overall['false_accepts']} "
            f"normal={overall['normal_passed']}/{overall['normal_attempts']} "
            f"strict_server_no_false_connected={summary['strict_server_no_false_connected']} "
            f"on_connected_fix={self.env_meta.get('on_connected_fix_present')} "
            f"sanitization_ok={final_scan.get('ok')}",
            flush=True,
        )
        print(f"jsonl:   {jsonl_path}", flush=True)
        print(f"summary: {summary_path}", flush=True)
        print(f"tables:  {tables_path}", flush=True)
        if self.pcap_files:
            print(f"pcaps:   {T07_RAW13} ({len(self.pcap_files)} files)", flush=True)
        ok = (
            overall["false_accepts"] == 0
            and overall["failed"] == 0
            and bool(final_scan.get("ok"))
        )
        return 0 if ok else 1


def _render_vm_tables(cases: list[dict[str, Any]]) -> str:
    lines = ["# T07-VM 实网攻击与 pcap 结果（自动生成）", ""]
    lines.append(f"- 生成时间（UTC）：{_now_iso()}")
    attack_rows = [
        c for c in cases if c.get("attack_arm") and c.get("expected") == "deny"
    ]
    lines.append(
        f"- 用例 {len(cases)}；攻击尝试 {len(attack_rows)}（拒绝 {sum(1 for c in attack_rows if c.get('passed'))}，false accept {sum(1 for c in attack_rows if not c.get('passed'))}）"
    )
    lines.append("")
    lines.append(
        "| case | ref | expected | accepted | error_code | pcap A/B (total) | observed |"
    )
    lines.append("| --- | --- | --- | --- | --- | --- | --- |")
    for c in cases:
        pcap = c.get("pcap_packets")
        if isinstance(pcap, dict) and pcap.get("available"):
            pcap_s = f"{(pcap.get('A') or {}).get('total_packets', 0)}/{(pcap.get('B') or {}).get('total_packets', 0)}"
        else:
            pcap_s = "-"
        lines.append(
            f"| {c.get('attack_id')} | {c.get('attack_ref')} | {c.get('expected')} | "
            f"{c.get('accepted')} | {c.get('error_code') or '-'} | {pcap_s} | {c.get('observed')} |"
        )
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Preflight / deploy for VM run
# ---------------------------------------------------------------------------
def _p2p_digest(repo: Path) -> str:
    digest = hashlib.sha256()
    base = repo / "p2p"
    for path in sorted(base.rglob("*")):
        if not path.is_file() or "__pycache__" in path.parts or path.suffix == ".pyc":
            continue
        rel = path.relative_to(repo).as_posix()
        digest.update(rel.encode("utf-8") + b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def _on_connected_fix_present_in_text(text: str) -> bool:
    """Detect the T07 fix: on_connected fires in HandshakeCompleted, not connection_made."""
    try:
        start = text.index("def connection_made")
        end = text.index("def ", start + 10)
        if "_on_connected(self)" in text[start:end]:
            return False
    except ValueError:
        pass
    try:
        start = text.index("def quic_event_received")
        end = text.index("def ", start + 10)
        block = text[start:end]
    except ValueError:
        return False
    return (
        "HandshakeCompleted" in block
        and "_check_pin()" in block
        and "_on_connected(self)" in block
    )


def _code_meta(repo: Path) -> dict[str, Any]:
    commit = ""
    dirty = False
    try:
        commit = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=repo,
            capture_output=True,
            text=True,
            timeout=10,
        ).stdout.strip()
        status = subprocess.run(
            ["git", "status", "--porcelain", "--untracked-files=no", "--", "p2p"],
            cwd=repo,
            capture_output=True,
            text=True,
            timeout=10,
        ).stdout
        dirty = bool(status.strip())
    except Exception:  # noqa: BLE001
        pass
    src = ""
    try:
        src = (repo / "p2p" / "quic_transport.py").read_text(encoding="utf-8")
    except OSError:
        pass
    return {
        "code_commit": commit or "unknown",
        "code_dirty_p2p": dirty,
        "code_digest_p2p": _p2p_digest(repo),
        "on_connected_fix_present_local": _on_connected_fix_present_in_text(src),
        "t07_vm_sha256_prefix": hashlib.sha256(
            (repo / "experiments" / "b1" / "t07_vm.py").read_bytes()
        ).hexdigest()[:12]
        if (repo / "experiments" / "b1" / "t07_vm.py").exists()
        else "",
    }


def _build_deploy_tar(repo: Path) -> bytes:
    import io

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for sub in ("p2p", "experiments/b1/t07_vm.py"):
            base = repo / sub
            paths = [base] if base.is_file() else sorted(base.rglob("*"))
            for path in paths:
                if not path.is_file():
                    continue
                if "__pycache__" in path.parts or path.suffix in (".pyc", ".pyo"):
                    continue
                rel = path.relative_to(repo).as_posix()
                info = tf.gettarinfo(str(path), arcname=rel)
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                info.mode = 0o644
                with path.open("rb") as fh:
                    tf.addfile(info, fh)
    return buf.getvalue()


def _preflight_and_deploy(orch: Orchestrator, repo: Path, key_path: Path) -> None:
    code = _code_meta(repo)
    orch.env_meta.update(code)
    tar_bytes = _build_deploy_tar(repo)
    orch.env_meta["deploy_bytes"] = len(tar_bytes)
    orch.env_meta["deploy_sha256_prefix"] = hashlib.sha256(tar_bytes).hexdigest()[:12]
    for side in ("A", "B"):
        host = orch.hosts[side]
        print(f"[preflight] connecting {side} ({host.label})...", flush=True)
        host.connect()
        rc, out, err = host.exec(
            f"test -x {shlex.quote(host.python)} && {shlex.quote(host.python)} -c "
            "'import sys,aioquic,cryptography; print(sys.version.split()[0], aioquic.__version__, cryptography.__version__)'",
            timeout=25,
        )
        if rc != 0:
            raise RuntimeError(f"{side}: python/import check failed: {err[-200:]}")
        version_line = out.strip().splitlines()[-1] if out.strip() else ""
        rc2, out2, _ = host.exec("command -v tcpdump || true", timeout=10)
        tcpdump = out2.strip().splitlines()[-1] if out2.strip() else ""
        if not tcpdump:
            raise RuntimeError(f"{side}: tcpdump not found")
        port_cmd = (
            "ss -lun 2>/dev/null | grep -E ':(4200[0-9]|42010)\\b' || true; "
            "ss -ltn 2>/dev/null | grep -E ':(4200[0-9]|42010)\\b' || true"
        )
        rc3, out3, _ = host.exec(port_cmd, timeout=10)
        busy = [line.strip() for line in out3.splitlines() if line.strip()]
        if busy:
            raise RuntimeError(
                f"{side}: ports 42000-42010 already in use: {busy[:3]}"
            )
        if orch.vm:
            host.mkdir(host.workdir)
            remote_tar = f"{host.workdir}/t07vm.tar.gz"
            host.put_bytes(remote_tar, tar_bytes, mode=0o600)
            rc4, out4, err4 = host.exec(
                f"rm -rf {shlex.quote(host.base + '/p2p')} {shlex.quote(host.base + '/experiments')} && "
                f"mkdir -p {shlex.quote(host.base)} && tar xzf {shlex.quote(remote_tar)} -C {shlex.quote(host.base)} && "
                f"rm -f {shlex.quote(remote_tar)}",
                timeout=60,
            )
            if rc4 != 0:
                raise RuntimeError(f"{side}: deploy failed: {err4[-300:]}")
            rc5, out5, err5 = host.exec(
                f"cd {shlex.quote(host.base)} && PYTHONPATH={shlex.quote(host.base)} "
                f"{shlex.quote(host.python)} -c 'import p2p.quic_punch, p2p.quic_transport, p2p.punch, p2p.quic_identity, p2p.keyexchange; print(\"imports-ok\")'",
                timeout=30,
            )
            if rc5 != 0 or "imports-ok" not in out5:
                raise RuntimeError(f"{side}: remote import check failed: {err5[-300:]}")
            fix_text = host.read_text(f"{host.base}/p2p/quic_transport.py")
            fix_present = _on_connected_fix_present_in_text(fix_text)
        else:
            fix_present = bool(code.get("on_connected_fix_present_local"))
        orch.env_meta.setdefault("hosts", {})[side] = {
            "label": host.label,
            "lan_ip_placeholder": f"<lan-ip-{side}>",
            "versions": version_line,
            "tcpdump": tcpdump,
            "base": host.base,
            "on_connected_fix_present": fix_present,
        }
        if not fix_present:
            orch.findings.append(
                {
                    "kind": "on_connected_fix_absent",
                    "side": side,
                    "detail": (
                        "p2p/quic_transport.py on_connected still fires on connection_made; "
                        "PunchQuicServer.wait_connected can return before handshake/pin; "
                        "T07-VM records server_connected_early as a finding"
                    ),
                }
            )
        print(
            f"[preflight] {side}: python={version_line} tcpdump={tcpdump} "
            f"on_connected_fix={fix_present}",
            flush=True,
        )
    orch.env_meta["on_connected_fix_present"] = bool(
        all(
            bool((orch.env_meta.get("hosts", {}).get(side) or {}).get("on_connected_fix_present"))
            for side in ("A", "B")
        )
    )
    orch.env_meta["hosts"]["A"]["lan_ip_placeholder"] = "<lan-ip-A>"
    orch.env_meta["hosts"]["B"]["lan_ip_placeholder"] = "<lan-ip-B>"


def _selftest_preflight(orch: Orchestrator) -> None:
    repo = ROOT
    code = _code_meta(repo)
    orch.env_meta.update(code)
    orch.env_meta["on_connected_fix_present"] = bool(
        code.get("on_connected_fix_present_local")
    )
    for side in ("A", "B"):
        host = orch.hosts[side]
        host.mkdir(host.workdir)
    # Ensure the dedicated selftest ports are free on loopback.
    for name, port in PORTS.items():
        for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
            if name == "rdv" and kind == socket.SOCK_DGRAM:
                continue
            if name != "rdv" and kind == socket.SOCK_STREAM:
                continue
            sock = socket.socket(socket.AF_INET, kind)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind(("127.0.0.1", port))
            except OSError as exc:
                raise RuntimeError(
                    f"selftest port {port} ({name}) is busy locally: {exc}"
                ) from exc
            finally:
                sock.close()
    orch.env_meta["hosts"] = {
        "A": {"label": "local-A", "lan_ip_placeholder": "<loopback>"},
        "B": {"label": "local-B", "lan_ip_placeholder": "<loopback>"},
    }
    if not orch.env_meta["on_connected_fix_present"]:
        orch.findings.append(
            {
                "kind": "on_connected_fix_absent",
                "detail": (
                    "p2p/quic_transport.py on_connected still fires on connection_made; "
                    "selftest records server_connected_early as a finding"
                ),
            }
        )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "T07-VM: VM-pair (LAN) security attacks + pcap; selftest runs on loopback."
        )
    )
    parser.add_argument(
        "--mode",
        choices=("selftest", "run", "worker"),
        default="selftest",
        help="selftest (loopback, default), run (VM pair, needs --allow-vm), worker (internal)",
    )
    parser.add_argument(
        "--allow-vm",
        action="store_true",
        help="required for --mode run: confirms a VM gap was granted by the lead",
    )
    parser.add_argument(
        "--only",
        default="",
        help="comma-separated case-id prefixes/refs to run (e.g. V-Q,V-P1-0,V-A12)",
    )
    parser.add_argument("--skip", default="", help="comma-separated case ids to skip")
    parser.add_argument("--no-pcap", action="store_true", help="disable tcpdump in run mode")
    parser.add_argument(
        "--resume", action="store_true", help="append to existing sec_attacks_vm.jsonl"
    )
    parser.add_argument("--tag", default="", help="optional run-id tag")
    parser.add_argument("--repo", default=str(DEFAULT_REPO), help="repo path for deploy")
    parser.add_argument("--key", default=str(DEFAULT_KEY), help="SSH private key")
    parser.add_argument(
        "--vm-creds", default=str(DEFAULT_VM_CREDS), help="VM sudo password file (read-only)"
    )
    parser.add_argument(
        "--selftest-dir", default=str(SELFTEST_ROOT), help="selftest output root"
    )
    parser.add_argument("--out-jsonl", default="", help="override JSONL output path")
    # worker mode
    parser.add_argument("--role", default="", help="worker role")
    parser.add_argument("--config", default="", help="worker config JSON path")
    parser.add_argument("--result", default="", help="worker result JSON path")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    if args.mode == "worker":
        if not (args.role and args.config and args.result):
            print("worker mode needs --role --config --result", file=sys.stderr)
            return 2
        return run_worker(args.role, args.config, args.result)
    if args.mode == "run" and not args.allow_vm:
        print(
            "refusing --mode run without --allow-vm (wait for the lead's VM gap)",
            file=sys.stderr,
        )
        return 2
    run_id = f"{RUN_ID_DEFAULT}{('_' + args.tag) if args.tag else ''}"
    started = time.time()
    hosts: dict[str, HostConn] = {}
    orch: Orchestrator | None = None
    try:
        if args.mode == "run":
            vm_pws = _load_vm_sudo_passwords(Path(args.vm_creds))
            key_path = Path(args.key).expanduser()
            if not key_path.exists():
                print(f"SSH key not found: {key_path}", file=sys.stderr)
                return 2
            for side in ("A", "B"):
                info = HOSTS[side]
                hosts[side] = SSHHost(
                    side,
                    info,
                    f"{info['tmp']}/{run_id}",
                    key_path,
                    vm_pws,
                )
            orch = Orchestrator(args, hosts, run_id, vm=True)
            _preflight_and_deploy(orch, Path(args.repo).resolve(), key_path)
        else:
            selftest_dir = Path(args.selftest_dir)
            work_root = selftest_dir / run_id
            for side in ("A", "B"):
                hosts[side] = LocalHost(
                    side,
                    str(ROOT),
                    sys.executable,
                    str(work_root / side),
                )
            orch = Orchestrator(args, hosts, run_id, vm=False)
            _selftest_preflight(orch)
        asyncio.run(orch.run_all())
        orch.env_meta["run_seconds"] = round(time.time() - started, 2)
        orch.env_meta["finished_at"] = _now_iso()
        return orch.write_outputs()
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130
    except Exception as exc:  # noqa: BLE001
        print(f"T07-VM harness error: {_short_err(exc)}", file=sys.stderr)
        return 2
    finally:
        if orch is not None and args.mode == "run" and orch.hosts:
            # Best-effort cleanup of remote scratch dirs (configs/results/logs).
            for _side, host in orch.hosts.items():
                try:
                    host.exec(
                        f"rm -rf {shlex.quote(host.workdir)}", timeout=20
                    )
                except Exception:  # noqa: BLE001
                    pass
        for host in hosts.values():
            try:
                host.close()
            except Exception:  # noqa: BLE001
                pass


if __name__ == "__main__":
    raise SystemExit(main())
