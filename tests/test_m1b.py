"""M1b optimistic single-delivery tests (B pre-probe + grace + fallback).

Topology (file channel with per-direction visibility delay, same as
``test_session_early``): A = initiator (``early_probe=1``), B = responder
(``m1b_optimistic=1``).  On receiving A's candidate, B first probes A's
candidates with P1 v2 for ``m1b_grace`` seconds:

- hit  -> A's early listener answers with a reply; B skips its candidate mail
          (total = 1 mail), sets ``m1b_hit``/``m1b_fallback=False`` and hands
          off directly (e2e is independent of ``hop2``);
- miss -> B sets ``m1b_fallback``/``fallback_used``, sends its candidate
          (total = 2 mails) and follows the normal serial path (extra delay
          ~= grace over the two-mail baseline).

The QUIC tests drive the real ``PunchQuicServer/PunchQuicClient`` handoff on
the handed-off sockets with PSK-derived identity + SPKI pin, including the
race where A starts QUIC immediately after replying to B's pre-probe.
"""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import shutil
import socket
import tempfile
import threading
import time
import unittest
from contextlib import ExitStack, contextmanager
from pathlib import Path
from unittest.mock import patch

from p2p.config import Config
from p2p.net import bind_udp
from p2p.punch import is_quic_initial
from p2p.session import Session
from tests.test_session_early import DelayedChannel

try:  # optional QUIC identity / aioquic extras
    from p2p.quic_identity import (
        derive_identity,
        spki_pin_for_psk,
        write_identity_files,
    )
    from p2p.quic_punch import PunchQuicClient, PunchQuicServer
    from p2p.quic_transport import client_configuration, server_configuration

    HAVE_QUIC = True
except Exception:  # noqa: BLE001
    HAVE_QUIC = False

M1B_ENV_KEYS = (
    "P2P_M1B_OPTIMISTIC",
    "P2P_M1B_GRACE",
    "P2P_M1B_GRACE_MAX",
    "P2P_M1B_GRACE_ADAPTIVE",
    "P2P_M1B_PROBE_INTERVAL",
    "P2P_EARLY_QUIC_DELAY",
)


@contextmanager
def _no_m1b_env():
    """Keep ambient P2P_M1B_* env vars from leaking into explicit Config args."""
    saved = {key: os.environ.pop(key) for key in M1B_ENV_KEYS if key in os.environ}
    try:
        yield
    finally:
        os.environ.update(saved)


def _free_udp_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])
    finally:
        sock.close()


class _DropFirstReplySocket(socket.socket):
    """UDP socket that silently drops the first N outgoing P2P2 reply packets.

    Used to emulate a lost echo reply: A still takes its early path (it did
    reply), but B does not see the reply and must fall back to the second
    mail + serial punch.  A's handoff client later answers B's serial probes,
    so the fallback should still converge without deadlock.
    """

    def __init__(self, *args, drop_count: int = 1, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.drop_count = int(drop_count)
        self.dropped = 0

    def sendto(self, data, *args, **kwargs):  # type: ignore[override]
        if (
            self.drop_count > 0
            and isinstance(data, (bytes, bytearray))
            and len(data) >= 69
            and bytes(data[:4]) == b"P2P2"
            and (data[44] & 0x01)
        ):
            self.drop_count -= 1
            self.dropped += 1
            return len(data)
        return super().sendto(data, *args, **kwargs)


def _run_pair(
    *,
    hop_ab: float,
    hop_ba: float,
    early_probe: bool = True,
    m1b_optimistic: bool = False,
    m1b_grace: float = 0.5,
    early_quic_delay: float = 0.0,
    a_early_probe: bool | None = None,
    b_early_probe: bool | None = None,
    a_p1_v2: bool = True,
    b_p1_v2: bool = True,
    a_unreachable_candidate: bool = False,
    punch_window: float = 3.0,
    signal_timeout: float = 8.0,
    p1_freshness: float = 5.0,
    responder_listen: float = 0.0,
    b_start_delay: float = 0.0,
    a_start_delay: float = 0.05,
    drop_first_a_reply: bool = False,
    drop_a_replies: int = 0,
    auto_join: bool = True,
):
    """Run one A/B Session pair with delayed file channel; return summaries."""
    base = Path(tempfile.mkdtemp(prefix="b1-m1b-"))
    shared = base / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    psk = secrets.token_bytes(32)
    events: dict[str, list] = {"alice": [], "bob": []}
    result: dict[str, object] = {}
    ports = {"alice": _free_udp_port(), "bob": _free_udp_port()}
    probe_a = early_probe if a_early_probe is None else a_early_probe
    probe_b = early_probe if b_early_probe is None else b_early_probe
    sink: socket.socket | None = None
    drop_n = int(drop_a_replies) if drop_a_replies else (1 if drop_first_a_reply else 0)
    if a_unreachable_candidate:
        # A advertises an address nobody listens on (simulates B->A P1 being
        # filtered/dropped while A->B still works); keep a sink bound there so
        # stray probes do not hit an unrelated process.
        sink = bind_udp("127.0.0.1", 0)
        wrong_port = sink.getsockname()[1]

    def make_delayed(shared_dir, name, peer):
        return DelayedChannel(
            shared_dir, name, peer, delay=(hop_ab if name == "alice" else hop_ba)
        )

    def make_session(role, name, peer):
        is_a = name == "alice"
        return Session(
            Config(
                name=name,
                peer=peer,
                port=ports[name],
                role=role,
                signal_mode="file",
                shared_dir=str(shared),
                log_dir=str(base / f"logs-{name}"),
                advertise_host="127.0.0.1",
                keepalive=0.0,
                punch_window=punch_window,
                signal_timeout=signal_timeout,
                imap_poll_interval=0.02,
                quic_handoff=True,
                replay_window=120.0,
                stun_servers=(),
                _psk=psk,
                lease_ttl=45.0,
                early_probe=(probe_a if is_a else probe_b),
                p1_v2=(a_p1_v2 if is_a else b_p1_v2),
                p1_freshness=p1_freshness,
                responder_listen=responder_listen,
                m1b_optimistic=(False if is_a else m1b_optimistic),
                m1b_grace=m1b_grace,
                early_quic_delay=(early_quic_delay if is_a else 0.0),
            )
        )

    # Keep the FileChannel/env patches alive while the session threads run
    # (and, for concurrent-handoff tests, until _finish_pair closes the stack).
    stack = ExitStack()
    stack.enter_context(_no_m1b_env())
    stack.enter_context(patch("p2p.session.FileChannel", make_delayed))
    sA = make_session("initiator", "alice", "bob")
    sB = make_session("responder", "bob", "alice")
    if a_unreachable_candidate:
        original_collect = sA._collect_candidates

        def _collect_wrong() -> None:
            original_collect()
            for cand in sA.my_candidates:
                cand.port = int(wrong_port)

        sA._collect_candidates = _collect_wrong  # type: ignore[method-assign]
    sessions = {"alice": sA, "bob": sB}
    t0 = time.time()

    def run_session(session: Session) -> None:
        session.gui = True
        session.event_sink = lambda kind, payload, nm=session.cfg.name: events[
            nm
        ].append((time.time(), kind, dict(payload)))
        try:
            result[session.cfg.name] = session.run()
        except BaseException as exc:  # noqa: BLE001
            result[session.cfg.name] = f"EXC:{type(exc).__name__}:{exc}"

    threads: dict[str, threading.Thread] = {}
    done = {"alice": threading.Event(), "bob": threading.Event()}

    def launch(name: str, delay: float) -> None:
        def _go() -> None:
            try:
                if delay:
                    time.sleep(delay)
                run_session(sessions[name])
            finally:
                done[name].set()

        th = threading.Thread(target=_go, name=f"m1b-{name}", daemon=True)
        th.start()
        threads[name] = th

    def _wait_socks_bound(timeout: float = 2.0) -> None:
        end = time.time() + timeout
        while time.time() < end:
            if all(s.sock is not None for s in sessions.values()):
                return
            time.sleep(0.002)

    if drop_n > 0:
        real_bind_udp = bind_udp

        def _bind_drop(host: str, port: int):
            if int(port) == ports["alice"]:
                s = _DropFirstReplySocket(
                    socket.AF_INET, socket.SOCK_DGRAM, drop_count=drop_n
                )
                s.bind((host, port))
                s.setblocking(False)
                return s
            return real_bind_udp(host, port)

        with patch("p2p.session.bind_udp", _bind_drop):
            launch("bob", b_start_delay)
            launch("alice", a_start_delay)
            _wait_socks_bound()
    else:
        launch("bob", b_start_delay)
        launch("alice", a_start_delay)
    pair = {
            "base": base,
            "shared": shared,
            "ports": ports,
            "result": result,
            "events": events,
            "sessions": sessions,
            "t0": t0,
            "sink": sink,
            "threads": threads,
            "done": done,
            "join_timeout": signal_timeout + 6.0,
            "_stack": stack,
        }
    if auto_join:
        try:
            _finish_pair(pair)
        finally:
            _close_stack(pair)
    return pair


def _close_stack(pair: dict) -> None:
    stack = pair.pop("_stack", None)
    if stack is not None:
        try:
            stack.close()
        except Exception:  # noqa: BLE001
            pass


def _finish_pair(pair: dict) -> dict:
    """Join the session threads and snapshot events/logs/stats into ``pair``."""
    for th in pair.get("threads", {}).values():
        th.join(pair.get("join_timeout", 14.0))
    time.sleep(0.05)
    pair["elapsed"] = time.time() - pair["t0"]
    t0 = pair["t0"]
    events = pair["events"]
    sessions = pair["sessions"]
    base = pair["base"]
    summaries: dict[str, dict] = {}
    for name in ("alice", "bob"):
        states = [
            (t - t0, p.get("state"), p.get("early"), p.get("m1b"))
            for t, k, p in events[name]
            if k == "state"
        ]
        evnames = [(t - t0, p.get("name")) for t, k, p in events[name] if k == "event"]
        summaries[name] = {"states": states, "events": evnames}
    logs: dict[str, list] = {}
    for name in ("alice", "bob"):
        try:
            raw = (base / f"logs-{name}" / f"{name}.jsonl").read_text()
            logs[name] = [json.loads(line) for line in raw.splitlines() if line.strip()]
        except OSError:
            logs[name] = []
    for s in sessions.values():
        try:
            s.stop()
        except Exception:  # noqa: BLE001
            pass
    pair["summaries"] = summaries
    pair["logs"] = logs
    pair["elapsed"] = time.time() - t0
    pair["sock_class"] = {name: type(s.sock).__name__ for name, s in sessions.items()}
    pair["snap"] = {
        name: {
            "sock": s.sock,
            "peer_addr": s.peer_addr,
            "peer_candidates": [(c.ip, c.port) for c in (s.peer_candidates or [])],
            "sid": s.sid,
            "psk": s.psk,
            "role": s.cfg.role,
            "my_nonce": s.my_nonce,
            "peer_nonce": s.peer_nonce,
            "early_used": s.early_used,
            "m1b_hit": s.m1b_hit,
            "m1b_fallback": s.m1b_fallback,
            "fallback_used": s.fallback_used,
            "m1b_pre_probed": s.m1b_pre_probed,
            "m1b_pre_stats": dict(s.m1b_pre_stats),
            "m1b_pre_elapsed": s.m1b_pre_elapsed,
            "m1b_fallback_reason": s.m1b_fallback_reason,
            "m1b_grace_effective": s.m1b_grace_effective,
            "m1b_hit_via": s.m1b_hit_via,
            "m1b_quic_initial": s.m1b_quic_initial,
            "fallback_quic_initial": s.fallback_quic_initial,
            "stun_rtt_s": s.stun_rtt_s,
            "emails_sent": s.emails_sent,
            "p1_stats": dict(s.p1_stats),
            "handoff": s.handoff,
        }
        for name, s in sessions.items()
    }
    _close_stack(pair)
    return pair


def _close_pair(pair: dict) -> None:
    _close_stack(pair)
    for s in pair["sessions"].values():
        try:
            if s.sock is not None:
                s.sock.close()
        except Exception:  # noqa: BLE001
            pass
    sink = pair.get("sink")
    if sink is not None:
        try:
            sink.close()
        except OSError:
            pass
    shutil.rmtree(pair["base"], ignore_errors=True)


def _state_time(pair: dict, name: str, state: str) -> float | None:
    for t, kind, payload in pair["events"][name]:
        if kind == "state" and payload.get("state") == state:
            return t - pair["t0"]
    return None


def _event_time(pair: dict, name: str, event_name: str) -> float | None:
    for t, kind, payload in pair["events"][name]:
        if kind == "event" and payload.get("name") == event_name:
            return t - pair["t0"]
    return None


def _event_payloads(pair: dict, name: str, event_name: str) -> list[dict]:
    return [
        dict(payload)
        for _t, kind, payload in pair["events"][name]
        if kind == "event" and payload.get("name") == event_name
    ]


def _log_records(pair: dict, name: str, event_name: str) -> list[dict]:
    return [r for r in pair["logs"][name] if r.get("event") == event_name]


def _mail_files(pair: dict, sender: str) -> int:
    return len(list(pair["shared"].glob(f"{sender}-*.json")))


# ---------------------------------------------------------------------------
# Config / env switches
# ---------------------------------------------------------------------------
class M1bConfigTests(unittest.TestCase):
    def test_defaults_and_env_switches(self) -> None:
        with _no_m1b_env():
            cfg = Config(
                name="alice", peer="bob", port=40000, role="initiator",
                _psk=b"x" * 32,
            )
            self.assertFalse(cfg.m1b_optimistic)
            self.assertEqual(cfg.m1b_grace, 1.5)
            self.assertEqual(cfg.m1b_grace_max, 2.5)
            self.assertTrue(cfg.m1b_grace_adaptive)
            self.assertEqual(cfg.m1b_probe_interval, 0.2)
            self.assertEqual(cfg.early_quic_delay, 0.0)
            red = cfg.redacted()
            self.assertFalse(red["m1b_optimistic"])
            self.assertEqual(red["m1b_grace"], 1.5)
            self.assertEqual(red["m1b_grace_max"], 2.5)
            self.assertTrue(red["m1b_grace_adaptive"])
            self.assertEqual(red["m1b_probe_interval"], 0.2)
            self.assertEqual(red["early_quic_delay"], 0.0)

        with _no_m1b_env():
            env = {
                "P2P_M1B_OPTIMISTIC": "1",
                "P2P_M1B_GRACE": "0.35",
                "P2P_M1B_GRACE_MAX": "3.0",
                "P2P_M1B_GRACE_ADAPTIVE": "0",
                "P2P_M1B_PROBE_INTERVAL": "0.15",
                "P2P_EARLY_QUIC_DELAY": "0.05",
            }
            with patch.dict(os.environ, env):
                cfg = Config(
                    name="bob", peer="alice", port=40000, role="responder",
                    _psk=b"x" * 32,
            )
            self.assertTrue(cfg.m1b_optimistic)
            self.assertEqual(cfg.m1b_grace, 0.35)
            self.assertEqual(cfg.m1b_grace_max, 3.0)
            self.assertFalse(cfg.m1b_grace_adaptive)
            self.assertEqual(cfg.m1b_probe_interval, 0.15)
            self.assertEqual(cfg.early_quic_delay, 0.05)
            red = cfg.redacted()
            self.assertTrue(red["m1b_optimistic"])
            self.assertEqual(red["m1b_grace"], 0.35)
            self.assertEqual(red["m1b_grace_max"], 3.0)
            self.assertFalse(red["m1b_grace_adaptive"])
            self.assertEqual(red["m1b_probe_interval"], 0.15)
            self.assertEqual(red["early_quic_delay"], 0.05)

        with _no_m1b_env():
            with patch.dict(
                os.environ,
                {
                    "P2P_M1B_GRACE": "-1",
                    "P2P_M1B_GRACE_MAX": "-2",
                    "P2P_EARLY_QUIC_DELAY": "-2",
                },
            ):
                cfg = Config(
                    name="bob", peer="alice", port=40000, role="responder",
                    _psk=b"x" * 32,
                )
            self.assertEqual(cfg.m1b_grace, 0.0)
            self.assertEqual(cfg.m1b_grace_max, 0.0)
            self.assertEqual(cfg.early_quic_delay, 0.0)

        # Explicit max below base is clamped up to the base.
        with _no_m1b_env():
            cfg = Config(
                name="bob", peer="alice", port=40000, role="responder",
                _psk=b"x" * 32, m1b_grace=2.0, m1b_grace_max=1.0,
            )
            self.assertEqual(cfg.m1b_grace_max, 2.0)


class M1bGraceAndInitialDetectionTests(unittest.TestCase):
    def test_adaptive_grace_uses_stun_rtt_and_clamps(self) -> None:
        cfg = Config(
            name="bob", peer="alice", port=40000, role="responder",
            _psk=b"x" * 32, m1b_grace=1.5, m1b_grace_max=2.5,
            m1b_grace_adaptive=True,
        )
        s = Session(cfg)
        self.assertEqual(s._effective_m1b_grace(), 1.5)
        s.stun_rtt_s = 0.10  # 2*RTT+0.5 = 0.7 < base -> base
        self.assertEqual(s._effective_m1b_grace(), 1.5)
        s.stun_rtt_s = 0.60  # 2*RTT+0.5 = 1.7
        self.assertAlmostEqual(s._effective_m1b_grace(), 1.7, places=6)
        s.stun_rtt_s = 3.00  # 6.5 -> cap 2.5
        self.assertEqual(s._effective_m1b_grace(), 2.5)

        cfg2 = Config(
            name="bob", peer="alice", port=40000, role="responder",
            _psk=b"x" * 32, m1b_grace=0.8, m1b_grace_max=2.5,
            m1b_grace_adaptive=False,
        )
        s2 = Session(cfg2)
        s2.stun_rtt_s = 3.0
        self.assertEqual(s2._effective_m1b_grace(), 0.8)

    def test_early_listen_margin_covers_adaptive_cap(self) -> None:
        cfg = Config(
            name="alice", peer="bob", port=40000, role="initiator",
            _psk=b"x" * 32, m1b_grace=1.5, m1b_grace_max=2.5,
            m1b_grace_adaptive=True,
        )
        s = Session(cfg)
        self.assertEqual(s._early_listen_margin(), 2.5)
        cfg0 = Config(
            name="alice", peer="bob", port=40000, role="initiator",
            _psk=b"x" * 32, m1b_grace=0.0,
        )
        self.assertEqual(Session(cfg0)._early_listen_margin(), 0.0)

    def test_is_quic_initial_detection(self) -> None:
        v1 = bytes([0xC0, 0x00, 0x00, 0x00, 0x01]) + b"\x00" * 1195
        v2 = bytes([0xC3, 0x6B, 0x33, 0x43, 0xCF]) + b"\x00" * 1195
        self.assertTrue(is_quic_initial(v1))
        self.assertTrue(is_quic_initial(v2))
        # Short/non-Initial/long-header-other-type packets are rejected.
        self.assertFalse(is_quic_initial(v1[:100]))
        self.assertFalse(is_quic_initial(b"P2P2" + b"\x00" * 1200))
        self.assertFalse(is_quic_initial(bytes([0xC0, 0, 0, 0, 2]) + b"\x00" * 1200))
        self.assertFalse(is_quic_initial(bytes([0xD0, 0, 0, 0, 1]) + b"\x00" * 1200))


# ---------------------------------------------------------------------------
# Session-level M1b behaviour (no QUIC handoff yet)
# ---------------------------------------------------------------------------
class M1bSessionTests(unittest.TestCase):
    def test_optimistic_hit_single_mail_before_hop2(self) -> None:
        pair = _run_pair(
            hop_ab=0.05,
            hop_ba=1.5,
            early_probe=True,
            m1b_optimistic=True,
            m1b_grace=0.5,
            punch_window=3.0,
            signal_timeout=8.0,
        )
        try:
            self.assertEqual(pair["result"].get("alice"), 0, pair["events"])
            self.assertEqual(pair["result"].get("bob"), 0, pair["events"])
            snap = pair["snap"]
            a, b = snap["alice"], snap["bob"]
            self.assertTrue(a["early_used"], "A must use the early P1 path")
            self.assertTrue(b["m1b_hit"], "B must record an optimistic hit")
            self.assertFalse(b["m1b_fallback"])
            self.assertFalse(b["fallback_used"])
            self.assertTrue(b["m1b_pre_probed"])
            self.assertEqual(b["m1b_fallback_reason"], "")
            self.assertEqual(b["peer_addr"], ("127.0.0.1", pair["ports"]["alice"]))
            self.assertEqual(a["peer_addr"], ("127.0.0.1", pair["ports"]["bob"]))
            self.assertEqual(a["sid"], b["sid"])

            # Single delivery: only A's candidate mail exists; B sent none.
            self.assertEqual(_mail_files(pair, "alice"), 1)
            self.assertEqual(_mail_files(pair, "bob"), 0)
            self.assertEqual(a["emails_sent"], 1)
            self.assertEqual(b["emails_sent"], 0)
            self.assertEqual(len(_log_records(pair, "alice", "CANDIDATE_SENT")), 1)
            self.assertEqual(len(_log_records(pair, "bob", "CANDIDATE_SENT")), 0)

            # Events/logs on B: pre-probe, optimistic hit, no fallback.
            ev_b = [p.get("name") for _t, k, p in pair["events"]["bob"] if k == "event"]
            self.assertIn("m1b_pre_probe", ev_b)
            self.assertIn("m1b_hit", ev_b)
            self.assertNotIn("m1b_fallback", ev_b)
            self.assertNotIn("fallback_decided", ev_b)
            self.assertEqual(len(_log_records(pair, "bob", "M1B_PRE_PROBE")), 1)
            self.assertEqual(len(_log_records(pair, "bob", "M1B_OPTIMISTIC_HIT")), 1)
            self.assertEqual(len(_log_records(pair, "bob", "M1B_FALLBACK")), 0)
            self.assertEqual(len(_log_records(pair, "bob", "M1B_HIT_READY")), 1)
            self.assertGreaterEqual(len(_log_records(pair, "bob", "P1_STATS")), 1)
            hit = _event_payloads(pair, "bob", "m1b_hit")[0]
            self.assertEqual(hit["peer"], f"127.0.0.1:{pair['ports']['alice']}")
            self.assertIn("sent", hit)
            self.assertIn("received", hit)

            # State: A peer_ready early=True, B peer_ready m1b=True/early=False.
            peer_a = [p for _t, k, p in pair["events"]["alice"] if k == "state" and p.get("state") == "peer_ready"]
            peer_b = [p for _t, k, p in pair["events"]["bob"] if k == "state" and p.get("state") == "peer_ready"]
            self.assertTrue(peer_a and peer_a[0].get("early") is True, peer_a)
            self.assertTrue(peer_b and peer_b[0].get("m1b") is True, peer_b)
            self.assertFalse(peer_b[0].get("early"), peer_b)

            # P1 v2 exchange: one probe (B->A) and one reply (A->B), no storm.
            self.assertEqual(a["p1_stats"].get("received"), 1, a["p1_stats"])
            self.assertEqual(a["p1_stats"].get("accepted"), 1, a["p1_stats"])
            self.assertEqual(a["p1_stats"].get("echoed"), 1, a["p1_stats"])
            self.assertEqual(b["p1_stats"].get("sent"), 1, b["p1_stats"])
            self.assertEqual(b["p1_stats"].get("received"), 1, b["p1_stats"])
            self.assertEqual(b["p1_stats"].get("accepted"), 1, b["p1_stats"])
            self.assertEqual(b["p1_stats"].get("echoed"), 0, b["p1_stats"])
            self.assertEqual(len(_log_records(pair, "bob", "PUNCH_TX")), 1)

            # e2e is independent of hop2 (1.5 s): both sides finish early.
            a_ready = _state_time(pair, "alice", "quic_ready")
            b_ready = _state_time(pair, "bob", "quic_ready")
            a_p1 = _event_time(pair, "alice", "first_p1")
            b_hit = _event_time(pair, "bob", "m1b_hit")
            self.assertIsNotNone(a_ready)
            self.assertIsNotNone(b_ready)
            self.assertIsNotNone(a_p1)
            self.assertIsNotNone(b_hit)
            assert a_ready is not None and b_ready is not None and a_p1 is not None
            assert b_hit is not None
            self.assertLess(a_ready, 1.0, "early/M1b hit must beat hop2=1.5 s")
            self.assertLess(b_ready, 1.0)
            self.assertLess(b_hit, 0.8, "B must observe the reply within grace=0.5")
            self.assertLess(a_p1, 0.8)
            self.assertLess(b_hit - a_p1, 0.5)
            # B's pre-probe elapsed is an RTT, not the full grace.
            self.assertIsNotNone(b["m1b_pre_elapsed"])
            self.assertLess(b["m1b_pre_elapsed"], 0.3)
        finally:
            _close_pair(pair)

    def test_fallback_unreachable_a_candidate_two_mails_cost(self) -> None:
        # Baseline: normal two-mail serial (S0) with the same hops.
        baseline = _run_pair(
            hop_ab=0.05,
            hop_ba=0.6,
            early_probe=False,
            m1b_optimistic=False,
            punch_window=3.0,
            signal_timeout=8.0,
        )
        try:
            self.assertEqual(baseline["result"].get("alice"), 0, baseline["events"])
            self.assertEqual(baseline["result"].get("bob"), 0, baseline["events"])
            base_ready = _state_time(baseline, "alice", "quic_ready")
            self.assertIsNotNone(base_ready)
            assert base_ready is not None
            self.assertEqual(_mail_files(baseline, "alice"), 1)
            self.assertEqual(_mail_files(baseline, "bob"), 1)
        finally:
            _close_pair(baseline)

        # M1b with an unreachable A candidate: B's pre-probe gets no reply,
        # grace expires, B sends its candidate and both converge serially.
        fallback = _run_pair(
            hop_ab=0.05,
            hop_ba=0.6,
            early_probe=True,
            m1b_optimistic=True,
            m1b_grace=0.5,
            a_unreachable_candidate=True,
            punch_window=3.0,
            signal_timeout=8.0,
        )
        try:
            self.assertEqual(fallback["result"].get("alice"), 0, fallback["events"])
            self.assertEqual(fallback["result"].get("bob"), 0, fallback["events"])
            snap = fallback["snap"]
            a, b = snap["alice"], snap["bob"]
            self.assertFalse(a["early_used"], "A never saw B's pre-probe")
            self.assertFalse(b["m1b_hit"])
            self.assertTrue(b["m1b_fallback"])
            self.assertTrue(b["fallback_used"])
            self.assertEqual(b["m1b_fallback_reason"], "grace_timeout")
            self.assertTrue(b["m1b_pre_probed"])
            self.assertIsNotNone(b["m1b_pre_elapsed"])
            assert b["m1b_pre_elapsed"] is not None
            self.assertGreaterEqual(b["m1b_pre_elapsed"], 0.45)
            self.assertLess(b["m1b_pre_elapsed"], 0.85)

            # Two mails: A's candidate + B's fallback candidate.
            self.assertEqual(_mail_files(fallback, "alice"), 1)
            self.assertEqual(_mail_files(fallback, "bob"), 1)
            self.assertEqual(a["emails_sent"], 1)
            self.assertEqual(b["emails_sent"], 1)

            # B logs pre-probe + fallback; A serial.
            self.assertEqual(len(_log_records(fallback, "bob", "M1B_PRE_PROBE")), 1)
            self.assertEqual(len(_log_records(fallback, "bob", "M1B_OPTIMISTIC_HIT")), 0)
            self.assertEqual(len(_log_records(fallback, "bob", "M1B_FALLBACK")), 1)
            self.assertEqual(len(_log_records(fallback, "bob", "M1B_HIT_READY")), 0)
            ev_b = [p.get("name") for _t, k, p in fallback["events"]["bob"] if k == "event"]
            self.assertIn("m1b_fallback", ev_b)
            self.assertIn("fallback_decided", ev_b)
            self.assertNotIn("m1b_hit", ev_b)
            fb_payload = _event_payloads(fallback, "bob", "m1b_fallback")[0]
            self.assertEqual(fb_payload.get("reason"), "grace_timeout")
            fb_decided = _event_time(fallback, "bob", "fallback_decided")
            pre_t = _event_time(fallback, "bob", "m1b_pre_probe")
            self.assertIsNotNone(fb_decided)
            self.assertIsNotNone(pre_t)
            assert fb_decided is not None and pre_t is not None
            self.assertGreaterEqual(fb_decided - pre_t, 0.4, "grace must be ~0.5 s")
            self.assertLess(fb_decided - pre_t, 0.85)

            # Serial fallback emits the normal punching state and merges stats.
            punching = [p for _t, k, p in fallback["events"]["bob"] if k == "state" and p.get("state") == "punching"]
            self.assertTrue(punching)
            self.assertEqual(punching[0].get("p1_version"), 2)
            self.assertGreaterEqual(b["p1_stats"].get("sent", 0), 2, b["p1_stats"])
            self.assertGreaterEqual(b["p1_stats"].get("received", 0), 1, b["p1_stats"])
            self.assertGreaterEqual(b["p1_stats"].get("accepted", 0), 1, b["p1_stats"])
            self.assertGreaterEqual(b["p1_stats"].get("echoed", 0), 1, b["p1_stats"])
            self.assertGreaterEqual(a["p1_stats"].get("received", 0), 1, a["p1_stats"])
            phases = {r.get("phase") for r in _log_records(fallback, "bob", "P1_STATS")}
            self.assertIn("m1b_pre_probe", phases)
            self.assertIn("m1b_fallback", phases)

            # Fallback cost ~= baseline + grace (target <= baseline + 1.5 s).
            fb_ready = _state_time(fallback, "alice", "quic_ready")
            self.assertIsNotNone(fb_ready)
            assert fb_ready is not None
            delta = fb_ready - base_ready
            self.assertGreaterEqual(delta, 0.25, (base_ready, fb_ready))
            self.assertLessEqual(delta, 1.1, (base_ready, fb_ready))
            self.assertLessEqual(fb_ready, base_ready + 1.5)
        finally:
            _close_pair(fallback)

    def test_old_peer_without_early_caps_no_pre_probe(self) -> None:
        pair = _run_pair(
            hop_ab=0.05,
            hop_ba=0.4,
            early_probe=True,
            m1b_optimistic=True,
            m1b_grace=0.5,
            a_early_probe=False,  # old peer: no "early_probe" cap
            b_early_probe=True,
            punch_window=3.0,
            signal_timeout=8.0,
        )
        try:
            self.assertEqual(pair["result"].get("alice"), 0, pair["events"])
            self.assertEqual(pair["result"].get("bob"), 0, pair["events"])
            snap = pair["snap"]
            a, b = snap["alice"], snap["bob"]
            self.assertFalse(b["m1b_pre_probed"])
            self.assertFalse(b["m1b_hit"])
            self.assertFalse(b["m1b_fallback"])
            self.assertFalse(b["fallback_used"])
            self.assertFalse(a["early_used"])
            self.assertEqual(_mail_files(pair, "alice"), 1)
            self.assertEqual(_mail_files(pair, "bob"), 1)
            self.assertEqual(a["emails_sent"], 1)
            self.assertEqual(b["emails_sent"], 1)
            b_events = [p.get("name") for _t, k, p in pair["events"]["bob"] if k == "event"]
            self.assertNotIn("m1b_pre_probe", b_events)
            self.assertNotIn("m1b_hit", b_events)
            self.assertNotIn("m1b_fallback", b_events)
            self.assertEqual(len(_log_records(pair, "bob", "M1B_PRE_PROBE")), 0)
            # No grace wait: B's candidate is sent immediately after A's arrives.
            b_sent = _event_time(pair, "bob", "candidate_sent")
            self.assertIsNotNone(b_sent)
            assert b_sent is not None
            self.assertLess(b_sent, 0.35, "old peer must not pay the grace delay")
        finally:
            _close_pair(pair)

    def test_p1_v2_off_peer_no_pre_probe_legacy_v1(self) -> None:
        pair = _run_pair(
            hop_ab=0.05,
            hop_ba=0.3,
            early_probe=True,
            m1b_optimistic=True,
            m1b_grace=0.5,
            a_p1_v2=False,  # A advertises no nonce / no caps -> legacy v1
            punch_window=3.0,
            signal_timeout=8.0,
        )
        try:
            self.assertEqual(pair["result"].get("alice"), 0, pair["events"])
            self.assertEqual(pair["result"].get("bob"), 0, pair["events"])
            snap = pair["snap"]
            b = snap["bob"]
            self.assertFalse(b["m1b_pre_probed"])
            self.assertFalse(b["m1b_hit"])
            self.assertFalse(b["m1b_fallback"])
            self.assertFalse(b["fallback_used"])
            self.assertFalse(snap["alice"]["early_used"])
            self.assertEqual(_mail_files(pair, "alice"), 1)
            self.assertEqual(_mail_files(pair, "bob"), 1)
            # v1 serial punch (p1_version=1) when peer has no p1v2 cap.
            punching = [p for _t, k, p in pair["events"]["bob"] if k == "state" and p.get("state") == "punching"]
            self.assertTrue(punching)
            self.assertEqual(punching[0].get("p1_version"), 1)
            self.assertFalse(b["m1b_pre_probed"])
        finally:
            _close_pair(pair)

    def test_m1b_disabled_keeps_m1a_two_mails(self) -> None:
        pair = _run_pair(
            hop_ab=0.05,
            hop_ba=1.0,
            early_probe=True,
            m1b_optimistic=False,
            punch_window=3.0,
            signal_timeout=8.0,
        )
        try:
            self.assertEqual(pair["result"].get("alice"), 0, pair["events"])
            self.assertEqual(pair["result"].get("bob"), 0, pair["events"])
            snap = pair["snap"]
            a, b = snap["alice"], snap["bob"]
            self.assertTrue(a["early_used"], "M1a early probe must be unchanged")
            self.assertFalse(b["m1b_pre_probed"])
            self.assertFalse(b["m1b_hit"])
            self.assertFalse(b["m1b_fallback"])
            self.assertEqual(_mail_files(pair, "alice"), 1)
            self.assertEqual(_mail_files(pair, "bob"), 1)
            self.assertEqual(a["emails_sent"], 1)
            self.assertEqual(b["emails_sent"], 1)
            b_events = [p.get("name") for _t, k, p in pair["events"]["bob"] if k == "event"]
            self.assertNotIn("m1b_pre_probe", b_events)
            self.assertNotIn("m1b_hit", b_events)
            a_ready = _state_time(pair, "alice", "quic_ready")
            self.assertIsNotNone(a_ready)
            assert a_ready is not None
            self.assertLess(a_ready, 0.9)
        finally:
            _close_pair(pair)

    def test_grace_zero_disables_pre_probe(self) -> None:
        pair = _run_pair(
            hop_ab=0.05,
            hop_ba=0.3,
            early_probe=True,
            m1b_optimistic=True,
            m1b_grace=0.0,
            punch_window=3.0,
            signal_timeout=8.0,
        )
        try:
            self.assertEqual(pair["result"].get("alice"), 0, pair["events"])
            self.assertEqual(pair["result"].get("bob"), 0, pair["events"])
            b = pair["snap"]["bob"]
            self.assertFalse(b["m1b_pre_probed"])
            self.assertFalse(b["m1b_hit"])
            self.assertFalse(b["m1b_fallback"])
            self.assertEqual(_mail_files(pair, "alice"), 1)
            self.assertEqual(_mail_files(pair, "bob"), 1)
            b_sent = _event_time(pair, "bob", "candidate_sent")
            self.assertIsNotNone(b_sent)
            assert b_sent is not None
            self.assertLess(b_sent, 0.35)
        finally:
            _close_pair(pair)

    def test_early_quic_delay_delays_initiator_handoff(self) -> None:
        pair = _run_pair(
            hop_ab=0.05,
            hop_ba=1.0,
            early_probe=True,
            m1b_optimistic=True,
            m1b_grace=0.5,
            early_quic_delay=0.08,
            punch_window=3.0,
            signal_timeout=8.0,
        )
        try:
            self.assertEqual(pair["result"].get("alice"), 0, pair["events"])
            self.assertEqual(pair["result"].get("bob"), 0, pair["events"])
            self.assertTrue(pair["snap"]["bob"]["m1b_hit"])
            delay_recs = _log_records(pair, "alice", "EARLY_QUIC_DELAY")
            self.assertEqual(len(delay_recs), 1, delay_recs)
            self.assertAlmostEqual(float(delay_recs[0]["delay"]), 0.08, places=3)
            a_p1 = _event_time(pair, "alice", "first_p1")
            a_ready = _state_time(pair, "alice", "quic_ready")
            self.assertIsNotNone(a_p1)
            self.assertIsNotNone(a_ready)
            assert a_p1 is not None and a_ready is not None
            self.assertGreaterEqual(a_ready - a_p1, 0.06)
        finally:
            _close_pair(pair)


# ---------------------------------------------------------------------------
# Real QUIC handoff on the handed-off sockets
# ---------------------------------------------------------------------------
async def _handoff_async(
    pair: dict,
    *,
    text_a: str = "hello-m1b",
    text_b: str = "ack-m1b",
    timeout: float = 6.0,
) -> dict:
    a = pair["sessions"]["alice"]
    b = pair["sessions"]["bob"]
    psk = a.psk
    assert psk is not None
    tmpdir = Path(tempfile.mkdtemp(prefix="b1-m1b-quic-"))
    identity = derive_identity(psk)
    cert, key = write_identity_files(identity, tmpdir / "id")
    pin = spki_pin_for_psk(psk)
    got: list[tuple[str, bytes, float]] = []
    server = PunchQuicServer(
        server_configuration(cert, key, idle_timeout=10.0),
        a.sid,
        secrets.token_hex(8),
        psk,
        on_message=lambda side, data: got.append((side, data, time.time())),
        my_nonce=b.my_nonce,
        peer_nonce=b.peer_nonce,
        spki_pin_sha256=pin,
        freshness=a.cfg.p1_freshness,
        rate_limit=a.cfg.p1_rate_limit,
    )
    client = PunchQuicClient(
        client_configuration(idle_timeout=10.0),
        a.sid,
        secrets.token_hex(8),
        psk,
        on_message=lambda side, data: got.append((side, data, time.time())),
        my_nonce=a.my_nonce,
        peer_nonce=a.peer_nonce,
        spki_pin_sha256=pin,
        freshness=a.cfg.p1_freshness,
        rate_limit=a.cfg.p1_rate_limit,
    )
    out: dict = {"ok": False}
    t0 = time.time()
    try:
        await server.start(
            "127.0.0.1",
            0,
            candidates=[(c.ip, c.port) for c in (b.peer_candidates or [])],
            timeout=timeout,
            sock=b.sock,
            skip_punch=True,
        )
        observed = await client.start(
            0,
            [(c.ip, c.port) for c in (a.peer_candidates or [])],
            timeout=timeout,
            sock=a.sock,
            peer_addr=a.peer_addr,
        )
        await server.wait_connected(timeout)
        out["handshake_s"] = round(time.time() - t0, 3)
        out["observed"] = observed
        client.protocol.send_message(text_a)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while not any(side == "server" for side, _, _ in got) and loop.time() < deadline:
            await asyncio.sleep(0.01)
        out["a_to_b"] = any(
            side == "server" and data == text_a.encode() for side, data, _ in got
        )
        server.send_message(text_b)
        deadline = loop.time() + timeout
        while not any(side == "client" for side, _, _ in got) and loop.time() < deadline:
            await asyncio.sleep(0.01)
        out["b_to_a"] = any(
            side == "client" and data == text_b.encode() for side, data, _ in got
        )
        out["pin_failed"] = bool(getattr(client.protocol, "pin_failed", False))
        out["ok"] = bool(out["a_to_b"] and out["b_to_a"] and not out["pin_failed"])
    except Exception as exc:  # noqa: BLE001
        out["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        for obj in (client, server):
            try:
                await asyncio.wait_for(obj.close(), 3.0)
            except Exception:  # noqa: BLE001
                pass
        shutil.rmtree(tmpdir, ignore_errors=True)
    out["elapsed_s"] = round(time.time() - t0, 3)
    return out


def _run_handoff(pair: dict, **kwargs) -> dict:
    return asyncio.run(_handoff_async(pair, **kwargs))


async def _lost_reply_handoff_async(
    pair: dict,
    *,
    text_a: str = "lost-reply-a",
    text_b: str = "lost-reply-b",
    timeout: float = 6.0,
) -> dict:
    """Concurrent handoff for the lost-echo-reply race.

    A's Session finishes early (handoff) while B is still in its fallback
    serial punch, so the real worker/controller would start A's QUIC client
    immediately.  A's client then answers B's serial probes, letting B leave
    its punch and start the QUIC server; A's Initial reaches it on the next
    retransmission.  This mirrors that concurrency.
    """
    a = pair["sessions"]["alice"]
    b = pair["sessions"]["bob"]
    psk = a.psk
    assert psk is not None
    tmpdir = Path(tempfile.mkdtemp(prefix="b1-m1b-quic-"))
    identity = derive_identity(psk)
    cert, key = write_identity_files(identity, tmpdir / "id")
    pin = spki_pin_for_psk(psk)
    got: list[tuple[str, bytes, float]] = []
    out: dict = {"ok": False}
    t0 = time.time()
    client = PunchQuicClient(
        client_configuration(idle_timeout=10.0),
        a.sid,
        secrets.token_hex(8),
        psk,
        on_message=lambda side, data: got.append((side, data, time.time())),
        my_nonce=a.my_nonce,
        peer_nonce=a.peer_nonce,
        spki_pin_sha256=pin,
        freshness=a.cfg.p1_freshness,
        rate_limit=a.cfg.p1_rate_limit,
    )
    server = None
    client_task = None
    try:
        a_done = await asyncio.to_thread(pair["done"]["alice"].wait, timeout)
        out["a_done"] = bool(a_done)
        out["a_done_s"] = round(time.time() - t0, 3)
        if not a_done:
            raise TimeoutError("A session did not hand off")
        client_task = asyncio.create_task(
            client.start(
                0,
                [(c.ip, c.port) for c in (a.peer_candidates or [])],
                timeout=timeout,
                sock=a.sock,
                peer_addr=a.peer_addr,
            )
        )
        b_done = await asyncio.to_thread(pair["done"]["bob"].wait, timeout)
        out["b_done"] = bool(b_done)
        out["b_done_s"] = round(time.time() - t0, 3)
        if not b_done:
            raise TimeoutError("B session did not leave its fallback punch")
        server = PunchQuicServer(
            server_configuration(cert, key, idle_timeout=10.0),
            a.sid,
            secrets.token_hex(8),
            psk,
            on_message=lambda side, data: got.append((side, data, time.time())),
            my_nonce=b.my_nonce,
            peer_nonce=b.peer_nonce,
            spki_pin_sha256=pin,
            freshness=a.cfg.p1_freshness,
            rate_limit=a.cfg.p1_rate_limit,
        )
        await server.start(
            "127.0.0.1",
            0,
            candidates=[(c.ip, c.port) for c in (b.peer_candidates or [])],
            timeout=timeout,
            sock=b.sock,
            skip_punch=True,
        )
        observed = await asyncio.wait_for(client_task, timeout + 1.0)
        out["observed"] = observed
        await server.wait_connected(timeout)
        out["handshake_s"] = round(time.time() - t0, 3)
        client.protocol.send_message(text_a)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while not any(side == "server" for side, _, _ in got) and loop.time() < deadline:
            await asyncio.sleep(0.01)
        out["a_to_b"] = any(
            side == "server" and data == text_a.encode() for side, data, _ in got
        )
        server.send_message(text_b)
        deadline = loop.time() + timeout
        while not any(side == "client" for side, _, _ in got) and loop.time() < deadline:
            await asyncio.sleep(0.01)
        out["b_to_a"] = any(
            side == "client" and data == text_b.encode() for side, data, _ in got
        )
        out["pin_failed"] = bool(getattr(client.protocol, "pin_failed", False))
        out["ok"] = bool(out["a_to_b"] and out["b_to_a"] and not out["pin_failed"])
    except Exception as exc:  # noqa: BLE001
        out["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        if client_task is not None:
            if not client_task.done():
                client_task.cancel()
            try:
                await client_task
            except asyncio.CancelledError:
                pass
            except Exception:  # noqa: BLE001
                pass
        for obj in (client, server):
            if obj is None:
                continue
            try:
                await asyncio.wait_for(obj.close(), 3.0)
            except Exception:  # noqa: BLE001
                pass
        shutil.rmtree(tmpdir, ignore_errors=True)
    out["elapsed_s"] = round(time.time() - t0, 3)
    return out


@unittest.skipUnless(HAVE_QUIC, "aioquic + M3 quic_identity required")
class M1bQuicHandoffTests(unittest.TestCase):
    def test_optimistic_hit_real_quic_handoff_and_chat(self) -> None:
        pair = _run_pair(
            hop_ab=0.05,
            hop_ba=1.2,
            early_probe=True,
            m1b_optimistic=True,
            m1b_grace=0.5,
            punch_window=3.0,
            signal_timeout=8.0,
        )
        try:
            self.assertEqual(pair["result"].get("alice"), 0, pair["events"])
            self.assertEqual(pair["result"].get("bob"), 0, pair["events"])
            self.assertTrue(pair["snap"]["bob"]["m1b_hit"])
            self.assertEqual(_mail_files(pair, "bob"), 0)
            res = _run_handoff(pair)
            self.assertTrue(res.get("ok"), res)
            self.assertEqual(res.get("observed"), ("127.0.0.1", pair["ports"]["bob"]))
            self.assertFalse(res.get("pin_failed"))
            self.assertLess(res.get("handshake_s", 99.0), 1.0, res)
            self.assertTrue(res.get("a_to_b"))
            self.assertTrue(res.get("b_to_a"))
            # Handoff P1 must stay tiny (the two endpoints did not re-punch).
            self.assertLessEqual(pair["snap"]["alice"]["p1_stats"].get("received", 0), 5)
            self.assertEqual(pair["snap"]["bob"]["p1_stats"].get("sent"), 1)
        finally:
            _close_pair(pair)

    def test_fallback_real_quic_handoff_and_chat(self) -> None:
        pair = _run_pair(
            hop_ab=0.05,
            hop_ba=0.5,
            early_probe=True,
            m1b_optimistic=True,
            m1b_grace=0.4,
            a_unreachable_candidate=True,
            punch_window=3.0,
            signal_timeout=8.0,
        )
        try:
            self.assertEqual(pair["result"].get("alice"), 0, pair["events"])
            self.assertEqual(pair["result"].get("bob"), 0, pair["events"])
            b = pair["snap"]["bob"]
            self.assertTrue(b["m1b_fallback"])
            self.assertFalse(b["m1b_hit"])
            self.assertEqual(_mail_files(pair, "alice"), 1)
            self.assertEqual(_mail_files(pair, "bob"), 1)
            res = _run_handoff(pair, text_a="fallback-hello", text_b="fallback-ack")
            self.assertTrue(res.get("ok"), res)
            self.assertEqual(res.get("observed"), ("127.0.0.1", pair["ports"]["bob"]))
            self.assertLess(res.get("handshake_s", 99.0), 1.0, res)
        finally:
            _close_pair(pair)

    def test_quic_race_multi_round(self) -> None:
        """5-10 rounds: A starts QUIC immediately after replying to B's probe."""
        rounds = 8
        results: list[dict] = []
        handshakes: list[float] = []
        for idx in range(rounds):
            delay = 0.0 if idx % 2 == 0 else 0.02
            pair = _run_pair(
                hop_ab=0.03,
                hop_ba=0.8,
                early_probe=True,
                m1b_optimistic=True,
                m1b_grace=0.4,
                early_quic_delay=delay,
                punch_window=3.0,
                signal_timeout=8.0,
            )
            try:
                self.assertEqual(pair["result"].get("alice"), 0, pair["events"])
                self.assertEqual(pair["result"].get("bob"), 0, pair["events"])
                b = pair["snap"]["bob"]
                self.assertTrue(b["m1b_hit"], f"round {idx}: {b}")
                self.assertFalse(b["m1b_fallback"], f"round {idx}: {b}")
                self.assertEqual(_mail_files(pair, "bob"), 0, f"round {idx}")
                a_ready = _state_time(pair, "alice", "quic_ready")
                self.assertIsNotNone(a_ready)
                assert a_ready is not None
                self.assertLess(a_ready, 0.8, f"round {idx}: early hit beat hop2")
                res = _run_handoff(
                    pair,
                    text_a=f"race-a-{idx}",
                    text_b=f"race-b-{idx}",
                )
                results.append(res)
                self.assertTrue(res.get("ok"), f"round {idx}: {res}")
                self.assertFalse(res.get("pin_failed"), f"round {idx}: {res}")
                handshakes.append(float(res.get("handshake_s", 99.0)))
            finally:
                _close_pair(pair)
        self.assertEqual(len(results), rounds)
        # No deadlock and no long PTO stall: every handshake stays well under 1 s.
        self.assertLess(max(handshakes), 1.0, handshakes)

    def test_lost_echo_reply_hits_via_quic_initial(self) -> None:
        """A's echo replies are dropped, but B sees A's QUIC Initial inside grace.

        The pre-probe loop peeks at queued datagrams: seeing A's 1200-byte QUIC
        Initial proves A already took the early path, so B skips its candidate
        mail (single delivery) and starts the QUIC server with that Initial
        still queued.  The real TLS handshake then authenticates the peer.
        """
        pair = _run_pair(
            hop_ab=0.05,
            hop_ba=0.8,
            early_probe=True,
            m1b_optimistic=True,
            m1b_grace=0.4,
            drop_a_replies=2,
            punch_window=3.0,
            signal_timeout=8.0,
            auto_join=False,
        )
        try:
            res = asyncio.run(_lost_reply_handoff_async(pair))
            _finish_pair(pair)
            self.assertEqual(pair["result"].get("alice"), 0, pair["events"])
            self.assertEqual(pair["result"].get("bob"), 0, pair["events"])
            snap = pair["snap"]
            a, b = snap["alice"], snap["bob"]
            self.assertTrue(a["early_used"], "A answered the pre-probe and took the early path")
            self.assertTrue(b["m1b_hit"], "B must infer the early path from A's QUIC Initial")
            self.assertEqual(b["m1b_hit_via"], "quic_initial")
            self.assertTrue(b["m1b_quic_initial"])
            self.assertFalse(b["m1b_fallback"])
            self.assertFalse(b["fallback_used"])
            self.assertFalse(b["fallback_quic_initial"])
            self.assertEqual(_mail_files(pair, "alice"), 1)
            self.assertEqual(_mail_files(pair, "bob"), 0)
            a_sock = pair["sessions"]["alice"].sock
            self.assertIsInstance(a_sock, _DropFirstReplySocket)
            self.assertGreaterEqual(a_sock.dropped, 1, "at least one echo reply was dropped")
            self.assertEqual(b["peer_addr"], ("127.0.0.1", pair["ports"]["alice"]))
            self.assertEqual(a["peer_addr"], ("127.0.0.1", pair["ports"]["bob"]))
            self.assertTrue(res.get("ok"), res)
            self.assertFalse(res.get("pin_failed"))
            self.assertEqual(res.get("observed"), ("127.0.0.1", pair["ports"]["bob"]))
            self.assertTrue(res.get("a_done"))
            self.assertTrue(res.get("b_done"))
            self.assertLess(res.get("elapsed_s", 99.0), 2.5, res)
        finally:
            _close_pair(pair)

    def test_lost_echo_fallback_rescued_by_quic_initial(self) -> None:
        """A delays QUIC past B's grace: B falls back, then A's Initial ends its punch.

        With ``early_quic_delay=0.7`` > grace 0.4, B's pre-probe expires before
        A starts the QUIC client, so B sends its candidate (2 mails) and enters
        the serial fallback punch.  Echo replies are dropped, but when A's
        handoff client starts and its queued Initial arrives, B's serial punch
        returns immediately (``fallback_quic_initial``) and the server starts on
        the same socket, completing the handshake.
        """
        pair = _run_pair(
            hop_ab=0.05,
            hop_ba=0.8,
            early_probe=True,
            m1b_optimistic=True,
            m1b_grace=0.4,
            early_quic_delay=0.7,
            drop_a_replies=2,
            punch_window=3.0,
            signal_timeout=8.0,
            auto_join=False,
        )
        try:
            res = asyncio.run(_lost_reply_handoff_async(pair))
            _finish_pair(pair)
            self.assertEqual(pair["result"].get("alice"), 0, pair["events"])
            self.assertEqual(pair["result"].get("bob"), 0, pair["events"])
            snap = pair["snap"]
            a, b = snap["alice"], snap["bob"]
            self.assertTrue(a["early_used"])
            self.assertFalse(b["m1b_hit"])
            self.assertTrue(b["m1b_fallback"])
            self.assertEqual(b["m1b_fallback_reason"], "grace_timeout")
            self.assertTrue(b["fallback_quic_initial"])
            self.assertEqual(_mail_files(pair, "alice"), 1)
            self.assertEqual(_mail_files(pair, "bob"), 1)
            self.assertEqual(b["peer_addr"], ("127.0.0.1", pair["ports"]["alice"]))
            self.assertEqual(a["peer_addr"], ("127.0.0.1", pair["ports"]["bob"]))
            self.assertTrue(res.get("ok"), res)
            self.assertFalse(res.get("pin_failed"))
            self.assertEqual(res.get("observed"), ("127.0.0.1", pair["ports"]["bob"]))
            self.assertTrue(res.get("a_done"))
            self.assertTrue(res.get("b_done"))
            self.assertLess(res.get("elapsed_s", 99.0), 3.0, res)
        finally:
            _close_pair(pair)


@unittest.skipUnless(HAVE_QUIC, "aioquic + M3 quic_identity required")
class M1bMessageRetryTests(unittest.TestCase):
    """Handoff hello/ack retries over a server->client small-packet blackout.

    Mirrors T02 cloud round 3: the client's side of the QUIC handshake can
    finish seconds before the server can read application data, and the ack
    can be lost.  The client retries ``hello-b1`` and the server answers every
    duplicate hello, so the exchange completes instead of E_MSG_TIMEOUT.
    """

    @staticmethod
    def _free_udp_sock() -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        sock.setblocking(False)
        return sock

    def test_hello_retry_and_ack_resend_under_blackout(self) -> None:
        from experiments.b1.remote_probe import Redactor, _run_handoff
        from p2p.candidate import Candidate
        from types import SimpleNamespace

        psk = secrets.token_bytes(32)
        sid = secrets.token_hex(16)
        lease = secrets.token_hex(8)
        a_sock = self._free_udp_sock()
        b_sock = self._free_udp_sock()
        a_addr = a_sock.getsockname()
        b_addr = b_sock.getsockname()
        state: dict[str, object] = {}

        class _Proto(asyncio.DatagramProtocol):
            def connection_made(self, transport) -> None:
                state["transport"] = transport

            def datagram_received(self, data: bytes, addr) -> None:
                state["t0"] = float(state.get("t0") or time.time())
                direction = "A->B" if addr == a_addr else "B->A"
                if (
                    direction == "B->A"
                    and time.time() - float(state["t0"]) < 2.2
                    and len(data) < 100
                ):
                    state["dropped"] = int(state.get("dropped", 0)) + 1
                    return
                dst = b_addr if direction == "A->B" else a_addr
                transport = state.get("transport")
                if transport is not None:
                    transport.sendto(data, dst)  # type: ignore[union-attr]

        async def _run() -> dict:
            loop = asyncio.get_running_loop()
            relay_tr, _ = await loop.create_datagram_endpoint(
                _Proto, local_addr=("127.0.0.1", 0)
            )
            relay_port = relay_tr.get_extra_info("sockname")[1]
            base = {
                "handoff_timeout": 10.0,
                "message_timeout": 12.0,
                "message_retry_interval": 1.0,
                "quic_idle_timeout": 10.0,
                "quic_ping_interval": 0.0,
                "linger": 1.5,
                "client_linger": 0.15,
                "file_bytes": 0,
                "file_timeout": 20.0,
                "p1_freshness": 5.0,
                "p1_rate_limit": 0.5,
                "run_id": "retry-test",
                "quic_identity": True,
            }

            def fake(role: str, sock: socket.socket):
                s = SimpleNamespace()
                s.cfg = SimpleNamespace(role=role)
                s.sock = sock
                s.psk = psk
                s.sid = sid
                s.my_lease = lease
                cand = Candidate(
                    "ipv4", "127.0.0.1", relay_port, "host", "",
                    time.time(), time.time() + 45.0, "unknown",
                )
                s.peer_candidates = [cand]
                s.peer_addr = ("127.0.0.1", relay_port)
                s.my_nonce = "a" * 32
                s.peer_nonce = "b" * 32
                s.handoff = True
                return s

            ca = dict(base, role="initiator")
            cb = dict(base, role="responder")
            try:
                a_res, b_res = await asyncio.gather(
                    _run_handoff(ca, fake("initiator", a_sock), Redactor(ca)),
                    _run_handoff(cb, fake("responder", b_sock), Redactor(cb)),
                )
            finally:
                relay_tr.close()
            return {"a": a_res, "b": b_res}

        res = asyncio.run(_run())
        a_res, b_res = res["a"], res["b"]
        try:
            self.assertTrue(a_res.get("ok"), a_res)
            self.assertTrue(b_res.get("ok"), b_res)
            self.assertEqual(a_res.get("error_code"), None)
            self.assertEqual(b_res.get("error_code"), None)
            self.assertGreaterEqual(int(a_res.get("hello_retries") or 0), 1, a_res)
            self.assertGreaterEqual(int(b_res.get("ack_retries") or 0), 1, b_res)
            self.assertGreaterEqual(int((a_res.get("message_stats") or {}).get("client_hello_sends") or 0), 2)
            self.assertGreaterEqual(int((b_res.get("message_stats") or {}).get("server_ack_sends") or 0), 2)
            self.assertGreaterEqual(int(state.get("dropped") or 0), 1)
        finally:
            for sock in (a_sock, b_sock):
                try:
                    sock.close()
                except OSError:
                    pass


if __name__ == "__main__":
    unittest.main()
