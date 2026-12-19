"""M1a early-probe + window/lease behaviour (B1).

Uses a delayed file channel to make B's candidate mail visible to A after a
controllable `hop`, while the UDP punch probes arrive immediately.  This
isolates the signalling delay from the network path, like a slow mailbox.
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from p2p.config import Config
from p2p.session import Session


def _free_udp_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])
    finally:
        sock.close()


class DelayedChannel:
    """File channel whose messages become visible after a per-sender delay."""

    def __init__(self, shared_dir, name, peer, delay=0.0):
        self.dir = Path(shared_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.name = name
        self.peer = peer
        self.delay = float(delay)
        self.sent = 0

    def send(self, sid, seq, blob):
        self.sent += 1
        rec = {
            "sender": self.name,
            "to": self.peer,
            "seq": int(seq),
            "sid": sid,
            "visible_at": time.time() + self.delay,
            "blob": base64.b64encode(blob).decode(),
        }
        tmp = self.dir / f".tmp-{self.name}-{seq}-{time.time_ns()}"
        tmp.write_text(json.dumps(rec))
        os.replace(tmp, self.dir / f"{self.name}-{time.time_ns()}.json")

    def recv(self, sid, after):
        now = time.time()
        out = []
        for p in sorted(self.dir.glob("*.json")):
            try:
                rec = json.loads(p.read_text())
            except Exception:  # noqa: BLE001
                continue
            if rec.get("to") != self.name or rec.get("visible_at", 0) > now:
                continue
            if sid and rec.get("sid") != sid:
                continue
            if int(rec.get("seq", 0)) <= after:
                continue
            out.append((int(rec["seq"]), base64.b64decode(rec["blob"])))
        out.sort(key=lambda x: x[0])
        return out

    def close(self):
        pass


def _run_pair(
    *,
    hop_ab: float,
    hop_ba: float,
    early_probe: bool,
    p1_v2: bool = True,
    lazy_refresh: bool = False,
    lease_ttl: float = 45.0,
    punch_window: float = 3.0,
    responder_listen: float = 0.0,
    p1_freshness: float = 5.0,
    signal_timeout: float = 8.0,
    quic_handoff: bool = True,
    b_start_delay: float = 0.0,
    a_start_delay: float = 0.05,
):
    base = Path(tempfile.mkdtemp(prefix="b1-early-"))
    shared = base / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    psk = secrets.token_bytes(32)
    events: dict[str, list] = {"alice": [], "bob": []}
    result: dict[str, object] = {}
    ports = {"alice": _free_udp_port(), "bob": _free_udp_port()}
    sessions: dict[str, Session] = {}

    def make_delayed(shared_dir, name, peer):
        return DelayedChannel(
            shared_dir, name, peer, delay=(hop_ab if name == "alice" else hop_ba)
        )

    def make_session(role, name, peer):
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
                quic_handoff=quic_handoff,
                replay_window=120.0,
                stun_servers=(),
                _psk=psk,
                lease_ttl=lease_ttl,
                lazy_refresh=lazy_refresh,
                early_probe=early_probe,
                p1_v2=p1_v2,
                p1_freshness=p1_freshness,
                responder_listen=responder_listen,
            )
        )

    def run_session(session: Session) -> None:
        session.gui = True
        session.event_sink = lambda kind, payload, nm=session.cfg.name: events[nm].append(
            (time.time(), kind, dict(payload))
        )
        try:
            result[session.cfg.name] = session.run()
        except BaseException as exc:  # noqa: BLE001
            result[session.cfg.name] = f"EXC:{type(exc).__name__}:{exc}"

    with patch("p2p.session.FileChannel", make_delayed):
        sA = make_session("initiator", "alice", "bob")
        sB = make_session("responder", "bob", "alice")
        sessions = {"alice": sA, "bob": sB}
        t0 = time.time()
        threads: dict[str, threading.Thread] = {}

        def launch(name, delay):
            def _go():
                if delay:
                    time.sleep(delay)
                run_session(sessions[name])

            th = threading.Thread(target=_go, daemon=True)
            th.start()
            threads[name] = th

        launch("bob", b_start_delay)
        launch("alice", a_start_delay)
        for th in threads.values():
            th.join(signal_timeout + 5.0)
        time.sleep(0.05)
        elapsed = time.time() - t0
        # Signals observed on each side.
        summaries = {}
        for name in ("alice", "bob"):
            states = [
                (t - t0, p.get("state"), p.get("early"))
                for t, k, p in events[name]
                if k == "state"
            ]
            evnames = [(t - t0, p.get("name")) for t, k, p in events[name] if k == "event"]
            summaries[name] = {
                "states": states,
                "events": evnames,
                "sock": sessions[name].sock,
                "session": sessions[name],
            }
        for s in sessions.values():
            try:
                s.stop()
            except Exception:  # noqa: BLE001
                pass
        return {
            "base": base,
            "shared": shared,
            "result": result,
            "events": events,
            "sessions": sessions,
            "summaries": summaries,
            "elapsed": elapsed,
        }


def _close(pair) -> None:
    for s in pair["sessions"].values():
        try:
            if s.sock is not None:
                s.sock.close()
        except Exception:  # noqa: BLE001
            pass


class SessionEarlyProbeTests(unittest.TestCase):
    def test_early_probe_skips_second_mail_wait(self) -> None:
        pair = _run_pair(
            hop_ab=0.05,
            hop_ba=1.5,
            early_probe=True,
            punch_window=3.0,
            signal_timeout=8.0,
        )
        try:
            self.assertEqual(pair["result"].get("alice"), 0, pair["events"])
            self.assertEqual(pair["result"].get("bob"), 0, pair["events"])
            a = pair["sessions"]["alice"]
            b = pair["sessions"]["bob"]
            self.assertTrue(a.early_used, "A should have used the early P1 path")
            self.assertEqual(a.sid, b.sid)
            self.assertEqual(a.peer_addr, ("127.0.0.1", b.cfg.port))
            self.assertEqual(b.peer_addr, ("127.0.0.1", a.cfg.port))
            # A should finish before B's candidate mail becomes visible
            # (hop_ba = 1.5 s), proving it did not wait for the second mail.
            a_ready = [
                t
                for t, st, _ in pair["summaries"]["alice"]["states"]
                if st == "quic_ready"
            ]
            self.assertTrue(a_ready, pair["summaries"]["alice"])
            self.assertLess(a_ready[0], 1.2, pair["summaries"]["alice"]["states"])
            # Both candidates were still sent (M1a keeps both emails).
            self.assertEqual(len(list(pair["shared"].glob("alice-*.json"))), 1)
            self.assertEqual(len(list(pair["shared"].glob("bob-*.json"))), 1)
            # early flag and first_p1 event were emitted on A.
            ev_a = [n for _, n in pair["summaries"]["alice"]["events"]]
            self.assertIn("first_p1", ev_a)
            peer_ready = [
                st for st in pair["summaries"]["alice"]["states"] if st[1] == "peer_ready"
            ]
            self.assertTrue(peer_ready and peer_ready[0][2] is True, peer_ready)
        finally:
            _close(pair)

    def test_early_disabled_waits_for_second_mail(self) -> None:
        pair = _run_pair(
            hop_ab=0.05,
            hop_ba=1.0,
            early_probe=False,
            punch_window=3.0,
            signal_timeout=8.0,
        )
        try:
            self.assertEqual(pair["result"].get("alice"), 0, pair["events"])
            self.assertEqual(pair["result"].get("bob"), 0, pair["events"])
            a = pair["sessions"]["alice"]
            b = pair["sessions"]["bob"]
            self.assertFalse(a.early_used)
            self.assertEqual(a.sid, b.sid)
            a_ready = [
                t
                for t, st, _ in pair["summaries"]["alice"]["states"]
                if st == "quic_ready"
            ]
            self.assertTrue(a_ready)
            self.assertGreaterEqual(a_ready[0], 0.9)
        finally:
            _close(pair)

    def test_legacy_v1_peer_pair_still_works(self) -> None:
        pair = _run_pair(
            hop_ab=0.05,
            hop_ba=0.2,
            early_probe=False,
            p1_v2=False,
            punch_window=3.0,
            signal_timeout=8.0,
        )
        try:
            self.assertEqual(pair["result"].get("alice"), 0, pair["events"])
            self.assertEqual(pair["result"].get("bob"), 0, pair["events"])
            a = pair["sessions"]["alice"]
            b = pair["sessions"]["bob"]
            self.assertFalse(a.early_used)
            self.assertEqual(a.sid, b.sid)
        finally:
            _close(pair)

    def test_early_probe_unreachable_falls_back_to_serial(self) -> None:
        # B's candidate hop is short, but A's early listen is disabled by a
        # zero freshness?  Instead simulate B not probing by responding only
        # through the serial path: here we keep early on for A but make B's
        # probe payload legacy (p1_v2 off on B) so A cannot accept early and
        # must fall back to the candidate mail.
        base = Path(tempfile.mkdtemp(prefix="b1-fallback-"))
        shared = base / "shared"
        shared.mkdir(parents=True, exist_ok=True)
        psk = secrets.token_bytes(32)
        events: dict[str, list] = {"alice": [], "bob": []}
        result: dict[str, object] = {}
        ports = {"alice": _free_udp_port(), "bob": _free_udp_port()}

        def make_delayed(shared_dir, name, peer):
            return DelayedChannel(
                shared_dir, name, peer, delay=(0.05 if name == "alice" else 0.4)
            )

        def mk(role, name, peer, early, p1v2):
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
                    punch_window=3.0,
                    signal_timeout=8.0,
                    imap_poll_interval=0.02,
                    quic_handoff=True,
                    replay_window=120.0,
                    stun_servers=(),
                    _psk=psk,
                    early_probe=early,
                    p1_v2=p1v2,
                )
            )

        with patch("p2p.session.FileChannel", make_delayed):
            sA = mk("initiator", "alice", "bob", True, True)
            sB = mk("responder", "bob", "alice", False, False)
            for s in (sA, sB):
                s.gui = True
                s.event_sink = lambda k, p, nm=s.cfg.name: events[nm].append(
                    (time.time(), k, dict(p))
                )

            def run(s):
                try:
                    result[s.cfg.name] = s.run()
                except BaseException as exc:  # noqa: BLE001
                    result[s.cfg.name] = f"EXC:{type(exc).__name__}:{exc}"

            thb = threading.Thread(target=run, args=(sB,), daemon=True)
            tha = threading.Thread(target=run, args=(sA,), daemon=True)
            thb.start()
            time.sleep(0.05)
            tha.start()
            thb.join(12.0)
            tha.join(12.0)
            try:
                self.assertEqual(result.get("alice"), 0, events)
                self.assertEqual(result.get("bob"), 0, events)
                self.assertFalse(sA.early_used, events["alice"])
                self.assertEqual(sA.sid, sB.sid)
            finally:
                for s in (sA, sB):
                    try:
                        if s.sock is not None:
                            s.sock.close()
                    except Exception:  # noqa: BLE001
                        pass


class WindowAlignmentTests(unittest.TestCase):
    def test_responder_listens_beyond_punch_window(self) -> None:
        # Old code: B's punch window starts at hop1 and is 0.5 s, so B exits
        # before A (hop1+hop2 = 1.55 s) starts punching.  The fixed responder
        # keeps listening until the signal-timeout horizon.
        pair = _run_pair(
            hop_ab=0.05,
            hop_ba=1.5,
            early_probe=False,
            punch_window=0.5,
            responder_listen=0.0,  # auto: listen through signal horizon
            signal_timeout=8.0,
        )
        try:
            self.assertEqual(pair["result"].get("alice"), 0, pair["events"])
            self.assertEqual(pair["result"].get("bob"), 0, pair["events"])
            a = pair["sessions"]["alice"]
            b = pair["sessions"]["bob"]
            self.assertEqual(a.peer_addr, ("127.0.0.1", b.cfg.port))
            self.assertEqual(b.peer_addr, ("127.0.0.1", a.cfg.port))
            b_punch = [
                (t, p)
                for t, k, p in pair["events"]["bob"]
                if k == "state" and p.get("state") == "punching"
            ]
            self.assertTrue(b_punch)
            self.assertGreaterEqual(b_punch[0][1]["window"], 1.5)
        finally:
            _close(pair)


if __name__ == "__main__":
    unittest.main()
