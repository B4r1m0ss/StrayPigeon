"""T05-style lease/window/freshness tests (B1).

Covers the three P0 defects identified in 09/notes/B and E:
- eager candidate collection makes the responder's lease expire by hop1+hop2;
  lazy refresh (collect after receiving the initiator's candidate) fixes it;
- the responder used to exit at punch_window even when the initiator starts
  after hop2 (window misalignment);
- a stale P1 queued in the initiator's socket must not be accepted as a
  fresh path proof (no fake connected).
"""

from __future__ import annotations

import os
import socket
import threading
import time
import unittest

from p2p.net import bind_udp
from p2p.punch import make_probe_v2, parse_probe_v2, punch
from tests.test_session_early import _close, _run_pair


class LeaseLazyTests(unittest.TestCase):
    def test_eager_expires_but_lazy_refresh_succeeds(self) -> None:
        # hop1=hop2=1.0 s, TTL=1.5 s.  Eager B candidate is ~2.05 s old when
        # A receives it (expired); lazy B re-collects at ~1.05 s so it is
        # ~1.0 s old when A receives it (alive).
        eager = _run_pair(
            hop_ab=1.0,
            hop_ba=1.0,
            early_probe=False,
            lazy_refresh=False,
            lease_ttl=1.5,
            punch_window=2.0,
            responder_listen=0.5,
            signal_timeout=6.0,
        )
        try:
            self.assertEqual(eager["result"].get("alice"), 6, eager["events"])
            self.assertEqual(eager["result"].get("bob"), 2, eager["events"])
        finally:
            _close(eager)

        lazy = _run_pair(
            hop_ab=1.0,
            hop_ba=1.0,
            early_probe=False,
            lazy_refresh=True,
            lease_ttl=1.5,
            punch_window=2.0,
            responder_listen=3.0,
            signal_timeout=6.0,
        )
        try:
            self.assertEqual(lazy["result"].get("alice"), 0, lazy["events"])
            self.assertEqual(lazy["result"].get("bob"), 0, lazy["events"])
            a = lazy["sessions"]["alice"]
            b = lazy["sessions"]["bob"]
            self.assertEqual(a.peer_addr, ("127.0.0.1", b.cfg.port))
            self.assertEqual(b.peer_addr, ("127.0.0.1", a.cfg.port))
        finally:
            _close(lazy)


class FreshnessTests(unittest.TestCase):
    def test_stale_p1_is_rejected_before_fresh_one(self) -> None:
        a = bind_udp("127.0.0.1", 0)
        b = bind_udp("127.0.0.1", 0)
        try:
            a_addr = a.getsockname()
            b_addr = b.getsockname()
            sid = "ab" * 16
            lease = "11" * 8
            psk = os.urandom(32)
            my_nonce = "aa" * 16  # A's own nonce: expected in probes from B
            peer_nonce = "bb" * 16  # B's nonce: used by A's outgoing probes
            res: dict[str, object] = {}

            def run_punch() -> None:
                res["addr"] = punch(
                    a,
                    [b_addr],
                    sid,
                    lease,
                    psk=psk,
                    interval=0.05,
                    window=3.0,
                    my_nonce=my_nonce,
                    peer_nonce=peer_nonce,
                    freshness=2.0,
                )

            th = threading.Thread(target=run_punch, daemon=True)
            th.start()
            time.sleep(0.15)
            stale = make_probe_v2(
                sid, lease, psk, nonce=my_nonce, ts=time.time() - 10.0, reply=False
            )
            b.sendto(stale, a_addr)
            time.sleep(0.35)
            self.assertNotIn("addr", res, "stale P1 must not prove the path")
            fresh = make_probe_v2(
                sid, lease, psk, nonce=my_nonce, ts=time.time(), reply=False
            )
            b.sendto(fresh, a_addr)
            th.join(3.0)
            self.assertEqual(res.get("addr"), b_addr)

            # A must have replied with a fresh reply packet; B may also have
            # A's own probes queued, so filter for flags=reply.
            reply_seen = False
            deadline = time.time() + 1.5
            while time.time() < deadline:
                b.settimeout(0.2)
                try:
                    data, addr = b.recvfrom(2048)
                except socket.timeout:
                    continue
                parsed = parse_probe_v2(
                    data, psk, sid=sid, accepted_nonces={my_nonce}, freshness=2.0
                )
                if parsed is not None and parsed.reply:
                    reply_seen = True
                    self.assertEqual(parsed.nonce, my_nonce)
                    self.assertEqual(addr, a_addr)
                    break
            self.assertTrue(reply_seen, "A did not echo a v2 reply to the fresh probe")
        finally:
            a.close()
            b.close()


if __name__ == "__main__":
    unittest.main()
