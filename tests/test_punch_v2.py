"""Unit tests for B1 P1 v2 wire format, ProbeGuard and the blocking punch loop.

Covers (<internal-plan-doc> §2.2):
- 69-byte v2 layout / HMAC-SHA256 >= 128 bit / flags / timestamps;
- v1 36-byte legacy compatibility;
- nonce filtering, freshness window, replay dedup, per-address echo rate
  limiting, "never echo a reply", statistics and error classification;
- listen-only ``punch()``, reject-then-accept, avoid, stop_event, logging;
- the initiator early-probe guard flow (no lease_id, echoes fresh replies).
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import select
import struct
import threading
import time
import unittest

from p2p.net import bind_udp
from p2p.punch import (
    FLAG_REPLY,
    MAGIC,
    MAGIC_V2,
    PROBE_LEN,
    PROBE_V2_LEN,
    STATS_KEYS,
    Probe,
    ProbeDecision,
    ProbeGuard,
    is_probe_packet,
    make_probe,
    make_probe_v2,
    parse_probe,
    parse_probe_packet,
    parse_probe_v2,
    punch,
)

SID = "00112233445566778899aabbccddeeff"
LEASE_A = "0102030405060708"
LEASE_B = "1112131415161718"
NONCE_A = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"
NONCE_B = "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
PSK = bytes(range(32))


class _FakeLogger:
    def __init__(self) -> None:
        self.events: list[tuple[str, dict]] = []

    def event(self, name: str, **payload) -> None:
        self.events.append((name, payload))

    def names(self) -> list[str]:
        return [name for name, _ in self.events]

    def by_name(self, name: str) -> list[dict]:
        return [payload for event, payload in self.events if event == name]


def _drain(sock, timeout: float = 0.15) -> list[bytes]:
    """Read all datagrams currently queued on a non-blocking UDP socket."""
    out: list[bytes] = []
    end = time.time() + timeout
    while time.time() < end:
        ready, _, _ = select.select([sock], [], [], 0.01)
        if not ready:
            continue
        try:
            data, _addr = sock.recvfrom(2048)
        except OSError:
            break
        out.append(data)
    return out


def _wait_until(predicate, timeout: float = 2.0, interval: float = 0.01) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if predicate():
            return True
        time.sleep(interval)
    return bool(predicate())


class WireFormatV2Tests(unittest.TestCase):
    def test_v2_layout_and_hmac(self) -> None:
        pkt = make_probe_v2(SID, LEASE_A, PSK, NONCE_B, ts=1234.567)
        self.assertEqual(len(pkt), PROBE_V2_LEN)
        self.assertEqual(PROBE_V2_LEN, 69)
        self.assertTrue(pkt.startswith(MAGIC_V2))
        self.assertEqual(pkt[4:20], bytes.fromhex(SID))
        self.assertEqual(pkt[20:36], bytes.fromhex(NONCE_B))
        self.assertEqual(struct.unpack("!Q", pkt[36:44])[0], 1234567)
        self.assertEqual(pkt[44], 0)
        self.assertEqual(pkt[45:53], bytes.fromhex(LEASE_A))
        expected = hmac.new(PSK, pkt[:-16], hashlib.sha256).digest()[:16]
        self.assertEqual(pkt[53:], expected)
        self.assertEqual(len(pkt[53:]), 16)

        reply = make_probe_v2(SID, LEASE_A, PSK, NONCE_B, ts=1234.567, reply=True)
        self.assertEqual(len(reply), PROBE_V2_LEN)
        self.assertEqual(reply[44], FLAG_REPLY)
        self.assertNotEqual(reply, pkt)
        # Tag changes as well because flags are covered by the HMAC.
        self.assertNotEqual(reply[53:], pkt[53:])

    def test_make_probe_v2_validates_inputs(self) -> None:
        with self.assertRaises(ValueError):
            make_probe_v2(SID, LEASE_A, b"", NONCE_B)
        with self.assertRaises(ValueError):
            make_probe_v2(SID, LEASE_A, None, NONCE_B)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            make_probe_v2("not-hex", LEASE_A, PSK, NONCE_B)
        with self.assertRaises(ValueError):
            make_probe_v2(SID, "too-short", PSK, NONCE_B)
        with self.assertRaises(ValueError):
            make_probe_v2(SID, LEASE_A, PSK, "not-a-nonce")
        with self.assertRaises(ValueError):
            make_probe_v2(SID, LEASE_A, PSK, NONCE_B, ts=-1.0)

    def test_parse_probe_v2_fields(self) -> None:
        pkt = make_probe_v2(SID, LEASE_A, PSK, NONCE_B, ts=1234.567)
        probe = parse_probe_v2(
            pkt, PSK, sid=SID, accepted_nonces={NONCE_A, NONCE_B}, now=1234.567
        )
        self.assertIsNotNone(probe)
        assert probe is not None
        self.assertIsInstance(probe, Probe)
        self.assertEqual(probe.version, 2)
        self.assertEqual(probe.sid, SID)
        self.assertEqual(probe.lease_id, LEASE_A)
        self.assertEqual(probe.nonce, NONCE_B)
        self.assertEqual(probe.ts_ms, 1234567)
        self.assertFalse(probe.reply)
        self.assertEqual(probe.raw, pkt)

        reply_pkt = make_probe_v2(SID, LEASE_A, PSK, NONCE_B, ts=1234.567, reply=True)
        reply = parse_probe_v2(reply_pkt, PSK, now=1234.567)
        self.assertIsNotNone(reply)
        assert reply is not None
        self.assertTrue(reply.reply)

    def test_parse_probe_v2_rejects_tampering(self) -> None:
        pkt = make_probe_v2(SID, LEASE_A, PSK, NONCE_B, ts=1234.567)
        now = 1234.567
        # Flip a byte in each field region; HMAC must catch all of them.
        for index in (4, 20, 36, 44, 45, 53, 68):
            tampered = bytearray(pkt)
            tampered[index] ^= 0x01
            self.assertIsNone(
                parse_probe_v2(bytes(tampered), PSK, now=now), f"index {index}"
            )
        self.assertIsNone(parse_probe_v2(pkt, bytes(reversed(PSK)), now=now))
        self.assertIsNone(parse_probe_v2(pkt[: PROBE_V2_LEN - 1], PSK, now=now))
        self.assertIsNone(parse_probe_v2(pkt + b"\x00", PSK, now=now))
        self.assertIsNone(parse_probe_v2(b"P2P1" + pkt[4:], PSK, now=now))
        self.assertIsNone(parse_probe_v2(b"garbage", PSK, now=now))

        # Valid HMAC but reserved flag bit set -> rejected.
        body = bytearray(pkt[:-16])
        body[44] = 0x02
        bad_flags = bytes(body) + hmac.new(PSK, bytes(body), hashlib.sha256).digest()[:16]
        self.assertIsNone(parse_probe_v2(bad_flags, PSK, now=now))

        # Wrong sid (HMAC valid for the packet itself).
        other_sid = "ff" * 16
        other = make_probe_v2(other_sid, LEASE_A, PSK, NONCE_B, ts=now)
        self.assertIsNotNone(parse_probe_v2(other, PSK, now=now))
        self.assertIsNone(parse_probe_v2(other, PSK, sid=SID, now=now))

    def test_parse_probe_v2_freshness_window(self) -> None:
        now = 1_000_000.0
        cases = (
            (0.0, True),
            (5.0, True),
            (-5.0, True),  # future within tolerance
            (5.5, False),  # stale
            (-5.5, False),  # too far in the future
            (60.0, False),
        )
        for delta, expected in cases:
            pkt = make_probe_v2(SID, LEASE_A, PSK, NONCE_B, ts=now + delta)
            got = parse_probe_v2(pkt, PSK, now=now, freshness=5.0)
            self.assertEqual(got is not None, expected, f"delta={delta}")
        # Custom tighter freshness (avoid float-exact boundary: 0.05 s + eps).
        pkt = make_probe_v2(SID, LEASE_A, PSK, NONCE_B, ts=now)
        self.assertIsNotNone(parse_probe_v2(pkt, PSK, now=now + 0.03, freshness=0.05))
        self.assertIsNone(parse_probe_v2(pkt, PSK, now=now + 0.2, freshness=0.05))

    def test_parse_probe_v2_nonce_filtering(self) -> None:
        now = 1_000_000.0
        pkt = make_probe_v2(SID, LEASE_A, PSK, NONCE_B, ts=now)
        self.assertIsNotNone(parse_probe_v2(pkt, PSK, now=now))
        self.assertIsNotNone(
            parse_probe_v2(pkt, PSK, accepted_nonces={NONCE_A, NONCE_B}, now=now)
        )
        self.assertIsNotNone(
            parse_probe_v2(pkt, PSK, accepted_nonces=NONCE_B, now=now)
        )
        self.assertIsNone(parse_probe_v2(pkt, PSK, accepted_nonces={NONCE_A}, now=now))
        self.assertIsNone(parse_probe_v2(pkt, PSK, accepted_nonces=set(), now=now))

    def test_parse_probe_v2_fails_closed_without_psk(self) -> None:
        now = 1_000_000.0
        pkt = make_probe_v2(SID, LEASE_A, PSK, NONCE_B, ts=now)
        self.assertIsNone(parse_probe_v2(pkt, None, now=now))
        self.assertIsNone(parse_probe_v2(pkt, b"", now=now))
        # Zero tag must never pass v2 authentication.
        zeroed = pkt[:-16] + b"\x00" * 16
        self.assertIsNone(parse_probe_v2(zeroed, None, now=now))
        self.assertIsNone(parse_probe_v2(zeroed, PSK, now=now))


class V1CompatTests(unittest.TestCase):
    def test_v1_roundtrip_and_zero_tag(self) -> None:
        pkt = make_probe(SID, LEASE_A, None)
        self.assertEqual(len(pkt), PROBE_LEN)
        self.assertEqual(PROBE_LEN, 36)
        self.assertTrue(pkt.startswith(MAGIC))
        self.assertEqual(pkt[28:], b"\x00" * 8)
        self.assertEqual(parse_probe(pkt, None), (SID, LEASE_A))
        # A zero-tag packet is not valid when a real PSK is expected.
        self.assertIsNone(parse_probe(pkt, PSK))

        signed = make_probe(SID, LEASE_A, PSK)
        self.assertEqual(len(signed), 36)
        self.assertEqual(parse_probe(signed, PSK), (SID, LEASE_A))
        self.assertEqual(parse_probe(signed, None), (SID, LEASE_A))
        tampered = bytearray(signed)
        tampered[-1] ^= 0x01
        self.assertIsNone(parse_probe(bytes(tampered), PSK))

    def test_parse_probe_packet_autodetects_versions(self) -> None:
        now = 1_000_000.0
        v1 = make_probe(SID, LEASE_A, PSK)
        v2 = make_probe_v2(SID, LEASE_A, PSK, NONCE_B, ts=now)

        p1 = parse_probe_packet(v1, PSK)
        self.assertIsNotNone(p1)
        assert p1 is not None
        self.assertEqual(p1.version, 1)
        self.assertEqual(p1.sid, SID)
        self.assertEqual(p1.lease_id, LEASE_A)
        self.assertIsNone(p1.ts_ms)
        self.assertEqual(p1.raw, v1)

        p2 = parse_probe_packet(
            v2, PSK, sid=SID, accepted_nonces={NONCE_B}, now=now
        )
        self.assertIsNotNone(p2)
        assert p2 is not None
        self.assertEqual(p2.version, 2)
        self.assertEqual(p2.nonce, NONCE_B)

        # sid filter works for both formats.
        self.assertIsNone(parse_probe_packet(v1, PSK, sid="ff" * 16))
        self.assertIsNone(parse_probe_packet(v2, PSK, sid="ff" * 16, now=now))
        # v2 checks are applied when auto-detected.
        self.assertIsNone(parse_probe_packet(v2, PSK, accepted_nonces={NONCE_A}, now=now))
        self.assertIsNone(parse_probe_packet(v2, PSK, now=now + 10.0))
        # Nonce mode rejects legacy v1 packets (no nonce to bind).
        self.assertIsNone(parse_probe_packet(v1, PSK, accepted_nonces={NONCE_B}))
        self.assertIsNone(parse_probe_packet(b"not-p1", PSK))
        self.assertIsNone(parse_probe_packet(b"", PSK))

    def test_is_probe_packet(self) -> None:
        self.assertTrue(is_probe_packet(make_probe(SID, LEASE_A, None)))
        self.assertTrue(is_probe_packet(make_probe_v2(SID, LEASE_A, PSK, NONCE_A)))
        self.assertFalse(is_probe_packet(b"\xc1\x00\x00\x00" + b"x" * 100))
        self.assertFalse(is_probe_packet(b"P2P"))
        self.assertFalse(is_probe_packet(b""))

    def test_legacy_guard_only_accepts_v1(self) -> None:
        guard = ProbeGuard(PSK, SID, lease_id=LEASE_A, rate_limit=0.5, stats={})
        self.assertFalse(guard.is_v2)
        self.assertTrue(guard.can_send)
        peer = ("127.0.0.1", 4000)
        other = ("127.0.0.1", 4001)
        v1 = make_probe(SID, LEASE_A, PSK)
        self.assertIsNotNone(guard.make_probe())
        self.assertEqual(guard.stats["sent"], 1)

        decision = guard.on_datagram(v1, peer, now=1000.0)
        self.assertIsNotNone(decision)
        assert decision is not None
        self.assertEqual(decision.kind, "probe")
        self.assertEqual(decision.peer, peer)
        self.assertEqual(decision.probe.version, 1)
        self.assertEqual(decision.echo, v1)  # legacy echo = original datagram
        self.assertEqual(guard.stats["accepted"], 1)
        self.assertEqual(guard.stats["echoed"], 1)
        self.assertEqual(guard.stats["duplicates"], 0)

        # Same v1 packet from the same address inside the rate-limit window:
        # accepted again (v1 has no replay protection) but not echoed.
        again = guard.on_datagram(v1, peer, now=1000.1)
        self.assertIsNotNone(again)
        assert again is not None
        self.assertIsNone(again.echo)
        self.assertEqual(guard.stats["accepted"], 2)
        self.assertEqual(guard.stats["echoed"], 1)
        self.assertEqual(guard.stats["duplicates"], 0)

        # Rate limit is per address.
        other_decision = guard.on_datagram(v1, other, now=1000.15)
        self.assertIsNotNone(other_decision)
        assert other_decision is not None
        self.assertEqual(other_decision.echo, v1)
        self.assertEqual(guard.stats["echoed"], 2)

        # v2 packets are rejected in legacy mode.
        v2 = make_probe_v2(SID, LEASE_A, PSK, NONCE_A, ts=1000.0)
        self.assertIsNone(guard.on_datagram(v2, peer, now=1000.2))
        self.assertEqual(guard.stats["rejected"], 1)
        self.assertEqual(guard.last_reject, "version")

        # Bad v1 HMAC is rejected.
        bad = bytearray(v1)
        bad[-1] ^= 0x01
        self.assertIsNone(guard.on_datagram(bytes(bad), peer, now=1000.3))
        self.assertEqual(guard.stats["rejected"], 2)
        self.assertEqual(guard.last_reject, "tag")

    def test_legacy_guard_without_psk(self) -> None:
        guard = ProbeGuard(None, SID, lease_id=LEASE_A, stats={})
        v1 = make_probe(SID, LEASE_A, None)
        decision = guard.on_datagram(v1, ("127.0.0.1", 5000), now=1000.0)
        self.assertIsNotNone(decision)
        assert decision is not None
        self.assertEqual(decision.echo, v1)
        self.assertEqual(guard.stats["accepted"], 1)
        self.assertEqual(guard.stats["echoed"], 1)


class ProbeGuardV2Tests(unittest.TestCase):
    def _guard(self, **kwargs):
        defaults = dict(
            my_nonce=NONCE_A,
            peer_nonce=NONCE_B,
            freshness=5.0,
            rate_limit=0.5,
            lease_id=LEASE_A,
            stats={},
        )
        defaults.update(kwargs)
        return ProbeGuard(PSK, SID, **defaults)

    def test_mode_and_nonce_sets(self) -> None:
        g = self._guard()
        self.assertTrue(g.is_v2)
        self.assertTrue(g.can_send)
        self.assertEqual(g.accepted_nonces, {NONCE_A, NONCE_B})

        g_a = ProbeGuard(PSK, SID, my_nonce=NONCE_A, peer_nonce="", stats={})
        self.assertTrue(g_a.is_v2)
        self.assertFalse(g_a.can_send)
        self.assertEqual(g_a.accepted_nonces, {NONCE_A})
        self.assertIsNone(g_a.make_probe())
        self.assertEqual(g_a.stats["sent"], 0)

        g_b = ProbeGuard(PSK, SID, my_nonce="", peer_nonce=NONCE_B, stats={})
        self.assertTrue(g_b.is_v2)
        self.assertEqual(g_b.accepted_nonces, {NONCE_B})

    def test_v2_guard_requires_psk(self) -> None:
        with self.assertRaises(ValueError):
            ProbeGuard(None, SID, my_nonce=NONCE_A, peer_nonce=NONCE_B)
        with self.assertRaises(ValueError):
            ProbeGuard(b"", SID, my_nonce=NONCE_A)
        with self.assertRaises(ValueError):
            ProbeGuard(PSK, "not-hex", my_nonce=NONCE_A)
        with self.assertRaises(ValueError):
            ProbeGuard(PSK, SID, my_nonce="short")

    def test_make_probe_uses_peer_nonce_and_fresh_ts(self) -> None:
        g = self._guard()
        p1 = g.make_probe(now=1000.0)
        p2 = g.make_probe(now=1000.2)
        self.assertIsNotNone(p1)
        self.assertIsNotNone(p2)
        assert p1 is not None and p2 is not None
        self.assertNotEqual(p1, p2)
        self.assertEqual(g.stats["sent"], 2)
        parsed = parse_probe_v2(p1, PSK, sid=SID, accepted_nonces={NONCE_B}, now=1000.0)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed.nonce, NONCE_B)  # probes carry the peer's nonce
        self.assertEqual(parsed.lease_id, LEASE_A)
        self.assertFalse(parsed.reply)
        parsed2 = parse_probe_v2(p2, PSK, now=1000.2)
        self.assertIsNotNone(parsed2)
        assert parsed2 is not None
        self.assertEqual(parsed2.ts_ms, 1000200)

        reply = g.make_probe(reply=True, now=1000.0)
        self.assertIsNotNone(reply)
        assert reply is not None
        parsed_reply = parse_probe_v2(reply, PSK, now=1000.0)
        self.assertIsNotNone(parsed_reply)
        assert parsed_reply is not None
        self.assertTrue(parsed_reply.reply)
        self.assertEqual(parsed_reply.nonce, NONCE_A)  # replies carry our nonce
        self.assertEqual(g.stats["sent"], 2)  # replies are not probes sent

    def test_echo_is_fresh_reply_with_same_nonce_and_lease(self) -> None:
        g = self._guard()
        peer = ("127.0.0.1", 6000)
        probe = make_probe_v2(SID, LEASE_B, PSK, NONCE_A, ts=1000.0)
        decision = g.on_datagram(probe, peer, now=1000.0)
        self.assertIsNotNone(decision)
        assert decision is not None
        self.assertIsInstance(decision, ProbeDecision)
        self.assertEqual(decision.kind, "probe")
        self.assertEqual(decision.peer, peer)
        self.assertEqual(decision.probe.version, 2)
        self.assertEqual(decision.probe.nonce, NONCE_A)
        self.assertIsNotNone(decision.echo)
        assert decision.echo is not None
        self.assertNotEqual(decision.echo, probe)
        echo = parse_probe_v2(
            decision.echo,
            PSK,
            sid=SID,
            accepted_nonces={NONCE_A, NONCE_B},
            freshness=5.0,
            now=1000.0,
        )
        self.assertIsNotNone(echo)
        assert echo is not None
        self.assertTrue(echo.reply)
        self.assertEqual(echo.nonce, NONCE_A)
        self.assertEqual(echo.lease_id, LEASE_B)  # lease echoed as observed
        self.assertEqual(echo.ts_ms, 1000000)
        self.assertEqual(g.stats["received"], 1)
        self.assertEqual(g.stats["accepted"], 1)
        self.assertEqual(g.stats["echoed"], 1)

    def test_reply_is_never_echoed(self) -> None:
        g = self._guard()
        peer = ("127.0.0.1", 6001)
        reply = make_probe_v2(SID, LEASE_B, PSK, NONCE_A, ts=1000.0, reply=True)
        decision = g.on_datagram(reply, peer, now=1000.0)
        self.assertIsNotNone(decision)
        assert decision is not None
        self.assertEqual(decision.kind, "reply")
        self.assertTrue(decision.probe.reply)
        self.assertIsNone(decision.echo)
        self.assertEqual(g.stats["accepted"], 1)
        self.assertEqual(g.stats["echoed"], 0)
        # Replaying the same reply is a duplicate.
        self.assertIsNone(g.on_datagram(reply, peer, now=1000.1))
        self.assertEqual(g.stats["duplicates"], 1)
        self.assertEqual(g.stats["echoed"], 0)

    def test_replay_dedup(self) -> None:
        g = self._guard()
        peer = ("127.0.0.1", 6002)
        probe = make_probe_v2(SID, LEASE_B, PSK, NONCE_A, ts=1000.0)
        self.assertIsNotNone(g.on_datagram(probe, peer, now=1000.0))
        self.assertIsNone(g.on_datagram(probe, peer, now=1000.1))
        self.assertEqual(g.stats["duplicates"], 1)
        self.assertEqual(g.stats["rejected"], 0)
        self.assertEqual(g.last_reject, "duplicate")
        # Same raw bytes replayed from another source address is still a replay.
        self.assertIsNone(g.on_datagram(probe, ("127.0.0.1", 6003), now=1000.2))
        self.assertEqual(g.stats["duplicates"], 2)
        # A fresh probe (new ts) with the same nonce is accepted.
        fresh = make_probe_v2(SID, LEASE_B, PSK, NONCE_A, ts=1000.3)
        self.assertIsNotNone(g.on_datagram(fresh, peer, now=1000.3))
        self.assertEqual(g.stats["accepted"], 2)
        self.assertEqual(g.stats["duplicates"], 2)
        self.assertEqual(g.stats["received"], 4)

    def test_echo_rate_limit_per_address(self) -> None:
        g = self._guard(rate_limit=0.5)
        peer = ("127.0.0.1", 7000)
        other = ("127.0.0.1", 7001)
        echo_flags = []
        for i in range(3):
            t = 1000.0 + 0.01 * i
            probe = make_probe_v2(SID, LEASE_B, PSK, NONCE_A, ts=t)
            decision = g.on_datagram(probe, peer, now=t)
            self.assertIsNotNone(decision)
            assert decision is not None
            echo_flags.append(decision.echo is not None)
        self.assertEqual(echo_flags, [True, False, False])
        self.assertEqual(g.stats["accepted"], 3)
        self.assertEqual(g.stats["echoed"], 1)
        self.assertEqual(g.stats["duplicates"], 0)

        # A different source address has its own bucket.
        probe_other = make_probe_v2(SID, LEASE_B, PSK, NONCE_A, ts=1000.05)
        d_other = g.on_datagram(probe_other, other, now=1000.05)
        self.assertIsNotNone(d_other)
        assert d_other is not None
        self.assertIsNotNone(d_other.echo)
        self.assertEqual(g.stats["echoed"], 2)

        # After rate_limit seconds the first address is echoed again.
        later = make_probe_v2(SID, LEASE_B, PSK, NONCE_A, ts=1000.61)
        d_later = g.on_datagram(later, peer, now=1000.61)
        self.assertIsNotNone(d_later)
        assert d_later is not None
        self.assertIsNotNone(d_later.echo)
        self.assertEqual(g.stats["echoed"], 3)

    def test_rate_limit_zero_echoes_everything(self) -> None:
        g = self._guard(rate_limit=0.0)
        peer = ("127.0.0.1", 7100)
        for i in range(3):
            t = 1000.0 + 0.001 * i
            probe = make_probe_v2(SID, LEASE_B, PSK, NONCE_A, ts=t)
            decision = g.on_datagram(probe, peer, now=t)
            assert decision is not None
            self.assertIsNotNone(decision.echo)
        self.assertEqual(g.stats["echoed"], 3)

    def test_rejections_are_counted_and_not_echoed(self) -> None:
        g = self._guard(rate_limit=0.0)
        peer = ("127.0.0.1", 7200)
        now = 1000.0

        # Wrong nonce (fresh, valid HMAC, valid sid).
        wrong_nonce = make_probe_v2(SID, LEASE_B, PSK, "ff" * 16, ts=now)
        self.assertIsNone(g.on_datagram(wrong_nonce, peer, now=now))
        self.assertEqual(g.last_reject, "nonce")

        # Stale packet.
        stale = make_probe_v2(SID, LEASE_B, PSK, NONCE_A, ts=now - 30.0)
        self.assertIsNone(g.on_datagram(stale, peer, now=now))
        self.assertEqual(g.last_reject, "freshness")

        # Forged tag.
        forged = bytearray(make_probe_v2(SID, LEASE_B, PSK, NONCE_A, ts=now))
        forged[-1] ^= 0x01
        self.assertIsNone(g.on_datagram(bytes(forged), peer, now=now))
        self.assertEqual(g.last_reject, "tag")

        # Wrong sid.
        other_sid = "ff" * 16
        wrong_sid = make_probe_v2(other_sid, LEASE_B, PSK, NONCE_A, ts=now)
        self.assertIsNone(g.on_datagram(wrong_sid, peer, now=now))
        self.assertEqual(g.last_reject, "sid")

        # Legacy v1 packet in v2 mode.
        self.assertIsNone(g.on_datagram(make_probe(SID, LEASE_A, PSK), peer, now=now))
        self.assertEqual(g.last_reject, "version")

        # Reserved flag bit with valid HMAC.
        body = bytearray(make_probe_v2(SID, LEASE_B, PSK, NONCE_A, ts=now)[:-16])
        body[44] = 0x80
        bad_flags = bytes(body) + hmac.new(PSK, bytes(body), hashlib.sha256).digest()[:16]
        self.assertIsNone(g.on_datagram(bad_flags, peer, now=now))
        self.assertEqual(g.last_reject, "flags")

        self.assertEqual(g.stats["received"], 6)
        self.assertEqual(g.stats["accepted"], 0)
        self.assertEqual(g.stats["echoed"], 0)
        self.assertEqual(g.stats["rejected"], 6)
        self.assertEqual(g.stats["duplicates"], 0)
        # No echo was ever produced.
        ready, _, _ = select.select([], [], [], 0)
        self.assertEqual(ready, [])

    def test_guard_parses_via_public_entry_point(self) -> None:
        """T00's P1 meter wraps ``parse_probe_packet``/``parse_probe``; the
        guard routes P1 parsing through ``parse_probe_packet`` so session-phase
        datagrams are visible to that instrumentation (and QUIC is not)."""
        import p2p.punch as punch_mod

        calls: list[bytes] = []
        original = punch_mod.parse_probe_packet

        def spy(data, *args, **kwargs):
            calls.append(bytes(data))
            return original(data, *args, **kwargs)

        punch_mod.parse_probe_packet = spy  # type: ignore[assignment]
        try:
            g = self._guard(rate_limit=0.0)
            peer = ("127.0.0.1", 9500)
            probe = make_probe_v2(SID, LEASE_B, PSK, NONCE_A, ts=1000.0)
            self.assertIsNotNone(g.on_datagram(probe, peer, now=1000.0))
            self.assertEqual(calls, [probe])

            tampered = bytearray(probe)
            tampered[-1] ^= 0x01
            self.assertIsNone(g.on_datagram(bytes(tampered), peer, now=1000.0))
            self.assertEqual(len(calls), 2)

            # QUIC datagrams bypass the P1 parser entirely.
            self.assertIsNone(g.on_datagram(b"\xc0\x00\x00\x00" + b"x" * 40, peer))
            self.assertEqual(len(calls), 2)

            # Legacy v1 guards also parse through the same public entry point.
            g1 = ProbeGuard(PSK, SID, lease_id=LEASE_A)
            v1 = make_probe(SID, LEASE_A, PSK)
            self.assertIsNotNone(g1.on_datagram(v1, ("127.0.0.1", 9501), now=1000.0))
            self.assertEqual(len(calls), 3)
            self.assertEqual(calls[-1], v1)
        finally:
            punch_mod.parse_probe_packet = original  # type: ignore[assignment]

    def test_non_p1_datagrams_are_ignored_silently(self) -> None:
        stats: dict = {"custom": 7}
        g = self._guard(stats=stats)
        before = dict(stats)
        for data in (b"\xc1\x00\x00\x00" + b"x" * 64, b"QUIC", b"P2P", b""):
            self.assertIsNone(g.on_datagram(data, ("127.0.0.1", 8000), now=1000.0))
        self.assertEqual(stats, before)
        self.assertEqual(g.last_reject, "")

    def test_stats_invariant_and_in_place_dict(self) -> None:
        stats: dict = {"custom": 7}
        g = self._guard(stats=stats)
        self.assertIs(g.stats, stats)
        self.assertEqual(stats["custom"], 7)
        for key in STATS_KEYS:
            self.assertIn(key, stats)

        peer = ("127.0.0.1", 8100)
        now = 1000.0
        self.assertIsNotNone(
            g.on_datagram(make_probe_v2(SID, LEASE_B, PSK, NONCE_A, ts=now), peer, now=now)
        )
        self.assertIsNone(
            g.on_datagram(make_probe_v2(SID, LEASE_B, PSK, NONCE_A, ts=now), peer, now=now)
        )  # replay
        self.assertIsNone(
            g.on_datagram(make_probe_v2(SID, LEASE_B, PSK, NONCE_A, ts=now - 60), peer, now=now)
        )  # stale
        self.assertIsNone(
            g.on_datagram(make_probe_v2(SID, LEASE_B, PSK, "cc" * 16, ts=now), peer, now=now)
        )  # wrong nonce
        self.assertIsNone(
            g.on_datagram(make_probe(SID, LEASE_A, PSK), peer, now=now)
        )  # v1
        self.assertEqual(stats["custom"], 7)
        self.assertEqual(
            stats["received"],
            stats["accepted"] + stats["rejected"] + stats["duplicates"],
        )
        self.assertEqual(stats["received"], 5)
        self.assertEqual(stats["accepted"], 1)
        self.assertEqual(stats["duplicates"], 1)
        self.assertEqual(stats["rejected"], 3)

    def test_early_probe_listener_flow(self) -> None:
        """Initiator early guard: no lease, only my_nonce, echoes fresh replies."""
        guard_a = ProbeGuard(
            PSK,
            SID,
            my_nonce=NONCE_A,
            peer_nonce="",
            freshness=5.0,
            rate_limit=0.5,
            stats={},
        )
        self.assertTrue(guard_a.is_v2)
        self.assertFalse(guard_a.can_send)
        peer = ("127.0.0.1", 9000)
        now = 1000.0
        # Responder B probes A using A's advertised nonce (B has peer_nonce=A).
        probe = make_probe_v2(SID, LEASE_B, PSK, NONCE_A, ts=now)
        decision = guard_a.on_datagram(probe, peer, now=now)
        self.assertIsNotNone(decision)
        assert decision is not None
        self.assertEqual(decision.kind, "probe")
        self.assertEqual(decision.probe.version, 2)
        self.assertFalse(decision.probe.reply)
        self.assertEqual(decision.probe.nonce, NONCE_A)
        self.assertIsNotNone(decision.echo)
        assert decision.echo is not None

        # Responder's guard (B) accepts A's echo as a reply and never echoes it.
        guard_b = ProbeGuard(
            PSK,
            SID,
            my_nonce=NONCE_B,
            peer_nonce=NONCE_A,
            freshness=5.0,
            rate_limit=0.5,
            lease_id=LEASE_B,
            stats={},
        )
        b_decision = guard_b.on_datagram(decision.echo, ("127.0.0.1", 9001), now=now)
        self.assertIsNotNone(b_decision)
        assert b_decision is not None
        self.assertEqual(b_decision.kind, "reply")
        self.assertTrue(b_decision.probe.reply)
        self.assertEqual(b_decision.probe.nonce, NONCE_A)
        self.assertIsNone(b_decision.echo)
        self.assertEqual(guard_b.stats["accepted"], 1)
        self.assertEqual(guard_b.stats["echoed"], 0)

        # A legacy v1 probe cannot trigger the early path.
        self.assertIsNone(
            guard_a.on_datagram(make_probe(SID, LEASE_B, PSK), peer, now=now)
        )
        self.assertEqual(guard_a.stats["rejected"], 1)
        self.assertEqual(guard_a.stats["echoed"], 1)

        # A reply addressed to A is accepted but never echoed.
        reply_to_a = make_probe_v2(SID, LEASE_B, PSK, NONCE_A, ts=now + 0.1, reply=True)
        d_reply = guard_a.on_datagram(reply_to_a, peer, now=now + 0.1)
        self.assertIsNotNone(d_reply)
        assert d_reply is not None
        self.assertEqual(d_reply.kind, "reply")
        self.assertIsNone(d_reply.echo)
        self.assertEqual(guard_a.stats["echoed"], 1)


class PunchV2Tests(unittest.TestCase):
    def test_v2_two_socket_punch(self) -> None:
        a = bind_udp("127.0.0.1", 0)
        b = bind_udp("127.0.0.1", 0)
        try:
            a_addr = a.getsockname()
            b_addr = b.getsockname()
            results: dict[str, object] = {}
            stats: dict[str, dict] = {"a": {}, "b": {}}
            loggers = {"a": _FakeLogger(), "b": _FakeLogger()}

            def run(key, sock, peer, my_nonce, peer_nonce, lease):
                results[key] = punch(
                    sock,
                    [peer],
                    SID,
                    lease,
                    psk=PSK,
                    interval=0.05,
                    window=2.0,
                    logger=loggers[key],
                    my_nonce=my_nonce,
                    peer_nonce=peer_nonce,
                    stats=stats[key],
                )

            t1 = threading.Thread(
                target=run,
                args=("a", a, b_addr, NONCE_A, NONCE_B, LEASE_A),
                daemon=True,
            )
            t2 = threading.Thread(
                target=run,
                args=("b", b, a_addr, NONCE_B, NONCE_A, LEASE_B),
                daemon=True,
            )
            t1.start()
            t2.start()
            t1.join(5.0)
            t2.join(5.0)

            self.assertEqual(results.get("a"), b_addr)
            self.assertEqual(results.get("b"), a_addr)
            for key in ("a", "b"):
                self.assertGreaterEqual(stats[key]["sent"], 1)
                self.assertGreaterEqual(stats[key]["accepted"], 1)
                self.assertGreaterEqual(stats[key]["received"], 1)
                self.assertEqual(
                    stats[key]["received"],
                    stats[key]["accepted"]
                    + stats[key]["rejected"]
                    + stats[key]["duplicates"],
                )
                self.assertLess(stats[key]["received"], 20)
                self.assertIn("PUNCH_TX", loggers[key].names())
                self.assertIn("PUNCH_RX", loggers[key].names())
                self.assertEqual(loggers[key].by_name("PUNCH_TX")[0]["p1_version"], 2)
                self.assertEqual(loggers[key].by_name("PUNCH_RX")[0]["p1_version"], 2)

            # Nothing keeps echoing after both loops returned.
            time.sleep(0.15)
            self.assertLess(len(_drain(a, 0.05)) + len(_drain(b, 0.05)), 20)
        finally:
            a.close()
            b.close()

    def test_v1_psk_two_socket_punch(self) -> None:
        a = bind_udp("127.0.0.1", 0)
        b = bind_udp("127.0.0.1", 0)
        try:
            a_addr = a.getsockname()
            b_addr = b.getsockname()
            results: dict[str, object] = {}
            stats: dict[str, dict] = {"a": {}, "b": {}}
            logger = _FakeLogger()

            def run(key, sock, peer, lease):
                results[key] = punch(
                    sock,
                    [peer],
                    SID,
                    lease,
                    psk=PSK,
                    interval=0.05,
                    window=2.0,
                    logger=logger,
                    stats=stats[key],
                )

            t1 = threading.Thread(target=run, args=("a", a, b_addr, LEASE_A), daemon=True)
            t2 = threading.Thread(target=run, args=("b", b, a_addr, LEASE_B), daemon=True)
            t1.start()
            t2.start()
            t1.join(5.0)
            t2.join(5.0)
            self.assertEqual(results.get("a"), b_addr)
            self.assertEqual(results.get("b"), a_addr)
            for key in ("a", "b"):
                self.assertGreaterEqual(stats[key]["sent"], 1)
                self.assertGreaterEqual(stats[key]["accepted"], 1)
            self.assertEqual(logger.by_name("PUNCH_TX")[0]["p1_version"], 1)
            self.assertEqual(logger.by_name("PUNCH_RX")[0]["p1_version"], 1)
        finally:
            a.close()
            b.close()

    def test_v2_listen_only_replies_and_returns(self) -> None:
        listener = bind_udp("127.0.0.1", 0)
        sender = bind_udp("127.0.0.1", 0)
        try:
            listener_addr = listener.getsockname()
            sender_addr = sender.getsockname()
            out: dict[str, object] = {}
            stats: dict = {}
            log = _FakeLogger()

            def run():
                out["addr"] = punch(
                    listener,
                    [],  # empty -> listen-only
                    SID,
                    LEASE_A,
                    psk=PSK,
                    window=2.0,
                    logger=log,
                    my_nonce=NONCE_A,
                    peer_nonce="",
                    stats=stats,
                )

            t = threading.Thread(target=run, daemon=True)
            t.start()
            time.sleep(0.1)
            probe = make_probe_v2(SID, LEASE_B, PSK, NONCE_A, ts=time.time())
            sender.sendto(probe, listener_addr)
            sender.settimeout(1.5)
            data, addr = sender.recvfrom(2048)
            reply = parse_probe_v2(data, PSK, freshness=5.0)
            self.assertIsNotNone(reply)
            assert reply is not None
            self.assertTrue(reply.reply)
            self.assertEqual(reply.nonce, NONCE_A)
            self.assertEqual(reply.lease_id, LEASE_B)
            self.assertEqual(addr, listener_addr)
            t.join(3.0)
            self.assertEqual(out.get("addr"), sender_addr)
            self.assertEqual(stats["sent"], 0)  # nothing to send in listen-only
            self.assertEqual(stats["received"], 1)
            self.assertEqual(stats["accepted"], 1)
            self.assertEqual(stats["echoed"], 1)
            tx = log.by_name("PUNCH_TX")[0]
            self.assertEqual(tx["p1_version"], 2)
            self.assertTrue(tx["listen_only"])
            self.assertIn("PUNCH_RX", log.names())
        finally:
            listener.close()
            sender.close()

    def test_v1_listen_only_echoes_original(self) -> None:
        listener = bind_udp("127.0.0.1", 0)
        sender = bind_udp("127.0.0.1", 0)
        try:
            listener_addr = listener.getsockname()
            sender_addr = sender.getsockname()
            out: dict[str, object] = {}
            stats: dict = {}

            def run():
                out["addr"] = punch(
                    listener,
                    (),
                    SID,
                    LEASE_A,
                    psk=None,
                    window=2.0,
                    stats=stats,
                )

            t = threading.Thread(target=run, daemon=True)
            t.start()
            time.sleep(0.1)
            probe = make_probe(SID, LEASE_B, None)
            sender.sendto(probe, listener_addr)
            sender.settimeout(1.5)
            data, addr = sender.recvfrom(2048)
            self.assertEqual(data, probe)
            self.assertEqual(addr, listener_addr)
            t.join(3.0)
            self.assertEqual(out.get("addr"), sender_addr)
            self.assertEqual(stats["received"], 1)
            self.assertEqual(stats["accepted"], 1)
            self.assertEqual(stats["echoed"], 1)
        finally:
            listener.close()
            sender.close()

    def test_v2_without_peer_nonce_is_listen_only(self) -> None:
        """Even with peer_addrs, v2 needs peer_nonce to send a probe."""
        listener = bind_udp("127.0.0.1", 0)
        sender = bind_udp("127.0.0.1", 0)
        try:
            listener_addr = listener.getsockname()
            sender_addr = sender.getsockname()
            out: dict[str, object] = {}
            stats: dict = {}

            def run():
                out["addr"] = punch(
                    listener,
                    [sender_addr],
                    SID,
                    LEASE_A,
                    psk=PSK,
                    window=1.5,
                    my_nonce=NONCE_A,
                    peer_nonce="",
                    stats=stats,
                )

            t = threading.Thread(target=run, daemon=True)
            t.start()
            time.sleep(0.2)
            # Listener must not have transmitted anything yet.
            ready, _, _ = select.select([sender], [], [], 0.05)
            self.assertEqual(ready, [])
            sender.sendto(
                make_probe_v2(SID, LEASE_B, PSK, NONCE_A, ts=time.time()), listener_addr
            )
            sender.settimeout(1.0)
            data, _addr = sender.recvfrom(2048)
            self.assertTrue(parse_probe_v2(data, PSK).reply)
            t.join(3.0)
            self.assertEqual(out.get("addr"), sender_addr)
            self.assertEqual(stats["sent"], 0)
        finally:
            listener.close()
            sender.close()

    def test_reject_then_accept_logs_rejections(self) -> None:
        listener = bind_udp("127.0.0.1", 0)
        sender = bind_udp("127.0.0.1", 0)
        try:
            listener_addr = listener.getsockname()
            sender_addr = sender.getsockname()
            out: dict[str, object] = {}
            stats: dict = {}
            log = _FakeLogger()

            def run():
                out["addr"] = punch(
                    listener,
                    [],
                    SID,
                    LEASE_A,
                    psk=PSK,
                    window=2.0,
                    logger=log,
                    my_nonce=NONCE_A,
                    peer_nonce=NONCE_B,
                    stats=stats,
                )

            t = threading.Thread(target=run, daemon=True)
            t.start()
            time.sleep(0.1)
            now = time.time()
            bad_packets = [
                make_probe_v2(SID, LEASE_B, PSK, NONCE_A, ts=now - 30.0),  # stale
                make_probe_v2(SID, LEASE_B, PSK, "ff" * 16, ts=now),  # wrong nonce
                make_probe(SID, LEASE_B, PSK),  # legacy v1 in v2 mode
            ]
            forged = bytearray(make_probe_v2(SID, LEASE_B, PSK, NONCE_A, ts=now))
            forged[-1] ^= 0x01
            bad_packets.append(bytes(forged))  # bad tag
            for pkt in bad_packets:
                sender.sendto(pkt, listener_addr)
                time.sleep(0.03)
            valid = make_probe_v2(SID, LEASE_B, PSK, NONCE_A, ts=time.time())
            sender.sendto(valid, listener_addr)
            sender.settimeout(1.5)
            data, _addr = sender.recvfrom(2048)
            reply = parse_probe_v2(data, PSK)
            self.assertIsNotNone(reply)
            assert reply is not None
            self.assertTrue(reply.reply)
            t.join(3.0)
            self.assertEqual(out.get("addr"), sender_addr)
            self.assertEqual(stats["accepted"], 1)
            self.assertEqual(stats["echoed"], 1)
            self.assertGreaterEqual(stats["rejected"], 4)
            self.assertEqual(stats["duplicates"], 0)
            reasons = {p["reason"] for p in log.by_name("P1_REJECT")}
            self.assertTrue({"freshness", "nonce", "version", "tag"} <= reasons, reasons)
            self.assertEqual(log.by_name("PUNCH_RX")[0]["p1_version"], 2)
            self.assertTrue(log.by_name("PUNCH_RX")[0]["reply"] is False)
            self.assertEqual(
                stats["received"],
                stats["accepted"] + stats["rejected"] + stats["duplicates"],
            )
        finally:
            listener.close()
            sender.close()

    def test_reply_packet_is_accepted_but_never_echoed(self) -> None:
        listener = bind_udp("127.0.0.1", 0)
        sender = bind_udp("127.0.0.1", 0)
        try:
            listener_addr = listener.getsockname()
            sender_addr = sender.getsockname()
            out: dict[str, object] = {}
            stats: dict = {}

            def run():
                out["addr"] = punch(
                    listener,
                    [],
                    SID,
                    LEASE_A,
                    psk=PSK,
                    window=1.5,
                    my_nonce=NONCE_A,
                    peer_nonce=NONCE_B,
                    stats=stats,
                )

            t = threading.Thread(target=run, daemon=True)
            t.start()
            time.sleep(0.1)
            reply = make_probe_v2(
                SID, LEASE_B, PSK, NONCE_A, ts=time.time(), reply=True
            )
            sender.sendto(reply, listener_addr)
            t.join(3.0)
            self.assertEqual(out.get("addr"), sender_addr)
            self.assertEqual(stats["accepted"], 1)
            self.assertEqual(stats["echoed"], 0)
            # No echo was sent back to the sender.
            sender.settimeout(0.25)
            with self.assertRaises(OSError):
                sender.recvfrom(2048)
        finally:
            listener.close()
            sender.close()

    def test_punch_drains_queued_p1_but_preserves_non_p1(self) -> None:
        """Leftover P1s are handled in the punch phase; chat data is left alone."""
        listener = bind_udp("127.0.0.1", 0)
        sender = bind_udp("127.0.0.1", 0)
        try:
            listener_addr = listener.getsockname()
            sender_addr = sender.getsockname()
            now = time.time()
            probe1 = make_probe_v2(SID, LEASE_B, PSK, NONCE_A, ts=now)
            stale = make_probe_v2(SID, LEASE_B, PSK, NONCE_A, ts=now - 30.0)
            probe2 = make_probe_v2(SID, LEASE_B, PSK, NONCE_A, ts=now + 0.001)
            data_frame = b"DATA keep-me-for-chat"
            sender.sendto(probe1, listener_addr)
            sender.sendto(probe1, listener_addr)  # replay
            sender.sendto(stale, listener_addr)  # expired
            sender.sendto(probe2, listener_addr)  # fresh, rate-limited echo
            sender.sendto(data_frame, listener_addr)  # non-P1: must survive
            time.sleep(0.02)

            stats: dict = {}
            result = punch(
                listener,
                [],
                SID,
                LEASE_A,
                psk=PSK,
                window=1.0,
                my_nonce=NONCE_A,
                peer_nonce=NONCE_B,
                stats=stats,
            )
            self.assertEqual(result, sender_addr)
            self.assertEqual(stats["sent"], 0)
            self.assertEqual(stats["received"], 4)
            self.assertEqual(stats["accepted"], 2)
            self.assertEqual(stats["echoed"], 1)
            self.assertEqual(stats["duplicates"], 1)
            self.assertEqual(stats["rejected"], 1)

            # The non-P1 datagram is still queued for the caller (chat loop).
            ready, _, _ = select.select([listener], [], [], 0.5)
            self.assertTrue(ready)
            data, addr = listener.recvfrom(2048)
            self.assertEqual(data, data_frame)
            self.assertEqual(addr, sender_addr)

            # Exactly one echo reply went back (rate limit suppressed the 2nd).
            replies = _drain(sender, 0.15)
            self.assertEqual(len(replies), 1, replies)
            echo = parse_probe_v2(replies[0], PSK)
            self.assertIsNotNone(echo)
            assert echo is not None
            self.assertTrue(echo.reply)
            self.assertEqual(echo.nonce, NONCE_A)
            time.sleep(0.15)
            self.assertEqual(_drain(sender, 0.05), [])
        finally:
            listener.close()
            sender.close()

    def test_avoid_ignores_self_source(self) -> None:
        listener = bind_udp("127.0.0.1", 0)
        sender = bind_udp("127.0.0.1", 0)
        try:
            listener_addr = listener.getsockname()
            sender_addr = sender.getsockname()
            stats: dict = {}
            result = {}

            def run():
                result["addr"] = punch(
                    listener,
                    [],
                    SID,
                    LEASE_A,
                    psk=PSK,
                    window=0.4,
                    avoid={sender_addr},
                    my_nonce=NONCE_A,
                    peer_nonce=NONCE_B,
                    stats=stats,
                )

            t = threading.Thread(target=run, daemon=True)
            t.start()
            time.sleep(0.1)
            sender.sendto(
                make_probe_v2(SID, LEASE_B, PSK, NONCE_A, ts=time.time()), listener_addr
            )
            t.join(2.0)
            self.assertIsNone(result.get("addr"))
            self.assertEqual(stats["received"], 0)  # filtered before the guard
        finally:
            listener.close()
            sender.close()

    def test_listen_only_timeout_and_logging(self) -> None:
        sock = bind_udp("127.0.0.1", 0)
        try:
            log = _FakeLogger()
            stats: dict = {}
            start = time.time()
            result = punch(
                sock,
                (),
                SID,
                LEASE_A,
                psk=PSK,
                window=0.2,
                logger=log,
                my_nonce=NONCE_A,
                peer_nonce="",
                stats=stats,
            )
            elapsed = time.time() - start
            self.assertIsNone(result)
            self.assertGreaterEqual(elapsed, 0.15)
            self.assertLess(elapsed, 1.5)
            self.assertIn("PUNCH_TIMEOUT", log.names())
            self.assertEqual(stats["received"], 0)
            self.assertEqual(stats["sent"], 0)
            for key in STATS_KEYS:
                self.assertIn(key, stats)
        finally:
            sock.close()

    def test_stop_event_aborts_listen_only(self) -> None:
        sock = bind_udp("127.0.0.1", 0)
        try:
            stop = threading.Event()
            stop.set()
            log = _FakeLogger()
            start = time.time()
            result = punch(
                sock,
                [],
                SID,
                LEASE_A,
                psk=PSK,
                window=30.0,
                logger=log,
                stop_event=stop,
                my_nonce=NONCE_A,
                peer_nonce="",
            )
            self.assertIsNone(result)
            self.assertLess(time.time() - start, 1.0)
            self.assertIn("PUNCH_STOPPED", log.names())
        finally:
            sock.close()


if __name__ == "__main__":
    unittest.main()
