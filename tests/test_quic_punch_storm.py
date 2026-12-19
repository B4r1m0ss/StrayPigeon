"""P1 echo-storm / rate-limit / handoff tests for ``p2p/quic_punch.py``.

Background (<internal-notes> §1.5/§2.3): the old handoff
implementation echoed every P1 packet unconditionally, including replies, so
leftover probes ping-ponged between the two endpoints at wire speed: 24,300 -
28,672 P1 packets (1.03 MB) handled in 0.1 s.  With v2 nonces, replay dedup,
per-address 0.5 s echo rate limiting and "never echo a reply", the same
handoff stays below 20 P1 packets.

Tests here cover:
- a real v2 punch + QUIC handoff + chat on the same socket;
- the handoff-leftover scenario (6+6 queued probes -> <20 total P1);
- 1000+ P1 storms (distinct probes, identical replays, replies, legacy v1)
  where the peer-visible P1 count and echo count stay <20;
- ``PunchQuicServer.start`` calling ``quic_server.connection_made`` once;
- ``my_nonce``/``peer_nonce``/``freshness``/``rate_limit``/``spki_pin_sha256``
  constructor pass-through (identity pinning handshake + wrong pin rejection).
"""

from __future__ import annotations

import asyncio
import secrets
import select
import socket
import tempfile
import time
import unittest
from pathlib import Path

try:  # optional QUIC extra
    from p2p.net import bind_udp
    from p2p.punch import make_probe, make_probe_v2, parse_probe_v2
    from p2p.quic_punch import PunchQuicClient, PunchQuicServer
    from p2p.quic_transport import (
        client_configuration,
        make_self_signed_cert,
        server_configuration,
    )

    HAVE_QUIC = True
except Exception:  # noqa: BLE001
    HAVE_QUIC = False

try:  # M3 identity (SPKI pinning)
    from p2p.quic_identity import (
        derive_identity,
        spki_pin_for_psk,
        write_identity_files,
    )

    HAVE_IDENTITY = True
except Exception:  # noqa: BLE001
    HAVE_IDENTITY = False

STORM_SIZE = 1200  # "1000+" P1 packets
P1_LIMIT = 20  # acceptance: post-fix P1 count far below 20


def _recv_available(sock: socket.socket, timeout: float = 0.2) -> list[bytes]:
    out: list[bytes] = []
    end = time.time() + timeout
    while time.time() < end:
        ready, _, _ = select.select([sock], [], [], 0.02)
        if not ready:
            continue
        try:
            data, _addr = sock.recvfrom(2048)
        except OSError:
            break
        out.append(data)
    return out


@unittest.skipUnless(HAVE_QUIC, "aioquic not installed (pip install aioquic)")
class _QuicStormBase(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.cert, self.key = make_self_signed_cert(self.root / "cert")
        self.sid = secrets.token_hex(16)
        self.psk = secrets.token_bytes(32)
        self.nonce_a = secrets.token_hex(16)
        self.nonce_b = secrets.token_hex(16)
        self.lease_a = secrets.token_hex(8)
        self.lease_b = secrets.token_hex(8)
        self.received: asyncio.Queue[tuple[str, bytes]] = asyncio.Queue()
        self._endpoints: list[object] = []
        self._socks: list[socket.socket] = []

    async def asyncTearDown(self) -> None:
        for endpoint in reversed(self._endpoints):
            try:
                await asyncio.wait_for(endpoint.close(), 3.0)  # type: ignore[attr-defined]
            except Exception:  # noqa: BLE001
                pass
        for sock in self._socks:
            try:
                sock.close()
            except OSError:
                pass
        self._tmp.cleanup()

    # -- helpers ---------------------------------------------------------
    def _new_pair(self) -> tuple[socket.socket, socket.socket]:
        alice = bind_udp("127.0.0.1", 0)
        bob = bind_udp("127.0.0.1", 0)
        self._socks.extend((alice, bob))
        return alice, bob

    def _server(
        self,
        *,
        my_nonce: str | None = None,
        peer_nonce: str | None = None,
        spki_pin: str = "",
        pin: str = "",
        config=None,
    ) -> PunchQuicServer:
        server = PunchQuicServer(
            config or server_configuration(self.cert, self.key),
            self.sid,
            self.lease_b,
            self.psk,
            on_message=lambda _sender, data: self.received.put_nowait(("server", data)),
            my_nonce=self.nonce_b if my_nonce is None else my_nonce,
            peer_nonce=self.nonce_a if peer_nonce is None else peer_nonce,
            spki_pin_sha256=spki_pin,
            pin_sha256=pin,
        )
        self._endpoints.append(server)
        return server

    def _client(
        self,
        *,
        my_nonce: str | None = None,
        peer_nonce: str | None = None,
        spki_pin: str = "",
        pin: str = "",
        config=None,
    ) -> PunchQuicClient:
        client = PunchQuicClient(
            config or client_configuration(),
            self.sid,
            self.lease_a,
            self.psk,
            on_message=lambda _sender, data: self.received.put_nowait(("client", data)),
            my_nonce=self.nonce_a if my_nonce is None else my_nonce,
            peer_nonce=self.nonce_b if peer_nonce is None else peer_nonce,
            spki_pin_sha256=spki_pin,
            pin_sha256=pin,
        )
        self._endpoints.append(client)
        return client

    async def _start_direct_handoff(
        self,
        alice: socket.socket,
        bob: socket.socket,
        server: PunchQuicServer,
        client: PunchQuicClient,
        *,
        server_candidates: list[tuple[str, int]] | None = None,
        server_skip_punch: bool = True,
    ) -> tuple[str, int]:
        b_addr = bob.getsockname()
        await server.start(
            "127.0.0.1",
            0,
            candidates=server_candidates or [],
            timeout=5.0,
            sock=bob,
            skip_punch=server_skip_punch,
        )
        observed = await client.start(
            0,
            [b_addr],
            timeout=5.0,
            sock=alice,
            peer_addr=b_addr,
        )
        await server.wait_connected(5.0)
        return observed

    async def _send_burst(
        self,
        sock: socket.socket,
        dst: tuple[str, int],
        packets: list[bytes],
        chunk: int = 100,
    ) -> None:
        for i in range(0, len(packets), chunk):
            for pkt in packets[i : i + chunk]:
                sock.sendto(pkt, dst)
            await asyncio.sleep(0.005)

    async def _wait_for(self, predicate, timeout: float = 2.5) -> bool:
        loop = asyncio.get_running_loop()
        end = loop.time() + timeout
        while loop.time() < end:
            if predicate():
                return True
            await asyncio.sleep(0.01)
        return bool(predicate())

    async def _assert_chat_works(self, client: PunchQuicClient, text: bytes) -> None:
        client.protocol.send_message(text.decode("utf-8"))
        sender, payload = await asyncio.wait_for(self.received.get(), 5.0)
        self.assertEqual((sender, payload), ("server", text))


class QuicPunchV2Tests(_QuicStormBase):
    async def test_v2_punch_then_quic_chat_bounded(self) -> None:
        alice, bob = self._new_pair()
        a_addr, b_addr = alice.getsockname(), bob.getsockname()
        server = self._server()
        client = self._client()
        await server.start(
            "127.0.0.1", 0, candidates=[a_addr], timeout=5.0, sock=bob
        )
        observed = await client.start(0, [b_addr], timeout=5.0, sock=alice)
        self.assertEqual(observed, b_addr)
        await server.wait_connected(5.0)

        # Give any trailing probes/replies time to settle; the counts must stay
        # tiny (before the fix this handoff produced tens of thousands of P1s).
        await asyncio.sleep(0.4)
        self.assertLess(client.p1_handled, P1_LIMIT)
        self.assertLess(server.p1_handled, P1_LIMIT)
        self.assertLess(client.p1_handled + server.p1_handled, P1_LIMIT)
        for endpoint in (client, server):
            self.assertGreaterEqual(endpoint.stats["sent"], 1)
            self.assertGreaterEqual(endpoint.stats["accepted"], 1)
            self.assertLessEqual(endpoint.stats["echoed"], 2)
            self.assertEqual(
                endpoint.stats["received"],
                endpoint.stats["accepted"]
                + endpoint.stats["rejected"]
                + endpoint.stats["duplicates"],
            )
        await self._assert_chat_works(client, b"v2 punch ok")

    async def test_handoff_leftover_probes_stay_under_20(self) -> None:
        """Simulates the post-punch socket state that used to cause the storm.

        The responder's probes are queued in the initiator's socket (and vice
        versa) before QUIC handoff.  Old code echoed all of them forever;
        fixed code handles them with rate-limited echoes and no reply echo.
        """
        alice, bob = self._new_pair()
        a_addr, b_addr = alice.getsockname(), bob.getsockname()
        now = time.time()
        leftovers = 6
        for i in range(leftovers):
            ts = now - 0.5 + i * 0.05
            # B -> A probes carry A's nonce; A -> B probes carry B's nonce.
            bob.sendto(make_probe_v2(self.sid, self.lease_b, self.psk, self.nonce_a, ts=ts), a_addr)
            alice.sendto(make_probe_v2(self.sid, self.lease_a, self.psk, self.nonce_b, ts=ts), b_addr)

        server = self._server()
        client = self._client()
        await self._start_direct_handoff(alice, bob, server, client)
        await asyncio.sleep(0.7)  # longer than rate_limit: no new traffic may appear

        total_p1 = client.p1_handled + server.p1_handled
        self.assertLess(total_p1, P1_LIMIT, (client.stats, server.stats))
        self.assertLessEqual(client.p1_handled, 10, client.stats)
        self.assertLessEqual(server.p1_handled, 10, server.stats)
        # 6+6 probes + 1 echo each way = 14 handled; replies never re-echoed.
        self.assertEqual(client.stats["echoed"], 1, client.stats)
        self.assertEqual(server.stats["echoed"], 1, server.stats)
        self.assertEqual(client.stats["duplicates"], 0, client.stats)
        self.assertEqual(server.stats["duplicates"], 0, server.stats)
        self.assertEqual(client.stats["rejected"], 0, client.stats)
        self.assertEqual(server.stats["rejected"], 0, server.stats)
        self.assertEqual(client.stats["accepted"], client.stats["received"])
        self.assertEqual(server.stats["accepted"], server.stats["received"])
        await self._assert_chat_works(client, b"after leftover probes")

    async def test_1000_plus_distinct_probes_echo_rate_limited(self) -> None:
        """1000+ distinct fresh probes: all accepted, echoes rate-limited."""
        alice, bob = self._new_pair()
        a_addr, b_addr = alice.getsockname(), bob.getsockname()
        server = self._server()
        client = self._client()
        await self._start_direct_handoff(alice, bob, server, client)

        now_ms = int(time.time() * 1000)
        probes = [
            make_probe_v2(
                self.sid,
                self.lease_b,
                self.psk,
                self.nonce_a,
                ts=(now_ms - 2000 + 2 * i) / 1000.0,
            )
            for i in range(STORM_SIZE)
        ]
        await self._send_burst(bob, a_addr, probes)
        await self._wait_for(lambda: client.stats["received"] >= STORM_SIZE, 3.0)
        await asyncio.sleep(0.6)

        self.assertGreaterEqual(client.p1_handled, 1000, client.stats)
        self.assertGreaterEqual(client.stats["accepted"], 1000, client.stats)
        self.assertEqual(client.stats["duplicates"], 0, client.stats)
        self.assertLessEqual(client.stats["echoed"], 3, client.stats)
        # The peer only ever sees the rate-limited echoes (<20), not 1000+.
        self.assertLess(server.p1_handled, P1_LIMIT, server.stats)
        await self._assert_chat_works(client, b"after distinct storm")

    async def test_1000_plus_replayed_probes_and_replies_bounded(self) -> None:
        """1200 replayed probes + 1200 replayed replies: dedup + no reply echo."""
        alice, bob = self._new_pair()
        a_addr, b_addr = alice.getsockname(), bob.getsockname()
        server = self._server()
        client = self._client()
        await self._start_direct_handoff(alice, bob, server, client)

        probe = make_probe_v2(
            self.sid, self.lease_b, self.psk, self.nonce_a, ts=time.time()
        )
        reply = make_probe_v2(
            self.sid,
            self.lease_b,
            self.psk,
            self.nonce_a,
            ts=time.time() + 0.001,
            reply=True,
        )
        await self._send_burst(bob, a_addr, [probe] * STORM_SIZE + [reply] * STORM_SIZE)
        await self._wait_for(
            lambda: client.stats["received"] >= 2 * STORM_SIZE, 3.0
        )
        await asyncio.sleep(0.4)

        # 1000+ P1 packets were processed, but only one probe and one reply were
        # fresh; everything else was a duplicate.
        self.assertGreaterEqual(client.p1_handled, 1000, client.stats)
        self.assertGreaterEqual(client.stats["received"], 2 * STORM_SIZE - 100)
        self.assertEqual(client.stats["accepted"], 2, client.stats)
        self.assertGreaterEqual(client.stats["duplicates"], 2 * STORM_SIZE - 200)
        self.assertEqual(client.stats["echoed"], 1, client.stats)  # reply never echoed
        # Peer-visible P1 count after a 1000+ storm: only the single reply echo.
        self.assertLess(server.p1_handled, P1_LIMIT, server.stats)
        self.assertEqual(server.stats["echoed"], 0, server.stats)
        await self._assert_chat_works(client, b"after replay storm")

    async def test_v1_legacy_1000_p1_burst_peer_under_20(self) -> None:
        """Legacy v1 endpoints: rate-limit echoes, 1000+ storm stays bounded."""
        alice, bob = self._new_pair()
        a_addr, b_addr = alice.getsockname(), bob.getsockname()
        server = self._server(my_nonce="", peer_nonce="")
        client = self._client(my_nonce="", peer_nonce="")
        self.assertFalse(client.guard.is_v2)
        self.assertFalse(server.guard.is_v2)
        await self._start_direct_handoff(alice, bob, server, client)

        probe = make_probe(self.sid, self.lease_b, self.psk)
        await self._send_burst(bob, a_addr, [probe] * STORM_SIZE)
        await self._wait_for(lambda: client.stats["received"] >= STORM_SIZE, 3.0)
        await asyncio.sleep(0.6)

        self.assertGreaterEqual(client.p1_handled, 1000, client.stats)
        self.assertGreaterEqual(client.stats["accepted"], 1000, client.stats)
        self.assertEqual(client.stats["duplicates"], 0, client.stats)  # v1: no dedup
        self.assertLessEqual(client.stats["echoed"], 3, client.stats)
        self.assertLess(server.p1_handled, P1_LIMIT, server.stats)
        await self._assert_chat_works(client, b"after v1 storm")

    async def test_server_empty_candidates_listen_only_timeout(self) -> None:
        """``_punch`` with no candidates listens for a valid P1 until timeout."""
        alice, bob = self._new_pair()
        b_addr = bob.getsockname()
        server = self._server()
        await server.start(
            "127.0.0.1", 0, candidates=[], timeout=0.25, sock=bob, skip_punch=False
        )
        self.assertEqual(len(server._punch_tasks), 1)
        result = await asyncio.wait_for(server._punch_tasks[0], 2.0)
        self.assertIsNone(result)
        self.assertIsNone(server.observed)
        # QUIC still works on the same socket after the listen-only timeout.
        client = self._client()
        await client.start(0, [b_addr], timeout=5.0, sock=alice, peer_addr=b_addr)
        await server.wait_connected(5.0)
        await self._assert_chat_works(client, b"listen-only timeout ok")

    async def test_server_empty_candidates_observes_probe(self) -> None:
        """Listen-only ``_punch`` returns the observed address on a valid probe."""
        alice, bob = self._new_pair()
        a_addr, b_addr = alice.getsockname(), bob.getsockname()
        server = self._server()
        await server.start(
            "127.0.0.1", 0, candidates=[], timeout=2.0, sock=bob, skip_punch=False
        )
        await asyncio.sleep(0.1)
        alice.sendto(
            make_probe_v2(self.sid, self.lease_a, self.psk, self.nonce_b, ts=time.time()),
            b_addr,
        )
        result = await asyncio.wait_for(server._punch_tasks[0], 2.0)
        self.assertEqual(result, a_addr)
        self.assertEqual(server.observed, a_addr)
        # The listen-only server echoed a reply to the probe.
        datagrams = _recv_available(alice, 0.2)
        self.assertEqual(len(datagrams), 1, datagrams)
        reply = parse_probe_v2(datagrams[0], self.psk)
        self.assertIsNotNone(reply)
        assert reply is not None
        self.assertTrue(reply.reply)
        # The probe carried B's advertised nonce; the reply echoes it.
        self.assertEqual(reply.nonce, self.nonce_b)
        self.assertEqual(reply.lease_id, self.lease_a)

    async def test_client_empty_candidates_punch_timeout(self) -> None:
        alice, _bob = self._new_pair()
        client = self._client()
        with self.assertRaises(TimeoutError):
            await client.start(0, [], timeout=0.25, sock=alice)

    async def test_server_connection_made_called_once(self) -> None:
        _alice, bob = self._new_pair()
        server = self._server()
        calls = []
        original = server.quic_server.connection_made

        def spy(transport):
            calls.append(transport)
            original(transport)

        server.quic_server.connection_made = spy  # type: ignore[method-assign]
        await server.start(
            "127.0.0.1", 0, candidates=[], timeout=1.0, sock=bob, skip_punch=True
        )
        self.assertEqual(len(calls), 1, "quic_server.connection_made must run once")
        self.assertIsNotNone(server.transport)
        self.assertIs(server.quic_server._transport, server.transport)

    async def test_spki_pin_forwarded_to_chat_protocol(self) -> None:
        import p2p.quic_punch as quic_punch_mod

        captured: list[dict] = []

        class _SpyProtocol:
            def __init__(
                self,
                *args,
                on_message=None,
                on_connected=None,
                on_closed=None,
                ping_interval=15.0,
                pin_sha256="",
                spki_pin_sha256="",
                **kwargs,
            ):
                captured.append(
                    {"pin_sha256": pin_sha256, "spki_pin_sha256": spki_pin_sha256}
                )
                self.pin_failed = False

        original_cls = quic_punch_mod.QuicChatProtocol
        quic_punch_mod.QuicChatProtocol = _SpyProtocol  # type: ignore[misc]
        try:
            server = PunchQuicServer(
                server_configuration(self.cert, self.key),
                self.sid,
                self.lease_b,
                self.psk,
                my_nonce=self.nonce_b,
                peer_nonce=self.nonce_a,
                spki_pin_sha256="ab" * 32,
            )
            self._endpoints.append(server)
            # Trigger the server's create_protocol factory first (captured[0]).
            server.quic_server._create_protocol(None, stream_handler=None)
            client = PunchQuicClient(
                client_configuration(),
                self.sid,
                self.lease_a,
                self.psk,
                my_nonce=self.nonce_a,
                peer_nonce=self.nonce_b,
                pin_sha256="cd" * 32,
                spki_pin_sha256="ef" * 32,
            )
            self._endpoints.append(client)
            self.assertEqual(len(captured), 2, captured)
            self.assertEqual(captured[0]["spki_pin_sha256"], "ab" * 32)
            self.assertEqual(captured[0]["pin_sha256"], "")
            self.assertEqual(captured[1]["spki_pin_sha256"], "ef" * 32)
            self.assertEqual(captured[1]["pin_sha256"], "cd" * 32)
        finally:
            quic_punch_mod.QuicChatProtocol = original_cls  # type: ignore[misc]

    async def test_legacy_pin_constructor_still_works(self) -> None:
        """Old callers passing only ``pin_sha256`` keep the E8 DER-pin path."""
        client = self._client(pin="12" * 32)
        self.assertEqual(client.protocol._pin_sha256, "12" * 32)
        self.assertEqual(client.protocol._spki_pin_sha256, "")


@unittest.skipUnless(
    HAVE_QUIC and HAVE_IDENTITY, "aioquic or M3 p2p.quic_identity not available"
)
class SpkiPinHandoffTests(_QuicStormBase):
    async def test_identity_spki_pin_handshake_and_wrong_pin_rejected(self) -> None:
        identity = derive_identity(self.psk)
        cert, key = write_identity_files(identity, self.root / "identity")
        server_config = server_configuration(cert, key)
        good_pin = spki_pin_for_psk(self.psk)

        # Correct SPKI pin from the PSK-derived identity: handshake succeeds.
        alice, bob = self._new_pair()
        server = self._server(config=server_config, spki_pin=good_pin)
        client = self._client(config=client_configuration(), spki_pin=good_pin)
        await self._start_direct_handoff(alice, bob, server, client)
        self.assertEqual(client.protocol.peer_spki_sha256, good_pin)
        self.assertFalse(client.protocol.pin_failed)
        await self._assert_chat_works(client, b"spki pin ok")

        # Wrong SPKI pin: the client fails closed before `start` returns.
        alice2, bob2 = self._new_pair()
        server2 = self._server(config=server_config, spki_pin=good_pin)
        client2 = self._client(config=client_configuration(), spki_pin="00" * 32)
        await server2.start(
            "127.0.0.1", 0, candidates=[], timeout=5.0, sock=bob2, skip_punch=True
        )
        with self.assertRaises(ConnectionError):
            await client2.start(
                0, [bob2.getsockname()], timeout=5.0, sock=alice2, peer_addr=bob2.getsockname()
            )
        self.assertTrue(client2.protocol.pin_failed)


if __name__ == "__main__":
    unittest.main()
