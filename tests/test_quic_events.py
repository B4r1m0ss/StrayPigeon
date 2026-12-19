"""Server on_connected timing regression (T07 finding: must fire after TLS)."""

from __future__ import annotations

import asyncio
import secrets
import socket
import tempfile
import unittest
from pathlib import Path

try:
    from p2p.quic_identity import derive_identity, spki_pin_for_psk, write_identity_files
    from p2p.quic_punch import PunchQuicClient, PunchQuicServer
    from p2p.quic_transport import (
        client_configuration,
        make_self_signed_cert,
        server_configuration,
    )

    HAVE_QUIC = True
except Exception:  # noqa: BLE001
    HAVE_QUIC = False


@unittest.skipUnless(HAVE_QUIC, "aioquic not installed")
class ServerConnectedTests(unittest.IsolatedAsyncioTestCase):
    async def test_normal_derived_identity_server_connects(self) -> None:
        psk = secrets.token_bytes(32)
        ident = derive_identity(psk)
        d = Path(tempfile.mkdtemp(prefix="b1-events-"))
        cert, key = write_identity_files(ident, d)
        sconf = server_configuration(cert, key, idle_timeout=5.0)
        cconf = client_configuration(idle_timeout=5.0)
        pin = spki_pin_for_psk(psk)
        got: list[str] = []
        server = PunchQuicServer(
            sconf,
            "aa" * 16,
            "bb" * 8,
            psk,
            on_message=lambda _s, data: got.append(data.decode()),
        )
        client = PunchQuicClient(cconf, "aa" * 16, "cc" * 8, psk, spki_pin_sha256=pin)
        await server.start("127.0.0.1", 0, candidates=None)
        port = server.transport.get_extra_info("sockname")[1]
        try:
            await client.start(0, [("127.0.0.1", port)], timeout=3.0)
            await server.wait_connected(timeout=2.0)
            client.protocol.send_message("hi")
            for _ in range(100):
                if got:
                    break
                await asyncio.sleep(0.01)
            self.assertEqual(got, ["hi"])
        finally:
            await client.close()
            await server.close()

    async def test_rogue_server_does_not_report_connected(self) -> None:
        psk = secrets.token_bytes(32)
        d = Path(tempfile.mkdtemp(prefix="b1-rogue-"))
        cert, key = make_self_signed_cert(d)
        sconf = server_configuration(cert, key, idle_timeout=3.0)
        cconf = client_configuration(idle_timeout=3.0)
        server = PunchQuicServer(sconf, "aa" * 16, "bb" * 8, psk)
        client = PunchQuicClient(
            cconf, "aa" * 16, "cc" * 8, psk, spki_pin_sha256=spki_pin_for_psk(psk)
        )
        await server.start("127.0.0.1", 0, candidates=None)
        port = server.transport.get_extra_info("sockname")[1]
        client_task = asyncio.create_task(
            client.start(0, [("127.0.0.1", port)], timeout=2.0)
        )
        try:
            with self.assertRaises(asyncio.TimeoutError):
                # Before the fix, on_connected fired on the first Initial and
                # this returned success even though the client rejected the pin.
                await asyncio.wait_for(server.wait_connected(timeout=1.5), 2.0)
            with self.assertRaises((ConnectionError, TimeoutError)):
                await client_task
        finally:
            await client.close()
            await server.close()


if __name__ == "__main__":
    unittest.main()
