"""Tests for PSK-derived QUIC identity and SPKI pinning (M3 / T07).

Covers:
- deterministic HKDF(PSK) -> P-256 identity, SPKI pin (not cert DER);
- aioquic handshake with the derived certificate and matching SPKI pin;
- rogue / wrong-PSK server rejection;
- legacy E8 whole-certificate DER pin path and SPKI precedence.
"""

from __future__ import annotations

import asyncio
import datetime
import hashlib
import ipaddress
import os
import secrets
import tempfile
import unittest
from pathlib import Path

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    from p2p.quic_identity import (
        P256_ORDER,
        derive_identity,
        derive_private_key,
        public_key_spki_der,
        spki_pin_for_psk,
        spki_sha256_for_cert,
        write_identity_files,
    )

    HAVE_CRYPTO = True
except Exception:  # noqa: BLE001
    HAVE_CRYPTO = False

try:
    from aioquic.asyncio import connect as aioquic_connect

    from p2p.quic_transport import (
        QuicChatProtocol,
        QuicSessionManager,
        client_configuration,
        make_self_signed_cert,
        server_configuration,
    )

    HAVE_QUIC = HAVE_CRYPTO
except Exception:  # noqa: BLE001
    HAVE_QUIC = False


# Frozen known-answer vector: HKDF salt/info and scalar mapping must not change
# or peers running different versions would derive different identities.
KNOWN_PSK = bytes(range(32))
KNOWN_PIN = "b9d39df9fda8ca07b3f2834920d9ceb38ddf7aa85ea12eea33558bf33cf0fe4c"


@unittest.skipUnless(HAVE_CRYPTO, "cryptography not installed")
class QuicIdentityTests(unittest.TestCase):
    def test_psk_must_be_32_bytes(self) -> None:
        for bad in (b"", b"x" * 16, b"x" * 31, b"x" * 33, bytes(64)):
            with self.assertRaises(ValueError):
                derive_identity(bad)
        with self.assertRaises(ValueError):
            spki_pin_for_psk(b"short")
        with self.assertRaises(TypeError):
            derive_identity("x" * 32)  # type: ignore[arg-type]
        # bytes-like inputs are accepted and equivalent.
        self.assertEqual(derive_identity(bytearray(KNOWN_PSK)).spki_sha256, KNOWN_PIN)
        self.assertEqual(derive_identity(memoryview(KNOWN_PSK)).spki_sha256, KNOWN_PIN)

    def test_known_answer_pin_is_stable(self) -> None:
        self.assertEqual(spki_pin_for_psk(KNOWN_PSK), KNOWN_PIN)
        self.assertEqual(derive_identity(KNOWN_PSK).spki_sha256, KNOWN_PIN)
        self.assertEqual(len(KNOWN_PIN), 64)

    def test_same_psk_is_deterministic(self) -> None:
        psk = secrets.token_bytes(32)
        first = derive_identity(psk)
        second = derive_identity(psk)
        self.assertEqual(first.spki_sha256, second.spki_sha256)
        self.assertEqual(len(first.spki_sha256), 64)
        self.assertEqual(
            public_key_spki_der(first.private_key.public_key()),
            public_key_spki_der(second.private_key.public_key()),
        )
        self.assertEqual(
            first.private_key.private_numbers(), second.private_key.private_numbers()
        )
        self.assertEqual(first.key_pem, second.key_pem)
        self.assertEqual(spki_pin_for_psk(psk), first.spki_sha256)
        # The pin is SPKI SHA-256, never certificate DER SHA-256.
        cert_der_pin = hashlib.sha256(
            first.cert.public_bytes(serialization.Encoding.DER)
        ).hexdigest()
        self.assertEqual(first.spki_sha256, spki_sha256_for_cert(first.cert))
        self.assertNotEqual(first.spki_sha256, cert_der_pin)

    def test_different_psk_yields_different_identity(self) -> None:
        psk1 = secrets.token_bytes(32)
        psk2 = secrets.token_bytes(32)
        self.assertNotEqual(psk1, psk2)
        self.assertNotEqual(spki_pin_for_psk(psk1), spki_pin_for_psk(psk2))
        # A single flipped bit must change the derived SPKI.
        flipped = bytes([psk1[0] ^ 0x01]) + psk1[1:]
        self.assertNotEqual(spki_pin_for_psk(psk1), spki_pin_for_psk(flipped))

    def test_scalar_is_in_p256_range(self) -> None:
        for index in range(16):
            psk = hashlib.sha256(f"scalar-range-{index}".encode()).digest()
            key = derive_private_key(psk)
            self.assertIsInstance(key.curve, ec.SECP256R1)
            scalar = key.private_numbers().private_value
            self.assertGreaterEqual(scalar, 1)
            self.assertLessEqual(scalar, P256_ORDER - 1)

    def test_certificate_is_self_signed_p256_with_expected_san(self) -> None:
        ident = derive_identity(KNOWN_PSK)
        cert = ident.cert
        self.assertIsInstance(ident.private_key.curve, ec.SECP256R1)
        self.assertIsInstance(cert.public_key().curve, ec.SECP256R1)
        self.assertEqual(cert.subject, cert.issuer)
        common_name = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        self.assertEqual(common_name, "localhost")
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        self.assertIn("localhost", san.get_values_for_type(x509.DNSName))
        self.assertIn(
            ipaddress.ip_address("127.0.0.1"), san.get_values_for_type(x509.IPAddress)
        )
        self.assertEqual(cert.signature_hash_algorithm.name, "sha256")
        now = datetime.datetime.now(datetime.timezone.utc)
        self.assertLessEqual(cert.not_valid_before_utc, now)
        self.assertGreaterEqual(cert.not_valid_after_utc, now)
        # Self-signature verifies under the certificate's own public key.
        cert.public_key().verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            ec.ECDSA(cert.signature_hash_algorithm),
        )

    def test_common_name_only_changes_certificate_fields(self) -> None:
        base = derive_identity(KNOWN_PSK)
        custom = derive_identity(KNOWN_PSK, common_name="p2p.example")
        self.assertEqual(base.spki_sha256, custom.spki_sha256)
        self.assertEqual(
            base.private_key.private_numbers(), custom.private_key.private_numbers()
        )
        self.assertEqual(
            custom.cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value,
            "p2p.example",
        )
        san = custom.cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
        dns_names = san.get_values_for_type(x509.DNSName)
        self.assertIn("p2p.example", dns_names)
        self.assertIn("localhost", dns_names)
        with self.assertRaises(ValueError):
            derive_identity(KNOWN_PSK, common_name="  ")

    def test_write_identity_files_roundtrip(self) -> None:
        ident = derive_identity(KNOWN_PSK)
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "nested" / "identity"
            cert_path, key_path = write_identity_files(ident, target)
            self.assertEqual(cert_path, target / "cert.pem")
            self.assertEqual(key_path, target / "key.pem")
            self.assertTrue(cert_path.exists())
            self.assertTrue(key_path.exists())
            loaded_cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
            loaded_key = serialization.load_pem_private_key(
                key_path.read_bytes(), password=None
            )
            self.assertEqual(spki_sha256_for_cert(loaded_cert), ident.spki_sha256)
            self.assertEqual(
                public_key_spki_der(loaded_key.public_key()),
                public_key_spki_der(ident.private_key.public_key()),
            )
            self.assertEqual(
                loaded_cert.public_bytes(serialization.Encoding.DER),
                ident.cert.public_bytes(serialization.Encoding.DER),
            )
            if os.name != "nt":
                self.assertEqual(key_path.stat().st_mode & 0o777, 0o600)


@unittest.skipUnless(HAVE_QUIC, "aioquic or cryptography not installed")
class QuicPinHandshakeTests(unittest.IsolatedAsyncioTestCase):
    """End-to-end aioquic handshake pin tests using QuicSessionManager."""

    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.received: asyncio.Queue[tuple[str, bytes]] = asyncio.Queue()
        self.server_states: list[tuple[str, str]] = []
        self.client_states: list[tuple[str, str]] = []

    async def _start_server(
        self, cert_path: Path, key_path: Path, **manager_kwargs
    ) -> tuple[QuicSessionManager, int]:
        manager = QuicSessionManager(
            on_message=lambda sid, data: self.received.put_nowait((sid, data)),
            on_state=lambda sid, state: self.server_states.append((sid, state)),
            **manager_kwargs,
        )
        self.addAsyncCleanup(manager.close)
        config = server_configuration(cert_path, key_path, idle_timeout=10.0)
        server = await manager.start_server("127.0.0.1", 0, config)
        port = int(server._transport.get_extra_info("sockname")[1])  # type: ignore[union-attr]
        self.assertGreater(port, 0)
        return manager, port

    def _make_client_manager(self, **manager_kwargs) -> QuicSessionManager:
        manager = QuicSessionManager(
            on_state=lambda sid, state: self.client_states.append((sid, state)),
            **manager_kwargs,
        )
        self.addAsyncCleanup(manager.close)
        return manager

    async def _connect(
        self, manager: QuicSessionManager, port: int, sid: str = "s1"
    ) -> object:
        return await asyncio.wait_for(
            manager.connect(
                sid, "127.0.0.1", port, client_configuration(idle_timeout=10.0)
            ),
            timeout=10.0,
        )

    async def _observe_direct_connect(
        self, port: int, **protocol_kwargs
    ) -> QuicChatProtocol:
        """Open a raw aioquic client that pins and expose its protocol object."""
        holder: dict[str, QuicChatProtocol] = {}

        def factory(*args, **kwargs):
            protocol = QuicChatProtocol(*args, **protocol_kwargs, **kwargs)
            holder["protocol"] = protocol
            return protocol

        async with aioquic_connect(
            "127.0.0.1",
            port,
            configuration=client_configuration(idle_timeout=10.0),
            create_protocol=factory,
        ):
            await asyncio.sleep(0.1)
        return holder["protocol"]

    async def test_psk_derived_spki_pin_handshake_succeeds(self) -> None:
        psk = secrets.token_bytes(32)
        ident = derive_identity(psk)
        cert_path, key_path = write_identity_files(ident, self.root / "identity")
        expected = spki_pin_for_psk(psk)
        self.assertEqual(expected, ident.spki_sha256)
        _, port = await self._start_server(cert_path, key_path)
        # Accept colon-separated uppercase fingerprints like a human pasted pin.
        colon_pin = ":".join(
            expected[i : i + 2] for i in range(0, len(expected), 2)
        ).upper()
        manager = self._make_client_manager(spki_pin_sha256=colon_pin)
        session = await self._connect(manager, port)
        protocol = session.protocol  # type: ignore[attr-defined]
        self.assertFalse(protocol.pin_failed)
        self.assertEqual(protocol.peer_spki_sha256, expected)
        self.assertEqual(
            protocol.peer_cert_sha256,
            hashlib.sha256(
                ident.cert.public_bytes(serialization.Encoding.DER)
            ).hexdigest(),
        )
        await session.send("hello over psk identity")  # type: ignore[attr-defined]
        sid, payload = await asyncio.wait_for(self.received.get(), 5.0)
        self.assertEqual(payload, b"hello over psk identity")
        self.assertIn(("s1", "connected"), self.client_states)

    async def test_rogue_random_key_server_is_rejected(self) -> None:
        psk = secrets.token_bytes(32)
        expected = spki_pin_for_psk(psk)
        cert_path, key_path = make_self_signed_cert(self.root / "rogue")
        _, port = await self._start_server(cert_path, key_path)
        manager = self._make_client_manager(spki_pin_sha256=expected)
        with self.assertRaises(ConnectionError):
            await self._connect(manager, port)
        self.assertFalse(
            any(state == "connected" for _, state in self.client_states),
            self.client_states,
        )
        # Direct protocol capture proves the mismatch is observed and rejected.
        observed = await self._observe_direct_connect(port, spki_pin_sha256=expected)
        self.assertTrue(observed.pin_failed)
        self.assertNotEqual(observed.peer_spki_sha256, expected)
        rogue_cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        self.assertEqual(
            observed.peer_spki_sha256, spki_sha256_for_cert(rogue_cert)
        )
        self.assertEqual(
            observed.peer_cert_sha256,
            hashlib.sha256(
                rogue_cert.public_bytes(serialization.Encoding.DER)
            ).hexdigest(),
        )

    async def test_server_derived_from_different_psk_is_rejected(self) -> None:
        psk_client = secrets.token_bytes(32)
        psk_server = secrets.token_bytes(32)
        self.assertNotEqual(psk_client, psk_server)
        expected = spki_pin_for_psk(psk_client)
        server_pin = spki_pin_for_psk(psk_server)
        self.assertNotEqual(expected, server_pin)
        ident = derive_identity(psk_server)
        cert_path, key_path = write_identity_files(ident, self.root / "other")
        _, port = await self._start_server(cert_path, key_path)
        manager = self._make_client_manager(spki_pin_sha256=expected)
        with self.assertRaises(ConnectionError):
            await self._connect(manager, port)
        observed = await self._observe_direct_connect(port, spki_pin_sha256=expected)
        self.assertTrue(observed.pin_failed)
        self.assertEqual(observed.peer_spki_sha256, server_pin)

    async def test_legacy_der_pin_path_still_works(self) -> None:
        cert_path, key_path = make_self_signed_cert(self.root / "legacy")
        cert_obj = x509.load_pem_x509_certificate(cert_path.read_bytes())
        der_pin = hashlib.sha256(
            cert_obj.public_bytes(serialization.Encoding.DER)
        ).hexdigest()
        spki_pin = spki_sha256_for_cert(cert_obj)
        _, port = await self._start_server(cert_path, key_path)
        # Legacy E8 path: no spki_pin_sha256, only the old DER pin.
        manager = self._make_client_manager(pin_sha256=der_pin.upper())
        session = await self._connect(manager, port)
        protocol = session.protocol  # type: ignore[attr-defined]
        self.assertFalse(protocol.pin_failed)
        self.assertEqual(protocol.peer_cert_sha256, der_pin)
        self.assertEqual(protocol.peer_spki_sha256, spki_pin)
        await session.send("legacy der pin")  # type: ignore[attr-defined]
        sid, payload = await asyncio.wait_for(self.received.get(), 5.0)
        self.assertEqual(payload, b"legacy der pin")
        # A wrong legacy DER pin is still rejected.
        bad_manager = self._make_client_manager(pin_sha256="00" * 32)
        with self.assertRaises(ConnectionError):
            await self._connect(bad_manager, port, sid="s2")

    async def test_spki_pin_takes_precedence_over_der_pin(self) -> None:
        psk = secrets.token_bytes(32)
        ident = derive_identity(psk)
        cert_path, key_path = write_identity_files(ident, self.root / "precedence")
        expected = spki_pin_for_psk(psk)
        server_der_pin = hashlib.sha256(
            ident.cert.public_bytes(serialization.Encoding.DER)
        ).hexdigest()
        _, port = await self._start_server(cert_path, key_path)
        # Matching SPKI + wrong DER: SPKI is authoritative, so this succeeds.
        manager = self._make_client_manager(
            spki_pin_sha256=expected, pin_sha256="00" * 32
        )
        session = await self._connect(manager, port, sid="s1")
        self.assertFalse(session.protocol.pin_failed)  # type: ignore[attr-defined]
        # Wrong SPKI + matching DER: still rejected (DER is not consulted).
        bad_manager = self._make_client_manager(
            spki_pin_sha256="11" * 32, pin_sha256=server_der_pin
        )
        with self.assertRaises(ConnectionError):
            await self._connect(bad_manager, port, sid="s2")
        self.assertFalse(
            any(
                sid == "s2" and state == "connected"
                for sid, state in self.client_states
            ),
            self.client_states,
        )


if __name__ == "__main__":
    unittest.main()
