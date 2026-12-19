"""QUIC chat transport and a small per-process session manager.

This module is intentionally independent of the legacy UDP Session and of
PyQt. It gives us a tested chat/concurrency layer first; the GUI wiring and
mail signaling can then move over without another protocol change.

Design:
- one listening UDP port; outbound clients use ephemeral ports;
- each chat message is one bidirectional QUIC stream;
- the manager enforces a hard 1..16 active-session limit;
- no message persistence, no offline queue, no artificial rate limit.
"""

from __future__ import annotations

import asyncio
import datetime
import hashlib
import hmac
import ipaddress
import ssl
import struct
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any, Callable

from aioquic.asyncio import connect, serve
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import (
    ConnectionTerminated,
    HandshakeCompleted,
    StreamDataReceived,
)

ALPN = "stray-pigeon/1"


def _normalize_pin(value: str) -> str:
    """Accept ``AA:BB:..`` / uppercase fingerprints; compare lowercase hex."""
    return str(value or "").replace(":", "").strip().lower()


class QuicChatProtocol(QuicConnectionProtocol):
    """One QUIC connection; one stream per chat message."""

    def __init__(
        self,
        *args: Any,
        on_message: Callable[["QuicChatProtocol", bytes], None] | None = None,
        on_connected: Callable[["QuicChatProtocol"], None] | None = None,
        on_closed: Callable[["QuicChatProtocol"], None] | None = None,
        ping_interval: float = 15.0,
        pin_sha256: str = "",
        spki_pin_sha256: str = "",
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self._buffers: dict[int, bytearray] = {}
        self._on_message = on_message
        self._on_connected = on_connected
        self._on_closed = on_closed
        self._closed_notified = False
        self._keepalive_task: asyncio.Task[None] | None = None
        self._ping_interval = max(0.0, float(ping_interval))
        self._pin_sha256 = _normalize_pin(pin_sha256)
        self._spki_pin_sha256 = _normalize_pin(spki_pin_sha256)
        self.pin_failed = False
        # Diagnostics: fingerprints observed on the peer certificate, if any.
        self.peer_spki_sha256 = ""
        self.peer_cert_sha256 = ""

    def connection_made(self, transport) -> None:
        super().connection_made(transport)
        if self._keepalive_task is None:
            self._keepalive_task = asyncio.create_task(self._keepalive())
        # NOTE: on_connected is fired on HandshakeCompleted, not here.  aioquic
        # creates a server protocol on the first Initial, long before TLS
        # completes; calling on_connected here made PunchQuicServer report a
        # rogue / wrong-PSK connection as "connected" (T07 finding).

    async def _keepalive(self) -> None:
        """QUIC PING on the configured interval; 0 disables it."""
        if self._ping_interval <= 0:
            return
        while True:
            try:
                await asyncio.sleep(self._ping_interval)
                await self.ping()
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001
                # One transient ping failure must not silently disable
                # keepalive for the rest of the connection; retry next tick.
                await asyncio.sleep(min(self._ping_interval, 1.0))

    def connection_lost(self, exc) -> None:
        if self._keepalive_task is not None:
            self._keepalive_task.cancel()
            self._keepalive_task = None
        super().connection_lost(exc)
        self._notify_closed()

    def _notify_closed(self) -> None:
        if self._closed_notified:
            return
        self._closed_notified = True
        if self._on_closed is not None:
            self._on_closed(self)

    def quic_event_received(self, event) -> None:
        if isinstance(event, HandshakeCompleted):
            self._check_pin()
            if (
                not self.pin_failed
                and self._on_connected is not None
                and self._quic.configuration.is_client is False
            ):
                self._on_connected(self)
        if isinstance(event, StreamDataReceived):
            buf = self._buffers.setdefault(event.stream_id, bytearray())
            buf.extend(event.data)
            # Frames are length-prefixed so multiple frames can share one
            # QUIC stream. This keeps large files off the 128-stream limit.
            while len(buf) >= 4:
                size = struct.unpack("!I", buf[:4])[0]
                if len(buf) < 4 + size:
                    break
                payload = bytes(buf[4 : 4 + size])
                del buf[: 4 + size]
                if self._on_message is not None:
                    self._on_message(self, payload)
            if event.end_stream:
                self._buffers.pop(event.stream_id, None)
        elif isinstance(event, ConnectionTerminated):
            self._notify_closed()

    def _check_pin(self) -> None:
        """Reject a peer certificate that does not match the configured pin.

        ``spki_pin_sha256`` (SHA-256 of the peer public key's SPKI DER, used by
        the PSK-derived QUIC identity) takes precedence.  Otherwise the legacy
        ``pin_sha256`` (SHA-256 of the whole certificate DER, E8) is checked.
        A server does not verify its clients here.
        """
        if not self._quic.configuration.is_client:
            return
        if not self._spki_pin_sha256 and not self._pin_sha256:
            return
        cert = getattr(self._quic.tls, "_peer_certificate", None)
        if cert is None:
            self._fail_pin()
            return
        from cryptography.hazmat.primitives import serialization

        try:
            spki = cert.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            der = cert.public_bytes(serialization.Encoding.DER)
        except Exception:  # noqa: BLE001 - malformed peer certificate
            self._fail_pin()
            return
        self.peer_spki_sha256 = hashlib.sha256(spki).hexdigest()
        self.peer_cert_sha256 = hashlib.sha256(der).hexdigest()
        if self._spki_pin_sha256:
            expected = self._spki_pin_sha256
            digest = self.peer_spki_sha256
        else:
            expected = self._pin_sha256
            digest = self.peer_cert_sha256
        if not hmac.compare_digest(digest.encode("ascii"), expected.encode("utf-8")):
            self._fail_pin()

    def _fail_pin(self) -> None:
        self.pin_failed = True
        self.close()
        self._notify_closed()

    def send_message(self, text: str) -> None:
        self.send_bytes(text.encode("utf-8"))

    def open_stream(self) -> int:
        return self._quic.get_next_available_stream_id()

    def send_stream(
        self, stream_id: int, data: bytes, *, end_stream: bool = False
    ) -> None:
        frame = struct.pack("!I", len(data)) + data
        self._quic.send_stream_data(stream_id, frame, end_stream=end_stream)
        self.transmit()

    def send_bytes(self, data: bytes) -> None:
        self.send_stream(self.open_stream(), data, end_stream=True)


class QuicChatSession:
    """A connected chat session; closes its QUIC context on close()."""

    def __init__(
        self,
        session_id: str,
        protocol: QuicChatProtocol,
        stack: AsyncExitStack | None,
        manager: "QuicSessionManager",
    ) -> None:
        self.session_id = session_id
        self.protocol = protocol
        self._stack = stack
        self._manager = manager

    async def send(self, text: str) -> None:
        self.protocol.send_message(text)

    async def send_bytes(self, data: bytes) -> None:
        self.protocol.send_bytes(data)

    def open_stream(self) -> int:
        return self.protocol.open_stream()

    async def send_stream(
        self, stream_id: int, data: bytes, *, end_stream: bool = False
    ) -> None:
        self.protocol.send_stream(stream_id, data, end_stream=end_stream)

    async def close(self) -> None:
        self._manager._sessions.pop(self.session_id, None)
        if self._stack is not None:
            await self._stack.aclose()
        else:
            self.protocol.close()


class QuicSessionManager:
    """One UDP listener plus up to max_sessions active chat sessions."""

    def __init__(
        self,
        max_sessions: int = 16,
        on_message: Callable[[str, bytes], None] | None = None,
        on_state: Callable[[str, str], None] | None = None,
        ping_interval: float = 15.0,
        pin_sha256: str = "",
        spki_pin_sha256: str = "",
    ) -> None:
        self.max_sessions = max(1, min(16, int(max_sessions)))
        self.on_message = on_message
        self.on_state = on_state
        self._ping_interval = max(0.0, float(ping_interval))
        self._pin_sha256 = pin_sha256
        self._spki_pin_sha256 = spki_pin_sha256
        self._sessions: dict[str, QuicChatSession] = {}
        self._server = None
        self._server_config: QuicConfiguration | None = None
        self._protocol_ids: dict[int, str] = {}

    @property
    def active_sessions(self) -> int:
        return len(self._sessions)

    def get_session(self, session_id: str) -> QuicChatSession | None:
        return self._sessions.get(session_id)

    async def start_server(
        self, host: str, port: int, configuration: QuicConfiguration
    ) -> Any:
        """Start the single listening UDP port; returns aioquic's server."""
        self._server_config = configuration
        self._server = await serve(
            host,
            port,
            configuration=configuration,
            create_protocol=self._make_server_protocol,
        )
        return self._server

    def _make_server_protocol(self, *args: Any, **kwargs: Any) -> QuicChatProtocol:
        if len(self._sessions) >= self.max_sessions:
            raise RuntimeError("max sessions reached")
        protocol = QuicChatProtocol(
            *args,
            on_message=self._dispatch_message,
            on_closed=self._protocol_closed,
            ping_interval=self._ping_interval,
            pin_sha256=self._pin_sha256,
            spki_pin_sha256=self._spki_pin_sha256,
            **kwargs,
        )
        session_id = f"in:{id(protocol)}"
        self._protocol_ids[id(protocol)] = session_id
        self._sessions[session_id] = QuicChatSession(
            session_id, protocol, None, self
        )
        if self.on_state is not None:
            self.on_state(session_id, "connected")
        return protocol

    async def connect(
        self,
        session_id: str,
        host: str,
        port: int,
        configuration: QuicConfiguration,
    ) -> QuicChatSession:
        """Open an outbound QUIC chat session, enforcing max_sessions."""
        if len(self._sessions) >= self.max_sessions:
            raise RuntimeError(f"max sessions reached ({self.max_sessions})")
        stack = AsyncExitStack()
        protocol: QuicChatProtocol
        try:
            protocol = await stack.enter_async_context(
                connect(
                    host,
                    port,
                    configuration=configuration,
                    create_protocol=lambda *args, **kwargs: QuicChatProtocol(
                        *args,
                        on_message=self._dispatch_message,
                        on_closed=self._protocol_closed,
                        ping_interval=self._ping_interval,
                        pin_sha256=self._pin_sha256,
                        spki_pin_sha256=self._spki_pin_sha256,
                        **kwargs,
                    ),
                )
            )
        except BaseException:
            await stack.aclose()
            raise
        if getattr(protocol, "pin_failed", False):
            await stack.aclose()
            raise ConnectionError("QUIC certificate pin mismatch")
        self._protocol_ids[id(protocol)] = session_id
        self._sessions[session_id] = QuicChatSession(
            session_id, protocol, stack, self
        )
        if self.on_state is not None:
            self.on_state(session_id, "connected")
        return self._sessions[session_id]

    def _dispatch_message(self, protocol: QuicChatProtocol, payload: bytes) -> None:
        if self.on_message is None:
            return
        session_id = self._protocol_ids.get(id(protocol), "")
        self.on_message(session_id, payload)

    def _protocol_closed(self, protocol: QuicChatProtocol) -> None:
        session_id = self._protocol_ids.pop(id(protocol), "")
        self._sessions.pop(session_id, None)
        if self.on_state is not None and session_id:
            self.on_state(session_id, "closed")

    async def close(self) -> None:
        for session in list(self._sessions.values()):
            await session.close()
        self._sessions.clear()
        if self._server is not None:
            self._server.close()
            self._server = None
            await asyncio.sleep(0)


def make_self_signed_cert(
    directory: str | Path, common_name: str = "localhost"
) -> tuple[Path, Path]:
    """Create a local self-signed cert/key pair for QUIC.

    Peers will pin the certificate fingerprint in the invite; this helper just
    produces the files.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = issuer = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, common_name)]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName(common_name),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = directory / "cert.pem"
    key_path = directory / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def client_configuration(
    idle_timeout: float = 600.0,
    ca_file: str | Path | None = None,
) -> QuicConfiguration:
    """Client config; CA validation is opt-in for the E8 experiment."""
    if ca_file:
        return QuicConfiguration(
            is_client=True,
            alpn_protocols=[ALPN],
            server_name="localhost",
            verify_mode=ssl.CERT_REQUIRED,
            cafile=str(ca_file),
            idle_timeout=idle_timeout,
        )
    return QuicConfiguration(
        is_client=True,
        alpn_protocols=[ALPN],
        server_name="localhost",
        verify_mode=ssl.CERT_NONE,
        idle_timeout=idle_timeout,
    )


def server_configuration(
    cert_path: str | Path, key_path: str | Path, idle_timeout: float = 600.0
) -> QuicConfiguration:
    cfg = QuicConfiguration(
        is_client=False, alpn_protocols=[ALPN], idle_timeout=idle_timeout
    )
    cfg.load_cert_chain(str(cert_path), str(key_path))
    return cfg
