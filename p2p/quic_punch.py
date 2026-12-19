"""UDP hole punching and QUIC on the *same* UDP socket.

QUIC is carried over UDP. A punched NAT mapping is tied to the local UDP
port, so punching on one socket and then starting QUIC on another socket
would waste the punch. This module wraps one asyncio datagram endpoint:

- P1 punch packets (authenticated ``P2P2`` v2 or legacy ``P2P1``) are
  handled in-place by :class:`p2p.punch.ProbeGuard`: freshness, nonce
  check, replay dedup, per-address echo rate limiting, and replies are
  never echoed (the old unconditional echo caused a wire-speed P1 storm
  during QUIC handoff, handling 24k-29k probes in 0.1 s);
- all other datagrams are handed to aioquic's QuicServer / QuicConnection.

The client starts the QUIC handshake only after it has seen a valid P1
probe/reply; the server's QuicServer is already listening on the shared
socket.
"""

from __future__ import annotations

import asyncio
import inspect
import socket
from typing import Callable

from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.asyncio.server import QuicServer
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection

from .punch import ProbeGuard, is_probe_packet
from .quic_transport import QuicChatProtocol

Address = tuple[str, int]


def _protocol_supports_spki_pin() -> bool:
    """Whether QuicChatProtocol currently accepts ``spki_pin_sha256``.

    M3 adds SPKI pinning to ``QuicChatProtocol``; until that lands, an empty
    ``spki_pin_sha256`` simply omits the keyword (legacy behaviour) while a
    non-empty request fails closed instead of silently disabling pinning.
    """
    try:
        params = inspect.signature(QuicChatProtocol.__init__).parameters
    except (TypeError, ValueError):
        return False
    return "spki_pin_sha256" in params


def _chat_protocol_pin_kwargs(
    *, pin_sha256: str, spki_pin_sha256: str
) -> dict[str, str]:
    kwargs: dict[str, str] = {"pin_sha256": pin_sha256}
    if _protocol_supports_spki_pin():
        kwargs["spki_pin_sha256"] = spki_pin_sha256
    elif spki_pin_sha256:
        raise RuntimeError(
            "spki_pin_sha256 requested but QuicChatProtocol does not accept it "
            "(M3 p2p/quic_transport.py change is required)"
        )
    return kwargs


class _PunchBase:
    def __init__(
        self,
        configuration: QuicConfiguration,
        sid: str,
        lease_id: str,
        psk: bytes,
        on_message: Callable[[str, bytes], None] | None = None,
        my_nonce: str = "",
        peer_nonce: str = "",
        freshness: float = 5.0,
        rate_limit: float = 0.5,
        spki_pin_sha256: str = "",
    ) -> None:
        self.configuration = configuration
        self.sid = sid
        self.lease_id = lease_id
        self.psk = psk
        self.on_message = on_message
        self.my_nonce = str(my_nonce or "")
        self.peer_nonce = str(peer_nonce or "")
        self.freshness = float(freshness)
        self.rate_limit = float(rate_limit)
        self.spki_pin_sha256 = str(spki_pin_sha256 or "")
        # stats is shared with the guard so counters are live on the object.
        self.stats: dict[str, int] = {}
        self.p1_handled = 0
        self.guard = ProbeGuard(
            psk,
            sid,
            my_nonce=self.my_nonce,
            peer_nonce=self.peer_nonce,
            freshness=self.freshness,
            rate_limit=self.rate_limit,
            lease_id=lease_id,
            stats=self.stats,
        )
        self.transport: asyncio.DatagramTransport | None = None
        self.observed: Address | None = None
        self._punch_event = asyncio.Event()
        self._punch_tasks: list[asyncio.Task] = []

    def connection_made(self, transport) -> None:
        self.transport = transport

    def connection_lost(self, exc) -> None:
        self.transport = None
        self._cancel_punch()

    def error_received(self, exc) -> None:
        pass

    def _handle_punch(self, data: bytes, addr: Address) -> bool:
        """Handle a P1 datagram in place; return False for QUIC datagrams.

        Every ``P2P1``/``P2P2`` datagram is consumed here, even if rejected
        (stale, forged, wrong nonce, or leftovers from the signalling punch):
        it must never leak into aioquic as a malformed QUIC packet.
        """
        if not is_probe_packet(data):
            return False
        decision = self.guard.on_datagram(data, addr)
        self.p1_handled = int(self.stats.get("received", 0))
        if decision is None:
            return True
        if decision.echo is not None and self.transport is not None:
            try:
                self.transport.sendto(decision.echo, addr)
            except OSError:
                pass
        if self.observed is None:
            self.observed = decision.peer
            self._punch_event.set()
        return True

    async def _punch(
        self, candidates: list[Address], interval: float = 0.2, timeout: float = 15.0
    ) -> Address | None:
        """Punch until a valid P1 packet is seen or ``timeout`` expires.

        Each probe is freshly generated (new v2 timestamp).  Empty
        ``candidates`` - or a v2 guard without ``peer_nonce`` - means
        listen-only: wait for an incoming probe/reply until ``timeout``.
        """
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while True:
            if self.observed is not None:
                return self.observed
            remaining = deadline - loop.time()
            if remaining <= 0:
                break
            if candidates and self.guard.can_send and self.transport is not None:
                for addr in candidates:
                    probe = self.guard.make_probe()
                    if probe is None:
                        break
                    try:
                        self.transport.sendto(probe, addr)
                    except OSError:
                        pass
            try:
                await asyncio.wait_for(
                    self._punch_event.wait(), min(interval, remaining)
                )
            except asyncio.TimeoutError:
                pass
        return self.observed

    def _cancel_punch(self) -> None:
        for task in self._punch_tasks:
            task.cancel()
        self._punch_tasks.clear()


class PunchQuicClient(_PunchBase):
    def __init__(
        self,
        configuration: QuicConfiguration,
        sid: str,
        lease_id: str,
        psk: bytes,
        on_message: Callable[[str, bytes], None] | None = None,
        on_closed: Callable[[], None] | None = None,
        ping_interval: float = 15.0,
        pin_sha256: str = "",
        my_nonce: str = "",
        peer_nonce: str = "",
        freshness: float = 5.0,
        rate_limit: float = 0.5,
        spki_pin_sha256: str = "",
    ) -> None:
        super().__init__(
            configuration,
            sid,
            lease_id,
            psk,
            on_message,
            my_nonce=my_nonce,
            peer_nonce=peer_nonce,
            freshness=freshness,
            rate_limit=rate_limit,
            spki_pin_sha256=spki_pin_sha256,
        )
        self.on_closed = on_closed
        self.quic = QuicConnection(configuration=configuration)
        pin_kwargs = _chat_protocol_pin_kwargs(
            pin_sha256=pin_sha256, spki_pin_sha256=self.spki_pin_sha256
        )
        self.protocol = QuicChatProtocol(
            self.quic,
            on_message=lambda _protocol, data: (
                self.on_message("client", data) if self.on_message else None
            ),
            on_closed=lambda _protocol: (
                self.on_closed() if self.on_closed is not None else None
            ),
            ping_interval=ping_interval,
            **pin_kwargs,
        )

    async def start(
        self,
        local_port: int,
        candidates: list[Address],
        timeout: float = 15.0,
        sock: socket.socket | None = None,
        peer_addr: Address | None = None,
    ) -> Address:
        loop = asyncio.get_running_loop()
        if sock is not None:
            await loop.create_datagram_endpoint(lambda: self, sock=sock)
        else:
            await loop.create_datagram_endpoint(
                lambda: self, local_addr=("0.0.0.0", local_port)
            )
        try:
            if peer_addr is not None:
                # Same-socket direct handoff: the mapping is already open;
                # do not spend a punch window re-validating it.
                self.observed = peer_addr
                observed = peer_addr
            else:
                observed = await self._punch(candidates, timeout=timeout)
        except asyncio.TimeoutError as exc:
            raise TimeoutError("client P2P1 punch timed out") from exc
        if observed is None:
            raise TimeoutError("client P2P1 punch timed out")
        assert self.transport is not None
        self.protocol.connection_made(self.transport)
        self.protocol.connect(observed)
        try:
            await asyncio.wait_for(self.protocol.wait_connected(), timeout)
        except asyncio.TimeoutError as exc:
            raise TimeoutError("client QUIC handshake timed out") from exc
        if getattr(self.protocol, "pin_failed", False):
            raise ConnectionError("QUIC certificate pin mismatch")
        return observed

    def datagram_received(self, data: bytes, addr: Address) -> None:
        if self._handle_punch(data, addr):
            return
        self.protocol.datagram_received(data, addr)

    async def close(self) -> None:
        self._cancel_punch()
        try:
            self.protocol.close()
            await self.protocol.wait_closed()
        except Exception:  # noqa: BLE001
            pass
        if self.transport is not None:
            self.transport.close()
            self.transport = None


class PunchQuicServer(_PunchBase):
    def __init__(
        self,
        configuration: QuicConfiguration,
        sid: str,
        lease_id: str,
        psk: bytes,
        on_message: Callable[[str, bytes], None] | None = None,
        on_closed: Callable[[], None] | None = None,
        ping_interval: float = 15.0,
        pin_sha256: str = "",
        my_nonce: str = "",
        peer_nonce: str = "",
        freshness: float = 5.0,
        rate_limit: float = 0.5,
        spki_pin_sha256: str = "",
    ) -> None:
        super().__init__(
            configuration,
            sid,
            lease_id,
            psk,
            on_message,
            my_nonce=my_nonce,
            peer_nonce=peer_nonce,
            freshness=freshness,
            rate_limit=rate_limit,
            spki_pin_sha256=spki_pin_sha256,
        )
        self.on_closed = on_closed
        self._connected_event = asyncio.Event()
        self._quic_server_attached = False
        pin_kwargs = _chat_protocol_pin_kwargs(
            pin_sha256=pin_sha256, spki_pin_sha256=self.spki_pin_sha256
        )
        self.quic_server = QuicServer(
            configuration=configuration,
            create_protocol=lambda *args, **kwargs: QuicChatProtocol(
                *args,
                on_message=lambda _protocol, data: (
                    self.on_message("server", data) if self.on_message else None
                ),
                on_connected=lambda _protocol: self._connected_event.set(),
                on_closed=lambda _protocol: (
                    self.on_closed() if self.on_closed is not None else None
                ),
                ping_interval=ping_interval,
                **pin_kwargs,
                **kwargs,
            ),
        )

    def _attach_quic_server(self, transport) -> None:
        """Attach ``quic_server.connection_made`` exactly once.

        ``loop.create_datagram_endpoint`` already invokes our
        ``connection_made``; ``start`` used to call
        ``quic_server.connection_made`` a second time (duplicate init).
        """
        if self._quic_server_attached:
            return
        self.quic_server.connection_made(transport)
        self._quic_server_attached = True

    def connection_made(self, transport) -> None:
        super().connection_made(transport)
        self._attach_quic_server(transport)

    async def start(
        self,
        host: str,
        port: int,
        candidates: list[Address] | None = None,
        timeout: float = 15.0,
        sock: socket.socket | None = None,
        skip_punch: bool = False,
    ) -> None:
        loop = asyncio.get_running_loop()
        if sock is not None:
            await loop.create_datagram_endpoint(lambda: self, sock=sock)
        else:
            await loop.create_datagram_endpoint(
                lambda: self, local_addr=(host, port)
            )
        assert self.transport is not None
        # No-op on the normal path (connection_made already attached it);
        # guarantees the transport is attached before start() returns.
        self._attach_quic_server(self.transport)
        if not skip_punch:
            # Empty/None candidates start a listen-only punch task: the server
            # keeps observing/echoing valid probes until timeout (contract
            # §2.3).  The task never blocks start() or QUIC handoff.
            self._punch_tasks.append(
                asyncio.create_task(
                    self._punch(list(candidates or []), timeout=timeout)
                )
            )

    def datagram_received(self, data: bytes, addr: Address) -> None:
        if self._handle_punch(data, addr):
            return
        self.quic_server.datagram_received(data, addr)

    async def wait_connected(self, timeout: float = 20.0) -> None:
        try:
            await asyncio.wait_for(self._connected_event.wait(), timeout)
        except asyncio.TimeoutError as exc:
            raise TimeoutError("server QUIC handshake timed out") from exc

    def protocols(self) -> list[QuicChatProtocol]:
        seen: set[int] = set()
        result: list[QuicChatProtocol] = []
        for protocol in self.quic_server._protocols.values():
            if id(protocol) in seen:
                continue
            seen.add(id(protocol))
            result.append(protocol)
        return result

    def send_message(self, text: str) -> None:
        for protocol in self.protocols():
            protocol.send_message(text)

    async def close(self) -> None:
        self._cancel_punch()
        if self._quic_server_attached:
            self.quic_server.close()
        self.transport = None
