"""P1 UDP punch probes: legacy v1 (36 B) and authenticated v2 (69 B).

Wire formats
------------
v1 (legacy, kept for old peers/tests)::

    b"P2P1" | sid (16) | lease (8) | tag (8)              = 36 B
    tag = HMAC-SHA256(psk, sid || lease)[:8]              (zeros if psk is None)

v2 (B1)::

    b"P2P2" | sid (16) | nonce (16) | ts_ms (u64 BE) | flags (1) | lease (8) | tag (16)
    tag = HMAC-SHA256(psk, packet_without_tag)[:16]       = 69 B

- ``flags`` bit 0: 0 = probe, 1 = reply/echo; other bits are reserved and
  must be 0.
- ``ts_ms = int(now * 1000)``; receivers reject packets outside ``freshness``
  seconds (default 5.0 s).
- ``nonce`` is a 32-hex (16 B) value advertised by each side in its
  CANDIDATE.  A probe sent to peer Y carries Y's nonce; a reply echoes the
  same nonce with ``flags=1``.
- Replay dedup (same packet seen within the freshness window), per-address
  echo rate limiting and "never echo a reply" bound the P1 echo storm that
  made handoff sockets handle tens of thousands of probes per 0.1 s.

Compatibility
-------------
``make_probe``/``parse_probe`` keep the old v1 signatures and behaviour, so
legacy peers and the pre-v2 tests keep working.  v2 requires a non-empty
PSK; ``parse_probe_v2`` fails closed when ``psk`` is missing.
"""

from __future__ import annotations

import hashlib
import hmac
import select
import socket
import struct
import time
from dataclasses import dataclass

from .net import fmt_addr

MAGIC = b"P2P1"
MAGIC_V2 = b"P2P2"

SID_LEN = 16
LEASE_LEN = 8
NONCE_LEN = 16
TS_LEN = 8
FLAGS_LEN = 1
TAG_LEN = 8
TAG_V2_LEN = 16

PROBE_LEN = len(MAGIC) + SID_LEN + LEASE_LEN + TAG_LEN  # 36
PROBE_V2_LEN = (
    len(MAGIC_V2) + SID_LEN + NONCE_LEN + TS_LEN + FLAGS_LEN + LEASE_LEN + TAG_V2_LEN
)  # 69

FLAG_REPLY = 0x01
_FLAGS_MASK = FLAG_REPLY

STATS_KEYS = ("sent", "received", "accepted", "echoed", "rejected", "duplicates")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _sid_bytes(sid: str) -> bytes:
    raw = bytes.fromhex(sid)
    if len(raw) != SID_LEN:
        raise ValueError("sid must be 16 bytes of hex")
    return raw


def _lease_bytes(lease_id: str) -> bytes:
    raw = bytes.fromhex(lease_id)
    if len(raw) != LEASE_LEN:
        raise ValueError("lease_id must be 8 bytes of hex")
    return raw


def _nonce_bytes(nonce: str) -> bytes:
    if not isinstance(nonce, str) or len(nonce) != NONCE_LEN * 2:
        raise ValueError("nonce must be 32 hex chars (16 bytes)")
    try:
        raw = bytes.fromhex(nonce)
    except ValueError as exc:
        raise ValueError("nonce must be 32 hex chars (16 bytes)") from exc
    if len(raw) != NONCE_LEN:
        raise ValueError("nonce must be 32 hex chars (16 bytes)")
    return raw


def _normalize_nonce(value: object) -> str:
    """Normalize an optional 32-hex nonce; empty/invalid -> ValueError."""
    text = str(value or "").strip().lower()
    if not text:
        return ""
    _nonce_bytes(text)
    return text


def _accepted_nonce_set(value: object) -> set[str]:
    if value is None:
        return set()
    if isinstance(value, str):
        value = [value]
    out: set[str] = set()
    for item in value:  # type: ignore[union-attr]
        text = str(item).strip().lower()
        if text:
            out.add(text)
    return out


def _as_bytes(data: object) -> bytes | None:
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data)
    return None


def is_probe_packet(data: object) -> bool:
    """True for any datagram whose prefix is a P1 magic (v1 or v2)."""
    raw = _as_bytes(data)
    if raw is None:
        return False
    return raw.startswith(MAGIC) or raw.startswith(MAGIC_V2)


_QUIC_V1 = b"\x00\x00\x00\x01"
_QUIC_V2 = b"\x6b\x33\x43\xcf"


def is_quic_initial(data: object, *, min_len: int = 1200) -> bool:
    """Best-effort detection of a QUIC Initial datagram from the peer.

    Used only as an *early path-established* hint on the M1b responder: if B
    sees A's 1200-byte QUIC Initial while it is still pre-probing (or during
    the fallback serial punch), A has already answered a valid P1 probe and
    entered the early handoff.  The datagram is **not** consumed (the caller
    peeks); it stays queued for the QUIC server that starts next.  Real QUIC
    authentication still happens in the TLS handshake with the PSK-derived
    SPKI pin, so this hint never establishes a session by itself.
    """
    raw = _as_bytes(data)
    if raw is None or len(raw) < max(1, int(min_len)):
        return False
    # Long header (0x80), fixed bit (0x40), packet type 00 = Initial.
    if (raw[0] & 0xF0) != 0xC0:
        return False
    return raw[1:5] in (_QUIC_V1, _QUIC_V2)


# ---------------------------------------------------------------------------
# v1 (legacy) wire helpers
# ---------------------------------------------------------------------------
def make_probe(sid: str, lease_id: str, psk: bytes | None) -> bytes:
    s = _sid_bytes(sid)
    lease = _lease_bytes(lease_id)
    tag = (
        hmac.new(psk, s + lease, hashlib.sha256).digest()[:TAG_LEN]
        if psk
        else b"\x00" * TAG_LEN
    )
    return MAGIC + s + lease + tag


def parse_probe(data: bytes, psk: bytes | None) -> tuple[str, str] | None:
    if len(data) != PROBE_LEN or not data.startswith(MAGIC):
        return None
    s = data[4 : 4 + SID_LEN]
    lease = data[4 + SID_LEN : 4 + SID_LEN + LEASE_LEN]
    tag = data[4 + SID_LEN + LEASE_LEN :]
    if psk is not None:
        expected = hmac.new(psk, s + lease, hashlib.sha256).digest()[:TAG_LEN]
        if not hmac.compare_digest(tag, expected):
            return None
    return s.hex(), lease.hex()


def _parse_probe_v1_detail(
    data: bytes, psk: bytes | None, *, sid: str | None = None
) -> tuple[Probe | None, str]:
    if not data.startswith(MAGIC):
        return None, "magic"
    if len(data) != PROBE_LEN:
        return None, "length"
    s = data[4 : 4 + SID_LEN]
    lease = data[4 + SID_LEN : 4 + SID_LEN + LEASE_LEN]
    tag = data[4 + SID_LEN + LEASE_LEN :]
    if psk is not None:
        expected = hmac.new(psk, s + lease, hashlib.sha256).digest()[:TAG_LEN]
        if not hmac.compare_digest(tag, expected):
            return None, "tag"
    if sid is not None and s.hex() != str(sid).strip().lower():
        return None, "sid"
    return (
        Probe(version=1, sid=s.hex(), lease_id=lease.hex(), raw=bytes(data)),
        "",
    )


# ---------------------------------------------------------------------------
# v2 wire helpers
# ---------------------------------------------------------------------------
def make_probe_v2(
    sid: str,
    lease_id: str,
    psk: bytes,
    nonce: str,
    *,
    ts: float | None = None,
    reply: bool = False,
) -> bytes:
    """Build a 69-byte v2 probe/reply.

    ``ts`` is wall-clock seconds (default ``time.time()``); it is encoded as
    ``ts_ms = int(ts * 1000)``.  ``reply=True`` sets ``flags=1``.
    """
    if not psk:
        raise ValueError("P1 v2 probe requires a non-empty psk")
    s = _sid_bytes(sid)
    lease = _lease_bytes(lease_id)
    n = _nonce_bytes(nonce)
    when = time.time() if ts is None else float(ts)
    if when < 0:
        raise ValueError("ts must be non-negative")
    ts_ms = int(when * 1000)
    flags = FLAG_REPLY if reply else 0
    body = (
        MAGIC_V2
        + s
        + n
        + struct.pack("!Q", ts_ms)
        + bytes((flags,))
        + lease
    )
    tag = hmac.new(bytes(psk), body, hashlib.sha256).digest()[:TAG_V2_LEN]
    return body + tag


def _parse_probe_v2_detail(
    data: bytes,
    psk: bytes | None,
    *,
    sid: str | None = None,
    accepted_nonces: object = None,
    freshness: float | None = 5.0,
    now: float | None = None,
) -> tuple[Probe | None, str]:
    if not data.startswith(MAGIC_V2):
        return None, "magic"
    if len(data) != PROBE_V2_LEN:
        return None, "length"
    if not psk:
        return None, "psk"
    body = data[:-TAG_V2_LEN]
    tag = data[-TAG_V2_LEN:]
    expected = hmac.new(bytes(psk), body, hashlib.sha256).digest()[:TAG_V2_LEN]
    if not hmac.compare_digest(tag, expected):
        return None, "tag"

    s = data[4 : 4 + SID_LEN]
    n = data[4 + SID_LEN : 4 + SID_LEN + NONCE_LEN]
    off = 4 + SID_LEN + NONCE_LEN
    (ts_ms,) = struct.unpack("!Q", data[off : off + TS_LEN])
    off += TS_LEN
    flags = data[off]
    off += FLAGS_LEN
    lease = data[off : off + LEASE_LEN]

    if flags & ~_FLAGS_MASK:
        return None, "flags"
    if sid is not None and s.hex() != str(sid).strip().lower():
        return None, "sid"
    if freshness is not None:
        wall = time.time() if now is None else float(now)
        if abs(wall - ts_ms / 1000.0) > float(freshness):
            return None, "freshness"
    if accepted_nonces is not None:
        if n.hex() not in _accepted_nonce_set(accepted_nonces):
            return None, "nonce"

    return (
        Probe(
            version=2,
            sid=s.hex(),
            lease_id=lease.hex(),
            nonce=n.hex(),
            ts_ms=int(ts_ms),
            reply=bool(flags & FLAG_REPLY),
            raw=bytes(data),
        ),
        "",
    )


def parse_probe_v2(
    data: bytes,
    psk: bytes | None,
    *,
    sid: str | None = None,
    accepted_nonces: object = None,
    freshness: float = 5.0,
    now: float | None = None,
) -> Probe | None:
    """Parse and authenticate a v2 probe/reply; ``None`` on any failure."""
    raw = _as_bytes(data)
    if raw is None:
        return None
    probe, _reason = _parse_probe_v2_detail(
        raw,
        psk,
        sid=sid,
        accepted_nonces=accepted_nonces,
        freshness=freshness,
        now=now,
    )
    return probe


def parse_probe_packet(
    data: bytes,
    psk: bytes | None,
    *,
    sid: str | None = None,
    accepted_nonces: object = None,
    freshness: float = 5.0,
    now: float | None = None,
) -> Probe | None:
    """Auto-detect v1/v2.

    Nonce/freshness checks only apply to v2.  When ``accepted_nonces`` is
    not ``None`` the caller is in v2/challenge mode, so v1 packets are
    rejected (v1 has no nonce).
    """
    raw = _as_bytes(data)
    if raw is None:
        return None
    if raw.startswith(MAGIC_V2):
        return parse_probe_v2(
            raw,
            psk,
            sid=sid,
            accepted_nonces=accepted_nonces,
            freshness=freshness,
            now=now,
        )
    if raw.startswith(MAGIC):
        if accepted_nonces is not None:
            return None
        probe, _reason = _parse_probe_v1_detail(raw, psk, sid=sid)
        return probe
    return None


# ---------------------------------------------------------------------------
# Results / guard
# ---------------------------------------------------------------------------
@dataclass
class Probe:
    version: int  # 1 or 2
    sid: str
    lease_id: str
    nonce: str = ""  # 32 hex (v2)
    ts_ms: int | None = None
    reply: bool = False
    raw: bytes = b""


@dataclass
class ProbeDecision:
    kind: str  # "probe" | "reply"
    peer: tuple[str, int]
    probe: Probe
    echo: bytes | None = None  # v2: fresh reply packet; v1: original datagram; None if rate-limited


class ProbeGuard:
    """Per-session/per-object P1 parser: auth, freshness, nonce, replay, rate limit.

    Mode selection follows the contract: if ``{my_nonce, peer_nonce} - {""}``
    is non-empty the guard only accepts v2 packets; otherwise it only accepts
    v1 (legacy) packets.  v2 mode requires a non-empty ``psk``.

    ``lease_id`` is needed for outgoing probes (``make_probe``); guards that
    only listen/echo (e.g. the initiator's early-probe listener) may omit it.
    ``stats`` may be a caller-owned dict; counters are updated in place so
    live values are visible while ``punch()`` is still running.
    """

    def __init__(
        self,
        psk: bytes | None,
        sid: str,
        my_nonce: str = "",
        peer_nonce: str = "",
        freshness: float = 5.0,
        rate_limit: float = 0.5,
        *,
        lease_id: str = "",
        stats: dict | None = None,
    ) -> None:
        self.psk = psk
        self.sid = _sid_bytes(sid).hex()
        self.my_nonce = _normalize_nonce(my_nonce)
        self.peer_nonce = _normalize_nonce(peer_nonce)
        self.freshness = float(freshness)
        self.rate_limit = float(rate_limit)
        self.lease_id = _lease_bytes(lease_id).hex() if lease_id else ""
        self.accepted_nonces: set[str] = {
            n for n in (self.my_nonce, self.peer_nonce) if n
        }
        if self.is_v2 and not self.psk:
            raise ValueError("P1 v2 ProbeGuard requires a non-empty psk")
        self.stats: dict = stats if stats is not None else {}
        for key in STATS_KEYS:
            try:
                self.stats[key] = int(self.stats.get(key, 0) or 0)
            except (TypeError, ValueError):
                self.stats[key] = 0
        self.last_reject = ""
        self._seen: dict[bytes, float] = {}
        self._last_echo: dict[tuple[str, int], float] = {}
        self._dedupe_horizon = max(self.freshness, 1.0)

    # -- properties ------------------------------------------------------
    @property
    def is_v2(self) -> bool:
        return bool(self.accepted_nonces)

    @property
    def can_send(self) -> bool:
        """True when ``make_probe`` can produce an outgoing probe."""
        if not self.lease_id:
            return False
        if self.is_v2:
            return bool(self.peer_nonce)
        return True

    # -- outgoing --------------------------------------------------------
    def make_probe(self, *, reply: bool = False, now: float | None = None) -> bytes | None:
        """Build a fresh probe (or reply) packet, or ``None`` if listen-only.

        v2 probes carry ``peer_nonce``; v2 replies carry ``my_nonce``.  The
        v1 format has no reply flag (legacy echo re-sends the original
        datagram).  ``sent`` counts probe packets produced for transmission
        (not replies).
        """
        when = time.time() if now is None else float(now)
        if self.is_v2:
            nonce = (self.my_nonce or self.peer_nonce) if reply else self.peer_nonce
            if not self.lease_id or not nonce:
                return None
            raw = make_probe_v2(
                self.sid,
                self.lease_id,
                self.psk,  # type: ignore[arg-type]
                nonce,
                ts=when,
                reply=reply,
            )
        else:
            if not self.lease_id:
                return None
            raw = make_probe(self.sid, self.lease_id, self.psk)
        if not reply:
            self._inc("sent")
        return raw

    # -- incoming --------------------------------------------------------
    def on_datagram(
        self, data: bytes, addr: tuple[str, int], *, now: float | None = None
    ) -> ProbeDecision | None:
        """Process one datagram.

        Non-P1 datagrams return ``None`` without touching counters (they
        belong to QUIC).  P1 packets always increment ``received``; valid,
        fresh, nonce-matching, non-replayed packets are ``accepted`` and
        return a :class:`ProbeDecision`; everything else increments either
        ``rejected`` (bad format/tag/sid/flags/freshness/nonce/version) or
        ``duplicates`` (fresh replay of an already-seen packet).
        """
        raw = _as_bytes(data)
        if raw is None:
            self.last_reject = ""
            return None
        if not (raw.startswith(MAGIC) or raw.startswith(MAGIC_V2)):
            self.last_reject = ""
            return None
        wall = time.time() if now is None else float(now)
        peer = (str(addr[0]), int(addr[1]))
        self._inc("received")

        if self.is_v2:
            if not raw.startswith(MAGIC_V2):
                self._inc("rejected")
                self.last_reject = "version"
                return None
        elif not raw.startswith(MAGIC):
            self._inc("rejected")
            self.last_reject = "version"
            return None

        # Parse through the public entry point so external instrumentation
        # (e.g. T00's P1 meter, which wraps parse_probe_packet/parse_probe)
        # sees every session-phase P1 datagram.  Rejection reasons come from
        # the detail parsers only when the public parse fails.
        probe = parse_probe_packet(
            raw,
            self.psk,
            sid=self.sid,
            accepted_nonces=self.accepted_nonces if self.is_v2 else None,
            freshness=self.freshness,
            now=wall,
        )
        if probe is None:
            if self.is_v2:
                _probe, reason = _parse_probe_v2_detail(
                    raw,
                    self.psk,
                    sid=self.sid,
                    accepted_nonces=self.accepted_nonces,
                    freshness=self.freshness,
                    now=wall,
                )
            else:
                _probe, reason = _parse_probe_v1_detail(raw, self.psk, sid=self.sid)
            self._inc("rejected")
            self.last_reject = reason or "rejected"
            return None

        # Replay dedup applies to v2 only: v1 has neither nonce nor timestamp,
        # so an identical v1 datagram is a normal retransmission.
        if self.is_v2:
            if self._is_duplicate(raw, wall):
                self._inc("duplicates")
                self.last_reject = "duplicate"
                return None
            self._remember(raw, wall)

        self._inc("accepted")
        self.last_reject = ""
        kind = "reply" if probe.reply else "probe"
        echo = self._maybe_echo(probe, peer, wall)
        return ProbeDecision(kind=kind, peer=peer, probe=probe, echo=echo)

    # -- internals -------------------------------------------------------
    def _inc(self, key: str, amount: int = 1) -> None:
        self.stats[key] = int(self.stats.get(key, 0)) + amount

    def _is_duplicate(self, raw: bytes, now: float) -> bool:
        seen_at = self._seen.get(raw)
        if seen_at is None:
            return False
        return (now - seen_at) <= self._dedupe_horizon

    def _remember(self, raw: bytes, now: float) -> None:
        self._seen[raw] = now
        # Prune in batches so a sustained probe flood stays O(1) amortised
        # instead of re-filtering the whole table on every packet.
        if len(self._seen) > 4096:
            horizon = self._dedupe_horizon
            self._seen = {
                k: v for k, v in self._seen.items() if (now - v) <= horizon
            }
            if len(self._seen) > 4096:
                ordered = sorted(
                    self._seen.items(), key=lambda kv: kv[1], reverse=True
                )[:2048]
                self._seen = dict(ordered)

    def _allow_echo(self, peer: tuple[str, int], now: float) -> bool:
        if self.rate_limit <= 0:
            return True
        last = self._last_echo.get(peer)
        if last is None:
            return True
        return (now - last) >= self.rate_limit

    def _maybe_echo(
        self, probe: Probe, peer: tuple[str, int], now: float
    ) -> bytes | None:
        # Never echo a reply: that is what turned one leftover probe into a
        # wire-speed ping-pong storm during QUIC handoff.
        if probe.reply:
            return None
        if not self._allow_echo(peer, now):
            return None
        if probe.version == 2:
            if not self.psk:
                return None
            out = make_probe_v2(
                probe.sid,
                probe.lease_id,
                self.psk,
                probe.nonce,
                ts=now,
                reply=True,
            )
        else:
            out = bytes(probe.raw)
        self._last_echo[peer] = now
        if len(self._last_echo) > 1024:
            keep = {
                k: v for k, v in self._last_echo.items() if (now - v) <= 60.0
            }
            self._last_echo = keep or {peer: now}
        self._inc("echoed")
        return out


# ---------------------------------------------------------------------------
# Blocking punch loop
# ---------------------------------------------------------------------------
def _drain_pending_p1(
    sock: socket.socket,
    guard: ProbeGuard,
    avoid: set[tuple[str, int]],
    logger=None,
    stop_event=None,
    *,
    max_packets: int = 512,
) -> int:
    """Consume P1 datagrams that are already queued on the socket.

    Called by :func:`punch` right after the first valid packet: leftover
    probes from the peer's punch are handled under the same guard (rate
    limit, replay dedup, freshness) instead of sitting in the receive queue
    until the QUIC handoff phase.  Non-P1 datagrams are left untouched in the
    queue (``MSG_PEEK``) for the caller, e.g. legacy chat frames.
    """
    peek_flag = getattr(socket, "MSG_PEEK", None)
    if peek_flag is None:
        return 0
    drained = 0
    while drained < max_packets:
        if stop_event is not None and stop_event.is_set():
            break
        try:
            ready, _, _ = select.select([sock], [], [], 0)
        except (OSError, ValueError):
            break
        if not ready:
            break
        try:
            peeked = sock.recv(2048, peek_flag)
        except OSError:
            break
        if not is_probe_packet(peeked):
            break
        try:
            data, addr = sock.recvfrom(2048)
        except OSError:
            break
        drained += 1
        peer = (str(addr[0]), int(addr[1]))
        if peer in avoid:
            continue
        decision = guard.on_datagram(data, peer, now=time.time())
        if decision is None:
            if logger and guard.last_reject:
                logger.event(
                    "P1_REJECT",
                    peer=fmt_addr(peer),
                    reason=guard.last_reject,
                    p1_version=2 if guard.is_v2 else 1,
                    rejected=guard.stats["rejected"],
                    duplicates=guard.stats["duplicates"],
                    during="drain",
                )
            continue
        if decision.echo is not None:
            try:
                sock.sendto(decision.echo, peer)
            except OSError:
                pass
    return drained


def punch(
    sock: socket.socket,
    peer_addrs: tuple[str, int] | list[tuple[str, int]],
    sid: str,
    lease_id: str,
    psk: bytes | None = None,
    interval: float = 0.2,
    window: float = 30.0,
    logger=None,
    avoid: set[tuple[str, int]] | None = None,
    stop_event=None,
    *,
    my_nonce: str = "",
    peer_nonce: str = "",
    freshness: float = 5.0,
    rate_limit: float = 0.5,
    stats: dict | None = None,
    detect_quic_initial: bool = False,
    quic_initial_seen: list[tuple[str, int]] | None = None,
    phase: str = "",
) -> tuple[str, int] | None:
    """Send P1 probes to one or more candidates until a valid packet arrives.

    Both sides run this at the same time (or one side listens while the other
    probes).  An empty ``peer_addrs`` is allowed: the call then only listens,
    authenticates and echoes probes for up to ``window`` seconds (listen-only,
    used by the responder's long-lived listener).

    Nonce mode: if either ``my_nonce`` or ``peer_nonce`` is non-empty the
    guard speaks v2 only (authenticated 69 B probes, freshness, nonce check,
    replay dedup, rate-limited echoes).  With both empty it speaks legacy v1.

    `avoid` is a set of our own advertised addresses; probes that loop back to
    us (same machine / hairpinning NAT) are ignored so we never self-connect.

    After the first valid packet the remaining queued P1 datagrams (e.g. the
    peer's earlier punch rounds) are drained through the same guard so they do
    not pile up for the QUIC handoff; a succeeding non-P1 datagram (legacy
    chat frame) is left untouched in the socket queue.

    When ``detect_quic_initial`` is true, a peer QUIC Initial already queued on
    the socket is treated as proof that the peer took its early handoff path:
    the datagram is left queued (``MSG_PEEK``) and the peer address is
    returned immediately so the caller can start its QUIC server.  This keeps
    the fallback / lost-echo race from waiting for a P1 reply that may never
    arrive.

    `stats`, when given, is filled in place with the guard counters
    (``sent/received/accepted/echoed/rejected/duplicates``).

    `stop_event` (threading.Event-like) lets the GUI abort a long punch.
    """
    if (
        isinstance(peer_addrs, tuple)
        and len(peer_addrs) == 2
        and isinstance(peer_addrs[1], int)
    ):
        addrs = [(str(peer_addrs[0]), int(peer_addrs[1]))]
    else:
        addrs = [(str(a[0]), int(a[1])) for a in (peer_addrs or [])]
    avoid_set = {(str(a[0]), int(a[1])) for a in (avoid or set())}
    addrs_set = set(addrs)

    guard = ProbeGuard(
        psk,
        sid,
        my_nonce=my_nonce,
        peer_nonce=peer_nonce,
        freshness=freshness,
        rate_limit=rate_limit,
        lease_id=lease_id,
        stats=stats,
    )
    start = time.time()
    next_send = start
    if logger:
        logger.event(
            "PUNCH_TX",
            peers=[fmt_addr(a) for a in addrs],
            window=window,
            p1_version=2 if guard.is_v2 else 1,
            listen_only=not (addrs and guard.can_send),
        )

    while time.time() - start < window:
        if stop_event is not None and stop_event.is_set():
            if logger:
                logger.event(
                    "PUNCH_STOPPED",
                    peers=[fmt_addr(a) for a in addrs],
                    sent=guard.stats["sent"],
                )
            return None

        now = time.time()
        if addrs and guard.can_send and now >= next_send:
            # Re-generate per datagram so every v2 probe carries a fresh ts.
            for addr in addrs:
                probe = guard.make_probe(now=now)
                if probe is None:
                    break
                try:
                    sock.sendto(probe, addr)
                except OSError:
                    pass
            next_send = now + max(0.0, float(interval))

        now = time.time()
        if addrs and guard.can_send:
            wait = max(0.0, min(0.02, next_send - now))
        else:
            # Listen-only: poll at 50 ms so stop_event/window are responsive.
            wait = max(0.0, min(0.05, window - (now - start)))
        r, _, _ = select.select([sock], [], [], wait)
        if not r:
            continue
        if detect_quic_initial and addrs_set:
            # Peek first: a queued QUIC Initial must stay in the socket queue
            # for the handoff server, not be consumed by this P1 loop.
            peek_flag = getattr(socket, "MSG_PEEK", None)
            if peek_flag is not None:
                try:
                    peeked, paddr = sock.recvfrom(2048, peek_flag)
                except (OSError, ValueError):
                    peeked, paddr = b"", None
                if paddr is not None and is_quic_initial(peeked):
                    peer = (str(paddr[0]), int(paddr[1]))
                    if peer in addrs_set and peer not in avoid_set:
                        if quic_initial_seen is not None:
                            quic_initial_seen.append(peer)
                        if logger:
                            logger.event(
                                "QUIC_INITIAL_RX",
                                peer=fmt_addr(peer),
                                phase=phase or "punch",
                                sent=guard.stats.get("sent", 0),
                            )
                        return peer
        try:
            data, addr = sock.recvfrom(2048)
        except OSError:
            continue
        peer = (str(addr[0]), int(addr[1]))
        if peer in avoid_set:
            continue
        decision = guard.on_datagram(data, peer, now=time.time())
        if decision is None:
            if logger and guard.last_reject:
                logger.event(
                    "P1_REJECT",
                    peer=fmt_addr(peer),
                    reason=guard.last_reject,
                    p1_version=2 if guard.is_v2 else 1,
                    rejected=guard.stats["rejected"],
                    duplicates=guard.stats["duplicates"],
                )
            continue
        if decision.echo is not None:
            try:
                sock.sendto(decision.echo, peer)
            except OSError:
                pass
        if logger:
            logger.event(
                "PUNCH_RX",
                peer=fmt_addr(peer),
                sent=guard.stats["sent"],
                p1_version=decision.probe.version,
                reply=decision.probe.reply,
            )
        # Handle leftover probes still queued from the peer's punch now, under
        # the same guard, so they are not left for the QUIC handoff phase.
        _drain_pending_p1(sock, guard, avoid_set, logger, stop_event)
        return peer

    if logger:
        logger.event(
            "PUNCH_TIMEOUT",
            peers=[fmt_addr(a) for a in addrs],
            sent=guard.stats["sent"],
        )
    return None
