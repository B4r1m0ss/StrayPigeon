from __future__ import annotations

import base64
import json
import os
import queue
import secrets
import select
import socket
import sys
import threading
import time

from . import stun
from .candidate import Candidate
from .config import Config
from .log import JsonlLogger
from .net import bind_udp, fmt_addr, parse_addr
from .punch import STATS_KEYS, punch

try:  # P0/P1 v2 probe guard (p1 module); absent only during bootstrap
    from .punch import ProbeGuard
except ImportError:  # pragma: no cover - bootstrap only
    ProbeGuard = None  # type: ignore[assignment,misc]

from .signal.file import FileChannel

try:  # optional dependency: only needed when a PSK is configured
    from .keyexchange import (
        KeyPair,
        derive_session_key,
        open_frame,
        open_signal,
        seal_frame,
        seal_signal,
    )

    HAVE_KX = True
except Exception:  # noqa: BLE001
    HAVE_KX = False


def is_own_message(msg: dict, name: str, instance_id: str) -> bool:
    """Return True if this candidate was produced by this process.

    The visible name can be the same on both sides in shared-mailbox test
    mode (both use the mailbox address). The per-process instance id keeps
    them distinguishable; fall back to the name for older peers that do not
    send an instance id.
    """
    peer_instance = str(msg.get("instance") or "")
    if peer_instance:
        return peer_instance == instance_id
    return str(msg.get("name", "")) == name


def _merge_p1_stats(*parts: dict) -> dict:
    """Sum P1 guard counter dicts (used for M1b pre-probe + serial punch)."""
    out = {key: 0 for key in STATS_KEYS}
    for part in parts:
        for key, value in (part or {}).items():
            try:
                out[key] = int(out.get(key, 0)) + int(value or 0)
            except (TypeError, ValueError):
                continue
    return out


class Session:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.log = JsonlLogger(cfg.log_dir, cfg.name)
        self.instance_id = secrets.token_hex(8)
        self.sock: socket.socket | None = None
        self.chan = None
        self.sid = ""
        self.peer_addr: tuple[str, int] | None = None
        self.my_lease = ""
        self.my_candidates: list[Candidate] = []
        self.peer_candidates: list[Candidate] = []
        self.nat_mapping = "unknown"
        self.seen_sids: set[str] = set()
        # P0/P1 + M1a state
        self.my_nonce = secrets.token_hex(16)
        self.peer_nonce = ""
        self.peer_caps: list[str] = []
        self.early_used = False
        self.p1_stats: dict = {}
        self._early_guard = None
        # M1b optimistic single delivery (responder pre-probe + grace)
        self.m1b_hit = False
        self.m1b_fallback = False
        self.fallback_used = False
        self.m1b_pre_probed = False
        self.m1b_pre_stats: dict = {}
        self.m1b_pre_elapsed: float | None = None
        self.m1b_fallback_reason = ""
        # M1b slow-path diagnostics (stage 0): effective grace and hit source.
        self.m1b_grace_effective: float = float(cfg.m1b_grace)
        self.m1b_hit_via = ""
        self.m1b_quic_initial = False
        self.fallback_quic_initial = False
        self.stun_rtt_s: float | None = None
        self._m1b_pre_observed: tuple[str, int] | None = None
        self.emails_sent = 0
        self._signal_deadline: float | None = None
        self._stop = threading.Event()
        # GUI embedding: no stdin reads, no CHAT prints; outbox for sends.
        self.gui = False
        self.handoff = False
        self.event_sink = None
        self.outbox: queue.Queue[str | None] = queue.Queue()

        try:
            self.psk: bytes | None = cfg.psk_bytes()
        except ValueError as exc:
            raise SystemExit(str(exc)) from exc
        if self.psk is not None and not HAVE_KX:
            raise SystemExit("PSK is set but cryptography is not installed: pip install cryptography")
        self.kp = KeyPair.generate() if self.psk is not None else None
        self.session_key: bytes | None = None
        self.send_seq = 0
        self.recv_seq = 0

    def _emit(self, kind: str, **payload) -> None:
        sink = self.event_sink
        if sink is None:
            return
        try:
            sink(kind, payload)
        except Exception:  # noqa: BLE001
            pass

    def stop(self) -> None:
        self._stop.set()
        try:
            self.outbox.put_nowait(None)
        except queue.Full:
            pass

    # ---- setup ---------------------------------------------------------
    def _channel(self):
        if self.cfg.signal_mode == "file":
            return FileChannel(self.cfg.shared_dir, self.cfg.name, self.cfg.peer)
        if self.cfg.signal_mode == "imap":
            use_cfg = bool(self.cfg.imap_host)
            host = (self.cfg.imap_host if use_cfg else os.environ.get("P2P_IMAP_HOST", "")).strip()
            user = (self.cfg.imap_user if use_cfg else os.environ.get("P2P_IMAP_USER", "")).strip()
            password = self.cfg.imap_password if use_cfg else os.environ.get("P2P_IMAP_PASSWORD", "")
            folder = (self.cfg.folder if use_cfg else os.environ.get("P2P_IMAP_FOLDER", "p2p-demo")).strip()
            if not (host and user and password):
                raise SystemExit("IMAP mode needs IMAP host/user/password")
            from .signal.imap_store import ImapStoreChannel

            return ImapStoreChannel(
                host,
                user,
                password,
                folder,
                uid_cache=self.cfg.imap_uid_cache,
                port=self.cfg.imap_port,
                ca_file=self.cfg.imap_ca_file,
                baseline_existing=self.cfg.imap_baseline,
                on_event=lambda name, fields: self._emit(
                    "event", name=name, **fields
                ),
            )
        if self.cfg.signal_mode == "smtp":
            use_cfg = bool(self.cfg.smtp_host)
            smtp_host = (self.cfg.smtp_host if use_cfg else os.environ.get("P2P_SMTP_HOST", "")).strip()
            smtp_port_raw = (
                str(self.cfg.smtp_port)
                if use_cfg
                else (os.environ.get("P2P_SMTP_PORT", "465").strip() or "465")
            )
            my_email = (self.cfg.my_email if use_cfg else os.environ.get("P2P_MY_EMAIL", "")).strip()
            peer_email = (self.cfg.peer_email if use_cfg else os.environ.get("P2P_PEER_EMAIL", "")).strip()
            imap_host = (self.cfg.imap_host if use_cfg else os.environ.get("P2P_IMAP_HOST", "")).strip()
            user = (self.cfg.imap_user if use_cfg else os.environ.get("P2P_IMAP_USER", "")).strip()
            password = self.cfg.imap_password if use_cfg else os.environ.get("P2P_IMAP_PASSWORD", "")
            folder = (self.cfg.folder if use_cfg else os.environ.get("P2P_SMTP_FOLDER", "INBOX")).strip() or "INBOX"
            if not (smtp_host and my_email and peer_email and imap_host and user and password):
                raise SystemExit(
                    "SMTP mode needs SMTP host / my email / peer email / "
                    "IMAP host / IMAP user / IMAP password"
                )
            try:
                smtp_port = int(smtp_port_raw)
            except ValueError as exc:
                raise SystemExit("SMTP port must be an integer") from exc
            if use_cfg:
                starttls = self.cfg.smtp_starttls
            else:
                starttls = os.environ.get("P2P_SMTP_STARTTLS", "0").lower() in (
                    "1",
                    "true",
                    "yes",
                )
            from .signal.smtp_mail import SmtpMailChannel

            return SmtpMailChannel(
                smtp_host,
                smtp_port,
                my_email,
                peer_email,
                imap_host,
                user,
                password,
                folder,
                starttls,
                uid_cache=self.cfg.imap_uid_cache,
                ca_file=self.cfg.smtp_ca_file,
                imap_port=self.cfg.imap_port,
                imap_ca_file=self.cfg.imap_ca_file,
                baseline_existing=self.cfg.imap_baseline,
                on_event=lambda name, fields: self._emit(
                    "event", name=name, **fields
                ),
            )
        if self.cfg.signal_mode == "http":
            url = (self.cfg.rendezvous_url or os.environ.get("P2P_RENDEZVOUS_URL", "")).strip()
            if not url:
                raise SystemExit("HTTP mode needs a rendezvous URL")
            from .signal.http_rendezvous import HttpRendezvousChannel

            return HttpRendezvousChannel(
                url, self.cfg.name, self.cfg.peer, self.cfg.rendezvous_token
            )
        raise SystemExit(f"signal mode {self.cfg.signal_mode!r} is not implemented yet; use --signal file")

    def _collect_candidates(self) -> None:
        assert self.sock is not None
        now = time.time()
        ttl = max(0.1, float(self.cfg.lease_ttl))
        self.my_lease = secrets.token_hex(8)
        host_ip = self.cfg.advertise_host or "127.0.0.1"
        cands = [
            Candidate("ipv4", host_ip, self.cfg.port, "host", self.my_lease, now, now + ttl, "unknown")
        ]
        srflx: list[Candidate] = []
        stun_rtts: list[float] = []
        for server in list(self.cfg.stun_servers)[:2]:
            try:
                t0 = time.time()
                ip, port = stun.query(self.sock, server, timeout=self.cfg.stun_timeout)
                rtt = max(0.0, time.time() - t0)
                stun_rtts.append(rtt)
                c = Candidate(
                    "ipv4", ip, port, "srflx", self.my_lease, now, now + ttl, "unknown"
                )
                srflx.append(c)
                self.log.event(
                    "STUN_OK",
                    server=server,
                    mapped=fmt_addr((ip, port)),
                    rtt_ms=round(rtt * 1000.0, 3),
                )
            except Exception as exc:  # noqa: BLE001
                self.log.event("STUN_FAIL", server=server, detail=str(exc))
        if stun_rtts:
            ordered = sorted(stun_rtts)
            mid = len(ordered) // 2
            self.stun_rtt_s = (
                ordered[mid]
                if len(ordered) % 2
                else (ordered[mid - 1] + ordered[mid]) / 2.0
            )
        self.m1b_grace_effective = self._effective_m1b_grace()

        if len(srflx) >= 2:
            self.nat_mapping = "eim" if srflx[0].port == srflx[1].port else "apdm"
        else:
            self.nat_mapping = "unknown"
        # EIM usually yields two identical srflx candidates; keep one copy so
        # probe counts / punch loops are not inflated (B report §1.3-7).
        seen_addr: set[tuple[str, int]] = {(host_ip, self.cfg.port)}
        for c in srflx:
            addr = (c.ip, c.port)
            if addr in seen_addr:
                continue
            seen_addr.add(addr)
            cands.append(c)
        for c in cands:
            c.mapping = self.nat_mapping
        self.my_candidates = cands
        self.log.event(
            "CANDIDATES_READY",
            count=len(cands),
            nat=self.nat_mapping,
            ttl=ttl,
            stun_rtt_ms=(
                round(self.stun_rtt_s * 1000.0, 3)
                if self.stun_rtt_s is not None
                else None
            ),
        )

    def _caps(self) -> list[str]:
        caps: list[str] = []
        if self.psk is not None and self.cfg.p1_v2:
            caps.append("p1v2")
        if (
            self.psk is not None
            and self.cfg.p1_v2
            and self.cfg.early_probe
            and self.cfg.quic_handoff
        ):
            caps.append("early_probe")
        return caps

    def _send_candidate(self, seq: int) -> None:
        msg = {
            "type": "CANDIDATE",
            "name": self.cfg.name,
            "instance": self.instance_id,
            "sid": self.sid,
            "ts": time.time(),
            "candidates": [c.to_dict() for c in self.my_candidates],
            "nat": self.nat_mapping,
            "pub": self.kp.public_b64() if self.kp is not None else None,
            "nonce": self.my_nonce if (self.psk is not None and self.cfg.p1_v2) else "",
            "caps": self._caps(),
        }
        blob = json.dumps(msg).encode("utf-8")
        if self.psk is not None:
            envelope = seal_signal(self.psk, self.sid, seq, "CANDIDATE", blob)
            blob = json.dumps(envelope).encode("utf-8")
            self.log.event("SIGNAL_SEALED", seq=seq, type="CANDIDATE")
        _delay = float(os.environ.get("P2P_SIGNAL_SEND_DELAY", "0") or 0)
        if _delay > 0:
            self.log.event("SIGNAL_TX_DELAY", delay=_delay)
            time.sleep(_delay)
        self.chan.send(self.sid, seq, blob)
        self.emails_sent += 1
        self.log.event(
            "CANDIDATE_SENT",
            count=len(self.my_candidates),
            nat=self.nat_mapping,
            seq=seq,
            emails_sent=self.emails_sent,
        )
        self._emit(
            "event",
            name="candidate_sent",
            t=time.time(),
            seq=seq,
            candidates=len(self.my_candidates),
            nonce=self.my_nonce,
            caps=self._caps(),
            emails_sent=self.emails_sent,
        )

    # ---- M1b: responder optimistic pre-probe (single delivery) ---------
    def _effective_m1b_grace(self) -> float:
        """Return B's effective pre-probe grace for this round.

        Base grace (default 1.5 s) already covers one IMAP poll block and one
        lost echo on slow mailbox paths.  If STUN measured a large RTT, extend
        it as ``2 * RTT + 0.5`` clamped to ``m1b_grace_max`` (2.5 s), matching
        the stage-0 slow-path design.  Lacking STUN, the base is used as-is so
        unit tests and LAN runs are deterministic.
        """
        base = max(0.0, float(self.cfg.m1b_grace))
        if base <= 0 or not self.cfg.m1b_grace_adaptive:
            return base
        if self.stun_rtt_s is None:
            return base
        candidate = 2.0 * max(0.0, float(self.stun_rtt_s)) + 0.5
        cap = max(base, float(self.cfg.m1b_grace_max))
        return min(cap, max(base, candidate))

    def _early_listen_margin(self) -> float:
        """Extra early-listen time A allows for B's fallback candidate."""
        base = max(0.0, float(self.cfg.m1b_grace))
        if base <= 0:
            return 0.0
        if not self.cfg.m1b_grace_adaptive:
            return base
        # A does not know B's measured RTT; allow up to the adaptive cap so A
        # does not give up before a slow-path B has finished its grace.
        return max(base, self._effective_m1b_grace(), float(self.cfg.m1b_grace_max))

    def _m1b_eligible(self) -> bool:
        """True when B should try to replace its candidate mail with P1.

        Only peers that advertised ``early_probe`` (and ``p1v2``) are
        listening for a probe before their own candidate wait ends.
        """
        return bool(
            self.cfg.m1b_optimistic
            and self.cfg.early_probe
            and self.cfg.quic_handoff
            and self.cfg.p1_v2
            and self.cfg.m1b_grace > 0
            and self.psk is not None
            and ProbeGuard is not None
            and self.peer_nonce
            and "early_probe" in self.peer_caps
            and "p1v2" in self.peer_caps
        )

    def _m1b_pre_probe(self, peer_msg: dict) -> tuple[str, int] | None:
        """Probe A before sending our candidate; return observed A addr on hit.

        A (initiator with ``early_probe``) is already listening and answers a
        v2 probe carrying its nonce with a fresh reply.  If that reply arrives
        within ``m1b_grace`` B skips its candidate mail (total = 1 mail) and
        hands off directly; otherwise B sets the fallback flags and the caller
        sends the candidate and follows the normal serial path.
        """
        grace = self._effective_m1b_grace()
        self.m1b_grace_effective = grace
        candidates = self._peer_candidates_from_msg(peer_msg)
        started = time.time()
        self.m1b_pre_probed = True
        rtt_ms = (
            round(self.stun_rtt_s * 1000.0, 3)
            if self.stun_rtt_s is not None
            else None
        )
        self.log.event(
            "M1B_PRE_PROBE",
            candidates=len(candidates),
            grace=grace,
            grace_base=float(self.cfg.m1b_grace),
            grace_max=float(self.cfg.m1b_grace_max),
            grace_adaptive=bool(self.cfg.m1b_grace_adaptive),
            stun_rtt_ms=rtt_ms,
            nonce=self.peer_nonce[:8],
        )
        self._emit(
            "event",
            name="m1b_pre_probe",
            t=time.time(),
            candidates=len(candidates),
            grace=grace,
            grace_base=float(self.cfg.m1b_grace),
            grace_max=float(self.cfg.m1b_grace_max),
            stun_rtt_ms=rtt_ms,
            peer_nonce=self.peer_nonce[:8],
        )
        pre_stats: dict = {}
        addr: tuple[str, int] | None = None
        quic_initial_seen: list[tuple[str, int]] = []
        if candidates and self.sock is not None:
            addr = punch(
                self.sock,
                [(c.ip, c.port) for c in candidates],
                self.sid,
                self.my_lease,
                psk=self.psk,
                interval=float(self.cfg.m1b_probe_interval),
                window=grace,
                logger=self.log,
                avoid={(c.ip, c.port) for c in self.my_candidates},
                stop_event=self._stop,
                my_nonce=self.my_nonce,
                peer_nonce=self.peer_nonce,
                freshness=self.cfg.p1_freshness,
                rate_limit=self.cfg.p1_rate_limit,
                stats=pre_stats,
                detect_quic_initial=True,
                quic_initial_seen=quic_initial_seen,
                phase="m1b_pre_probe",
            )
        elapsed = time.time() - started
        self.m1b_pre_stats = dict(pre_stats)
        self.m1b_pre_elapsed = elapsed
        self.p1_stats = dict(pre_stats)
        self.log.event("P1_STATS", phase="m1b_pre_probe", **pre_stats)
        if addr is None and self._stop.is_set():
            # Aborted by user during grace: do not send the candidate mail.
            return None
        if addr is not None:
            self.m1b_hit = True
            self._m1b_pre_observed = addr
            self.m1b_quic_initial = bool(quic_initial_seen)
            self.m1b_hit_via = "quic_initial" if self.m1b_quic_initial else "p1_reply"
            self.log.event(
                "M1B_OPTIMISTIC_HIT",
                peer=fmt_addr(addr),
                elapsed=round(elapsed, 3),
                via=self.m1b_hit_via,
                quic_initial=bool(quic_initial_seen),
                **pre_stats,
            )
            self._emit(
                "event",
                name="m1b_hit",
                t=time.time(),
                peer=fmt_addr(addr),
                elapsed=round(elapsed, 3),
                grace=grace,
                via=self.m1b_hit_via,
                quic_initial=bool(quic_initial_seen),
                **pre_stats,
            )
            return addr
        self.m1b_fallback = True
        self.fallback_used = True
        self.m1b_fallback_reason = "no_candidates" if not candidates else "grace_timeout"
        self.log.event(
            "M1B_FALLBACK",
            grace=grace,
            elapsed=round(elapsed, 3),
            reason=self.m1b_fallback_reason,
            **pre_stats,
        )
        self._emit(
            "event",
            name="m1b_fallback",
            t=time.time(),
            grace=grace,
            elapsed=round(elapsed, 3),
            reason=self.m1b_fallback_reason,
            **pre_stats,
        )
        self._emit(
            "event",
            name="fallback_decided",
            t=time.time(),
            grace=grace,
            elapsed=round(elapsed, 3),
            reason=self.m1b_fallback_reason,
            side="B",
        )
        return None

    def _early_probe_from_socket(self, guard, avoid: set[tuple[str, int]]):
        """Drain the UDP socket for a valid P1 v2 probe addressed to us.

        Used by the M1a initiator while it is still waiting for the
        responder's candidate mail.  Only a fresh v2 *probe* carrying our
        nonce is accepted as proof that the responder is already punching
        towards us; legacy v1 packets and replies cannot trigger the early
        path (they would make stale/queued packets look like a path).
        """
        if self.sock is None or not self.sid:
            return None
        while True:
            try:
                ready, _, _ = select.select([self.sock], [], [], 0)
            except (OSError, ValueError):
                return None
            if not ready:
                return None
            try:
                data, addr = self.sock.recvfrom(2048)
            except OSError:
                return None
            if (addr[0], addr[1]) in avoid:
                continue
            decision = guard.on_datagram(data, addr, now=time.time())
            if decision is None:
                continue
            probe = decision.probe
            if probe.version != 2 or probe.reply or probe.nonce != self.my_nonce:
                continue
            if decision.echo is not None:
                try:
                    self.sock.sendto(decision.echo, addr)
                except OSError:
                    pass
            self.log.event(
                "FIRST_P1",
                peer=fmt_addr(addr),
                version=probe.version,
                nonce=probe.nonce[:8],
            )
            self._emit(
                "event",
                name="first_p1",
                t=time.time(),
                peer=fmt_addr(addr),
                version=probe.version,
            )
            return addr

    def _recv_candidate(
        self, after: int, allow_any_sid: bool, *, early_probe: bool = False
    ):
        deadline = time.time() + self.cfg.signal_timeout
        if early_probe:
            # M1b fallback delays B's candidate by up to m1b_grace; keep the
            # initiator's early listen open for that margin.
            margin = (
                self._early_listen_margin()
                if hasattr(self, "_early_listen_margin")
                else max(0.0, float(getattr(self.cfg, "m1b_grace", 0.0) or 0.0))
            )
            deadline += margin
        self._signal_deadline = deadline
        last = after
        guard = None
        avoid = {(c.ip, c.port) for c in self.my_candidates}
        if (
            early_probe
            and ProbeGuard is not None
            and self.psk is not None
            and self.sid
        ):
            guard = ProbeGuard(
                self.psk,
                self.sid,
                my_nonce=self.my_nonce,
                peer_nonce="",
                freshness=self.cfg.p1_freshness,
                rate_limit=self.cfg.p1_rate_limit,
            )
            self._early_guard = guard
            self.log.event(
                "EARLY_LISTEN",
                nonce=self.my_nonce[:8],
                freshness=self.cfg.p1_freshness,
                m1b_grace_margin=round(
                    self._early_listen_margin()
                    if hasattr(self, "_early_listen_margin")
                    else 0.0,
                    3,
                ),
            )
        next_poll = 0.0
        while time.time() < deadline:
            if self._stop.is_set():
                raise TimeoutError("stopped by user")
            if guard is not None:
                addr = self._early_probe_from_socket(guard, avoid)
                if addr is not None:
                    self.early_used = True
                    self.p1_stats = dict(guard.stats)
                    self.log.event("P1_STATS", **self.p1_stats)
                    delay = float(
                        getattr(self.cfg, "early_quic_delay", 0.0) or 0.0
                    )
                    if delay > 0:
                        self.log.event("EARLY_QUIC_DELAY", delay=delay)
                        self._stop.wait(delay)
                    return None, {"type": "PROBE", "addr": addr}
            now = time.time()
            do_poll = guard is None or now >= next_poll
            if do_poll:
                if guard is not None:
                    next_poll = now + self.cfg.imap_poll_interval
                for seq, blob in self.chan.recv("" if allow_any_sid else self.sid, last):
                    try:
                        if self.psk is not None:
                            envelope = json.loads(blob)
                            if not isinstance(envelope, dict):
                                continue
                            if self.sid and str(envelope.get("sid")) != self.sid:
                                continue
                            plain = open_signal(self.psk, envelope)
                            msg = json.loads(plain)
                        else:
                            msg = json.loads(blob)
                    except Exception as exc:  # noqa: BLE001
                        self.log.event("ERROR", code="E_AUTH", detail=type(exc).__name__)
                        continue

                    # A shared folder/INBOX contains our own messages too.
                    if is_own_message(msg, self.cfg.name, self.instance_id):
                        continue
                    if msg.get("type") != "CANDIDATE":
                        continue
                    try:
                        msg_ts = float(msg.get("ts", 0.0))
                    except (TypeError, ValueError):
                        msg_ts = 0.0
                    if abs(time.time() - msg_ts) > self.cfg.replay_window:
                        self.log.event("ERROR", code="E_REPLAY", detail="stale timestamp")
                        continue
                    sid = str(msg.get("sid") or "")
                    if self.sid and sid != self.sid:
                        continue
                    if sid and sid in self.seen_sids:
                        self.log.event("ERROR", code="E_REPLAY", detail="duplicate sid")
                        continue
                    if not self.sid:
                        self.sid = sid
                    self.seen_sids.add(self.sid)
                    self._emit(
                        "event",
                        name="candidate_received",
                        t=time.time(),
                        seq=seq,
                        sid=sid,
                        nonce=str(msg.get("nonce") or ""),
                        caps=list(msg.get("caps") or []),
                    )
                    return seq, msg
                if guard is None:
                    time.sleep(self.cfg.imap_poll_interval)
                    continue
            # Early-probe path: watch the socket at <=50 ms granularity while
            # still honouring the IMAP polling interval.
            wait = max(0.0, min(0.05, next_poll - time.time()))
            if wait > 0:
                try:
                    select.select([self.sock], [], [], wait)
                except (OSError, ValueError):
                    time.sleep(wait)
        raise TimeoutError("no peer candidate before timeout")

    def _peer_candidates_from_msg(self, msg: dict) -> list[Candidate]:
        out: list[Candidate] = []
        for raw in msg.get("candidates") or []:
            try:
                c = Candidate.from_dict(raw)
            except (KeyError, TypeError, ValueError):
                continue
            if c.family != "ipv4":
                continue
            if c.expires_at and not c.alive():
                continue
            out.append(c)
        if not out and msg.get("addr"):
            try:
                ip, port = parse_addr(str(msg["addr"]))
                now = time.time()
                out = [
                    Candidate(
                        "ipv4",
                        ip,
                        port,
                        "srflx",
                        "",
                        now,
                        now + max(0.1, float(self.cfg.lease_ttl)),
                        "unknown",
                    )
                ]
            except ValueError:
                pass
        out.sort(key=lambda c: 0 if c.kind == "srflx" else 1)
        return out

    # ---- key exchange --------------------------------------------------
    def _derive_session_key(self, peer_msg: dict) -> bool:
        if self.psk is None:
            return True
        peer_pub_b64 = peer_msg.get("pub")
        if not peer_pub_b64 or self.kp is None:
            self.log.event("ERROR", code="E_KEYEXCHANGE", detail="missing peer public key")
            return False
        try:
            peer_pub = base64.b64decode(str(peer_pub_b64), validate=True)
            dh = self.kp.dh(str(peer_pub_b64))
            if self.cfg.role == "initiator":
                initiator_pub, responder_pub = self.kp.public_bytes, peer_pub
            else:
                initiator_pub, responder_pub = peer_pub, self.kp.public_bytes
            self.session_key = derive_session_key(dh, self.sid, initiator_pub, responder_pub)
        except Exception as exc:  # noqa: BLE001
            self.log.event("ERROR", code="E_KEYEXCHANGE", detail=type(exc).__name__)
            return False
        self.log.event("SESSION_KEY_READY", mode="aead")
        return True

    # ---- main flow -----------------------------------------------------
    def run(self) -> int:
        try:
            self.sock = bind_udp(self.cfg.host, self.cfg.port)
            self.chan = self._channel()
            self.log.event("INFO", msg="bound", **self.cfg.redacted())
            self._emit("state", state="bound", name=self.cfg.name, peer=self.cfg.peer)
            self._collect_candidates()

            if self.cfg.role == "initiator":
                self.sid = secrets.token_hex(16)
                self._send_candidate(1)
                use_early = bool(
                    self.cfg.early_probe
                    and self.cfg.p1_v2
                    and self.cfg.quic_handoff
                    and self.psk is not None
                    and ProbeGuard is not None
                )
                _, msg = self._recv_candidate(
                    0, allow_any_sid=False, early_probe=use_early
                )
                if msg.get("type") != "PROBE":
                    self.peer_nonce = str(msg.get("nonce") or "")
                    self.peer_caps = list(msg.get("caps") or [])
            else:
                _, msg = self._recv_candidate(0, allow_any_sid=True)
                self.peer_nonce = str(msg.get("nonce") or "")
                self.peer_caps = list(msg.get("caps") or [])
                m1b_observed: tuple[str, int] | None = None
                if self._m1b_eligible():
                    # M1b: probe A first and skip our candidate mail on a hit.
                    m1b_observed = self._m1b_pre_probe(msg)
                if m1b_observed is None:
                    if self._stop.is_set():
                        raise TimeoutError("stopped by user")
                    if self.cfg.lazy_refresh:
                        # Re-collect now that the peer is known to be online, so
                        # our candidate only has to survive hop2 (B report §2.2).
                        self._collect_candidates()
                    self._send_candidate(1)

            early_addr: tuple[str, int] | None = None
            early_is_m1b = False
            if self.cfg.role == "initiator" and msg.get("type") == "PROBE":
                early_addr = (str(msg["addr"][0]), int(msg["addr"][1]))
            elif (
                self.cfg.role == "responder"
                and self.m1b_hit
                and self._m1b_pre_observed is not None
            ):
                # M1b optimistic hit: A's reply arrived within grace, so our
                # candidate mail was skipped and we already know A's address.
                early_addr = self._m1b_pre_observed
                early_is_m1b = True

            if early_addr is not None:
                self.peer_addr = early_addr
                now = time.time()
                self.peer_candidates = [
                    Candidate(
                        "ipv4",
                        early_addr[0],
                        early_addr[1],
                        "srflx",
                        "",
                        now,
                        now + max(0.1, float(self.cfg.lease_ttl)),
                        "unknown",
                    )
                ]
                if early_is_m1b:
                    self.log.event(
                        "M1B_HIT_READY",
                        peer=fmt_addr(early_addr),
                        sid=self.sid,
                        grace=self.cfg.m1b_grace,
                    )
                    self._emit(
                        "state",
                        state="peer_ready",
                        peer=fmt_addr(early_addr),
                        nat="unknown",
                        candidates=1,
                        early=False,
                        m1b=True,
                    )
                else:
                    self.log.event(
                        "EARLY_PROBE",
                        peer=fmt_addr(early_addr),
                        sid=self.sid,
                        nonce=self.my_nonce[:8],
                    )
                    self._emit(
                        "state",
                        state="peer_ready",
                        peer=fmt_addr(early_addr),
                        nat="unknown",
                        candidates=1,
                        early=True,
                    )
                addr = early_addr
            else:
                self.peer_candidates = self._peer_candidates_from_msg(msg)
                if not self.peer_candidates:
                    self.log.event("ERROR", code="E_NO_CANDIDATE")
                    self._emit("error", code="E_NO_CANDIDATE")
                    return 6
                self.peer_addr = (self.peer_candidates[0].ip, self.peer_candidates[0].port)
                self.log.event(
                    "INFO",
                    msg="peer_ready",
                    peer=fmt_addr(self.peer_addr),
                    peer_nat=str(msg.get("nat") or "unknown"),
                    peer_candidates=len(self.peer_candidates),
                )
                self._emit(
                    "state",
                    state="peer_ready",
                    peer=fmt_addr(self.peer_addr),
                    nat=str(msg.get("nat") or "unknown"),
                    candidates=len(self.peer_candidates),
                    early=False,
                )

                if not self._derive_session_key(msg):
                    self._emit("error", code="E_KEY_EXCHANGE")
                    return 4

                peer_nat = str(msg.get("nat") or "unknown")
                if (
                    self.cfg.apdm_early_exit
                    and self.nat_mapping == "apdm"
                    and peer_nat == "apdm"
                ):
                    self.log.event("ERROR", code="E_SYMMETRIC_NAT")
                    self._emit("error", code="E_SYMMETRIC_NAT")
                    return 5

                # P1 v2 mode whenever both sides advertised a nonce and we
                # have a PSK; otherwise stay on legacy v1 for old peers.
                # Require the peer to have advertised p1v2 as well; a legacy
                # peer that only understands 36 B v1 probes must not be sent
                # v2 (p1 note: fail-closed per guard mode).
                v2 = bool(
                    self.cfg.p1_v2
                    and self.psk
                    and self.peer_nonce
                    and "p1v2" in self.peer_caps
                )
                my_nonce = self.my_nonce if v2 else ""
                peer_nonce = self.peer_nonce if v2 else ""
                if self.cfg.role == "responder":
                    if self.cfg.responder_listen > 0:
                        punch_win = float(self.cfg.responder_listen)
                    elif self.cfg.responder_listen < 0:
                        punch_win = float(self.cfg.punch_window)
                    else:
                        # Keep listening until the initiator's signal-timeout
                        # horizon (+ skew margin) so a slow hop2 cannot make
                        # the responder exit before the initiator starts.
                        remaining = max(
                            0.0,
                            (self._signal_deadline or time.time()) - time.time(),
                        )
                        punch_win = max(float(self.cfg.punch_window), remaining + 5.0)
                else:
                    punch_win = float(self.cfg.punch_window)
                self._emit(
                    "state",
                    state="punching",
                    peer=fmt_addr(self.peer_addr),
                    candidates=len(self.peer_candidates),
                    window=punch_win,
                    p1_version=2 if v2 else 1,
                )
                self._emit(
                    "event",
                    name="punch_start",
                    t=time.time(),
                    window=punch_win,
                    p1_version=2 if v2 else 1,
                )
                self.p1_stats = {}
                serial_quic_seen: list[tuple[str, int]] = []
                addr = punch(
                    self.sock,
                    [(c.ip, c.port) for c in self.peer_candidates],
                    self.sid,
                    self.my_lease,
                    psk=self.psk,
                    interval=self.cfg.punch_interval,
                    window=punch_win,
                    logger=self.log,
                    avoid={(c.ip, c.port) for c in self.my_candidates},
                    stop_event=self._stop,
                    my_nonce=my_nonce,
                    peer_nonce=peer_nonce,
                    freshness=self.cfg.p1_freshness,
                    rate_limit=self.cfg.p1_rate_limit,
                    stats=self.p1_stats,
                    detect_quic_initial=bool(self.m1b_fallback),
                    quic_initial_seen=serial_quic_seen,
                    phase="m1b_serial" if self.m1b_fallback else "serial",
                )
                if addr is not None and serial_quic_seen:
                    self.fallback_quic_initial = True
                    self.log.event(
                        "M1B_FALLBACK_QUIC_INITIAL",
                        peer=fmt_addr(addr),
                        sent=int(self.p1_stats.get("sent", 0) or 0),
                    )
                if self.m1b_pre_stats:
                    # M1b fallback: merge pre-probe + serial counters.
                    self.p1_stats = _merge_p1_stats(self.m1b_pre_stats, self.p1_stats)
                if self.m1b_fallback:
                    self.log.event("P1_STATS", phase="m1b_fallback", **self.p1_stats)
                else:
                    self.log.event("P1_STATS", **self.p1_stats)
                if addr is None:
                    self.log.event("ERROR", code="E_NO_PATH")
                    self._emit("error", code="E_NO_PATH")
                    return 2

                self.peer_addr = addr
            if self.cfg.quic_handoff:
                self.handoff = True
                self.log.event("QUIC_HANDOFF", peer=fmt_addr(addr), sid=self.sid)
                self._emit(
                    "event",
                    name="handoff",
                    t=time.time(),
                    peer=fmt_addr(addr),
                    early=bool(early_addr is not None and not early_is_m1b),
                    m1b=bool(self.m1b_hit),
                    m1b_fallback=bool(self.m1b_fallback),
                )
                self._emit(
                    "state",
                    state="quic_ready",
                    peer=fmt_addr(addr),
                    sid=self.sid,
                )
                return 0
            self.log.event("CONNECTED", peer=fmt_addr(addr))
            self._emit("state", state="connected", peer=fmt_addr(addr))
            self._chat()
            return 0
        except TimeoutError as exc:
            self.log.event("ERROR", code="E_SIGNAL_TIMEOUT", detail=str(exc))
            self._emit("error", code="E_SIGNAL_TIMEOUT", detail=str(exc))
            return 3
        finally:
            self._close()

    # ---- chat ----------------------------------------------------------
    def _send_chat(self, text: str) -> None:
        assert self.sock is not None and self.peer_addr is not None
        if self.session_key is not None:
            self.send_seq += 1
            frame = seal_frame(self.session_key, self.send_seq, text.encode("utf-8"))
            self.sock.sendto(b"DATA " + frame, self.peer_addr)
            self.log.event("DATA_TX", seq=self.send_seq, chars=len(text))
        else:
            self.sock.sendto(b"CHAT " + text.encode("utf-8"), self.peer_addr)
            self.log.event("CHAT_TX", chars=len(text))

    def _pump_chat(self, timeout: float) -> None:
        assert self.sock is not None
        r, _, _ = select.select([self.sock], [], [], timeout)
        if not r:
            return
        try:
            data, addr = self.sock.recvfrom(4096)
        except OSError:
            return
        if data.startswith(b"P2P1") or data.startswith(b"P2P2"):
            return  # a late punch packet; ignore

        if data.startswith(b"PING"):
            try:
                self.sock.sendto(b"PONG", addr)
            except OSError:
                pass
            return
        if data.startswith(b"PONG"):
            return

        if data.startswith(b"DATA "):
            if self.session_key is None:
                self.log.event("ERROR", code="E_AUTH", detail="data frame without session key")
                return
            try:
                seq, plain = open_frame(self.session_key, data[5:], self.recv_seq)
            except Exception as exc:  # noqa: BLE001
                self.log.event("ERROR", code="E_AUTH", detail=type(exc).__name__)
                return
            self.recv_seq = seq
            text = plain.decode("utf-8", errors="replace")
            if self.gui:
                self._emit("chat", text=text, peer=fmt_addr(addr))
            else:
                print(f"[{self.cfg.name}] CHAT {text}", flush=True)
            self.log.event("DATA_RX", peer=fmt_addr(addr), seq=seq, chars=len(text))
            return

        if data.startswith(b"CHAT "):
            if self.session_key is not None:
                self.log.event("ERROR", code="E_AUTH", detail="plaintext frame in encrypted mode")
                return
            text = data[5:].decode("utf-8", errors="replace")
            if self.gui:
                self._emit("chat", text=text, peer=fmt_addr(addr))
            else:
                print(f"[{self.cfg.name}] CHAT {text}", flush=True)
            self.log.event("CHAT_RX", peer=fmt_addr(addr), chars=len(text))

    def _keepalive_loop(self) -> None:
        interval = self.cfg.keepalive
        if interval <= 0:
            return
        while not self._stop.wait(interval):
            if self.sock is None or self.peer_addr is None:
                continue
            try:
                self.sock.sendto(b"PING", self.peer_addr)
            except OSError:
                return

    def _chat_gui(self) -> None:
        if self.cfg.keepalive > 0:
            threading.Thread(target=self._keepalive_loop, daemon=True).start()
        threading.Thread(target=self._recv_loop, daemon=True).start()
        while not self._stop.is_set():
            try:
                text = self.outbox.get(timeout=0.2)
            except queue.Empty:
                continue
            if text is None:
                break
            self._send_chat(text)
        self._stop.set()

    def _chat(self) -> None:
        if self.gui:
            self._chat_gui()
            return
        if self.cfg.keepalive > 0:
            threading.Thread(target=self._keepalive_loop, daemon=True).start()

        if self.cfg.message:
            # Give both sides time to leave the punch loop before the first
            # data frame, otherwise a punch loop could consume it.
            time.sleep(self.cfg.chat_delay)
            self._send_chat(self.cfg.message)
            end = time.time() + self.cfg.chat_wait
            while time.time() < end:
                self._pump_chat(0.1)
            return

        t = threading.Thread(target=self._recv_loop, daemon=True)
        t.start()
        print("type messages; Ctrl-D to quit", flush=True)
        try:
            for line in sys.stdin:
                line = line.rstrip("\n")
                if line:
                    self._send_chat(line)
        except KeyboardInterrupt:
            pass
        self._stop.set()

    def _recv_loop(self) -> None:
        while not self._stop.is_set():
            try:
                self._pump_chat(0.2)
            except OSError:
                break

    def _close(self) -> None:
        self._stop.set()
        if self.kp is not None:
            self.kp.close()
        if self.chan is not None:
            try:
                self.chan.close()
            except Exception:  # noqa: BLE001
                pass
        if self.sock is not None and not self.handoff:
            try:
                self.sock.close()
            except OSError:
                pass
        self.log.close()
