from __future__ import annotations

import argparse
import base64
import os
from dataclasses import dataclass, field

DEFAULT_STUN = ("stun.l.google.com:19302", "stun.cloudflare.com:3478")


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    return raw in ("1", "true", "yes", "on")


def _env_str(name: str, default: str) -> str:
    return os.environ.get(name, "").strip() or default


@dataclass
class Config:
    """Runtime configuration.

    SECURITY: no secret is accepted on the command line and no secret is
    hardcoded. For multi-session GUI use, build a per-contact config with
    :meth:`from_vault`; CLI compatibility still allows environment fallback.
    This object never prints secrets.
    """

    name: str
    peer: str
    port: int
    role: str
    signal_mode: str = "file"
    rendezvous_url: str = ""
    rendezvous_token: str = field(default="", repr=False)
    shared_dir: str = "./state/shared"
    log_dir: str = "./state/logs"
    host: str = "0.0.0.0"
    advertise_host: str = "127.0.0.1"
    message: str | None = None
    chat_wait: float = 2.0
    chat_delay: float = 0.5
    keepalive: float = 15.0
    punch_window: float = 10.0
    punch_interval: float = 0.2
    signal_timeout: float = 60.0
    stun_servers: tuple[str, ...] = DEFAULT_STUN
    stun_timeout: float = 2.0
    replay_window: float = 120.0
    quic_handoff: bool = False
    quic_idle_timeout: float = 600.0
    quic_ping_interval: float = 15.0
    quic_ca_file: str = ""
    quic_pin_sha256: str = ""
    apdm_early_exit: bool = True
    imap_poll_interval: float = 0.5
    imap_uid_cache: bool = True
    # ---- B1 experiment switches (all keep pre-B1 defaults unless set) ----
    lease_ttl: float = 45.0
    lazy_refresh: bool = False
    early_probe: bool = False
    p1_freshness: float = 5.0
    p1_rate_limit: float = 0.5
    p1_v2: bool = True
    responder_listen: float = 0.0
    quic_identity: bool = True
    # ---- M1b optimistic single delivery (responder pre-probe; default off) ----
    m1b_optimistic: bool = False
    # Base grace for B's pre-probe.  1.5 s covers an IMAP poll block plus
    # one lost echo on slow real-mailbox paths; when STUN RTT is large the
    # session may extend this up to m1b_grace_max (see Session).
    m1b_grace: float = 1.5
    m1b_grace_max: float = 2.5
    m1b_grace_adaptive: bool = True
    # Pre-probe P1 cadence.  0.2 s keeps the P1 wire count within the old
    # budget while grace grows from 0.8 s to 1.5 s (8 probes per 1.5 s).
    m1b_probe_interval: float = 0.2
    early_quic_delay: float = 0.0
    contact_id: str = ""
    my_email: str = ""
    peer_email: str = ""
    imap_host: str = ""
    imap_user: str = ""
    imap_password: str = field(default="", repr=False)
    imap_port: int = 993
    imap_ca_file: str = ""
    imap_baseline: bool = False
    smtp_host: str = ""
    smtp_port: int = 465
    smtp_starttls: bool = False
    smtp_ca_file: str = ""
    folder: str = "INBOX"
    _psk: bytes | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        # Experiment switches are environment-only and preserve old defaults
        # unless explicitly set. No secret is read here.
        self.quic_idle_timeout = max(
            1.0, _env_float("P2P_QUIC_IDLE_TIMEOUT", self.quic_idle_timeout)
        )
        self.quic_ping_interval = max(
            0.0, _env_float("P2P_QUIC_PING_INTERVAL", self.quic_ping_interval)
        )
        self.quic_ca_file = _env_str("P2P_QUIC_CA_FILE", self.quic_ca_file)
        self.quic_pin_sha256 = _env_str(
            "P2P_QUIC_PIN_SHA256", self.quic_pin_sha256
        ).lower()
        self.apdm_early_exit = _env_bool(
            "P2P_APDM_EARLY_EXIT", self.apdm_early_exit
        )
        self.imap_poll_interval = max(
            0.05, _env_float("P2P_IMAP_POLL_INTERVAL", self.imap_poll_interval)
        )
        self.imap_uid_cache = _env_bool("P2P_IMAP_UID_CACHE", self.imap_uid_cache)
        self.rendezvous_url = _env_str("P2P_RENDEZVOUS_URL", self.rendezvous_url)
        self.rendezvous_token = _env_str("P2P_RENDEZVOUS_TOKEN", self.rendezvous_token)
        self.lease_ttl = max(0.1, _env_float("P2P_LEASE_TTL", self.lease_ttl))
        self.lazy_refresh = _env_bool("P2P_LAZY_REFRESH", self.lazy_refresh)
        self.early_probe = _env_bool("P2P_EARLY_PROBE", self.early_probe)
        self.p1_freshness = max(0.0, _env_float("P2P_P1_FRESHNESS", self.p1_freshness))
        self.p1_rate_limit = max(
            0.0, _env_float("P2P_P1_RATE_LIMIT", self.p1_rate_limit)
        )
        self.p1_v2 = _env_bool("P2P_P1_V2", self.p1_v2)
        self.responder_listen = _env_float("P2P_RESPONDER_LISTEN", self.responder_listen)
        self.quic_identity = _env_bool("P2P_QUIC_IDENTITY", self.quic_identity)
        self.m1b_optimistic = _env_bool("P2P_M1B_OPTIMISTIC", self.m1b_optimistic)
        self.m1b_grace = max(0.0, _env_float("P2P_M1B_GRACE", self.m1b_grace))
        self.m1b_grace_max = max(
            0.0, _env_float("P2P_M1B_GRACE_MAX", self.m1b_grace_max)
        )
        self.m1b_grace_adaptive = _env_bool(
            "P2P_M1B_GRACE_ADAPTIVE", self.m1b_grace_adaptive
        )
        if self.m1b_grace_max < self.m1b_grace:
            self.m1b_grace_max = self.m1b_grace
        self.m1b_probe_interval = max(
            0.05, _env_float("P2P_M1B_PROBE_INTERVAL", self.m1b_probe_interval)
        )
        self.early_quic_delay = max(
            0.0, _env_float("P2P_EARLY_QUIC_DELAY", self.early_quic_delay)
        )
        self.imap_port = int(_env_float("P2P_IMAP_PORT", float(self.imap_port)))
        self.imap_ca_file = _env_str("P2P_IMAP_CA_FILE", self.imap_ca_file)
        self.imap_baseline = _env_bool("P2P_IMAP_BASELINE", self.imap_baseline)
        self.smtp_ca_file = _env_str("P2P_SMTP_CA_FILE", self.smtp_ca_file)

    @classmethod
    def from_vault(
        cls,
        data: dict,
        contact_id: str | None = None,
        *,
        port: int | None = None,
        role: str | None = None,
        host: str = "0.0.0.0",
        advertise_host: str = "127.0.0.1",
        log_dir: str = "./state/logs",
        stun_servers: tuple[str, ...] = DEFAULT_STUN,
        keepalive: float = 15.0,
        punch_window: float = 300.0,
        signal_timeout: float | None = None,
        replay_window: float | None = None,
        quic_handoff: bool = False,
    ) -> "Config":
        """Build per-contact config; experiment switches still come from env."""
        from .contacts import normalize_role, select_contact

        key, contact = select_contact(data, contact_id)
        identity = data.get("identity")
        if not isinstance(identity, dict):
            raise ValueError("vault has no identity")
        mode = str(identity.get("mode") or "")
        if contact.get("mode") and str(contact["mode"]) != mode:
            raise ValueError(f"contact mode {contact['mode']!r} != identity mode {mode!r}")
        psk_raw = base64.b64decode(str(contact.get("psk_b64") or ""), validate=True)
        if len(psk_raw) != 32:
            raise ValueError("contact PSK must decode to exactly 32 bytes")
        selected_port = int(port or contact.get("local_port") or 40000)
        if not 1 <= selected_port <= 65535:
            raise ValueError("port must be between 1 and 65535")
        selected_role = normalize_role(role or contact.get("role"))
        default_timeout = 600.0 if mode == "smtp" else 300.0
        cfg = cls(
            name=str(identity.get("my_email") or ""),
            peer=str(contact.get("peer_email") or ""),
            port=selected_port,
            role=selected_role,
            signal_mode=mode,
            log_dir=log_dir,
            host=host,
            advertise_host=advertise_host,
            keepalive=keepalive,
            punch_window=punch_window,
            signal_timeout=float(signal_timeout or identity.get("signal_timeout") or default_timeout),
            stun_servers=stun_servers,
            replay_window=float(replay_window or identity.get("replay_window") or default_timeout),
            quic_handoff=quic_handoff,
            contact_id=key,
            my_email=str(identity.get("my_email") or ""),
            peer_email=str(contact.get("peer_email") or ""),
            imap_host=str(identity.get("imap_host") or ""),
            imap_user=str(identity.get("my_email") or ""),
            imap_password=str(identity.get("imap_password") or ""),
            imap_port=int(identity.get("imap_port") or 993),
            imap_ca_file=str(identity.get("imap_ca_file") or ""),
            folder=str(contact.get("folder") or "INBOX"),
        )
        if mode == "smtp":
            cfg.smtp_host = str(identity.get("smtp_host") or "")
            cfg.smtp_port = int(identity.get("smtp_port") or 465)
            cfg.smtp_starttls = bool(identity.get("smtp_starttls"))
            cfg.smtp_ca_file = str(identity.get("smtp_ca_file") or "")
        cfg._psk = psk_raw
        return cfg

    @classmethod
    def from_args(cls, argv: list[str] | None = None) -> "Config":
        p = argparse.ArgumentParser(prog="p2p")
        p.add_argument("--name", required=True, help="local peer name")
        p.add_argument("--peer", required=True, help="remote peer name")
        p.add_argument("--port", type=int, required=True, help="local UDP port")
        p.add_argument("--role", choices=("initiator", "responder"), required=True)
        p.add_argument("--signal", choices=("file", "imap", "smtp"), default="file")
        p.add_argument("--shared-dir", default="./state/shared")
        p.add_argument("--log-dir", default="./state/logs")
        p.add_argument(
            "--advertise-host",
            default="127.0.0.1",
            help="address to advertise; 127.0.0.1 is correct only for same-machine tests",
        )
        p.add_argument("--message", default=None, help="send one message, wait, then exit")
        p.add_argument("--chat-wait", type=float, default=2.0)
        p.add_argument("--chat-delay", type=float, default=0.5)
        p.add_argument(
            "--keepalive",
            type=float,
            default=15.0,
            help="send a UDP keepalive every N seconds; 0 disables",
        )
        p.add_argument("--punch-window", type=float, default=10.0)
        p.add_argument("--signal-timeout", type=float, default=60.0)
        p.add_argument(
            "--stun",
            action="append",
            default=[],
            help="host:port; repeat twice for NAT mapping classification",
        )
        p.add_argument("--stun-timeout", type=float, default=2.0)
        p.add_argument("--replay-window", type=float, default=120.0)
        a = p.parse_args(argv)
        return cls(
            name=a.name,
            peer=a.peer,
            port=a.port,
            role=a.role,
            signal_mode=a.signal,
            shared_dir=a.shared_dir,
            log_dir=a.log_dir,
            advertise_host=a.advertise_host,
            message=a.message,
            chat_wait=a.chat_wait,
            chat_delay=a.chat_delay,
            keepalive=a.keepalive,
            punch_window=a.punch_window,
            signal_timeout=a.signal_timeout,
            stun_servers=tuple(a.stun) if a.stun else DEFAULT_STUN,
            stun_timeout=a.stun_timeout,
            replay_window=a.replay_window,
        )

    def psk_bytes(self) -> bytes | None:
        """Return the explicit PSK, or fall back to P2P_PSK_B64 for CLI use."""
        if self._psk is not None:
            return self._psk
        raw_b64 = os.environ.get("P2P_PSK_B64", "").strip()
        if not raw_b64:
            return None
        try:
            raw = base64.b64decode(raw_b64, validate=True)
        except Exception as exc:  # noqa: BLE001
            raise ValueError("P2P_PSK_B64 is not valid base64") from exc
        if len(raw) != 32:
            raise ValueError("P2P_PSK_B64 must decode to exactly 32 bytes")
        self._psk = raw
        return raw

    def redacted(self) -> dict:
        """Safe to log: never includes the PSK or any password."""
        return {
            "name": self.name,
            "peer": self.peer,
            "port": self.port,
            "role": self.role,
            "signal": self.signal_mode,
            "shared_dir": self.shared_dir,
            "advertise_host": self.advertise_host,
            "crypto": self.psk_bytes() is not None,
            "stun": list(self.stun_servers),
            "keepalive": self.keepalive,
            "replay_window": self.replay_window,
            "quic_idle_timeout": self.quic_idle_timeout,
            "quic_ping_interval": self.quic_ping_interval,
            "apdm_early_exit": self.apdm_early_exit,
            "imap_poll_interval": self.imap_poll_interval,
            "imap_uid_cache": self.imap_uid_cache,
            "lease_ttl": self.lease_ttl,
            "lazy_refresh": self.lazy_refresh,
            "early_probe": self.early_probe,
            "p1_freshness": self.p1_freshness,
            "p1_rate_limit": self.p1_rate_limit,
            "p1_v2": self.p1_v2,
            "responder_listen": self.responder_listen,
            "quic_identity": self.quic_identity,
            "m1b_optimistic": self.m1b_optimistic,
            "m1b_grace": self.m1b_grace,
            "m1b_grace_max": self.m1b_grace_max,
            "m1b_grace_adaptive": self.m1b_grace_adaptive,
            "m1b_probe_interval": self.m1b_probe_interval,
            "early_quic_delay": self.early_quic_delay,
            "imap_port": self.imap_port,
            "imap_baseline": self.imap_baseline,
        }
