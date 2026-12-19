"""Runtime plumbing for the T00/T05 local delayed-channel experiments.

This module owns:
- loading a ``p2p`` package from an explicit code root (baseline copy or b1 tree);
- a delayed file channel injected into ``Session`` (subclass overrides ``_channel``);
- P1 instrumentation (counts handled during handoff, session-phase P1 RX);
- a fixed two-session driver (A=initiator/alice, B=responder/bob) and the
  post-session QUIC handoff attempt (direct / repunch / newsocket / client-only);
- timeline extraction from captured session events and channel metadata.

No real mailbox, no external network, loopback UDP only.  Secrets (PSK) are
generated per round and never written to logs, raw files or records.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import os
import secrets
import socket
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable

from .channel import DelayedChannel

P1_MAGICS = (b"P2P1", b"P2P2")

# Experiment switches managed by the harness.  All are cleared before a round
# so host environment variables can never leak into a cell.
MANAGED_ENV = (
    "P2P_LEASE_TTL",
    "P2P_LAZY_REFRESH",
    "P2P_EARLY_PROBE",
    "P2P_P1_FRESHNESS",
    "P2P_P1_RATE_LIMIT",
    "P2P_P1_V2",
    "P2P_RESPONDER_LISTEN",
    "P2P_QUIC_IDENTITY",
    "P2P_SIGNAL_SEND_DELAY",
    "P2P_IMAP_POLL_INTERVAL",
    "P2P_IMAP_PORT",
    "P2P_IMAP_CA_FILE",
    "P2P_SMTP_CA_FILE",
    "P2P_APDM_EARLY_EXIT",
    "P2P_QUIC_IDLE_TIMEOUT",
    "P2P_QUIC_PING_INTERVAL",
    "P2P_QUIC_CA_FILE",
    "P2P_QUIC_PIN_SHA256",
    "P2P_IMAP_UID_CACHE",
    "P2P_RENDEZVOUS_URL",
    "P2P_RENDEZVOUS_TOKEN",
)

# env -> Config field type (used when the loaded code exposes these fields).
ENV_TO_FIELD = {
    "P2P_LEASE_TTL": ("lease_ttl", float),
    "P2P_LAZY_REFRESH": ("lazy_refresh", bool),
    "P2P_EARLY_PROBE": ("early_probe", bool),
    "P2P_P1_FRESHNESS": ("p1_freshness", float),
    "P2P_P1_RATE_LIMIT": ("p1_rate_limit", float),
    "P2P_P1_V2": ("p1_v2", bool),
    "P2P_RESPONDER_LISTEN": ("responder_listen", float),
    "P2P_QUIC_IDENTITY": ("quic_identity", bool),
}


class _EnvScope:
    """Clear managed P2P_* vars, apply overrides, restore afterwards."""

    def __init__(self, overrides: dict[str, str]):
        self.overrides = {str(k): str(v) for k, v in (overrides or {}).items()}
        self.old: dict[str, str | None] = {}

    def __enter__(self):
        for key in MANAGED_ENV:
            self.old[key] = os.environ.get(key)
            os.environ.pop(key, None)
        for key, value in self.overrides.items():
            self.old.setdefault(key, os.environ.get(key))
            os.environ[key] = value
        return self

    def __exit__(self, *exc):
        for key, value in self.old.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        return False


def env_scope(overrides: dict[str, str]):
    return _EnvScope(overrides)


# ---------------------------------------------------------------------------
# Code-root loading
# ---------------------------------------------------------------------------
def load_runtime(code_root: str | Path) -> SimpleNamespace:
    """Import the ``p2p`` package from *code_root* and return a namespace."""
    root = Path(code_root).resolve()
    root_s = str(root)
    if root_s in sys.path:
        sys.path.remove(root_s)
    sys.path.insert(0, root_s)
    for name in list(sys.modules):
        if name == "p2p" or name.startswith("p2p."):
            del sys.modules[name]
    import p2p  # noqa: PLC0415
    import p2p.config as config_mod  # noqa: PLC0415
    import p2p.log as log_mod  # noqa: PLC0415
    import p2p.net as net_mod  # noqa: PLC0415
    import p2p.punch as punch_mod  # noqa: PLC0415
    import p2p.quic_punch as quic_punch_mod  # noqa: PLC0415
    import p2p.quic_transport as quic_transport_mod  # noqa: PLC0415
    import p2p.session as session_mod  # noqa: PLC0415

    actual = Path(p2p.__file__).resolve().parent.parent
    if actual != root:
        raise RuntimeError(f"p2p imported from {actual}, expected {root}")
    return SimpleNamespace(
        code_root=root,
        p2p=p2p,
        config_mod=config_mod,
        log_mod=log_mod,
        net_mod=net_mod,
        punch_mod=punch_mod,
        quic_punch_mod=quic_punch_mod,
        quic_transport_mod=quic_transport_mod,
        session_mod=session_mod,
        Config=config_mod.Config,
        Session=session_mod.Session,
        PunchQuicClient=quic_punch_mod.PunchQuicClient,
        PunchQuicServer=quic_punch_mod.PunchQuicServer,
        PunchBase=quic_punch_mod._PunchBase,
        make_self_signed_cert=quic_transport_mod.make_self_signed_cert,
        client_configuration=quic_transport_mod.client_configuration,
        server_configuration=quic_transport_mod.server_configuration,
    )


def git_code_identity(code_root: str | Path, fallback_commit: str = "") -> dict[str, Any]:
    """Return commit/dirty metadata for *code_root* (best effort)."""
    import subprocess  # noqa: PLC0415

    root = Path(code_root)
    out: dict[str, Any] = {"commit": fallback_commit or "unknown", "dirty": False, "head": None}
    try:
        head = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if head.returncode == 0:
            out["head"] = head.stdout.strip()
            out["commit"] = out["head"]
            # Dirty flag is scoped to p2p/ (the code under test).  Harness
            # edits under experiments/ are recorded separately and must not
            # mark the frozen p2p commit as dirty.
            p2p_status = subprocess.run(
                ["git", "-C", str(root), "status", "--porcelain", "--untracked-files=no", "--", "p2p"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            harness_status = subprocess.run(
                [
                    "git", "-C", str(root), "status", "--porcelain",
                    "--untracked-files=no", "--", "experiments",
                ],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            out["dirty"] = bool(p2p_status.stdout.strip())
            out["harness_dirty"] = bool(harness_status.stdout.strip())
            if out["dirty"]:
                out["commit"] = f"{out['head']}+p2p-dirty"
    except Exception:  # noqa: BLE001
        pass
    return out


def dep_versions() -> dict[str, str]:
    import platform  # noqa: PLC0415

    versions = {"python": platform.python_version()}
    try:
        import aioquic  # noqa: PLC0415

        versions["aioquic"] = getattr(aioquic, "__version__", "unknown")
    except Exception:  # noqa: BLE001
        versions["aioquic"] = "missing"
    try:
        import cryptography  # noqa: PLC0415

        versions["cryptography"] = getattr(cryptography, "__version__", "unknown")
    except Exception:  # noqa: BLE001
        versions["cryptography"] = "missing"
    return versions


# ---------------------------------------------------------------------------
# P1 instrumentation
# ---------------------------------------------------------------------------
def _is_p1(data: Any) -> bool:
    return isinstance(data, (bytes, bytearray)) and len(data) >= 4 and bytes(data[:4]) in P1_MAGICS


class P1Meter:
    """Thread-safe counter for P1 activity.

    ``handoff_rx`` counts P1 datagrams reaching ``_PunchBase._handle_punch``
    during the QUIC handoff phase (the T00 storm metric, comparable to the
    prototype's ``p1_handled``).  ``session_rx`` counts P1 datagrams parsed
    during the session/punch/early-probe phase.  Both are raw datagram counts
    (accepted or rejected); guard decision counters are recorded separately
    when the loaded code exposes ``stats``/``p1_stats``.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._parse_depth = threading.local()
        self.reset()

    def reset(self) -> None:
        with self._lock:
            self.handoff_rx = 0
            self.handoff_bytes = 0
            self.handoff_client = 0
            self.handoff_server = 0
            self.session_rx = 0
            self.session_bytes = 0
            self.handoff_active = False
            self.guard_handoff: dict[str, int] = {
                "sent": 0,
                "received": 0,
                "accepted": 0,
                "echoed": 0,
                "rejected": 0,
                "duplicates": 0,
            }
            self.guard_handoff_calls = 0

    # -- events ----------------------------------------------------------
    def set_handoff_active(self, active: bool) -> None:
        with self._lock:
            self.handoff_active = bool(active)

    def _inc_handoff(self, data: bytes, obj: Any, client_cls: Any) -> None:
        with self._lock:
            self.handoff_rx += 1
            self.handoff_bytes += len(data)
            try:
                if client_cls is not None and isinstance(obj, client_cls):
                    self.handoff_client += 1
                else:
                    self.handoff_server += 1
            except Exception:  # noqa: BLE001
                self.handoff_server += 1

    def _inc_session(self, data: bytes) -> None:
        with self._lock:
            self.session_rx += 1
            self.session_bytes += len(data)

    @staticmethod
    def _guard_delta(before: dict[str, Any], after: dict[str, Any]) -> dict[str, int]:
        delta: dict[str, int] = {}
        for key in ("sent", "received", "accepted", "echoed", "rejected", "duplicates"):
            try:
                delta[key] = int(after.get(key, 0) or 0) - int(before.get(key, 0) or 0)
            except (TypeError, ValueError):
                delta[key] = 0
        return delta

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "handoff_rx": self.handoff_rx,
                "handoff_bytes": self.handoff_bytes,
                "handoff_client": self.handoff_client,
                "handoff_server": self.handoff_server,
                "session_rx": self.session_rx,
                "session_bytes": self.session_bytes,
                "guard_handoff_calls": self.guard_handoff_calls,
                "guard_handoff": dict(self.guard_handoff),
            }


def install_p1_meter(rt: SimpleNamespace) -> P1Meter:
    """Instrument the loaded p2p runtime and return its P1Meter."""
    meter = P1Meter()
    base_cls = rt.PunchBase
    client_cls = rt.PunchQuicClient

    def _wrap_handle_punch(orig):
        def counted(self, data, addr, *args, **kwargs):
            is_p1 = _is_p1(data)
            if is_p1:
                meter._inc_handoff(bytes(data), self, client_cls)
            before: dict[str, Any] = {}
            stats_obj = getattr(self, "stats", None)
            if isinstance(stats_obj, dict):
                try:
                    before = {k: int(v or 0) for k, v in stats_obj.items()}
                except Exception:  # noqa: BLE001
                    before = {}
            result = orig(self, data, addr, *args, **kwargs)
            if is_p1:
                with meter._lock:
                    meter.guard_handoff_calls += 1
                after: dict[str, Any] = {}
                stats_obj = getattr(self, "stats", None)
                if isinstance(stats_obj, dict):
                    try:
                        after = {k: int(v or 0) for k, v in stats_obj.items()}
                    except Exception:  # noqa: BLE001
                        after = {}
                if before or after:
                    delta = meter._guard_delta(before, after)
                    with meter._lock:
                        for key, val in delta.items():
                            if key in meter.guard_handoff:
                                meter.guard_handoff[key] += val
            return result

        return counted

    if hasattr(base_cls, "_handle_punch"):
        base_cls._handle_punch = _wrap_handle_punch(base_cls._handle_punch)
    elif hasattr(base_cls, "datagram_received"):
        def _wrap_datagram(orig):
            def counted(self, data, addr, *args, **kwargs):
                if _is_p1(data):
                    meter._inc_handoff(bytes(data), self, client_cls)
                return orig(self, data, addr, *args, **kwargs)

            return counted

        base_cls.datagram_received = _wrap_datagram(base_cls.datagram_received)

    # Session/punch/early phase: count P1 datagrams that reach the parse
    # layer outside the handoff phase.  A both phase flag and a re-entrancy
    # guard prevent double counting when guards call parser helpers.
    def _wrap_parser(orig):
        def counted(data, *args, **kwargs):
            depth = getattr(meter._parse_depth, "n", 0)
            count = False
            if depth == 0 and _is_p1(data):
                with meter._lock:
                    active = meter.handoff_active
                count = not active
            meter._parse_depth.n = depth + 1
            try:
                if count:
                    meter._inc_session(bytes(data))
                return orig(data, *args, **kwargs)
            finally:
                meter._parse_depth.n = depth

        return counted

    punch_mod = rt.punch_mod
    patched_any = False
    for fn_name in ("parse_probe_packet", "parse_probe"):
        fn = getattr(punch_mod, fn_name, None)
        if callable(fn):
            setattr(punch_mod, fn_name, _wrap_parser(fn))
            patched_any = True
    meter.parser_patched = patched_any  # type: ignore[attr-defined]
    return meter


# ---------------------------------------------------------------------------
# Round specification and session driver
# ---------------------------------------------------------------------------
@dataclass
class RoundSpec:
    round: int
    arm: str
    handoff_arm: str = "direct"  # direct | repunch | newsocket
    hop1: float = 0.2
    hop2: float = 3.0
    punch_window: float = 10.0
    signal_timeout: float = 15.0
    start_delay_a: float = 0.0
    start_delay_b: float = 0.0
    env: dict[str, str] = field(default_factory=dict)
    imap_poll_interval: float = 0.05
    replay_window: float = 120.0
    handoff_timeout: float = 10.0
    client_only_probe_timeout: float = 2.0
    psk: bytes | None = None
    name_a: str = "alice"
    name_b: str = "bob"

    def resolved_replay_window(self) -> float:
        return max(self.replay_window, self.hop1 + self.hop2 + 60.0)


def alloc_ports(n: int = 2) -> list[int]:
    """Reserve *n* distinct ephemeral UDP ports (closed before Session binds)."""
    socks: list[socket.socket] = []
    ports: list[int] = []
    try:
        for _ in range(n):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind(("0.0.0.0", 0))
            socks.append(s)
            ports.append(int(s.getsockname()[1]))
    finally:
        for s in socks:
            try:
                s.close()
            except OSError:
                pass
    return ports


def _config_overrides_from_env(env: dict[str, str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for env_key, (field_name, kind) in ENV_TO_FIELD.items():
        if env_key not in env:
            continue
        raw = env[env_key]
        try:
            if kind is bool:
                out[field_name] = raw.strip().lower() in ("1", "true", "yes", "on")
            elif kind is float:
                out[field_name] = float(raw)
        except ValueError:
            pass
    return out


def _build_config(rt: SimpleNamespace, base: dict[str, Any], env: dict[str, str]):
    """Construct Config, passing experiment knobs explicitly when supported."""
    import dataclasses  # noqa: PLC0415

    try:
        field_names = {f.name for f in dataclasses.fields(rt.Config)}
    except Exception:  # noqa: BLE001
        field_names = set()
    overrides = {
        k: v for k, v in _config_overrides_from_env(env).items() if k in field_names
    }
    merged = dict(base)
    merged.update(overrides)
    return rt.Config(**merged)


def _make_delayed_session(rt: SimpleNamespace, cfg, delay_s: float, transcript: list[dict]):
    Session = rt.Session

    class DelayedSession(Session):
        def _channel(self):
            return DelayedChannel(
                self.cfg.shared_dir,
                self.cfg.name,
                self.cfg.peer,
                delay_s=delay_s,
                transcript=transcript,
            )

    return DelayedSession(cfg)


def _handoff_state(session) -> dict[str, Any]:
    peer_candidates = []
    for cand in getattr(session, "peer_candidates", None) or []:
        try:
            peer_candidates.append((str(cand.ip), int(cand.port)))
        except Exception:  # noqa: BLE001
            continue
    sock = getattr(session, "sock", None)
    return {
        "handoff": bool(getattr(session, "handoff", False)),
        "sock": sock,
        "peer_addr": getattr(session, "peer_addr", None),
        "peer_candidates": peer_candidates,
        "sid": getattr(session, "sid", ""),
        "psk": getattr(session, "psk", None),
        "role": getattr(getattr(session, "cfg", None), "role", ""),
        "my_nonce": getattr(session, "my_nonce", "") or "",
        "peer_nonce": getattr(session, "peer_nonce", "") or "",
        "early_used": bool(getattr(session, "early_used", False)),
        "p1_stats": dict(getattr(session, "p1_stats", {}) or {}),
    }


def _safe_close_sock(sock) -> None:
    if sock is None:
        return
    try:
        sock.close()
    except Exception:  # noqa: BLE001
        pass


def _state_times(events: list[tuple[float, str, str, dict]], side: str) -> dict[str, float]:
    out: dict[str, float] = {}
    for t, s, kind, payload in events:
        if s != side or kind != "state":
            continue
        state = payload.get("state") if isinstance(payload, dict) else None
        if state:
            out.setdefault(str(state), t)
    return out


def _named_event_times(events: list[tuple[float, str, str, dict]], side: str) -> dict[str, float]:
    out: dict[str, float] = {}
    for t, s, kind, payload in events:
        if s != side or kind != "event" or not isinstance(payload, dict):
            continue
        name = payload.get("name") or payload.get("event")
        if name:
            out.setdefault(str(name), t)
    return out


def _collect_errors(
    events: list[tuple[float, str, str, dict]],
    exceptions: dict[str, str],
    rc: dict[str, int | None],
) -> list[dict[str, Any]]:
    errors: list[dict[str, Any]] = []
    for t, side, kind, payload in events:
        if kind == "error" or (isinstance(payload, dict) and payload.get("state") == "error"):
            code = "E_UNKNOWN"
            detail = ""
            if isinstance(payload, dict):
                code = str(payload.get("code") or payload.get("error") or "E_UNKNOWN")
                detail = str(payload.get("detail") or "")
            errors.append({"side": side, "code": code, "detail": detail, "t": float(t)})
    for side, detail in exceptions.items():
        errors.append({"side": side, "code": "E_EXCEPTION", "detail": detail, "t": None})
    for side, value in rc.items():
        if value not in (0, None):
            if not any(e["side"] == side and e["t"] is not None for e in errors):
                errors.append(
                    {"side": side, "code": f"E_RC_{value}", "detail": "", "t": None}
                )
    errors.sort(key=lambda item: item["t"] if item["t"] is not None else float("inf"))
    return errors


def run_pair(rt: SimpleNamespace, spec: RoundSpec, meter: P1Meter, base_dir: Path) -> dict[str, Any]:
    """Run one A/B session pair under *spec* and attempt the QUIC handoff.

    Returns a raw outcome dict consumed by :mod:`records`.
    ``base_dir`` is an ephemeral working directory (logs/scripts); raw archive
    files are written by the caller from the returned events/logs.
    """
    base_dir = Path(base_dir)
    shared = base_dir / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    log_dir_a = base_dir / "logs-alice"
    log_dir_b = base_dir / "logs-bob"
    transcript: list[dict[str, Any]] = []
    events: list[tuple[float, str, str, dict]] = []
    events_lock = threading.Lock()
    psk = spec.psk or secrets.token_bytes(32)
    ports = alloc_ports(2)
    port_a, port_b = ports[0], ports[1]

    def _sink(side: str) -> Callable[[str, dict], None]:
        def sink(kind: str, payload: dict) -> None:
            with events_lock:
                events.append((time.time(), side, str(kind), dict(payload or {})))

        return sink

    replay_window = spec.resolved_replay_window()
    env = dict(spec.env)
    rc: dict[str, int | None] = {"A": None, "B": None}
    exceptions: dict[str, str] = {}
    done = {"A": threading.Event(), "B": threading.Event()}
    sessions: dict[str, Any] = {}
    t0 = time.time()
    handoff: dict[str, Any] = {"attempted": False, "ok": False, "reason": "not_started"}

    meter.reset()
    try:
        with env_scope(env):
            base_a = dict(
                name=spec.name_a,
                peer=spec.name_b,
                port=port_a,
                role="initiator",
                signal_mode="file",
                shared_dir=str(shared),
                log_dir=str(log_dir_a),
                host="0.0.0.0",
                advertise_host="127.0.0.1",
                keepalive=0.0,
                punch_window=spec.punch_window,
                signal_timeout=spec.signal_timeout,
                imap_poll_interval=spec.imap_poll_interval,
                quic_handoff=True,
                replay_window=replay_window,
                stun_servers=(),
                quic_idle_timeout=10.0,
                quic_ping_interval=0.0,
            )
            base_b = dict(
                base_a,
                name=spec.name_b,
                peer=spec.name_a,
                port=port_b,
                role="responder",
                log_dir=str(log_dir_b),
            )
            cfg_a = _build_config(rt, base_a, env)
            cfg_b = _build_config(rt, base_b, env)
            cfg_a._psk = psk
            cfg_b._psk = psk
            sA = _make_delayed_session(rt, cfg_a, hop_delay(spec, "A"), transcript)
            sB = _make_delayed_session(rt, cfg_b, hop_delay(spec, "B"), transcript)
            sA.gui = True
            sB.gui = True
            sA.event_sink = _sink("A")
            sB.event_sink = _sink("B")
            sessions = {"A": sA, "B": sB}
            t0 = time.time()

            def _runner(side: str, sess) -> None:
                try:
                    rc[side] = int(sess.run())
                except Exception as exc:  # noqa: BLE001
                    exceptions[side] = f"{type(exc).__name__}: {exc}"
                    with events_lock:
                        events.append(
                            (
                                time.time(),
                                side,
                                "exception",
                                {"type": type(exc).__name__, "detail": str(exc)[:300]},
                            )
                        )
                finally:
                    done[side].set()

            def _thread(side: str, sess, delay: float) -> threading.Thread:
                def target() -> None:
                    wait = t0 + delay - time.time()
                    if wait > 0:
                        time.sleep(wait)
                    _runner(side, sess)

                return threading.Thread(target=target, name=f"session-{side}", daemon=True)

            tA = _thread("A", sA, spec.start_delay_a)
            tB = _thread("B", sB, spec.start_delay_b)
            tB.start()
            tA.start()

            last_start = max(spec.start_delay_a, spec.start_delay_b)
            join_deadline = (
                t0
                + last_start
                + max(spec.signal_timeout, spec.hop1 + spec.hop2 + spec.punch_window + 5.0)
                + spec.punch_window
                + 30.0
            )
            done["A"].wait(max(0.0, join_deadline - time.time()))
            done["B"].wait(max(0.0, join_deadline - time.time()))
            timed_out = not (done["A"].is_set() and done["B"].is_set())
            if timed_out:
                for sess in sessions.values():
                    try:
                        sess.stop()
                    except Exception:  # noqa: BLE001
                        pass
                tA.join(timeout=5.0)
                tB.join(timeout=5.0)

            state = {side: _handoff_state(sess) for side, sess in sessions.items()}
            session_state = {
                side: {
                    "handoff": st["handoff"],
                    "peer_addr": st["peer_addr"],
                    "peer_candidates": st["peer_candidates"],
                    "sid": st["sid"],
                    "role": st["role"],
                    "my_nonce": st["my_nonce"],
                    "peer_nonce": st["peer_nonce"],
                    "early_used": st["early_used"],
                    "p1_stats": st["p1_stats"],
                    "has_sock": st["sock"] is not None,
                }
                for side, st in state.items()
            }

            if timed_out:
                handoff = {"attempted": False, "ok": False, "reason": "session_timeout"}
            elif state["A"]["handoff"] and state["B"]["handoff"] and state["A"]["sock"] is not None and state["B"]["sock"] is not None:
                handoff = run_handoff_full(
                    rt,
                    state["A"],
                    state["B"],
                    spec=spec,
                    meter=meter,
                    cert_dir=base_dir / "cert",
                )
            elif state["A"]["handoff"] and state["A"]["sock"] is not None:
                handoff = run_client_only_probe(
                    rt,
                    state["A"],
                    spec=spec,
                    meter=meter,
                    cert_dir=base_dir / "cert",
                )
            else:
                handoff = {
                    "attempted": False,
                    "ok": False,
                    "reason": "no_side_handed_off",
                    "a_handoff": bool(state["A"]["handoff"]),
                    "b_handoff": bool(state["B"]["handoff"]),
                }

            # Copy session logs before closing sessions (raw archive writer
            # reads them later from base_dir; keep them on disk).
            for side, sess in sessions.items():
                try:
                    sess.stop()
                except Exception:  # noqa: BLE001
                    pass
            for side, sess in sessions.items():
                _safe_close_sock(getattr(sess, "sock", None))
    finally:
        for sess in sessions.values():
            try:
                sess.stop()
            except Exception:  # noqa: BLE001
                pass
            _safe_close_sock(getattr(sess, "sock", None))

    meter_snapshot = meter.snapshot()
    channel_stats = {}
    for side, name in (("A", spec.name_a), ("B", spec.name_b)):
        channel_stats[side] = {
            "sent": sum(1 for r in transcript if r.get("event") == "send" and r.get("from") == name),
            "observed": sum(
                1 for r in transcript if r.get("event") == "observed_by_recv" and r.get("by") == name
            ),
        }

    return {
        "t0": t0,
        "events": sorted(events, key=lambda item: item[0]),
        "transcript": transcript,
        "rc": rc,
        "exceptions": exceptions,
        "timed_out": timed_out,
        "handoff": handoff,
        "meter": meter_snapshot,
        "session_state": session_state,
        "channel_stats": channel_stats,
        "psk": psk,  # ephemeral; never serialized
        "ports": {"A": port_a, "B": port_b},
        "log_dirs": {"A": log_dir_a, "B": log_dir_b},
        "base_dir": base_dir,
    }


def hop_delay(spec: RoundSpec, side: str) -> float:
    """A->B delay is hop1 (A's channel); B->A delay is hop2 (B's channel)."""
    return spec.hop1 if side == "A" else spec.hop2


# ---------------------------------------------------------------------------
# QUIC handoff helpers
# ---------------------------------------------------------------------------
_CERT_CACHE: dict[str, tuple[Path, Path]] = {}
_CERT_LOCK = threading.Lock()


def _ensure_cert(rt: SimpleNamespace, cert_dir: Path) -> tuple[Path, Path]:
    key = str(Path(cert_dir).resolve())
    with _CERT_LOCK:
        if key in _CERT_CACHE:
            return _CERT_CACHE[key]
        cert_dir = Path(cert_dir)
        cert_dir.mkdir(parents=True, exist_ok=True)
        cert, key_path = rt.make_self_signed_cert(cert_dir)
        _CERT_CACHE[key] = (cert, key_path)
        return _CERT_CACHE[key]


def _punch_kwargs(rt: SimpleNamespace, cls, state: dict[str, Any], spec: RoundSpec) -> dict[str, Any]:
    """Pass nonce/freshness/rate-limit keywords supported by the loaded class."""
    try:
        params = set(inspect.signature(cls.__init__).parameters)
    except (TypeError, ValueError):
        params = set()
    kwargs: dict[str, Any] = {}
    my_nonce = str(state.get("my_nonce") or "")
    peer_nonce = str(state.get("peer_nonce") or "")
    if "my_nonce" in params:
        kwargs["my_nonce"] = my_nonce
    if "peer_nonce" in params:
        kwargs["peer_nonce"] = peer_nonce
    if "freshness" in params:
        try:
            kwargs["freshness"] = float(spec.env.get("P2P_P1_FRESHNESS", "5.0"))
        except ValueError:
            kwargs["freshness"] = 5.0
    if "rate_limit" in params:
        try:
            kwargs["rate_limit"] = float(spec.env.get("P2P_P1_RATE_LIMIT", "0.5"))
        except ValueError:
            kwargs["rate_limit"] = 0.5
    return kwargs


def _build_punch_objects(
    rt: SimpleNamespace,
    sconf,
    cconf,
    hA: dict[str, Any],
    hB: dict[str, Any],
    spec: RoundSpec,
    got: list[tuple[str, bytes, float]],
):
    on_message = lambda side, data: got.append((side, bytes(data), time.time()))  # noqa: E731
    server_kwargs = _punch_kwargs(rt, rt.PunchQuicServer, hB, spec)
    client_kwargs = _punch_kwargs(rt, rt.PunchQuicClient, hA, spec)
    server = rt.PunchQuicServer(
        sconf,
        hB["sid"],
        secrets.token_hex(8),
        hB["psk"],
        on_message=on_message,
        **server_kwargs,
    )
    client = rt.PunchQuicClient(
        cconf,
        hA["sid"],
        secrets.token_hex(8),
        hA["psk"],
        on_message=on_message,
        **client_kwargs,
    )
    return client, server


async def _handoff_full_async(
    rt: SimpleNamespace,
    hA: dict[str, Any],
    hB: dict[str, Any],
    spec: RoundSpec,
    meter: P1Meter,
    cert_dir: Path,
) -> dict[str, Any]:
    cert, key_path = _ensure_cert(rt, cert_dir)
    sconf = rt.server_configuration(cert, key_path, idle_timeout=10.0)
    cconf = rt.client_configuration(idle_timeout=10.0)
    got: list[tuple[str, bytes, float]] = []
    client, server = _build_punch_objects(rt, sconf, cconf, hA, hB, spec, got)
    loop = asyncio.get_running_loop()
    arm = spec.handoff_arm
    srv_sock = hB["sock"]
    cli_sock = hA["sock"]
    srv_candidates = list(hB["peer_candidates"])
    cli_candidates = list(hA["peer_candidates"])
    peer_addr = hA["peer_addr"]
    skip_punch = True
    if arm == "repunch":
        skip_punch = False
        peer_addr = None
    elif arm == "newsocket":
        cli_sock = None
        skip_punch = True
        peer_addr = hA["peer_addr"]
        cli_candidates = []
    t_handoff0 = time.time()
    meter.set_handoff_active(True)
    result: dict[str, Any] = {
        "attempted": True,
        "mode": arm,
        "ok": False,
        "t_handoff0": t_handoff0,
        "t_connected": None,
        "handshake_s": None,
        "msg_rtt_s": None,
        "client_to_server_ok": False,
        "server_to_client_ok": False,
        "got": [],
        "error": None,
    }
    srv_task = None
    cli_task = None
    try:
        srv_task = asyncio.create_task(
            server.start(
                "0.0.0.0",
                0,
                candidates=srv_candidates,
                timeout=spec.handoff_timeout,
                sock=srv_sock,
                skip_punch=skip_punch,
            )
        )
        await asyncio.wait_for(srv_task, timeout=spec.handoff_timeout + 2.0)
        cli_task = asyncio.create_task(
            client.start(
                0,
                cli_candidates,
                timeout=spec.handoff_timeout,
                sock=cli_sock,
                peer_addr=peer_addr,
            )
        )
        await asyncio.wait_for(cli_task, timeout=spec.handoff_timeout + 5.0)
        result["t_connected"] = time.time()
        result["handshake_s"] = round(result["t_connected"] - t_handoff0, 4)
        await asyncio.wait_for(server.wait_connected(timeout=spec.handoff_timeout), timeout=spec.handoff_timeout + 2.0)
        # client -> server message
        t_msg0 = time.time()
        try:
            client.protocol.send_message("hello-t00t05")
        except Exception as exc:  # noqa: BLE001
            result["error"] = f"send hello: {type(exc).__name__}: {exc}"
        deadline = loop.time() + 2.0
        while loop.time() < deadline and not any(k == "server" for k, _, _ in got):
            await asyncio.sleep(0.01)
        result["client_to_server_ok"] = any(k == "server" for k, _, _ in got)
        if result["client_to_server_ok"]:
            try:
                server.send_message("ack-t00t05")
            except Exception as exc:  # noqa: BLE001
                result["error"] = f"send ack: {type(exc).__name__}: {exc}"
            deadline = loop.time() + 2.0
            while loop.time() < deadline and not any(k == "client" for k, _, _ in got):
                await asyncio.sleep(0.01)
            result["server_to_client_ok"] = any(k == "client" for k, _, _ in got)
        result["msg_rtt_s"] = round(time.time() - t_msg0, 4) if got else None
        result["got"] = [
            {"side": k, "text": d.decode("utf-8", "replace"), "t_rel": round(t - t_handoff0, 4)}
            for k, d, t in got
        ]
        result["ok"] = bool(
            result["t_connected"]
            and result["client_to_server_ok"]
            and result["server_to_client_ok"]
            and not result["error"]
        )
        if not result["ok"] and not result["error"]:
            result["error"] = "bidirectional_message_incomplete"
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"{type(exc).__name__}: {str(exc)[:240]}"
        result["elapsed_s"] = round(time.time() - t_handoff0, 3)
    finally:
        for task in (cli_task, srv_task):
            if task is not None and not task.done():
                task.cancel()
        for obj, name in ((client, "client"), (server, "server")):
            try:
                await asyncio.wait_for(obj.close(), timeout=3.0)
            except Exception:  # noqa: BLE001
                pass
        meter.set_handoff_active(False)
    return result


def run_handoff_full(
    rt: SimpleNamespace,
    hA: dict[str, Any],
    hB: dict[str, Any],
    *,
    spec: RoundSpec,
    meter: P1Meter,
    cert_dir: Path,
) -> dict[str, Any]:
    try:
        return asyncio.run(_handoff_full_async(rt, hA, hB, spec, meter, cert_dir))
    except Exception as exc:  # noqa: BLE001
        return {
            "attempted": True,
            "mode": spec.handoff_arm,
            "ok": False,
            "error": f"asyncio: {type(exc).__name__}: {str(exc)[:240]}",
        }


async def _client_only_async(
    rt: SimpleNamespace,
    hA: dict[str, Any],
    spec: RoundSpec,
    meter: P1Meter,
    cert_dir: Path,
) -> dict[str, Any]:
    cert, key_path = _ensure_cert(rt, cert_dir)
    cconf = rt.client_configuration(idle_timeout=10.0)
    got: list[tuple[str, bytes, float]] = []
    client_kwargs = _punch_kwargs(rt, rt.PunchQuicClient, hA, spec)
    client = rt.PunchQuicClient(
        cconf,
        hA["sid"],
        secrets.token_hex(8),
        hA["psk"],
        on_message=lambda side, data: got.append((side, bytes(data), time.time())),
        **client_kwargs,
    )
    t0 = time.time()
    meter.set_handoff_active(True)
    result: dict[str, Any] = {
        "attempted": True,
        "mode": "client_only_probe",
        "ok": False,
        "t_handoff0": t0,
        "t_connected": None,
        "handshake_s": None,
        "msg_rtt_s": None,
        "client_to_server_ok": False,
        "server_to_client_ok": False,
        "got": [],
        "error": None,
    }
    try:
        await asyncio.wait_for(
            client.start(
                0,
                list(hA["peer_candidates"]),
                timeout=spec.client_only_probe_timeout,
                sock=hA["sock"],
                peer_addr=hA["peer_addr"],
            ),
            timeout=spec.client_only_probe_timeout + 3.0,
        )
        result["t_connected"] = time.time()
        result["handshake_s"] = round(result["t_connected"] - t0, 4)
        result["ok"] = True
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"{type(exc).__name__}: {str(exc)[:200]}"
        result["elapsed_s"] = round(time.time() - t0, 3)
    finally:
        try:
            await asyncio.wait_for(client.close(), timeout=3.0)
        except Exception:  # noqa: BLE001
            pass
        meter.set_handoff_active(False)
    return result


def run_client_only_probe(
    rt: SimpleNamespace,
    hA: dict[str, Any],
    *,
    spec: RoundSpec,
    meter: P1Meter,
    cert_dir: Path,
) -> dict[str, Any]:
    try:
        return asyncio.run(_client_only_async(rt, hA, spec, meter, cert_dir))
    except Exception as exc:  # noqa: BLE001
        return {
            "attempted": True,
            "mode": "client_only_probe",
            "ok": False,
            "error": f"asyncio: {type(exc).__name__}: {str(exc)[:240]}",
        }


# ---------------------------------------------------------------------------
# Timeline extraction
# ---------------------------------------------------------------------------
def extract_timeline(outcome: dict[str, Any], hop_meta: dict[str, Any] | None = None) -> dict[str, Any]:
    """Derive timestamps, side outcomes and channel metrics from an outcome."""
    events = outcome["events"]
    states_a = _state_times(events, "A")
    states_b = _state_times(events, "B")
    named_a = _named_event_times(events, "A")
    named_b = _named_event_times(events, "B")
    errors = _collect_errors(events, outcome["exceptions"], outcome["rc"])
    handoff = outcome.get("handoff") or {}
    t_handoff0 = handoff.get("t_handoff0")

    a_bound = states_a.get("bound")
    b_bound = states_b.get("bound")
    a_peer_ready = named_a.get("candidate_received") or states_a.get("peer_ready")
    b_peer_ready = named_b.get("candidate_received") or states_b.get("peer_ready")
    a_first_p1 = named_a.get("first_p1")
    b_first_p1 = named_b.get("first_p1")
    a_punch_start = named_a.get("punch_start") or states_a.get("punching")
    b_punch_start = named_b.get("punch_start") or states_b.get("punching")
    a_quic_ready = named_a.get("handoff_ready") or states_a.get("quic_ready")
    b_quic_ready = named_b.get("handoff_ready") or states_b.get("quic_ready")

    transcript = outcome["transcript"]
    sends_a = [r for r in transcript if r.get("event") == "send" and r.get("from") == "alice"]
    sends_b = [r for r in transcript if r.get("event") == "send" and r.get("from") == "bob"]
    a_sent = min((r["t"] for r in sends_a), default=None)
    b_sent = min((r["t"] for r in sends_b), default=None)
    obs_a = [r for r in transcript if r.get("event") == "observed_by_recv" and r.get("by") == "alice"]
    obs_b = [r for r in transcript if r.get("event") == "observed_by_recv" and r.get("by") == "bob"]
    a_recv_msg = min((r["t"] for r in obs_a), default=None)
    b_recv_msg = min((r["t"] for r in obs_b), default=None)
    hop1_observed = (b_recv_msg - a_sent) if (a_sent and b_recv_msg) else None
    hop2_observed = (a_recv_msg - b_sent) if (b_sent and a_recv_msg) else None

    rc_a = outcome["rc"].get("A")
    rc_b = outcome["rc"].get("B")
    session_ok = bool(
        rc_a == 0 and rc_b == 0 and a_quic_ready is not None and b_quic_ready is not None
    )
    handoff_ok = bool(handoff.get("ok"))
    fake_connected = bool(a_quic_ready is not None and (b_quic_ready is None or not handoff_ok))

    # B's effective stop time (error or ready) and A's punch start.
    b_errors = [e for e in errors if e["side"] == "B" and e["t"] is not None]
    b_error_t = min((e["t"] for e in b_errors), default=None)
    b_stop = b_error_t or b_quic_ready
    a_start = a_punch_start or a_peer_ready
    stale_lb = 0.0
    if b_stop is not None and a_start is not None and a_start > b_stop:
        stale_lb = round(a_start - b_stop, 3)

    meter = outcome.get("meter", {})
    p1_handoff = int(meter.get("handoff_rx", 0))
    p1_session = int(meter.get("session_rx", 0))

    session_state = outcome.get("session_state", {})
    p1_stats_a = session_state.get("A", {}).get("p1_stats") or {}
    p1_stats_b = session_state.get("B", {}).get("p1_stats") or {}

    def _rel(t):
        if t is None:
            return None
        return round(float(t) - float(outcome["t0"]), 3)

    timeline = {
        "a_bound": a_bound,
        "b_bound": b_bound,
        "a_sent": a_sent,
        "b_sent": b_sent,
        "a_peer_ready": a_peer_ready,
        "b_peer_ready": b_peer_ready,
        "a_first_p1": a_first_p1,
        "b_first_p1": b_first_p1,
        "a_punch_start": a_punch_start,
        "b_punch_start": b_punch_start,
        "a_quic_ready": a_quic_ready,
        "b_quic_ready": b_quic_ready,
        "quic_connected": handoff.get("t_connected"),
        "file_done": None,
        "fallback_decided": None,
    }
    rel = {k: _rel(v) for k, v in timeline.items()}
    rel["a_peer_ready"] = _rel(a_peer_ready)
    handoff_block = {
        "attempted": bool(handoff.get("attempted")),
        "mode": handoff.get("mode"),
        "ok": handoff_ok,
        "t_connected": handoff.get("t_connected"),
        "handshake_s": handoff.get("handshake_s"),
        "msg_rtt_s": handoff.get("msg_rtt_s"),
        "client_to_server_ok": bool(handoff.get("client_to_server_ok")),
        "server_to_client_ok": bool(handoff.get("server_to_client_ok")),
        "error": handoff.get("error"),
        "elapsed_s": handoff.get("elapsed_s"),
        "reason": handoff.get("reason"),
        "a_handoff": bool(session_state.get("A", {}).get("handoff")),
        "b_handoff": bool(session_state.get("B", {}).get("handoff")),
    }
    return {
        "timestamps": timeline,
        "timestamps_rel": rel,
        "errors": errors,
        "rc": {"A": rc_a, "B": rc_b},
        "session_ok": session_ok,
        "handoff_ok": handoff_ok,
        "handoff": handoff_block,
        "fake_connected": fake_connected,
        "stale_p1_lower_bound_s": stale_lb,
        "hop1_observed_s": round(hop1_observed, 3) if hop1_observed is not None else None,
        "hop2_observed_s": round(hop2_observed, 3) if hop2_observed is not None else None,
        "msgs_sent_a": len(sends_a),
        "msgs_sent_b": len(sends_b),
        "msgs_observed_a": len(obs_a),
        "msgs_observed_b": len(obs_b),
        "p1_handoff": p1_handoff,
        "p1_handoff_client": int(meter.get("handoff_client", 0)),
        "p1_handoff_server": int(meter.get("handoff_server", 0)),
        "p1_handoff_bytes": int(meter.get("handoff_bytes", 0)),
        "p1_session_rx": p1_session,
        "p1_total_observed": p1_handoff + p1_session,
        "p1_guard_handoff": dict(meter.get("guard_handoff", {})),
        "p1_stats_a": p1_stats_a,
        "p1_stats_b": p1_stats_b,
        "early_used_a": bool(session_state.get("A", {}).get("early_used")),
        "early_used_b": bool(session_state.get("B", {}).get("early_used")),
        "session_wall_s": round(time.time() - float(outcome["t0"]), 3),
        "channel_stats": outcome.get("channel_stats", {}),
        "ports": outcome.get("ports", {}),
        "timed_out": bool(outcome.get("timed_out")),
        "t0": outcome["t0"],
    }
