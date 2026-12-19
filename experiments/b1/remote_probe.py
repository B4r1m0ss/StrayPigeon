#!/usr/bin/env python3
"""Single-side T01 remote probe: Session (M1a / S0) + real QUIC handoff.

Runs on the experiment host (VM A, VM B or the cloud box) with the b1 code
tree importable (``PYTHONPATH=<deployed base>``).  It reads one JSON config
file, drives :class:`p2p.session.Session` with the B1 switches (``early_probe``,
``lazy_refresh``, ``lease_ttl``, ``p1_freshness``, ``responder_listen`` ...),
records every ``event_sink`` event with wall-clock + monotonic time, and after
the Session returns a handed-off UDP socket runs a **real QUIC handshake** on
that same socket (``PunchQuicClient`` / ``PunchQuicServer``; when a PSK is
present, the PSK-derived P-256 identity + SPKI pin from ``p2p/quic_identity``).

Output: exactly one JSON result line on stdout (everything else, including
Session's own stdout, is left as-is / goes to stderr).  Credentials, PSK,
tokens and real mailbox addresses are never written to the result; real
mailbox addresses are replaced by the placeholders supplied in the config.

Config file (0600, deleted by the probe when ``delete_config`` is set)::

    {
      "run_id": "...", "round": 0, "arm": "M1a_early", "topology": "LAN",
      "side": "A", "role": "initiator", "name": "A", "peer": "B",
      "port": 40100, "advertise_host": "127.0.0.1",
      "signal": "file", "shared_dir": "/tmp/shared",
      "psk_b64": "...",
      "log_dir": "/tmp/b1/.../logs-A",
      "early_probe": true, "lazy_refresh": false, "lease_ttl": 45.0,
      "punch_window": 15.0, "signal_timeout": 45.0,
      "imap_poll_interval": 0.1, "stun_servers": [],
      "quic_identity": true, "file_bytes": 0,
      "delete_config": true,
      "mailbox_placeholder": "<mailbox-163>", "peer_mailbox_placeholder": "<mailbox-126>"
    }

Secret fields never appear in the result.  Emails supplied in ``my_email`` /
``peer_email`` / ``imap_user`` are replaced by the two placeholders above.
Real IP addresses remain in the raw result (kept only in
``<raw-archive>/``; the archive copy is sanitized by
``run_campaign.py``).
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import dataclasses
import hashlib
import inspect
import json
import os
import platform
import re
import secrets
import shutil
import socket
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path
from typing import Any

PROBE_VERSION = 2

# Config keys whose values must never be echoed or logged.
SECRET_CONFIG_KEYS = {
    "psk_b64",
    "password",
    "imap_password",
    "smtp_password",
    "rdv_token",
    "token",
    "secret",
}
_SECRET_KEY_HINTS = (
    "psk",
    "password",
    "passwd",
    "secret",
    "token",
    "credential",
    "private_key",
)


# ---------------------------------------------------------------------------
# sanitisation
# ---------------------------------------------------------------------------
class Redactor:
    """Replace real mailbox addresses / secrets with safe placeholders."""

    def __init__(self, cfg: dict[str, Any]):
        self.replacements: list[tuple[str, str]] = []
        my_ph = str(cfg.get("mailbox_placeholder") or "<mailbox-local>")
        peer_ph = str(cfg.get("peer_mailbox_placeholder") or "<mailbox-peer>")
        emails: list[tuple[str, str]] = []
        for key in ("my_email", "imap_user", "smtp_user"):
            val = str(cfg.get(key) or "").strip()
            if val:
                emails.append((val, my_ph))
        for key in ("peer_email",):
            val = str(cfg.get(key) or "").strip()
            if val:
                emails.append((val, peer_ph))
        explicit = cfg.get("email_placeholders")
        if isinstance(explicit, dict):
            for real, ph in explicit.items():
                if real:
                    emails.append((str(real), str(ph)))
        # Longest first so a shorter address cannot partially mask a longer one.
        seen: set[str] = set()
        for real, ph in sorted(emails, key=lambda x: len(x[0]), reverse=True):
            if real and real not in seen:
                seen.add(real)
                self.replacements.append((real, ph))
        for key in ("imap_password", "smtp_password", "rdv_token"):
            val = str(cfg.get(key) or "")
            if len(val) >= 6 and val not in seen:
                seen.add(val)
                self.replacements.append((val, "***"))
        psk_b64 = str(cfg.get("psk_b64") or "")
        if psk_b64:
            self.replacements.append((psk_b64, "***"))

    def text(self, value: Any) -> Any:
        if not isinstance(value, str):
            return value
        out = value
        for real, ph in self.replacements:
            if real in out:
                out = out.replace(real, ph)
        return out

    def obj(self, value: Any, key: str = "") -> Any:
        if isinstance(value, dict):
            out: dict[str, Any] = {}
            for k, v in value.items():
                if any(h in str(k).lower() for h in _SECRET_KEY_HINTS):
                    out[k] = "***"
                else:
                    out[k] = self.obj(v, str(k))
            return out
        if isinstance(value, (list, tuple)):
            return [self.obj(v, key) for v in value]
        if isinstance(value, (bytes, bytearray)):
            return f"<{len(value)} bytes>"
        if isinstance(value, str):
            return self.text(value)
        return value


def _safe_error(exc: BaseException, redactor: Redactor, limit: int = 240) -> str:
    text = f"{type(exc).__name__}: {exc}"
    return str(redactor.text(text))[:limit]


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------
def _now() -> tuple[float, float]:
    return time.time(), time.monotonic()


def _version_of(dist: str) -> str:
    try:
        from importlib.metadata import version

        return version(dist)
    except Exception:  # noqa: BLE001
        return ""


def _versions(cfg: dict[str, Any]) -> dict[str, Any]:
    return {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "aioquic": _version_of("aioquic"),
        "cryptography": _version_of("cryptography"),
        "code_commit": str(cfg.get("code_commit") or ""),
        "code_digest": str(cfg.get("code_digest") or ""),
    }


def _supported_kwargs(func: Any, wanted: dict[str, Any]) -> dict[str, Any]:
    """Pass only keyword arguments the callable accepts (bootstrap safety)."""
    try:
        params = inspect.signature(func).parameters
    except (TypeError, ValueError):
        return dict(wanted)
    if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return dict(wanted)
    return {k: v for k, v in wanted.items() if k in params}


def _first(values: list[float]) -> float | None:
    return values[0] if values else None


# ---------------------------------------------------------------------------
# Session driving
# ---------------------------------------------------------------------------
def _build_config(cfg: dict[str, Any]):
    from p2p.config import Config
    from p2p.config import DEFAULT_STUN

    supported = {f.name for f in dataclasses.fields(Config)}
    signal_mode = str(cfg.get("signal") or "file")
    side = str(cfg.get("side") or "A")
    role = str(cfg.get("role") or ("initiator" if side == "A" else "responder"))
    kw: dict[str, Any] = {
        "name": str(cfg.get("name") or side),
        "peer": str(cfg.get("peer") or ("B" if side == "A" else "A")),
        "port": int(cfg["port"]),
        "role": role,
        "signal_mode": signal_mode,
        "host": str(cfg.get("host") or "0.0.0.0"),
        "advertise_host": str(cfg.get("advertise_host") or "127.0.0.1"),
        "log_dir": str(cfg.get("log_dir") or "./state/logs"),
        "keepalive": float(cfg.get("keepalive", 0.0)),
        "punch_window": float(cfg.get("punch_window", 15.0)),
        "punch_interval": float(cfg.get("punch_interval", 0.2)),
        "signal_timeout": float(cfg.get("signal_timeout", 45.0)),
        "replay_window": float(cfg.get("replay_window", 120.0)),
        "stun_servers": tuple(cfg.get("stun_servers", DEFAULT_STUN)),
        "stun_timeout": float(cfg.get("stun_timeout", 2.0)),
        "apdm_early_exit": bool(cfg.get("apdm_early_exit", True)),
        "imap_poll_interval": float(cfg.get("imap_poll_interval", 0.1)),
        "imap_uid_cache": bool(cfg.get("imap_uid_cache", True)),
        "imap_baseline": bool(cfg.get("imap_baseline", True)),
        "quic_handoff": bool(cfg.get("quic_handoff", True)),
        "quic_idle_timeout": float(cfg.get("quic_idle_timeout", 30.0)),
        "quic_ping_interval": float(cfg.get("quic_ping_interval", 0.0)),
        "quic_ca_file": str(cfg.get("quic_ca_file") or ""),
        "quic_pin_sha256": str(cfg.get("quic_pin_sha256") or ""),
        # B1 experiment switches
        "lease_ttl": float(cfg.get("lease_ttl", 45.0)),
        "lazy_refresh": bool(cfg.get("lazy_refresh", False)),
        "early_probe": bool(cfg.get("early_probe", False)),
        # M1b optimistic single delivery + grace/fallback (T02)
        "m1b_optimistic": bool(cfg.get("m1b_optimistic", False)),
        "m1b_grace": float(cfg.get("m1b_grace", 0.0)),
        "m1b_grace_max": float(cfg.get("m1b_grace_max", 2.5)),
        "m1b_grace_adaptive": bool(cfg.get("m1b_grace_adaptive", True)),
        "m1b_probe_interval": float(cfg.get("m1b_probe_interval", 0.2)),
        "early_quic_delay": float(cfg.get("early_quic_delay", 0.0)),
        "p1_freshness": float(cfg.get("p1_freshness", 5.0)),
        "p1_rate_limit": float(cfg.get("p1_rate_limit", 0.5)),
        "p1_v2": bool(cfg.get("p1_v2", True)),
        "responder_listen": float(cfg.get("responder_listen", 0.0)),
        "quic_identity": bool(cfg.get("quic_identity", True)),
        # mail configuration
        "my_email": str(cfg.get("my_email") or ""),
        "peer_email": str(cfg.get("peer_email") or ""),
        "imap_host": str(cfg.get("imap_host") or ""),
        "imap_user": str(cfg.get("imap_user") or ""),
        "imap_password": str(cfg.get("imap_password") or ""),
        "imap_port": int(cfg.get("imap_port", 993)),
        "imap_ca_file": str(cfg.get("imap_ca_file") or ""),
        "smtp_host": str(cfg.get("smtp_host") or ""),
        "smtp_port": int(cfg.get("smtp_port", 465)),
        "smtp_starttls": bool(cfg.get("smtp_starttls", False)),
        "smtp_ca_file": str(cfg.get("smtp_ca_file") or ""),
        "folder": str(cfg.get("folder") or "INBOX"),
    }
    if signal_mode == "file":
        kw["shared_dir"] = str(cfg["shared_dir"])
    if signal_mode == "http":
        kw["rendezvous_url"] = str(cfg.get("rdv_url") or "")
        kw["rendezvous_token"] = str(cfg.get("rdv_token") or "")
    kw = {k: v for k, v in kw.items() if k in supported}
    cfg_obj = Config(**kw)
    cfg_obj._psk = base64.b64decode(str(cfg["psk_b64"]))
    return cfg_obj


def _apply_env(cfg: dict[str, Any]) -> None:
    env = cfg.get("env")
    if not isinstance(env, dict):
        return
    for key, value in env.items():
        key = str(key)
        if key.startswith("P2P_") or key in ("SSL_CERT_FILE", "SSL_CERT_DIR"):
            os.environ[key] = str(value)


def _make_session(cfg_obj, events: list[dict], lock: threading.Lock):
    """Create a GUI-less Session whose event_sink records wallclock+monotonic."""
    from p2p.session import Session

    def sink(kind: str, payload: dict) -> None:
        t, mono = _now()
        with lock:
            events.append(
                {
                    "t": t,
                    "mono": mono,
                    "kind": str(kind),
                    "payload": _jsonable(payload),
                }
            )

    sess = Session(cfg_obj)
    sess.gui = True
    sess.event_sink = sink
    return sess


class _PeerMailWatcher(threading.Thread):
    """Independent IMAP watcher on A's INBOX for the responder's second email.

    In M1a the initiator takes the early path and never reads the responder's
    candidate mail inside ``Session``; the pcap shows the P1 arrival, but to
    prove that P1/first_p1/QUIC happened *before A could have seen B's email*
    we watch A's own INBOX from an independent IMAP connection (baseline
    snapshot, poll 0.5 s) and record ``peer_candidate_visible_at`` — the first
    time a new ``p2p1/<sid>/<seq>`` mail matching this session's sid is
    visible via SEARCH/FETCH.  Only timestamps, UIDs and sid-match flags are
    recorded; subjects/addresses are never stored.
    """

    def __init__(self, cfg: dict[str, Any], sess_getter, stop_event: threading.Event, redactor: "Redactor"):
        super().__init__(name="b1-peer-mail-watch", daemon=True)
        self.cfg = cfg
        self._sess_getter = sess_getter
        self._stop_event = stop_event
        self._redactor = redactor
        self.ready = threading.Event()
        self.result: dict[str, Any] = {
            "enabled": True,
            "started_at": time.time(),
            "ready_at": None,
            "target_sid_prefix": "",
            "baseline_uids": None,
            "polls": 0,
            "new_p2p1": [],
            "peer_candidate_visible_at": None,
            "matched": False,
            "match_uid": None,
            "match_sid_prefix": "",
            "poll_interval": float(cfg.get("watch_poll_interval", 0.5)),
            "error": None,
            "stopped_at": None,
        }

    def _ssl_context(self):
        ca = str(self.cfg.get("imap_ca_file") or "")
        try:
            from p2p.tls import imap_ssl_context

            return imap_ssl_context(ca, None)
        except Exception:  # noqa: BLE001 - bootstrap fallback
            import ssl

            if ca:
                return ssl.create_default_context(cafile=ca)
            return ssl.create_default_context()

    def _connect(self):
        import imaplib

        cfg = self.cfg
        host = str(cfg.get("imap_host") or "")
        port = int(cfg.get("imap_port", 993))
        user = str(cfg.get("imap_user") or cfg.get("my_email") or "")
        pw = str(cfg.get("imap_password") or "")
        if not (host and user and pw):
            raise RuntimeError("watcher: missing IMAP config")
        ctx = self._ssl_context()
        m = imaplib.IMAP4_SSL(host, port, ssl_context=ctx)
        try:
            m.sock.settimeout(15.0)
        except Exception:  # noqa: BLE001
            pass
        m.login(user, pw)
        try:
            from p2p.imap_id import needs_id, send_id

            if needs_id(host):
                try:
                    send_id(m)
                except Exception:  # noqa: BLE001
                    pass
        except Exception:  # noqa: BLE001
            pass
        m.select("INBOX")
        return m

    @staticmethod
    def _list_uids(m) -> list[int]:
        typ, data = m.uid("SEARCH", None, "ALL")
        if typ != "OK":
            raise RuntimeError(f"watcher SEARCH returned {typ}")
        raw = data[0] if data and data[0] else b""
        uids: list[int] = []
        for tok in raw.split():
            try:
                uids.append(int(tok))
            except (TypeError, ValueError):
                continue
        return uids

    @staticmethod
    def _fetch_subject(m, uid: int) -> str:
        typ, data = m.uid("FETCH", str(uid), "(BODY.PEEK[HEADER.FIELDS (SUBJECT)])")
        if typ != "OK" or not data:
            return ""
        raw = b""
        for item in data:
            if isinstance(item, tuple):
                raw += item[1]
        try:
            from email.parser import BytesHeaderParser

            msg = BytesHeaderParser().parsebytes(raw)
            return str(msg.get("Subject") or "").strip()
        except Exception:  # noqa: BLE001
            text = raw.decode("utf-8", "replace")
            m2 = re.search(r"Subject:\s*(.+)", text)
            return m2.group(1).strip() if m2 else ""

    def run(self) -> None:
        m = None
        try:
            m = self._connect()
            baseline = set(self._list_uids(m))
            seen = set(baseline)
            self.result["baseline_uids"] = len(baseline)
            self.result["ready_at"] = time.time()
            self.ready.set()
            poll_int = max(0.05, float(self.result["poll_interval"]))
            while not self._stop_event.is_set():
                sess = self._sess_getter()
                target_sid = str(getattr(sess, "sid", "") or "") if sess is not None else ""
                if target_sid:
                    self.result["target_sid_prefix"] = target_sid[:8]
                    try:
                        uids = self._list_uids(m)
                    except Exception:  # noqa: BLE001 - reconnect once
                        try:
                            m.logout()
                        except Exception:  # noqa: BLE001
                            pass
                        m = self._connect()
                        uids = self._list_uids(m)
                    self.result["polls"] = int(self.result["polls"]) + 1
                    new = sorted(u for u in uids if u not in seen)
                    if new:
                        for uid in new:
                            seen.add(uid)
                            try:
                                subject = self._fetch_subject(m, uid)
                            except Exception:  # noqa: BLE001
                                subject = ""
                            if not subject.startswith("p2p1/"):
                                continue
                            parts = subject.split("/")
                            mail_sid = parts[1] if len(parts) > 1 else ""
                            rec = {
                                "t": time.time(),
                                "uid": int(uid),
                                "sid_match": bool(mail_sid == target_sid),
                                "mail_sid_prefix": mail_sid[:8],
                                "seq": parts[2] if len(parts) > 2 else "",
                            }
                            self.result["new_p2p1"].append(rec)
                            if rec["sid_match"] and not self.result["matched"]:
                                self.result["matched"] = True
                                self.result["match_uid"] = int(uid)
                                self.result["match_sid_prefix"] = mail_sid[:8]
                                self.result["peer_candidate_visible_at"] = rec["t"]
                    if self.result["matched"]:
                        break
                self._stop_event.wait(poll_int)
        except Exception as exc:  # noqa: BLE001 - watcher must never break the round
            self.result["error"] = self._redactor.text(f"{type(exc).__name__}: {exc}")[:240]
        finally:
            self.ready.set()
            self.result["stopped_at"] = time.time()
            try:
                if m is not None:
                    m.logout()
            except Exception:  # noqa: BLE001
                pass


def _run_session(sess, cfg: dict[str, Any]):
    state: dict[str, Any] = {
        "sess": sess,
        "return_code": None,
        "exception": None,
        "traceback": None,
        "started": None,
        "ended": None,
    }
    done = threading.Event()

    def runner() -> None:
        try:
            state["return_code"] = sess.run()
        except BaseException as exc:  # noqa: BLE001 - report every failure
            state["exception"] = f"{type(exc).__name__}: {exc}"
            state["traceback"] = traceback.format_exc()[-2000:]
        finally:
            state["ended"] = time.time()
            done.set()

    session_timeout = float(cfg.get("session_wall_timeout", 0.0) or 0.0)
    if session_timeout <= 0:
        session_timeout = float(sess.cfg.signal_timeout) + float(sess.cfg.punch_window) + 15.0
    state["started"] = time.time()
    thread = threading.Thread(target=runner, name="b1-session", daemon=True)
    thread.start()
    finished = done.wait(session_timeout)
    if not finished:
        state["exception"] = "TimeoutError: session watchdog expired"
        state["traceback"] = ""
        try:
            sess.stop()
        except Exception:  # noqa: BLE001
            pass
        thread.join(8.0)
        state["ended"] = state["ended"] or time.time()
    else:
        thread.join(2.0)
    state["finished"] = finished
    return state


def _jsonable(value: Any, depth: int = 0) -> Any:
    if depth > 8:
        return "<max-depth>"
    if isinstance(value, dict):
        return {str(k): _jsonable(v, depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_jsonable(v, depth + 1) for v in value]
    if isinstance(value, (bytes, bytearray)):
        return f"<{len(value)} bytes>"
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _read_session_logs(cfg: dict[str, Any], sess, limit: int = 4000) -> tuple[list[dict], bool]:
    """Read the Session JSONL log (wall-clock timestamps + event names)."""
    candidates: list[Path] = []
    try:
        path = getattr(getattr(sess, "log", None), "path", None)
        if path:
            candidates.append(Path(path))
    except Exception:  # noqa: BLE001
        pass
    log_dir = str(cfg.get("log_dir") or "")
    name = str(cfg.get("name") or cfg.get("side") or "A")
    if log_dir:
        candidates.append(Path(log_dir) / f"{name}.jsonl")
    records: list[dict] = []
    truncated = False
    for path in candidates:
        if not path.is_file():
            continue
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        if len(lines) > limit:
            lines = lines[-limit:]
            truncated = True
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if isinstance(rec, dict):
                records.append(rec)
        break
    return records, truncated


def _extract_timestamps(events: list[dict], logs: list[dict]) -> dict[str, Any]:
    """Derive per-side event timestamps from event_sink events and logs.

    ``events`` wins over ``logs`` (microsecond Python clock + exact sink call
    time); logs are the fallback for events the Session only logs (e.g. the
    first PUNCH_RX on the serial path).
    """
    ev_t: dict[str, list[float]] = {}
    state_t: dict[str, float] = {}
    error_t: list[tuple[float, str]] = []
    for e in events:
        t = e.get("t")
        if t is None:
            continue
        kind = str(e.get("kind"))
        payload = e.get("payload") or {}
        if kind == "state":
            state_t.setdefault(str(payload.get("state")), float(t))
        elif kind == "event":
            ev_t.setdefault(str(payload.get("name")), []).append(float(t))
        elif kind == "error":
            error_t.append((float(t), str(payload.get("code") or "E")))
    log_t: dict[str, list[float]] = {}
    log_info_bound: float | None = None
    log_peer_ready: float | None = None
    for rec in logs:
        ts = rec.get("ts")
        if ts is None:
            continue
        try:
            ts = float(ts)
        except (TypeError, ValueError):
            continue
        name = str(rec.get("event") or "")
        if name == "INFO":
            if rec.get("msg") == "bound" and log_info_bound is None:
                log_info_bound = ts
            if rec.get("msg") == "peer_ready" and log_peer_ready is None:
                log_peer_ready = ts
        log_t.setdefault(name, []).append(ts)

    def first_event(*names: str) -> tuple[float | None, str]:
        for name in names:
            vals = sorted(ev_t.get(name) or [])
            if vals:
                return vals[0], f"event:{name}"
        return None, ""

    def first_log(*names: str) -> tuple[float | None, str]:
        for name in names:
            vals = sorted(log_t.get(name) or [])
            if vals:
                return vals[0], f"log:{name}"
        return None, ""

    out: dict[str, Any] = {}
    # bound
    bound: float | None = state_t.get("bound")
    src = "state:bound" if bound is not None else ""
    if bound is None and log_info_bound is not None:
        bound, src = log_info_bound, "log:INFO.bound"
    out["bound"] = bound
    out["bound_source"] = src

    # candidate_sent (after SMTP 250 / channel send returns)
    sent, src = first_event("candidate_sent")
    if sent is None:
        sent, src = first_log("CANDIDATE_SENT")
    out["candidate_sent"] = sent
    out["candidate_sent_source"] = src

    # candidate_received (new event) -- NOT the old B state peer_ready
    recv, src = first_event("candidate_received")
    if recv is None:
        # legacy fallback: state peer_ready was emitted after B sent; only use
        # it when there is no early-probe evidence and no explicit event.
        peer_ready_state = state_t.get("peer_ready")
        early_state = False
        for e in events:
            if e.get("kind") == "state" and (e.get("payload") or {}).get("state") == "peer_ready":
                early_state = bool((e.get("payload") or {}).get("early"))
                break
        if peer_ready_state is not None and not early_state:
            recv, src = peer_ready_state, "state:peer_ready(legacy)"
        elif log_peer_ready is not None:
            recv, src = log_peer_ready, "log:INFO.peer_ready(legacy)"
    out["candidate_received"] = recv
    out["candidate_received_source"] = src
    out["peer_ready_state"] = state_t.get("peer_ready")

    # first_p1 (valid P1 observed; early event or serial PUNCH_RX)
    p1, src = first_event("first_p1")
    if p1 is None:
        p1, src = first_log("FIRST_P1", "PUNCH_RX", "P1_RX")
    if p1 is None and state_t.get("peer_ready") is not None:
        # early path always emits first_p1 before peer_ready; legacy peer_ready
        # is not a P1 timestamp -> leave None.
        pass
    out["first_p1"] = p1
    out["first_p1_source"] = src

    # early listen start (A early path log)
    first_early, e_src = first_log("EARLY_LISTEN")
    out["early_listen"] = first_early

    # M1b: pre-probe / hit / fallback / fallback_decided (event_sink)
    for mkey in ("m1b_pre_probe", "m1b_hit", "m1b_fallback", "fallback_decided"):
        mv, msrc = first_event(mkey)
        out[mkey] = mv
        out[mkey + "_source"] = msrc

    # punch_start (serial punch / listen window)
    punch, src = first_event("punch_start")
    if punch is None:
        punch = state_t.get("punching")
        src = "state:punching" if punch is not None else ""
    if punch is None:
        punch, src = first_log("PUNCH_TX")
    out["punch_start"] = punch
    out["punch_start_source"] = src

    # quic_ready / handoff (Session returns the handed-off socket)
    qr, src = first_event("handoff")
    if qr is None:
        qr = state_t.get("quic_ready")
        src = "state:quic_ready" if qr is not None else ""
    if qr is None:
        qr, src = first_log("QUIC_HANDOFF")
    out["quic_ready"] = qr
    out["quic_ready_source"] = src
    out["handoff"] = qr
    qr2 = state_t.get("quic_ready")
    if qr2 is not None:
        out["quic_ready_state"] = qr2
    out["connected"] = state_t.get("connected")
    out["errors"] = error_t
    return out


# ---------------------------------------------------------------------------
# QUIC handoff on the handed-off socket
# ---------------------------------------------------------------------------
class _ConnSession:
    """Minimal QuicChatSession look-alike for FileSender / FileReceiver."""

    def __init__(self, protocol: Any):
        self.protocol = protocol

    def open_stream(self) -> int:
        return self.protocol.open_stream()

    async def send_stream(self, stream_id: int, data: bytes, *, end_stream: bool = False) -> None:
        self.protocol.send_stream(stream_id, data, end_stream=end_stream)

    async def send(self, text: str) -> None:
        self.protocol.send_message(text)

    async def send_bytes(self, data: bytes) -> None:
        self.protocol.send_bytes(data)

    async def close(self) -> None:
        self.protocol.close()


def _setup_identity(cfg: dict[str, Any], psk: bytes, tmpdir: Path):
    """Return (identity_mode, server_cert, server_key, spki_pin, legacy_pin)."""
    identity_flag = bool(cfg.get("quic_identity", True))
    if os.environ.get("P2P_QUIC_IDENTITY", "").strip().lower() in ("0", "false", "no", "off"):
        identity_flag = False
    if psk and identity_flag:
        try:
            from p2p.quic_identity import derive_identity, spki_pin_for_psk, write_identity_files

            identity = derive_identity(bytes(psk))
            cert, key = write_identity_files(identity, tmpdir)
            return "psk_spki_v1", cert, key, spki_pin_for_psk(bytes(psk)), ""
        except Exception:  # noqa: BLE001 - bootstrap / legacy fallback
            pass
    from p2p.quic_transport import make_self_signed_cert

    cert, key = make_self_signed_cert(tmpdir)
    return "legacy_self_signed", cert, key, "", str(cfg.get("quic_pin_sha256") or "")


def _classify_handoff_exception(exc: BaseException) -> tuple[str, str]:
    name = type(exc).__name__
    text = f"{name}: {exc}"
    low = text.lower()
    if "pin" in low:
        return "quic", "E_QUIC_PIN"
    if "p2p1 punch" in low:
        return "punch", "E_PUNCH_TIMEOUT"
    if "handshake" in low or "timed out" in low or "timeout" in low or "connection" in low:
        return "quic", "E_QUIC_TIMEOUT"
    return "quic", f"E_HANDOFF_{name.upper()}"


async def _run_handoff(cfg: dict[str, Any], sess, redactor: Redactor) -> dict[str, Any]:
    """Run the real QUIC handoff on ``sess.sock`` (initiator=client, responder=server)."""
    out: dict[str, Any] = {
        "attempted": True,
        "ok": False,
        "role": str(sess.cfg.role),
        "identity_mode": "",
        "spki_pin_prefix": "",
        "spki_pin_verified": None,
        "stage": None,
        "error_code": None,
        "error": None,
        "times": {},
        "handshake_s": None,
        "msg_rtt_s": None,
        "messages": [],
        "message_stats": {},
        "file": None,
        "p1_stats": {},
        "p1_handled": None,
        "hello_retries": 0,
        "ack_retries": 0,
        "message_timeout_s": None,
        "message_retry_interval_s": None,
    }
    role = str(sess.cfg.role)
    sock = getattr(sess, "sock", None)
    psk = bytes(getattr(sess, "psk", b"") or b"")
    sid = str(getattr(sess, "sid", "") or "")
    lease = str(getattr(sess, "my_lease", "") or secrets.token_hex(8))
    peer_cands = [(c.ip, c.port) for c in (getattr(sess, "peer_candidates", None) or [])]
    peer_addr = getattr(sess, "peer_addr", None)
    if peer_addr is not None:
        peer_addr = (str(peer_addr[0]), int(peer_addr[1]))
    nonce = str(getattr(sess, "my_nonce", "") or "")
    peer_nonce = str(getattr(sess, "peer_nonce", "") or "")
    idle = float(cfg.get("quic_idle_timeout", 30.0))
    ping = float(cfg.get("quic_ping_interval", 0.0))
    timeout = float(cfg.get("handoff_timeout", 15.0))
    msg_timeout = float(cfg.get("message_timeout", 12.0))
    retry_interval = max(0.05, float(cfg.get("message_retry_interval", 1.0)))
    file_bytes = int(cfg.get("file_bytes", 0) or 0)
    file_timeout = float(cfg.get("file_timeout", 20.0))
    linger = float(cfg.get("linger", 1.5))
    client_linger = float(cfg.get("client_linger", 0.15))
    run_id = str(cfg.get("run_id") or sid[:12] or "probe")
    expected_pin = ""
    if sock is None or not sid or not psk:
        out.update(stage="handoff", error_code="E_HANDOFF_INVALID", error="missing sock/sid/psk")
        return out

    import p2p.quic_punch as qp
    from p2p.quic_transport import client_configuration, server_configuration

    tmpdir = Path(tempfile.mkdtemp(prefix="b1_handoff_"))
    state: dict[str, Any] = {"client": None, "server": None, "shim": None, "receiver": None, "sender": None}
    times: dict[str, float] = {}
    records: list[dict] = []
    retries = {"hello": 0, "ack": 0}
    hello_evt = asyncio.Event()
    ack_evt = asyncio.Event()
    ack_needed_evt = asyncio.Event()
    closed_evt = asyncio.Event()
    file_done_evt = asyncio.Event()
    recv_dir = tmpdir / "received"
    file_sha256 = ""
    file_size_sent = 0

    def _on_inbound(side: str, data: bytes) -> None:
        t = time.time()
        rec: dict[str, Any] = {
            "side": side,
            "dir": "recv",
            "t": t,
            "bytes": len(data),
            "kind": "chat",
        }
        if file_bytes > 0:
            try:
                from p2p.quic_file import decode_frame

                header, _payload = decode_frame(data)
                kind = str(header.get("kind") or "")
                if kind.startswith("file_"):
                    rec["kind"] = "file"
                    rec["file_kind"] = kind
                    records.append(rec)
                    shim = state.get("shim")
                    if side == "server" and state.get("receiver") is not None and shim is not None:
                        state["receiver"].on_frame(shim, data)
                        if getattr(state["receiver"], "completed", None):
                            file_done_evt.set()
                    elif side == "client" and state.get("sender") is not None and shim is not None:
                        state["sender"].on_frame(shim, data)
                    return
            except Exception:  # noqa: BLE001 - not a file frame
                pass
        try:
            text = data.decode("utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            text = ""
        rec["text"] = text[:200]
        records.append(rec)
        if side == "server" and text.startswith("hello-b1"):
            hello_evt.set()
            ack_needed_evt.set()
        elif side == "client" and text.startswith("ack-b1"):
            ack_evt.set()

    try:
        mode, cert, key, expected_pin, legacy_pin = _setup_identity(cfg, psk, tmpdir)
        out["identity_mode"] = mode
        out["spki_pin_prefix"] = (expected_pin or "")[:12]
        fresh = float(cfg.get("p1_freshness", 5.0))
        rate = float(cfg.get("p1_rate_limit", 0.5))
        common_kwargs = {
            "on_closed": lambda: closed_evt.set(),
            "ping_interval": ping,
            "pin_sha256": legacy_pin,
            "spki_pin_sha256": expected_pin if mode == "psk_spki_v1" else "",
            "my_nonce": nonce,
            "peer_nonce": peer_nonce,
            "freshness": fresh,
            "rate_limit": rate,
        }

        if role == "responder":
            # ---- server: listen on the handed-off socket -----------------
            sconf = server_configuration(cert, key, idle_timeout=idle)
            kwargs = _supported_kwargs(
                qp.PunchQuicServer.__init__,
                {"on_message": _on_inbound, **common_kwargs},
            )
            server = qp.PunchQuicServer(sconf, sid, lease, psk, **kwargs)
            state["server"] = server
            if file_bytes > 0:
                from p2p.quic_file import FileReceiver

                recv_dir.mkdir(parents=True, exist_ok=True)
                state["receiver"] = FileReceiver(recv_dir)
            loop = asyncio.get_running_loop()
            deadline = loop.time() + timeout + msg_timeout + file_timeout + linger + 5.0
            times["start"] = time.time()
            await asyncio.wait_for(
                server.start(
                    "0.0.0.0",
                    0,
                    candidates=peer_cands,
                    timeout=timeout,
                    sock=sock,
                    skip_punch=True,
                ),
                timeout=timeout + 5.0,
            )
            times["started"] = time.time()
            await asyncio.wait_for(server.wait_connected(timeout=timeout), timeout=timeout + 2.0)
            times["server_ready"] = time.time()
            # Bind a session shim as soon as the server protocol exists.
            for _ in range(200):
                protos = server.protocols() if hasattr(server, "protocols") else []
                if protos:
                    state["shim"] = _ConnSession(protos[0])
                    break
                if loop.time() > deadline:
                    break
                await asyncio.sleep(0.01)
            await asyncio.wait_for(hello_evt.wait(), timeout=msg_timeout)
            times["msg_received"] = time.time()
            ack = f"ack-b1:{run_id}"
            shim = state.get("shim")
            if shim is not None:
                shim.protocol.send_message(ack)
            else:
                server.send_message(ack)
            times["ack_sent"] = time.time()
            # Clear the first-hello notification; later hellos are client
            # retries whose ack may have been lost, so answer them too.
            ack_needed_evt.clear()
            if file_bytes > 0:
                file_deadline = loop.time() + file_timeout
                while loop.time() < file_deadline:
                    if file_done_evt.is_set():
                        break
                    recv = state.get("receiver")
                    if recv is not None and getattr(recv, "completed", None):
                        break
                    if recv is not None and getattr(recv, "errors", None):
                        break
                    await asyncio.sleep(0.02)
                times["file_done"] = time.time()
            # Wait for the client to close so the ack is flushed before the
            # socket goes away.  If the client retries its hello (its ack was
            # lost on the slow path), answer again; keep the server alive for
            # the message timeout so retries are not cut off early.
            ack_deadline = loop.time() + max(linger, msg_timeout)
            while not closed_evt.is_set():
                remaining = ack_deadline - loop.time()
                if remaining <= 0:
                    break
                try:
                    await asyncio.wait_for(
                        closed_evt.wait(),
                        timeout=min(retry_interval, remaining),
                    )
                except asyncio.TimeoutError:
                    pass
                if closed_evt.is_set():
                    break
                if ack_needed_evt.is_set():
                    ack_needed_evt.clear()
                    if shim is not None:
                        shim.protocol.send_message(ack)
                    else:
                        server.send_message(ack)
                    retries["ack"] += 1
                    times["ack_resend"] = time.time()
                    ack_deadline = loop.time() + max(linger, msg_timeout)
            times["end"] = time.time()
            out["handshake_s"] = round(times["server_ready"] - times["start"], 6)
            out["messages"] = records
            out["message_stats"] = {
                "server_received": sum(1 for r in records if r["dir"] == "recv" and r["kind"] == "chat"),
                "server_sent": 1,
                "server_ack_sends": 1 + int(retries["ack"]),
            }
            out["ok"] = True
            out["stage"] = None
            out["error_code"] = None
            if file_bytes > 0:
                recv = state.get("receiver")
                completed = dict(getattr(recv, "completed", {}) or {}) if recv is not None else {}
                out["file"] = {
                    "enabled": True,
                    "ok": bool(completed),
                    "bytes": file_bytes,
                    "received": len(completed),
                }
                if not completed:
                    out["ok"] = False
                    out["stage"] = "file"
                    out["error_code"] = "E_FILE"
                    out["error"] = "file receiver did not complete"
        else:
            # ---- client: TLS handshake + hello/ack on the handed-off socket
            cconf = client_configuration(
                idle_timeout=idle,
                ca_file=(str(cfg.get("quic_ca_file") or "") or None) if mode != "psk_spki_v1" else None,
            )
            kwargs = _supported_kwargs(
                qp.PunchQuicClient.__init__,
                {"on_message": _on_inbound, **common_kwargs},
            )
            client = qp.PunchQuicClient(cconf, sid, lease, psk, **kwargs)
            state["client"] = client
            state["shim"] = _ConnSession(client.protocol)
            loop = asyncio.get_running_loop()
            deadline = loop.time() + timeout + msg_timeout + file_timeout + linger + 5.0
            times["start"] = time.time()
            await asyncio.wait_for(
                client.start(
                    0,
                    peer_cands,
                    timeout=timeout,
                    sock=sock,
                    peer_addr=peer_addr,
                ),
                timeout=timeout + 5.0,
            )
            times["quic_connected"] = time.time()
            if getattr(client.protocol, "pin_failed", False):
                raise ConnectionError("QUIC certificate pin mismatch")
            peer_spki = str(getattr(client.protocol, "peer_spki_sha256", "") or "")
            if expected_pin and peer_spki:
                out["spki_pin_verified"] = bool(peer_spki == expected_pin)
            hello = f"hello-b1:{run_id}"
            client.protocol.send_message(hello)
            times["hello_sent"] = time.time()
            # Retry hello while waiting for the ack: on a slow/lossy path the
            # server may complete its side of the QUIC handshake seconds after
            # the client does, so the first hello can be dropped before the
            # server can read application data.  The server answers every
            # duplicate hello, making retries idempotent.
            ack_deadline = loop.time() + msg_timeout
            while not ack_evt.is_set() and not closed_evt.is_set():
                remaining = ack_deadline - loop.time()
                if remaining <= 0:
                    break
                try:
                    await asyncio.wait_for(
                        ack_evt.wait(), timeout=min(retry_interval, remaining)
                    )
                except asyncio.TimeoutError:
                    pass
                if ack_evt.is_set() or closed_evt.is_set():
                    break
                client.protocol.send_message(hello)
                retries["hello"] += 1
                times["hello_last_sent"] = time.time()
            if not ack_evt.is_set():
                raise asyncio.TimeoutError("client ack timeout")
            times["msg_ack"] = time.time()
            if file_bytes > 0:
                from p2p.quic_file import FileSender, sha256_file

                src = tmpdir / f"b1_{run_id}.bin"
                src.write_bytes(os.urandom(file_bytes))
                file_sha256 = sha256_file(src)
                file_size_sent = file_bytes
                sender = FileSender(src)
                state["sender"] = sender
                times["file_start"] = time.time()
                await asyncio.wait_for(
                    sender.start(state["shim"], timeout=file_timeout), timeout=file_timeout + 5.0
                )
                times["file_done"] = time.time()
            await asyncio.sleep(client_linger)
            times["end"] = time.time()
            out["handshake_s"] = round(times["quic_connected"] - times["start"], 6)
            out["msg_rtt_s"] = round(times["msg_ack"] - times["hello_sent"], 6)
            out["messages"] = records
            out["message_stats"] = {
                "client_sent": 1,
                "client_received": sum(
                    1 for r in records if r["dir"] == "recv" and r["kind"] == "chat" and str(r.get("text", "")).startswith("ack-b1")
                ),
                "client_hello_sends": 1 + int(retries["hello"]),
            }
            out["ok"] = True
            out["stage"] = None
            out["error_code"] = None
            if file_bytes > 0:
                out["file"] = {
                    "enabled": True,
                    "ok": True,
                    "bytes": file_size_sent,
                    "sha256": file_sha256,
                }
    except asyncio.TimeoutError as exc:
        stage, code = _classify_handoff_exception(exc)
        # Distinguish message/file phase from handshake when possible.
        if "hello_evt" in repr(exc) or times.get("server_ready") is not None and "msg_received" not in times:
            stage, code = "message", "E_MSG_TIMEOUT"
        if times.get("quic_connected") is not None and "msg_ack" not in times:
            stage, code = "message", "E_MSG_TIMEOUT"
        if times.get("msg_ack") is not None and "file_done" not in times:
            stage, code = "file", "E_FILE_TIMEOUT"
        out.update(ok=False, stage=stage, error_code=code, error=_safe_error(exc, redactor))
    except BaseException as exc:  # noqa: BLE001 - report every failure
        stage, code = _classify_handoff_exception(exc)
        out.update(ok=False, stage=stage, error_code=code, error=_safe_error(exc, redactor))
    finally:
        for key in ("client", "server"):
            obj = state.get(key)
            if obj is None:
                continue
            try:
                await asyncio.wait_for(obj.close(), 3.0)
            except BaseException:  # noqa: BLE001
                pass
            tr = getattr(obj, "transport", None)
            if tr is not None:
                try:
                    tr.close()
                except Exception:  # noqa: BLE001
                    pass
        # Collect P1 guard diagnostics from the handoff objects.
        stats: dict[str, int] = {}
        for key in ("client", "server"):
            obj = state.get(key)
            if obj is None:
                continue
            raw = getattr(obj, "stats", None)
            if isinstance(raw, dict):
                for k, v in raw.items():
                    if isinstance(v, (int, float)):
                        stats[k] = stats.get(k, 0) + int(v)
            if getattr(obj, "p1_handled", None) is not None:
                out["p1_handled"] = obj.p1_handled
        out["p1_stats"] = stats
        out["hello_retries"] = int(retries["hello"])
        out["ack_retries"] = int(retries["ack"])
        out["message_timeout_s"] = msg_timeout
        out["message_retry_interval_s"] = retry_interval
        out["times"] = {k: round(v, 6) for k, v in times.items()}
        out["messages"] = records
        out["quic_connected"] = "quic_connected" in times
        out["server_ready"] = "server_ready" in times
        if "quic_connected" in times and "start" in times:
            out["handshake_s"] = round(times["quic_connected"] - times["start"], 6)
        if "msg_ack" in times and "hello_sent" in times:
            out["msg_rtt_s"] = round(times["msg_ack"] - times["hello_sent"], 6)
        shutil.rmtree(tmpdir, ignore_errors=True)
    return out


# ---------------------------------------------------------------------------
# Session attribute snapshot / failure classification
# ---------------------------------------------------------------------------
def _session_snapshot(sess) -> dict[str, Any]:
    def _addr(a):
        if a is None:
            return None
        try:
            return f"{a[0]}:{a[1]}"
        except Exception:  # noqa: BLE001
            return str(a)

    cands = []
    for c in getattr(sess, "my_candidates", None) or []:
        try:
            cands.append(
                {
                    "ip": c.ip,
                    "port": int(c.port),
                    "kind": str(getattr(c, "kind", "")),
                    "mapping": str(getattr(c, "mapping", "")),
                }
            )
        except Exception:  # noqa: BLE001
            continue
    peer_cands = []
    for c in getattr(sess, "peer_candidates", None) or []:
        try:
            peer_cands.append(
                {
                    "ip": c.ip,
                    "port": int(c.port),
                    "kind": str(getattr(c, "kind", "")),
                    "mapping": str(getattr(c, "mapping", "")),
                }
            )
        except Exception:  # noqa: BLE001
            continue
    m1b_pre = getattr(sess, "m1b_pre_stats", None)
    return {
        "sid": str(getattr(sess, "sid", "") or ""),
        "early_used": bool(getattr(sess, "early_used", False)),
        # M1b optimistic single delivery state
        "m1b_hit": bool(getattr(sess, "m1b_hit", False)),
        "m1b_fallback": bool(getattr(sess, "m1b_fallback", False)),
        "fallback_used": bool(getattr(sess, "fallback_used", False)),
        "m1b_pre_probed": bool(getattr(sess, "m1b_pre_probed", False)),
        "m1b_fallback_reason": str(getattr(sess, "m1b_fallback_reason", "") or ""),
        "m1b_pre_stats": dict(m1b_pre) if isinstance(m1b_pre, dict) else {},
        "m1b_pre_elapsed": getattr(sess, "m1b_pre_elapsed", None),
        "m1b_grace_effective": getattr(sess, "m1b_grace_effective", None),
        "m1b_hit_via": str(getattr(sess, "m1b_hit_via", "") or ""),
        "m1b_quic_initial": bool(getattr(sess, "m1b_quic_initial", False)),
        "fallback_quic_initial": bool(
            getattr(sess, "fallback_quic_initial", False)
        ),
        "stun_rtt_ms": (
            round(float(sess.stun_rtt_s) * 1000.0, 3)
            if getattr(sess, "stun_rtt_s", None) is not None
            else None
        ),
        "emails_sent": int(getattr(sess, "emails_sent", 0) or 0),
        "handoff": bool(getattr(sess, "handoff", False)),
        "nat_self": str(getattr(sess, "nat_mapping", "unknown") or "unknown"),
        "my_nonce_prefix": str(getattr(sess, "my_nonce", "") or "")[:8],
        "peer_nonce_prefix": str(getattr(sess, "peer_nonce", "") or "")[:8],
        "peer_caps": list(getattr(sess, "peer_caps", None) or []),
        "peer_addr": _addr(getattr(sess, "peer_addr", None)),
        "my_candidates": cands,
        "peer_candidates": peer_cands,
        "p1_stats": dict(getattr(sess, "p1_stats", None) or {}),
    }


_SESSION_RC = {
    0: (None, None),
    2: ("punch", "E_NO_PATH"),
    3: ("visibility", "E_SIGNAL_TIMEOUT"),
    4: ("auth", "E_KEY_EXCHANGE"),
    5: ("punch", "E_SYMMETRIC_NAT"),
    6: ("visibility", "E_NO_CANDIDATE"),
}


def _classify_session_failure(
    rc: int | None,
    exc: str | None,
    ts: dict[str, Any],
    events: list[dict],
    role: str,
) -> tuple[str, str, str]:
    """Return (failure_stage, error_code, error_detail)."""
    # Last error event emitted by the Session carries the most specific code.
    ev_code = ""
    for e in reversed(events):
        if e.get("kind") == "error":
            ev_code = str((e.get("payload") or {}).get("code") or "")
            break
    if exc:
        low = exc.lower()
        stage = "signal"
        if any(k in low for k in ("smtp", "ssl", "send_message", "sendmail", "submit")):
            stage = "submit"
        elif any(k in low for k in ("imap", "login", "auth")):
            stage = "auth" if "login" in low or "auth" in low else "visibility"
        return stage, "E_PROBE_EXCEPTION", exc[:240]
    stage, code = _SESSION_RC.get(rc if rc is not None else -1, ("signal", f"E_SESSION_RC_{rc}"))
    if ev_code:
        code = ev_code
    if code in ("E_NO_PATH",):
        stage = "punch"
    elif code in ("E_SIGNAL_TIMEOUT", "E_NO_CANDIDATE"):
        stage = "visibility"
    elif code in ("E_KEY_EXCHANGE", "E_AUTH", "E_REPLAY"):
        stage = "auth"
    elif code == "E_SYMMETRIC_NAT":
        stage = "punch"
    # A missing candidate-send record on our own side points at submit.
    if code == "E_SIGNAL_TIMEOUT" and ts.get("candidate_sent") is None and ts.get("bound") is not None:
        stage = "visibility"
    return stage, code, ""


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="T01 single-side remote probe (Session + QUIC handoff)")
    ap.add_argument("--config", required=True, help="path to 0600 JSON config")
    ap.add_argument("--delete-config", action="store_true", help="unlink the config file immediately after reading")
    ap.add_argument("--out", default="", help="optional path to write the JSON result")
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    proc_start = time.time()
    mono_start = time.monotonic()
    cfg: dict[str, Any] = {}
    raw_config = ""
    try:
        raw_config = Path(args.config).read_text(encoding="utf-8")
        cfg = json.loads(raw_config)
    except Exception as exc:  # noqa: BLE001
        err = {"probe": "remote_probe", "version": PROBE_VERSION, "ok": False,
               "failure_stage": "harness", "error_code": "E_CONFIG",
               "error": f"{type(exc).__name__}: {exc}"}
        print(json.dumps(err, ensure_ascii=False, separators=(",", ":")), flush=True)
        return 2
    # Credentials should live only in memory: drop the config file right away.
    if args.delete_config or cfg.get("delete_config", True):
        try:
            os.unlink(args.config)
        except OSError:
            pass
    redactor = Redactor(cfg)
    events: list[dict] = []
    lock = threading.Lock()
    cfg_switches = {
        k: v
        for k, v in cfg.items()
        if k not in SECRET_CONFIG_KEYS
        and k
        not in (
            "imap_password",
            "smtp_password",
            "psk_b64",
            "rdv_token",
            "my_email",
            "peer_email",
            "imap_user",
            "smtp_user",
            "email_placeholders",
            "env",
        )
    }
    result: dict[str, Any] = {
        "probe": "remote_probe",
        "version": PROBE_VERSION,
        "run_id": str(cfg.get("run_id") or ""),
        "round": cfg.get("round"),
        "arm": str(cfg.get("arm") or ""),
        "topology": str(cfg.get("topology") or ""),
        "side": str(cfg.get("side") or ""),
        "role": str(cfg.get("role") or ""),
        "identities": {
            "my_mailbox": str(cfg.get("mailbox_placeholder") or ""),
            "peer_mailbox": str(cfg.get("peer_mailbox_placeholder") or ""),
        },
        "versions": _versions(cfg),
        "config": cfg_switches,
        "ok": False,
        "failure_stage": "harness",
        "error_code": "E_NOT_RUN",
        "error": None,
        "session": {},
        "handoff": {"attempted": False, "ok": False},
        "messages": [],
        "file": None,
        "peer_mail_watch": None,
        "timestamps": {},
        "counters": {},
        "events": [],
        "log_events": [],
        "log_truncated": False,
        "elapsed_s": None,
    }
    try:
        _apply_env(cfg)
        cfg_obj = _build_config(cfg)
        sess = _make_session(cfg_obj, events, lock)
        role = str(cfg.get("role") or "")
        signal_mode = str(cfg.get("signal") or "file")
        watch_enabled = cfg.get("watch_peer_mail")
        if watch_enabled is None:
            watch_enabled = bool(role == "initiator" and signal_mode == "smtp")
        else:
            watch_enabled = bool(watch_enabled) and role == "initiator" and signal_mode == "smtp"
        watch_stop = threading.Event()
        watcher: _PeerMailWatcher | None = None
        watch_start = time.time()
        if watch_enabled:
            watcher = _PeerMailWatcher(cfg, lambda: sess, watch_stop, redactor)
            watcher.start()
            ready = watcher.ready.wait(float(cfg.get("watch_ready_timeout", 6.0)))
            if not ready:
                print("[watch] peer-mail watcher not ready before timeout; continuing", file=sys.stderr, flush=True)
        state = _run_session(sess, cfg)
        sess_snap = _session_snapshot(sess)
        logs, log_truncated = _read_session_logs(cfg, sess)
        ts = _extract_timestamps(events, logs)
        # Fill timestamps from handoff later.
        session_info = {
            "return_code": state["return_code"],
            "exception": state["exception"],
            "traceback_tail": (state["traceback"] or "")[-800:] if state["traceback"] else None,
            "finished": bool(state.get("finished", True)),
            "started": state["started"],
            "ended": state["ended"],
            "elapsed_s": round((state["ended"] or time.time()) - (state["started"] or time.time()), 6),
            **sess_snap,
        }

        # ---- QUIC handoff ------------------------------------------------
        want_handoff = bool(cfg.get("quic_handoff", True))
        can_handoff = bool(
            want_handoff
            and state["return_code"] == 0
            and sess_snap["handoff"]
            and getattr(sess, "sock", None) is not None
            and sess_snap["sid"]
            and getattr(sess, "psk", None)
        )
        handoff: dict[str, Any]
        if can_handoff:
            handoff = asyncio.run(_run_handoff(cfg, sess, redactor))
        elif want_handoff and state["return_code"] == 0:
            handoff = {"attempted": False, "ok": False, "stage": "handoff",
                       "error_code": "E_HANDOFF_INVALID", "error": "session did not hand off a usable socket"}
        else:
            handoff = {"attempted": False, "ok": False, "stage": None, "error_code": None, "error": None}
        htimes = handoff.get("times") or {}
        ts["handoff_client_connected"] = htimes.get("quic_connected")
        ts["handoff_server_ready"] = htimes.get("server_ready")
        ts["msg_received"] = htimes.get("msg_received")
        ts["ack_sent"] = htimes.get("ack_sent")
        ts["msg_ack"] = htimes.get("msg_ack")
        ts["file_done"] = htimes.get("file_done")
        ts["handoff_start"] = htimes.get("start")
        ts["handoff_end"] = htimes.get("end")

        # ---- peer-mail watcher (A side): when does B's second email appear? --
        watch_result: dict[str, Any] | None = None
        if watcher is not None:
            session_ok_for_watch = state["return_code"] == 0
            handoff_ok_for_watch = bool(handoff.get("ok"))
            if session_ok_for_watch and (handoff_ok_for_watch or not want_handoff):
                watch_after = float(cfg.get("watch_after_handoff", 8.0))
                watch_max_total = float(cfg.get("watch_max_total", 35.0))
                deadline = min(watch_start + watch_max_total, time.time() + watch_after)
                while (
                    not watcher.result.get("matched")
                    and time.time() < deadline
                    and watcher.is_alive()
                ):
                    time.sleep(0.1)
            watch_stop.set()
            watcher.join(2.5)
            watch_result = dict(watcher.result)
            watch_result["stopped_at"] = time.time()
            watch_result["target_sid_prefix"] = str(watch_result.get("target_sid_prefix") or "")
            ts["peer_candidate_visible_at"] = watch_result.get("peer_candidate_visible_at")
            ts["watch_ready_at"] = watch_result.get("ready_at")

        # ---- counters ----------------------------------------------------
        sess_stats = dict(sess_snap.get("p1_stats") or {})
        hand_stats = dict(handoff.get("p1_stats") or {})
        stats_total: dict[str, int] = {}
        for source in (sess_stats, hand_stats):
            for k, v in source.items():
                if isinstance(v, (int, float)):
                    stats_total[k] = stats_total.get(k, 0) + int(v)
        log_counts: dict[str, int] = {}
        for rec in logs:
            key = str(rec.get("event") or "")
            if key:
                log_counts[key] = log_counts.get(key, 0) + 1
        emails_sent = 0
        for e in events:
            if e.get("kind") == "event" and (e.get("payload") or {}).get("name") == "candidate_sent":
                emails_sent += 1
        if emails_sent == 0:
            emails_sent = int(log_counts.get("CANDIDATE_SENT", 0))
        cand_recv = 0
        for e in events:
            if e.get("kind") == "event" and (e.get("payload") or {}).get("name") == "candidate_received":
                cand_recv += 1
        if ts.get("candidate_received") is not None:
            cand_recv = max(cand_recv, 1)
        m1b_info = {
            "eligible": bool(sess_snap.get("m1b_pre_probed")),
            "hit": bool(sess_snap.get("m1b_hit")),
            "fallback": bool(sess_snap.get("m1b_fallback")),
            "fallback_used": bool(sess_snap.get("fallback_used")),
            "fallback_reason": str(sess_snap.get("m1b_fallback_reason") or ""),
            "pre_probe_elapsed": sess_snap.get("m1b_pre_elapsed"),
            "pre_stats": dict(sess_snap.get("m1b_pre_stats") or {}),
            "grace_effective": sess_snap.get("m1b_grace_effective"),
            "hit_via": str(sess_snap.get("m1b_hit_via") or ""),
            "quic_initial": bool(sess_snap.get("m1b_quic_initial")),
            "fallback_quic_initial": bool(
                sess_snap.get("fallback_quic_initial")
            ),
            "stun_rtt_ms": sess_snap.get("stun_rtt_ms"),
            "emails_sent_session": int(sess_snap.get("emails_sent") or 0),
            "emails_sent_events": int(emails_sent),
        }
        counters = {
            "p1_sent": int(stats_total.get("sent", 0)),
            "p1_received": int(stats_total.get("received", 0)),
            "p1_accepted": int(stats_total.get("accepted", 0)),
            "p1_echoed": int(stats_total.get("echoed", 0)),
            "p1_rejected": int(stats_total.get("rejected", 0)),
            "p1_duplicates": int(stats_total.get("duplicates", 0)),
            "p1_session": {k: int(v) for k, v in sess_stats.items() if isinstance(v, (int, float))},
            "p1_handoff": {k: int(v) for k, v in hand_stats.items() if isinstance(v, (int, float))},
            "p1_guard_raw": stats_total,
            "emails_sent": emails_sent,
            "emails_sent_session": int(sess_snap.get("emails_sent") or 0),
            "candidates_received": cand_recv,
            "log_counts": log_counts,
        }

        # ---- failure classification --------------------------------------
        session_ok = state["return_code"] == 0
        handoff_ok = bool(handoff.get("ok"))
        stage: str | None = None
        code: str | None = None
        detail: str | None = None
        if not session_ok:
            stage, code, detail = _classify_session_failure(
                state["return_code"], state["exception"], ts, events, str(cfg.get("role") or "")
            )
            if state["return_code"] is None and state["exception"] and "watchdog" in state["exception"].lower():
                stage, code = "signal", "E_SESSION_WATCHDOG"
        elif want_handoff and not handoff_ok:
            stage = handoff.get("stage") or "handoff"
            code = handoff.get("error_code") or "E_HANDOFF"
            detail = handoff.get("error")
        file_ok = True
        if cfg.get("file_bytes"):
            file_ok = bool((handoff.get("file") or {}).get("ok"))
            if not file_ok and session_ok and handoff_ok:
                stage, code = "file", "E_FILE"
                detail = "file transfer did not complete"
        ok = bool(session_ok and (handoff_ok if want_handoff else True) and file_ok)
        result.update(
            {
                "ok": ok,
                "failure_stage": stage,
                "error_code": code,
                "error": detail,
                "session": session_info,
                "handoff": handoff,
                "messages": handoff.get("messages") or [],
                "file": handoff.get("file"),
                "m1b": m1b_info,
                "timestamps": ts,
                "counters": counters,
                "peer_mail_watch": watch_result,
                "log_events": logs,
                "log_truncated": log_truncated,
            }
        )
        # Record per-side canonical timestamps (raw side clock, wall-clock s).
        result["timestamps"] = _canonical_timestamps(ts)
    except BaseException as exc:  # noqa: BLE001 - always emit a JSON result
        result.update(
            ok=False,
            failure_stage="harness",
            error_code="E_PROBE_EXCEPTION",
            error=_safe_error(exc, redactor),
            traceback_tail=traceback.format_exc()[-1200:],
        )
    finally:
        # Make sure the handed-off UDP socket is closed even on failures.
        try:
            sess_obj = locals().get("sess")
            sock = getattr(sess_obj, "sock", None) if sess_obj is not None else None
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        except Exception:  # noqa: BLE001
            pass

    result["events"] = redactor.obj(events)
    result["log_events"] = redactor.obj(result.get("log_events") or [])
    result["errors_summary"] = [
        {"t": e.get("t"), "code": (e.get("payload") or {}).get("code"), "detail": (e.get("payload") or {}).get("detail")}
        for e in events
        if e.get("kind") == "error"
    ]
    result["elapsed_s"] = round(time.time() - proc_start, 6)
    result["mono_elapsed_s"] = round(time.monotonic() - mono_start, 6)
    result = redactor.obj(result)
    line = json.dumps(result, ensure_ascii=False, separators=(",", ":"))
    print(line, flush=True)
    if args.out:
        try:
            Path(args.out).write_text(line + "\n", encoding="utf-8")
        except OSError:
            pass
    return 0 if result.get("ok") else 1


def _canonical_timestamps(ts: dict[str, Any]) -> dict[str, Any]:
    """Schema-friendly per-side timestamps (null when not observed)."""
    keys = (
        "bound",
        "candidate_sent",
        "candidate_received",
        "peer_ready_state",
        "first_p1",
        "early_listen",
        "punch_start",
        "quic_ready",
        "quic_ready_state",
        "handoff",
        "handoff_client_connected",
        "handoff_server_ready",
        "msg_received",
        "ack_sent",
        "msg_ack",
        "file_done",
        "connected",
        "m1b_pre_probe",
        "m1b_hit",
        "m1b_fallback",
        "fallback_decided",
        "peer_candidate_visible_at",
        "watch_ready_at",
    )
    out: dict[str, Any] = {}
    for k in keys:
        v = ts.get(k)
        try:
            out[k] = round(float(v), 6) if v is not None else None
        except (TypeError, ValueError):
            out[k] = None
    for k in (
        "candidate_sent_source",
        "candidate_received_source",
        "first_p1_source",
        "punch_start_source",
        "quic_ready_source",
        "bound_source",
        "m1b_pre_probe_source",
        "m1b_hit_source",
        "m1b_fallback_source",
        "fallback_decided_source",
    ):
        out[k] = ts.get(k) or ""
    out["errors"] = [
        {"t": round(float(e[0]), 6), "code": e[1]} for e in (ts.get("errors") or [])
    ]
    return out


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except BaseException as exc:  # noqa: BLE001
        print(
            json.dumps(
                {
                    "probe": "remote_probe",
                    "version": PROBE_VERSION,
                    "ok": False,
                    "failure_stage": "harness",
                    "error_code": "E_PROBE_FATAL",
                    "error": f"{type(exc).__name__}: {exc}",
                },
                ensure_ascii=False,
                separators=(",", ":"),
            ),
            flush=True,
        )
        sys.exit(3)
