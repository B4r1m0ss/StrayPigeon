#!/usr/bin/env python3
"""T01 pilot campaign orchestrator: deploy, clock-sync, tcpdump, JSONL, raw logs.

Runs on the controller host (the machine that can SSH to VM A, VM B and the
cloud box).  It:

* deploys the ``b1`` code tree (``p2p/`` + ``experiments/b1/``) to each host
  and records commit/digest + aioquic/cryptography/Python versions;
* drives a topologically randomised, arm-interleaved T01 campaign (S0_serial
  vs M1a_early), launching both sides in parallel with tcpdump capture;
* measures the A↔B clock offset with a direct UDP NTP-style exchange (plus
  records chrony/timesyncd offsets for reference) and normalises cross-host
  timestamps to the initiator (A) clock;
* reads real mailbox credentials at runtime from the 0600 file in
  ``<secret-root>/<accounts-file>`` (never copied/logged), passes them to the
  remote probe in a 0600 temporary config that the probe deletes immediately
  after reading;
* writes one schema-valid JSONL record per attempt (``new_round_record.schema.json``)
  to ``T01.../data/T01_m1a_rounds.jsonl`` — failures, timeouts and fallbacks
  included, never deleted;
* writes sanitised per-round events to ``T01.../raw/`` and raw pcaps/logs to
  ``<raw-archive>/T01/<tag>/``.

Topologies
----------
``lan``                 VM A (<mailbox-alice>) ↔ VM B (<mailbox-bob>) via the
                        controlled lab MTA on VM A (Postfix 465 + Dovecot 993, lab CA).
``cloud_to_home``       cloud (initiator, 126) → VM B (responder, 163), real mailboxes
                        (mapping swapped 2026-12-18: 163 SMTP blocked from cloud IP),
                        cloud UDP 40000, STUN candidates.
``home_to_cloud``       VM A (initiator, 163) → cloud (responder, 126), expected M1a
                        fallback (home NAT port-restricted filtering).
``selftest_local``      controller-local two-process file-channel smoke test (no SSH).
``selftest_lan_http``   VM A ↔ VM B over a temporary HTTP rendezvous on the controller
                        (no mail; exercises deploy/tcpdump/QUIC/pcap validation).
``selftest_cloud_http`` cloud → VM B over a temporary HTTP rendezvous on cloud:80
                        (no mail; exercises the real cloud→home UDP path + cloud pcap).
``selftest_home_cloud_http`` VM A → cloud over the same rendezvous (exercises the
                        expected M1a fallback through the home NAT).

Subcommands
-----------
``deploy``  deploy + report versions/digests only.
``probe``   read & verify the lead's single 163→126 probe result
            (``data/account_probe_163_to_126.json``); never sends mail.
``run``     run a campaign (``--dry-run`` prints the plan/budget only).

Examples
--------
::

  PY=<repo-root>/.venv/bin/python
  $PY experiments/b1/run_campaign.py deploy
  $PY experiments/b1/run_campaign.py probe
  $PY experiments/b1/run_campaign.py run --topology selftest_local --rounds 2
  $PY experiments/b1/run_campaign.py run --topology selftest_lan_http --rounds 2
  $PY experiments/b1/run_campaign.py run --topology lan --rounds 30
  $PY experiments/b1/run_campaign.py run --topology cloud_to_home --rounds 10
  $PY experiments/b1/run_campaign.py run --topology home_to_cloud --rounds 8
  $PY experiments/b1/run_campaign.py run --topology cloud_to_home --rounds 5 --resume

The real-mailbox campaigns require explicit GO; run ``--dry-run`` first to
review counts and estimated duration.
"""

from __future__ import annotations

import argparse
import base64
import datetime as _dt
import hashlib
import json
import os
import random
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any

try:
    import paramiko
except Exception:  # pragma: no cover - paramiko is only needed for SSH topologies
    paramiko = None  # type: ignore[assignment]

# ---------------------------------------------------------------------------
# paths & site constants (override with --repo/--archive-root/--secret-root)
# ---------------------------------------------------------------------------
WORKSPACE = Path(os.environ.get("B1_WORKSPACE", str(Path.home() / "Desktop" / "<workspace>")))
ARCHIVE_ROOT = WORKSPACE / "<data-archive>"
T01_DIR = ARCHIVE_ROOT / "<new-experiment-data>" / "T01"
T02_DIR = ARCHIVE_ROOT / "<new-experiment-data>" / "T02"
SECRET_RAW_ROOT = WORKSPACE / "<raw-archive>"
T02_SECRET_DIR = SECRET_RAW_ROOT / "T02"
ALLOWED_ARMS = ("S0_serial", "M1a_early", "M1b_one_delivery")
SENSITIVE_DIR = WORKSPACE / "<secret-root>"
DEFAULT_ACCOUNTS = SENSITIVE_DIR / "<accounts-file>"
DEFAULT_REPO = Path.home() / "githubs" / "StrayPigeon"
DEFAULT_KEY = Path.home() / ".ssh" / "<ssh-key>"
SCHEMA_PATH = ARCHIVE_ROOT / "<new-experiment-data>" / "schemas" / "new_round_record.schema.json"

# Experiment hosts (internal lab).  Archive copies of this script should
# replace these with placeholders or inject them with ``--site-config``.
HOSTS: dict[str, dict[str, Any]] = {
    "local": {"label": "controller", "ssh": None},
    "A": {
        "label": "vmA",
        "ssh": "<vm-user-a>@<vm-a-ip>",
        "base": "/home/<vm-user-a>/b1/stray",
        "python": "/home/<vm-user-a>/stray/.venv/bin/python",
        "lan_ip": "<vm-a-ip>",
        "tmp": "/tmp/b1",
        "sudo": True,
        "cred_key": "<vm-host-a>",
    },
    "B": {
        "label": "vmB",
        "ssh": "<vm-user-b>@<vm-b-ip>",
        "base": "/home/<vm-user-b>/b1/stray",
        "python": "/home/<vm-user-b>/stray/.venv/bin/python",
        "lan_ip": "<vm-b-ip>",
        "tmp": "/tmp/b1",
        "sudo": True,
        "cred_key": "<vm-host-b>",
    },
    "cloud": {
        "label": "cloud",
        "ssh": "root@<cloud-ip>",
        "base": "/root/b1/stray",
        "python": "/root/stray70/.venv/bin/python",
        "public_ip": "<cloud-ip>",
        "tmp": "/tmp/b1",
        "sudo": False,
    },
}

STUN_DEFAULT = ["stun.l.google.com:19302", "stun.cloudflare.com:3478"]
CLOCK_SYNC_PORT = 40010
CTRL_RDV_PORT = 18080

TOPOLOGIES: dict[str, dict[str, Any]] = {
    "lan": {
        "a": "A",
        "b": "B",
        "topology_name": "LAN",
        "channel": "mta",
        "ports": {"A": 40100, "B": 40101},
        "advertise": {"A": "<vm-a-ip>", "B": "<vm-b-ip>"},
        "stun": [],
        "signal_timeout": 20.0,
        "punch_window": 15.0,
        "imap_poll_interval": 0.05,
        "placeholders": {"A": "<mailbox-alice>", "B": "<mailbox-bob>"},
        "pace": 1.0,
        "stagger": 0.8,
        "default_rounds": 25,
        "pcap": True,
        "clock_sync": "once",
        "round_est_s": 5.0,
    },
    "cloud_to_home": {
        "a": "cloud",
        "b": "B",
        "topology_name": "cloud_to_home",
        "channel": "real_mail",
        "ports": {"A": 40000, "B": 40101},
        "advertise": {"A": "<cloud-ip>", "B": "<vm-b-ip>"},
        "stun": STUN_DEFAULT,
        "signal_timeout": 45.0,
        "punch_window": 15.0,
        "imap_poll_interval": 0.5,
        # Mapping swapped 2026-12-18 04:10 CST: 163 SMTP AUTH is rejected
        # (535) from the cloud IP while both accounts work from VM A/B and
        # 126 works from the cloud.  So cloud_to_home is 126 -> 163 (role
        # reversed: fast initiator inbox, slow responder inbox); M1a removes
        # hop2 (163 -> 126).  home_to_cloud stays 163 -> 126.
        "placeholders": {"A": "<mailbox-126>", "B": "<mailbox-163>"},
        "accounts": {"A": "126", "B": "163"},
        "pace": 12.0,
        "stagger": 2.5,
        "default_rounds": 12,
        "pcap": True,
        "clock_sync": "per_round",
        "round_est_s": 24.0,
    },
    "home_to_cloud": {
        "a": "A",
        "b": "cloud",
        "topology_name": "home_to_cloud_fallback",
        "channel": "real_mail",
        "ports": {"A": 40100, "B": 40000},
        "advertise": {"A": "<vm-a-ip>", "B": "<cloud-ip>"},
        "stun": STUN_DEFAULT,
        "signal_timeout": 45.0,
        "punch_window": 15.0,
        "imap_poll_interval": 0.5,
        "placeholders": {"A": "<mailbox-163>", "B": "<mailbox-126>"},
        "accounts": {"A": "163", "B": "126"},
        "pace": 12.0,
        "stagger": 2.5,
        "default_rounds": 8,
        "pcap": True,
        "clock_sync": "per_round",
        "round_est_s": 30.0,
    },
    # Real mailboxes on the two LAN VMs with a LAN data plane (no STUN):
    # favourable role (A=163 initiator) -> M1a removes the slow 126->163 hop2.
    # Separate data file: T01/data/T01_m1a_rounds_real_lan.jsonl; topology=LAN_real_mail.
    "real_mail_lan": {
        "a": "A",
        "b": "B",
        "topology_name": "LAN_real_mail",
        "channel": "real_mail",
        "ports": {"A": 40100, "B": 40101},
        "advertise": {"A": "<vm-a-ip>", "B": "<vm-b-ip>"},
        "stun": [],
        "signal_timeout": 45.0,
        "punch_window": 15.0,
        "imap_poll_interval": 0.5,
        "placeholders": {"A": "<mailbox-163>", "B": "<mailbox-126>"},
        "accounts": {"A": "163", "B": "126"},
        "pace": 12.0,
        "stagger": 8.0,
        "default_rounds": 12,
        "pcap": True,
        "clock_sync": "per_round",
        "round_est_s": 28.0,
        # hop2 = 126->163 PAV can be 6-9 s; keep watching after handoff so the
        # watcher still records peer_candidate_visible_at for the M1a proof.
        "watch_after_handoff": 15.0,
        "watch_max_total": 70.0,
        "default_tag": "T01_m1a_real_lan",
        "default_data_name": "T01_m1a_rounds_real_lan.jsonl",
        "arch_raw_subdir": "real_lan",
    },
    # ---- T02 M1b (optimistic single delivery + grace/fallback) ----------
    # T02 reuses the T01 data-plane topologies; "base" is merged over the base
    # entry in _resolve_topology().  Outputs go to T02/data|raw|derived and
    # <raw-archive>/T02/, never touching T01 files.  exp_id=T02_M1b.
    "t02_lan": {
        "base": "lan",
        "t02": True,
        "exp_id": "T02_M1b",
        "topology_name": "LAN",
        "arm_rounds": {"S0_serial": 25, "M1a_early": 15, "M1b_one_delivery": 25},
        "default_arms": "S0_serial,M1a_early,M1b_one_delivery",
        "default_tag": "T02_m1b_lan",
        "default_data_name": "T02_m1b_rounds_lan.jsonl",
        "arch_raw_subdir": "lan",
        "default_derived_subdir": "",
        "clock_sync": "per_round",
        "round_est_s": 6.0,
    },
    "t02_real_lan": {
        "base": "real_mail_lan",
        "t02": True,
        "exp_id": "T02_M1b",
        "arm_rounds": {"S0_serial": 5, "M1b_one_delivery": 7},
        "default_arms": "S0_serial,M1b_one_delivery",
        "default_tag": "T02_m1b_real_lan",
        "default_data_name": "T02_m1b_rounds_real_lan.jsonl",
        "arch_raw_subdir": "real_lan",
        "watch_after_handoff_m1b": 5.0,
        "round_est_s": 22.0,
    },
    "t02_home": {
        "base": "home_to_cloud",
        "t02": True,
        "exp_id": "T02_M1b",
        "arm_rounds": {"M1b_one_delivery": 5},
        "default_arms": "M1b_one_delivery",
        "default_tag": "T02_m1b_home",
        "default_data_name": "T02_m1b_rounds_home.jsonl",
        "arch_raw_subdir": "home",
        "default_derived_subdir": "",
        "watch_after_handoff_m1b": 5.0,
        "m1b_expected_hit": False,
        "stagger": 8.0,
        "round_est_s": 18.0,
    },
    "t02_cloud": {
        "base": "cloud_to_home",
        "t02": True,
        "exp_id": "T02_M1b",
        "arm_rounds": {"M1b_one_delivery": 4},
        "default_arms": "M1b_one_delivery",
        "default_tag": "T02_m1b_cloud",
        "default_data_name": "T02_m1b_rounds_cloud.jsonl",
        "arch_raw_subdir": "cloud",
        "default_derived_subdir": "",
        "watch_after_handoff_m1b": 5.0,
        "stagger": 3.0,
        "round_est_s": 14.0,
    },
    # Local file-channel smoke test for the M1b arm (no VM, no real mail):
    # exercises B pre-probe -> A early echo -> hit (1 email) + handoff.
    "t02_local_smoke": {
        "a": "local",
        "b": "local",
        "topology_name": "local_m1b_file",
        "channel": "file",
        "ports": {"A": 41100, "B": 41101},
        "advertise": {"A": "127.0.0.1", "B": "127.0.0.1"},
        "stun": [],
        "signal_timeout": 15.0,
        "punch_window": 8.0,
        "imap_poll_interval": 0.05,
        "placeholders": {"A": "<mailbox-a>", "B": "<mailbox-b>"},
        "pace": 0.3,
        "stagger": 0.6,
        "default_rounds": 2,
        "pcap": False,
        "clock_sync": "none",
        "round_est_s": 3.0,
        "t02": True,
        "exp_id": "T02_M1b",
        "arm_rounds": {"M1b_one_delivery": 2},
        "default_arms": "M1b_one_delivery",
        "default_tag": "t02_local_dryrun",
        "default_data_name": "T02_m1b_rounds_local_smoke.jsonl",
        "m1b_expected_hit": True,
    },
    # ---- harness self-tests (not T01 official arms) ----------------------
    "selftest_local": {
        "a": "local",
        "b": "local",
        "topology_name": "selftest_local_file",
        "channel": "file",
        "ports": {"A": 41100, "B": 41101},
        "advertise": {"A": "127.0.0.1", "B": "127.0.0.1"},
        "stun": [],
        "signal_timeout": 15.0,
        "punch_window": 8.0,
        "imap_poll_interval": 0.05,
        "placeholders": {"A": "<mailbox-a>", "B": "<mailbox-b>"},
        "pace": 0.3,
        "stagger": 0.6,
        "default_rounds": 2,
        "pcap": False,
        "clock_sync": "none",
        "round_est_s": 3.0,
        "selftest": True,
    },
    "selftest_lan_http": {
        "a": "A",
        "b": "B",
        "topology_name": "LAN_selftest_http",
        "channel": "http",
        "ports": {"A": 41100, "B": 41101},
        "advertise": {"A": "<vm-a-ip>", "B": "<vm-b-ip>"},
        "stun": [],
        "signal_timeout": 15.0,
        "punch_window": 8.0,
        "imap_poll_interval": 0.05,
        "placeholders": {"A": "<mailbox-a>", "B": "<mailbox-b>"},
        "pace": 0.5,
        "stagger": 0.8,
        "default_rounds": 2,
        "pcap": True,
        "clock_sync": "once",
        "round_est_s": 5.0,
        "selftest": True,
        "rdv": {"where": "controller", "port": CTRL_RDV_PORT},
    },
    "selftest_cloud_http": {
        "a": "cloud",
        "b": "B",
        "topology_name": "selftest_cloud_to_home_http",
        "channel": "http",
        "ports": {"A": 40000, "B": 40101},
        "advertise": {"A": "<cloud-ip>", "B": "<vm-b-ip>"},
        "stun": STUN_DEFAULT,
        "signal_timeout": 20.0,
        "punch_window": 10.0,
        "imap_poll_interval": 0.05,
        "placeholders": {"A": "<mailbox-a>", "B": "<mailbox-b>"},
        "pace": 1.0,
        "stagger": 1.5,
        "default_rounds": 2,
        "pcap": True,
        "clock_sync": "per_round",
        "round_est_s": 8.0,
        "selftest": True,
        "rdv": {"where": "cloud", "port": 80},
    },
    "selftest_home_cloud_http": {
        "a": "A",
        "b": "cloud",
        "topology_name": "selftest_home_to_cloud_http",
        "channel": "http",
        "ports": {"A": 40100, "B": 40000},
        "advertise": {"A": "<vm-a-ip>", "B": "<cloud-ip>"},
        "stun": STUN_DEFAULT,
        "signal_timeout": 20.0,
        "punch_window": 10.0,
        "imap_poll_interval": 0.05,
        "placeholders": {"A": "<mailbox-a>", "B": "<mailbox-b>"},
        "pace": 1.0,
        "stagger": 1.5,
        "default_rounds": 2,
        "pcap": True,
        "clock_sync": "per_round",
        "round_est_s": 8.0,
        "selftest": True,
        "rdv": {"where": "cloud", "port": 80},
    },
}

DEFAULT_VM_CREDS = SENSITIVE_DIR / "creds" / "<vm-creds-file>"
MTA_LOG_DIR = "/var/log/straypigeon-mta"
MTA_LOG_FILES = ("mail.log", "postfix.log", "dovecot.log")
MTA_LAB_ACCOUNTS_REMOTE = "<mta-config-dir>/<lab-accounts-file>"
MTA_LAB_CA_REMOTE_A = "<mta-config-dir>/ca/ca.crt"
MTA_LAB_CA_REMOTE_B = "/tmp/b1/ca.crt"
MTA_HOST = "<vm-a-ip>"
MTA_ACCOUNTS = {"A": "<mailbox-alice>", "B": "<mailbox-bob>"}
MTA_IMAP_PORT = 993
MTA_SMTP_PORT = 465

# Archive IP placeholder mapping (real addresses never enter the archive).
IP_PLACEHOLDERS = {
    "<cloud-ip>": "<cloud-ip>",
    "<vm-a-ip>": "<lan-ip-A>",
    "<vm-b-ip>": "<lan-ip-B>",
    "<lan-ip>": "<controller-ip>",
    "127.0.0.1": "<loopback>",
}
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
EMAIL_PLACEHOLDERS = {
    "<mailbox-alice>": "<mailbox-alice>",
    "<mailbox-bob>": "<mailbox-bob>",
}
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")


# ---------------------------------------------------------------------------
# rendezvous server (self-test HTTP signalling only)
# ---------------------------------------------------------------------------
RDV_SERVER_SRC = r'''#!/usr/bin/env python3
"""Temporary HTTP rendezvous for harness self-tests (no persistence)."""
import json, os, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

MAX_PER_SID = 64
TOKEN = os.environ.get("RDV_TOKEN", "")

class Store:
    def __init__(self):
        self.lock = threading.Lock()
        self.data = {}
    def add(self, sid, seq, sender, to, blob):
        with self.lock:
            if len(self.data) >= 4096 and sid not in self.data:
                self.data.pop(next(iter(self.data)), None)
            bucket = self.data.setdefault(sid, [])
            bucket.append({"seq": seq, "sender": sender, "to": to, "blob": blob, "t": time.time()})
            if len(bucket) > MAX_PER_SID:
                del bucket[: len(bucket) - MAX_PER_SID]
    def get(self, sid, after, to=""):
        with self.lock:
            out = []
            for key, bucket in self.data.items():
                if sid and key != sid:
                    continue
                for m in bucket:
                    if m["seq"] <= after:
                        continue
                    if to and m.get("to") and m["to"] != to:
                        continue
                    out.append(m)
            return out
    def size(self):
        with self.lock:
            return len(self.data)

STORE = Store()

class Handler(BaseHTTPRequestHandler):
    server_version = "b1-rdv/1"
    protocol_version = "HTTP/1.1"
    def _authorized(self):
        return not TOKEN or self.headers.get("X-RDV-Token", "") == TOKEN
    def _json(self, code, payload):
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)
    def do_POST(self):
        if urlparse(self.path).path != "/send":
            self._json(404, {"error": "not found"}); return
        if not self._authorized():
            self._json(403, {"error": "forbidden"}); return
        try:
            n = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(n).decode("utf-8"))
            sid = str(body["sid"]); seq = int(body["seq"])
            sender = str(body.get("sender", "")); to = str(body.get("to", ""))
            blob = str(body["blob"])
            if not sid or len(blob) > 65536:
                raise ValueError("bad message")
        except Exception as exc:
            self._json(400, {"error": f"bad request: {exc}"}); return
        STORE.add(sid, seq, sender, to, blob)
        self._json(200, {"ok": True})
    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            self._json(200, {"ok": True, "sids": STORE.size()}); return
        if parsed.path != "/recv":
            self._json(404, {"error": "not found"}); return
        if not self._authorized():
            self._json(403, {"error": "forbidden"}); return
        try:
            q = parse_qs(parsed.query)
            sid = q.get("sid", [""])[0]
            after = int(q.get("after", ["0"])[0])
            to = q.get("to", [""])[0]
        except Exception as exc:
            self._json(400, {"error": f"bad request: {exc}"}); return
        self._json(200, {"messages": STORE.get(sid, after, to)})
    def log_message(self, fmt, *args):
        return

def main():
    port = 8080
    for i, a in enumerate(sys.argv):
        if a == "--port" and i + 1 < len(sys.argv):
            port = int(sys.argv[i + 1])
    ThreadingHTTPServer.request_queue_size = 128
    srv = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print(f"rdv listening on 0.0.0.0:{port} token={'set' if TOKEN else 'none'}", flush=True)
    srv.serve_forever()

if __name__ == "__main__":
    main()
'''


class _LocalRdv:
    """Controller-local HTTP rendezvous for ``selftest_lan_http``."""

    def __init__(self, port: int, token: str):
        self.port = int(port)
        self.token = token
        self._srv = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self.port == 80:
            raise RuntimeError("controller rendezvous must not bind port 80")
        with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8") as fh:
            fh.write(RDV_SERVER_SRC)
            self._path = fh.name
        proc = subprocess.Popen(
            [sys.executable, self._path, "--port", str(self.port)],
            env=dict(os.environ, RDV_TOKEN=self.token),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        self._proc = proc
        deadline = time.time() + 5.0
        ok = False
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(
                    f"http://127.0.0.1:{self.port}/health", timeout=0.5
                ) as resp:
                    if resp.status == 200:
                        ok = True
                        break
            except Exception:  # noqa: BLE001
                time.sleep(0.1)
        if not ok:
            self.stop()
            raise RuntimeError(f"controller rendezvous did not start on port {self.port}")

    def stop(self) -> None:
        proc = getattr(self, "_proc", None)
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:  # noqa: BLE001
                try:
                    proc.kill()
                except Exception:  # noqa: BLE001
                    pass
            self._proc = None
        try:
            os.unlink(getattr(self, "_path", ""))
        except OSError:
            pass


# ---------------------------------------------------------------------------
# host connections (SSH via paramiko / local subprocess)
# ---------------------------------------------------------------------------
class ExecTimeout(RuntimeError):
    pass


class HostConn:
    key: str

    def exec(self, cmd: str, timeout: float = 120.0, input_data: str | None = None) -> tuple[int, str, str]:
        raise NotImplementedError

    def put_bytes(self, data: bytes, remote_path: str, mode: int = 0o600) -> None:
        raise NotImplementedError

    def get_bytes(self, remote_path: str) -> bytes | None:
        raise NotImplementedError

    def close(self) -> None:
        pass

    @property
    def is_local(self) -> bool:
        return False


class LocalHost(HostConn):
    key = "local"

    def __init__(self):
        self.key = "local"

    @property
    def is_local(self) -> bool:
        return True

    def exec(self, cmd: str, timeout: float = 120.0, input_data: str | None = None) -> tuple[int, str, str]:
        try:
            proc = subprocess.run(
                ["bash", "-c", cmd],
                capture_output=True,
                text=True,
                timeout=timeout,
                input=input_data if input_data is not None else "",
            )
            return proc.returncode, proc.stdout, proc.stderr
        except subprocess.TimeoutExpired as exc:
            raise ExecTimeout(f"local command timed out after {timeout}s") from exc

    def put_bytes(self, data: bytes, remote_path: str, mode: int = 0o600) -> None:
        path = Path(remote_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        os.chmod(path, mode)

    def get_bytes(self, remote_path: str) -> bytes | None:
        path = Path(remote_path)
        return path.read_bytes() if path.is_file() else None


class SSHHost(HostConn):
    def __init__(self, key: str, info: dict[str, Any], key_path: Path):
        if paramiko is None:
            raise RuntimeError("paramiko is required for SSH topologies (use the repo .venv python)")
        self.key = key
        self.info = info
        self.key_path = key_path
        self._client = None
        self._sftp = None
        self._lock = threading.Lock()

    def connect(self) -> None:
        if self._client is not None:
            return
        user, host = self.info["ssh"].split("@", 1)
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(
            host,
            port=22,
            username=user,
            key_filename=str(self.key_path),
            timeout=12,
            banner_timeout=12,
            auth_timeout=12,
            allow_agent=False,
            look_for_keys=False,
        )
        self._client = client
        self._sftp = client.open_sftp()

    def _ensure(self) -> None:
        if self._client is None:
            self.connect()

    def exec(self, cmd: str, timeout: float = 120.0, input_data: str | None = None) -> tuple[int, str, str]:
        self._ensure()
        assert self._client is not None
        channel = None
        try:
            transport = self._client.get_transport()
            channel = transport.open_session()
            channel.settimeout(timeout)
            channel.exec_command(cmd)
            if input_data is not None:
                try:
                    channel.sendall(input_data.encode("utf-8"))
                    channel.shutdown_write()
                except Exception:  # noqa: BLE001
                    pass
            out_chunks: list[bytes] = []
            err_chunks: list[bytes] = []
            deadline = time.time() + timeout

            def _drain() -> None:
                while True:
                    if channel.recv_ready():
                        out_chunks.append(channel.recv(65536))
                    elif channel.recv_stderr_ready():
                        err_chunks.append(channel.recv_stderr(65536))
                    elif channel.exit_status_ready():
                        break
                    else:
                        if time.time() > deadline:
                            raise ExecTimeout(f"remote command timed out after {timeout}s")
                        time.sleep(0.01)

            _drain()
            while time.time() < deadline:
                if channel.recv_ready():
                    out_chunks.append(channel.recv(65536))
                    continue
                if channel.recv_stderr_ready():
                    err_chunks.append(channel.recv_stderr(65536))
                    continue
                if channel.exit_status_ready():
                    break
                time.sleep(0.01)
            rc = channel.recv_exit_status()
            return (
                int(rc),
                b"".join(out_chunks).decode("utf-8", "replace"),
                b"".join(err_chunks).decode("utf-8", "replace"),
            )
        except ExecTimeout:
            raise
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"ssh exec failed on {self.key}: {type(exc).__name__}: {exc}") from exc
        finally:
            if channel is not None:
                try:
                    channel.close()
                except Exception:  # noqa: BLE001
                    pass

    def put_bytes(self, data: bytes, remote_path: str, mode: int = 0o600) -> None:
        self._ensure()
        assert self._sftp is not None
        parent = str(Path(remote_path).parent)
        try:
            self._sftp.mkdir(parent)
        except Exception:  # noqa: BLE001
            pass
        with self._sftp.file(remote_path, "wb") as fh:
            fh.write(data)
        try:
            self._sftp.chmod(remote_path, mode)
        except Exception:  # noqa: BLE001
            pass

    def get_bytes(self, remote_path: str) -> bytes | None:
        self._ensure()
        assert self._sftp is not None
        try:
            with self._sftp.file(remote_path, "rb") as fh:
                return fh.read()
        except Exception:  # noqa: BLE001
            return None

    def close(self) -> None:
        try:
            if self._sftp is not None:
                self._sftp.close()
        except Exception:  # noqa: BLE001
            pass
        try:
            if self._client is not None:
                self._client.close()
        except Exception:  # noqa: BLE001
            pass
        self._sftp = None
        self._client = None


# ---------------------------------------------------------------------------
# small utilities
# ---------------------------------------------------------------------------
def _q(value: Any) -> str:
    return shlex.quote(str(value))


def _now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _iso_from_epoch(epoch: float | None) -> str:
    if epoch is None:
        return _now_iso()
    return (
        _dt.datetime.fromtimestamp(float(epoch), _dt.timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _rget(obj: Any, *keys: str, default: Any = None) -> Any:
    cur = obj
    for key in keys:
        if not isinstance(cur, dict) or key not in cur:
            return default
        cur = cur[key]
    return cur


def _round_or_none(value: Any, digits: int = 6) -> float | None:
    if value is None:
        return None
    try:
        return round(float(value), digits)
    except (TypeError, ValueError):
        return None


def _m1b_res_value(
    res: dict[str, Any],
    session_key: str,
    top_key: str | None = None,
    default: Any = None,
) -> Any:
    """Read an M1b diagnostic from a remote_probe result.

    New probes expose these fields in the ``session`` snapshot (and mirror
    them in the top-level ``m1b`` block); legacy results have neither, so the
    caller's default is returned for backward-compatible extraction.
    """
    if not isinstance(res, dict):
        return default
    sess = res.get("session")
    if isinstance(sess, dict) and sess.get(session_key) is not None:
        return sess.get(session_key)
    info = res.get("m1b")
    if isinstance(info, dict):
        key = top_key or session_key
        if info.get(key) is not None:
            return info.get(key)
    return default


def _handoff_retry_count(hand: dict[str, Any], retries_key: str, sends_key: str) -> int:
    """Observed retry count for hello/ack; legacy handoff output has no keys."""
    if not isinstance(hand, dict):
        return 0
    vals: list[int] = []
    raw = hand.get(retries_key)
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        vals.append(max(0, int(raw)))
    stats = hand.get("message_stats")
    if isinstance(stats, dict):
        sends = stats.get(sends_key)
        if isinstance(sends, (int, float)) and not isinstance(sends, bool):
            vals.append(max(0, int(sends) - 1))
    return max(vals) if vals else 0


def _res_config_num(res: dict[str, Any], key: str) -> float | None:
    """Read a numeric config echo from a probe result (legacy results lack it)."""
    if not isinstance(res, dict):
        return None
    cfg = res.get("config")
    if not isinstance(cfg, dict):
        return None
    val = cfg.get(key)
    if val is None or isinstance(val, bool):
        return None
    try:
        return round(float(val), 6)
    except (TypeError, ValueError):
        return None


def _median(values: list[float]) -> float | None:
    if not values:
        return None
    xs = sorted(values)
    n = len(xs)
    mid = n // 2
    return xs[mid] if n % 2 else (xs[mid - 1] + xs[mid]) / 2.0


# ---------------------------------------------------------------------------
# payload build / deploy
# ---------------------------------------------------------------------------
def _code_archive(repo: Path) -> tuple[bytes, dict[str, Any]]:
    """Tar p2p/ + experiments/b1/ and compute commit/digest metadata."""
    repo = repo.resolve()
    commit = ""
    dirty = False
    try:
        commit = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True, timeout=10
        ).stdout.strip()
        # Dirty flag tracks the protocol code (p2p/) only; the exact harness
        # revision (experiments/b1) is captured by code_digest in every run.
        status = subprocess.run(
            ["git", "status", "--porcelain", "--untracked-files=no", "--", "p2p"],
            cwd=repo,
            capture_output=True,
            text=True,
            timeout=10,
        ).stdout
        dirty = bool(status.strip())
    except Exception:  # noqa: BLE001
        pass
    files: list[tuple[str, Path]] = []
    for sub in ("p2p", "experiments/b1"):
        base = repo / sub
        if not base.exists():
            continue
        for path in sorted(base.rglob("*")):
            if not path.is_file():
                continue
            if "__pycache__" in path.parts or path.suffix in (".pyc", ".pyo"):
                continue
            rel = path.relative_to(repo).as_posix()
            if sub == "experiments/b1" and path.name in ("site.json",):
                continue
            files.append((rel, path))
    digest = hashlib.sha256()
    for rel, path in files:
        digest.update(rel.encode("utf-8") + b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    tar_buf = tempfile.SpooledTemporaryFile(max_size=16 * 1024 * 1024)
    with tarfile.open(fileobj=tar_buf, mode="w:gz") as tf:
        for rel, path in files:
            info = tf.gettarinfo(str(path), arcname=rel)
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.mode = 0o644
            with path.open("rb") as fh:
                tf.addfile(info, fh)
    tar_buf.seek(0)
    data = tar_buf.read()
    tar_buf.close()
    meta = {
        "code_commit": commit or "unknown",
        "code_dirty": dirty,
        "code_digest": digest.hexdigest(),
        "code_digest_short": digest.hexdigest()[:12],
        "code_commit_label": f"{(commit[:7] if commit else 'unknown')}{'+dirty' if dirty else ''}:{digest.hexdigest()[:12]}",
        "payload_sha256": _sha256_bytes(data),
        "n_files": len(files),
        "files": [rel for rel, _ in files],
        "built_at": _now_iso(),
    }
    return data, meta


def _remote_versions(conn: HostConn, base: str, python: str) -> dict[str, Any]:
    probe = (
        "import json,platform,sys\n"
        "out={'python':platform.python_version(),'platform':platform.platform(),'prefix':sys.prefix}\n"
        "try:\n from importlib.metadata import version\n"
        " out['aioquic']=version('aioquic'); out['cryptography']=version('cryptography')\n"
        "except Exception as e: out['dep_error']=str(e)\n"
        "import p2p.session, p2p.punch, p2p.quic_punch, p2p.quic_transport\n"
        "out['probe_guard']=hasattr(p2p.punch,'ProbeGuard')\n"
        "try:\n from p2p.quic_identity import derive_identity, spki_pin_for_psk, write_identity_files\n out['quic_identity']=True\n"
        "except Exception as e: out['quic_identity']=False; out['quic_identity_err']=str(e)\n"
        "try:\n import p2p.tls; out['tls']=True\n"
        "except Exception: out['tls']=False\n"
        "print(json.dumps(out))\n"
    )
    cmd = f"cd {_q(base)} && PYTHONPATH={_q(base)} {_q(python)} -c {_q(probe)}"
    rc, out, err = conn.exec(cmd, timeout=40)
    text = out.strip().splitlines()
    data: dict[str, Any] = {}
    for line in reversed(text):
        try:
            parsed = json.loads(line)
            if isinstance(parsed, dict):
                data = parsed
                break
        except ValueError:
            continue
    if rc != 0 or not data:
        raise RuntimeError(f"deploy verification failed ({conn.key}): rc={rc} {err[-300:]}")
    data["python_bin"] = python
    data["base"] = base
    return data


def _deploy_hosts(conns: dict[str, HostConn], repo: Path, target_keys: list[str], verbose: bool = True) -> dict[str, Any]:
    payload, meta = _code_archive(repo)
    per_host: dict[str, Any] = {}
    for key in target_keys:
        info = HOSTS[key]
        if key == "local":
            per_host[key] = _remote_versions(conns[key], str(repo), sys.executable)
            continue
        conn = conns[key]
        remote_tar = f"{info['tmp']}/stray_b1.tar.gz"
        conn.exec(f"mkdir -p {_q(info['tmp'])}", timeout=20)
        conn.put_bytes(payload, remote_tar, 0o600)
        cmd = (
            f"rm -rf {_q(info['base'] + '/p2p')} {_q(info['base'] + '/experiments')} && "
            f"mkdir -p {_q(info['base'])} && tar xzf {_q(remote_tar)} -C {_q(info['base'])} && "
            f"find {_q(info['base'])} -name __pycache__ -prune -exec rm -rf {{}} + && "
            f"rm -f {_q(remote_tar)}"
        )
        rc, out, err = conn.exec(cmd, timeout=60)
        if rc != 0:
            raise RuntimeError(f"deploy tar failed on {key}: rc={rc} err={err[-400:]}")
        versions = _remote_versions(conn, info["base"], info["python"])
        versions["label"] = info["label"]
        versions["tcpdump"] = _tcpdump_available(conn)
        per_host[key] = versions
        if verbose:
            print(
                f"[deploy] {key} ({info['label']}): python={versions.get('python')} "
                f"aioquic={versions.get('aioquic')} cryptography={versions.get('cryptography')} "
                f"identity={versions.get('quic_identity')} p1_guard={versions.get('probe_guard')} "
                f"tcpdump={versions.get('tcpdump')}",
                flush=True,
            )
    return {"code": meta, "hosts": per_host, "deployed_at": _now_iso()}


def _tcpdump_available(conn: HostConn) -> bool:
    try:
        rc, out, _ = conn.exec("command -v tcpdump || true", timeout=10)
        return rc == 0 and bool(out.strip())
    except Exception:  # noqa: BLE001
        return False


# ---------------------------------------------------------------------------
# clock sync (A↔B direct UDP NTP-style exchange; full NTP available to every host)
# ---------------------------------------------------------------------------
CLOCK_SERVER_SRC = r'''
import json, socket, struct, sys, time
port = int(sys.argv[1]); timeout = float(sys.argv[2]) if len(sys.argv) > 2 else 12.0
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", port))
s.settimeout(timeout)
t0 = time.time(); n = 0
while n < 60 and time.time() - t0 < timeout:
    try:
        data, addr = s.recvfrom(256)
    except socket.timeout:
        break
    if data == b"END":
        break
    t2 = time.time()
    try:
        s.sendto(struct.pack("!d", t2) + data, addr)
    except OSError:
        pass
    n += 1
print(json.dumps({"role": "server", "n": n, "t_end": time.time()}))
'''

CLOCK_CLIENT_SRC = r'''
import json, os, socket, struct, sys, time
host = sys.argv[1]; port = int(sys.argv[2]); count = int(sys.argv[3]) if len(sys.argv) > 3 else 15
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(1.0)
tok = os.urandom(8)
out = []
for _ in range(count):
    t1 = time.time()
    try:
        s.sendto(struct.pack("!d", t1) + tok, (host, port))
        data, _addr = s.recvfrom(256)
        t4 = time.time()
        if len(data) >= 8:
            t2 = struct.unpack("!d", data[:8])[0]
            out.append([t1, t2, t2, t4])
    except Exception:
        pass
    time.sleep(0.04)
try:
    s.sendto(b"END", (host, port))
except OSError:
    pass
print(json.dumps({"role": "client", "samples": out}))
'''


def _clock_sync_once(conns: dict[str, HostConn], a_key: str, b_key: str, server_key: str | None = None,
                     port: int = CLOCK_SYNC_PORT) -> dict[str, Any]:
    """Measure A_clock - B_clock via a direct UDP exchange between the two hosts."""
    keys = (a_key, b_key)
    cloud_keys = [k for k in keys if k == "cloud" or "public_ip" in HOSTS.get(k, {})]
    if server_key is None:
        server_key = cloud_keys[0] if cloud_keys else a_key
    client_key = b_key if server_key == a_key else a_key
    server_conn = conns[server_key]
    client_conn = conns[client_key]
    host = HOSTS[server_key].get("public_ip") or HOSTS[server_key].get("lan_ip")
    if server_key == "local":
        host = "127.0.0.1"
    if not host:
        raise RuntimeError(f"no reachable address for clock server {server_key}")
    res: dict[str, Any] = {"server": server_key, "client": client_key, "host": host}
    server_out: dict[str, Any] = {}
    client_out: dict[str, Any] = {}

    def run_server() -> None:
        try:
            rc, out, err = server_conn.exec(
                f"python3 -c {_q(CLOCK_SERVER_SRC)} {port} 8.0", timeout=15
            )
            for line in reversed(out.strip().splitlines()):
                try:
                    server_out.update(json.loads(line))
                    break
                except ValueError:
                    continue
            if rc != 0:
                server_out["rc"] = rc
                server_out["err"] = err[-200:]
        except Exception as exc:  # noqa: BLE001
            server_out["error"] = f"{type(exc).__name__}: {exc}"

    th = threading.Thread(target=run_server, daemon=True)
    th.start()
    time.sleep(0.45)
    try:
        rc, out, err = client_conn.exec(
            f"python3 -c {_q(CLOCK_CLIENT_SRC)} {_q(host)} {port} 15", timeout=20
        )
        for line in reversed(out.strip().splitlines()):
            try:
                client_out.update(json.loads(line))
                break
            except ValueError:
                continue
        if rc != 0:
            client_out["rc"] = rc
            client_out["err"] = err[-200:]
    except Exception as exc:  # noqa: BLE001
        client_out["error"] = f"{type(exc).__name__}: {exc}"
    th.join(12.0)
    samples = client_out.get("samples") or []
    rows = []
    for t1, t2, t3, t4 in samples:
        try:
            rtt = (t4 - t1) - (t3 - t2)
            off = ((t2 - t1) + (t3 - t4)) / 2.0  # server_clock - client_clock
            rows.append((max(0.0, rtt), off))
        except Exception:  # noqa: BLE001
            continue
    if not rows:
        raise RuntimeError(
            f"clock sync failed: server={server_out} client={client_out}"
        )
    rows.sort(key=lambda x: x[0])
    min_rtt = rows[0][0]
    best = [off for rtt, off in rows if rtt <= min_rtt + 0.002] or [rows[0][1]]
    off_srv_minus_cli = _median(best)
    assert off_srv_minus_cli is not None
    if server_key == a_key:
        a_minus_b = off_srv_minus_cli
    else:
        a_minus_b = -off_srv_minus_cli
    res.update(
        {
            "method": "udp_ntp",
            "n_samples": len(rows),
            "rtt_min_ms": round(min_rtt * 1000.0, 3),
            "rtt_median_ms": round(_median([r[0] for r in rows]) * 1000.0, 3),
            "offset_server_minus_client_ms": round(off_srv_minus_cli * 1000.0, 3),
            "a_minus_b_ms": round(a_minus_b * 1000.0, 3),
            "a_minus_b_s": round(a_minus_b, 6),
            "server_n": server_out.get("n"),
            "measured_at": _now_iso(),
        }
    )
    return res


def _timesync_ref(conn: HostConn, key: str) -> dict[str, Any]:
    """Best-effort reference clock offset from chrony/timesyncd (diagnostic only)."""
    out: dict[str, Any] = {"source": "none", "offset_ms": None}
    if key == "local":
        return out
    try:
        if key == "cloud":
            rc, stdout, _ = conn.exec("chronyc tracking 2>/dev/null || true", timeout=10)
            m = re.search(r"System time\s*:\s*([0-9.]+)\s*seconds\s*(slow|fast)", stdout)
            if m:
                val = float(m.group(1)) * 1000.0
                out = {"source": "chrony", "offset_ms": round(-val if m.group(2) == "slow" else val, 3)}
        else:
            rc, stdout, _ = conn.exec("timedatectl timesync-status 2>/dev/null || true", timeout=10)
            m = re.search(r"Offset:\s*([+-]?[0-9.]+)\s*(ms|us|s)", stdout)
            if m:
                val = float(m.group(1))
                unit = m.group(2)
                scale = {"ms": 1.0, "us": 0.001, "s": 1000.0}[unit]
                out = {"source": "timesyncd", "offset_ms": round(val * scale, 3)}
    except Exception:  # noqa: BLE001
        pass
    return out


# ---------------------------------------------------------------------------
# accounts / MTA config
# ---------------------------------------------------------------------------
def _load_real_accounts(path: Path) -> dict[str, dict[str, Any]]:
    if not path.is_file():
        raise SystemExit(f"accounts file not found: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    for key in ("163", "126"):
        if key not in data:
            raise SystemExit(f"accounts file missing {key!r}")
    return data


def _prepare_mta(conns: dict[str, HostConn]) -> dict[str, Any]:
    """Read lab MTA credentials/CA from the VMs at runtime (never persisted).

    Final T06 layout (2026-12-17T19:52Z): both VMs have CA at
    ``<mta-config-dir>/ca/ca.crt`` (0644) and the 0600 accounts file at
    ``<mta-config-dir>/<lab-accounts-file>``; each side reads its own host's
    copy.  If the CA is missing on VM B, it is staged from VM A to
    ``/tmp/b1/ca.crt`` as a fallback.
    """
    accounts_by_side: dict[str, dict[str, Any]] = {}
    ca_paths: dict[str, str] = {}
    ca_blobs: dict[str, bytes] = {}
    for side, key in (("A", "A"), ("B", "B")):
        raw = conns[key].get_bytes(MTA_LAB_ACCOUNTS_REMOTE)
        if not raw:
            raise RuntimeError(
                f"lab MTA not ready: missing {MTA_LAB_ACCOUNTS_REMOTE} on VM {side}"
            )
        creds = json.loads(raw.decode("utf-8"))
        accounts = creds.get("accounts") or {}
        for email in MTA_ACCOUNTS.values():
            if email not in accounts or not accounts[email].get("password"):
                raise RuntimeError(f"lab MTA accounts file on VM {side} missing {email}")
        accounts_by_side[side] = accounts
        ca = conns[key].get_bytes(MTA_LAB_CA_REMOTE_A)
        if ca:
            ca_paths[side] = MTA_LAB_CA_REMOTE_A
            ca_blobs[side] = ca
    if "A" not in ca_paths:
        raise RuntimeError(f"lab MTA not ready: missing {MTA_LAB_CA_REMOTE_A} on VM A")
    if "B" not in ca_paths:
        # Fallback: stage CA from VM A to VM B's /tmp (VM B CA unreadable).
        conns["B"].put_bytes(ca_blobs["A"], MTA_LAB_CA_REMOTE_B, 0o644)
        ca_paths["B"] = MTA_LAB_CA_REMOTE_B
    return {
        "accounts_by_side": accounts_by_side,
        "ca_paths": ca_paths,
        "sources": {
            "accounts": {side: MTA_LAB_ACCOUNTS_REMOTE for side in ("A", "B")},
            "ca": ca_paths,
        },
    }


def _mail_fields(topo_name: str, topo: dict[str, Any], side: str, other: str,
                 real_accounts: dict[str, Any] | None, mta: dict[str, Any] | None) -> dict[str, Any]:
    channel = topo["channel"]
    if channel == "real_mail":
        assert real_accounts is not None
        acct_map = topo["accounts"]
        mine = real_accounts[acct_map[side]]
        theirs = real_accounts[acct_map[other]]
        return {
            "my_email": mine["email"],
            "peer_email": theirs["email"],
            "imap_host": mine["imap"],
            "imap_user": mine["email"],
            "imap_password": mine["password"],
            "imap_port": 993,
            "imap_ca_file": "",
            "smtp_host": mine["smtp"],
            "smtp_port": 465,
            "smtp_starttls": False,
            "smtp_ca_file": "",
            "folder": "INBOX",
        }
    if channel == "mta":
        assert mta is not None
        mine = mta["accounts_by_side"][side][MTA_ACCOUNTS[side]]
        theirs = mta["accounts_by_side"][other][MTA_ACCOUNTS[other]]
        ca_path = mta["ca_paths"][side]
        return {
            "my_email": mine["user"],
            "peer_email": theirs["user"],
            "imap_host": MTA_HOST,
            "imap_user": mine["user"],
            "imap_password": mine["password"],
            "imap_port": MTA_IMAP_PORT,
            "imap_ca_file": ca_path,
            "smtp_host": MTA_HOST,
            "smtp_port": MTA_SMTP_PORT,
            "smtp_starttls": False,
            "smtp_ca_file": ca_path,
            "folder": "INBOX",
        }
    return {}


def _load_mta_mailboxes(path: Path) -> dict[str, Any]:
    """Read the archived probe result only (used by ``probe`` subcommand)."""
    return json.loads(path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# probe result parsing / building records
# ---------------------------------------------------------------------------
def _extract_probe_result(stdout: str) -> tuple[dict[str, Any] | None, str]:
    """Return (result, parser_note) from remote_probe stdout."""
    lines = [ln.strip() for ln in stdout.splitlines() if ln.strip()]
    for line in reversed(lines):
        if not line.startswith("{"):
            continue
        try:
            parsed = json.loads(line)
        except ValueError:
            continue
        if isinstance(parsed, dict) and parsed.get("probe") == "remote_probe":
            return parsed, ""
    return None, "no remote_probe JSON result line found"


def _synthetic_result(side: str, error: str, stage: str, code: str) -> dict[str, Any]:
    return {
        "probe": "remote_probe",
        "ok": False,
        "side": side,
        "failure_stage": stage,
        "error_code": code,
        "error": error,
        "session": {},
        "handoff": {"attempted": False, "ok": False},
        "timestamps": {},
        "counters": {},
        "events": [],
        "log_events": [],
        "versions": {},
    }


def _check_result(result: dict[str, Any]) -> dict[str, Any]:
    """Light structural checks on a remote_probe result."""
    if result.get("ok") and not (result.get("handoff") or {}).get("ok"):
        result["ok"] = False
        result["failure_stage"] = result.get("failure_stage") or "handoff"
        result["error_code"] = result.get("error_code") or "E_HANDOFF"
    return result


def _ip_map_for(topo_name: str, raw_blobs: list[str]) -> dict[str, str]:
    """Build a deterministic IPv4 -> placeholder map for archive sanitisation."""
    mapping = dict(IP_PLACEHOLDERS)
    for blob in raw_blobs:
        for ip in _IPV4_RE.findall(blob or ""):
            if ip in mapping:
                continue
            parts = ip.split(".")
            try:
                first, second = int(parts[0]), int(parts[1])
            except ValueError:
                continue
            if ip.startswith("169.254."):
                mapping[ip] = "<link-local-ip>"
            elif first == 10 or (first == 192 and second == 168) or (first == 172 and 16 <= second <= 31):
                mapping[ip] = "<lan-ip-other>"
            else:
                mapping[ip] = "<home-ip>"
    return mapping


def _sanitize_text(text: str, ip_map: dict[str, str]) -> str:
    if not text:
        return text
    out = text
    for real, ph in EMAIL_PLACEHOLDERS.items():
        if real in out:
            out = out.replace(real, ph)

    def repl_ip(m: re.Match[str]) -> str:
        ip = m.group(0)
        return ip_map.get(ip, ip)

    def repl_mail(m: re.Match[str]) -> str:
        return "<mailbox-other>"

    out = _IPV4_RE.sub(repl_ip, out)
    out = _EMAIL_RE.sub(repl_mail, out)
    return out


def _sanitize_obj(obj: Any, ip_map: dict[str, str]) -> Any:
    if isinstance(obj, str):
        return _sanitize_text(obj, ip_map)
    if isinstance(obj, dict):
        return {k: _sanitize_obj(v, ip_map) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_sanitize_obj(v, ip_map) for v in obj]
    return obj


def _short_err_code(result: dict[str, Any] | None) -> str:
    if not result:
        return "E_NO_RESULT"
    code = result.get("error_code") or result.get("failure_stage") or "E_UNKNOWN"
    return str(code)


def _pick_side_failure(a_res: dict[str, Any] | None, b_res: dict[str, Any] | None) -> tuple[str | None, str | None, str | None]:
    """Return (stage, code, error) from the first failing side (A then B)."""
    for side, res in (("A", a_res), ("B", b_res)):
        if res is None:
            return "harness", "E_NO_RESULT", f"side {side} produced no result"
        if not res.get("ok"):
            return (
                res.get("failure_stage") or "harness",
                res.get("error_code") or "E_UNKNOWN",
                res.get("error") or "",
            )
    return None, None, None


def _normalize_ts(res: dict[str, Any] | None) -> dict[str, Any]:
    ts = (res or {}).get("timestamps") or {}
    if not isinstance(ts, dict):
        return {}
    return ts


def _build_record(
    *,
    round_idx: int,
    run_id: str,
    arm: str,
    topology: str,
    topo_name: str,
    a_key: str,
    b_key: str,
    a_res: dict[str, Any] | None,
    b_res: dict[str, Any] | None,
    a_raw: dict[str, Any] | None,
    b_raw: dict[str, Any] | None,
    clock: dict[str, Any],
    deployment: dict[str, Any],
    round_meta: dict[str, Any],
    raw_files: list[str],
    secret_raw_files: list[str],
    ip_map: dict[str, str],
    exp_id: str = "T01_M1a",
) -> dict[str, Any]:
    a_res = a_res or {}
    b_res = b_res or {}
    tsa = _normalize_ts(a_res)
    tsb_raw = _normalize_ts(b_res)
    shift = float(clock.get("a_minus_b_s", 0.0) or 0.0)  # B_on_A = B_raw + shift
    tsb = {k: (v + shift if isinstance(v, (int, float)) else v) for k, v in tsb_raw.items()}
    for k in ("candidate_sent_source", "candidate_received_source", "first_p1_source", "punch_start_source", "quic_ready_source", "bound_source"):
        if k in tsb_raw:
            tsb[k] = tsb_raw[k]

    def a_val(key: str) -> float | None:
        return _round_or_none(tsa.get(key))

    def b_val(key: str) -> float | None:
        v = tsb.get(key)
        if isinstance(v, (int, float)):
            return _round_or_none(v)
        return None

    hand_a = a_res.get("handoff") or {}
    hand_b = b_res.get("handoff") or {}
    sess_a = a_res.get("session") or {}
    sess_b = b_res.get("session") or {}
    cnt_a = a_res.get("counters") or {}
    cnt_b = b_res.get("counters") or {}

    a_bound = a_val("bound")
    b_bound = b_val("bound")
    a_sent = a_val("candidate_sent")
    b_sent = b_val("candidate_sent")
    a_recv = a_val("candidate_received")
    b_recv = b_val("candidate_received")
    a_first_p1 = a_val("first_p1")
    b_first_p1 = b_val("first_p1")
    a_punch = a_val("punch_start")
    b_punch = b_val("punch_start")
    a_ready = a_val("quic_ready")
    b_ready = b_val("quic_ready")
    quic_connected = a_val("handoff_client_connected")
    a_msg_ack = a_val("msg_ack")
    b_msg_recv = b_val("msg_received")
    b_ack_sent = b_val("ack_sent")
    a_file_done = a_val("file_done")
    b_file_done = b_val("file_done")
    a_early_listen = a_val("early_listen")
    watch_a = a_res.get("peer_mail_watch") or {}
    peer_visible = a_val("peer_candidate_visible_at")
    watch_ready = a_val("watch_ready_at")
    mta_log = round_meta.get("mta_log") or {}
    mta_a = mta_log.get("a_candidate") or {}
    mta_b = mta_log.get("b_candidate") or {}
    mta_b_saved = mta_b.get("saved_at")
    mta_b_delivered = mta_b.get("delivered_at")

    arms_early = arm == "M1a_early"
    is_m1b = arm == "M1b_one_delivery"
    early_probe_arm = arm in ("M1a_early", "M1b_one_delivery")
    ok_a = bool(a_res.get("ok"))
    ok_b = bool(b_res.get("ok"))
    ok = ok_a and ok_b
    emails_a_n = int(cnt_a.get("emails_sent") or 0)
    emails_b_n = int(cnt_b.get("emails_sent") or 0)
    emails_total_n = emails_a_n + emails_b_n
    # ---- M1b state (from B's raw session snapshot / event timestamps) ----
    m1b_hit_raw = bool(sess_b.get("m1b_hit"))
    m1b_fallback_raw = bool(sess_b.get("m1b_fallback"))
    m1b_pre_probed = bool(sess_b.get("m1b_pre_probed"))
    m1b_pre_elapsed = sess_b.get("m1b_pre_elapsed")
    m1b_pre_stats = sess_b.get("m1b_pre_stats") if isinstance(sess_b.get("m1b_pre_stats"), dict) else {}
    m1b_reason = str(sess_b.get("m1b_fallback_reason") or "")
    b_m1b_pre = b_val("m1b_pre_probe")
    b_m1b_hit_ts = b_val("m1b_hit")
    b_m1b_fb_ts = b_val("m1b_fallback")
    b_fb_decided = b_val("fallback_decided")
    # ---- M1b slow-path diagnostics (stage 0; legacy data lacks these) ----
    m1b_hit_via = str(_m1b_res_value(b_res, "m1b_hit_via", "hit_via", "") or "")
    m1b_quic_initial = bool(_m1b_res_value(b_res, "m1b_quic_initial", "quic_initial", False))
    m1b_grace_eff_raw = _m1b_res_value(b_res, "m1b_grace_effective", "grace_effective", None)
    m1b_grace_eff = _round_or_none(m1b_grace_eff_raw) if is_m1b else None
    m1b_stun_rtt_ms = _round_or_none(
        _m1b_res_value(b_res, "stun_rtt_ms", "stun_rtt_ms", None)
    )
    if m1b_stun_rtt_ms is None:
        m1b_stun_rtt_ms = _round_or_none(
            _m1b_res_value(a_res, "stun_rtt_ms", "stun_rtt_ms", None)
        )
    m1b_fallback_quic_initial = bool(
        _m1b_res_value(b_res, "fallback_quic_initial", "fallback_quic_initial", False)
    )
    m1b_probe_interval = _res_config_num(b_res, "m1b_probe_interval")
    if m1b_probe_interval is None:
        m1b_probe_interval = _res_config_num(a_res, "m1b_probe_interval")
    hello_retries = max(
        _handoff_retry_count(hand_a, "hello_retries", "client_hello_sends"),
        _handoff_retry_count(hand_b, "hello_retries", "client_hello_sends"),
    )
    ack_retries = max(
        _handoff_retry_count(hand_a, "ack_retries", "server_ack_sends"),
        _handoff_retry_count(hand_b, "ack_retries", "server_ack_sends"),
    )

    if arm == "S0_serial":
        early_used = False
    elif is_m1b:
        # M1b hit: A early-listen answered B's pre-probe; no B candidate ever sent.
        early_used = bool(sess_a.get("early_used")) or (
            ok and a_recv is None and a_first_p1 is not None and a_ready is not None
        )
    else:
        early_used = bool(
            sess_a.get("early_used")
            or (a_recv is None and a_first_p1 is not None and a_ready is not None)
        )

    if is_m1b:
        m1b_fallback_eff = bool(m1b_fallback_raw or (ok and emails_b_n > 0))
        m1b_hit_eff = bool(m1b_hit_raw or (ok and emails_b_n == 0 and emails_a_n == 1))
        fallback = m1b_fallback_eff
        fallback_decided = b_fb_decided if m1b_fallback_eff else None
        if not ok:
            m1b_cls = "failed"
        elif m1b_hit_eff and emails_b_n == 0 and emails_total_n == 1:
            m1b_cls = "hit_single"
        elif m1b_fallback_eff and emails_b_n >= 1:
            m1b_cls = "early_but_fallback" if early_used else "fallback_two"
        elif m1b_hit_eff and emails_b_n == 0:
            m1b_cls = "hit_single"
        else:
            m1b_cls = "other"
    else:
        m1b_fallback_eff = False
        m1b_hit_eff = False
        m1b_cls = ""
        fallback = bool(arms_early and sess_a.get("return_code") == 0 and not early_used)
        fallback_decided = a_recv if (arms_early and fallback) else None

    stage = None
    code = None
    detail = None
    if not ok:
        # Prefer A's failure unless A succeeded and only B failed.
        if not ok_a:
            stage = a_res.get("failure_stage") or "harness"
            code = a_res.get("error_code") or "E_UNKNOWN"
            detail = a_res.get("error") or ""
        else:
            stage = b_res.get("failure_stage") or "harness"
            code = b_res.get("error_code") or "E_UNKNOWN"
            detail = b_res.get("error") or ""

    # ----- timestamps on the A clock ------------------------------------
    def delta(x: float | None, y: float | None) -> float | None:
        if x is None or y is None:
            return None
        return round(x - y, 6)

    timestamps: dict[str, Any] = {
        "a_bound": a_bound,
        "b_bound": b_bound,
        "a_sent": a_sent,
        "b_sent": b_sent,
        "a_peer_ready": a_recv,
        "b_peer_ready": b_recv,
        "a_first_p1": a_first_p1,
        "b_first_p1": b_first_p1,
        "a_punch_start": a_punch,
        "b_punch_start": b_punch,
        "a_quic_ready": a_ready,
        "b_quic_ready": b_ready,
        "quic_connected": quic_connected,
        "file_done": a_file_done if a_file_done is not None else b_file_done,
        "fallback_decided": fallback_decided,
        # M1b extra timestamps (B clock shifted to A; fallback_decided is B's event)
        "b_m1b_pre_probe": b_m1b_pre,
        "b_m1b_hit": b_m1b_hit_ts,
        "b_m1b_fallback": b_m1b_fb_ts,
        "b_fallback_decided": b_fb_decided,
        # extra keys (additionalProperties allowed; documented in PROTOCOL)
        "a_early_listen": a_early_listen,
        "a_peer_ready_state": a_val("peer_ready_state"),
        "b_peer_ready_state": b_val("peer_ready_state"),
        "b_handoff_ready": b_val("handoff_server_ready"),
        "a_msg_ack": a_msg_ack,
        "b_msg_received": b_msg_recv,
        "b_ack_sent": b_ack_sent,
        "b_file_done": b_file_done,
        "peer_candidate_visible_at": peer_visible,
        "watch_ready_at": watch_ready,
    }

    # ----- derived metrics ----------------------------------------------
    early_evidence = bool(
        early_probe_arm
        and early_used
        and a_first_p1 is not None
        and a_recv is None
        and a_ready is not None
    )
    derived: dict[str, Any] = {
        "arm_kind": ("m1b" if is_m1b else ("early" if arms_early else "serial")),
        "early_used": bool(early_used),
        "early_evidence": early_evidence,
        "fallback": fallback,
        "conn_no_quic_s": delta(a_ready, a_bound),
        "e2e_quic_s": delta(quic_connected, a_bound),
        "handoff_to_connected_s": delta(quic_connected, a_ready),
        "quic_handshake_s": _round_or_none(hand_a.get("handshake_s")),
        "msg_rtt_s": _round_or_none(hand_a.get("msg_rtt_s")),
        "first_p1_to_quic_ready_s": delta(a_ready, a_first_p1),
        "collect_submit_a_s": delta(a_sent, a_bound),
        "b_start_to_sent_s": delta(b_sent, b_bound),
        "collect_submit_b_s": delta(b_sent, b_bound),
        "hop1_s": delta(b_recv, a_sent),
        "hop2_s": delta(a_recv, b_sent),
        "a_wait_for_b_signal_s": delta(a_recv, a_sent) if a_recv is not None else delta(a_first_p1, a_sent),
        "b_first_p1_minus_sent_s": delta(b_first_p1, b_sent),
        # ---- M1b (optimistic single delivery) derived timings ----------
        "m1b_pre_probe_s": delta(b_m1b_pre, b_recv),
        "m1b_hit_s": delta(b_m1b_hit_ts, b_recv),
        "m1b_grace_to_candidate_s": delta(b_sent, b_m1b_fb_ts),
        "m1b_grace_duration_s": delta(b_m1b_fb_ts, b_recv),
        "m1b_pre_elapsed_s": _round_or_none(m1b_pre_elapsed),
        "clock": {
            "a_minus_b_ms": clock.get("a_minus_b_ms"),
            "a_minus_b_s": clock.get("a_minus_b_s"),
            "method": clock.get("method"),
            "rtt_min_ms": clock.get("rtt_min_ms"),
            "rtt_median_ms": clock.get("rtt_median_ms"),
            "timesync_a": clock.get("timesync_a"),
            "timesync_b": clock.get("timesync_b"),
        },
        "early": {
            "used": bool(early_used),
            "a_candidate_received": a_recv is not None,
            "a_first_p1": a_first_p1 is not None,
            "a_early_listen": a_early_listen,
            "a_peer_caps": sess_a.get("peer_caps") or [],
            "b_peer_caps": sess_b.get("peer_caps") or [],
        },
        "p1": {
            "a": {"session": cnt_a.get("p1_session"), "handoff": cnt_a.get("p1_handoff")},
            "b": {"session": cnt_b.get("p1_session"), "handoff": cnt_b.get("p1_handoff")},
        },
        "emails": {
            "a": emails_a_n,
            "b": emails_b_n,
            "total": emails_total_n,
        },
        "m1b": {
            "hit": bool(m1b_hit_eff),
            "hit_raw": bool(m1b_hit_raw),
            "fallback": bool(m1b_fallback_eff),
            "fallback_raw": bool(m1b_fallback_raw),
            "pre_probed": bool(m1b_pre_probed),
            "fallback_used": bool(sess_b.get("fallback_used")),
            "fallback_reason": m1b_reason,
            "pre_probe_elapsed_s": _round_or_none(m1b_pre_elapsed),
            "pre_stats": m1b_pre_stats,
            "emails_sent_a": emails_a_n,
            "emails_sent_b": emails_b_n,
            "emails_sent": emails_total_n,
            "classification": m1b_cls,
            "b_candidate_absent": bool(is_m1b and emails_b_n == 0),
            "grace_duration_s": delta(b_m1b_fb_ts, b_recv),
            "grace_to_candidate_s": delta(b_sent, b_m1b_fb_ts),
            "pre_probe_to_hit_s": delta(b_m1b_hit_ts, b_recv),
            # ---- stage-0 slow-path diagnostics (backward compatible) ----
            # Legacy rounds have no such session keys -> "" / False / None.
            "hit_via": m1b_hit_via,
            "quic_initial": bool(m1b_quic_initial),
            "grace_effective_s": m1b_grace_eff,
            "stun_rtt_ms": m1b_stun_rtt_ms,
            "fallback_quic_initial": bool(m1b_fallback_quic_initial),
            "probe_interval_s": m1b_probe_interval,
        },
        "messages": {
            "a": hand_a.get("message_stats") or {},
            "b": hand_b.get("message_stats") or {},
        },
        # Handoff hello/ack retries (new handoff output; legacy -> 0/0).
        "handoff_retries": {
            "hello_retries": hello_retries,
            "ack_retries": ack_retries,
        },
        "identity": {
            "a_mode": hand_a.get("identity_mode"),
            "b_mode": hand_b.get("identity_mode"),
            "spki_pin_prefix": hand_a.get("spki_pin_prefix") or hand_b.get("spki_pin_prefix"),
            "spki_pin_verified": hand_a.get("spki_pin_verified"),
        },
        "pcap": round_meta.get("pcap") or {},
        "tcpdump": round_meta.get("tcpdump") or {},
        "mta_log": mta_log,
        "watch": {
            "enabled": bool(watch_a.get("enabled")),
            "matched": bool(watch_a.get("matched")),
            "peer_candidate_visible_at": peer_visible,
            "watch_ready_at": watch_ready,
            "baseline_uids": watch_a.get("baseline_uids"),
            "polls": watch_a.get("polls"),
            "match_uid": watch_a.get("match_uid"),
            "match_sid_prefix": watch_a.get("match_sid_prefix"),
            "error": watch_a.get("error"),
            "new_p2p1_count": len(watch_a.get("new_p2p1") or []),
            "p1_before_b_mail": bool(
                a_first_p1 is not None and peer_visible is not None and a_first_p1 <= peer_visible
            ),
            "p1_before_b_mail_s": delta(a_first_p1, peer_visible),
            "quic_ready_before_b_mail": bool(
                a_ready is not None and peer_visible is not None and a_ready <= peer_visible
            ),
            "quic_connected_before_b_mail": bool(
                quic_connected is not None and peer_visible is not None and quic_connected <= peer_visible
            ),
            "visible_minus_candidate_received_s": delta(peer_visible, a_recv),
            "visible_minus_b_sent_s": delta(peer_visible, b_sent),
            "mta_b_saved_at": mta_b_saved,
            "mta_b_delivered_at": mta_b_delivered,
            "p1_before_mta_b_saved": bool(
                a_first_p1 is not None and mta_b_saved is not None and a_first_p1 <= mta_b_saved
            ),
            "quic_ready_before_mta_b_saved": bool(
                a_ready is not None and mta_b_saved is not None and a_ready <= mta_b_saved
            ),
            "quic_connected_before_mta_b_saved": bool(
                quic_connected is not None and mta_b_saved is not None and quic_connected <= mta_b_saved
            ),
            "watcher_minus_mta_b_saved_s": delta(peer_visible, mta_b_saved),
        },
        "clock_sync_measurement": round_meta.get("clock_sync") or {},
        "code_digest": (deployment.get("code") or {}).get("code_digest"),
        "dep_versions_by_side": {
            a_key: (a_res.get("versions") or {}),
            b_key: (b_res.get("versions") or {}),
        },
        "raw_secret_files": secret_raw_files,
        "raw_side": {
            "a_key": a_key,
            "b_key": b_key,
            "a_rc": round_meta.get("a_rc"),
            "b_rc": round_meta.get("b_rc"),
            "b_clock_shift_s": shift,
        },
        "errors": {
            "a": {"code": a_res.get("error_code"), "stage": a_res.get("failure_stage"), "error": a_res.get("error")},
            "b": {"code": b_res.get("error_code"), "stage": b_res.get("failure_stage"), "error": b_res.get("error")},
        },
    }

    # ----- counters -----------------------------------------------------
    p1_keys = ("p1_sent", "p1_received", "p1_echoed", "p1_accepted", "p1_rejected", "p1_duplicates")
    counters: dict[str, Any] = {}
    for key in p1_keys:
        counters[key] = int(cnt_a.get(key) or 0) + int(cnt_b.get(key) or 0)
    counters.update(
        {
            "msgs_sent_a": int((hand_a.get("message_stats") or {}).get("client_sent") or 0),
            "msgs_sent_b": int((hand_b.get("message_stats") or {}).get("server_sent") or 0),
            "msgs_received_a": int((hand_a.get("message_stats") or {}).get("client_received") or 0),
            "msgs_received_b": int((hand_b.get("message_stats") or {}).get("server_received") or 0),
            "emails_sent": int(cnt_a.get("emails_sent") or 0) + int(cnt_b.get("emails_sent") or 0),
            "emails_sent_a": int(cnt_a.get("emails_sent") or 0),
            "emails_sent_b": int(cnt_b.get("emails_sent") or 0),
            "retries": 0,
            "p1_sent_a": int(cnt_a.get("p1_sent") or 0),
            "p1_sent_b": int(cnt_b.get("p1_sent") or 0),
            "p1_received_a": int(cnt_a.get("p1_received") or 0),
            "p1_received_b": int(cnt_b.get("p1_received") or 0),
            "p1_echoed_a": int(cnt_a.get("p1_echoed") or 0),
            "p1_echoed_b": int(cnt_b.get("p1_echoed") or 0),
            "p1_wire_est": int(cnt_a.get("p1_sent") or 0) + int(cnt_b.get("p1_sent") or 0)
            + int(cnt_a.get("p1_echoed") or 0) + int(cnt_b.get("p1_echoed") or 0),
        }
    )

    # ----- nat / participants -------------------------------------------
    def _nat(sess: dict[str, Any], other: dict[str, Any]) -> str:
        own = str(sess.get("nat_self") or "unknown")
        if own and own != "unknown":
            return own
        return str(other.get("nat_self") or "unknown")

    nat_a = _nat(sess_a, sess_b)
    nat_b = _nat(sess_b, sess_a)

    dep_a = a_res.get("versions") or {}
    dep_b = b_res.get("versions") or {}
    dep_versions: dict[str, Any] = {
        "aioquic": dep_a.get("aioquic") if dep_a.get("aioquic") == dep_b.get("aioquic") else f"A:{dep_a.get('aioquic')}/B:{dep_b.get('aioquic')}",
        "cryptography": dep_a.get("cryptography") if dep_a.get("cryptography") == dep_b.get("cryptography") else f"A:{dep_a.get('cryptography')}/B:{dep_b.get('cryptography')}",
        "python": dep_a.get("python") if dep_a.get("python") == dep_b.get("python") else f"A:{dep_a.get('python')}/B:{dep_b.get('python')}",
        "by_side": {a_key: dep_a, b_key: dep_b},
    }

    # ----- notes --------------------------------------------------------
    notes_parts: list[str] = []
    if arm == "M1a_early":
        if fallback:
            notes_parts.append("M1a fallback: serial path (A received B candidate before P1/early)")
        elif early_used:
            notes_parts.append("M1a early path: A received valid P1 before B candidate")
    if is_m1b:
        if m1b_cls == "hit_single":
            notes_parts.append("M1b optimistic hit: B skipped its candidate mail (1 email total)")
        elif m1b_cls in ("fallback_two", "early_but_fallback"):
            notes_parts.append(
                f"M1b fallback ({m1b_reason or 'grace_timeout'}): B sent candidate after grace "
                f"(2 emails; pre_probe_elapsed={_round_or_none(m1b_pre_elapsed)})"
            )
        elif not ok:
            notes_parts.append("M1b failed")
    if not ok:
        notes_parts.append(f"FAILED stage={stage} code={code}")
        if detail:
            notes_parts.append(str(detail)[:180])
    if not a_res or not b_res:
        notes_parts.append("missing side result")
    notes = "; ".join(notes_parts)

    record: dict[str, Any] = {
        "exp_id": ("T01_selftest" if topology in ("selftest",) else exp_id),
        "round": int(round_idx),
        "run_id": run_id,
        "arm": arm if arm in ("S0_serial", "M1a_early", "M1b_one_delivery") else "other",
        "topology": topo_name,
        "role_a": "initiator",
        "role_b": "responder",
        "nat_a": nat_a,
        "nat_b": nat_b,
        "filter_a": "unknown",
        "filter_b": "unknown",
        "email_a": (topo_name and _placeholder_for(topo_name, "A")) or "",
        "email_b": _placeholder_for(topo_name, "B") or "",
        "code_commit": (deployment.get("code") or {}).get("code_commit_label") or "",
        "dep_versions": dep_versions,
        "ts_utc": _iso_from_epoch(a_bound or round_meta.get("started_epoch")),
        "clock_offset_ms": round(float(clock.get("a_minus_b_ms") or 0.0), 3),
        "timestamps": timestamps,
        "counters": counters,
        "ok": bool(ok),
        "error_code": code,
        "failure_stage": stage,
        "fallback": bool(fallback),
        "notes": notes,
        "raw_files": raw_files,
        "derived": derived,
    }
    # Final safety net: no real IPs / e-mail-like strings (incl. Postfix
    # Message-IDs, clock-sync host addresses, error details) in the archive.
    return _sanitize_obj(record, ip_map)


_TOPOLOGY_PLACEHOLDERS = {
    "LAN": {"A": "<mailbox-alice>", "B": "<mailbox-bob>"},
    "cloud_to_home": {"A": "<mailbox-126>", "B": "<mailbox-163>"},
    "home_to_cloud_fallback": {"A": "<mailbox-163>", "B": "<mailbox-126>"},
    "LAN_real_mail": {"A": "<mailbox-163>", "B": "<mailbox-126>"},
}


def _placeholder_for(topo_name: str, side: str) -> str:
    if topo_name in _TOPOLOGY_PLACEHOLDERS:
        return _TOPOLOGY_PLACEHOLDERS[topo_name][side]
    return "<mailbox-a>" if side == "A" else "<mailbox-b>"


# ---------------------------------------------------------------------------
# campaign plan / dry-run
# ---------------------------------------------------------------------------
def _resolve_topology(topo_key: str) -> dict[str, Any]:
    """Return the effective topology dict (T02 entries merge over their base)."""
    raw = TOPOLOGIES[topo_key]
    if "base" not in raw:
        return dict(raw)
    base = dict(TOPOLOGIES[raw["base"]])
    base.update({k: v for k, v in raw.items() if k != "base"})
    return base


def _plan_sequence(arms: list[str], rounds_per_arm: int, seed: int) -> list[str]:
    seq = [arm for arm in arms for _ in range(int(rounds_per_arm))]
    random.Random(seed).shuffle(seq)
    return seq


def _plan_sequence_counts(arm_counts: dict[str, int], seed: int) -> list[str]:
    """Randomly interleave arms with exact per-arm counts (seed-fixed)."""
    seq: list[str] = []
    for arm, n in arm_counts.items():
        seq.extend([arm] * int(n))
    random.Random(seed).shuffle(seq)
    return seq


def _parse_arm_counts(spec: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for part in str(spec or "").split(","):
        part = part.strip()
        if not part:
            continue
        if "=" not in part:
            raise SystemExit(f"--rounds-by-arm expects arm=n pairs, got {part!r}")
        arm, n = part.split("=", 1)
        arm = arm.strip()
        if arm not in ALLOWED_ARMS:
            raise SystemExit(f"unsupported arm {arm!r} for --rounds-by-arm (choose {ALLOWED_ARMS})")
        out[arm] = int(n)
    return out


def _estimate_emails(topo: dict[str, Any], seq: list[str]) -> tuple[int, int, int]:
    """Return (min, est, max) email counts for the planned sequence.

    mta: lab-only emails (S0/M1a=2 per round, M1b=1 hit / 2 fallback).
    real_mail: same but real-provider budget; M1b estimate can be overridden
    per topology via ``m1b_expected_hit`` (default True).
    """
    ch = topo["channel"]
    if ch not in ("mta", "real_mail"):
        return 0, 0, 0
    hit_est = bool(topo.get("m1b_expected_hit", True))
    lo = est = hi = 0
    for arm in seq:
        if arm == "M1b_one_delivery":
            lo += 1
            est += 2 if (arm == "M1b_one_delivery" and topo.get("m1b_expected_fallback", False)) else (1 if hit_est else 2)
            hi += 2
        else:
            lo += 2
            est += 2
            hi += 2
    return lo, est, hi


def _read_jsonl_records(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    if not path.is_file():
        return records
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if isinstance(rec, dict):
            records.append(rec)
    return records


def _print_plan(args, topo_key: str, topo: dict[str, Any], arms: list[str], seq: list[str],
                arm_counts: dict[str, int],
                data_path: Path, raw_root: Path, arch_raw_root: Path, derived_dir: Path,
                existing: list[dict[str, Any]]) -> dict[str, Any]:
    n_rounds = len(seq)
    e_min, e_est, e_max = _estimate_emails(topo, seq)
    est_round = topo.get("round_est_s", 8.0)
    est = n_rounds * est_round
    if topo["channel"] == "real_mail":
        est = n_rounds * (est_round + 2.0)
    plan = {
        "dryrun": bool(getattr(args, "dryrun", False) or "dryrun" in str(getattr(args, "tag", "") or "").lower()),
        "max_emails": args.max_emails,
        "topology": topo_key,
        "topology_name": topo["topology_name"],
        "channel": topo["channel"],
        "exp_id": topo.get("exp_id", "T01_M1a"),
        "arms": arms,
        "rounds_per_arm": arm_counts,
        "rounds_by_arm": arm_counts,
        "total_rounds": n_rounds,
        "seed": args.seed,
        "a_host": topo["a"],
        "b_host": topo["b"],
        "emails_estimated": e_est,
        "emails_min": e_min,
        "emails_max": e_max,
        "email_kind": {"real_mail": "real provider (163/126)", "mta": "lab-only MTA (example.invalid)", "http": "none", "file": "none"}[topo["channel"]],
        "pcap": bool(topo.get("pcap", True) and not args.no_pcap),
        "pace_s": args.pace if args.pace is not None else topo["pace"],
        "stagger_s": args.stagger if args.stagger is not None else topo["stagger"],
        "clock_sync": args.clock_sync or topo["clock_sync"],
        "data_jsonl": str(data_path),
        "raw_sanitized_root": str(arch_raw_root),
        "raw_secret_root": str(raw_root),
        "derived_dir": str(derived_dir),
        "resume_from_round": (max([int(r.get("round", -1)) for r in existing]) + 1) if existing else 0,
        "estimated_duration_min": round(est / 60.0, 1),
        "selftest": bool(topo.get("selftest")),
    }
    return plan


# ---------------------------------------------------------------------------
# probe subcommand (read-only verification of the lead's 1-email probe)
# ---------------------------------------------------------------------------
def _cmd_probe(args) -> int:
    path = Path(args.probe_file) if args.probe_file else T01_DIR / "data" / "account_probe_163_to_126.json"
    if not path.is_file():
        print(f"[probe] result file not found: {path}", file=sys.stderr)
        return 2
    data = json.loads(path.read_text(encoding="utf-8"))
    required = ["ok", "subject", "smtp_send_250_epoch", "visible_epoch"]
    missing = [k for k in required if k not in data]
    summary: dict[str, Any] = {
        "source": str(path),
        "schema_ok": not missing,
        "missing_fields": missing,
        "ok": bool(data.get("ok")),
        "subject": data.get("subject"),
        "from_account_label": data.get("from_account_label"),
        "to_account_label": data.get("to_account_label"),
        "sent_count": int(data.get("sent_count") or 0),
        "smtp_250": bool(data.get("smtp_250")),
        "smtp_submit_s": data.get("smtp_submit_s"),
        "pav_s": data.get("pav_s"),
        "visible_after_250_s": data.get("visible_after_250_s"),
        "visible_after_submit_start_s": data.get("visible_after_submit_start_s"),
        "visible_within_poll_s": data.get("visible_within_poll_s"),
        "imap_polls": data.get("imap_polls"),
        "imap_baseline_p2p1_uids": data.get("imap_baseline_p2p1_uids"),
        "exact_subject_search_ok": data.get("exact_subject_search_ok"),
        "elapsed_s": data.get("elapsed_s"),
        "notes": "probe was executed once by lead; harness only verifies/records it, never re-sends",
    }
    checks = {
        "single_email": summary["sent_count"] == 1,
        "smtp_250": summary["smtp_250"],
        "visible_ok": summary["ok"] and summary["pav_s"] is not None,
        "pav_under_60s": (summary["pav_s"] is not None and float(summary["pav_s"]) <= 60.0),
    }
    summary["checks"] = checks
    summary["all_checks_ok"] = all(checks.values())
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    if not data.get("ok") or not summary["all_checks_ok"]:
        print("[probe] WARNING: probe checks not all OK; review before real-mail campaign", file=sys.stderr)
        return 1
    return 0


# ---------------------------------------------------------------------------
# deploy subcommand
# ---------------------------------------------------------------------------
def _connect_all(args, keys: list[str]) -> dict[str, HostConn]:
    conns: dict[str, HostConn] = {}
    for key in keys:
        if key == "local":
            conns[key] = LocalHost()
            continue
        conns[key] = SSHHost(key, HOSTS[key], Path(args.key))
    return conns


def _cmd_deploy(args) -> int:
    repo = Path(args.repo).expanduser()
    keys = ["A", "B", "cloud"]
    conns = _connect_all(args, keys)
    try:
        info = _deploy_hosts(conns, repo, keys, verbose=True)
    finally:
        for conn in conns.values():
            conn.close()
    out = Path(args.out) if args.out else (T01_DIR / "raw" / "deployment.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(info, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[deploy] metadata -> {out}")
    return 0


# ---------------------------------------------------------------------------
# round execution helpers
# ---------------------------------------------------------------------------
def _probe_cmd(info: dict[str, Any], base: str, cfg_path: str, python: str) -> str:
    probe_py = f"{base}/experiments/b1/remote_probe.py"
    return (
        f"cd {_q(base)} && PYTHONPATH={_q(base)} {_q(python)} {_q(probe_py)} "
        f"--config {_q(cfg_path)} --delete-config"
    )


def _pcap_start_inner(round_dir: str, side: str) -> str:
    """Shell fragment run as root (sudo on VMs, directly on cloud)."""
    return (
        f"cd {_q(round_dir)}; rm -f pcap-{side}.pcap tcpdump-{side}.log; "
        f"nohup tcpdump -i any -n -s 0 -U -w pcap-{side}.pcap udp > tcpdump-{side}.log 2>&1 < /dev/null & echo $!"
    )


def _pcap_stop_inner(round_dir: str, side: str, pid: str) -> str:
    pid_s = pid.strip().splitlines()[-1] if pid.strip() else ""
    kill = f"kill -INT {_q(pid_s)} 2>/dev/null;" if pid_s.isdigit() else ""
    return (
        f"cd {_q(round_dir)}; {kill} "
        f"for i in 1 2 3 4 5 6 7 8 9 10 11 12; do kill -0 {_q(pid_s)} 2>/dev/null || break; sleep 0.05; done; "
        f"sleep 0.15; (wc -c < pcap-{side}.pcap 2>/dev/null || echo 0)"
    )


def _load_vm_sudo_passwords(path: Path) -> dict[str, str]:
    """Read VM sudo passwords (file format host:user:password; never logged)."""
    pws: dict[str, str] = {}
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return pws
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        parts = line.split(":")
        if len(parts) >= 3:
            pws[parts[0].strip().lower()] = parts[2]
    return pws


def _sudo_exec(conn: HostConn, key: str, cmd: str, timeout: float = 25.0,
               vm_pws: dict[str, str] | None = None) -> tuple[int, str, str]:
    """Run a command as root: passwordless root on cloud, sudo -S on VMs."""
    info = HOSTS.get(key, {})
    if not info.get("sudo"):
        return conn.exec(cmd, timeout=timeout)
    pw = (vm_pws or {}).get(str(info.get("cred_key") or "").lower()) or (vm_pws or {}).get(key.lower())
    if not pw:
        raise RuntimeError(f"no VM sudo password for {key} (check --vm-creds)")
    return conn.exec(
        f"sudo -S -p '' bash -c {_q(cmd)}", timeout=timeout, input_data=pw + "\n"
    )


_MTA_TS_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?[+-]\d{2}:\d{2})\s+(\S+)\s+([^:]+):\s*(.*)$"
)


def _mta_line_counts(conn: HostConn) -> dict[str, int]:
    counts: dict[str, int] = {}
    for fname in MTA_LOG_FILES:
        try:
            rc, out, _ = conn.exec(f"wc -l < {_q(MTA_LOG_DIR + '/' + fname)} 2>/dev/null || echo 0", timeout=12)
            counts[fname] = int(out.strip().splitlines()[-1])
        except Exception:  # noqa: BLE001
            counts[fname] = 0
    return counts


def _mta_slice(conn: HostConn, before: dict[str, int]) -> dict[str, str]:
    slices: dict[str, str] = {}
    for fname in MTA_LOG_FILES:
        n = int(before.get(fname, 0)) + 1
        try:
            rc, out, _ = conn.exec(
                f"tail -n +{n} {_q(MTA_LOG_DIR + '/' + fname)} 2>/dev/null || true", timeout=15
            )
            slices[fname] = out
        except Exception:  # noqa: BLE001
            slices[fname] = ""
    return slices


def _parse_mta_logs(slices: dict[str, str]) -> dict[str, Any]:
    """Extract candidate-email submit/delivery/save times from T06 lab MTA logs.

    Timestamps are RFC3339 on the VM A clock (A == VM A for the LAN arm).
    B's candidate email is <mailbox-bob> -> <mailbox-alice>; its
    Dovecot ``saved mail to INBOX`` time is the ground truth for "B's second
    email is visible at A"; A's candidate is alice -> bob.
    """
    events: list[tuple[float, str, str, str]] = []
    for _fname, text in slices.items():
        for line in (text or "").splitlines():
            line = line.strip()
            m = _MTA_TS_RE.match(line)
            if not m:
                continue
            try:
                ts = _dt.datetime.fromisoformat(m.group(1)).timestamp()
            except ValueError:
                continue
            events.append((ts, m.group(3).strip(), m.group(4), line))

    def dir_info(sender: str, recipient: str, ph_from: str, ph_to: str) -> dict[str, Any]:
        qids: dict[str, dict[str, Any]] = {}
        for ts, prog, rest, _line in events:
            if prog.startswith("postfix/submissions/smtpd"):
                mq = re.match(r"([0-9A-Za-z]+): .*sasl_username=(\S+)", rest)
                if mq and mq.group(2) == sender:
                    qids.setdefault(mq.group(1), {})["submitted_at"] = ts
            elif prog.startswith("postfix/cleanup"):
                mq = re.match(r"([0-9A-Za-z]+): message-id=<([^>]+)>", rest)
                if mq and mq.group(1) in qids:
                    qids[mq.group(1)].setdefault("cleanup_at", ts)
                    qids[mq.group(1)]["msgid"] = mq.group(2)
            elif prog.startswith("postfix/qmgr"):
                mq = re.match(r"([0-9A-Za-z]+): from=<([^>]+)>", rest)
                if mq and mq.group(1) in qids:
                    qids[mq.group(1)].setdefault("queued_at", ts)
                    qids[mq.group(1)]["from"] = mq.group(2)
            elif prog.startswith("postfix/lmtp"):
                mq = re.match(r"([0-9A-Za-z]+): to=<([^>]+)>.*status=sent", rest)
                if mq and mq.group(1) in qids:
                    qids[mq.group(1)]["delivered_at"] = ts
                    qids[mq.group(1)]["to"] = mq.group(2)
        saved_by_msgid: dict[str, float] = {}
        saved_events: list[tuple[float, str]] = []
        for ts, prog, rest, _line in events:
            if prog == "dovecot" and rest.startswith("lmtp("):
                ms = re.match(r"lmtp\(([^)]+)\)", rest)
                mi = re.search(r"msgid=(?:<([^>]+)>|(\S+))", rest)
                if ms and ms.group(1) == recipient and "saved mail" in rest:
                    msgid = (mi.group(1) or mi.group(2) or "") if mi else ""
                    saved_events.append((ts, msgid))
                    if msgid and msgid != "unspecified":
                        saved_by_msgid.setdefault(msgid, ts)
        cands = [
            (qid, info)
            for qid, info in qids.items()
            if info.get("from") == sender and info.get("to") == recipient
        ]
        if not cands:
            cands = [(qid, info) for qid, info in qids.items() if info.get("from") == sender]
        if cands:
            cands.sort(key=lambda x: x[1].get("submitted_at") or x[1].get("queued_at") or 0.0)
            qid, info = cands[0]
            msgid = str(info.get("msgid") or "")
            saved_at = saved_by_msgid.get(msgid) if msgid and msgid != "unspecified" else None
            if saved_at is None and saved_events:
                # Dovecot logs `msgid=unspecified` when Postfix added no
                # Message-ID (observed for VM B -> VM A lab mail); match the
                # earliest save to this recipient at/after queue time.
                anchor = info.get("queued_at") or info.get("submitted_at") or 0.0
                later = [t for t, _m in sorted(saved_events) if t >= anchor - 0.5]
                saved_at = later[0] if later else sorted(saved_events)[0][0]
            return {
                "ok": True,
                "queue_id": qid,
                "msgid": info.get("msgid"),
                "from": ph_from,
                "to": ph_to,
                "submitted_at": _round_or_none(info.get("submitted_at")),
                "queued_at": _round_or_none(info.get("queued_at")),
                "delivered_at": _round_or_none(info.get("delivered_at")),
                "saved_at": _round_or_none(saved_at),
            }
        saved = sorted(saved_by_msgid.values())
        if saved:
            return {
                "ok": True,
                "method": "dovecot_only",
                "from": ph_from,
                "to": ph_to,
                "saved_at": _round_or_none(min(saved)),
            }
        return {"ok": False, "from": ph_from, "to": ph_to}

    return {
        "source": "postfix+dovecot logs (T06 lab MTA)",
        "clock": "VM A clock",
        "n_lines": sum(len((t or "").splitlines()) for t in slices.values()),
        "a_candidate": dir_info(
            "<mailbox-alice>", "<mailbox-bob>", "<mailbox-alice>", "<mailbox-bob>"
        ),
        "b_candidate": dir_info(
            "<mailbox-bob>", "<mailbox-alice>", "<mailbox-bob>", "<mailbox-alice>"
        ),
    }


def _wait_pcap_ready(round_dir: str, side: str) -> str:
    return (
        f"cd {_q(round_dir)}; for i in 1 2 3 4 5 6 7 8 9 10; do "
        f"[ -s pcap-{side}.pcap ] && break; sleep 0.1; done; "
        f"ls -l pcap-{side}.pcap 2>/dev/null || true; cat tcpdump-{side}.log 2>/dev/null | head -3"
    )


def _sanitize_archive_side(result: dict[str, Any], side: str, ip_map: dict[str, str]) -> dict[str, Any]:
    """Build the sanitised per-side archive raw event document."""
    keep = {
        "probe": result.get("probe"),
        "version": result.get("version"),
        "run_id": result.get("run_id"),
        "round": result.get("round"),
        "arm": result.get("arm"),
        "topology": result.get("topology"),
        "side": side,
        "role": result.get("role"),
        "ok": result.get("ok"),
        "failure_stage": result.get("failure_stage"),
        "error_code": result.get("error_code"),
        "error": result.get("error"),
        "identities": result.get("identities"),
        "versions": result.get("versions"),
        "session": {
            k: v
            for k, v in (result.get("session") or {}).items()
            if k not in ("sid",)
        },
        "handoff": result.get("handoff"),
        "messages": result.get("messages"),
        "file": result.get("file"),
        "peer_mail_watch": result.get("peer_mail_watch"),
        "timestamps": result.get("timestamps"),
        "counters": result.get("counters"),
        "events": result.get("events"),
        "log_events": result.get("log_events"),
        "log_truncated": result.get("log_truncated"),
        "errors_summary": result.get("errors_summary"),
        "elapsed_s": result.get("elapsed_s"),
    }
    if isinstance(keep.get("session"), dict):
        sid = str((result.get("session") or {}).get("sid") or "")
        keep["session"]["sid_sha256_12"] = _sha256_bytes(sid.encode())[:12] if sid else ""
    return _sanitize_obj(keep, ip_map)


def _write_archive_raw(
    arch_raw_root: Path,
    run_id: str,
    a_res: dict[str, Any] | None,
    b_res: dict[str, Any] | None,
    meta: dict[str, Any],
    ip_map: dict[str, str],
    prefix: str = "",
) -> list[str]:
    round_dir = arch_raw_root / "rounds" / run_id
    round_dir.mkdir(parents=True, exist_ok=True)
    files: list[str] = []
    rel_base = f"{prefix}/rounds/{run_id}" if prefix else f"rounds/{run_id}"
    if a_res is not None:
        (round_dir / "A_events.json").write_text(
            json.dumps(_sanitize_archive_side(a_res, "A", ip_map), ensure_ascii=False, indent=1),
            encoding="utf-8",
        )
        files.append(f"{rel_base}/A_events.json")
    if b_res is not None:
        (round_dir / "B_events.json").write_text(
            json.dumps(_sanitize_archive_side(b_res, "B", ip_map), ensure_ascii=False, indent=1),
            encoding="utf-8",
        )
        files.append(f"{rel_base}/B_events.json")
    (round_dir / "meta.json").write_text(
        json.dumps(_sanitize_obj(meta, ip_map), ensure_ascii=False, indent=1), encoding="utf-8"
    )
    files.append(f"{rel_base}/meta.json")
    return files


def _append_jsonl(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        fh.flush()
        try:
            os.fsync(fh.fileno())
        except OSError:
            pass


# ---------------------------------------------------------------------------
# run subcommand
# ---------------------------------------------------------------------------
def _cmd_run(args) -> int:
    topo_key = args.topology
    if topo_key not in TOPOLOGIES:
        raise SystemExit(f"unknown topology {topo_key!r}; choose from {sorted(TOPOLOGIES)}")
    topo = _resolve_topology(topo_key)
    t02_mode = bool(topo.get("t02"))
    exp_id = str(topo.get("exp_id") or ("T02_M1b" if t02_mode else "T01_M1a"))
    arms = [a.strip() for a in (args.arms or topo.get("default_arms", "S0_serial,M1a_early")).split(",") if a.strip()]
    for arm in arms:
        if arm not in ALLOWED_ARMS:
            raise SystemExit(f"unsupported arm {arm!r} (choose from {ALLOWED_ARMS})")
    # per-arm round counts: --rounds-by-arm > topology arm_rounds (T02) > --rounds/equal
    if args.rounds_by_arm:
        arm_counts = _parse_arm_counts(args.rounds_by_arm)
        for arm in arms:
            arm_counts.setdefault(arm, 0)
        arm_counts = {a: int(n) for a, n in arm_counts.items() if int(n) > 0}
        arms = [a for a in arms if a in arm_counts] or list(arm_counts)
        if not arm_counts:
            raise SystemExit("--rounds-by-arm produced no rounds")
    elif topo.get("arm_rounds") and args.rounds is None:
        arm_counts = {a: int(n) for a, n in topo["arm_rounds"].items() if a in arms}
        missing = [a for a in arms if a not in arm_counts]
        if missing:
            raise SystemExit(
                f"topology {topo_key} has no default rounds for arm(s) {missing}; pass --rounds/--rounds-by-arm"
            )
    else:
        if args.rounds is None:
            args.rounds = int(topo.get("default_rounds", 2))
        arm_counts = {a: int(args.rounds) for a in arms}
    if args.pace is None:
        args.pace = topo["pace"]
    if args.stagger is None:
        args.stagger = topo["stagger"]
    if args.clock_sync is None:
        args.clock_sync = topo["clock_sync"]
    selftest = bool(topo.get("selftest"))
    tag = args.tag or ("selftest" if selftest else topo.get("default_tag", "T01_m1a"))
    # Dry-run tags (e.g. t01_lan_dryrun) and selftests never touch the
    # official data/raw paths and may overwrite their own outputs.
    dryrun_mode = bool(selftest or args.dryrun or "dryrun" in tag.lower())
    if selftest:
        rel_tag = f"selftest/{topo_key}"
    elif dryrun_mode:
        rel_tag = f"dryrun/{tag}"
    else:
        rel_tag = tag
    a_key, b_key = topo["a"], topo["b"]
    needed = sorted({k for k in (a_key, b_key) if k != "local"})
    repo = Path(args.repo).expanduser()
    vm_pws = _load_vm_sudo_passwords(Path(args.vm_creds))

    def host_rt(key: str) -> dict[str, Any]:
        """Runtime host info; the controller itself is the 'local' host."""
        if key == "local":
            return {
                "label": "controller",
                "ssh": None,
                "base": str(repo),
                "python": sys.executable,
                "tmp": str(Path(tempfile.gettempdir()) / "b1_local"),
                "sudo": False,
            }
        return HOSTS[key]

    # ---- output paths (T01 vs T02 trees are strictly separate) -----------
    base_dir = T02_DIR if t02_mode else T01_DIR
    secret_base = T02_SECRET_DIR if t02_mode else (SECRET_RAW_ROOT / "T01")
    if selftest:
        base_out = base_dir / "derived" / "selftest" / topo_key
        data_path = Path(args.out_data) if args.out_data else base_out / "rounds.jsonl"
        derived_dir = Path(args.derived_dir) if args.derived_dir else base_out
        arch_raw_root = Path(args.arch_raw_root) if args.arch_raw_root else base_dir / "raw" / "selftest" / topo_key
        raw_root = Path(args.raw_root) if args.raw_root else secret_base / rel_tag
    elif dryrun_mode:
        base_out = base_dir / "derived" / "dryrun" / tag
        data_path = Path(args.out_data) if args.out_data else base_out / "rounds.jsonl"
        derived_dir = Path(args.derived_dir) if args.derived_dir else base_out
        arch_raw_root = Path(args.arch_raw_root) if args.arch_raw_root else base_dir / "raw" / "dryrun" / tag
        raw_root = Path(args.raw_root) if args.raw_root else secret_base / rel_tag
    else:
        data_path = Path(args.out_data) if args.out_data else base_dir / "data" / topo.get("default_data_name", "T01_m1a_rounds.jsonl")
        derived_dir = Path(args.derived_dir) if args.derived_dir else base_dir / "derived"
        default_arch = (
            base_dir / "raw" / topo["arch_raw_subdir"] if topo.get("arch_raw_subdir") else base_dir / "raw"
        )
        arch_raw_root = Path(args.arch_raw_root) if args.arch_raw_root else default_arch
        raw_root = Path(args.raw_root) if args.raw_root else secret_base / tag

    existing = _read_jsonl_records(data_path)
    if existing and not args.resume:
        if args.overwrite and dryrun_mode:
            data_path.unlink()
            existing = []
        else:
            print(
                f"[run] data JSONL already exists ({len(existing)} records): {data_path}\n"
                f"      use --resume to append/continue, or move the file. (No records are ever deleted.)",
                file=sys.stderr,
            )
            return 2
    if args.overwrite and dryrun_mode and data_path.exists():
        data_path.unlink()
        existing = []

    seq = _plan_sequence_counts(arm_counts, args.seed)
    e_min, e_est, e_max = _estimate_emails(topo, seq)
    if topo["channel"] == "real_mail":
        # Hard budget guard: default = worst case (2/round) so a fallback never
        # truncates the planned sequence; an explicit --max-emails can be lower.
        worst = max(e_max, 1)
        if not args.max_emails:
            args.max_emails = worst
        elif args.max_emails > worst:
            args.max_emails = worst
    start_round = (max(int(r.get("round", -1)) for r in existing) + 1) if existing else 0
    plan = _print_plan(
        args, topo_key, topo, arms, seq, arm_counts, data_path, raw_root, arch_raw_root, derived_dir, existing
    )
    plan["emails_min"] = e_min
    plan["emails_estimated"] = e_est
    plan["emails_max"] = e_max

    _exp_label = exp_id
    print("=" * 78)
    print(f"{_exp_label} campaign plan: topology={topo_key} ({topo['topology_name']}) channel={topo['channel']}")
    print(f"  A={a_key}({HOSTS[a_key]['label']})  B={b_key}({HOSTS[b_key]['label']})  ports A={topo['ports']['A']} B={topo['ports']['B']}")
    print(f"  arms={arms} rounds_by_arm={arm_counts} total={len(seq)} seed={args.seed} start_round={start_round}")
    _em_txt = (
        f"{e_min}-{e_max} (est {e_est})" if e_min != e_max else f"{e_est}"
    )
    print(f"  emails: {_em_txt} ({plan['email_kind']}); max_emails={args.max_emails}; pace={args.pace}s stagger={args.stagger}s")
    print(f"  pcap={plan['pcap']} clock_sync={args.clock_sync}")
    print(f"  data={data_path}")
    print(f"  raw(sanitized)={arch_raw_root}   raw(secret)={raw_root}")
    print(f"  estimated duration ~{plan['estimated_duration_min']} min")
    print("=" * 78, flush=True)
    if args.dry_run:
        print(json.dumps(plan, ensure_ascii=False, indent=2))
        return 0

    # ---- preconditions ---------------------------------------------------
    real_accounts = None
    mta_info = None
    if topo["channel"] == "real_mail":
        if not args.allow_real_mail:
            print(
                "[run] real-mail topology requires --allow-real-mail (lead GO) and preflight `probe`.",
                file=sys.stderr,
            )
            return 2
        real_accounts = _load_real_accounts(Path(args.accounts))
        probe_path = T01_DIR / "data" / "account_probe_163_to_126.json"
        if not probe_path.is_file():
            print(f"[run] WARNING: probe result missing: {probe_path}", file=sys.stderr)

    conns = _connect_all(args, needed + (["local"] if a_key == "local" or b_key == "local" else []))
    rdv_local: _LocalRdv | None = None
    rdv_remote: dict[str, Any] | None = None
    deployment: dict[str, Any] = {"code": {}, "hosts": {}}
    started_at = time.time()
    campaign_meta: dict[str, Any] = {
        "exp_id": exp_id,
        "t02": t02_mode,
        "topology": topo_key,
        "topology_name": topo["topology_name"],
        "arms": arms,
        "rounds_per_arm": arm_counts,
        "rounds_by_arm": arm_counts,
        "emails_min": e_min,
        "emails_estimated": e_est,
        "emails_max": e_max,
        "seed": args.seed,
        "started_at": _now_iso(),
        "plan": plan,
        "deployment": {},
        "clock": {},
        "stopped_early": False,
        "stop_reason": None,
        "emails_sent_total": 0,
        "rounds_completed": 0,
    }
    stop_reason: str | None = None
    consecutive_failures = 0
    emails_total = 0
    try:
        # ---- deploy / verify --------------------------------------------
        if not args.no_deploy:
            print("[deploy] deploying b1 code...", flush=True)
            deployment = _deploy_hosts(conns, repo, needed, verbose=True)
        else:
            deployment = {"code": {}, "hosts": {}}
            for key in needed:
                info = HOSTS[key]
                deployment["hosts"][key] = _remote_versions(conns[key], info["base"], info["python"])
            deployment["code"] = _code_archive(repo)[1]
        campaign_meta["deployment"] = deployment
        raw_root.mkdir(parents=True, exist_ok=True)
        (raw_root / "deployment.json").write_text(
            json.dumps(deployment, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        (arch_raw_root).mkdir(parents=True, exist_ok=True)
        (arch_raw_root / "deployment.json").write_text(
            json.dumps(deployment, ensure_ascii=False, indent=2), encoding="utf-8"
        )

        # ---- MTA / rendezvous setup -------------------------------------
        if topo["channel"] == "mta":
            print("[mta] reading lab accounts/CA from VM A and VM B (runtime only)...", flush=True)
            mta_info = _prepare_mta(conns)
        rdv_token = secrets.token_hex(16)
        rdv_cfg = topo.get("rdv")
        if topo["channel"] == "http" and rdv_cfg:
            if rdv_cfg["where"] == "controller":
                rdv_local = _LocalRdv(int(rdv_cfg["port"]), rdv_token)
                rdv_local.start()
                print(f"[rdv] controller rendezvous listening on :{rdv_cfg['port']}", flush=True)
            elif rdv_cfg["where"] == "cloud":
                cloud = conns["cloud"]
                cloud.put_bytes(RDV_SERVER_SRC.encode("utf-8"), "/tmp/b1/rdv_server.py", 0o600)
                cmd = (
                    "mkdir -p /tmp/b1; cd /tmp/b1; rm -f rdv.log; "
                    f"nohup env RDV_TOKEN={_q(rdv_token)} python3 /tmp/b1/rdv_server.py --port {int(rdv_cfg['port'])} "
                    "> /tmp/b1/rdv.log 2>&1 < /dev/null & echo $!"
                )
                rc, out, err = cloud.exec(cmd, timeout=20)
                pid = out.strip().splitlines()[-1] if out.strip() else ""
                rdv_remote = {"pid": pid, "port": int(rdv_cfg["port"])}
                health_url = f"http://127.0.0.1:{int(rdv_cfg['port'])}/health"
                health_py = (
                    "import sys, urllib.request; "
                    "sys.exit(0 if urllib.request.urlopen(sys.argv[1], timeout=2).status == 200 else 1)"
                )
                deadline = time.time() + 8.0
                healthy = False
                while time.time() < deadline:
                    try:
                        rc_h, _, _ = cloud.exec(
                            f"python3 -c {_q(health_py)} {_q(health_url)}",
                            timeout=8,
                        )
                        if rc_h == 0:
                            healthy = True
                            break
                    except Exception:  # noqa: BLE001
                        pass
                    time.sleep(0.25)
                if not healthy:
                    rc2, out2, err2 = cloud.exec("cat /tmp/b1/rdv.log 2>/dev/null | head -5", timeout=10)
                    raise RuntimeError(f"cloud rendezvous failed to start: {out2} {err2}")
                print(f"[rdv] cloud rendezvous listening on :{rdv_cfg['port']} (pid={pid})", flush=True)

        # ---- campaign clock sync (once) ---------------------------------
        if args.clock_sync in ("once", "per_round"):
            print("[clock] measuring A↔B offset (UDP NTP-style)...", flush=True)
            cs = _clock_sync_once(conns, a_key, b_key)
            cs["timesync_a"] = _timesync_ref(conns[a_key], a_key)
            cs["timesync_b"] = _timesync_ref(conns[b_key], b_key)
            campaign_meta["clock"]["start"] = cs
            print(
                f"[clock] A-B offset = {cs['a_minus_b_ms']:+.2f} ms (RTT min {cs['rtt_min_ms']:.2f} ms, n={cs['n_samples']}); "
                f"timesync A={cs['timesync_a'].get('offset_ms')} B={cs['timesync_b'].get('offset_ms')}",
                flush=True,
            )

        # ---- round loop --------------------------------------------------
        shared_dir = f"/tmp/b1/shared_{tag}" if topo["channel"] == "file" else ""
        if topo["channel"] == "file":
            for key in needed:
                conns[key].exec(f"rm -rf {_q(shared_dir)}; mkdir -p {_q(shared_dir)}", timeout=20)

        seq_pending = seq[start_round:] if existing else seq
        for i, arm in enumerate(seq_pending):
            round_idx = start_round + i
            is_m1b = arm == "M1b_one_delivery"
            early = arm in ("M1a_early", "M1b_one_delivery")
            if args.max_emails and topo["channel"] == "real_mail" and emails_total >= args.max_emails:
                stop_reason = f"max_emails={args.max_emails}"
                print(f"[stop] {stop_reason} before round {round_idx}; stopping early", flush=True)
                break
            topo_short = {
                "lan": "lan",
                "t02_lan": "lan",
                "real_mail_lan": "real",
                "t02_real_lan": "real",
                "cloud_to_home": "c2h",
                "t02_cloud": "c2h",
                "home_to_cloud": "h2c",
                "t02_home": "h2c",
                "t02_local_smoke": "loc",
                "selftest_local": "loc",
            }.get(topo_key, topo_key.replace("selftest_", "")[:4])
            arm_short = {"M1a_early": "m1a", "S0_serial": "s0", "M1b_one_delivery": "m1b"}[arm]
            run_id = f"r{round_idx:03d}-{topo_short}-{arm_short}-{int(time.time() * 1000)}"
            round_started = time.time()
            print(f"\n[round {round_idx}] {run_id} arm={arm} topology={topo['topology_name']}", flush=True)

            # per-round clock sync
            if args.clock_sync == "per_round":
                try:
                    clock = _clock_sync_once(conns, a_key, b_key)
                    clock["timesync_a"] = _timed_or_cached(campaign_meta, "a")
                    clock["timesync_b"] = _timed_or_cached(campaign_meta, "b")
                except Exception as exc:  # noqa: BLE001
                    print(f"[clock] per-round sync failed ({exc}); reusing campaign start offset", flush=True)
                    clock = dict(campaign_meta["clock"].get("start") or {"a_minus_b_ms": 0.0, "a_minus_s": 0.0})
                    clock.setdefault("a_minus_b_ms", 0.0)
                    clock["a_minus_b_s"] = clock.get("a_minus_b_s", clock["a_minus_b_ms"] / 1000.0)
            else:
                clock = dict(campaign_meta["clock"].get("start") or {"a_minus_b_ms": 0.0, "a_minus_s": 0.0})
                clock.setdefault("a_minus_b_ms", 0.0)
                clock["a_minus_b_s"] = clock.get("a_minus_b_s", clock["a_minus_b_ms"] / 1000.0)

            psk = secrets.token_bytes(32)
            psk_b64 = base64.b64encode(psk).decode("ascii")
            a_host_info = host_rt(a_key)
            b_host_info = host_rt(b_key)
            round_dir_a = f"{a_host_info['tmp']}/rounds/{run_id}"
            round_dir_b = f"{b_host_info['tmp']}/rounds/{run_id}"
            same_host = a_key == b_key

            # build configs
            def build_side_cfg(side: str, other: str, round_dir: str, peer_rdv_url: str = "") -> dict[str, Any]:
                # T02 M1b slow-path knobs (stage 0): B's pre-probe base grace
                # and adaptive cap; A gets the same grace/max values for its
                # early-listen extension.  Topology entries may override
                # m1b_grace, m1b_grace_max and message_timeout.
                base_grace = float(topo.get("m1b_grace", 1.5))
                grace_max = float(topo.get("m1b_grace_max", 2.5))
                m1b_probe_interval = float(topo.get("m1b_probe_interval", 0.2))
                message_timeout = float(topo.get("message_timeout", 12.0))
                message_retry_interval = float(topo.get("message_retry_interval", 1.0))
                # Stage-0 slow-path hardening: QUIC Initial/handshake packets
                # can be lost for several seconds on a home WAN (T02 cloud
                # round 3), so allow the client/server handshake 25 s before
                # declaring E_QUIC_TIMEOUT.  All arms in a new campaign share
                # this value (old T02/T01 data used 15 s).
                handoff_timeout = float(topo.get("handoff_timeout", 25.0))
                session_wall_timeout = float(topo["signal_timeout"]) + float(topo["punch_window"]) + 20.0
                if is_m1b:
                    # Old M1b margin was +1.0.  Keep it and add the adaptive
                    # grace cap plus the longer message window (12 s vs the
                    # previous 8 s) so a slow-path fallback/lost-echo round
                    # cannot trip the session watchdog before the handoff
                    # message timeout fires.
                    session_wall_timeout += 1.0 + max(0.0, grace_max) + max(0.0, message_timeout - 8.0)
                base_cfg: dict[str, Any] = {
                    "run_id": run_id,
                    "round": round_idx,
                    "arm": arm,
                    "topology": topo["topology_name"],
                    "side": side,
                    "role": "initiator" if side == "A" else "responder",
                    "name": side,
                    "peer": other,
                    "port": int(topo["ports"][side]),
                    "host": "0.0.0.0",
                    "advertise_host": topo["advertise"][side],
                    "log_dir": f"{round_dir}/logs-{side}",
                    "psk_b64": psk_b64,
                    # session knobs
                    "early_probe": bool(early),
                    # M1b: B optimistic pre-probe + grace; A early wait extended by grace
                    "m1b_optimistic": bool(is_m1b and side == "B"),
                    "m1b_grace": base_grace if is_m1b else 0.0,
                    "m1b_grace_max": grace_max,
                    "m1b_grace_adaptive": True,
                    "m1b_probe_interval": m1b_probe_interval if is_m1b else 0.2,
                    "early_quic_delay": 0.0,
                    "lazy_refresh": False,
                    "lease_ttl": 45.0,
                    "p1_freshness": 5.0,
                    "p1_rate_limit": 0.5,
                    "p1_v2": True,
                    "responder_listen": 0.0,
                    "punch_window": float(topo["punch_window"]),
                    "punch_interval": 0.2,
                    "signal_timeout": float(topo["signal_timeout"]),
                    "replay_window": 120.0,
                    "stun_servers": list(topo["stun"]),
                    "stun_timeout": 2.0,
                    "apdm_early_exit": True,
                    "imap_poll_interval": float(topo["imap_poll_interval"]),
                    "imap_uid_cache": True,
                    "imap_baseline": True,
                    "keepalive": 0.0,
                    # A-side independent IMAP watcher (proof that P1 precedes B's mail)
                    "watch_peer_mail": bool(topo["channel"] in ("real_mail", "mta")),
                    "watch_poll_interval": 0.5,
                    "watch_after_handoff": float(
                        topo.get("watch_after_handoff", 4.0 if topo["channel"] == "mta" else 8.0)
                    ),
                    "watch_max_total": float(topo.get("watch_max_total", 45.0)),
                    "watch_ready_timeout": 6.0,
                    # quic handoff
                    "quic_handoff": True,
                    "quic_identity": True,
                    "quic_idle_timeout": 30.0,
                    "quic_ping_interval": 0.0,
                    "quic_ca_file": "",
                    "quic_pin_sha256": "",
                    "handoff_timeout": handoff_timeout,
                    "message_timeout": message_timeout,
                    "message_retry_interval": message_retry_interval,
                    "linger": 1.5,
                    "client_linger": 0.15,
                    "file_bytes": int(args.file_bytes or 0),
                    "file_timeout": 20.0,
                    "session_wall_timeout": session_wall_timeout,
                    "delete_config": True,
                    "code_commit": (deployment.get("code") or {}).get("code_commit_label", ""),
                    "code_digest": (deployment.get("code") or {}).get("code_digest", ""),
                    "mailbox_placeholder": topo["placeholders"][side],
                    "peer_mailbox_placeholder": topo["placeholders"][other],
                }
                if is_m1b:
                    # M1b hit rounds never produce B's candidate mail; don't wait
                    # the full M1a watcher window.  Fallback rounds still match
                    # shortly after handoff (watch_after_handoff_m1b >= 5 s).
                    base_cfg["watch_after_handoff"] = float(topo.get("watch_after_handoff_m1b", 5.0))
                ch = topo["channel"]
                if ch == "file":
                    base_cfg["signal"] = "file"
                    base_cfg["shared_dir"] = shared_dir
                elif ch == "http":
                    base_cfg["signal"] = "http"
                    if rdv_cfg and rdv_cfg["where"] == "cloud":
                        # The cloud side talks to 127.0.0.1; the VM side to the public IP.
                        on_cloud = (side == "A" and a_key == "cloud") or (side == "B" and b_key == "cloud")
                        base_cfg["rdv_url"] = (
                            f"http://127.0.0.1:{int(rdv_cfg['port'])}"
                            if on_cloud
                            else f"http://<cloud-ip>:{int(rdv_cfg['port'])}"
                        )
                    else:
                        base_cfg["rdv_url"] = f"http://<lan-ip>:{CTRL_RDV_PORT}"
                    base_cfg["rdv_token"] = rdv_token
                else:
                    base_cfg["signal"] = "smtp"
                    fields = _mail_fields(topo["topology_name"], topo, side, other, real_accounts, mta_info)
                    base_cfg.update(fields)
                    if topo["channel"] == "mta":
                        ca_path = fields.get("imap_ca_file", "")
                        if ca_path:
                            base_cfg["env"] = {
                                "P2P_IMAP_CA_FILE": ca_path,
                                "P2P_SMTP_CA_FILE": ca_path,
                            }
                if is_m1b:
                    env = dict(base_cfg.get("env") or {})
                    env.update(
                        {
                            "P2P_EARLY_PROBE": "1",
                            "P2P_EARLY_QUIC_DELAY": "0",
                            "P2P_M1B_OPTIMISTIC": "1" if side == "B" else "0",
                            # Keep the env override in lockstep with cfg's base
                            # grace: Config lets P2P_M1B_GRACE win over the JSON
                            # value, so a stale 0.8 here would silently defeat
                            # topology overrides and the adaptive grace.
                            "P2P_M1B_GRACE": str(base_grace),
                        }
                    )
                    base_cfg["env"] = env
                return base_cfg

            cfg_a = build_side_cfg("A", "B", round_dir_a)
            cfg_b = build_side_cfg("B", "A", round_dir_b)
            conn_a = conns[a_key]
            conn_b = conns[b_key]

            # prepare round dirs + configs
            def prep(conn: HostConn, round_dir: str, cfg: dict[str, Any], side: str) -> None:
                conn.exec(
                    f"rm -rf {_q(round_dir)}; mkdir -p {_q(round_dir + '/logs-' + side)}",
                    timeout=20,
                )
                conn.put_bytes(
                    json.dumps(cfg).encode("utf-8"), f"{round_dir}/cfg-{side}.json", 0o600
                )

            a_rc = b_rc = None
            a_res: dict[str, Any] | None = None
            b_res: dict[str, Any] | None = None
            a_stdout = b_stdout = ""
            a_stderr = b_stderr = ""
            a_error = b_error = None
            pcap_records: dict[str, Any] = {}
            tcpdump_info: dict[str, Any] = {}
            pcap_bytes: dict[str, bytes | None] = {}
            log_bytes: dict[str, bytes | None] = {}
            pcap_pids: dict[str, str] = {}

            use_pcap = bool(topo.get("pcap", True) and not args.no_pcap)
            if use_pcap and (a_key == "local" or b_key == "local"):
                if os.geteuid() != 0:
                    print("[pcap] local capture not permitted without root; disabling pcap for this run", flush=True)
                    use_pcap = False

            mta_before: dict[str, int] = {}
            try:
                if same_host:
                    # Both configs live in the same round dir (controller-local test).
                    conn_a.exec(
                        f"rm -rf {_q(round_dir_a)}; mkdir -p {_q(round_dir_a + '/logs-A')} {_q(round_dir_a + '/logs-B')}",
                        timeout=20,
                    )
                    conn_a.put_bytes(json.dumps(cfg_a).encode("utf-8"), f"{round_dir_a}/cfg-A.json", 0o600)
                    conn_a.put_bytes(json.dumps(cfg_b).encode("utf-8"), f"{round_dir_a}/cfg-B.json", 0o600)
                else:
                    prep(conn_a, round_dir_a, cfg_a, "A")
                    prep(conn_b, round_dir_b, cfg_b, "B")

                # MTA log slice baseline (LAN arm): T06 lab MTA ground truth
                if topo["channel"] == "mta":
                    mta_before = _mta_line_counts(conn_a)

                # start tcpdump on both hosts
                for side, conn, rdir, hkey in (
                    ("A", conn_a, round_dir_a, a_key),
                    ("B", conn_b, round_dir_b, b_key),
                ):
                    if not use_pcap:
                        continue
                    try:
                        rc, out, err = _sudo_exec(
                            conn, hkey, _pcap_start_inner(rdir, side), timeout=25, vm_pws=vm_pws
                        )
                        pid = out.strip().splitlines()[-1] if out.strip() else ""
                        pcap_pids[side] = pid
                        chk_rc, chk_out, chk_err = conn.exec(_wait_pcap_ready(rdir, side), timeout=20)
                        tcpdump_info[side] = {
                            "pid": pid,
                            "ready_out": chk_out.strip()[-400:],
                            "error": (chk_err or "").strip()[-200:],
                        }
                        if "No such file" in chk_out or "permission" in chk_out.lower() or not chk_out.strip():
                            tcpdump_info[side]["warning"] = "pcap file not ready"
                    except Exception as exc:  # noqa: BLE001
                        tcpdump_info[side] = {"error": f"{type(exc).__name__}: {exc}"}
                if use_pcap:
                    time.sleep(float(args.pcap_start_wait))

                # run both probes (B first, then A after stagger)
                results_holder: dict[str, tuple[int, str, str] | Exception] = {}

                def run_side(side: str, conn: HostConn, info: dict[str, Any], cfg_path: str) -> None:
                    try:
                        results_holder[side] = conn.exec(
                            _probe_cmd(info, info["base"], cfg_path, info["python"]),
                            timeout=float(args.probe_timeout),
                        )
                    except Exception as exc:  # noqa: BLE001
                        results_holder[side] = exc

                tb = threading.Thread(
                    target=run_side,
                    args=("B", conn_b, b_host_info, f"{round_dir_b}/cfg-B.json"),
                    daemon=True,
                )
                ta = threading.Thread(
                    target=run_side,
                    args=("A", conn_a, a_host_info, f"{round_dir_a}/cfg-A.json"),
                    daemon=True,
                )
                tb.start()
                time.sleep(float(args.stagger))
                ta.start()
                ta.join(float(args.probe_timeout) + 20.0)
                tb.join(float(args.probe_timeout) + 20.0)

                for side, label in (("A", a_key), ("B", b_key)):
                    r = results_holder.get(side)
                    if r is None:
                        if side == "A":
                            a_error = "probe thread did not finish"
                        else:
                            b_error = "probe thread did not finish"
                        continue
                    if isinstance(r, Exception):
                        msg = f"{type(r).__name__}: {r}"
                        if side == "A":
                            a_error = msg
                        else:
                            b_error = msg
                        continue
                    rc, out, err = r
                    if side == "A":
                        a_rc, a_stdout, a_stderr = rc, out, err
                    else:
                        b_rc, b_stdout, b_stderr = rc, out, err
            finally:
                # stop tcpdump + collect pcaps/logs, then clean remote round dirs
                for side, conn, rdir, hkey in (
                    ("A", conn_a, round_dir_a, a_key),
                    ("B", conn_b, round_dir_b, b_key),
                ):
                    if use_pcap and side in pcap_pids:
                        try:
                            _sudo_exec(
                                conn, hkey, _pcap_stop_inner(rdir, side, pcap_pids[side]),
                                timeout=30, vm_pws=vm_pws,
                            )
                        except Exception as exc:  # noqa: BLE001
                            tcpdump_info.setdefault(side, {})["stop_error"] = f"{type(exc).__name__}: {exc}"
                    try:
                        pcap_bytes[side] = conn.get_bytes(f"{rdir}/pcap-{side}.pcap") if use_pcap else None
                    except Exception:  # noqa: BLE001
                        pcap_bytes[side] = None
                    try:
                        log_bytes[side] = conn.get_bytes(f"{rdir}/logs-{side}/{side}.jsonl")
                    except Exception:  # noqa: BLE001
                        log_bytes[side] = None
                    try:
                        td_log = conn.get_bytes(f"{rdir}/tcpdump-{side}.log")
                        if td_log:
                            tcpdump_info.setdefault(side, {})["log"] = td_log.decode("utf-8", "replace")[-400:]
                    except Exception:  # noqa: BLE001
                        pass
                    try:
                        conn.exec(
                            f"pkill -f {_q(rdir)} 2>/dev/null || true; rm -rf {_q(rdir)}",
                            timeout=20,
                        )
                    except Exception:  # noqa: BLE001
                        pass

            # ---- LAN MTA ground truth: slice the T06 lab logs for this round --
            mta_slices: dict[str, str] = {}
            mta_parsed: dict[str, Any] = {}
            if topo["channel"] == "mta":
                try:
                    mta_slices = _mta_slice(conn_a, mta_before)
                    mta_parsed = _parse_mta_logs(mta_slices)
                except Exception as exc:  # noqa: BLE001
                    mta_parsed = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

            # parse results
            for side, stdout, stderr, rc, err in (
                ("A", a_stdout, a_stderr, a_rc, a_error),
                ("B", b_stdout, b_stderr, b_rc, b_error),
            ):
                if err:
                    parsed = _synthetic_result(side, err, "harness", "E_SSH_OR_THREAD")
                else:
                    parsed, note = _extract_probe_result(stdout)
                    if parsed is None:
                        parsed = _synthetic_result(
                            side,
                            note + (f" | rc={rc} stderr_tail={stderr.strip()[-300:]}" if stderr.strip() else ""),
                            "harness",
                            "E_NO_RESULT",
                        )
                    else:
                        parsed = _check_result(parsed)
                if side == "A":
                    a_res = parsed
                else:
                    b_res = parsed

            # ---- save raw files (secret) ---------------------------------
            round_raw_dir = raw_root / run_id
            round_raw_dir.mkdir(parents=True, exist_ok=True)
            raw_blobs: list[str] = []
            for side, res, so, se, rc in (
                ("A", a_res, a_stdout, a_stderr, a_rc),
                ("B", b_res, b_stdout, b_stderr, b_rc),
            ):
                (round_raw_dir / f"{side}_result.raw.json").write_text(
                    json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8"
                )
                (round_raw_dir / f"{side}_stdout.log").write_text(so or "", encoding="utf-8")
                (round_raw_dir / f"{side}_stderr.log").write_text(se or "", encoding="utf-8")
                if log_bytes.get(side):
                    (round_raw_dir / f"{side}_session.log.jsonl").write_bytes(log_bytes[side] or b"")
                if pcap_bytes.get(side):
                    (round_raw_dir / f"pcap-{side}.pcap").write_bytes(pcap_bytes[side] or b"")
                raw_blobs.append(so or "")
                raw_blobs.append(se or "")
                raw_blobs.append(json.dumps(res, ensure_ascii=False))
                if log_bytes.get(side):
                    raw_blobs.append((log_bytes[side] or b"").decode("utf-8", "replace"))
            mta_raw_names: list[str] = []
            for fname, content in mta_slices.items():
                raw_name = f"mta_{fname}"
                (round_raw_dir / raw_name).write_text(content or "", encoding="utf-8")
                mta_raw_names.append(raw_name)
                raw_blobs.append(content or "")
            ip_map = _ip_map_for(topo["topology_name"], raw_blobs)

            pcap_info: dict[str, Any] = {}
            for side in ("A", "B"):
                pb = pcap_bytes.get(side)
                pcap_info[side] = {
                    "captured": bool(pb),
                    "bytes": len(pb) if pb else 0,
                    "file": f"pcap-{side}.pcap" if pb else None,
                }
            round_meta = {
                "run_id": run_id,
                "round": round_idx,
                "arm": arm,
                "topology": topo["topology_name"],
                "started_at": _now_iso(),
                "started_epoch": round_started,
                "a_key": a_key,
                "b_key": b_key,
                "a_rc": a_rc,
                "b_rc": b_rc,
                "clock": clock,
                "clock_sync": {k: v for k, v in clock.items() if k not in ("timesync_a", "timesync_b")},
                "pcap": pcap_info,
                "tcpdump": tcpdump_info,
                "a_stderr_tail": (a_stderr or "")[-500:],
                "b_stderr_tail": (b_stderr or "")[-500:],
                "a_error": a_error,
                "b_error": b_error,
                "mta_log": mta_parsed,
                "raw_files": [
                    f"{run_id}/A_result.raw.json",
                    f"{run_id}/B_result.raw.json",
                    f"{run_id}/A_session.log.jsonl",
                    f"{run_id}/B_session.log.jsonl",
                    f"{run_id}/pcap-A.pcap",
                    f"{run_id}/pcap-B.pcap",
                ]
                + [f"{run_id}/{n}" for n in mta_raw_names],
            }
            (round_raw_dir / "meta.json").write_text(
                json.dumps(_sanitize_obj(round_meta, ip_map), ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            # archive raw (sanitized)
            archive_raw_files = _write_archive_raw(
                arch_raw_root,
                run_id,
                a_res,
                b_res,
                round_meta,
                ip_map,
                prefix=f"selftest/{topo_key}" if selftest else "",
            )
            secret_rel = [
                f"{rel_tag}/{run_id}/{n}"
                for n in (
                    "A_result.raw.json",
                    "B_result.raw.json",
                    "A_session.log.jsonl",
                    "B_session.log.jsonl",
                    "pcap-A.pcap",
                    "pcap-B.pcap",
                )
                + tuple(mta_raw_names)
            ]
            record = _build_record(
                round_idx=round_idx,
                run_id=run_id,
                arm=arm,
                topology=tag,
                topo_name=topo["topology_name"],
                exp_id=exp_id,
                a_key=a_key,
                b_key=b_key,
                a_res=a_res,
                b_res=b_res,
                a_raw=None,
                b_raw=None,
                clock=clock,
                deployment=deployment,
                round_meta=round_meta,
                raw_files=archive_raw_files,
                secret_raw_files=secret_rel,
                ip_map=ip_map,
            )
            _append_jsonl(data_path, record)
            emails_total += int(record["counters"].get("emails_sent") or 0)
            campaign_meta["emails_sent_total"] = emails_total
            campaign_meta["rounds_completed"] = int(campaign_meta["rounds_completed"]) + 1

            # concise progress line
            d = record["derived"]
            m1b_d = d.get("m1b") or {}
            m1b_txt = (
                f"m1b_hit={m1b_d.get('hit')} m1b_fb={m1b_d.get('fallback')} "
                f"via={m1b_d.get('hit_via') or '-'} grace_eff={m1b_d.get('grace_effective_s')} "
                f"cls={m1b_d.get('classification')} "
                if arm == "M1b_one_delivery"
                else ""
            )
            print(
                f"[round {round_idx}] ok={record['ok']} "
                f"e2e={d.get('e2e_quic_s')} no_quic={d.get('conn_no_quic_s')} "
                f"hop1={d.get('hop1_s')} hop2={d.get('hop2_s')} early={d.get('early_used')} "
                f"{m1b_txt}"
                f"fallback={record['fallback']} emails={record['counters']['emails_sent']} "
                f"p1={record['counters']['p1_sent']}/{record['counters']['p1_received']}/{record['counters']['p1_echoed']} "
                f"vis={d.get('watch', {}).get('peer_candidate_visible_at')} "
                f"p1<mail={d.get('watch', {}).get('p1_before_b_mail')} "
                f"stage={record['failure_stage']} code={record['error_code']}",
                flush=True,
            )
            if not record["ok"]:
                consecutive_failures += 1
                if args.stop_failures and consecutive_failures >= args.stop_failures:
                    stop_reason = f"consecutive_failures={consecutive_failures}"
                    print(f"[stop] {stop_reason}; stopping early", flush=True)
                    break
            else:
                consecutive_failures = 0
            if args.max_emails and emails_total >= args.max_emails:
                stop_reason = f"max_emails={args.max_emails}"
                print(f"[stop] {stop_reason}; stopping early", flush=True)
                break
            # pacing
            elapsed = time.time() - round_started
            sleep_for = float(args.pace) - elapsed
            if sleep_for > 0:
                time.sleep(sleep_for)

        # ---- end-of-campaign clock sync for drift ------------------------
        _all_rounds_done = int(campaign_meta.get("rounds_completed") or 0) >= len(seq)
        if args.clock_sync in ("once", "per_round") and (not stop_reason or _all_rounds_done):
            try:
                cs_end = _clock_sync_once(conns, a_key, b_key)
                campaign_meta["clock"]["end"] = cs_end
                print(
                    f"[clock] end A-B offset = {cs_end['a_minus_b_ms']:+.2f} ms "
                    f"(drift {cs_end['a_minus_b_ms'] - float((campaign_meta['clock'].get('start') or {}).get('a_minus_b_ms', 0.0)):+.2f} ms)",
                    flush=True,
                )
            except Exception as exc:  # noqa: BLE001
                campaign_meta["clock"]["end_error"] = str(exc)

    except BaseException as exc:  # noqa: BLE001
        stop_reason = f"error:{type(exc).__name__}: {exc}"
        campaign_meta["stopped_early"] = True
        campaign_meta["stop_reason"] = stop_reason
        print(f"[run] ABORTED: {stop_reason}", file=sys.stderr, flush=True)
        raise
    finally:
        campaign_meta["stopped_early"] = campaign_meta["stopped_early"] or bool(stop_reason)
        campaign_meta["stop_reason"] = stop_reason if stop_reason else campaign_meta.get("stop_reason")
        campaign_meta["ended_at"] = _now_iso()
        campaign_meta["elapsed_s"] = round(time.time() - started_at, 3)
        try:
            raw_root.mkdir(parents=True, exist_ok=True)
            (raw_root / "campaign_meta.json").write_text(
                json.dumps(campaign_meta, ensure_ascii=False, indent=2), encoding="utf-8"
            )
            arch_raw_root.mkdir(parents=True, exist_ok=True)
            (arch_raw_root / "campaign_meta.json").write_text(
                json.dumps(_sanitize_obj(campaign_meta, dict(IP_PLACEHOLDERS)), ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
        except Exception:  # noqa: BLE001
            pass
        if rdv_remote:
            try:
                conns["cloud"].exec(f"kill {_q(rdv_remote['pid'])} 2>/dev/null || true", timeout=10)
            except Exception:  # noqa: BLE001
                pass
        if rdv_local is not None:
            rdv_local.stop()
        for conn in conns.values():
            conn.close()
    print(
        f"\n[run] DONE topology={topo_key} rounds_completed={campaign_meta['rounds_completed']} "
        f"emails_sent={emails_total} elapsed={campaign_meta['elapsed_s']}s "
        f"stop_reason={stop_reason} data={data_path}",
        flush=True,
    )
    return 0


def _timed_or_cached(campaign_meta: dict[str, Any], which: str) -> dict[str, Any]:
    start = campaign_meta.get("clock", {}).get("start") or {}
    return start.get(f"timesync_{which}") or {"source": "none", "offset_ms": None}


# ---------------------------------------------------------------------------
# cli
# ---------------------------------------------------------------------------
def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="T01 pilot campaign orchestrator (deploy / clock-sync / tcpdump / JSONL)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    def add_common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--repo", default=str(DEFAULT_REPO), help="StrayPigeon repository root")
        p.add_argument("--archive-root", default=str(ARCHIVE_ROOT))
        p.add_argument("--secret-root", default=str(SECRET_RAW_ROOT))
        p.add_argument("--key", default=str(DEFAULT_KEY), help="SSH private key")

    # deploy
    p_dep = sub.add_parser("deploy", help="deploy b1 code + print versions")
    add_common(p_dep)
    p_dep.add_argument("--out", default="", help="metadata output JSON path")
    p_dep.set_defaults(func=_cmd_deploy)

    # probe
    p_probe = sub.add_parser("probe", help="verify the lead's 1-email 163→126 probe result (no sending)")
    add_common(p_probe)
    p_probe.add_argument("--probe-file", default="", help="default: T01/data/account_probe_163_to_126.json")
    p_probe.set_defaults(func=_cmd_probe)

    # run
    p_run = sub.add_parser("run", help="run a T01 campaign")
    add_common(p_run)
    p_run.add_argument("--topology", required=True, choices=sorted(TOPOLOGIES))
    p_run.add_argument("--arms", default="", help="comma-separated arms (default: topology default; T01 S0_serial,M1a_early)")
    p_run.add_argument("--rounds", type=int, default=None, help="rounds per arm (equal); T02 topologies default to protocol arm_rounds")
    p_run.add_argument("--rounds-by-arm", default="", help="per-arm rounds, e.g. S0_serial=25,M1a_early=15,M1b_one_delivery=25")
    p_run.add_argument("--seed", type=int, default=20261218)
    p_run.add_argument("--tag", default="", help="raw-secret subdir tag (default T01_m1a / selftest)")
    p_run.add_argument("--out-data", default="", help="JSONL output path override")
    p_run.add_argument("--derived-dir", default="", help="derived dir override")
    p_run.add_argument("--raw-root", default="", help="raw secret root override")
    p_run.add_argument("--arch-raw-root", default="", help="archive raw root override")
    p_run.add_argument("--accounts", default=str(DEFAULT_ACCOUNTS), help="<secret-root> <accounts-file> (read-only)")
    p_run.add_argument("--vm-creds", default=str(DEFAULT_VM_CREDS), help="<secret-root> creds/<vm-creds-file> (sudo for tcpdump; read-only)")
    p_run.add_argument("--pace", type=float, default=None, help="seconds between rounds")
    p_run.add_argument("--stagger", type=float, default=None, help="seconds between B and A start")
    p_run.add_argument("--clock-sync", choices=["none", "once", "per_round"], default=None)
    p_run.add_argument("--pcap-start-wait", type=float, default=0.6)
    p_run.add_argument("--probe-timeout", type=float, default=150.0)
    p_run.add_argument("--file-bytes", type=int, default=0, help="optional file transfer size")
    p_run.add_argument("--no-pcap", action="store_true")
    p_run.add_argument("--no-deploy", action="store_true")
    p_run.add_argument("--resume", action="store_true", help="continue an existing JSONL")
    p_run.add_argument("--overwrite", action="store_true", help="selftest only: overwrite existing JSONL")
    p_run.add_argument("--dry-run", action="store_true", help="print plan/budget only (no rounds)")
    p_run.add_argument("--dryrun", action="store_true", help="route outputs to derived/dryrun + raw/dryrun (allows --overwrite)")
    p_run.add_argument("--allow-real-mail", action="store_true", help="required for cloud_to_home/home_to_cloud (lead GO)")
    p_run.add_argument("--max-emails", type=int, default=0, help="stop after N emails (0=no cap)")
    p_run.add_argument("--stop-failures", type=int, default=3, help="stop after N consecutive failures (0=never)")
    p_run.set_defaults(func=_cmd_run)
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except KeyboardInterrupt:
        print("\n[run] interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
