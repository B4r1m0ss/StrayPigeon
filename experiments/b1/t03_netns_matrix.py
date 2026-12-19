#!/usr/bin/env python3
"""T03 E-NAT: rootless netns filtering / mixed NAT matrix harness.

This is the reproducible testbed + runner + analyzer for T03 (E-NAT).  It
builds a controlled public/private network inside ``unshare -Urnm`` (no root,
no real mail, no external network), implements five NAT profiles with
nftables, classifies every profile with STUN dual-target mapping probes and
external filter probes, then drives the *real* b1 ``p2p.session.Session`` +
QUIC handoff (via ``experiments/b1/remote_probe.py``) over a delayed
file-channel signal path (hop1 = A candidate -> B, hop2 = B candidate -> A).

Profiles (per side, A=initiator, B=responder):
    public    no NAT, client directly on the public bridge (EIM+EIF)
    fullcone  EIM + EIF (full-cone NAT)
    adf       EIM + address-dependent filtering (address-restricted cone)
    apdf      EIM + address/port-dependent filtering (port-restricted cone)
    apdm      address/port-dependent mapping (per-destination port ranges) +
              address/port-dependent filtering (symmetric NAT)

Arms: S0_serial, M1a_early, M1b_one_delivery (P_parallel is not implemented
in the b1 code and is intentionally not collected; see T03/PROTOCOL.md).

Outputs (``--out-dir``): nat_classification.json, nat_matrix_rounds.jsonl,
raw/<run_id>/{A_events.json,B_events.json,meta.json} (sanitized), derived/...
Raw logs and unsanitized results go to ``--raw-root`` (<raw-archive>, never
packaged).  No PSK, credentials, real mailbox or real public IP is written to
the archive outputs.

Invocation on VM A (self-bootstraps into unshare -Urnm, so no sudo needed)::

    ~/stray/.venv/bin/python ~/t03/t03_netns_matrix.py \
        --classify-only --out-dir ~/t03/runs/classify --raw-root ~/t03/raw13/classify

For the full matrix see T03/PROTOCOL.md and T03/README.md.
"""

from __future__ import annotations

import argparse
import atexit
import base64
import dataclasses
import datetime as _dt
import hashlib
import json
import math
import os
import random
import re
import secrets
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Constants: testbed addressing and NAT profile definitions
# ---------------------------------------------------------------------------
EXP_ID = "T03_E-NAT"
HARNESS_VERSION = "t03-netns-1"

PUBLIC_BRIDGE = "t03_pub"
PUBLIC_NET = "192.0.2.0/24"
STUN_NODES = {
    "s1": {"ip": "192.0.2.3", "port": 3478, "alt": 3479},
    "s2": {"ip": "192.0.2.4", "port": 3478, "alt": 3479},
    "s3": {"ip": "192.0.2.5", "port": 3480, "alt": 3481},
}
STUN_SERVERS = ["192.0.2.3:3478", "192.0.2.4:3478"]
STUN_ONLY = {"s1": (10, 0), "s2": (10, 0), "s3": (10, 0)}

# APDM per-destination public port ranges (deterministic, disjoint per
# destination IP).  A mapping learned toward STUN s1/s2 therefore can never be
# reused toward the peer, which is the defining APDM behaviour.
APDM_RANGES = {
    "s1": (41000, 41099),
    "s2": (41100, 41199),
    "s3": (41200, 41299),
    "peer": (41300, 41399),
    "other": (41400, 41499),
}

SIDES: dict[str, dict[str, Any]] = {
    "A": {
        "side": "A",
        "priv_ip": "198.51.100.2",
        "priv_net": "198.51.100.0/24",
        "gw": "198.51.100.1",
        "pub_ip": "192.0.2.1",
        "pub_host": "192.0.2.11",
        "local_port": 40100,
        "eim_port": 40000,
        "ns_client": "t03_a",
        "ns_router": "t03_ra",
        "if_client": "a0",
        "if_router_priv": "ra",
        "if_router_pub": "rpub",
        "veth_bridge": "t03va",
    },
    "B": {
        "side": "B",
        "priv_ip": "203.0.113.2",
        "priv_net": "203.0.113.0/24",
        "gw": "203.0.113.1",
        "pub_ip": "192.0.2.2",
        "pub_host": "192.0.2.12",
        "local_port": 40101,
        "eim_port": 40001,
        "ns_client": "t03_b",
        "ns_router": "t03_rb",
        "if_client": "b0",
        "if_router_priv": "rb",
        "if_router_pub": "rpub",
        "veth_bridge": "t03vb",
    },
}

PROFILES = ("public", "fullcone", "adf", "apdf", "apdm")
PROFILE_SPEC: dict[str, dict[str, Any]] = {
    "public": {
        "nat": "public",
        "filter": "none",
        "mapping": "eim",
        "filtering": "EIF",
        "translated": False,
        "desc": "no NAT; client directly on public bridge",
    },
    "fullcone": {
        "nat": "eim",
        "filter": "full_cone",
        "mapping": "eim",
        "filtering": "EIF",
        "translated": True,
        "desc": "EIM (fixed public port) + EIF (full-cone)",
    },
    "adf": {
        "nat": "eim",
        "filter": "address_restricted",
        "mapping": "eim",
        "filtering": "ADF",
        "translated": True,
        "desc": "EIM + address-dependent filtering",
    },
    "apdf": {
        "nat": "eim",
        "filter": "port_restricted",
        "mapping": "eim",
        "filtering": "APDF",
        "translated": True,
        "desc": "EIM + address/port-dependent filtering",
    },
    "apdm": {
        "nat": "apdm",
        "filter": "port_restricted",
        "mapping": "apdm",
        "filtering": "APDF",
        "translated": True,
        "desc": "APDM (per-destination port range) + APDF filtering",
    },
}

# All 25 ordered profile pairs (full 5x5 matrix; A=initiator, B=responder).
ALL_CELLS: list[dict[str, Any]] = [
    {"cell": f"{a}_to_{b}", "a": a, "b": b}
    for a in PROFILES
    for b in PROFILES
]
# Pre-registered key cells: extended to 5 rounds/arm (others 3 rounds/arm).
# Selected for the mixed/boundary claims (lead review 2026-12-19):
# A reachable x B APDM, A strict x B reachable, A strict x B APDM,
# A=APDM x reachable, strict x strict, and APDM x APDM.
KEY_CELLS = {
    "public_to_apdm",
    "fullcone_to_apdm",
    "adf_to_fullcone",
    "apdf_to_fullcone",
    "apdm_to_public",
    "apdm_to_fullcone",
    "apdm_to_apdm",
    "adf_to_apdm",
    "apdf_to_apdm",
    "adf_to_adf",
    "apdf_to_apdf",
}
ARMS = ("S0_serial", "M1a_early", "M1b_one_delivery")
SCHEMA_ARM_ENUM = {
    "S0_serial",
    "S1_lazy",
    "P_parallel",
    "M1a_early",
    "M1b_one_delivery",
    "fallback",
    "control",
    "other",
}
REQUIRED_FIELDS = ("exp_id", "round", "arm", "topology", "ok", "ts_utc")

# Sanitisation placeholders for the archive (<data-archive>); raw unsanitised files
# stay only in <raw-archive>/T03/<tag>/.
PLACEHOLDERS = [
    ("198.51.100.2", "<priv-A>"),
    ("203.0.113.2", "<priv-B>"),
    ("198.51.100.1", "<gw-A>"),
    ("203.0.113.1", "<gw-B>"),
    ("198.51.100.0/24", "<priv-net-A>"),
    ("203.0.113.0/24", "<priv-net-B>"),
    ("192.0.2.11", "<pub-A>"),
    ("192.0.2.12", "<pub-B>"),
    ("192.0.2.1", "<nat-A-pub>"),
    ("192.0.2.2", "<nat-B-pub>"),
    ("192.0.2.3", "<stun-1>"),
    ("192.0.2.4", "<stun-2>"),
    ("192.0.2.5", "<stun-3>"),
    ("192.0.2.0/24", "<testbed-pub-net>"),
]
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
REAL_MAIL_RE = re.compile(
    r"@(?:126|163|qq|gmail|outlook|sina|189|139)\.(?:com|cn)", re.IGNORECASE
)
REAL_PUBLIC_RE = re.compile(r"\b122\.51\.\d+\.\d+\b|\b192\.168\.\d+\.\d+\b")


# ---------------------------------------------------------------------------
# Small utilities
# ---------------------------------------------------------------------------
def _now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _now() -> float:
    return time.time()


def _stable_rng(*parts: Any) -> random.Random:
    h = hashlib.sha256("|".join(str(p) for p in parts).encode("utf-8")).hexdigest()
    return random.Random(int(h[:16], 16))


def _atomic_write_text(path: Path, text: str, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(3)}.tmp")
    tmp.write_text(text, encoding="utf-8")
    if mode is not None:
        try:
            os.chmod(tmp, mode)
        except OSError:
            pass
    os.replace(tmp, path)


def _atomic_write_json(path: Path, obj: Any, mode: int | None = None) -> None:
    _atomic_write_text(
        path,
        json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=False) + "\n",
        mode=mode,
    )


def _atomic_write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    _atomic_write_text(
        path,
        "".join(json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n" for r in rows),
    )


def _read_json(path: Path, default: Any = None) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _run(
    cmd: list[str],
    *,
    check: bool = True,
    timeout: float = 30.0,
    env: dict[str, str] | None = None,
    capture: bool = True,
    input_text: str | None = None,
) -> subprocess.CompletedProcess:
    e = dict(os.environ)
    e["PATH"] = "/usr/sbin:/sbin:/usr/bin:/bin:" + e.get("PATH", "")
    if env:
        e.update(env)
    cp = subprocess.run(
        cmd,
        input=input_text,
        text=True,
        capture_output=capture,
        timeout=timeout,
        env=e,
    )
    if check and cp.returncode != 0:
        raise RuntimeError(
            f"command failed ({cp.returncode}): {' '.join(cmd)}\n"
            f"stdout: {(cp.stdout or '')[-800:]}\nstderr: {(cp.stderr or '')[-800:]}"
        )
    return cp


def _ip(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return _run(["ip", *args], check=check)


def _ns_exec(ns: str, argv: list[str], *, check: bool = True, timeout: float = 30.0, env: dict[str, str] | None = None, capture: bool = True) -> subprocess.CompletedProcess:
    e = {"PATH": "/usr/sbin:/sbin:/usr/bin:/bin"}
    if env:
        e.update(env)
    return _run(["ip", "netns", "exec", ns, *argv], check=check, timeout=timeout, env=e, capture=capture)


def _nft(ns: str, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    return _ns_exec(ns, ["nft", *args], check=check)


def _which(name: str) -> str:
    for d in ("/usr/sbin", "/sbin", "/usr/bin", "/bin"):
        p = Path(d) / name
        if p.exists():
            return str(p)
    return name


# ---------------------------------------------------------------------------
# Sanitisation
# ---------------------------------------------------------------------------
def sanitize_text(text: str) -> str:
    out = text
    for real, ph in PLACEHOLDERS:
        out = out.replace(real, ph)
    out = out.replace("0.0.0.0", "<any-addr>")

    def _ip_ph(m: re.Match) -> str:
        val = m.group(0)
        if val.startswith("127."):
            return "<loopback>"
        return "<testbed-ip>"

    # Catch any remaining testbed/private addresses.
    out = IP_RE.sub(_ip_ph, out)
    return out


def sanitize_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return sanitize_text(obj)
    if isinstance(obj, list):
        return [sanitize_obj(x) for x in obj]
    if isinstance(obj, tuple):
        return [sanitize_obj(x) for x in obj]
    if isinstance(obj, dict):
        return {str(k): sanitize_obj(v) for k, v in obj.items()}
    return obj


def sanitize_events(obj: Any) -> Any:
    """Redact IPs in raw event/result objects (used for the archive copy)."""
    return sanitize_obj(obj)


# ---------------------------------------------------------------------------
# NAT profile -> nftables ruleset
# ---------------------------------------------------------------------------
def peer_public_ip(a_profile: str, b_profile: str, side: str) -> str:
    """Public address of the peer as seen on the testbed public bridge."""
    if side == "A":
        return SIDES["B"]["pub_host"] if b_profile == "public" else SIDES["B"]["pub_ip"]
    return SIDES["A"]["pub_host"] if a_profile == "public" else SIDES["A"]["pub_ip"]


def build_nft_ruleset(side: str, profile: str, peer_pub: str) -> str:
    """Return the full nft ruleset for one router namespace (NAT profiles)."""
    s = SIDES[side]
    priv = s["priv_ip"]
    pub = s["pub_ip"]
    local_port = s["local_port"]
    eim_port = s["eim_port"]
    if profile == "public":
        return ""
    if profile not in PROFILE_SPEC:
        raise ValueError(f"unknown profile {profile!r}")
    lines: list[str] = ["table ip t03 {"]
    need_allow4 = profile in ("adf",)
    need_allow46 = profile in ("apdf", "apdm")
    # The raw chain (before conntrack) implements filtering and conntrack
    # zones:
    #  * outbound client traffic is tracked in zone 2 and gets explicit SNAT;
    #  * allowed inbound traffic is tracked in zone 1 and gets explicit DNAT;
    #  * disallowed inbound traffic is dropped here (no conntrack state), so a
    #    peer probe that arrived while the filter was closed is not captured
    #    as a stale "no-NAT" conntrack entry that would bypass later DNAT;
    #  * separate zones prevent a Linux-conntrack reply-tuple clash when the
    #    peer probes the static mapped port before the client has sent to it
    #    (a real EIM mapping table has no such 5-tuple reservation).
    lines += [
        "  chain raw {",
        "    type filter hook prerouting priority raw; policy accept;",
        f"    ip saddr {priv} meta l4proto udp counter ct zone set 2 accept",
    ]
    if profile in ("fullcone", "adf", "apdf"):
        if profile == "fullcone":
            cond = ""
        elif profile == "adf":
            cond = " ip saddr @allow4"
        else:
            cond = " ip saddr . udp sport @allow46"
        lines.append(
            f"    ip daddr {pub} udp dport {eim_port}{cond} counter ct zone set 1 accept"
        )
        if profile in ("adf", "apdf"):
            lines.append(f"    ip daddr {pub} udp dport {eim_port} counter drop")
    else:  # apdm
        ranges = APDM_RANGES
        for key, saddr in (
            ("s1", STUN_NODES["s1"]["ip"]),
            ("s2", STUN_NODES["s2"]["ip"]),
            ("s3", STUN_NODES["s3"]["ip"]),
        ):
            lo, hi = ranges[key]
            lines.append(
                f"    ip daddr {pub} udp dport {lo}-{hi} ip saddr {saddr} "
                f"ip saddr . udp sport @allow46 counter ct zone set 1 accept"
            )
        lo, hi = ranges["peer"]
        lines.append(
            f"    ip daddr {pub} udp dport {lo}-{hi} ip saddr {peer_pub} "
            f"ip saddr . udp sport @allow46 counter ct zone set 1 accept"
        )
        lo, hi = ranges["other"]
        lines.append(
            f"    ip daddr {pub} udp dport {lo}-{hi} "
            f"ip saddr . udp sport @allow46 counter ct zone set 1 accept"
        )
        lines.append(f"    ip daddr {pub} udp dport 41000-41499 counter drop")
    lines.append("  }")
    if need_allow4:
        lines += [
            "  set allow4 {",
            "    type ipv4_addr;",
            "    flags dynamic,timeout;",
            "    timeout 120s;",
            "  }",
        ]
    if need_allow46:
        lines += [
            "  set allow46 {",
            "    type ipv4_addr . inet_service;",
            "    flags dynamic,timeout;",
            "    timeout 120s;",
            "  }",
        ]
    # --- postrouting mangle: learn contacted external endpoints for filtering
    if need_allow4 or need_allow46:
        lines += [
            "  chain upd {",
            "    type filter hook postrouting priority mangle; policy accept;",
        ]
        if need_allow4:
            lines.append(
                f'    ip saddr {priv} oifname "{s["if_router_pub"]}" meta l4proto udp counter update @allow4 {{ ip daddr }}'
            )
        if need_allow46:
            lines.append(
                f'    ip saddr {priv} oifname "{s["if_router_pub"]}" meta l4proto udp counter update @allow46 {{ ip daddr . udp dport }}'
            )
        lines.append("  }")
    # --- prerouting dstnat: mapping + filtering + reverse translation
    lines += [
        "  chain pre {",
        "    type nat hook prerouting priority dstnat; policy accept;",
    ]
    if profile in ("fullcone", "adf", "apdf"):
        if profile == "fullcone":
            cond = ""
        elif profile == "adf":
            cond = " ip saddr @allow4"
        else:  # apdf
            cond = " ip saddr . udp sport @allow46"
        lines.append(
            f'    ip daddr {pub} udp dport {eim_port}{cond} counter dnat to {priv}:{local_port}'
        )
        # packets to the mapped port that did not match the allowed-source rule
        # fall through here (no verdict) and are counted as filtered.
        lines.append(f"    ip daddr {pub} udp dport {eim_port} counter")
    else:  # apdm: per-destination ranges bound to the destination that created them
        ranges = APDM_RANGES
        for key, saddr in (
            ("s1", STUN_NODES["s1"]["ip"]),
            ("s2", STUN_NODES["s2"]["ip"]),
            ("s3", STUN_NODES["s3"]["ip"]),
        ):
            lo, hi = ranges[key]
            lines.append(
                f'    ip daddr {pub} udp dport {lo}-{hi} ip saddr {saddr} '
                f"ip saddr . udp sport @allow46 counter dnat to {priv}:{local_port}"
            )
        lo, hi = ranges["peer"]
        lines.append(
            f'    ip daddr {pub} udp dport {lo}-{hi} ip saddr {peer_pub} '
            f"ip saddr . udp sport @allow46 counter dnat to {priv}:{local_port}"
        )
        lo, hi = ranges["other"]
        lines.append(
            f'    ip daddr {pub} udp dport {lo}-{hi} '
            f"ip saddr . udp sport @allow46 counter dnat to {priv}:{local_port}"
        )
        lines.append(f"    ip daddr {pub} udp dport 41000-41499 counter")
    lines.append("  }")
    # --- postrouting srcnat: mapping
    lines += [
        "  chain post {",
        "    type nat hook postrouting priority srcnat; policy accept;",
    ]
    if profile in ("fullcone", "adf", "apdf"):
        lines.append(
            f'    ip saddr {priv} oifname "{s["if_router_pub"]}" meta l4proto udp counter snat to {pub}:{eim_port}'
        )
    else:  # apdm
        r = APDM_RANGES
        lines.append(
            f'    ip saddr {priv} oifname "{s["if_router_pub"]}" ip daddr {STUN_NODES["s1"]["ip"]} '
            f'udp dport {STUN_NODES["s1"]["port"]} counter snat to {pub}:{r["s1"][0]}-{r["s1"][1]}'
        )
        lines.append(
            f'    ip saddr {priv} oifname "{s["if_router_pub"]}" ip daddr {STUN_NODES["s2"]["ip"]} '
            f'udp dport {STUN_NODES["s2"]["port"]} counter snat to {pub}:{r["s2"][0]}-{r["s2"][1]}'
        )
        lines.append(
            f'    ip saddr {priv} oifname "{s["if_router_pub"]}" ip daddr {STUN_NODES["s3"]["ip"]} '
            f'udp dport {STUN_NODES["s3"]["port"]} counter snat to {pub}:{r["s3"][0]}-{r["s3"][1]}'
        )
        lines.append(
            f'    ip saddr {priv} oifname "{s["if_router_pub"]}" ip daddr {peer_pub} '
            f'meta l4proto udp counter snat to {pub}:{r["peer"][0]}-{r["peer"][1]}'
        )
        lines.append(
            f'    ip saddr {priv} oifname "{s["if_router_pub"]}" meta l4proto udp '
            f'counter snat to {pub}:{r["other"][0]}-{r["other"][1]}'
        )
    lines.append("  }")
    lines.append("}")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Namespace / link / nft lifecycle
# ---------------------------------------------------------------------------
def _cleanup_round_namespaces() -> None:
    for ns in ("t03_a", "t03_b", "t03_ra", "t03_rb"):
        _run(["ip", "netns", "del", ns], check=False, timeout=10)
    for link in ("t03va", "t03vb"):
        _run(["ip", "link", "del", link], check=False, timeout=10)


def setup_side(
    side: str,
    profile: str,
    peer_pub: str,
    work_dir: Path,
    *,
    tag: str = "",
) -> dict[str, Any]:
    """Create the client namespace (and router namespace for NAT profiles)."""
    s = SIDES[side]
    ns_client = s["ns_client"]
    ns_router = s["ns_router"]
    if profile not in PROFILES:
        raise ValueError(f"unknown profile {profile!r}")
    info: dict[str, Any] = {
        "side": side,
        "profile": profile,
        "peer_pub": peer_pub,
        "ns_client": ns_client,
        "ns_router": ns_router if profile != "public" else "",
        "local_ip": s["pub_host"] if profile == "public" else s["priv_ip"],
        "local_port": s["local_port"],
        "client_public_ip": s["pub_host"] if profile == "public" else s["pub_ip"],
        "translated": profile != "public",
    }
    _ip("netns", "add", ns_client)
    _ns_exec(ns_client, ["ip", "link", "set", "lo", "up"])
    if profile == "public":
        _ip("link", "add", s["veth_bridge"], "type", "veth", "peer", "name", s["if_client"])
        _ip("link", "set", s["if_client"], "netns", ns_client)
        _ip("link", "set", s["veth_bridge"], "master", PUBLIC_BRIDGE)
        _ip("link", "set", s["veth_bridge"], "up")
        _ns_exec(ns_client, ["ip", "addr", "add", f"{s['pub_host']}/24", "dev", s["if_client"]])
        _ns_exec(ns_client, ["ip", "link", "set", s["if_client"], "up"])
        return info
    # ---- NAT profile: client + router -------------------------------------
    _ip("netns", "add", ns_router)
    _ns_exec(ns_router, ["ip", "link", "set", "lo", "up"])
    _ip("link", "add", s["if_client"], "type", "veth", "peer", "name", s["if_router_priv"])
    _ip("link", "set", s["if_client"], "netns", ns_client)
    _ip("link", "set", s["if_router_priv"], "netns", ns_router)
    _ns_exec(ns_client, ["ip", "addr", "add", f"{s['priv_ip']}/24", "dev", s["if_client"]])
    _ns_exec(ns_client, ["ip", "link", "set", s["if_client"], "up"])
    _ns_exec(ns_client, ["ip", "route", "add", "default", "via", s["gw"]])
    _ns_exec(ns_router, ["ip", "addr", "add", f"{s['gw']}/24", "dev", s["if_router_priv"]])
    _ns_exec(ns_router, ["ip", "link", "set", s["if_router_priv"], "up"])
    _ip("link", "add", s["veth_bridge"], "type", "veth", "peer", "name", s["if_router_pub"])
    _ip("link", "set", s["if_router_pub"], "netns", ns_router)
    _ip("link", "set", s["veth_bridge"], "master", PUBLIC_BRIDGE)
    _ip("link", "set", s["veth_bridge"], "up")
    _ns_exec(ns_router, ["ip", "addr", "add", f"{s['pub_ip']}/24", "dev", s["if_router_pub"]])
    _ns_exec(ns_router, ["ip", "link", "set", s["if_router_pub"], "up"])
    # forwarding
    _ns_exec(
        ns_router,
        ["sh", "-c", "echo 1 > /proc/sys/net/ipv4/ip_forward"],
    )
    rules = build_nft_ruleset(side, profile, peer_pub)
    rules_path = work_dir / f"nft_{tag}_{side}_{profile}.nft"
    _atomic_write_text(rules_path, rules)
    _ns_exec(ns_router, ["nft", "-f", str(rules_path)])
    info["nft_ruleset"] = rules
    info["nft_ruleset_sha256"] = _sha256_text(rules)
    return info


def setup_round_netns(
    cell: dict[str, Any], work_dir: Path
) -> dict[str, Any]:
    _cleanup_round_namespaces()
    a_profile, b_profile = cell["a"], cell["b"]
    a_peer = peer_public_ip(a_profile, b_profile, "A")
    b_peer = peer_public_ip(a_profile, b_profile, "B")
    info_a = setup_side("A", a_profile, a_peer, work_dir, tag=cell["cell"])
    info_b = setup_side("B", b_profile, b_peer, work_dir, tag=cell["cell"])
    return {
        "cell": cell["cell"],
        "a": info_a,
        "b": info_b,
        "a_peer_public_ip": a_peer,
        "b_peer_public_ip": b_peer,
    }


# ---------------------------------------------------------------------------
# Persistent external STUN / filter-probe nodes
# ---------------------------------------------------------------------------
def _stun_attr_xor_mapped(addr: tuple[str, int]) -> bytes:
    xport = addr[1] ^ 0x2112
    xip = struct.unpack("!I", socket.inet_aton(addr[0]))[0] ^ 0x2112A442
    return struct.pack("!HHBBHI", 0x0020, 8, 0, 1, xport, xip)


def _stun_binding_response(data: bytes, addr: tuple[str, int]) -> bytes | None:
    if len(data) < 20:
        return None
    mtype, _mlen, cookie, txid = struct.unpack_from("!HHI12s", data, 0)
    if mtype != 0x0001 or cookie != 0x2112A442:
        return None
    attr = _stun_attr_xor_mapped(addr)
    return struct.pack("!HHI12s", 0x0101, len(attr), 0x2112A442, txid) + attr


def run_stun_node(args: argparse.Namespace) -> int:
    """Internal helper: STUN Binding responder + controlled UDP probe sender."""
    node = args.node
    node_ip, node_port, alt_port = args.ip, args.port, args.alt_port
    ctrl = Path(args.ctrl_dir)
    ctrl.mkdir(parents=True, exist_ok=True)
    main = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    main.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    main.bind(("0.0.0.0", node_port))
    main.setblocking(False)
    alt = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    alt.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    alt.bind(("0.0.0.0", alt_port))
    alt.setblocking(False)
    (ctrl / "ready.json").write_text(
        json.dumps(
            {
                "node": node,
                "ip": node_ip,
                "port": node_port,
                "alt_port": alt_port,
                "pid": os.getpid(),
                "t_ready": time.time(),
            }
        ),
        encoding="utf-8",
    )
    processed: set[str] = set()
    stun_log = (ctrl / "stun_requests.jsonl").open("a", encoding="utf-8")
    stop = False
    try:
        while True:
            r, _, _ = select.select([main, alt], [], [], 0.02)
            for sock in r:
                while True:
                    try:
                        data, addr = sock.recvfrom(4096)
                    except (BlockingIOError, OSError):
                        break
                    if sock is main:
                        resp = _stun_binding_response(data, addr)
                        if resp is not None:
                            stun_log.write(
                                json.dumps({"t": time.time(), "src": f"{addr[0]}:{addr[1]}"}) + "\n"
                            )
                            stun_log.flush()
                            try:
                                main.sendto(resp, addr)
                            except OSError:
                                pass
                    # probe payloads are not answered by the node itself
            # process new command batches (one file per batch)
            for path in sorted(ctrl.glob("cmd_*.json")):
                name = path.name
                if name in processed:
                    continue
                try:
                    cmd = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                processed.add(name)
                sent_records = []
                for item in cmd.get("sends") or []:
                    kind = str(item.get("kind") or "main")
                    sock = main if kind == "main" else alt
                    target = (str(item["target_ip"]), int(item["target_port"]))
                    payload = (
                        f"T03PROBE|{node}|{kind}|{item['id']}".encode("ascii")
                    )
                    # Bind the source address explicitly on the socket.
                    # For 'main' the socket is bound to 0.0.0.0:port, so the
                    # kernel picks node_ip when routing to the public subnet.
                    try:
                        sock.sendto(payload, target)
                        ok = True
                    except OSError as exc:  # noqa: BLE001
                        ok = False
                    sent_records.append(
                        {
                            "id": item["id"],
                            "kind": kind,
                            "src": f"{node_ip}:{node_port if kind == 'main' else alt_port}",
                            "target": f"{target[0]}:{target[1]}",
                            "payload": payload.decode("ascii"),
                            "ok": ok,
                            "t": time.time(),
                        }
                    )
                    time.sleep(0.03)
                out = {"batch": cmd.get("batch"), "node": node, "sends": sent_records}
                _atomic_write_json(ctrl / f"sent_{name[4:]}", out)
                # remove the command so it is not replayed after restart
                try:
                    path.unlink()
                except OSError:
                    pass
    except KeyboardInterrupt:
        stop = True
    finally:
        stun_log.close()
        try:
            main.close()
        except OSError:
            pass
        try:
            alt.close()
        except OSError:
            pass
    return 0


# ---------------------------------------------------------------------------
# STUN probe / classification client (runs inside the client namespace)
# ---------------------------------------------------------------------------
def _parse_xor_mapped(value: bytes) -> tuple[str, int] | None:
    if len(value) < 8 or value[1] != 0x01:
        return None
    xport = struct.unpack_from("!H", value, 2)[0] ^ 0x2112
    xaddr = struct.unpack_from("!I", value, 4)[0] ^ 0x2112A442
    return socket.inet_ntoa(struct.pack("!I", xaddr)), xport


def _server_addr(spec: str) -> tuple[str, int]:
    host, port = spec.rsplit(":", 1)
    return host, int(port)


def _stun_query_once(
    sock: socket.socket, server: tuple[str, int], timeout: float, stash: list[dict]
) -> tuple[str, int]:
    txid = os.urandom(12)
    req = struct.pack("!HHI12s", 0x0001, 0, 0x2112A442, txid)
    sock.sendto(req, server)
    deadline = time.time() + timeout
    while time.time() < deadline:
        r, _, _ = select.select([sock], [], [], 0.05)
        if not r:
            continue
        data, addr = sock.recvfrom(4096)
        if data.startswith(b"T03PROBE|"):
            stash.append(
                {
                    "payload": data.decode("ascii", errors="replace"),
                    "t": time.time(),
                    "during": "stun",
                    "src": f"{addr[0]}:{addr[1]}",
                }
            )
            continue
        if len(data) < 20:
            continue
        mtype, mlen, cookie, rtxid = struct.unpack_from("!HHI12s", data, 0)
        if cookie != 0x2112A442 or rtxid != txid or mtype != 0x0101:
            continue
        off = 20
        end = min(len(data), 20 + mlen)
        while off + 4 <= end:
            atype, alen = struct.unpack_from("!HH", data, off)
            vstart = off + 4
            vend = vstart + alen
            if vend > end:
                break
            value = data[vstart:vend]
            if atype == 0x0020:
                parsed = _parse_xor_mapped(value)
                if parsed:
                    return parsed
            elif atype == 0x0001 and len(value) >= 8:
                return socket.inet_ntoa(value[4:8]), struct.unpack_from("!H", value, 2)[0]
            off = vend + ((4 - (alen % 4)) % 4)
    raise TimeoutError(f"STUN timeout: {server[0]}:{server[1]}")


def _stun_query(
    sock: socket.socket,
    server: str,
    *,
    timeout: float = 1.2,
    attempts: int = 4,
    stash: list[dict],
) -> tuple[str, int]:
    target = _server_addr(server)
    last: Exception | None = None
    for _ in range(attempts):
        t0 = time.time()
        try:
            mapped = _stun_query_once(sock, target, timeout, stash)
            return mapped
        except (TimeoutError, OSError) as exc:
            last = exc
    raise TimeoutError(f"STUN failed after {attempts} attempts: {server} ({last})")


def run_classify_client(args: argparse.Namespace) -> int:
    """Internal helper: query two STUN targets, then record filter probes."""
    shared = Path(args.shared_dir)
    shared.mkdir(parents=True, exist_ok=True)
    side = args.side
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", int(args.local_port)))
    sock.setblocking(False)
    early_stash: list[dict] = []
    result: dict[str, Any] = {
        "side": side,
        "local_ip": args.local_ip,
        "local_port": int(args.local_port),
        "stun_servers": [args.stun1, args.stun2],
        "mapped_1": None,
        "mapped_2": None,
        "stun_rtt_ms": {},
        "t_ready": None,
        "listen_s": float(args.listen),
        "arrivals": [],
        "non_probe_rx": 0,
        "early_during_stun": [],
        "error": None,
    }
    try:
        t0 = time.time()
        m1 = _stun_query(sock, args.stun1, stash=early_stash)
        rtt1 = round((time.time() - t0) * 1000.0, 3)
        t0 = time.time()
        m2 = _stun_query(sock, args.stun2, stash=early_stash)
        rtt2 = round((time.time() - t0) * 1000.0, 3)
        result["mapped_1"] = [m1[0], m1[1]]
        result["mapped_2"] = [m2[0], m2[1]]
        result["stun_rtt_ms"] = {"s1": rtt1, "s2": rtt2}
        result["early_during_stun"] = early_stash
        t_ready = time.time()
        result["t_ready"] = round(t_ready, 6)
        _atomic_write_json(
            shared / f"ready_{side}.json",
            {
                "side": side,
                "mapped_1": [m1[0], m1[1]],
                "mapped_2": [m2[0], m2[1]],
                "local": [args.local_ip, int(args.local_port)],
                "t_ready": round(t_ready, 6),
            },
        )
        deadline = t_ready + float(args.listen)
        arrivals: list[dict] = list(early_stash)
        while time.time() < deadline:
            r, _, _ = select.select([sock], [], [], 0.05)
            if not r:
                continue
            try:
                data, addr = sock.recvfrom(4096)
            except OSError:
                continue
            now = time.time()
            if data.startswith(b"T03PROBE|"):
                parts = data.decode("ascii", errors="replace").split("|")
                try:
                    pid = parts[3] if len(parts) > 3 else ""
                    node = parts[1] if len(parts) > 1 else ""
                    kind = parts[2] if len(parts) > 2 else ""
                except Exception:  # noqa: BLE001
                    pid, node, kind = "", "", ""
                arrivals.append(
                    {
                        "id": pid,
                        "node": node,
                        "kind": kind,
                        "t": round(now, 6),
                        "t_rel_ready": round(now - t_ready, 6),
                        "src": f"{addr[0]}:{addr[1]}",
                    }
                )
            else:
                result["non_probe_rx"] = int(result["non_probe_rx"]) + 1
        result["arrivals"] = arrivals
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        try:
            sock.close()
        except OSError:
            pass
    _atomic_write_json(Path(args.out), result)
    return 0 if result.get("error") is None else 1


# ---------------------------------------------------------------------------
# STUN / filter-probe infrastructure (persistent for one harness run)
# ---------------------------------------------------------------------------
def setup_stun_infra(work_dir: Path, python: str, script_path: str) -> dict[str, Any]:
    """Create t03_pub bridge + s1/s2/s3 namespaces and start probe nodes."""
    ctrl_root = work_dir / "stun_ctrl"
    if ctrl_root.exists():
        shutil.rmtree(ctrl_root, ignore_errors=True)
    ctrl_root.mkdir(parents=True, exist_ok=True)
    _run(["ip", "link", "set", "lo", "up"], check=False)
    _run(["ip", "link", "add", PUBLIC_BRIDGE, "type", "bridge"])
    _run(["ip", "link", "set", PUBLIC_BRIDGE, "up"])
    procs: dict[str, subprocess.Popen] = {}
    for node, spec in STUN_NODES.items():
        ns = f"t03_{node}"
        host_veth = f"t03{node}p"
        ns_veth = f"{node}p"
        _run(["ip", "netns", "add", ns])
        _ns_exec(ns, ["ip", "link", "set", "lo", "up"])
        _run(["ip", "link", "add", host_veth, "type", "veth", "peer", "name", ns_veth])
        _run(["ip", "link", "set", ns_veth, "netns", ns])
        _run(["ip", "link", "set", host_veth, "master", PUBLIC_BRIDGE])
        _run(["ip", "link", "set", host_veth, "up"])
        _ns_exec(ns, ["ip", "addr", "add", f"{spec['ip']}/24", "dev", ns_veth])
        _ns_exec(ns, ["ip", "link", "set", ns_veth, "up"])
        ctrl = ctrl_root / node
        ctrl.mkdir(parents=True, exist_ok=True)
        log = ctrl / "node.log"
        lf = log.open("w", encoding="utf-8")
        cmd = [
            "ip",
            "netns",
            "exec",
            ns,
            python,
            script_path,
            "--internal-role",
            "_stun_node",
            "--node",
            node,
            "--ip",
            spec["ip"],
            "--port",
            str(spec["port"]),
            "--alt-port",
            str(spec["alt"]),
            "--ctrl-dir",
            str(ctrl),
        ]
        procs[node] = subprocess.Popen(
            cmd,
            stdout=lf,
            stderr=subprocess.STDOUT,
            env={**os.environ, "PATH": "/usr/sbin:/sbin:/usr/bin:/bin:" + os.environ.get("PATH", "")},
        )
    infra = {"ctrl_root": ctrl_root, "procs": procs, "nodes": STUN_NODES}
    # wait for every node to announce readiness
    deadline = time.time() + 10.0
    for node in STUN_NODES:
        ready = ctrl_root / node / "ready.json"
        while time.time() < deadline and not ready.exists():
            if procs[node].poll() is not None:
                raise RuntimeError(
                    f"STUN node {node} exited early rc={procs[node].returncode}: "
                    f"{(ctrl_root / node / 'node.log').read_text(errors='replace')[-500:]}"
                )
            time.sleep(0.02)
        if not ready.exists():
            raise RuntimeError(f"STUN node {node} did not become ready")
    return infra


def teardown_stun_infra(infra: dict[str, Any] | None) -> None:
    if not infra:
        return
    for _node, proc in (infra.get("procs") or {}).items():
        try:
            proc.terminate()
        except Exception:  # noqa: BLE001
            pass
    for _node, proc in (infra.get("procs") or {}).items():
        try:
            proc.wait(timeout=2.0)
        except Exception:  # noqa: BLE001
            try:
                proc.kill()
            except Exception:  # noqa: BLE001
                pass
    for node in STUN_NODES:
        _run(["ip", "netns", "del", f"t03_{node}"], check=False, timeout=10)
        _run(["ip", "link", "del", f"t03{node}p"], check=False, timeout=10)
    _run(["ip", "link", "del", PUBLIC_BRIDGE], check=False, timeout=10)


# ---------------------------------------------------------------------------
# Classification: STUN mapping + external filter probes
# ---------------------------------------------------------------------------
ALL_PROBE_IDS = {"p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8"}
ADF_ARRIVALS = {"p1", "p2", "p3", "p5", "p6", "p7"}
APDF_ARRIVALS = {"p1", "p3", "p5", "p7"}
APDM_ARRIVALS = {"p1", "p5"}

# Probe plan (see PROTOCOL.md §3): each entry is (id, node, kind, target M1|M2).
PROBE_PLAN = [
    ("p1", "s1", "main", "M1"),  # contacted endpoint s1:3478 -> M1
    ("p2", "s1", "alt", "M1"),   # contacted IP, different port (s1:3479) -> M1
    ("p3", "s1", "main", "M2"),  # contacted endpoint s1:3478 -> M2
    ("p4", "s3", "main", "M1"),  # uncontacted IP s3:3480 -> M1
    ("p5", "s2", "main", "M2"),  # contacted endpoint s2:3478 -> M2
    ("p6", "s2", "alt", "M2"),   # contacted IP, different port (s2:3479) -> M2
    ("p7", "s2", "main", "M1"),  # contacted endpoint s2:3478 -> M1
    ("p8", "s3", "main", "M2"),  # uncontacted IP s3:3480 -> M2
]


def expected_arrivals(profile: str) -> set[str]:
    spec = PROFILE_SPEC[profile]
    if spec["mapping"] == "eim":
        if spec["filtering"] == "EIF":
            return set(ALL_PROBE_IDS)
        if spec["filtering"] == "ADF":
            return set(ADF_ARRIVALS)
        if spec["filtering"] == "APDF":
            return set(APDF_ARRIVALS)
        return set()
    # APDM profile implemented as APDM mapping + APDF filtering
    return set(APDM_ARRIVALS)


def analyze_classification(
    expected_profile: str,
    client_out: dict[str, Any],
    info: dict[str, Any],
) -> dict[str, Any]:
    side = info["side"]
    spec = PROFILE_SPEC[expected_profile]
    local_ip = info["local_ip"]
    local_port = info["local_port"]
    m1 = tuple(client_out.get("mapped_1") or ("", 0))
    m2 = tuple(client_out.get("mapped_2") or ("", 0))
    arrivals = sorted({str(a.get("id")) for a in client_out.get("arrivals") or [] if a.get("id")})
    arrival_set = set(arrivals)
    mapping = "eim" if (m1 and m2 and m1 == m2) else ("apdm" if (m1 and m2) else "unknown")
    translated = bool(m1 and m2 and not (m1 == (local_ip, local_port) and m2 == (local_ip, local_port)))
    filtered: str
    inferred: str
    if mapping == "eim":
        if arrival_set == ALL_PROBE_IDS:
            filtered = "EIF"
            inferred = "fullcone" if translated else "public"
        elif arrival_set == ADF_ARRIVALS:
            filtered = "ADF"
            inferred = "adf"
        elif arrival_set == APDF_ARRIVALS:
            filtered = "APDF"
            inferred = "apdf"
        else:
            filtered = "other"
            inferred = "unknown"
    elif mapping == "apdm":
        if arrival_set == APDM_ARRIVALS:
            filtered = "APDF"
            inferred = "apdm"
        elif arrival_set == ALL_PROBE_IDS:
            filtered = "EIF"
            inferred = "apdm_eif"
        else:
            filtered = "other"
            inferred = "unknown"
    else:
        filtered = "unknown"
        inferred = "unknown"
    expected_arr = expected_arrivals(expected_profile)
    mismatches: list[str] = []
    if inferred != expected_profile:
        mismatches.append(f"inferred={inferred} != expected={expected_profile}")
    if mapping != spec["mapping"]:
        mismatches.append(f"mapping={mapping} != expected={spec['mapping']}")
    if filtered != spec["filtering"]:
        mismatches.append(f"filtering={filtered} != expected={spec['filtering']}")
    if translated != spec["translated"]:
        mismatches.append(f"translated={translated} != expected={spec['translated']}")
    if arrival_set != expected_arr:
        mismatches.append(
            f"arrivals={sorted(arrival_set)} != expected={sorted(expected_arr)}"
        )
    # precise mapped-address expectations
    if expected_profile == "public":
        exp1 = exp2 = (SIDES[side]["pub_host"], local_port)
        if m1 != exp1 or m2 != exp2:
            mismatches.append(f"mapped={m1},{m2} != expected {exp1}")
    elif expected_profile in ("fullcone", "adf", "apdf"):
        exp = (SIDES[side]["pub_ip"], SIDES[side]["eim_port"])
        if m1 != exp or m2 != exp:
            mismatches.append(f"mapped={m1},{m2} != expected {exp}")
    elif expected_profile == "apdm":
        r1 = APDM_RANGES["s1"]
        r2 = APDM_RANGES["s2"]
        ok = (
            m1[0] == SIDES[side]["pub_ip"]
            and m2[0] == SIDES[side]["pub_ip"]
            and r1[0] <= m1[1] <= r1[1]
            and r2[0] <= m2[1] <= r2[1]
            and m1[1] != m2[1]
        )
        if not ok:
            mismatches.append(
                f"mapped={m1},{m2} not in APDM ranges {r1}/{r2} or ports equal"
            )
    return {
        "side": side,
        "profile": expected_profile,
        "expected": {
            "nat": spec["nat"],
            "filter": spec["filter"],
            "mapping": spec["mapping"],
            "filtering": spec["filtering"],
            "translated": spec["translated"],
            "arrivals": sorted(expected_arr),
            "desc": spec["desc"],
        },
        "observed": {
            "mapped_1": list(m1),
            "mapped_2": list(m2),
            "mapping": mapping,
            "filtering": filtered,
            "translated": translated,
            "inferred_profile": inferred,
            "arrivals": arrivals,
        },
        "probe_matrix": {
            "p1_s1_main_to_M1": "p1" in arrival_set,
            "p2_s1_alt_to_M1": "p2" in arrival_set,
            "p3_s1_main_to_M2": "p3" in arrival_set,
            "p4_s3_main_to_M1": "p4" in arrival_set,
            "p5_s2_main_to_M2": "p5" in arrival_set,
            "p6_s2_alt_to_M2": "p6" in arrival_set,
            "p7_s2_main_to_M1": "p7" in arrival_set,
            "p8_s3_main_to_M2": "p8" in arrival_set,
        },
        "match": not mismatches,
        "mismatches": mismatches,
        "stun_rtt_ms": client_out.get("stun_rtt_ms"),
        "error": client_out.get("error"),
    }


def _wait_for_file(path: Path, timeout: float, proc: subprocess.Popen | None = None) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if path.exists():
            return True
        if proc is not None and proc.poll() is not None:
            return path.exists()
        time.sleep(0.01)
    return path.exists()


def run_classification(
    *,
    out_dir: Path,
    raw_root: Path,
    work_dir: Path,
    python: str,
    script_path: str,
    infra: dict[str, Any],
    stun_listen: float = 3.0,
) -> dict[str, Any]:
    raw_root.mkdir(parents=True, exist_ok=True)
    raw_class_dir = raw_root / "classification"
    raw_class_dir.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True, exist_ok=True)
    results: dict[str, dict[str, Any]] = {"A": {}, "B": {}}
    raw_records: list[dict[str, Any]] = []
    nominal_peer = {"A": SIDES["B"]["pub_ip"], "B": SIDES["A"]["pub_ip"]}
    for side in ("A", "B"):
        for profile in PROFILES:
            _cleanup_round_namespaces()
            tag = f"class_{side}_{profile}"
            info = setup_side(side, profile, nominal_peer[side], work_dir, tag=tag)
            shared = work_dir / "classify" / f"{side}_{profile}"
            if shared.exists():
                shutil.rmtree(shared, ignore_errors=True)
            shared.mkdir(parents=True, exist_ok=True)
            out_path = shared / "client_out.json"
            log_path = shared / "client.log"
            cmd = [
                "ip",
                "netns",
                "exec",
                info["ns_client"],
                python,
                script_path,
                "--internal-role",
                "_classify_client",
                "--side",
                side,
                "--local-ip",
                info["local_ip"],
                "--local-port",
                str(info["local_port"]),
                "--stun1",
                STUN_SERVERS[0],
                "--stun2",
                STUN_SERVERS[1],
                "--shared-dir",
                str(shared),
                "--out",
                str(out_path),
                "--listen",
                str(stun_listen),
            ]
            lf = log_path.open("w", encoding="utf-8")
            proc = subprocess.Popen(
                cmd,
                stdout=lf,
                stderr=subprocess.STDOUT,
                env={**os.environ, "PATH": "/usr/sbin:/sbin:/usr/bin:/bin:" + os.environ.get("PATH", "")},
            )
            ready_path = shared / f"ready_{side}.json"
            ready = _wait_for_file(ready_path, 10.0, proc)
            ready_obj = _read_json(ready_path, {}) if ready else {}
            batch = f"{side}_{profile}_{int(time.time() * 1000)}"
            node_sent: dict[str, Any] = {}
            if ready:
                m1 = ready_obj.get("mapped_1") or ["", 0]
                m2 = ready_obj.get("mapped_2") or ["", 0]
                targets = {"M1": m1, "M2": m2}
                per_node: dict[str, list[dict[str, Any]]] = {"s1": [], "s2": [], "s3": []}
                for pid, node, kind, tgt in PROBE_PLAN:
                    t = targets[tgt]
                    per_node[node].append(
                        {
                            "id": pid,
                            "kind": kind,
                            "target_ip": t[0],
                            "target_port": int(t[1]),
                        }
                    )
                for node, sends in per_node.items():
                    ctrl = infra["ctrl_root"] / node
                    _atomic_write_json(
                        ctrl / f"cmd_{batch}.json",
                        {"batch": batch, "node": node, "sends": sends},
                    )
                # wait for nodes to report sends, then for client to finish
                for node in per_node:
                    sent_path = infra["ctrl_root"] / node / f"sent_{batch}.json"
                    _wait_for_file(sent_path, 3.0)
                    node_sent[node] = _read_json(sent_path, {})
            try:
                proc.wait(timeout=stun_listen + 12.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2.0)
            lf.close()
            client_out = _read_json(out_path, {})
            if not client_out:
                client_out = {
                    "side": side,
                    "local_ip": info["local_ip"],
                    "local_port": info["local_port"],
                    "mapped_1": None,
                    "mapped_2": None,
                    "arrivals": [],
                    "error": f"classification client produced no output; log={log_path.name}",
                }
            analysis = analyze_classification(profile, client_out, info)
            raw_rec = {
                "side": side,
                "profile": profile,
                "tag": tag,
                "info": {
                    "local_ip": info["local_ip"],
                    "local_port": info["local_port"],
                    "client_public_ip": info["client_public_ip"],
                    "peer_public_ip_nominal": nominal_peer[side],
                    "nft_ruleset": info.get("nft_ruleset", ""),
                },
                "client_out": client_out,
                "node_sent": node_sent,
                "analysis": analysis,
                "t": _now_iso(),
            }
            _atomic_write_json(raw_class_dir / f"{side}_{profile}.json", raw_rec)
            raw_records.append(raw_rec)
            results[side][profile] = analysis
            _cleanup_round_namespaces()
            print(
                f"[classify] {side}/{profile}: mapped={client_out.get('mapped_1')},{client_out.get('mapped_2')} "
                f"arrivals={analysis['observed']['arrivals']} -> {analysis['observed']['inferred_profile']}"
                f"/{analysis['observed']['mapping']}/{analysis['observed']['filtering']} "
                f"match={analysis['match']}",
                flush=True,
            )
    summary = []
    for side in ("A", "B"):
        for profile in PROFILES:
            a = results[side][profile]
            summary.append(
                {
                    "side": side,
                    "profile": profile,
                    "match": a["match"],
                    "observed": a["observed"],
                    "mismatches": a["mismatches"],
                }
            )
    out = {
        "exp_id": EXP_ID,
        "kind": "nat_classification",
        "harness_version": HARNESS_VERSION,
        "generated_at": _now_iso(),
        "testbed": {
            "public_bridge_net": PUBLIC_NET,
            "stun_servers": STUN_SERVERS,
            "stun_probe_nodes": {
                k: {"ip": v["ip"], "port": v["port"], "alt_port": v["alt"]}
                for k, v in STUN_NODES.items()
            },
            "profiles": PROFILE_SPEC,
            "note": "IPs are testbed addresses; archive copy uses placeholders (see PROTOCOL.md).",
        },
        "results": results,
        "summary": summary,
        "all_match": all(x["match"] for x in summary),
        "method": {
            "mapping": "two STUN Binding requests from the same client socket (s1:3478, s2:3478); equal mapped ip:port => EIM, different ports => APDM",
            "filtering": "after the two STUN queries, 8 probe datagrams target the mapped address(es): p1 s1:3478->M1, p2 s1:3479->M1, p3 s1:3478->M2, p4 s3:3480->M1, p5 s2:3478->M2, p6 s2:3479->M2, p7 s2:3478->M1, p8 s3:3480->M2; s3 is never contacted by the client",
            "public": "mapped ip:port equals the client's own public ip:port (no translation), EIM/EIF",
        },
    }
    archive = sanitize_obj(out)
    _atomic_write_json(out_dir / "nat_classification.json", archive)
    return {"archive": archive, "raw_records": raw_records}


# ---------------------------------------------------------------------------
# Delayed file-channel relay (hop1 = A candidate -> B, hop2 = B candidate -> A)
# ---------------------------------------------------------------------------
class SignalRelay(threading.Thread):
    """Copy FileChannel envelopes between two roots after configurable hops.

    A's FileChannel root is ``root_a`` (writes root_a/A, reads root_a/B);
    B's root is ``root_b`` (writes root_b/B, reads root_b/A).  A relay that
    watches root_a/A and copies to root_b/A (after hop1) plus root_b/B ->
    root_a/B (after hop2) gives a controlled signaling delay without
    changing the production ``FileChannel`` or ``Session`` code.
    """

    def __init__(
        self,
        root_a: Path,
        root_b: Path,
        *,
        hop1: float,
        hop2: float,
        log_path: Path,
    ) -> None:
        super().__init__(name="t03-signal-relay", daemon=True)
        self.root_a = root_a
        self.root_b = root_b
        self.hop1 = float(hop1)
        self.hop2 = float(hop2)
        self.log_path = log_path
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self.events: list[dict[str, Any]] = []
        self._seen: dict[tuple[str, str], dict[str, Any]] = {}
        self._pending: list[dict[str, Any]] = []

    def stop(self) -> None:
        self._stop.set()

    def _scan(self, direction: str) -> None:
        if direction == "a2b":
            src = self.root_a / "A"
            dst_dir = self.root_b / "A"
            delay = self.hop1
        else:
            src = self.root_b / "B"
            dst_dir = self.root_a / "B"
            delay = self.hop2
        try:
            names = sorted(p.name for p in src.glob("*.json"))
        except OSError:
            return
        now = time.monotonic()
        for name in names:
            key = (direction, name)
            if key in self._seen:
                continue
            rec = {
                "key": key,
                "direction": direction,
                "name": name,
                "src": str(src / name),
                "dst": str(dst_dir / name),
                "seen_mono": now,
                "seen_wall": time.time(),
                "due_mono": now + delay,
                "target_delay_s": delay,
            }
            self._seen[key] = rec
            self._pending.append(rec)

    def _deliver(self, rec: dict[str, Any]) -> None:
        dst = Path(rec["dst"])
        src = Path(rec["src"])
        try:
            data = src.read_bytes()
        except OSError:
            return
        dst.parent.mkdir(parents=True, exist_ok=True)
        tmp = dst.with_name(f".{dst.name}.relay.{os.getpid()}.tmp")
        try:
            tmp.write_bytes(data)
            os.chmod(tmp, 0o600)
            os.replace(tmp, dst)
        except OSError:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            return
        now_mono = time.monotonic()
        ev = {
            "direction": rec["direction"],
            "name": rec["name"],
            "seen_wall": round(rec["seen_wall"], 6),
            "delivered_wall": round(time.time(), 6),
            "target_delay_s": round(rec["target_delay_s"], 6),
            "actual_delay_s": round(now_mono - rec["seen_mono"], 6),
        }
        with self._lock:
            self.events.append(ev)

    def run(self) -> None:
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        while not self._stop.is_set():
            self._scan("a2b")
            self._scan("b2a")
            now = time.monotonic()
            remaining: list[dict[str, Any]] = []
            for rec in self._pending:
                if now >= rec["due_mono"]:
                    self._deliver(rec)
                else:
                    remaining.append(rec)
            self._pending = remaining
            time.sleep(0.004)
        # final drain so late files are recorded if both sides already exited
        self._scan("a2b")
        self._scan("b2a")
        for rec in self._pending:
            if time.monotonic() >= rec["due_mono"]:
                self._deliver(rec)
        try:
            self.log_path.write_text(
                "".join(json.dumps(e, ensure_ascii=False) + "\n" for e in self.events),
                encoding="utf-8",
            )
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Round plan / config / remote_probe execution
# ---------------------------------------------------------------------------
PILOT_CELLS = [
    "public_to_public",
    "fullcone_to_fullcone",
    "public_to_adf",
    "public_to_apdm",
    "adf_to_public",
    "adf_to_apdm",
    "apdf_to_apdm",
    "apdm_to_public",
    "apdm_to_apdm",
]

ARM_SHORT = {"S0_serial": "s0", "M1a_early": "m1a", "M1b_one_delivery": "m1b"}


def select_cells(args: argparse.Namespace) -> tuple[list[dict[str, Any]], dict[str, int], bool]:
    """Return (cells, rounds_per_arm_by_cell, is_pilot)."""
    by_name = {c["cell"]: c for c in ALL_CELLS}
    is_pilot = bool(args.pilot)
    if args.cells:
        names = [x.strip() for x in args.cells.split(",") if x.strip()]
    elif is_pilot:
        names = list(PILOT_CELLS)
    else:
        names = [c["cell"] for c in ALL_CELLS]
    bad = [n for n in names if n not in by_name]
    if bad:
        raise SystemExit(f"unknown cells: {bad}; valid={sorted(by_name)}")
    cells = [by_name[n] for n in names]
    per_cell: dict[str, int] = {}
    override = {}
    if args.rounds_by_cell:
        for item in args.rounds_by_cell.split(","):
            if not item.strip():
                continue
            k, _, v = item.partition("=")
            override[k.strip()] = int(v)
    for c in cells:
        name = c["cell"]
        if is_pilot:
            n = 1
        elif args.rounds:
            n = int(args.rounds)
        elif name in override:
            n = override[name]
        else:
            n = 5 if name in KEY_CELLS else 3
        per_cell[name] = n
    return cells, per_cell, is_pilot


def build_plan(
    args: argparse.Namespace,
    cells: list[dict[str, Any]],
    rounds_by_cell: dict[str, int],
    arms: list[str],
    is_pilot: bool,
) -> list[dict[str, Any]]:
    """Build a reproducible, arm-interleaved plan: list of task dicts."""
    order = list(cells)
    if not is_pilot:
        order = _stable_rng("cell-order", args.seed).sample(order, len(order))
    plan: list[dict[str, Any]] = []
    global_idx = 0
    for cell in order:
        name = cell["cell"]
        n = rounds_by_cell[name]
        cell_round = 0
        for r in range(n):
            arm_order = list(arms)
            if not is_pilot:
                _stable_rng("arm-order", args.seed, name, r).shuffle(arm_order)
            for arm in arm_order:
                plan.append(
                    {
                        "round": global_idx,
                        "cell": name,
                        "a": cell["a"],
                        "b": cell["b"],
                        "arm": arm,
                        "arm_round": r,
                        "cell_round": cell_round,
                    }
                )
                global_idx += 1
                cell_round += 1
    return plan


def _clean_p2p_env(extra: dict[str, str]) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("P2P_")}
    env.update(extra)
    env["PATH"] = "/usr/sbin:/sbin:/usr/bin:/bin:" + env.get("PATH", "")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def build_side_cfg(
    *,
    side: str,
    arm: str,
    run_id: str,
    round_idx: int,
    cell: dict[str, Any],
    root_side: Path,
    log_dir: Path,
    psk_b64: str,
    code_commit: str,
    code_digest: str,
) -> dict[str, Any]:
    s = SIDES[side]
    profile = cell["a"] if side == "A" else cell["b"]
    is_m1b = arm == "M1b_one_delivery"
    early = arm in ("M1a_early", "M1b_one_delivery")
    other = "B" if side == "A" else "A"
    advertise = s["pub_host"] if profile == "public" else s["priv_ip"]
    base_grace = 1.5 if is_m1b else 0.0
    return {
        "run_id": run_id,
        "round": round_idx,
        "arm": arm,
        "topology": "vm_netns_matrix",
        "cell": cell["cell"],
        "side": side,
        "role": "initiator" if side == "A" else "responder",
        "name": side,
        "peer": other,
        "port": s["local_port"],
        "host": "0.0.0.0",
        "advertise_host": advertise,
        "log_dir": str(log_dir),
        "psk_b64": psk_b64,
        # session switches (T02 stage-0 new defaults; see T03/PROTOCOL.md)
        "early_probe": early,
        "m1b_optimistic": bool(is_m1b and side == "B"),
        "m1b_grace": base_grace,
        "m1b_grace_max": 2.5,
        "m1b_grace_adaptive": True,
        "m1b_probe_interval": 0.2,
        "early_quic_delay": 0.0,
        "lazy_refresh": False,
        "lease_ttl": 45.0,
        "p1_freshness": 5.0,
        "p1_rate_limit": 0.5,
        "p1_v2": True,
        "responder_listen": 8.0,
        "punch_window": 8.0,
        "punch_interval": 0.2,
        "signal_timeout": 12.0,
        "replay_window": 120.0,
        "stun_servers": list(STUN_SERVERS),
        "stun_timeout": 2.0,
        "apdm_early_exit": True,
        "imap_poll_interval": 0.05,
        "imap_uid_cache": True,
        "imap_baseline": True,
        "keepalive": 0.0,
        "watch_peer_mail": False,
        "quic_handoff": True,
        "quic_identity": True,
        "quic_idle_timeout": 30.0,
        "quic_ping_interval": 0.0,
        "quic_ca_file": "",
        "quic_pin_sha256": "",
        "handoff_timeout": 25.0,
        "message_timeout": 12.0,
        "message_retry_interval": 1.0,
        "linger": 1.5,
        "client_linger": 0.15,
        "file_bytes": 0,
        "session_wall_timeout": 55.0,
        "signal": "file",
        "shared_dir": str(root_side),
        "delete_config": True,
        "code_commit": code_commit,
        "code_digest": code_digest,
        "mailbox_placeholder": "<file-mailbox-A>",
        "peer_mailbox_placeholder": "<file-mailbox-B>",
    }


def _safe_float(v: Any) -> float | None:
    try:
        if v is None or isinstance(v, bool):
            return None
        return float(v)
    except (TypeError, ValueError):
        return None


def _diff(a: Any, b: Any) -> float | None:
    x, y = _safe_float(a), _safe_float(b)
    if x is None or y is None:
        return None
    return round(x - y, 6)


def _p1_totals(raw: dict[str, Any] | None) -> dict[str, int]:
    if not raw:
        return {k: 0 for k in ("sent", "received", "accepted", "echoed", "rejected", "duplicates")}
    out = {k: 0 for k in ("sent", "received", "accepted", "echoed", "rejected", "duplicates")}
    for part in (
        ((raw.get("session") or {}).get("p1_stats") or {}),
        ((raw.get("handoff") or {}).get("p1_stats") or {}),
    ):
        for k in out:
            try:
                out[k] += int(part.get(k, 0) or 0)
            except (TypeError, ValueError):
                pass
    return out


def _session_summary(raw: dict[str, Any] | None) -> dict[str, Any]:
    if not raw:
        return {"missing": True}
    sess = raw.get("session") or {}
    ho = raw.get("handoff") or {}
    m1b = raw.get("m1b") or {}
    return {
        "ok": bool(raw.get("ok")),
        "return_code": sess.get("return_code"),
        "exception": sess.get("exception"),
        "nat_self": sess.get("nat_self"),
        "my_candidates": sess.get("my_candidates"),
        "peer_candidates": sess.get("peer_candidates"),
        "peer_addr": sess.get("peer_addr"),
        "early_used": bool(sess.get("early_used")),
        "m1b_hit": bool(sess.get("m1b_hit")),
        "m1b_fallback": bool(sess.get("m1b_fallback")),
        "m1b_pre_probed": bool(sess.get("m1b_pre_probed")),
        "m1b_fallback_reason": sess.get("m1b_fallback_reason"),
        "m1b_grace_effective": sess.get("m1b_grace_effective"),
        "m1b_pre_elapsed": sess.get("m1b_pre_elapsed"),
        "m1b_hit_via": sess.get("m1b_hit_via"),
        "m1b_quic_initial": bool(sess.get("m1b_quic_initial")),
        "fallback_quic_initial": bool(sess.get("fallback_quic_initial")),
        "stun_rtt_ms": sess.get("stun_rtt_ms"),
        "emails_sent": sess.get("emails_sent"),
        "p1_stats": sess.get("p1_stats"),
        "peer_caps": sess.get("peer_caps"),
        "handoff_ok": bool(ho.get("ok")),
        "handoff_error_code": ho.get("error_code"),
        "handoff_stage": ho.get("stage"),
        "handoff_identity_mode": ho.get("identity_mode"),
        "m1b_block": m1b,
        "failure_stage": raw.get("failure_stage"),
        "error_code": raw.get("error_code"),
        "error": raw.get("error"),
    }


def _extract_stun_maps(raw: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not raw:
        return []
    out: list[dict[str, Any]] = []
    for rec in raw.get("log_events") or []:
        if isinstance(rec, dict) and rec.get("event") == "STUN_OK":
            out.append(
                {
                    "server": rec.get("server"),
                    "mapped": rec.get("mapped"),
                    "rtt_ms": rec.get("rtt_ms"),
                }
            )
    return out


def build_row(
    *,
    task: dict[str, Any],
    cell: dict[str, Any],
    arm: str,
    run_id: str,
    t_start: float,
    t_end: float,
    a_raw: dict[str, Any] | None,
    b_raw: dict[str, Any] | None,
    a_rc: int | None,
    b_rc: int | None,
    a_elapsed: float | None,
    b_elapsed: float | None,
    timed_out: bool,
    timeout_side: str | None,
    relay_events: list[dict[str, Any]],
    hop1_plan: float,
    hop2_plan: float,
    code_commit: str,
    code_digest: str,
    env_meta: dict[str, Any],
    raw_files: list[str],
    pcap_files: list[str] | None = None,
) -> dict[str, Any]:
    """Build one schema-compatible row (raw, unsanitised; caller sanitises)."""
    is_m1b = arm == "M1b_one_delivery"
    is_m1a = arm == "M1a_early"
    a_ok = bool(a_raw and a_raw.get("ok"))
    b_ok = bool(b_raw and b_raw.get("ok"))
    ok = bool(a_ok and b_ok and not timed_out)
    ts_a = dict((a_raw or {}).get("timestamps") or {})
    ts_b = dict((b_raw or {}).get("timestamps") or {})
    sess_a = (a_raw or {}).get("session") or {}
    sess_b = (b_raw or {}).get("session") or {}
    ho_a = (a_raw or {}).get("handoff") or {}
    ho_b = (b_raw or {}).get("handoff") or {}
    a_err = (a_raw or {}).get("error_code")
    b_err = (b_raw or {}).get("error_code")
    a_stage = (a_raw or {}).get("failure_stage")
    b_stage = (b_raw or {}).get("failure_stage")
    if ok:
        error_code = None
        failure_stage = None
        error_detail = None
    elif timed_out:
        error_code = "E_ROUND_TIMEOUT"
        failure_stage = "harness"
        error_detail = f"round wall timeout; side={timeout_side or 'both'}"
    elif not a_raw or not b_raw:
        error_code = "E_PROBE_MISSING"
        failure_stage = "harness"
        error_detail = f"missing result: a={'yes' if a_raw else 'no'} b={'yes' if b_raw else 'no'}"
    elif not a_ok:
        error_code = a_err or "E_UNKNOWN"
        failure_stage = a_stage or "unknown"
        error_detail = (a_raw or {}).get("error")
    else:
        error_code = b_err or "E_UNKNOWN"
        failure_stage = b_stage or "unknown"
        error_detail = (b_raw or {}).get("error")
    a_emails = int(sess_a.get("emails_sent") or 0)
    if a_emails == 0 and a_raw:
        a_emails = int(((a_raw.get("counters") or {}).get("emails_sent")) or 0)
    b_emails = int(sess_b.get("emails_sent") or 0)
    if b_emails == 0 and b_raw:
        b_emails = int(((b_raw.get("counters") or {}).get("emails_sent")) or 0)
    emails_sent = a_emails + b_emails
    early_used = bool(sess_a.get("early_used")) if arm != "S0_serial" else False
    b_pre_probed = bool(sess_b.get("m1b_pre_probed"))
    m1b_hit = bool(is_m1b and sess_b.get("m1b_hit"))
    m1b_fallback = bool(is_m1b and sess_b.get("m1b_fallback"))
    hit_via = str(sess_b.get("m1b_hit_via") or "") if m1b_hit else ""
    early_fallback = bool((is_m1a or is_m1b) and not early_used)
    fallback = bool(m1b_fallback or early_fallback)
    fallback_reason = ""
    if m1b_fallback:
        fallback_reason = str(sess_b.get("m1b_fallback_reason") or "grace_timeout")
    elif early_fallback:
        fallback_reason = "early_probe_filtered" if arm != "S0_serial" else ""
    if arm == "S0_serial":
        m1b_class = "s0_serial"
    elif not ok:
        m1b_class = "failed"
    elif is_m1b:
        if m1b_hit and b_emails == 0 and emails_sent == 1 and a_emails == 1:
            m1b_class = "hit_single"
        elif early_used and m1b_fallback and b_emails >= 1:
            m1b_class = "early_but_fallback"
        elif m1b_fallback and b_emails >= 1:
            m1b_class = "fallback_two"
        elif m1b_hit:
            m1b_class = "hit_single"
        else:
            m1b_class = "other"
    else:  # M1a
        m1b_class = "early_two" if early_used else "fallback_two"
    # timestamps (all on the shared host kernel clock; clock_offset_ms = 0)
    a_bound = _safe_float(ts_a.get("bound"))
    b_bound = _safe_float(ts_b.get("bound"))
    a_sent = _safe_float(ts_a.get("candidate_sent"))
    b_sent = _safe_float(ts_b.get("candidate_sent"))
    a_cand_recv = _safe_float(ts_a.get("candidate_received"))
    b_cand_recv = _safe_float(ts_b.get("candidate_received"))
    a_first_p1 = _safe_float(ts_a.get("first_p1"))
    b_first_p1 = _safe_float(ts_b.get("first_p1"))
    a_punch = _safe_float(ts_a.get("punch_start"))
    b_punch = _safe_float(ts_b.get("punch_start"))
    a_quic_ready = _safe_float(ts_a.get("quic_ready"))
    b_quic_ready = _safe_float(ts_b.get("quic_ready"))
    quic_connected = _safe_float(ts_a.get("handoff_client_connected"))
    b_server_ready = _safe_float(ts_b.get("handoff_server_ready"))
    a_msg_ack = _safe_float(ts_a.get("msg_ack"))
    b_msg_received = _safe_float(ts_b.get("msg_received"))
    b_ack_sent = _safe_float(ts_b.get("ack_sent"))
    b_pre = _safe_float(ts_b.get("m1b_pre_probe"))
    b_hit_t = _safe_float(ts_b.get("m1b_hit"))
    b_fb_t = _safe_float(ts_b.get("m1b_fallback"))
    fallback_decided = _safe_float(ts_b.get("fallback_decided")) or b_fb_t
    e2e_s = _diff(quic_connected, a_bound)
    e2e_msg_s = _diff(a_msg_ack, a_bound)
    conn_no_quic_s = _diff(a_quic_ready, a_bound)
    handoff_to_connected_s = _diff(quic_connected, a_quic_ready)
    hop1_s = _diff(b_cand_recv, a_sent)
    hop2_s = _diff(a_cand_recv, b_sent)
    b_handoff_wait_s = _diff(b_server_ready, (ho_b.get("times") or {}).get("start"))
    grace_duration_s = _diff(b_fb_t, b_pre) if (b_pre is not None and b_fb_t is not None) else None
    grace_effective_s = (
        _safe_float(sess_b.get("m1b_grace_effective")) if is_m1b else (0.0 if arm == "S0_serial" else None)
    )
    pre_probe_elapsed_s = _safe_float(sess_b.get("m1b_pre_elapsed")) if is_m1b else None
    p1_a = _p1_totals(a_raw)
    p1_b = _p1_totals(b_raw)
    p1_total = {k: p1_a[k] + p1_b[k] for k in p1_a}
    p1_wire_est = int(p1_total["sent"] + p1_total["echoed"])
    relay_a2b = [e for e in relay_events if e.get("direction") == "a2b"]
    relay_b2a = [e for e in relay_events if e.get("direction") == "b2a"]
    handoff_a_stats = ho_a.get("message_stats") or {}
    handoff_b_stats = ho_b.get("message_stats") or {}
    msgs_a = int(handoff_a_stats.get("client_hello_sends") or (1 if ho_a.get("ok") else 0))
    msgs_b = int(handoff_b_stats.get("server_ack_sends") or (1 if ho_b.get("ok") else 0))
    hello_retries = int(ho_a.get("hello_retries") or 0)
    ack_retries = int(ho_b.get("ack_retries") or 0)
    stun_maps_a = _extract_stun_maps(a_raw)
    stun_maps_b = _extract_stun_maps(b_raw)
    spec_a = PROFILE_SPEC[cell["a"]]
    spec_b = PROFILE_SPEC[cell["b"]]
    # failure code per side (for the summary/evidence)
    row: dict[str, Any] = {
        "exp_id": EXP_ID,
        "round": int(task["round"]),
        "arm": arm,
        "topology": "vm_netns_matrix",
        "cell": cell["cell"],
        "cell_round": int(task["cell_round"]),
        "arm_round": int(task["arm_round"]),
        "direction": "A_to_B",
        "profile_a": cell["a"],
        "profile_b": cell["b"],
        "role_a": "initiator",
        "role_b": "responder",
        "nat_a": spec_a["nat"],
        "nat_b": spec_b["nat"],
        "filter_a": spec_a["filter"],
        "filter_b": spec_b["filter"],
        "email_a": "<file-mailbox-A>",
        "email_b": "<file-mailbox-B>",
        "run_id": run_id,
        "code_commit": code_commit,
        "code_digest": code_digest,
        "dep_versions": (
            (a_raw or {}).get("versions")
            or (b_raw or {}).get("versions")
            or env_meta.get("dep_versions")
            or {}
        ),
        "harness_version": HARNESS_VERSION,
        "ts_utc": _dt.datetime.fromtimestamp(t_start, _dt.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%S.%f"
        )[:-3] + "Z",
        "ts_epoch": round(t_start, 6),
        "elapsed_s": round(t_end - t_start, 6),
        "clock_offset_ms": 0.0,
        "timestamps": {
            # schema keys (A clock; namespaces share the host kernel clock)
            "a_bound": a_bound,
            "b_bound": b_bound,
            "a_sent": a_sent,
            "b_sent": b_sent,
            "a_peer_ready": a_cand_recv,
            "b_peer_ready": b_cand_recv,
            "a_first_p1": a_first_p1,
            "b_first_p1": b_first_p1,
            "a_punch_start": a_punch,
            "b_punch_start": b_punch,
            "a_quic_ready": a_quic_ready,
            "b_quic_ready": b_quic_ready,
            "quic_connected": quic_connected,
            "file_done": None,
            "fallback_decided": fallback_decided,
            # extras
            "a_early_listen": _safe_float(ts_a.get("early_listen")),
            "a_candidate_received": a_cand_recv,
            "b_candidate_received": b_cand_recv,
            "a_peer_ready_state": _safe_float(ts_a.get("peer_ready_state")),
            "b_peer_ready_state": _safe_float(ts_b.get("peer_ready_state")),
            "b_m1b_pre_probe": b_pre,
            "b_m1b_hit": b_hit_t,
            "b_m1b_fallback": b_fb_t,
            "b_server_ready": b_server_ready,
            "b_msg_received": b_msg_received,
            "b_ack_sent": b_ack_sent,
            "a_msg_ack": a_msg_ack,
        },
        "counters": {
            "msgs_sent_a": msgs_a,
            "msgs_sent_b": msgs_b,
            "p1_sent": p1_total["sent"],
            "p1_received": p1_total["received"],
            "p1_accepted": p1_total["accepted"],
            "p1_echoed": p1_total["echoed"],
            "p1_rejected": p1_total["rejected"],
            "p1_duplicates": p1_total["duplicates"],
            "p1_wire_est": p1_wire_est,
            "emails_sent": emails_sent,
            "emails_sent_a": a_emails,
            "emails_sent_b": b_emails,
            "hello_retries": hello_retries,
            "ack_retries": ack_retries,
            "retries": hello_retries + ack_retries,
            "p1_A": p1_a,
            "p1_B": p1_b,
        },
        "ok": ok,
        "error_code": error_code,
        "failure_stage": failure_stage,
        "error": error_detail,
        "a_ok": a_ok,
        "b_ok": b_ok,
        "a_error_code": a_err,
        "b_error_code": b_err,
        "a_failure_stage": a_stage,
        "b_failure_stage": b_stage,
        "emails_sent": emails_sent,
        "early_used": early_used,
        "early_fallback": early_fallback,
        "m1b_hit": m1b_hit,
        "m1b_fallback": m1b_fallback,
        "m1b_pre_probed": b_pre_probed,
        "m1b_hit_via": hit_via,
        "m1b_classification": m1b_class,
        "fallback": fallback,
        "fallback_reason": fallback_reason,
        "e2e_s": e2e_s,
        "e2e_quic_s": e2e_s,
        "e2e_msg_s": e2e_msg_s,
        "conn_no_quic_s": conn_no_quic_s,
        "hop1_s": hop1_s,
        "hop2_s": hop2_s,
        "grace_effective_s": grace_effective_s,
        "p1_wire_est": p1_wire_est,
        "p1_stats": {"total": p1_total, "A": p1_a, "B": p1_b, "wire_est": p1_wire_est},
        "derived": {
            "hop1_s": hop1_s,
            "hop2_s": hop2_s,
            "e2e_s": e2e_s,
            "e2e_quic_s": e2e_s,
            "e2e_msg_s": e2e_msg_s,
            "conn_no_quic_s": conn_no_quic_s,
            "handoff_to_connected_s": handoff_to_connected_s,
            "b_handoff_wait_s": b_handoff_wait_s,
            "grace_effective_s": grace_effective_s,
            "grace_duration_s": grace_duration_s,
            "pre_probe_elapsed_s": pre_probe_elapsed_s,
            "m1b_hit": m1b_hit,
            "m1b_fallback": m1b_fallback,
            "m1b_hit_via": hit_via,
            "m1b_classification": m1b_class,
            "early_used": early_used,
            "early_fallback": early_fallback,
            "p1_wire_est": p1_wire_est,
            "planned_hop1_s": round(hop1_plan, 6),
            "planned_hop2_s": round(hop2_plan, 6),
            "relay_hop1_actual_s": [e.get("actual_delay_s") for e in relay_a2b],
            "relay_hop2_actual_s": [e.get("actual_delay_s") for e in relay_b2a],
            "stun_map_a": stun_maps_a,
            "stun_map_b": stun_maps_b,
            "a_elapsed_s": a_elapsed,
            "b_elapsed_s": b_elapsed,
            "a_rc": a_rc,
            "b_rc": b_rc,
            "timed_out": timed_out,
            "timeout_side": timeout_side,
        },
        "a_session": _session_summary(a_raw),
        "b_session": _session_summary(b_raw),
        "a_handoff": {
            "ok": bool(ho_a.get("ok")),
            "stage": ho_a.get("stage"),
            "error_code": ho_a.get("error_code"),
            "handshake_s": ho_a.get("handshake_s"),
            "msg_rtt_s": ho_a.get("msg_rtt_s"),
            "hello_retries": ho_a.get("hello_retries"),
            "ack_retries": ho_a.get("ack_retries"),
            "spki_pin_verified": ho_a.get("spki_pin_verified"),
            "identity_mode": ho_a.get("identity_mode"),
        },
        "b_handoff": {
            "ok": bool(ho_b.get("ok")),
            "stage": ho_b.get("stage"),
            "error_code": ho_b.get("error_code"),
            "handshake_s": ho_b.get("handshake_s"),
            "hello_retries": ho_b.get("hello_retries"),
            "ack_retries": ho_b.get("ack_retries"),
            "spki_pin_verified": ho_b.get("spki_pin_verified"),
            "identity_mode": ho_b.get("identity_mode"),
        },
        "raw_files": raw_files,
        "pcap_files": pcap_files or [],
        "notes": "",
    }
    note = [
        f"A={cell['a']} B={cell['b']}",
        f"early={int(early_used)}",
        f"hit={int(m1b_hit)}" + (f"({hit_via})" if hit_via else ""),
        f"fallback={int(m1b_fallback or early_fallback)}",
        f"emails={emails_sent}",
    ]
    if e2e_s is not None:
        note.append(f"A_connected={e2e_s:.3f}s")
    if error_code:
        note.append(f"err={error_code}")
    row["notes"] = "; ".join(note)
    return row


# ---------------------------------------------------------------------------
# Code identity (matches the digests recorded for stage-0 deployment)
# ---------------------------------------------------------------------------
def compute_code_identity(stray_root: Path) -> dict[str, Any]:
    def sha_file(p: Path) -> str:
        h = hashlib.sha256()
        with p.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()

    p2p_dir = stray_root / "p2p"
    p2p_files = sorted(
        p.relative_to(stray_root).as_posix()
        for p in p2p_dir.rglob("*.py")
        if "__pycache__" not in p.parts
    )
    # Deployment-style digest over p2p/ (same algorithm as run_campaign.py:
    # sha256(relpath + "\0" + sha256(file_bytes)) for sorted relative paths).
    h = hashlib.sha256()
    file_hashes: dict[str, str] = {}
    for rel in p2p_files:
        digest = sha_file(stray_root / rel)
        file_hashes[rel] = digest
        h.update(rel.encode("utf-8") + b"\x00")
        h.update(bytes.fromhex(digest))
    p2p_digest = h.hexdigest()
    rp = stray_root / "experiments" / "b1" / "remote_probe.py"
    rp_sha = sha_file(rp) if rp.exists() else ""
    return {
        "stray_root": str(stray_root),
        "p2p_files": len(p2p_files),
        "p2p_digest": p2p_digest,
        "p2p_digest_short": p2p_digest[:12],
        "remote_probe_sha256": rp_sha,
        "remote_probe_sha256_short": rp_sha[:12],
        "file_hashes": file_hashes,
    }


# ---------------------------------------------------------------------------
# One round: netns setup -> remote_probe A/B -> relay -> row + raw files
# ---------------------------------------------------------------------------
def _tail_text(path: Path, limit: int = 1200) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")[-limit:]
    except OSError:
        return ""


def _stop_proc(proc: subprocess.Popen | None, sig: int = signal.SIGTERM) -> None:
    if proc is None:
        return
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, sig)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.terminate()
        except OSError:
            pass


def _wait_proc(proc: subprocess.Popen | None, timeout: float = 3.0) -> None:
    if proc is None:
        return
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        _stop_proc(proc, signal.SIGKILL)
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            pass


def collect_net_debug(net: dict[str, Any]) -> dict[str, Any]:
    """Snapshot per-side neighbours/routes/nft counters before teardown."""
    out: dict[str, Any] = {}
    for side in ("A", "B"):
        info = net.get(side.lower()) or {}
        ns = info.get("ns_client") or ""
        router = info.get("ns_router") or ""
        d: dict[str, Any] = {
            "profile": info.get("profile"),
            "local_ip": info.get("local_ip"),
            "peer_public_ip": info.get("peer_pub"),
        }
        if ns:
            d["client_links"] = _ns_exec(ns, ["ip", "-s", "link", "show"], check=False).stdout
            d["client_neigh"] = _ns_exec(ns, ["ip", "neigh", "show"], check=False).stdout
            d["client_routes"] = _ns_exec(ns, ["ip", "route", "show"], check=False).stdout
        if router:
            d["router_ruleset"] = _ns_exec(router, ["nft", "list", "ruleset"], check=False).stdout
            d["router_neigh"] = _ns_exec(router, ["ip", "neigh", "show"], check=False).stdout
            d["router_routes"] = _ns_exec(router, ["ip", "route", "show"], check=False).stdout
            cp = _ns_exec(router, ["cat", "/proc/net/nf_conntrack"], check=False)
            if cp.returncode == 0:
                d["router_conntrack"] = cp.stdout
        out[side] = d
    return out


def run_one_round(
    *,
    args: argparse.Namespace,
    infra: dict[str, Any],
    cell: dict[str, Any],
    task: dict[str, Any],
    out_dir: Path,
    raw_root: Path,
    work_dir: Path,
    code_identity: dict[str, Any],
    env_meta: dict[str, Any],
    code_commit: str,
    code_digest: str,
) -> dict[str, Any]:
    arm = str(task["arm"])
    arm_short = ARM_SHORT.get(arm, "other")
    run_id = f"r{int(task['round']):03d}-{cell['cell']}-{arm_short}-{int(time.time() * 1000)}"
    raw_round_dir = raw_root / run_id
    raw_round_dir.mkdir(parents=True, exist_ok=True)
    logs_a = raw_round_dir / "logs-A"
    logs_b = raw_round_dir / "logs-B"
    logs_a.mkdir(parents=True, exist_ok=True)
    logs_b.mkdir(parents=True, exist_ok=True)
    sig_root_a = raw_round_dir / "signal" / "rootA"
    sig_root_b = raw_round_dir / "signal" / "rootB"
    for d in (sig_root_a / "A", sig_root_a / "B", sig_root_b / "A", sig_root_b / "B"):
        d.mkdir(parents=True, exist_ok=True)
    # planned hop delays: jitter keyed by (cell, arm_round) so S0/M1a/M1b
    # at the same arm_round share the same signaling delay.
    rng = _stable_rng("hops", args.seed, cell["cell"], int(task["arm_round"]))
    hop1_plan = max(0.0, float(args.hop1) + rng.uniform(0.0, max(0.0, float(args.hop_jitter))))
    hop2_plan = max(0.0, float(args.hop2) + rng.uniform(0.0, max(0.0, float(args.hop_jitter))))
    psk = secrets.token_bytes(32)
    psk_b64 = base64.b64encode(psk).decode("ascii")
    t_start = time.time()
    relay: SignalRelay | None = None
    proc_a = proc_b = None
    pcap_procs: list[tuple[subprocess.Popen, Path, str]] = []
    a_raw: dict[str, Any] | None = None
    b_raw: dict[str, Any] | None = None
    a_rc = b_rc = None
    a_elapsed = b_elapsed = None
    timed_out = False
    timeout_side: str | None = None
    err_note = ""
    res_paths: dict[str, Path] = {}
    stdout_paths: dict[str, Path] = {}
    pcap_files: list[str] = []
    nft_hashes: dict[str, Any] = {}
    stun_maps: dict[str, Any] = {}
    net: dict[str, Any] | None = None
    net_debug: dict[str, Any] = {}
    pre_ok = True
    try:
        net = setup_round_netns(cell, work_dir)
        nft_hashes = {
            "A": (net["a"].get("nft_ruleset_sha256") or ""),
            "B": (net["b"].get("nft_ruleset_sha256") or ""),
        }
        psk_a = psk_b64
        cfg_a = build_side_cfg(
            side="A",
            arm=arm,
            run_id=run_id,
            round_idx=int(task["round"]),
            cell=cell,
            root_side=sig_root_a,
            log_dir=logs_a,
            psk_b64=psk_a,
            code_commit=code_commit,
            code_digest=code_digest,
        )
        cfg_b = build_side_cfg(
            side="B",
            arm=arm,
            run_id=run_id,
            round_idx=int(task["round"]),
            cell=cell,
            root_side=sig_root_b,
            log_dir=logs_b,
            psk_b64=psk_b64,
            code_commit=code_commit,
            code_digest=code_digest,
        )
        cfg_path_a = raw_round_dir / "cfg_A.json"
        cfg_path_b = raw_round_dir / "cfg_B.json"
        _atomic_write_json(cfg_path_a, cfg_a, mode=0o600)
        _atomic_write_json(cfg_path_b, cfg_b, mode=0o600)
        relay = SignalRelay(
            sig_root_a,
            sig_root_b,
            hop1=hop1_plan,
            hop2=hop2_plan,
            log_path=raw_round_dir / "relay.jsonl",
        )
        relay.start()
        # optional pcap capture inside each client namespace
        if args.pcap:
            for side, ns, iface in (
                ("A", net["a"]["ns_client"], SIDES["A"]["if_client"]),
                ("B", net["b"]["ns_client"], SIDES["B"]["if_client"]),
            ):
                pcap_path = raw_round_dir / f"pcap-{side}.pcap"
                err_path = raw_round_dir / f"pcap-{side}.err"
                cmd = [
                    "ip",
                    "netns",
                    "exec",
                    ns,
                    "tcpdump",
                    "-i",
                    iface,
                    "-n",
                    "-s0",
                    "-U",
                    "-w",
                    str(pcap_path),
                    "udp",
                ]
                try:
                    pf = err_path.open("w", encoding="utf-8")
                    pp = subprocess.Popen(
                        cmd,
                        stdout=pf,
                        stderr=subprocess.STDOUT,
                        start_new_session=True,
                        env=_clean_p2p_env({}),
                    )
                    pcap_procs.append((pp, pcap_path, side))
                    pcap_files.append(f"{run_id}/pcap-{side}.pcap")
                except OSError as exc:  # noqa: BLE001
                    err_note += f"pcap_{side}_failed:{exc};"
            time.sleep(0.1)

        def launch(side: str, cfg_path: Path, log_dir: Path, ns: str) -> tuple[subprocess.Popen, Path, Path]:
            res_path = raw_round_dir / f"result_{side}.json"
            stdout_path = log_dir / "stdout.log"
            stderr_path = log_dir / "stderr.log"
            cmd = [
                "ip",
                "netns",
                "exec",
                ns,
                args.python,
                str(Path(args.stray_root) / "experiments" / "b1" / "remote_probe.py"),
                "--config",
                str(cfg_path),
                "--out",
                str(res_path),
            ]
            env = _clean_p2p_env(
                {"PYTHONPATH": str(args.stray_root), "HOME": str(Path.home())}
            )
            sf = stdout_path.open("w", encoding="utf-8")
            ef = stderr_path.open("w", encoding="utf-8")
            p = subprocess.Popen(
                cmd,
                stdout=sf,
                stderr=ef,
                env=env,
                start_new_session=True,
            )
            # keep file handles alive via closure on p
            p._t03_files = (sf, ef)  # type: ignore[attr-defined]
            return p, res_path, stdout_path

        # B starts first (responder binds before A's candidate arrives), then A.
        proc_b, res_b, stdout_b = launch("B", cfg_path_b, logs_b, net["b"]["ns_client"])
        res_paths["B"] = res_b
        stdout_paths["B"] = stdout_b
        time.sleep(0.15)
        proc_a, res_a, stdout_a = launch("A", cfg_path_a, logs_a, net["a"]["ns_client"])
        res_paths["A"] = res_a
        stdout_paths["A"] = stdout_a
        deadline = time.monotonic() + float(args.round_timeout)
        while time.monotonic() < deadline:
            if proc_a.poll() is not None and proc_b.poll() is not None:
                break
            time.sleep(0.02)
        if proc_a.poll() is None or proc_b.poll() is None:
            timed_out = True
            running = [s for s, p in (("A", proc_a), ("B", proc_b)) if p.poll() is None]
            timeout_side = ",".join(running)
            _stop_proc(proc_a, signal.SIGTERM)
            _stop_proc(proc_b, signal.SIGTERM)
            time.sleep(0.3)
            _stop_proc(proc_a, signal.SIGKILL)
            _stop_proc(proc_b, signal.SIGKILL)
        _wait_proc(proc_a, 5.0)
        _wait_proc(proc_b, 5.0)
        a_rc = proc_a.returncode
        b_rc = proc_b.returncode
        # allow late relay copies to be recorded, then stop relay
        time.sleep(0.08)
        if relay is not None:
            relay.stop()
            relay.join(timeout=2.0)
        # collect results (fall back to last stdout JSON line if --out missing)
        for side, path, spath in (
            ("A", res_paths.get("A"), stdout_paths.get("A")),
            ("B", res_paths.get("B"), stdout_paths.get("B")),
        ):
            raw = _read_json(path, None) if path else None
            if raw is None and spath and spath.exists():
                for line in reversed(spath.read_text(encoding="utf-8", errors="replace").splitlines()):
                    line = line.strip()
                    if line.startswith("{") and line.endswith("}"):
                        try:
                            cand = json.loads(line)
                        except ValueError:
                            continue
                        if isinstance(cand, dict) and cand.get("probe") == "remote_probe":
                            raw = cand
                            break
            if side == "A":
                a_raw = raw
                a_elapsed = _safe_float((raw or {}).get("elapsed_s"))
                if path:
                    a_elapsed = a_elapsed if a_elapsed is not None else None
            else:
                b_raw = raw
                b_elapsed = _safe_float((raw or {}).get("elapsed_s"))
        # stop pcap captures
        for pp, path, side in pcap_procs:
            _stop_proc(pp, signal.SIGINT)
            _wait_proc(pp, 2.0)
            if not path.exists() or path.stat().st_size == 0:
                pcap_files = [x for x in pcap_files if not x.endswith(f"pcap-{side}.pcap")]
    except Exception as exc:  # noqa: BLE001
        pre_ok = False
        err_note += f"{type(exc).__name__}: {exc};"
        if relay is not None:
            try:
                relay.stop()
                relay.join(timeout=1.0)
            except Exception:  # noqa: BLE001
                pass
        for pp, _path, _side in pcap_procs:
            _stop_proc(pp, signal.SIGKILL)
            _wait_proc(pp, 1.0)
        _stop_proc(proc_a, signal.SIGKILL)
        _stop_proc(proc_b, signal.SIGKILL)
        _wait_proc(proc_a, 2.0)
        _wait_proc(proc_b, 2.0)
    finally:
        if net is not None:
            try:
                net_debug = collect_net_debug(net)
                _atomic_write_json(raw_round_dir / "net_debug.json", net_debug)
            except Exception:  # noqa: BLE001
                net_debug = {}
        _cleanup_round_namespaces()
        for cfgp in (raw_round_dir / "cfg_A.json", raw_round_dir / "cfg_B.json"):
            try:
                cfgp.unlink(missing_ok=True)
            except OSError:
                pass
        # close captured stdout/stderr handles
        for p in (proc_a, proc_b):
            files = getattr(p, "_t03_files", None) if p is not None else None
            if files:
                for fh in files:
                    try:
                        fh.close()
                    except OSError:
                        pass
    relay_events = list(relay.events) if relay is not None else []
    t_end = time.time()
    # raw row (unsanitised)
    raw_row = build_row(
        task=task,
        cell=cell,
        arm=arm,
        run_id=run_id,
        t_start=t_start,
        t_end=t_end,
        a_raw=a_raw,
        b_raw=b_raw,
        a_rc=a_rc,
        b_rc=b_rc,
        a_elapsed=a_elapsed,
        b_elapsed=b_elapsed,
        timed_out=timed_out,
        timeout_side=timeout_side,
        relay_events=relay_events,
        hop1_plan=hop1_plan,
        hop2_plan=hop2_plan,
        code_commit=code_commit,
        code_digest=code_digest,
        env_meta=env_meta,
        raw_files=[
            f"{run_id}/A_events.json",
            f"{run_id}/B_events.json",
            f"{run_id}/meta.json",
        ]
        + pcap_files,
        pcap_files=pcap_files,
    )
    if not pre_ok:
        raw_row.update(
            ok=False,
            error_code="E_NETNS_HARNESS",
            failure_stage="harness",
            error=err_note or "netns/harness setup failed",
            notes=(raw_row.get("notes") or "") + f"; harness={err_note}",
        )
    # ---- meta (raw + archive) -------------------------------------------
    relay_summary = relay_events
    meta = {
        "run_id": run_id,
        "round": int(task["round"]),
        "arm": arm,
        "cell": cell["cell"],
        "profile_a": cell["a"],
        "profile_b": cell["b"],
        "started_at": raw_row["ts_utc"],
        "elapsed_s": raw_row["elapsed_s"],
        "hop1_plan_s": round(hop1_plan, 6),
        "hop2_plan_s": round(hop2_plan, 6),
        "nft_ruleset_sha256": nft_hashes,
        "relay_events": relay_summary,
        "a_rc": a_rc,
        "b_rc": b_rc,
        "a_elapsed_s": a_elapsed,
        "b_elapsed_s": b_elapsed,
        "timed_out": timed_out,
        "timeout_side": timeout_side,
        "harness_error": err_note,
        "raw_files": raw_row.get("raw_files"),
        "net_debug": net_debug,
    }
    _atomic_write_json(raw_round_dir / "meta.json", meta)
    # persist raw results (<raw-archive> only)
    if a_raw is not None:
        _atomic_write_json(raw_round_dir / "result_A.json", a_raw)
    if b_raw is not None:
        _atomic_write_json(raw_round_dir / "result_B.json", b_raw)
    # remove duplicate stdout logs when --out succeeded (keep stderr for audit)
    for side, spath in stdout_paths.items():
        raw_obj = a_raw if side == "A" else b_raw
        if raw_obj is not None and spath.exists():
            try:
                spath.unlink()
            except OSError:
                pass
    # archive raw (sanitized)
    arch_raw_dir = out_dir / "raw" / run_id
    arch_raw_dir.mkdir(parents=True, exist_ok=True)
    if a_raw is not None:
        _atomic_write_json(arch_raw_dir / "A_events.json", sanitize_obj(a_raw))
    else:
        _atomic_write_json(
            arch_raw_dir / "A_events.json",
            {"missing": True, "rc": a_rc, "stderr_tail": sanitize_text(_tail_text(logs_a / "stderr.log"))},
        )
    if b_raw is not None:
        _atomic_write_json(arch_raw_dir / "B_events.json", sanitize_obj(b_raw))
    else:
        _atomic_write_json(
            arch_raw_dir / "B_events.json",
            {"missing": True, "rc": b_rc, "stderr_tail": sanitize_text(_tail_text(logs_b / "stderr.log"))},
        )
    _atomic_write_json(arch_raw_dir / "meta.json", sanitize_obj(meta))
    # append rows
    sanitized_row = sanitize_obj(raw_row)
    raw_rows_path = raw_root / "rounds_raw.jsonl"
    with raw_rows_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(raw_row, ensure_ascii=False, separators=(",", ":")) + "\n")
    rows_path = out_dir / "nat_matrix_rounds.jsonl"
    with rows_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(sanitized_row, ensure_ascii=False, separators=(",", ":")) + "\n")
    return sanitized_row


def _load_existing_rows(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not path.exists():
        return rows
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except ValueError:
            continue
    return rows


def execute_matrix(
    *,
    args: argparse.Namespace,
    infra: dict[str, Any],
    out_dir: Path,
    raw_root: Path,
    work_dir: Path,
    code_identity: dict[str, Any],
    env_meta: dict[str, Any],
    code_commit: str,
    code_digest: str,
    cls_archive: dict[str, Any] | None,
) -> dict[str, Any]:
    arms = [a.strip() for a in (args.arms or ",".join(ARMS)).split(",") if a.strip()]
    bad_arms = [a for a in arms if a not in ARMS]
    if bad_arms:
        raise SystemExit(f"unsupported arms {bad_arms}; supported={list(ARMS)} (P_parallel is not implemented in b1)")
    cells, rounds_by_cell, is_pilot = select_cells(args)
    plan = build_plan(args, cells, rounds_by_cell, arms, is_pilot)
    rows_path = out_dir / "nat_matrix_rounds.jsonl"
    raw_rows_path = raw_root / "rounds_raw.jsonl"
    existing = _load_existing_rows(rows_path)
    if existing and not args.resume and not args.overwrite:
        raise SystemExit(
            f"{rows_path} already exists ({len(existing)} rows); use --resume to append or --overwrite"
        )
    if args.overwrite:
        for p in (rows_path, raw_rows_path, out_dir / "nat_classification.json"):
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass
        for d in (out_dir / "raw", out_dir / "derived", raw_root / "classification"):
            if d.exists():
                shutil.rmtree(d, ignore_errors=True)
        existing = []
    done = {(r.get("cell"), r.get("arm"), int(r.get("arm_round", -1))) for r in existing}
    rows: list[dict[str, Any]] = list(existing)
    manifest = {
        "exp_id": EXP_ID,
        "harness_version": HARNESS_VERSION,
        "tag": args.tag,
        "seed": args.seed,
        "started_at": _now_iso(),
        "pilot": is_pilot,
        "arms": arms,
        "cells": [c["cell"] for c in cells],
        "rounds_by_cell": rounds_by_cell,
        "planned_tasks": len(plan),
        "existing_rows": len(existing),
        "hop1_s": args.hop1,
        "hop2_s": args.hop2,
        "hop_jitter_s": args.hop_jitter,
        "round_timeout_s": args.round_timeout,
        "code_commit": code_commit,
        "code_digest": code_digest,
        "code_identity": code_identity,
        "env": env_meta,
        "signal_model": {
            "channel": "file",
            "roots": "A writes rootA/A, reads rootA/B; B writes rootB/B, reads rootB/A",
            "relay": "orchestrator copies rootA/A -> rootB/A after hop1, rootB/B -> rootA/B after hop2",
            "hop1_nominal_s": args.hop1,
            "hop2_nominal_s": args.hop2,
            "jitter_s": args.hop_jitter,
            "jitter_seed_key": "(seed, cell, arm_round) shared across arms",
            "imap_poll_interval_s": 0.05,
        },
        "arm_config": {
            "S0_serial": "A/B early_probe=False, m1b_optimistic=False, m1b_grace=0",
            "M1a_early": "A/B early_probe=True, m1b_optimistic=False, m1b_grace=0",
            "M1b_one_delivery": "A early_probe=True; B early_probe=True+m1b_optimistic=True+m1b_grace=1.5 (adaptive cap 2.5), probe 0.2 s",
            "common": {
                "p1_v2": True,
                "p1_freshness": 5.0,
                "p1_rate_limit": 0.5,
                "punch_window": 8.0,
                "responder_listen": 8.0,
                "signal_timeout": 12.0,
                "punch_interval": 0.2,
                "handoff_timeout": 25.0,
                "message_timeout": 12.0,
                "message_retry_interval": 1.0,
                "apdm_early_exit": True,
                "quic_handoff": True,
                "quic_identity": True,
                "lease_ttl": 45.0,
                "imap_poll_interval": 0.05,
                "replay_window": 120.0,
                "stun_servers": STUN_SERVERS,
            },
        },
    }
    _atomic_write_json(out_dir / "t03_run_manifest.json", sanitize_obj(manifest))
    harness_fail_codes = {"E_NETNS_HARNESS", "E_PROBE_MISSING", "E_ROUND_TIMEOUT", "E_HARNESS_EXCEPTION"}
    consec_harness = 0
    stop_reason = ""
    new_rows = 0
    t_matrix_start = time.time()
    for task in plan:
        key = (task["cell"], task["arm"], int(task["arm_round"]))
        if key in done:
            continue
        cell = next(c for c in cells if c["cell"] == task["cell"])
        print(
            f"[round {task['round']:03d}/{len(plan) - 1:03d}] {task['cell']} arm={task['arm']} "
            f"arm_round={task['arm_round']}",
            flush=True,
        )
        row = run_one_round(
            args=args,
            infra=infra,
            cell=cell,
            task=task,
            out_dir=out_dir,
            raw_root=raw_root,
            work_dir=work_dir,
            code_identity=code_identity,
            env_meta=env_meta,
            code_commit=code_commit,
            code_digest=code_digest,
        )
        rows.append(row)
        new_rows += 1
        ec = row.get("error_code")
        print(
            f"    ok={row.get('ok')} err={ec} early={int(bool(row.get('early_used')))} "
            f"hit={int(bool(row.get('m1b_hit')))} fb={int(bool(row.get('m1b_fallback') or row.get('early_fallback')))} "
            f"emails={row.get('emails_sent')} e2e={row.get('e2e_s')} p1={row.get('p1_wire_est')} "
            f"wall={row.get('elapsed_s')}s",
            flush=True,
        )
        if ec in harness_fail_codes or row.get("failure_stage") == "harness":
            consec_harness += 1
        else:
            consec_harness = 0
        if consec_harness >= 3:
            stop_reason = "3 consecutive harness failures"
            break
        if new_rows >= 10 and sum(1 for r in rows if r.get("failure_stage") == "harness") > 0.05 * len(rows):
            stop_reason = "harness failure rate >5%"
            break
    manifest["ended_at"] = _now_iso()
    manifest["matrix_wall_s"] = round(time.time() - t_matrix_start, 3)
    manifest["new_rows"] = new_rows
    manifest["total_rows"] = len(rows)
    manifest["stop_reason"] = stop_reason
    _atomic_write_json(out_dir / "t03_run_manifest.json", sanitize_obj(manifest))
    print(
        f"[matrix] done: rows={len(rows)} new={new_rows} wall={manifest['matrix_wall_s']}s stop={stop_reason or '-'}",
        flush=True,
    )
    return {"rows": rows, "manifest": manifest, "plan": plan}


# ===========================================================================
# Analysis: stats, criteria, acceptance, summary tables
# ===========================================================================
PLACEHOLDER_SIDE = {
    "A": {"pub": "<pub-A>", "nat": "<nat-A-pub>", "priv": "<priv-A>", "port": 40100, "eim": 40000},
    "B": {"pub": "<pub-B>", "nat": "<nat-B-pub>", "priv": "<priv-B>", "port": 40101, "eim": 40001},
}


def wilson(k: int, n: int, z: float = 1.959963984540054) -> list[float] | None:
    if n <= 0:
        return None
    p = k / n
    denom = 1.0 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = (z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / denom
    return [round(max(0.0, center - half), 6), round(min(1.0, center + half), 6)]


def quantile(xs: list[float], p: float) -> float | None:
    vals = sorted(float(x) for x in xs)
    if not vals:
        return None
    if len(vals) == 1:
        return round(vals[0], 6)
    pos = (len(vals) - 1) * p
    lo = int(math.floor(pos))
    hi = min(lo + 1, len(vals) - 1)
    frac = pos - lo
    return round(vals[lo] + (vals[hi] - vals[lo]) * frac, 6)


def summarize_values(xs: list[Any]) -> dict[str, Any]:
    vals = sorted(float(x) for x in xs if x is not None)
    if not vals:
        return {"n": 0, "mean": None, "min": None, "p50": None, "p95": None, "max": None}
    return {
        "n": len(vals),
        "mean": round(sum(vals) / len(vals), 6),
        "min": round(vals[0], 6),
        "p50": quantile(vals, 0.5),
        "p95": quantile(vals, 0.95),
        "max": round(vals[-1], 6),
    }


def _load_inputs(out_dir: Path, raw_root: Path | None = None) -> dict[str, Any]:
    """Load rows/classification/manifest from a run dir or an archive T03 dir."""
    candidates = [
        out_dir / "nat_matrix_rounds.jsonl",
        out_dir / "data" / "nat_matrix_rounds.jsonl",
    ]
    rows_path = next((p for p in candidates if p.exists()), None)
    rows = _load_existing_rows(rows_path) if rows_path else []
    cls_candidates = [
        out_dir / "nat_classification.json",
        out_dir / "data" / "nat_classification.json",
    ]
    cls_path = next((p for p in cls_candidates if p.exists()), None)
    classification = _read_json(cls_path, None) if cls_path else None
    man_candidates = [
        out_dir / "t03_run_manifest.json",
        out_dir / "data" / "t03_run_manifest.json",
        out_dir / "derived" / "t03_run_manifest.json",
    ]
    manifest = None
    for p in man_candidates:
        if p.exists():
            manifest = _read_json(p, None)
            if manifest:
                break
    raw_meta: dict[str, Any] = {}
    for base in [p for p in (out_dir / "raw",) if p.exists()]:
        for run_dir in sorted(base.glob("*")):
            mp = run_dir / "meta.json"
            if mp.exists():
                meta = _read_json(mp, None)
                if isinstance(meta, dict):
                    raw_meta[str(meta.get("run_id") or run_dir.name)] = meta
    return {
        "rows": rows,
        "rows_path": str(rows_path) if rows_path else "",
        "classification": classification,
        "manifest": manifest or {},
        "raw_meta": raw_meta,
    }


def _expected_counts(manifest: dict[str, Any], rows: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    """Expected attempts per cell/arm (from manifest, else pre-registered plan)."""
    arms = list(manifest.get("arms") or ARMS)
    rounds_by_cell = manifest.get("rounds_by_cell") or {}
    out: dict[str, dict[str, int]] = {}
    if rounds_by_cell:
        for cell, n in rounds_by_cell.items():
            out[str(cell)] = {a: int(n) for a in arms}
        return out
    cells = sorted({str(r.get("cell")) for r in rows if r.get("cell")})
    for cell in cells:
        n = 5 if cell in KEY_CELLS else 3
        out[cell] = {a: n for a in arms}
    return out


def schema_check(rows: list[dict[str, Any]], manifest: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    if not rows:
        errors.append("no rows")
    seen_keys: set[tuple[str, str, int]] = set()
    seen_rounds: set[int] = set()
    for i, row in enumerate(rows):
        rid = row.get("run_id") or f"row{i}"
        for key in REQUIRED_FIELDS:
            if key not in row:
                errors.append(f"{rid}: missing required field {key}")
        if row.get("exp_id") != EXP_ID:
            errors.append(f"{rid}: exp_id={row.get('exp_id')!r}")
        if row.get("arm") not in SCHEMA_ARM_ENUM:
            errors.append(f"{rid}: arm {row.get('arm')!r} not in schema enum")
        if not isinstance(row.get("ok"), bool):
            errors.append(f"{rid}: ok is not bool")
        if not isinstance(row.get("timestamps"), dict):
            errors.append(f"{rid}: timestamps not object")
        if not isinstance(row.get("counters"), dict):
            errors.append(f"{rid}: counters not object")
        if not isinstance(row.get("derived"), dict):
            errors.append(f"{rid}: derived not object")
        ts = str(row.get("ts_utc") or "")
        if not re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", ts):
            errors.append(f"{rid}: ts_utc not ISO8601: {ts!r}")
        for key in ("emails_sent", "p1_wire_est", "round"):
            if not isinstance(row.get(key), int):
                errors.append(f"{rid}: {key} must be int")
        try:
            key = (str(row.get("cell")), str(row.get("arm")), int(row.get("arm_round")))
        except (TypeError, ValueError):
            errors.append(f"{rid}: bad cell/arm_round")
            continue
        if key in seen_keys:
            errors.append(f"{rid}: duplicate (cell, arm, arm_round)={key}")
        seen_keys.add(key)
        try:
            rnd = int(row.get("round"))
            if rnd in seen_rounds:
                errors.append(f"{rid}: duplicate global round {rnd}")
            seen_rounds.add(rnd)
        except (TypeError, ValueError):
            pass
    expected = _expected_counts(manifest, rows)
    actual: dict[str, dict[str, int]] = {}
    for row in rows:
        cell = str(row.get("cell"))
        arm = str(row.get("arm"))
        actual.setdefault(cell, {}).setdefault(arm, 0)
        actual[cell][arm] += 1
    planned_total = sum(sum(d.values()) for d in expected.values())
    for cell, arm_counts in expected.items():
        for arm, n in arm_counts.items():
            got = actual.get(cell, {}).get(arm, 0)
            if got != n:
                errors.append(f"attempt count mismatch: {cell}/{arm}: got {got}, expected {n}")
    n = len(rows)
    if n and seen_rounds != set(range(n)):
        errors.append(f"global rounds are not exactly 0..{n - 1}")
    return {
        "pass": not errors,
        "errors": errors[:80],
        "n_rows": n,
        "planned_total": planned_total,
        "attempts_complete": not any("attempt count mismatch" in e for e in errors),
        "expected_by_cell_arm": expected,
        "actual_by_cell_arm": actual,
    }


def _ranges_ok(port: int, lo: int, hi: int) -> bool:
    return lo <= int(port) <= hi


def check_row_mapping(row: dict[str, Any]) -> tuple[bool, list[str]]:
    """Check per-round STUN mapping evidence against both profiles."""
    reasons: list[str] = []

    def own_check(side: str, profile: str) -> None:
        ph = PLACEHOLDER_SIDE[side]
        sess = row.get(f"{side.lower()}_session") or {}
        if not sess or sess.get("missing"):
            reasons.append(f"{side}: missing session snapshot")
            return
        cands = sess.get("my_candidates") or []
        nat_self = str(sess.get("nat_self") or "")
        smap = (row.get("derived") or {}).get(f"stun_map_{side.lower()}") or []
        hosts = [c for c in cands if c.get("kind") == "host"]
        srflx = [c for c in cands if c.get("kind") == "srflx"]
        mapped = [str(e.get("mapped") or "") for e in smap]
        if profile == "public":
            if nat_self != "eim":
                reasons.append(f"{side}: public nat_self={nat_self}")
            if len(cands) != 1 or len(hosts) != 1 or srflx:
                reasons.append(f"{side}: public candidates={cands}")
            else:
                h = hosts[0]
                if h.get("ip") != ph["pub"] or int(h.get("port", -1)) != ph["port"]:
                    reasons.append(f"{side}: public host={h}")
            want = f"{ph['pub']}:{ph['port']}"
            if len(mapped) != 2 or any(x != want for x in mapped):
                reasons.append(f"{side}: public stun_map={mapped}")
        elif profile in ("fullcone", "adf", "apdf"):
            if nat_self != "eim":
                reasons.append(f"{side}: {profile} nat_self={nat_self}")
            want_srflx = (ph["nat"], ph["eim"])
            sr_set = {(c.get("ip"), int(c.get("port", -1))) for c in srflx}
            if sr_set != {want_srflx}:
                reasons.append(f"{side}: {profile} srflx={sorted(sr_set)} != {want_srflx}")
            if not any(
                c.get("ip") == ph["priv"] and int(c.get("port", -1)) == ph["port"]
                for c in hosts
            ):
                reasons.append(f"{side}: {profile} host missing ({ph['priv']}:{ph['port']})")
            want = f"{ph['nat']}:{ph['eim']}"
            if len(mapped) != 2 or any(x != want for x in mapped):
                reasons.append(f"{side}: {profile} stun_map={mapped} != {want}")
        elif profile == "apdm":
            if nat_self != "apdm":
                reasons.append(f"{side}: apdm nat_self={nat_self}")
            ports = sorted(int(c.get("port", -1)) for c in srflx)
            ips = {c.get("ip") for c in srflx}
            if len(srflx) != 2 or ips != {ph["nat"]}:
                reasons.append(f"{side}: apdm srflx={srflx}")
            elif not (
                _ranges_ok(ports[0], *APDM_RANGES["s1"])
                and _ranges_ok(ports[1], *APDM_RANGES["s2"])
            ):
                reasons.append(f"{side}: apdm srflx ports {ports} not in ranges")
            if not any(
                c.get("ip") == ph["priv"] and int(c.get("port", -1)) == ph["port"]
                for c in hosts
            ):
                reasons.append(f"{side}: apdm host missing")
            mports = []
            for m in smap:
                try:
                    mports.append(int(str(m.get("mapped") or "").rsplit(":", 1)[1]))
                except (ValueError, IndexError):
                    pass
            if len(mports) != 2 or not (
                _ranges_ok(min(mports), *APDM_RANGES["s1"])
                and _ranges_ok(max(mports), *APDM_RANGES["s2"])
            ):
                reasons.append(f"{side}: apdm stun_map={mapped}")

    def peer_check(observer: str, peer_profile: str) -> None:
        peer = "B" if observer == "A" else "A"
        ph = PLACEHOLDER_SIDE[peer]
        sess = row.get(f"{observer.lower()}_session") or {}
        pc = sess.get("peer_candidates") or []
        if not pc:
            reasons.append(f"{observer}: empty peer_candidates (peer {peer}/{peer_profile})")
            return
        # On the early path (A early listen, or B M1b pre-probe hit) the
        # observer learns the peer from the observed P1 source address (one
        # candidate), not from the peer's candidate mail.  That observed
        # address is the peer's mapping toward the observer: for an APDM peer
        # it is in the peer port range (41300-41399), NOT its STUN-mapped ports.
        early = bool(sess.get("early_used")) if observer == "A" else bool(sess.get("m1b_hit"))
        if early:
            if len(pc) != 1:
                reasons.append(f"{observer}: early peer candidates={pc}")
                return
            c0 = pc[0]
            got_ip = c0.get("ip")
            got_port = int(c0.get("port", -1))
            if peer_profile == "public":
                ok = got_ip == ph["pub"] and got_port == ph["port"]
            elif peer_profile in ("fullcone", "adf", "apdf"):
                ok = got_ip == ph["nat"] and got_port == ph["eim"]
            elif peer_profile == "apdm":
                ok = got_ip == ph["nat"] and _ranges_ok(got_port, *APDM_RANGES["peer"])
            else:
                ok = False
            if not ok:
                reasons.append(
                    f"{observer}: early observed peer {peer}/{peer_profile} cand={c0}"
                )
            return
        hosts = [c for c in pc if c.get("kind") == "host"]
        srflx = [c for c in pc if c.get("kind") == "srflx"]
        if peer_profile == "public":
            if len(pc) != 1 or len(hosts) != 1:
                reasons.append(f"{observer}: peer public candidates={pc}")
            elif hosts[0].get("ip") != ph["pub"] or int(hosts[0].get("port", -1)) != ph["port"]:
                reasons.append(f"{observer}: peer public cand={hosts[0]}")
        elif peer_profile in ("fullcone", "adf", "apdf"):
            sr_set = {(c.get("ip"), int(c.get("port", -1))) for c in srflx}
            if sr_set != {(ph["nat"], ph["eim"])}:
                reasons.append(f"{observer}: peer {peer_profile} srflx={sorted(sr_set)}")
            if not any(
                c.get("ip") == ph["priv"] and int(c.get("port", -1)) == ph["port"]
                for c in hosts
            ):
                reasons.append(f"{observer}: peer {peer_profile} host missing")
        elif peer_profile == "apdm":
            ports = sorted(int(c.get("port", -1)) for c in srflx)
            if len(srflx) != 2 or {c.get("ip") for c in srflx} != {ph["nat"]}:
                reasons.append(f"{observer}: peer apdm srflx={srflx}")
            elif not (
                _ranges_ok(ports[0], *APDM_RANGES["s1"])
                and _ranges_ok(ports[1], *APDM_RANGES["s2"])
            ):
                reasons.append(f"{observer}: peer apdm ports={ports}")
            if not any(
                c.get("ip") == ph["priv"] and int(c.get("port", -1)) == ph["port"]
                for c in hosts
            ):
                reasons.append(f"{observer}: peer apdm host missing")

    own_check("A", row.get("profile_a", ""))
    own_check("B", row.get("profile_b", ""))
    peer_check("A", row.get("profile_b", ""))
    peer_check("B", row.get("profile_a", ""))
    return (not reasons), reasons


def _cell_arm_stats(rs: list[dict[str, Any]]) -> dict[str, Any]:
    n = len(rs)
    ok_rows = [r for r in rs if r.get("ok")]
    e2e_ok = [r["e2e_s"] for r in ok_rows if r.get("e2e_s") is not None]
    e2e_all = [r["e2e_s"] for r in rs if r.get("e2e_s") is not None]
    early_rows = [r for r in rs if r.get("early_used")]
    early_ok = [r for r in early_rows if r.get("ok")]
    hit_rows = [r for r in rs if r.get("m1b_hit")]
    hit_ok = [r for r in hit_rows if r.get("ok")]
    fb_rows = [r for r in rs if r.get("m1b_fallback")]
    fb_ok = [r for r in fb_rows if r.get("ok")]
    early_fb_rows = [r for r in rs if r.get("early_fallback")]
    err: dict[str, int] = {}
    for r in rs:
        if r.get("error_code"):
            err[str(r["error_code"])] = err.get(str(r["error_code"]), 0) + 1
    hit_via: dict[str, int] = {}
    for r in hit_rows:
        k = str(r.get("m1b_hit_via") or "unknown")
        hit_via[k] = hit_via.get(k, 0) + 1
    cls_cnt: dict[str, int] = {}
    for r in rs:
        k = str(r.get("m1b_classification") or "unknown")
        cls_cnt[k] = cls_cnt.get(k, 0) + 1
    mail_one = sum(1 for r in rs if r.get("emails_sent") == 1)
    mail_two = sum(1 for r in rs if r.get("emails_sent") == 2)
    p1_wire = [int(r.get("p1_wire_est") or 0) for r in rs]
    e2e_hit = [r["e2e_s"] for r in hit_ok if r.get("e2e_s") is not None]
    e2e_fb = [r["e2e_s"] for r in fb_ok if r.get("e2e_s") is not None]
    return {
        "n": n,
        "n_ok": len(ok_rows),
        "n_failed": n - len(ok_rows),
        "success_rate": round(len(ok_rows) / n, 6) if n else None,
        "success_wilson_95": wilson(len(ok_rows), n),
        "n_early_used": len(early_rows),
        "n_early_ok": len(early_ok),
        "early_rate": round(len(early_rows) / n, 6) if n else None,
        "n_hit": len(hit_rows),
        "n_hit_ok": len(hit_ok),
        "hit_rate": round(len(hit_rows) / n, 6) if n else None,
        "hit_via": hit_via,
        "n_fallback": len(fb_rows),
        "n_fallback_ok": len(fb_ok),
        "fallback_rate": round(len(fb_rows) / n, 6) if n else None,
        "n_early_fallback": len(early_fb_rows),
        "emails_counts": {str(k): sum(1 for r in rs if r.get("emails_sent") == k) for k in sorted({r.get("emails_sent") for r in rs})},
        "n_emails_one": mail_one,
        "n_emails_two": mail_two,
        "emails_total": sum(int(r.get("emails_sent") or 0) for r in rs),
        "emails_mean": round(sum(int(r.get("emails_sent") or 0) for r in rs) / n, 4) if n else None,
        "e2e_s": summarize_values(e2e_ok),
        "e2e_all_connected_s": summarize_values(e2e_all),
        "e2e_hit_s": summarize_values(e2e_hit),
        "e2e_fallback_s": summarize_values(e2e_fb),
        "p1_wire_s": summarize_values([float(x) for x in p1_wire]),
        "p1_wire_max": max(p1_wire) if p1_wire else 0,
        "p1_rounds_over_20": sum(1 for x in p1_wire if x >= 20),
        "error_codes": err,
        "classification_counts": cls_cnt,
        "grace_effective_s": summarize_values(
            [r.get("grace_effective_s") for r in rs if r.get("grace_effective_s") is not None]
        ),
        "fallback_reasons": {
            str(r.get("fallback_reason")): sum(1 for x in rs if str(x.get("fallback_reason")) == str(r.get("fallback_reason")))
            for r in rs
            if r.get("fallback_reason")
        },
    }


def compute_fallback_cost(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Paired M1b-fallback e2e minus S0 e2e (same cell + arm_round)."""
    pairs: list[dict[str, Any]] = []
    per_cell: list[dict[str, Any]] = []
    cells = sorted({str(r.get("cell")) for r in rows if r.get("cell")})
    for cell in cells:
        s0_rows = [
            r
            for r in rows
            if r.get("cell") == cell
            and r.get("arm") == "S0_serial"
            and r.get("ok")
            and r.get("e2e_s") is not None
        ]
        s0_by_round = {int(r["arm_round"]): r for r in s0_rows}
        s0_p50 = quantile([r["e2e_s"] for r in s0_rows], 0.5) if s0_rows else None
        fb_rows = [
            r
            for r in rows
            if r.get("cell") == cell
            and r.get("arm") == "M1b_one_delivery"
            and r.get("ok")
            and r.get("m1b_fallback")
            and r.get("e2e_s") is not None
        ]
        if not fb_rows:
            continue
        cell_pairs = []
        for r in fb_rows:
            ar = int(r["arm_round"])
            grace = float(r.get("grace_effective_s") or 1.5)
            s0 = s0_by_round.get(ar)
            delta = round(float(r["e2e_s"]) - float(s0["e2e_s"]), 6) if s0 else None
            delta_p50 = round(float(r["e2e_s"]) - s0_p50, 6) if s0_p50 is not None else None
            rec = {
                "cell": cell,
                "arm_round": ar,
                "run_id": r.get("run_id"),
                "e2e_m1b_fallback_s": r.get("e2e_s"),
                "e2e_s0_paired_s": s0.get("e2e_s") if s0 else None,
                "delta_paired_s": delta,
                "grace_effective_s": grace,
                "grace_plus_0_5_s": round(grace + 0.5, 6),
                "c11a_bound_ok": (delta is not None and delta <= grace + 0.5 + 1e-9),
                "s0_p50_s": s0_p50,
                "delta_vs_s0_p50_s": delta_p50,
                "c11b_strict_1_5_ok": (delta_p50 is not None and delta_p50 <= 1.5 + 1e-9),
                "p1_wire_est": r.get("p1_wire_est"),
                "emails_sent": r.get("emails_sent"),
            }
            pairs.append(rec)
            cell_pairs.append(rec)
        deltas = [p["delta_paired_s"] for p in cell_pairs if p["delta_paired_s"] is not None]
        deltas_p50 = [p["delta_vs_s0_p50_s"] for p in cell_pairs if p["delta_vs_s0_p50_s"] is not None]
        per_cell.append(
            {
                "cell": cell,
                "n_fallback_ok": len(fb_rows),
                "n_paired": len(deltas),
                "e2e_m1b_fallback_s": summarize_values([p["e2e_m1b_fallback_s"] for p in cell_pairs]),
                "e2e_s0_s": summarize_values([p["e2e_s0_paired_s"] for p in cell_pairs if p["e2e_s0_paired_s"] is not None]),
                "delta_paired_s": summarize_values(deltas),
                "delta_vs_s0_p50_s": summarize_values(deltas_p50),
                "c11a_all_ok": all(p["c11a_bound_ok"] for p in cell_pairs if p["delta_paired_s"] is not None) if deltas else None,
                "c11b_all_ok": all(p["c11b_strict_1_5_ok"] for p in cell_pairs if p["delta_vs_s0_p50_s"] is not None) if deltas_p50 else None,
            }
        )
    paired = [p for p in pairs if p["delta_paired_s"] is not None]
    c11a = {
        "criterion": "paired delta e2e(M1b fallback) - e2e(S0, same arm_round) <= grace_effective + 0.5 s",
        "n_fallback_ok": len(pairs),
        "n_paired": len(paired),
        "pass": bool(paired) and all(p["c11a_bound_ok"] for p in paired) and len(paired) == len(pairs),
        "max_delta_s": max((p["delta_paired_s"] for p in paired), default=None),
        "min_delta_s": min((p["delta_paired_s"] for p in paired), default=None),
        "median_delta_s": quantile([p["delta_paired_s"] for p in paired], 0.5) if paired else None,
        "violations": [p for p in paired if not p["c11a_bound_ok"]],
    }
    p50_pairs = [p for p in pairs if p["delta_vs_s0_p50_s"] is not None]
    c11b = {
        "criterion": "e2e(M1b fallback) <= S0 P50 + 1.5 s (inherited T02 strict gate; report-only)",
        "n_fallback_ok": len(pairs),
        "n_checked": len(p50_pairs),
        "pass": bool(p50_pairs) and all(p["c11b_strict_1_5_ok"] for p in p50_pairs),
        "max_delta_vs_s0_p50_s": max((p["delta_vs_s0_p50_s"] for p in p50_pairs), default=None),
        "median_delta_vs_s0_p50_s": quantile([p["delta_vs_s0_p50_s"] for p in p50_pairs], 0.5) if p50_pairs else None,
        "n_over_1p5s": sum(1 for p in p50_pairs if not p["c11b_strict_1_5_ok"]),
        "over_1_5s": [p for p in p50_pairs if not p["c11b_strict_1_5_ok"]],
    }
    return {"pairs": pairs, "per_cell": per_cell, "c11a": c11a, "c11b": c11b}


# ---------------------------------------------------------------------------
# Criteria (pre-registered C1..C13 in T03/PROTOCOL.md §8)
# ---------------------------------------------------------------------------
A_REACHABLE = [f"{a}_to_{b}" for a in ("public", "fullcone") for b in PROFILES]
A_STRICT_B_REACH_OR_STRICT = [
    f"{a}_to_{b}" for a in ("adf", "apdf") for b in ("public", "fullcone", "adf", "apdf")
]
APDM_REACHABLE = [f"apdm_to_{b}" for b in ("public", "fullcone", "adf")]
EXPECTED_FAIL_CELLS = {"apdf_to_apdm", "apdm_to_apdf", "apdm_to_apdm"}
FORBIDDEN_CODES = {
    "E_MSG_TIMEOUT",
    "E_QUIC_TIMEOUT",
    "E_SIGNAL_TIMEOUT",
    "E_KEY_EXCHANGE",
    "E_NETNS_HARNESS",
    "E_ROUND_TIMEOUT",
    "E_PROBE_MISSING",
}


def _sel(rows: list[dict[str, Any]], cells: list[str] | set[str] | None = None, arms: list[str] | None = None) -> list[dict[str, Any]]:
    return [
        r
        for r in rows
        if (cells is None or r.get("cell") in cells) and (arms is None or r.get("arm") in arms)
    ]


def _per_cell_arm(rows: list[dict[str, Any]], cells: list[str], arms: list[str] = list(ARMS)) -> dict[str, dict[str, dict[str, Any]]]:
    out: dict[str, dict[str, dict[str, Any]]] = {}
    for cell in cells:
        out[cell] = {}
        for arm in arms:
            out[cell][arm] = _cell_arm_stats([r for r in rows if r.get("cell") == cell and r.get("arm") == arm])
    return out


def _arm_ok_all(rs: list[dict[str, Any]]) -> bool:
    return bool(rs) and all(bool(r.get("ok")) for r in rs)


def _arm_fail_all(rs: list[dict[str, Any]], code: str) -> tuple[bool, str]:
    if not rs:
        return False, "no rows"
    ok = all(
        (not r.get("ok"))
        and r.get("error_code") == code
        and r.get("a_error_code") == code
        and r.get("b_error_code") == code
        for r in rs
    )
    detail = f"n={len(rs)} ok={sum(1 for r in rs if r.get('ok'))} codes={sorted({r.get('error_code') for r in rs})}"
    return ok, detail


def _emails_all(rs: list[dict[str, Any]], want: int) -> tuple[bool, str]:
    bad = [r.get("run_id") for r in rs if r.get("emails_sent") != want]
    return (not bad and bool(rs)), f"n={len(rs)} bad={bad[:5]}"


def evaluate_criteria(
    rows: list[dict[str, Any]],
    classification: dict[str, Any] | None,
    manifest: dict[str, Any],
    raw_meta: dict[str, Any],
    fallback_cost: dict[str, Any],
    out_dir: Path | None = None,
) -> dict[str, Any]:
    checks: dict[str, dict[str, Any]] = {}

    def add(name: str, ok: bool | None, detail: str, hard: bool = True) -> None:
        checks[name] = {"pass": ok, "detail": detail, "hard": hard}

    # ---- C1 classification ------------------------------------------------
    cls_sum = (classification or {}).get("summary") or []
    cls_ok = bool((classification or {}).get("all_match")) and len(cls_sum) == 10 and all(x.get("match") for x in cls_sum)
    add("C1_classification_10_of_10", cls_ok, f"all_match={(classification or {}).get('all_match')} n={len(cls_sum)}")

    # ---- C2 schema / completeness / denominator ---------------------------
    sc = schema_check(rows, manifest)
    add(
        "C2_schema_and_attempts_complete",
        sc["pass"],
        f"rows={sc['n_rows']} planned={sc['planned_total']} complete={sc['attempts_complete']} errors={sc['errors'][:6]}",
    )

    # ---- C3 A reachable (public/fullcone) x any B -------------------------
    bad: list[str] = []
    for cell in A_REACHABLE:
        s0 = [r for r in rows if r.get("cell") == cell and r.get("arm") == "S0_serial"]
        m1a = [r for r in rows if r.get("cell") == cell and r.get("arm") == "M1a_early"]
        m1b = [r for r in rows if r.get("cell") == cell and r.get("arm") == "M1b_one_delivery"]
        if not _arm_ok_all(s0):
            bad.append(f"{cell}/S0 ok={sum(1 for r in s0 if r.get('ok'))}/{len(s0)}")
        if not _arm_ok_all(m1a) or not m1a or not all(r.get("early_used") for r in m1a):
            bad.append(f"{cell}/M1a early+ok failed")
        if not _arm_ok_all(m1b) or not m1b or not all(r.get("m1b_hit") and r.get("emails_sent") == 1 for r in m1b):
            bad.append(f"{cell}/M1b hit+emails1 failed")
    add(
        "C3_A_reachable_early_and_m1b_hit",
        not bad,
        f"cells={len(A_REACHABLE)} violations={bad[:8]}",
    )

    # ---- C4 strict A x B reachable/strict (8 cells) ------------------------
    def check_strict_a(cells: list[str]) -> tuple[bool, list[str]]:
        viol: list[str] = []
        for cell in cells:
            s0 = [r for r in rows if r.get("cell") == cell and r.get("arm") == "S0_serial"]
            m1a = [r for r in rows if r.get("cell") == cell and r.get("arm") == "M1a_early"]
            m1b = [r for r in rows if r.get("cell") == cell and r.get("arm") == "M1b_one_delivery"]
            if not _arm_ok_all(s0):
                viol.append(f"{cell}/S0 not all ok")
            if not _arm_ok_all(m1a) or any(r.get("early_used") for r in m1a):
                viol.append(f"{cell}/M1a expected early=0 & ok")
            if (
                not _arm_ok_all(m1b)
                or any((not r.get("m1b_fallback")) or r.get("emails_sent") != 2 for r in m1b)
            ):
                viol.append(f"{cell}/M1b expected fallback+emails2+ok")
        return (not viol), viol

    ok4, viol4 = check_strict_a(A_STRICT_B_REACH_OR_STRICT)
    add("C4_A_strict_x_B_reachable_or_strict_fallback", ok4, f"cells={len(A_STRICT_B_REACH_OR_STRICT)} violations={viol4[:8]}")

    # ---- C5 adf x apdm -----------------------------------------------------
    ok5, viol5 = check_strict_a(["adf_to_apdm"])
    add("C5_adf_x_apdm_fallback_success", ok5, f"violations={viol5[:6]}")

    # ---- C6 apdf x apdm ----------------------------------------------------
    viol6: list[str] = []
    for arm in ARMS:
        rs = [r for r in rows if r.get("cell") == "apdf_to_apdm" and r.get("arm") == arm]
        okf, det = _arm_fail_all(rs, "E_NO_PATH")
        if not okf:
            viol6.append(f"{arm}: {det}")
        oke, _ = _emails_all(rs, 2)
        if not oke:
            viol6.append(f"{arm}: emails!=2")
    m1b6 = [r for r in rows if r.get("cell") == "apdf_to_apdm" and r.get("arm") == "M1b_one_delivery"]
    if not m1b6 or not all(r.get("m1b_fallback") for r in m1b6):
        viol6.append("M1b fallback!=100%")
    m1a6 = [r for r in rows if r.get("cell") == "apdf_to_apdm" and r.get("arm") == "M1a_early"]
    if any(r.get("early_used") for r in m1a6):
        viol6.append("M1a early_used!=0")
    add("C6_apdf_x_apdm_E_NO_PATH", not viol6, f"violations={viol6[:8]}")

    # ---- C7 A=apdm boundaries ---------------------------------------------
    viol7: list[str] = []
    ok7a, viol7a = check_strict_a(APDM_REACHABLE)
    viol7 += viol7a
    for arm in ARMS:
        rs = [r for r in rows if r.get("cell") == "apdm_to_apdf" and r.get("arm") == arm]
        okf, det = _arm_fail_all(rs, "E_NO_PATH")
        if not okf:
            viol7.append(f"apdm_to_apdf/{arm}: {det}")
        oke, _ = _emails_all(rs, 2)
        if not oke:
            viol7.append(f"apdm_to_apdf/{arm}: emails!=2")
    m1b7b = [r for r in rows if r.get("cell") == "apdm_to_apdf" and r.get("arm") == "M1b_one_delivery"]
    if not m1b7b or not all(r.get("m1b_fallback") for r in m1b7b):
        viol7.append("apdm_to_apdf/M1b fallback!=100%")
    for arm in ARMS:
        rs = [r for r in rows if r.get("cell") == "apdm_to_apdm" and r.get("arm") == arm]
        okf, det = _arm_fail_all(rs, "E_SYMMETRIC_NAT")
        if not okf:
            viol7.append(f"apdm_to_apdm/{arm}: {det}")
        oke, _ = _emails_all(rs, 2)
        if not oke:
            viol7.append(f"apdm_to_apdm/{arm}: emails!=2")
    m1a7c = [r for r in rows if r.get("cell") == "apdm_to_apdm" and r.get("arm") == "M1a_early"]
    if any(r.get("early_used") for r in m1a7c):
        viol7.append("apdm_to_apdm/M1a early_used!=0")
    m1b7c = [r for r in rows if r.get("cell") == "apdm_to_apdm" and r.get("arm") == "M1b_one_delivery"]
    if not m1b7c or not all(r.get("m1b_fallback") and not r.get("m1b_hit") for r in m1b7c):
        viol7.append("apdm_to_apdm/M1b expected fallback=1 hit=0")
    add("C7_A_apdm_boundaries", not viol7, f"violations={viol7[:10]}")

    # ---- C8 failure taxonomy ----------------------------------------------
    non_ok = [r for r in rows if not r.get("ok")]
    bad_cells = sorted({str(r.get("cell")) for r in non_ok if r.get("cell") not in EXPECTED_FAIL_CELLS})
    bad_codes = sorted({str(r.get("error_code")) for r in non_ok if r.get("error_code") not in ("E_NO_PATH", "E_SYMMETRIC_NAT")})
    forbidden = [
        (r.get("run_id"), r.get("error_code"), r.get("failure_stage"))
        for r in rows
        if r.get("error_code") in FORBIDDEN_CODES
        or r.get("failure_stage") == "harness"
        or r.get("a_error_code") in FORBIDDEN_CODES
        or r.get("b_error_code") in FORBIDDEN_CODES
    ]
    ok8 = not bad_cells and not bad_codes and not forbidden
    add(
        "C8_failure_taxonomy_expected_only",
        ok8,
        f"non_ok={len(non_ok)} unexpected_cells={bad_cells} unexpected_codes={bad_codes} forbidden={forbidden[:5]}",
    )

    # ---- C9 email invariants ----------------------------------------------
    mail_viol: list[str] = []
    for r in rows:
        arm = r.get("arm")
        em = r.get("emails_sent")
        ca = (r.get("counters") or {}).get("emails_sent_a")
        cb = (r.get("counters") or {}).get("emails_sent_b")
        if arm == "M1b_one_delivery" and r.get("m1b_hit"):
            if not (em == 1 and ca == 1 and cb == 0):
                mail_viol.append(f"{r.get('run_id')} hit emails={em} a={ca} b={cb}")
        elif arm == "M1b_one_delivery" and r.get("m1b_fallback"):
            if not (em == 2 and cb == 1):
                mail_viol.append(f"{r.get('run_id')} fallback emails={em} a={ca} b={cb}")
        elif arm in ("S0_serial", "M1a_early"):
            if not (em == 2 and ca == 1 and cb == 1):
                mail_viol.append(f"{r.get('run_id')} {arm} emails={em} a={ca} b={cb}")
    add("C9_email_invariants", not mail_viol, f"rows={len(rows)} violations={mail_viol[:8]}")

    # ---- C10 P1 budget -----------------------------------------------------
    early_ok = [r for r in rows if r.get("arm") == "M1a_early" and r.get("early_used") and r.get("ok")]
    hit_ok = [r for r in rows if r.get("arm") == "M1b_one_delivery" and r.get("m1b_hit") and r.get("ok")]
    over = [r for r in early_ok + hit_ok if int(r.get("p1_wire_est") or 0) >= 20]
    fb_p1 = [int(r.get("p1_wire_est") or 0) for r in rows if (r.get("m1b_fallback") or r.get("early_fallback")) and r.get("arm") != "S0_serial"]
    add(
        "C10_p1_budget_early_and_hit_lt20",
        not over and bool(early_ok) and bool(hit_ok),
        f"early_ok={len(early_ok)} hit_ok={len(hit_ok)} max_p1={max([int(r.get('p1_wire_est') or 0) for r in early_ok + hit_ok], default=0)} over={[(r.get('run_id'), r.get('p1_wire_est')) for r in over[:5]]}; fallback_p1_max={max(fb_p1, default=0)}",
    )

    # ---- C11 fallback cost -------------------------------------------------
    c11a = fallback_cost["c11a"]
    c11b = fallback_cost["c11b"]
    add(
        "C11a_fallback_paired_delta_le_grace_plus_0p5s",
        bool(c11a["pass"]),
        f"pairs={c11a['n_paired']}/{c11a['n_fallback_ok']} max_delta={c11a['max_delta_s']} median={c11a['median_delta_s']} violations={[(p.get('cell'), p.get('arm_round'), p.get('delta_paired_s')) for p in c11a['violations'][:5]]}",
    )
    add(
        "C11b_report_only_fallback_le_S0_p50_plus_1p5s",
        bool(c11b["pass"]),
        f"n={c11b['n_checked']} max_delta_p50={c11b['max_delta_vs_s0_p50_s']} median={c11b['median_delta_vs_s0_p50_s']} over_1p5={c11b['n_over_1p5s']}",
        hard=False,
    )

    # ---- C12 testbed evidence ---------------------------------------------
    map_bad: list[tuple[str, list[str]]] = []
    for r in rows:
        okm, reasons = check_row_mapping(r)
        if not okm:
            map_bad.append((str(r.get("run_id")), reasons))
    map_rate = (len(rows) - len(map_bad)) / len(rows) if rows else 0.0
    hops1 = [float(r["hop1_s"]) for r in rows if r.get("hop1_s") is not None]
    hops2 = [float(r["hop2_s"]) for r in rows if r.get("hop2_s") is not None]
    hop1 = summarize_values(hops1)
    hop2 = summarize_values(hops2)
    hop_ok = (
        hop1["p50"] is not None
        and hop2["p50"] is not None
        and 0.75 <= hop1["p50"] <= 1.20
        and 1.45 <= hop2["p50"] <= 1.90
    )
    relay_ok = sum(
        1
        for r in rows
        if (r.get("derived") or {}).get("relay_hop1_actual_s") is not None
    )
    nft_cov = sum(1 for m in raw_meta.values() if (m or {}).get("net_debug"))
    nft_ok = nft_cov >= max(1, int(0.99 * len(rows))) if rows else False
    add(
        "C12_testbed_evidence",
        bool(cls_ok and map_rate >= 0.99 and hop_ok and nft_ok),
        f"cls_ok={cls_ok} mapping_ok={len(rows)-len(map_bad)}/{len(rows)} rate={map_rate:.4f} hop1_p50={hop1['p50']} hop2_p50={hop2['p50']} relay_rows={relay_ok} nft_net_debug={nft_cov}/{len(rows)} mapping_failures={map_bad[:4]}",
    )

    # ---- C13 redaction / whitelist ----------------------------------------
    wl = scan_output_dir(out_dir, rows) if out_dir is not None else scan_archive_texts(rows)
    add("C13_whitelist_no_real_mail_public_ip_or_secrets", bool(wl["pass"]), f"hits={wl['hits'][:8]} files_scanned={wl['files_scanned']}")

    hard_fail = [k for k, v in checks.items() if v.get("hard") and v.get("pass") is False]
    report_only = [k for k, v in checks.items() if not v.get("hard")]
    return {
        "checks": checks,
        "hard_failures": hard_fail,
        "report_only": {k: {"pass": checks[k]["pass"], "detail": checks[k]["detail"]} for k in report_only},
        "overall_pass": not hard_fail,
        "schema": sc,
    }


def scan_archive_texts(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Whitelist scan over the rows themselves (archive-wide scan is done separately)."""
    text = json.dumps(rows, ensure_ascii=False)
    hits: list[str] = []
    if REAL_MAIL_RE.search(text):
        hits.append("real_mail_regex")
    if REAL_PUBLIC_RE.search(text):
        hits.append("real_public_or_lan_ip_regex")
    if IP_RE.search(text):
        hits.append(f"ipv4_literal:{IP_RE.search(text).group(0)}")
    if re.search(r'"psk_b64"\s*:\s*"[A-Za-z0-9+/=]{16,}"', text):
        hits.append("psk_b64_value")
    if "BEGIN PRIVATE KEY" in text or "imap_password" in text:
        hits.append("credential_marker")
    return {"pass": not hits, "hits": hits, "files_scanned": 1, "chars_scanned": len(text)}


TEXT_SUFFIXES = {".json", ".jsonl", ".md", ".csv", ".txt", ".log", ".yaml", ".yml"}


def scan_output_dir(out_dir: Path | None, rows: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Archive-wide whitelist scan for 10_/T03-style outputs.

    Skips transient ``_work`` and the copied harness ``scripts`` directory
    (the harness source itself contains the controlled testbed 10.x constants;
    it has no real mailboxes / real public IPs / VM LAN IPs).
    """
    hits: list[dict[str, str]] = []
    files_scanned = 0
    if out_dir is not None and out_dir.exists():
        for p in sorted(out_dir.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(out_dir).as_posix()
            if "__pycache__" in p.parts or "_work" in p.parts or "/scripts/" in f"/{rel}" or p.suffix == ".pyc":
                continue
            if p.suffix.lower() not in TEXT_SUFFIXES:
                continue
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            files_scanned += 1
            for label, pat in (
                ("real_mail", REAL_MAIL_RE),
                ("real_public_or_lan_ip", REAL_PUBLIC_RE),
                ("ipv4_literal", IP_RE),
                ("psk_b64_value", re.compile(r'"psk_b64"\s*:\s*"[A-Za-z0-9+/=]{16,}"')),
                ("credential_marker", re.compile(r"BEGIN PRIVATE KEY|imap_password|smtp_password")),
            ):
                m = pat.search(text)
                if m:
                    hits.append({"file": rel, "check": label, "match": m.group(0)[:40]})
            # <raw-archive> raw logs / pcap must not be copied into the archive
            if p.suffix.lower() == ".pcap" or p.name.startswith("logs-"):
                hits.append({"file": rel, "check": "raw_log_or_pcap_in_archive", "match": p.name})
    if rows is not None:
        row_scan = scan_archive_texts(rows)
        for h in row_scan["hits"]:
            hits.append({"file": "nat_matrix_rounds.jsonl", "check": h, "match": h})
    return {"pass": not hits, "hits": hits, "files_scanned": files_scanned}


# ---------------------------------------------------------------------------
# Predictions (PROTOCOL.md Appendix B) & summary construction
# ---------------------------------------------------------------------------
def predict_arm(cell: str, arm: str) -> str:
    a, _, b = cell.partition("_to_")
    if a in ("public", "fullcone"):
        return {"S0_serial": "ok", "M1a_early": "ok+early", "M1b_one_delivery": "ok+hit+emails1"}[arm]
    if a in ("adf", "apdf"):
        if a == "apdf" and b == "apdm":
            return "E_NO_PATH"
        if b == "apdm":
            # adf x apdm
            return {"S0_serial": "ok", "M1a_early": "ok+early_fallback", "M1b_one_delivery": "ok+fallback+emails2"}[arm]
        return {"S0_serial": "ok", "M1a_early": "ok+early_fallback", "M1b_one_delivery": "ok+fallback+emails2"}[arm]
    if a == "apdm":
        if b == "apdm":
            return "E_SYMMETRIC_NAT"
        if b == "apdf":
            return "E_NO_PATH"
        return {"S0_serial": "ok", "M1a_early": "ok+early_fallback", "M1b_one_delivery": "ok+fallback+emails2"}[arm]
    return "?"


def row_matches_prediction(row: dict[str, Any], pred: str) -> bool:
    ok = bool(row.get("ok"))
    if pred == "ok":
        return ok
    if pred == "ok+early":
        return ok and bool(row.get("early_used")) and not bool(row.get("m1b_fallback"))
    if pred == "ok+hit+emails1":
        return ok and bool(row.get("m1b_hit")) and row.get("emails_sent") == 1 and not bool(row.get("m1b_fallback"))
    if pred == "ok+early_fallback":
        return ok and not bool(row.get("early_used"))
    if pred == "ok+fallback+emails2":
        return ok and bool(row.get("m1b_fallback")) and row.get("emails_sent") == 2
    if pred == "E_NO_PATH":
        return (not ok) and row.get("error_code") == "E_NO_PATH"
    if pred == "E_SYMMETRIC_NAT":
        return (not ok) and row.get("error_code") == "E_SYMMETRIC_NAT"
    return False


def _nft_counter_totals(raw_meta: dict[str, Any]) -> dict[str, Any]:
    """Aggregate raw-chain drop/allow and SNAT/DNAT counters from net_debug."""
    pat = re.compile(r"counter packets (\d+) bytes (\d+)\s+(.*)$")
    agg: dict[str, dict[str, int]] = {
        "match_drop": {"packets": 0, "bytes": 0, "rules_hit": 0},
        "match_allow_in": {"packets": 0, "bytes": 0, "rules_hit": 0},
        "out_zone2": {"packets": 0, "bytes": 0, "rules_hit": 0},
        "snat": {"packets": 0, "bytes": 0, "rules_hit": 0},
        "dnat": {"packets": 0, "bytes": 0, "rules_hit": 0},
    }
    rounds_parsed = 0
    for meta in raw_meta.values():
        nd = (meta or {}).get("net_debug") or {}
        found = False
        for side in ("A", "B"):
            text = ((nd.get(side) or {}).get("router_ruleset") or "")
            for line in text.splitlines():
                m = pat.search(line)
                if not m:
                    continue
                pk, by = int(m.group(1)), int(m.group(2))
                rest = m.group(3)
                cat = None
                if rest.strip() == "drop" or rest.startswith("drop"):
                    cat = "match_drop"
                elif "ct zone set 1 accept" in rest:
                    cat = "match_allow_in"
                elif "ct zone set 2 accept" in rest:
                    cat = "out_zone2"
                elif " snat " in f" {rest} ":
                    cat = "snat"
                elif " dnat " in f" {rest} ":
                    cat = "dnat"
                if cat:
                    agg[cat]["packets"] += pk
                    agg[cat]["bytes"] += by
                    if pk:
                        agg[cat]["rules_hit"] += 1
                    found = True
        if found:
            rounds_parsed += 1
    return {"rounds_parsed": rounds_parsed, "categories": agg}


def build_summary(
    inputs: dict[str, Any],
    *,
    out_dir: Path,
    raw_root: Path | None = None,
    tag: str = "",
) -> dict[str, Any]:
    rows: list[dict[str, Any]] = inputs["rows"]
    classification = inputs["classification"]
    manifest: dict[str, Any] = inputs["manifest"] or {}
    raw_meta: dict[str, Any] = inputs["raw_meta"] or {}
    cells_order = [f"{a}_to_{b}" for a in PROFILES for b in PROFILES]
    present_cells = [c for c in cells_order if any(r.get("cell") == c for r in rows)]
    # ---- per-cell/arm stats with prediction match --------------------------
    cell_arm: dict[str, dict[str, Any]] = {}
    for cell in present_cells:
        cell_arm[cell] = {}
        for arm in ARMS:
            rs = [r for r in rows if r.get("cell") == cell and r.get("arm") == arm]
            st = _cell_arm_stats(rs)
            pred = predict_arm(cell, arm)
            st["prediction"] = pred
            st["n_prediction_match"] = sum(1 for r in rs if row_matches_prediction(r, pred))
            st["prediction_match"] = bool(rs) and st["n_prediction_match"] == len(rs)
            cell_arm[cell][arm] = st
    # ---- profile x arm aggregates -----------------------------------------
    profile_a_arm: dict[str, dict[str, Any]] = {}
    for prof in PROFILES:
        profile_a_arm[prof] = {}
        for arm in ARMS:
            profile_a_arm[prof][arm] = _cell_arm_stats(
                [r for r in rows if r.get("profile_a") == prof and r.get("arm") == arm]
            )
    profile_b_arm: dict[str, dict[str, Any]] = {}
    for prof in PROFILES:
        profile_b_arm[prof] = {}
        for arm in ARMS:
            profile_b_arm[prof][arm] = _cell_arm_stats(
                [r for r in rows if r.get("profile_b") == prof and r.get("arm") == arm]
            )
    fallback_cost = compute_fallback_cost(rows)
    criteria = evaluate_criteria(
        rows,
        classification,
        manifest,
        raw_meta,
        fallback_cost,
        out_dir=out_dir,
    )
    # ---- evidence ----------------------------------------------------------
    mapping_ok = 0
    mapping_bad: list[dict[str, Any]] = []
    for r in rows:
        okm, reasons = check_row_mapping(r)
        if okm:
            mapping_ok += 1
        else:
            mapping_bad.append({"run_id": r.get("run_id"), "cell": r.get("cell"), "reasons": reasons})
    hops1 = [float(r["hop1_s"]) for r in rows if r.get("hop1_s") is not None]
    hops2 = [float(r["hop2_s"]) for r in rows if r.get("hop2_s") is not None]
    relay1 = [x for r in rows for x in ((r.get("derived") or {}).get("relay_hop1_actual_s") or [])]
    relay2 = [x for r in rows for x in ((r.get("derived") or {}).get("relay_hop2_actual_s") or [])]
    nft_tot = _nft_counter_totals(raw_meta)
    pred_total = sum(1 for r in rows if row_matches_prediction(r, predict_arm(str(r.get("cell")), str(r.get("arm")))))
    non_ok = [
        {
            "run_id": r.get("run_id"),
            "cell": r.get("cell"),
            "arm": r.get("arm"),
            "arm_round": r.get("arm_round"),
            "error_code": r.get("error_code"),
            "a_error_code": r.get("a_error_code"),
            "b_error_code": r.get("b_error_code"),
            "emails_sent": r.get("emails_sent"),
            "m1b_hit": r.get("m1b_hit"),
            "m1b_fallback": r.get("m1b_fallback"),
            "early_used": r.get("early_used"),
            "notes": r.get("notes"),
        }
        for r in rows
        if not r.get("ok")
    ]
    rounds_compact = [
        {
            "round": r.get("round"),
            "run_id": r.get("run_id"),
            "cell": r.get("cell"),
            "arm": r.get("arm"),
            "arm_round": r.get("arm_round"),
            "ok": r.get("ok"),
            "error_code": r.get("error_code"),
            "early_used": r.get("early_used"),
            "m1b_hit": r.get("m1b_hit"),
            "m1b_fallback": r.get("m1b_fallback"),
            "m1b_hit_via": r.get("m1b_hit_via"),
            "emails_sent": r.get("emails_sent"),
            "e2e_s": r.get("e2e_s"),
            "p1_wire_est": r.get("p1_wire_est"),
            "hop1_s": r.get("hop1_s"),
            "hop2_s": r.get("hop2_s"),
            "elapsed_s": r.get("elapsed_s"),
            "prediction": predict_arm(str(r.get("cell")), str(r.get("arm"))),
            "prediction_match": row_matches_prediction(r, predict_arm(str(r.get("cell")), str(r.get("arm")))),
        }
        for r in rows
    ]
    emails_total = sum(int(r.get("emails_sent") or 0) for r in rows)
    wall_total = sum(float(r.get("elapsed_s") or 0) for r in rows)
    summary: dict[str, Any] = {
        "exp_id": EXP_ID,
        "kind": "t03_nat_summary",
        "harness_version": HARNESS_VERSION,
        "generated_at": _now_iso(),
        "tag": tag or manifest.get("tag") or "",
        "code_commit": manifest.get("code_commit") or (rows[0].get("code_commit") if rows else ""),
        "code_digest": manifest.get("code_digest") or (rows[0].get("code_digest") if rows else ""),
        "seed": manifest.get("seed", 20261219),
        "n_rows": len(rows),
        "planned_total": criteria["schema"]["planned_total"],
        "n_ok": sum(1 for r in rows if r.get("ok")),
        "n_failed": sum(1 for r in rows if not r.get("ok")),
        "n_harness_failures": sum(1 for r in rows if r.get("failure_stage") == "harness"),
        "emails_total": emails_total,
        "emails_one_rounds": sum(1 for r in rows if r.get("emails_sent") == 1),
        "emails_two_rounds": sum(1 for r in rows if r.get("emails_sent") == 2),
        "n_early_used": sum(1 for r in rows if r.get("early_used")),
        "n_m1b_hit": sum(1 for r in rows if r.get("m1b_hit")),
        "n_m1b_fallback": sum(1 for r in rows if r.get("m1b_fallback")),
        "wall_sum_s": round(wall_total, 3),
        "matrix_wall_s": manifest.get("matrix_wall_s"),
        "stop_reason": manifest.get("stop_reason") or "",
        "prediction_match_total": pred_total,
        "cells_tested": present_cells,
        "arms": manifest.get("arms") or list(ARMS),
        "rounds_by_cell": manifest.get("rounds_by_cell") or {c: len([r for r in rows if r.get("cell") == c and r.get("arm") == "S0_serial"]) for c in present_cells},
        "classification": {
            "all_match": (classification or {}).get("all_match"),
            "summary": (classification or {}).get("summary"),
            "method": (classification or {}).get("method"),
        },
        "cell_arm": cell_arm,
        "profile_a_arm": profile_a_arm,
        "profile_b_arm": profile_b_arm,
        "fallback_cost": fallback_cost,
        "failures": non_ok,
        "rounds": rounds_compact,
        "criteria": criteria,
        "acceptance": {
            "overall_pass": criteria["overall_pass"],
            "hard_failures": criteria["hard_failures"],
            "checks": criteria["checks"],
        },
        "evidence": {
            "classification_all_match": (classification or {}).get("all_match"),
            "mapping_consistency": {
                "n_ok": mapping_ok,
                "n_total": len(rows),
                "rate": round(mapping_ok / len(rows), 6) if rows else None,
                "failures": mapping_bad[:20],
            },
            "hop1_s": summarize_values(hops1),
            "hop2_s": summarize_values(hops2),
            "relay_hop1_actual_s": summarize_values(relay1),
            "relay_hop2_actual_s": summarize_values(relay2),
            "nft_counters": nft_tot,
        },
        "limits": [
            "受控 rootless netns + nftables + 延迟 file 信道：不是真实邮件/真实邮件时延，不是真实运营商 NAT/公网；不外推真实网络时延或真实 NAT 行为。",
            "P_parallel 臂未实现（b1 无并行双发路径），未采集；T00/T05 亦未采。",
            "每轮 A=initiator、B=responder（b1 单发起方协议）；5×5 有序对使每个无序 profile 对 {X,Y} 均含 (X→Y) 与 (Y→X)，故 profile/角色互换两向均覆盖；未采同一物理对同轮内双向同时发起，也未覆盖真实邮箱/PAV 角色方向（见 T01/T02）。",
            "EIM 用静态固定端口映射 + conntrack zone 隔离近似；APDM 用按目的 IP 分端口区间近似；不建模映射寿命/刷新/rebinding/多出口/端口分配随机性。",
            "过滤在 raw 链显式 drop 且不进 conntrack（避免 Linux conntrack 旧项/回复元组冲突）；语义上等价于丢弃被过滤入站包，但不模拟某些 NAT 的 '先建无 NAT conntrack 项' 实现细节。",
            "候选含不可达的私网 host 候选（NAT profile），故 P1 线包计数包含发往不可达 host 候选的包（2–3 候选）；P1<20 仅对 early/hit 轮判定，回退/S0 单列实际值。",
            "file 候选无 SMTP 提交/IMAP PAV/首扫/索引延迟/限流；hop1/hop2 为受控延迟，非真实 PAV；e2e 不含真实 MTA/收件箱时间。",
            "n=3/5 的格级统计仅作描述性（Wilson 区间宽）；不做强显著性推断；机制结论以全量 291 次尝试与逐轮一致性为准。",
            "harness 源码副本仍含受控 testbed 10.x 常量；归档数据/raw/摘要/文档已用占位符；原始未脱敏日志只在 <raw-archive>/T03。",
        ],
    }
    summary["rounds_by_cell"] = {
        c: {arm: sum(1 for r in rows if r.get("cell") == c and r.get("arm") == arm) for arm in ARMS}
        for c in present_cells
    }
    return sanitize_obj(summary)


# ---------------------------------------------------------------------------
# Rendering & writing derived outputs
# ---------------------------------------------------------------------------
def _fmt_num(v: Any, nd: int = 3, dash: str = "—") -> str:
    if v is None:
        return dash
    try:
        return f"{float(v):.{nd}f}"
    except (TypeError, ValueError):
        return dash


def _err_text(errs: dict[str, int] | None) -> str:
    if not errs:
        return ""
    return ", ".join(f"{k}×{v}" for k, v in sorted(errs.items()))


def _arm_cell_text(arm: str, st: dict[str, Any]) -> str:
    n = st.get("n") or 0
    ok = st.get("n_ok") or 0
    parts = [f"ok {ok}/{n}"]
    if arm == "M1a_early":
        parts.append(f"early {st.get('n_early_used') or 0}/{n}")
    if arm == "M1b_one_delivery":
        parts.append(f"hit {st.get('n_hit') or 0}/{n}")
        parts.append(f"fb {st.get('n_fallback') or 0}/{n}")
    parts.append(f"mail {_fmt_num(st.get('emails_mean'), 2)}")
    e2e = (st.get("e2e_s") or {}).get("p50")
    if e2e is not None:
        parts.append(f"e2e {_fmt_num(e2e, 2)}")
    err = _err_text(st.get("error_codes"))
    if err:
        parts.append(f"[{err}]")
    return "; ".join(parts)


def render_cell_arm_table_md(summary: dict[str, Any]) -> str:
    lines = [
        "# T03 格×臂完整表（25 格 × 3 臂）",
        "",
        "说明：n/ok 为尝试/成功数；`early` 仅 M1a 列；`hit`/`fb` 仅 M1b 列；`mail` 为平均 emails；`e2e` 为 ok 轮 P50（秒）；方括号为失败码计数。全部尝试入分母，失败/回退/早退不删。",
        "",
        "| cell | S0_serial | M1a_early | M1b_one_delivery |",
        "|---|---|---|---|",
    ]
    for cell in summary["cells_tested"]:
        ca = summary["cell_arm"][cell]
        lines.append(
            f"| {cell} | {_arm_cell_text('S0_serial', ca['S0_serial'])} | "
            f"{_arm_cell_text('M1a_early', ca['M1a_early'])} | "
            f"{_arm_cell_text('M1b_one_delivery', ca['M1b_one_delivery'])} |"
        )
    lines += [
        "",
        "## 预测命中",
        "",
        f"- 逐轮预测命中：**{summary['prediction_match_total']}/{summary['n_rows']}**（预测见 `T03/PROTOCOL.md` 附录 B）。",
    ]
    return "\n".join(lines) + "\n"


def write_cell_arm_csv(summary: dict[str, Any], path: Path) -> None:
    import csv

    cols = [
        "cell",
        "arm",
        "prediction",
        "n",
        "n_ok",
        "success_rate",
        "n_early_used",
        "n_hit",
        "n_fallback",
        "n_emails_one",
        "n_emails_two",
        "emails_mean",
        "e2e_p50_s",
        "e2e_p95_s",
        "p1_wire_max",
        "p1_wire_mean",
        "error_codes",
        "prediction_match",
    ]
    rows_out = []
    for cell in summary["cells_tested"]:
        for arm in ARMS:
            st = summary["cell_arm"][cell][arm]
            e2e = st.get("e2e_s") or {}
            p1 = st.get("p1_wire_s") or {}
            rows_out.append(
                {
                    "cell": cell,
                    "arm": arm,
                    "prediction": st.get("prediction"),
                    "n": st.get("n"),
                    "n_ok": st.get("n_ok"),
                    "success_rate": st.get("success_rate"),
                    "n_early_used": st.get("n_early_used"),
                    "n_hit": st.get("n_hit"),
                    "n_fallback": st.get("n_fallback"),
                    "n_emails_one": st.get("n_emails_one"),
                    "n_emails_two": st.get("n_emails_two"),
                    "emails_mean": st.get("emails_mean"),
                    "e2e_p50_s": e2e.get("p50"),
                    "e2e_p95_s": e2e.get("p95"),
                    "p1_wire_max": st.get("p1_wire_max"),
                    "p1_wire_mean": p1.get("mean"),
                    "error_codes": "|".join(f"{k}:{v}" for k, v in sorted((st.get("error_codes") or {}).items())),
                    "prediction_match": st.get("prediction_match"),
                }
            )
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        w.writerows(rows_out)


def render_profile_arm_table_md(summary: dict[str, Any]) -> str:
    lines = [
        "# T03 profile×arm 聚合表",
        "",
        "A 侧聚合按 `profile_a` 合并所有 B；B 侧聚合按 `profile_b` 合并所有 A；均含全部尝试（失败/回退/早退入分母）。",
        "",
    ]
    for title, key in (("A profile（initiator）", "profile_a_arm"), ("B profile（responder）", "profile_b_arm")):
        lines += [
            f"## {title}",
            "",
            "| profile | arm | n/ok | early | hit | fb | emails1 | e2e P50 | e2e P95 | P1 max | P1 mean | errors |",
            "|---|---|---|---|---|---|---|---|---|---|---|---|",
        ]
        for prof in PROFILES:
            for arm in ARMS:
                st = summary[key][prof][arm]
                e2e = st.get("e2e_s") or {}
                p1 = st.get("p1_wire_s") or {}
                lines.append(
                    f"| {prof} | {arm} | {st.get('n_ok')}/{st.get('n')} | "
                    f"{st.get('n_early_used')}/{st.get('n')} | {st.get('n_hit')}/{st.get('n')} | "
                    f"{st.get('n_fallback')}/{st.get('n')} | {st.get('n_emails_one')} | "
                    f"{_fmt_num(e2e.get('p50'), 3)} | {_fmt_num(e2e.get('p95'), 3)} | "
                    f"{st.get('p1_wire_max')} | {_fmt_num(p1.get('mean'), 1)} | {_err_text(st.get('error_codes'))} |"
                )
        lines.append("")
    return "\n".join(lines) + "\n"


def write_profile_arm_csv(summary: dict[str, Any], path: Path) -> None:
    import csv

    cols = [
        "side",
        "profile",
        "arm",
        "n",
        "n_ok",
        "success_rate",
        "n_early_used",
        "n_hit",
        "n_fallback",
        "n_emails_one",
        "emails_mean",
        "e2e_p50_s",
        "e2e_p95_s",
        "p1_wire_max",
        "p1_wire_mean",
        "error_codes",
    ]
    rows_out = []
    for side, key in (("A", "profile_a_arm"), ("B", "profile_b_arm")):
        for prof in PROFILES:
            for arm in ARMS:
                st = summary[key][prof][arm]
                e2e = st.get("e2e_s") or {}
                p1 = st.get("p1_wire_s") or {}
                rows_out.append(
                    {
                        "side": side,
                        "profile": prof,
                        "arm": arm,
                        "n": st.get("n"),
                        "n_ok": st.get("n_ok"),
                        "success_rate": st.get("success_rate"),
                        "n_early_used": st.get("n_early_used"),
                        "n_hit": st.get("n_hit"),
                        "n_fallback": st.get("n_fallback"),
                        "n_emails_one": st.get("n_emails_one"),
                        "emails_mean": st.get("emails_mean"),
                        "e2e_p50_s": e2e.get("p50"),
                        "e2e_p95_s": e2e.get("p95"),
                        "p1_wire_max": st.get("p1_wire_max"),
                        "p1_wire_mean": p1.get("mean"),
                        "error_codes": "|".join(f"{k}:{v}" for k, v in sorted((st.get("error_codes") or {}).items())),
                    }
                )
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        w.writerows(rows_out)


def render_classification_table_md(summary: dict[str, Any]) -> str:
    cls = summary.get("classification") or {}
    lines = [
        "# T03 NAT 分类实测表（STUN 双目标映射 + 外部过滤探测）",
        "",
        "方法：同一客户端 socket 向 `<stun-1>:3478`、`<stun-2>:3478` 发 STUN Binding；随后 8 个探测从 s1/s2/s3 发往 M1/M2（p1 s1:3478→M1；p2 s1:3479→M1；p3 s1:3478→M2；p4 s3:3480→M1；p5 s2:3478→M2；p6 s2:3479→M2；p7 s2:3478→M1；p8 s3:3480→M2；s3 从未被客户端联系）。",
        "",
        f"- 全部 10 条 match：**{cls.get('all_match')}**",
        "",
        "| side | profile | expected (mapping/filtering/translated) | mapped_1 | mapped_2 | arrivals | inferred | match | mismatches |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for r in cls.get("summary") or []:
        prof = r.get("profile")
        obs = r.get("observed") or {}
        spec = PROFILE_SPEC.get(prof, {})
        lines.append(
            f"| {r.get('side')} | {prof} | {spec.get('mapping')}/{spec.get('filtering')}/{spec.get('translated')} | "
            f"{obs.get('mapped_1')} | {obs.get('mapped_2')} | {','.join(obs.get('arrivals') or [])} | "
            f"{obs.get('inferred_profile')}/{obs.get('mapping')}/{obs.get('filtering')} | {r.get('match')} | "
            f"{'; '.join(r.get('mismatches') or [])} |"
        )
    return "\n".join(lines) + "\n"


def render_fallback_cost_md(summary: dict[str, Any]) -> str:
    fc = summary["fallback_cost"]
    a = fc["c11a"]
    b = fc["c11b"]
    lines = [
        "# T03 M1b 回退代价（vs S0）",
        "",
        "配对口径：同 cell、同 arm_round（共用 hop 抖动）下 `e2e(M1b fallback, ok) − e2e(S0, ok)`；回退格为 M1b 发生 fallback 的格。",
        "",
        "## 判据",
        "",
        f"- **C11a（硬）**：{a['criterion']} → n={a['n_paired']}/{a['n_fallback_ok']} pairs，max delta={_fmt_num(a['max_delta_s'])}, median={_fmt_num(a['median_delta_s'])} → **{'PASS' if a['pass'] else 'FAIL'}**",
        f"- **C11b（报告项）**：{b['criterion']} → n={b['n_checked']}，max delta vs S0 P50={_fmt_num(b['max_delta_vs_s0_p50_s'])}, median={_fmt_num(b['median_delta_vs_s0_p50_s'])}, over 1.5s={b['n_over_1p5s']} → **{'PASS' if b['pass'] else 'OVER'}**（结构性原因：A 严格/APDM 时 A 在 grace 内收不到任何 B 的 P1，grace 1.5 s 在关键路径上，再加 0–0.2 s 探测定量）",
        "",
        "## 按格汇总",
        "",
        "| cell | n_fb_ok | e2e M1b P50 | e2e S0 P50 | paired delta median | paired delta max | delta vs S0 P50 max | C11a | C11b |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for c in fc["per_cell"]:
        lines.append(
            f"| {c['cell']} | {c['n_fallback_ok']} | {_fmt_num((c['e2e_m1b_fallback_s'] or {}).get('p50'))} | "
            f"{_fmt_num((c['e2e_s0_s'] or {}).get('p50'))} | {_fmt_num((c['delta_paired_s'] or {}).get('p50'))} | "
            f"{_fmt_num((c['delta_paired_s'] or {}).get('max'))} | {_fmt_num((c['delta_vs_s0_p50_s'] or {}).get('max'))} | "
            f"{c['c11a_all_ok']} | {c['c11b_all_ok']} |"
        )
    lines += [
        "",
        "## 逐轮配对明细",
        "",
        "| cell | arm_round | run_id | e2e M1b | e2e S0 | delta paired | grace+0.5 | C11a | delta vs S0 P50 | C11b | P1 |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for p in fc["pairs"]:
        lines.append(
            f"| {p['cell']} | {p['arm_round']} | {p['run_id']} | {_fmt_num(p['e2e_m1b_fallback_s'])} | "
            f"{_fmt_num(p['e2e_s0_paired_s'])} | {_fmt_num(p['delta_paired_s'])} | {_fmt_num(p['grace_plus_0_5_s'])} | "
            f"{p['c11a_bound_ok']} | {_fmt_num(p['delta_vs_s0_p50_s'])} | {p['c11b_strict_1_5_ok']} | {p['p1_wire_est']} |"
        )
    return "\n".join(lines) + "\n"


def write_fallback_csv(summary: dict[str, Any], path: Path) -> None:
    import csv

    cols = [
        "cell",
        "arm_round",
        "run_id",
        "e2e_m1b_fallback_s",
        "e2e_s0_paired_s",
        "delta_paired_s",
        "grace_effective_s",
        "grace_plus_0_5_s",
        "c11a_bound_ok",
        "s0_p50_s",
        "delta_vs_s0_p50_s",
        "c11b_strict_1_5_ok",
        "p1_wire_est",
        "emails_sent",
    ]
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        for p in summary["fallback_cost"]["pairs"]:
            w.writerow({k: p.get(k) for k in cols})


def write_rounds_index(summary: dict[str, Any], md_path: Path, csv_path: Path) -> None:
    import csv

    cols = [
        "round",
        "run_id",
        "cell",
        "arm",
        "arm_round",
        "ok",
        "error_code",
        "early_used",
        "m1b_hit",
        "m1b_fallback",
        "m1b_hit_via",
        "emails_sent",
        "e2e_s",
        "p1_wire_est",
        "hop1_s",
        "hop2_s",
        "elapsed_s",
        "prediction",
        "prediction_match",
    ]
    with csv_path.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        for r in summary["rounds"]:
            w.writerow({k: r.get(k) for k in cols})
    lines = [
        "# T03 逐轮索引（失败/回退/早退轮；全量见 CSV）",
        "",
        "| round | run_id | cell | arm | ar | ok | err | early | hit | fb | via | mail | e2e | p1 | wall |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for r in summary["rounds"]:
        if r["ok"] and not r["m1b_fallback"] and not r["early_used"] and r["arm"] != "M1a_early":
            # keep table focused on informative rows: failures + fallbacks + early/M1b
            if not r["m1b_hit"]:
                continue
        lines.append(
            f"| {r['round']} | {r['run_id']} | {r['cell']} | {r['arm']} | {r['arm_round']} | {r['ok']} | "
            f"{r['error_code'] or ''} | {int(bool(r['early_used']))} | {int(bool(r['m1b_hit']))} | "
            f"{int(bool(r['m1b_fallback']))} | {r['m1b_hit_via'] or ''} | {r['emails_sent']} | "
            f"{_fmt_num(r['e2e_s'])} | {r['p1_wire_est']} | {_fmt_num(r['elapsed_s'], 2)} |"
        )
    # also include all failures and fallbacks explicitly (already covered) + list failures
    lines += ["", "## 失败轮（全部保留）", ""]
    if summary["failures"]:
        lines += ["| run_id | cell | arm | ar | error | a_err | b_err | mails | early | hit | fb |", "|---|---|---|---|---|---|---|---|---|---|---|"]
        for f in summary["failures"]:
            lines.append(
                f"| {f.get('run_id')} | {f.get('cell')} | {f.get('arm')} | {f.get('arm_round')} | "
                f"{f.get('error_code')} | {f.get('a_error_code')} | {f.get('b_error_code')} | "
                f"{f.get('emails_sent')} | {int(bool(f.get('early_used')))} | {int(bool(f.get('m1b_hit')))} | "
                f"{int(bool(f.get('m1b_fallback')))} |"
            )
    else:
        lines.append("- 无失败轮。")
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def render_summary_md(summary: dict[str, Any]) -> str:
    crit = summary["criteria"]
    checks = crit["checks"]
    acc = summary["acceptance"]
    lines = [
        "# T03 E-NAT：受控 netns 过滤/混合 NAT 矩阵 — 结果摘要",
        "",
        f"- 生成时间：{summary['generated_at']}；tag=`{summary['tag']}`；harness `{summary['harness_version']}`；seed={summary['seed']}",
        f"- 代码：commit `{summary['code_commit']}`，digest `{summary['code_digest']}`（VM A `~/b1/stray` 与本地 HEAD `p2p/`+`remote_probe.py` 一致）",
        f"- 尝试：**{summary['n_rows']}** / 计划 {summary['planned_total']}；成功 {summary['n_ok']}、失败 {summary['n_failed']}、harness 失败 {summary['n_harness_failures']}；`stop_reason={summary['stop_reason'] or '-'}`",
        f"- 邮件（file 候选）：合计 {summary['emails_total']}；单投递轮 {summary['emails_one_rounds']}、两封轮 {summary['emails_two_rounds']}；M1b hit {summary['n_m1b_hit']}、M1b fallback {summary['n_m1b_fallback']}、early_used {summary['n_early_used']}",
        f"- 矩阵运行耗时（汇总）：{_fmt_num(summary['matrix_wall_s'], 1)} s；逐轮 wall 和 {_fmt_num(summary['wall_sum_s'], 1)} s",
        f"- 预测命中：**{summary['prediction_match_total']}/{summary['n_rows']}**；**总体验收：{'PASS' if acc['overall_pass'] else 'FAIL'}**（硬判据失败：{acc['hard_failures'] or '无'}；报告项：{list(crit['report_only'])}）",
        "",
        "> 这是**受控 rootless netns + nftables + 延迟 file 信令**的机制验证，不是真实邮件/真实运营商 NAT/公网；不把本表 e2e/PAV 外推真实网络。",
        "",
        "## 1. 一页结论（按预注册假设）",
        "",
    ]
    # derive key numbers for conclusion bullets
    def agg(cells: list[str], arm: str) -> dict[str, Any]:
        rs = summary["cell_arm"]
        out = {"n": 0, "ok": 0, "early": 0, "hit": 0, "fb": 0, "mail1": 0, "err": {}}
        for c in cells:
            if c not in rs:
                continue
            st = rs[c][arm]
            out["n"] += st["n"]
            out["ok"] += st["n_ok"]
            out["early"] += st["n_early_used"]
            out["hit"] += st["n_hit"]
            out["fb"] += st["n_fallback"]
            out["mail1"] += st["n_emails_one"]
            for k, v in (st.get("error_codes") or {}).items():
                out["err"][k] = out["err"].get(k, 0) + v
        return out

    r3 = {arm: agg(A_REACHABLE, arm) for arm in ARMS}
    r4 = {arm: agg(A_STRICT_B_REACH_OR_STRICT, arm) for arm in ARMS}
    r5 = {arm: agg(["adf_to_apdm"], arm) for arm in ARMS}
    r6 = {arm: agg(["apdf_to_apdm"], arm) for arm in ARMS}
    r7a = {arm: agg(APDM_REACHABLE, arm) for arm in ARMS}
    r7b = {arm: agg(["apdm_to_apdf"], arm) for arm in ARMS}
    r7c = {arm: agg(["apdm_to_apdm"], arm) for arm in ARMS}
    fc = summary["fallback_cost"]
    fail_err: dict[str, int] = {}
    for f in summary["failures"]:
        k = str(f.get("error_code") or "?")
        fail_err[k] = fail_err.get(k, 0) + 1
    lines += [
        f"- **H1（A 可达 → 一跳）**：A∈{{public,fullcone}}（10 格，{r3['S0_serial']['n']}×3 臂）S0 ok {r3['S0_serial']['ok']}/{r3['S0_serial']['n']}；M1a early {r3['M1a_early']['early']}/{r3['M1a_early']['n']} 且 ok {r3['M1a_early']['ok']}/{r3['M1a_early']['n']}；M1b hit {r3['M1b_one_delivery']['hit']}/{r3['M1b_one_delivery']['n']}、单投递 emails=1 {r3['M1b_one_delivery']['mail1']}/{r3['M1b_one_delivery']['n']}、ok {r3['M1b_one_delivery']['ok']}/{r3['M1b_one_delivery']['n']} → 与预测{'一致' if checks['C3_A_reachable_early_and_m1b_hit']['pass'] else '不一致'}（含 B=adf/apdf/apdm 的严格/混合格）。",
        f"- **H2（A 严格过滤 → 早探测失败回退，回退后可通）**：A∈{{adf,apdf}} × B∈{{public,fullcone,adf,apdf}}（8 格）S0 ok {r4['S0_serial']['ok']}/{r4['S0_serial']['n']}；M1a early {r4['M1a_early']['early']}/{r4['M1a_early']['n']}、ok {r4['M1a_early']['ok']}/{r4['M1a_early']['n']}；M1b fallback {r4['M1b_one_delivery']['fb']}/{r4['M1b_one_delivery']['n']}、ok {r4['M1b_one_delivery']['ok']}/{r4['M1b_one_delivery']['n']} → {'一致' if checks['C4_A_strict_x_B_reachable_or_strict_fallback']['pass'] else '不一致'}。",
        f"- **H3a（adf × apdm）**：S0 ok {r5['S0_serial']['ok']}/{r5['S0_serial']['n']}；M1a early {r5['M1a_early']['early']}/{r5['M1a_early']['n']}、ok {r5['M1a_early']['ok']}/{r5['M1a_early']['n']}；M1b fallback {r5['M1b_one_delivery']['fb']}/{r5['M1b_one_delivery']['n']}、ok {r5['M1b_one_delivery']['ok']}/{r5['M1b_one_delivery']['n']} → ADF 按源 IP 放行、回退可通，{'一致' if checks['C5_adf_x_apdm_fallback_success']['pass'] else '不一致'}。",
        f"- **H3b（apdf × apdm）**：S0/M1a/M1b ok {r6['S0_serial']['ok']}/{r6['S0_serial']['n']}、{r6['M1a_early']['ok']}/{r6['M1a_early']['n']}、{r6['M1b_one_delivery']['ok']}/{r6['M1b_one_delivery']['n']}；失败码 {r6['S0_serial']['err']} → APDF 按端口 + APDM 源端口变化导致双向不通，{'一致' if checks['C6_apdf_x_apdm_E_NO_PATH']['pass'] else '不一致'}。",
        f"- **H3c（A=apdm 边界）**：apdm→{{public,fullcone,adf}}：S0 ok {r7a['S0_serial']['ok']}/{r7a['S0_serial']['n']}、M1a early {r7a['M1a_early']['early']}/{r7a['M1a_early']['n']}、M1b fallback {r7a['M1b_one_delivery']['fb']}/{r7a['M1b_one_delivery']['n']}、ok {r7a['M1b_one_delivery']['ok']}/{r7a['M1b_one_delivery']['n']}；apdm→apdf：ok {r7b['S0_serial']['ok']}/{r7b['S0_serial']['n']} / {r7b['M1a_early']['ok']}/{r7b['M1a_early']['n']} / {r7b['M1b_one_delivery']['ok']}/{r7b['M1b_one_delivery']['n']}（{r7b['S0_serial']['err']}）；apdm→apdm：ok {r7c['S0_serial']['ok']}/{r7c['S0_serial']['n']} / {r7c['M1a_early']['ok']}/{r7c['M1a_early']['n']} / {r7c['M1b_one_delivery']['ok']}/{r7c['M1b_one_delivery']['n']}（{r7c['S0_serial']['err']}；M1b fallback {r7c['M1b_one_delivery']['fb']}/{r7c['M1b_one_delivery']['n']}）→ {'一致' if checks['C7_A_apdm_boundaries']['pass'] else '不一致'}。",
        f"- **H4（回退代价）**：M1b fallback ok {fc['c11a']['n_fallback_ok']} 轮，配对 {fc['c11a']['n_paired']} 轮；paired delta max {_fmt_num(fc['c11a']['max_delta_s'])} s、median {_fmt_num(fc['c11a']['median_delta_s'])} s；C11a（≤ grace+0.5 s = +2.0 s）**{'PASS' if fc['c11a']['pass'] else 'FAIL'}**；C11b（≤ S0 P50+1.5 s，报告项）max {_fmt_num(fc['c11b']['max_delta_vs_s0_p50_s'])} s、超 1.5 s {fc['c11b']['n_over_1p5s']}/{fc['c11b']['n_checked']} 轮（**{'PASS' if fc['c11b']['pass'] else 'OVER'}**；机制上 grace 1.5 s 在关键路径 + 0–0.2 s 探测定量）。",
        f"- **H5（失败分类）**：全部失败 {summary['n_failed']} 轮，错误码 {_err_text(fail_err) or '无'}；仅预期格失败、无 E_MSG/E_QUIC/E_SIGNAL/E_KEY/harness → {'一致' if checks['C8_failure_taxonomy_expected_only']['pass'] else '不一致'}。",
        "",
        "## 2. 预注册判据检查（C1–C13）",
        "",
        "| 判据 | 类型 | 结果 | 详情 |",
        "|---|---|---|---|",
    ]
    for name, c in checks.items():
        kind = "硬" if c.get("hard") else "报告项"
        res = "PASS" if c.get("pass") else ("FAIL" if c.get("pass") is False else "N/A")
        detail = str(c.get("detail") or "").replace("|", "/")
        lines.append(f"| {name} | {kind} | **{res}** | {detail[:400]} |")
    lines += [
        "",
        "## 3. 结果速览（25 格 × 3 臂）",
        "",
        "完整格×臂表见 `t03_nat_cell_arm_table.md`；profile×arm 聚合见 `t03_nat_profile_arm_table.md`。",
        "",
        "| cell | S0_serial | M1a_early | M1b_one_delivery |",
        "|---|---|---|---|",
    ]
    for cell in summary["cells_tested"]:
        ca = summary["cell_arm"][cell]
        lines.append(
            f"| {cell} | {_arm_cell_text('S0_serial', ca['S0_serial'])} | "
            f"{_arm_cell_text('M1a_early', ca['M1a_early'])} | "
            f"{_arm_cell_text('M1b_one_delivery', ca['M1b_one_delivery'])} |"
        )
    lines += [
        "",
        "## 4. M1b 回退代价（配对 vs S0）",
        "",
        f"- C11a：{fc['c11a']['criterion']} → **{'PASS' if fc['c11a']['pass'] else 'FAIL'}**（pairs {fc['c11a']['n_paired']}/{fc['c11a']['n_fallback_ok']}，max {_fmt_num(fc['c11a']['max_delta_s'])} s，median {_fmt_num(fc['c11a']['median_delta_s'])} s）",
        f"- C11b（报告项）：{fc['c11b']['criterion']} → **{'PASS' if fc['c11b']['pass'] else 'OVER'}**（max {_fmt_num(fc['c11b']['max_delta_vs_s0_p50_s'])} s，超 1.5 s {fc['c11b']['n_over_1p5s']}/{fc['c11b']['n_checked']} 轮）",
        "",
        "| cell | n_fb_ok | paired median | paired max | vs S0 P50 max | C11a | C11b |",
        "|---|---|---|---|---|---|---|",
    ]
    for c in fc["per_cell"]:
        lines.append(
            f"| {c['cell']} | {c['n_fallback_ok']} | {_fmt_num((c['delta_paired_s'] or {}).get('p50'))} | "
            f"{_fmt_num((c['delta_paired_s'] or {}).get('max'))} | {_fmt_num((c['delta_vs_s0_p50_s'] or {}).get('max'))} | "
            f"{c['c11a_all_ok']} | {c['c11b_all_ok']} |"
        )
    lines += [
        "",
        "明细见 `t03_nat_fallback_cost.md`。",
        "",
        "## 5. 失败与回退分类",
        "",
    ]
    if summary["failures"]:
        lines += ["| run_id | cell | arm | ar | error | a_err | b_err | emails | early | hit | fb |", "|---|---|---|---|---|---|---|---|---|---|---|"]
        for f in summary["failures"]:
            lines.append(
                f"| {f.get('run_id')} | {f.get('cell')} | {f.get('arm')} | {f.get('arm_round')} | {f.get('error_code')} | "
                f"{f.get('a_error_code')} | {f.get('b_error_code')} | {f.get('emails_sent')} | "
                f"{int(bool(f.get('early_used')))} | {int(bool(f.get('m1b_hit')))} | {int(bool(f.get('m1b_fallback')))} |"
            )
    else:
        lines.append("- 无失败轮。")
    ev = summary["evidence"]
    lines += [
        "",
        "## 6. 测试台/NAT 分类与证据",
        "",
        f"- **分类**：`nat_classification.json` 10/10 match = **{summary['classification'].get('all_match')}**；明细见 `t03_nat_classification_table.md`。",
        f"- **逐轮映射一致性**（由 A/B Session 的 `STUN_OK` 与 `my_candidates`/`peer_candidates` 对照 profile 检查）：{ev['mapping_consistency']['n_ok']}/{ev['mapping_consistency']['n_total']}（rate={ev['mapping_consistency']['rate']}）。",
        f"- **信令 hop 实测**：hop1 P50={_fmt_num((ev['hop1_s'] or {}).get('p50'))} s（n={(ev['hop1_s'] or {}).get('n')}），hop2 P50={_fmt_num((ev['hop2_s'] or {}).get('p50'))} s（n={(ev['hop2_s'] or {}).get('n')}）；relay 实际 hop1 P50={_fmt_num((ev['relay_hop1_actual_s'] or {}).get('p50'))} s、hop2 P50={_fmt_num((ev['relay_hop2_actual_s'] or {}).get('p50'))} s。",
        f"- **nft 计数（raw 链）**：解析 {ev['nft_counters']['rounds_parsed']} 轮 `net_debug`；聚合 packets：过滤丢弃 `{ev['nft_counters']['categories']['match_drop']['packets']}`（命中规则 {ev['nft_counters']['categories']['match_drop']['rules_hit']} 次）、允许入站 `{ev['nft_counters']['categories']['match_allow_in']['packets']}`、出站 zone2 `{ev['nft_counters']['categories']['out_zone2']['packets']}`、SNAT `{ev['nft_counters']['categories']['snat']['packets']}`、DNAT `{ev['nft_counters']['categories']['dnat']['packets']}`（nat 链只对每连接首包计数；raw 链每包计数）。",
        "- 分类方法/探测矩阵见 `T03/PROTOCOL.md` §3 与 `t03_nat_classification_table.md`；逐轮证据在 `T03/raw/<run>/`（`A_events/B_events/meta`，含 `net_debug` 脱敏快照）与 `<raw-archive>/T03/<tag>/`（原始）。",
        "",
        "## 7. 与预期不一致 / 需注意的边界",
        "",
    ]
    mism = [
        name
        for name, c in checks.items()
        if c.get("pass") is False
    ]
    if mism:
        for name in mism:
            lines.append(f"- **{name}**：{checks[name].get('detail')}")
        lines.append("- 处理：先查协议/测试台/代码；不修改判据硬凑；详见 `T03/PROTOCOL.md` §14 与 `T03/README.md`。")
    else:
        lines.append("- 全部硬判据通过；报告项（C11b）结果见上（如超 +1.5 s 已在 §4 与限制中说明，属 grace 在关键路径上的结构性代价）。")
    lines += [
        "- 已知机制边界：A=APDM 时 A 无法收到 B 发往其 STUN 映射端口的 unsolicited P1（映射按目的地址变化），故早探测/预探测失败、只能回退；apdm×apdm 由 `apdm_early_exit=True` 早退 E_SYMMETRIC_NAT（未改代码，如实记录）；apdf×apdm 与 apdm×apdf 双向不通（APDF 按端口 + APDM 源端口变化）。",
        "- 预期 ADF×APDM 可通（ADF 只按源 IP）、APDF×APDM 不通（按端口）；apdm×adf 可通、apdm×apdf 不通：与预测一致。",
        "",
        "## 8. 限制（摘要）",
        "",
    ]
    for lim in summary["limits"]:
        lines.append(f"- {lim}")
    lines += [
        "",
        "## 9. 复算入口",
        "",
        "```bash",
        "# 从归档行/raw 复算本摘要（无需 netns）",
        "~/stray/.venv/bin/python experiments/b1/t03_netns_matrix.py --summarize-only \\",
        "  --out-dir <T03> --raw-root <<raw-archive>/T03/T03_matrix_20261219>",
        "```",
        "",
        "脚本副本：`T03/derived/scripts/t03_netns_matrix.py`；运行参数/计划：`T03/derived/t03_run_manifest.json`；全部逐轮：`T03/derived/t03_nat_rounds_index.csv`。",
    ]
    return "\n".join(lines) + "\n"


def write_summary(
    out_dir: Path,
    *,
    raw_root: Path | None = None,
    tag: str = "",
) -> dict[str, Any]:
    inputs = _load_inputs(out_dir, raw_root)
    rows = inputs["rows"]
    if not rows:
        raise SystemExit(f"no rows found under {out_dir}")
    derived = out_dir / "derived"
    derived.mkdir(parents=True, exist_ok=True)
    summary = build_summary(inputs, out_dir=out_dir, raw_root=raw_root, tag=tag)
    _atomic_write_json(derived / "t03_nat_summary.json", summary)
    _atomic_write_text(derived / "t03_nat_summary.md", render_summary_md(summary))
    _atomic_write_text(derived / "t03_nat_cell_arm_table.md", render_cell_arm_table_md(summary))
    write_cell_arm_csv(summary, derived / "t03_nat_cell_arm_table.csv")
    _atomic_write_text(derived / "t03_nat_profile_arm_table.md", render_profile_arm_table_md(summary))
    write_profile_arm_csv(summary, derived / "t03_nat_profile_arm_table.csv")
    _atomic_write_text(derived / "t03_nat_classification_table.md", render_classification_table_md(summary))
    _atomic_write_text(derived / "t03_nat_fallback_cost.md", render_fallback_cost_md(summary))
    write_fallback_csv(summary, derived / "t03_nat_fallback_cost.csv")
    write_rounds_index(summary, derived / "t03_nat_rounds_index.md", derived / "t03_nat_rounds_index.csv")
    manifest = inputs.get("manifest") or {}
    if manifest:
        # write manifest into derived (sanitised; no credentials/IPs expected)
        _atomic_write_json(derived / "t03_run_manifest.json", sanitize_obj(manifest))
    # Final archive-wide whitelist scan after all derived files were written.
    final_wl = scan_output_dir(out_dir, rows)
    c13_name = "C13_whitelist_no_real_mail_public_ip_or_secrets"
    if c13_name in summary["criteria"]["checks"]:
        chk = summary["criteria"]["checks"][c13_name]
        chk["pass"] = bool(final_wl["pass"])
        chk["detail"] = f"hits={final_wl['hits'][:8]} files_scanned={final_wl['files_scanned']}"
        hard_fail = [k for k, v in summary["criteria"]["checks"].items() if v.get("hard") and v.get("pass") is False]
        summary["criteria"]["hard_failures"] = hard_fail
        summary["criteria"]["overall_pass"] = not hard_fail
        summary["acceptance"] = {
            "overall_pass": not hard_fail,
            "hard_failures": hard_fail,
            "checks": summary["criteria"]["checks"],
        }
        summary["whitelist_scan_final"] = final_wl
        _atomic_write_json(derived / "t03_nat_summary.json", summary)
        _atomic_write_text(derived / "t03_nat_summary.md", render_summary_md(summary))
    return summary


def _copy_script_to_derived(out_dir: Path, script_path: str) -> None:
    src = Path(script_path)
    dest = out_dir / "derived" / "scripts" / "t03_netns_matrix.py"
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        if src.resolve() != dest.resolve():
            shutil.copy2(src, dest)
        try:
            os.chmod(dest, 0o644)
        except OSError:
            pass
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Bootstrap / CLI
# ---------------------------------------------------------------------------
def _sanitize_env_path() -> None:
    os.environ["PATH"] = "/usr/sbin:/sbin:/usr/bin:/bin:" + os.environ.get("PATH", "")


def _prepare_unshare() -> None:
    """Inside ``unshare -Urnm``: private /run and /run/netns, forwarding."""
    _sanitize_env_path()
    if os.geteuid() != 0:
        raise SystemExit(
            "T03 netns mode needs root inside a user namespace; run via unshare -Urnm "
            "(the harness self-bootstraps unless --no-reexec is given)."
        )
    _run(["mount", "--make-rprivate", "/"])
    # /run becomes a private tmpfs so ip netns state never touches the host.
    _run(["mount", "-t", "tmpfs", "tmpfs", "/run"])
    Path("/run/netns").mkdir(parents=True, exist_ok=True)


def ensure_unshare(argv: list[str]) -> int | None:
    """Re-exec this script inside ``unshare -Urnm`` unless already inside."""
    if os.environ.get("T03_IN_UNSHARE") == "1":
        return None
    if "--no-reexec" in argv or "--internal-role" in argv:
        return None
    if "--summarize-only" in argv or "--analyze-only" in argv:
        return None
    if "--help" in argv or "-h" in argv:
        return None
    unshare = shutil.which("unshare") or "/usr/bin/unshare"
    cmd = [unshare, "-Urnm", sys.executable, os.path.abspath(__file__), *argv]
    env = dict(os.environ)
    env["T03_IN_UNSHARE"] = "1"
    print(f"[bootstrap] exec: {' '.join(cmd[:6])} ...", flush=True)
    return subprocess.call(cmd, env=env)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="T03 E-NAT: rootless netns filtering/mixed NAT matrix harness",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    ap.add_argument("--internal-role", choices=("_stun_node", "_classify_client"), default=None)
    # internal helper arguments
    ap.add_argument("--node", default="")
    ap.add_argument("--ip", default="")
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--alt-port", type=int, default=0)
    ap.add_argument("--ctrl-dir", default="")
    ap.add_argument("--side", default="")
    ap.add_argument("--local-ip", default="")
    ap.add_argument("--local-port", type=int, default=0)
    ap.add_argument("--stun1", default="")
    ap.add_argument("--stun2", default="")
    ap.add_argument("--shared-dir", default="")
    ap.add_argument("--out", default="")
    ap.add_argument("--listen", type=float, default=3.0)
    # main harness arguments
    ap.add_argument("--tag", default="T03_matrix")
    ap.add_argument("--out-dir", default="")
    ap.add_argument("--raw-root", default="")
    ap.add_argument("--work-dir", default="")
    ap.add_argument("--seed", type=int, default=20261219)
    ap.add_argument("--python", default="")
    ap.add_argument("--stray-root", default="")
    ap.add_argument("--classify-only", action="store_true")
    ap.add_argument("--skip-classify", action="store_true")
    ap.add_argument("--pilot", action="store_true", help="small smoke subset (cells/arms/rounds)")
    ap.add_argument("--cells", default="", help="comma-separated cell names (e.g. adf_to_apdm)")
    ap.add_argument("--arms", default="", help="comma-separated arms")
    ap.add_argument("--rounds", type=int, default=0, help="override rounds per arm for every selected cell")
    ap.add_argument("--rounds-by-cell", default="", help="cell=n[,cell=n...]")
    ap.add_argument("--resume", action="store_true")
    ap.add_argument("--overwrite", action="store_true")
    ap.add_argument("--round-timeout", type=float, default=55.0)
    ap.add_argument("--hop1", type=float, default=0.8)
    ap.add_argument("--hop2", type=float, default=1.5)
    ap.add_argument("--hop-jitter", type=float, default=0.1)
    ap.add_argument("--stun-listen", type=float, default=3.0)
    ap.add_argument("--summarize-only", action="store_true", help="regenerate derived summary from existing data")
    ap.add_argument("--analyze-only", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--pcap", action="store_true", help="capture client-side pcap per round (raw root only)")
    ap.add_argument("--code-commit", default="7a264e4", help="b1 commit label recorded in rows")
    ap.add_argument("--keep-netns", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--no-reexec", action="store_true")
    ap.add_argument("--verbose", action="store_true")
    return ap


def _resolve_defaults(args: argparse.Namespace) -> None:
    home = Path.home()
    args.tag = str(args.tag or "T03_matrix")
    if not args.out_dir:
        args.out_dir = str(home / "t03" / "runs" / args.tag)
    if not args.raw_root:
        args.raw_root = str(home / "t03" / "raw13" / args.tag)
    if not args.work_dir:
        args.work_dir = str(Path(args.out_dir) / "_work")
    if not args.python:
        cand = home / "stray" / ".venv" / "bin" / "python"
        args.python = str(cand) if cand.exists() else sys.executable
    if not args.stray_root:
        args.stray_root = str(home / "b1" / "stray")


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    ap = build_parser()
    args = ap.parse_args(argv)
    if args.internal_role == "_stun_node":
        return run_stun_node(args)
    if args.internal_role == "_classify_client":
        return run_classify_client(args)

    # Normal modes below need the rootless netns universe, except summarise.
    if not args.summarize_only and not args.analyze_only and not args.no_reexec:
        rc = ensure_unshare(argv)
        if rc is not None:
            return rc
    _resolve_defaults(args)
    out_dir = Path(args.out_dir)
    raw_root = Path(args.raw_root)
    work_dir = Path(args.work_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    raw_root.mkdir(parents=True, exist_ok=True)
    script_path = os.path.abspath(__file__)

    if args.summarize_only or args.analyze_only:
        summary = write_summary(out_dir, raw_root=raw_root if raw_root.exists() else None, tag=args.tag)
        print(
            f"[summary] rows={summary['n_rows']}/{summary['planned_total']} "
            f"ok={summary['n_ok']} failed={summary['n_failed']} "
            f"overall_pass={summary['acceptance']['overall_pass']} "
            f"hard_failures={summary['acceptance']['hard_failures']}",
            flush=True,
        )
        return 0

    work_dir.mkdir(parents=True, exist_ok=True)
    _prepare_unshare()
    code_identity = compute_code_identity(Path(args.stray_root))
    code_commit = str(args.code_commit or "")
    code_digest = (
        f"p2p:{code_identity['p2p_digest_short']};rp:{code_identity['remote_probe_sha256_short']}"
    )
    env_meta = {
        "python": sys.version.split()[0],
        "kernel": os.uname().release,
        "hostname": socket.gethostname(),
        "aioquic": "",
        "cryptography": "",
        "stray_root": args.stray_root,
        "harness_version": HARNESS_VERSION,
    }
    try:
        cp = _run(
            [
                args.python,
                "-c",
                "import json,aioquic,cryptography;print(json.dumps({'aioquic':aioquic.__version__,'cryptography':cryptography.__version__}))",
            ],
            check=False,
            timeout=15,
        )
        if cp.returncode == 0 and cp.stdout.strip():
            env_meta.update(json.loads(cp.stdout.strip().splitlines()[-1]))
    except Exception:  # noqa: BLE001
        pass
    infra = None
    try:
        infra = setup_stun_infra(work_dir, args.python, script_path)
        _atomic_write_json(
            raw_root / "env_snapshot.json",
            {
                "exp_id": EXP_ID,
                "harness_version": HARNESS_VERSION,
                "t": _now_iso(),
                "python": args.python,
                "stray_root": args.stray_root,
                "script_path": script_path,
                "kernel": os.uname().release,
                "hostname": socket.gethostname(),
                "stun_servers": STUN_SERVERS,
                "hop1": args.hop1,
                "hop2": args.hop2,
                "hop_jitter": args.hop_jitter,
                "seed": args.seed,
                "code_identity": code_identity,
                "env_meta": env_meta,
            },
        )
        cls_archive: dict[str, Any] | None = None
        if args.skip_classify:
            cls_archive = _read_json(out_dir / "nat_classification.json", None)
            if not cls_archive:
                raise SystemExit("--skip-classify needs an existing nat_classification.json in --out-dir")
            print(
                f"[classify] skipped; reused all_match={cls_archive.get('all_match')}",
                flush=True,
            )
        else:
            cls = run_classification(
                out_dir=out_dir,
                raw_root=raw_root,
                work_dir=work_dir,
                python=args.python,
                script_path=script_path,
                infra=infra,
                stun_listen=args.stun_listen,
            )
            cls_archive = cls["archive"]
            print(
                f"[classify] all_match={cls_archive.get('all_match')} "
                f"({sum(1 for x in cls_archive.get('summary', []) if x['match'])}/"
                f"{len(cls_archive.get('summary', []))})",
                flush=True,
            )
        if args.classify_only:
            _copy_script_to_derived(out_dir, script_path)
            if not args.keep_netns and work_dir != out_dir:
                shutil.rmtree(work_dir, ignore_errors=True)
            return 0 if (cls_archive or {}).get("all_match") else 2
        if not (cls_archive or {}).get("all_match"):
            print(
                "[classify] WARNING: NAT classification mismatch; aborting matrix (fix testbed first).",
                file=sys.stderr,
                flush=True,
            )
            return 2
        result = execute_matrix(
            args=args,
            infra=infra,
            out_dir=out_dir,
            raw_root=raw_root,
            work_dir=work_dir,
            code_identity=code_identity,
            env_meta=env_meta,
            code_commit=code_commit,
            code_digest=code_digest,
            cls_archive=cls_archive,
        )
        summary = write_summary(out_dir, raw_root=raw_root, tag=args.tag)
        _copy_script_to_derived(out_dir, script_path)
        if not args.keep_netns and work_dir != out_dir:
            shutil.rmtree(work_dir, ignore_errors=True)
        print(
            f"[summary] rows={summary['n_rows']}/{summary['planned_total']} "
            f"ok={summary['n_ok']} failed={summary['n_failed']} "
            f"overall_pass={summary['acceptance']['overall_pass']} "
            f"hard_failures={summary['acceptance']['hard_failures']} "
            f"report_only={summary['criteria']['report_only']}",
            flush=True,
        )
        return 0
    finally:
        teardown_stun_infra(infra)
        _cleanup_round_namespaces()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        sys.exit(130)
