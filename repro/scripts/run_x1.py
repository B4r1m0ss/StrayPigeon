#!/usr/bin/env python3
"""X1: signaling-channel control (mailbox vs HTTP rendezvous).

Runs the same two hosts, the same UDP punch/QUIC code path, and the same
candidate envelope; only the signaling channel changes. Trials of the two
arms are randomly interleaved with a fixed seed.

Usage (from the workspace root, with the StrayPigeon venv which has paramiko):
  /home/Yuxiang/githubs/StrayPigeon/.venv/bin/python experiments/run_x1.py \
      --rounds 2 --arms http --out experiments/data/x1_smoke.json
"""

from __future__ import annotations

import argparse
import base64
import json
import random
import secrets
import sys
import threading
import time
from pathlib import Path

import paramiko

KEY = str(Path.home() / ".ssh" / "straypigeon_exp")
HOSTS = {
    "A": dict(host="<peer-a-ip>", user="peer-a", base="/home/<user>",
              role="initiator", port=41100, advertise="<peer-a-ip>"),
    "B": dict(host="<peer-b-ip>", user="peer-b", base="/home/<user>",
              role="responder", port=41101, advertise="<peer-b-ip>"),
}
EMAILS = dict(A="your-163@example.com", B="your-126@example.com")
PROBE = Path(__file__).parent / "session_probe.py"


def connect(label: str) -> paramiko.SSHClient:
    h = HOSTS[label]
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(h["host"], 22, username=h["user"], key_filename=KEY,
              timeout=10, allow_agent=False, look_for_keys=False)
    sftp = c.open_sftp()
    sftp.put(str(PROBE), "/tmp/session_probe.py")
    sftp.close()
    return c


def run_one(clients, label: str, cfg: dict) -> dict:
    h = HOSTS[label]
    c = clients[label]
    cfg_path = f"/tmp/session_probe_{label}.json"
    sftp = c.open_sftp()
    with sftp.file(cfg_path, "w") as f:
        f.write(json.dumps(cfg))
    sftp.chmod(cfg_path, 0o600)
    sftp.close()
    cmd = (
        f"cd {h['base']} && PYTHONPATH={h['base']}/stray "
        f"{h['base']}/stray/.venv/bin/python /tmp/session_probe.py {label} {cfg_path}"
    )
    _, so, se = c.exec_command(cmd, timeout=260)
    code = so.channel.recv_exit_status()
    out = so.read().decode("utf-8", "replace")
    err = se.read().decode("utf-8", "replace")
    last = {}
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                d = json.loads(line)
                if d.get("event") == "result":
                    last = d
            except Exception:
                pass
    return {"exit": code, "result": last, "stderr": err[-400:], "stdout_tail": out[-1000:]}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=40, help="trials per arm")
    ap.add_argument("--arms", default="email,http")
    ap.add_argument("--seed", type=int, default=20261122)
    ap.add_argument("--out", default="experiments/data/x1_lan.json")
    ap.add_argument("--rdv-url", default="http://122.51.25.6")
    ap.add_argument("--rdv-token", default="straytoken2026")
    args = ap.parse_args()

    arms = [a.strip() for a in args.arms.split(",") if a.strip()]
    seq = [a for a in arms for _ in range(args.rounds)]
    random.Random(args.seed).shuffle(seq)

    clients = {label: connect(label) for label in ("A", "B")}
    rows = []
    started = time.time()
    try:
        for i, arm in enumerate(seq):
            psk = base64.b64encode(secrets.token_bytes(32)).decode()
            runid = f"x1-{arm}-{int(time.time())}-{i}"
            configs = {}
            for label in ("A", "B"):
                h = HOSTS[label]
                cfg = {
                    "role": h["role"],
                    "port": h["port"],
                    "advertise_host": h["advertise"],
                    "peer_email": EMAILS["B" if label == "A" else "A"],
                    "psk_b64": psk,
                    "log_dir": f"/tmp/x1-{runid}-{label}",
                    "signal": "smtp" if arm == "email" else "http",
                    "rdv_url": args.rdv_url,
                    "rdv_token": args.rdv_token,
                }
                configs[label] = cfg

            results = {}

            def run(label: str) -> None:
                try:
                    results[label] = run_one(clients, label, configs[label])
                except Exception as exc:  # noqa: BLE001
                    results[label] = {"exit": -1, "result": {}, "stderr": f"{type(exc).__name__}: {exc}"}

            tb = threading.Thread(target=run, args=("B",))
            tb.start()
            time.sleep(2.0)
            run("A")
            tb.join()

            rec = {"round": i, "arm": arm, "runid": runid, "ts": time.time()}
            for label in ("A", "B"):
                r = results.get(label, {})
                rec[label] = {
                    "exit": r.get("exit"),
                    "ok": bool((r.get("result") or {}).get("ok")),
                    "connect_s": (r.get("result") or {}).get("connect_s"),
                    "events": (r.get("result") or {}).get("events", []),
                    "stderr": r.get("stderr", "")[-300:],
                }
            rows.append(rec)
            print(json.dumps(rec, ensure_ascii=False), flush=True)
    finally:
        for c in clients.values():
            c.close()

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(rows, indent=2, ensure_ascii=False))
    ok = sum(1 for r in rows if r["A"].get("ok") and r["B"].get("ok"))
    print(f"DONE {len(rows)} trials, {ok} ok, elapsed {time.time()-started:.0f}s -> {out}", flush=True)


if __name__ == "__main__":
    main()
