#!/usr/bin/env python3
"""X2: the cost of renegotiating a new port over mailbox signaling.

Each round runs two sessions on the same two hosts:
  1. baseline: A on port 41100, B on 41101, email signaling;
  2. renegotiation: A on a fresh port, B on 41101, a fresh PSK and a fresh
     mailbox exchange, then punch + connect.

The second session is what a design without socket handoff would have to do
after changing the local port. Its end-to-end time is directly comparable to
the ~61 ms handoff measured in the E3 arms.
"""

from __future__ import annotations

import argparse
import base64
import json
import secrets
import threading
import time
from pathlib import Path

import paramiko

KEY = str(Path.home() / ".ssh" / "straypigeon_exp")
HOSTS = {
    "A": dict(host="<peer-a-ip>", user="peer-a", base="/home/<user>",
              role="initiator", advertise="<peer-a-ip>"),
    "B": dict(host="<peer-b-ip>", user="peer-b", base="/home/<user>",
              role="responder", advertise="<peer-b-ip>"),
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
    path = f"/tmp/session_probe_{label}.json"
    sftp = c.open_sftp()
    with sftp.file(path, "w") as f:
        f.write(json.dumps(cfg))
    sftp.chmod(path, 0o600)
    sftp.close()
    cmd = (
        f"cd {h['base']} && PYTHONPATH={h['base']}/stray "
        f"{h['base']}/stray/.venv/bin/python /tmp/session_probe.py {label} {path}"
    )
    _, so, se = c.exec_command(cmd, timeout=200)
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
    return {"exit": code, "result": last, "stderr": err[-300:]}


def one_session(clients, a_port: int, round_no: int, phase: str) -> dict:
    psk = base64.b64encode(secrets.token_bytes(32)).decode()
    runid = f"x2-{round_no}-{phase}-{int(time.time())}"
    configs = {}
    for label in ("A", "B"):
        h = HOSTS[label]
        configs[label] = {
            "role": h["role"],
            "port": a_port if label == "A" else 41101,
            "advertise_host": h["advertise"],
            "peer_email": EMAILS["B" if label == "A" else "A"],
            "psk_b64": psk,
            "log_dir": f"/tmp/{runid}-{label}",
            "signal": "smtp",
        }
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
    return {
        "runid": runid,
        "A": {
            "exit": results.get("A", {}).get("exit"),
            "ok": bool((results.get("A", {}).get("result") or {}).get("ok")),
            "connect_s": (results.get("A", {}).get("result") or {}).get("connect_s"),
            "events": (results.get("A", {}).get("result") or {}).get("events", []),
        },
        "B": {
            "exit": results.get("B", {}).get("exit"),
            "ok": bool((results.get("B", {}).get("result") or {}).get("ok")),
            "connect_s": (results.get("B", {}).get("result") or {}).get("connect_s"),
            "events": (results.get("B", {}).get("result") or {}).get("events", []),
        },
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=20)
    ap.add_argument("--out", default="experiments/data/x2_renegotiation.json")
    args = ap.parse_args()

    clients = {label: connect(label) for label in ("A", "B")}
    rows = []
    try:
        for r in range(args.rounds):
            # Keep the responder port fixed; the initiator uses a fresh port
            # for the second session. Reuse of A's old port would not test
            # renegotiation.
            baseline = one_session(clients, 41100, r, "baseline")
            time.sleep(1.0)
            reneg = one_session(clients, 41200 + r, r, "reneg")
            rec = {"round": r, "baseline": baseline, "renegotiation": reneg}
            rows.append(rec)
            print(json.dumps(rec, ensure_ascii=False), flush=True)
            time.sleep(0.5)
    finally:
        for c in clients.values():
            c.close()
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(rows, indent=2, ensure_ascii=False))
    print(f"DONE {len(rows)} rounds -> {out}", flush=True)


if __name__ == "__main__":
    main()
