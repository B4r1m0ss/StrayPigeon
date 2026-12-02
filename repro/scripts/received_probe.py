#!/usr/bin/env python3
"""Received-header probe: split mailbox latency into submit / queue / visibility.

Runs on the experiment controller (same LAN as the two VMs), using the two
real mailboxes. For each direction it sends a unique p2p1-style message,
polls the receiver's INBOX, and records the timestamps from the Received
headers plus the local send/visible times.

Usage:
  PYTHONPATH=/home/Yuxiang/githubs/StrayPigeon \
  /home/Yuxiang/githubs/StrayPigeon/.venv/bin/python experiments/received_probe.py \
      --rounds 20 --out experiments/data/received_latency.json
"""

from __future__ import annotations

import argparse
import base64
import email
import email.utils
import imaplib
import json
import smtplib
import ssl
import time
from datetime import datetime
from pathlib import Path

from p2p.imap_id import needs_id, send_id

def load_accounts(path: str) -> dict:
    """Load the two probe accounts from a JSON file.

    The file maps a provider label to {"email", "password", "imap", "smtp"}.
    It is intentionally not stored in the repository; see
    ``probe_accounts.example.json`` for the shape.
    """
    data = json.load(open(path, encoding="utf-8"))
    for key in ("163", "126"):
        if key not in data:
            raise SystemExit(f"accounts file missing {key!r}")
    return data

def parse_received_date(value: str) -> datetime | None:
    # "from ... by ... with ...; Tue, 22 Nov 2026 16:00:00 +0800 (CST)"
    tail = value.rsplit(";", 1)[-1].strip()
    try:
        return email.utils.parsedate_to_datetime(tail)
    except Exception:
        return None


def imap_connect(acct: dict) -> imaplib.IMAP4_SSL:
    m = imaplib.IMAP4_SSL(acct["imap"], 993)
    m.login(acct["email"], acct["password"])
    if needs_id(acct["imap"]):
        send_id(m)
    m.select("INBOX")
    return m


def smtp_connect(acct: dict) -> smtplib.SMTP_SSL:
    ctx = ssl.create_default_context()
    s = smtplib.SMTP_SSL(acct["smtp"], 465, timeout=20, context=ctx)
    s.login(acct["email"], acct["password"])
    return s


def find_message(m: imaplib.IMAP4_SSL, subject: str) -> bytes | None:
    typ, data = m.uid("SEARCH", None, f'SUBJECT "{subject}"')
    uids: list[bytes] = []
    if typ == "OK" and data and data[0]:
        uids = data[0].split()
    if not uids:
        # Fallback for servers that do not match the subject search.
        typ, data = m.uid("SEARCH", None, "ALL")
        if typ != "OK" or not data or not data[0]:
            return None
        for uid in data[0].split()[-300:]:
            typ, msg_data = m.uid("FETCH", uid, "(BODY.PEEK[HEADER.FIELDS (SUBJECT)])")
            if typ != "OK" or not msg_data or not isinstance(msg_data[0], tuple):
                continue
            head = msg_data[0][1].decode("utf-8", "replace")
            if subject in head:
                uids = [uid]
                break
    if not uids:
        return None
    uid = uids[-1]
    typ, msg_data = m.uid("FETCH", uid, "(RFC822)")
    if typ != "OK" or not msg_data or not isinstance(msg_data[0], tuple):
        return None
    return msg_data[0][1]


def one_round(sender: dict, receiver: dict, tag: str) -> dict:
    subject = f"p2p1/lat{tag}/1"
    body = base64.b64encode(b"x" * 64).decode("ascii")
    msg = email.message.EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender["email"]
    msg["To"] = receiver["email"]
    msg.set_content(body)

    smtp = smtp_connect(sender)
    imap = imap_connect(receiver)
    try:
        t0 = time.time()
        smtp.send_message(msg)
        t_accept = time.time()
        raw = None
        t_visible = None
        deadline = t0 + 90
        while time.time() < deadline:
            raw = find_message(imap, subject)
            if raw is not None:
                t_visible = time.time()
                break
            time.sleep(0.1)
        if raw is None or t_visible is None:
            return {"ok": False, "reason": "not visible within 90 s", "subject": subject}
        parsed = email.message_from_bytes(raw)
        received = parsed.get_all("Received") or []
        dates = []
        for h in received:
            d = parse_received_date(str(h))
            if d is not None:
                dates.append(d.timestamp())
        dates.sort()
        first = dates[0] if dates else None
        last = dates[-1] if dates else None
        return {
            "ok": True,
            "subject": subject,
            "total_s": t_visible - t0,
            "smtp_accept_s": t_accept - t0,
            "submit_s": (first - t0) if first else None,
            "queue_s": (last - first) if first and last else None,
            "visible_after_last_s": (t_visible - last) if last else None,
            "received_count": len(received),
            "received": [str(x)[:300] for x in received],
            "t0": t0,
            "t_accept": t_accept,
            "t_visible": t_visible,
        }
    finally:
        try:
            smtp.quit()
        except Exception:
            pass
        try:
            imap.logout()
        except Exception:
            pass


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=20)
    ap.add_argument("--out", default="experiments/data/received_latency.json")
    ap.add_argument("--accounts", default=str(Path.home() / ".config" / "straypigeon" / "probe_accounts.json"))
    args = ap.parse_args()

    accounts = load_accounts(args.accounts)
    rows = []
    directions = [("163", "126"), ("126", "163")]
    for src, dst in directions:
        print(f"== direction {src}->{dst}", flush=True)
        for i in range(args.rounds):
            tag = f"{int(time.time())}{i}"
            try:
                rec = one_round(accounts[src], accounts[dst], tag)
            except Exception as exc:  # noqa: BLE001
                rec = {"ok": False, "reason": f"{type(exc).__name__}: {exc}"}
            rec.update({"src": src, "dst": dst, "round": i})
            rows.append(rec)
            print(json.dumps({k: rec.get(k) for k in
                              ("src", "dst", "round", "ok", "total_s", "submit_s",
                               "queue_s", "visible_after_last_s", "reason")},
                             ensure_ascii=False), flush=True)
            time.sleep(0.5)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(rows, indent=2, ensure_ascii=False))
    print(f"DONE {len(rows)} rows -> {out}", flush=True)


if __name__ == "__main__":
    main()
