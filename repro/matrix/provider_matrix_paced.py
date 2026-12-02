#!/usr/bin/env python3
"""Six-mailbox provider matrix.

For each ordered provider pair, send a realistic p2p1 candidate email and
measure SMTP accept -> IMAP visible.  SUBJECT search results are verified
against the fetched header, because some providers ignore the criterion.
A fresh SMTP connection per message mirrors the application's
SmtpMailChannel.send().
"""
from __future__ import annotations
import argparse, base64, email, email.utils, imaplib, json, os, secrets
import smtplib, ssl, sys, threading, time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path

sys.path.insert(0, "/home/Yuxiang/githubs/StrayPigeon")
from p2p.imap_id import needs_id, send_id

HERE = Path(__file__).resolve().parent
JUNK_FOLDERS = ["Junk", "Spam", "垃圾邮件", "[Gmail]/Spam"]

class Limiter:
    """Global minimum gap between two SMTP submissions."""
    def __init__(self, gap: float):
        self.gap = max(0.0, gap); self.lock = threading.Lock(); self.last = 0.0
    def wait(self):
        with self.lock:
            now = time.time()
            delay = self.last + self.gap - now
            if delay > 0: time.sleep(delay)
            self.last = time.time()

class SenderLimiter:
    """Per-sender minimum gap (the provider rate limit is per account)."""
    def __init__(self, gap: float):
        self.gap = max(0.0, gap); self.lock = threading.Lock(); self.last = {}
    def wait(self, key: str):
        with self.lock:
            now = time.time()
            delay = self.last.get(key, 0.0) + self.gap - now
            if delay > 0: time.sleep(delay)
            self.last[key] = time.time()

def ctx_for(acct: dict) -> ssl.SSLContext:
    c = ssl.create_default_context()
    if acct.get("legacy_tls"):
        c.minimum_version = ssl.TLSVersion.TLSv1_2
        c.set_ciphers("DEFAULT:@SECLEVEL=1")
    return c

def smtp_connect(acct: dict) -> smtplib.SMTP_SSL:
    to = 60 if acct.get("slow") else 25
    s = smtplib.SMTP_SSL(acct["smtp"], 465, timeout=to, context=ctx_for(acct))
    s.login(acct["email"], acct["password"])
    return s

def imap_connect(acct: dict) -> imaplib.IMAP4_SSL:
    to = 60 if acct.get("slow") else 25
    m = imaplib.IMAP4_SSL(acct["imap"], 993, timeout=to, ssl_context=ctx_for(acct))
    m.login(acct["email"], acct["password"])
    if needs_id(acct["imap"]):
        send_id(m)
    m.select("INBOX")
    return m

def parse_received(raw: bytes):
    msg = email.message_from_bytes(raw)
    hs = msg.get_all("Received") or []
    ts = []
    for h in hs:
        tail = str(h).rsplit(";", 1)[-1].strip()
        try:
            ts.append(email.utils.parsedate_to_datetime(tail).timestamp())
        except Exception:
            pass
    ts.sort()
    return ts, len(hs)

def _header_subject(m, uid) -> str:
    try:
        typ, md = m.uid("FETCH", uid, "(BODY.PEEK[HEADER.FIELDS (SUBJECT)])")
        if typ == "OK" and md and isinstance(md[0], tuple):
            return md[0][1].decode("utf-8", "replace")
    except Exception:
        pass
    return ""

def find_uid(m, subject: str, seen: set[bytes]):
    """Return (uid, hard_error). Verifies the subject header."""
    hard = 0
    try:
        typ, data = m.uid("SEARCH", None, f'SUBJECT "{subject}"')
        if typ == "OK" and data and data[0]:
            for uid in reversed(data[0].split()[-20:]):
                if subject in _header_subject(m, uid):
                    return uid, False
    except imaplib.IMAP4.error:
        hard += 1
    try:
        typ, data = m.uid("SEARCH", None, "ALL")
        if typ == "OK" and data and data[0]:
            for uid in data[0].split()[-160:]:
                if uid in seen:
                    continue
                seen.add(uid)
                if subject in _header_subject(m, uid):
                    return uid, False
        else:
            hard += 1
    except imaplib.IMAP4.error:
        hard += 1
    return None, hard >= 2

def find_in_folder(m, subject: str, deadline: float, seen: set[bytes], poll: float = 0.5):
    while time.time() < deadline:
        uid, hard = find_uid(m, subject, seen)
        if uid:
            return uid, time.time(), False
        if hard:
            return None, None, True
        time.sleep(poll)
    return None, None, False

def check_junk(m, subject: str, seen: set[bytes]):
    for folder in JUNK_FOLDERS:
        try:
            typ, _ = m.select(folder)
            if typ != "OK":
                continue
            uid, t, hard = find_in_folder(m, subject, time.time() + 2.0, seen, poll=0.3)
            if uid:
                return folder, uid, t
        except Exception:
            pass
    try:
        m.select("INBOX")
    except Exception:
        pass
    return None, None, None

def make_msg(src: dict, dst: dict, sid: str, seq: int) -> email.message.EmailMessage:
    msg = email.message.EmailMessage()
    msg["Subject"] = f"p2p1/{sid}/{seq}"
    msg["From"] = src["email"]
    msg["To"] = dst["email"]
    payload = {
        "type": "CANDIDATE", "name": "probe", "sid": sid, "seq": seq,
        "ts": time.time(), "nat": "eim",
        "candidates": [
            {"family": "ipv4", "ip": "203.0.113.10", "port": 40000,
             "kind": "srflx", "lease_id": secrets.token_hex(8),
             "obtained_at": time.time(), "expires_at": time.time() + 45},
            {"family": "ipv4", "ip": "203.0.113.11", "port": 40001,
             "kind": "srflx", "lease_id": secrets.token_hex(8),
             "obtained_at": time.time(), "expires_at": time.time() + 45},
        ],
        "pad": "x" * 700,
    }
    msg.set_content(base64.b64encode(json.dumps(payload).encode()).decode("ascii"))
    return msg

def pair_run(sk: str, dk: str, accounts: dict, rounds: int, out_path: Path,
             lock: threading.Lock, timeout: float, limiter, sender_limiter, log):
    src, dst = accounts[sk], accounts[dk]
    base = {"src": sk, "dst": dk, "src_email": src["email"], "dst_email": dst["email"]}
    def emit(row):
        with lock:
            with open(out_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(row) + "\n")
    try:
        m = imap_connect(dst)
    except Exception as exc:
        emit({**base, "ok": False, "reason": f"imap_login:{type(exc).__name__}:{str(exc)[:160]}"})
        log(f"{sk}->{dk} IMAP LOGIN FAIL {type(exc).__name__}: {str(exc)[:120]}")
        return
    seen: set[bytes] = set()
    for r in range(rounds):
        sid = secrets.token_hex(16)
        row = {**base, "round": r, "sid": sid}
        t0 = time.time()
        try:
            msg = make_msg(src, dst, sid, 1)
            limiter.wait()
            sender_limiter.wait(sk)
            s = smtp_connect(src)
            try:
                s.send_message(msg)
            finally:
                try: s.quit()
                except Exception: pass
            row["smtp_accept_s"] = time.time() - t0
            uid, t_vis, hard = find_in_folder(m, msg["Subject"], t0 + timeout, seen)
            folder = "INBOX"
            if uid is None and not hard:
                folder, uid, t_vis = check_junk(m, msg["Subject"], seen)
            if hard:
                row.update({"ok": False, "found": False, "reason": "imap_search_unsupported",
                            "total_s": time.time() - t0})
                emit(row); log(f"{sk}->{dk} r{r} IMAP SEARCH UNSUPPORTED"); return
            if uid is None:
                row.update({"ok": False, "found": False, "reason": "not_visible",
                            "total_s": time.time() - t0})
                log(f"{sk}->{dk} r{r} NOT VISIBLE ({time.time()-t0:.1f}s)")
            else:
                typ, md = m.uid("FETCH", uid, "(RFC822)")
                raw = md[0][1] if typ == "OK" and md and isinstance(md[0], tuple) else b""
                ts, cnt = parse_received(raw)
                row.update({
                    "ok": folder == "INBOX", "found": True, "folder": folder,
                    "total_s": t_vis - t0, "received_count": cnt,
                    "submit_s": (ts[0] - t0) if ts else None,
                    "queue_s": (ts[-1] - ts[0]) if len(ts) >= 2 else 0.0,
                    "visible_after_last_s": (t_vis - ts[-1]) if ts else None,
                })
                log(f"{sk}->{dk} r{r} {'INBOX' if folder=='INBOX' else folder} {t_vis-t0:.2f}s")
        except Exception as exc:
            row.update({"ok": False, "found": False,
                        "reason": f"{type(exc).__name__}:{str(exc)[:160]}",
                        "total_s": time.time() - t0})
            log(f"{sk}->{dk} r{r} ERROR {type(exc).__name__}: {str(exc)[:120]}")
            try:
                m.logout()
            except Exception:
                pass
            try:
                m = imap_connect(dst)
            except Exception as exc2:
                row["reason"] += f"; reconnect:{type(exc2).__name__}"
                emit(row); return
        emit(row)
        time.sleep(0.35)
    try: m.logout()
    except Exception: pass

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--accounts", default=str(HERE / "accounts.json"))
    ap.add_argument("--rounds", type=int, default=10)
    ap.add_argument("--timeout", type=float, default=90.0)
    ap.add_argument("--workers", type=int, default=3)
    ap.add_argument("--src", default="")
    ap.add_argument("--dst", default="")
    ap.add_argument("--out", default=str(HERE / "paced_rows.jsonl"))
    ap.add_argument("--interval", type=float, default=0.0,
                    help="global minimum seconds between two SMTP submissions")
    ap.add_argument("--sender-interval", type=float, default=0.0,
                    help="per-sender minimum seconds between two submissions")
    ap.add_argument("--skip", default="", help="comma-separated provider keys to exclude")
    ap.add_argument("--log", default=str(HERE / "paced.log"))
    args = ap.parse_args()
    accounts = json.load(open(args.accounts, encoding="utf-8"))
    keys = list(accounts)
    pairs = [(a, b) for a in keys for b in keys if a != b]
    if args.skip:
        skipped = set(args.skip.split(","))
        pairs = [p for p in pairs if p[0] not in skipped and p[1] not in skipped]
    if args.src: pairs = [p for p in pairs if p[0] == args.src]
    if args.dst: pairs = [p for p in pairs if p[1] == args.dst]
    out_path = Path(args.out)
    lock = threading.Lock()
    def log(msg):
        line = f"{datetime.now().strftime('%H:%M:%S')} {msg}"
        print(line, flush=True)
        with open(args.log, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    limiter = Limiter(args.interval)
    sender_limiter = SenderLimiter(args.sender_interval)
    log(f"PACED START pairs={len(pairs)} rounds={args.rounds} workers={args.workers} "
        f"interval={args.interval}s sender_interval={args.sender_interval}s skip={args.skip} out={out_path}")
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = [ex.submit(pair_run, a, b, accounts, args.rounds, out_path, lock,
                          args.timeout, limiter, sender_limiter, log)
                for a, b in pairs]
        for f in as_completed(futs):
            pass
    log("DONE")

if __name__ == "__main__":
    main()
