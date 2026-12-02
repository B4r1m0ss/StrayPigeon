"""Minimal HTTP rendezvous service for the X1 signaling-control arm.

Run on the public host:

    RDV_TOKEN=... python3 experiments/rendezvous_server.py --port 8080

The service is intentionally small: it stores recent candidate messages in
memory, keyed by session id. It is a control condition, not a production
signaling server; no persistence, no accounts, no retry queue beyond the
in-memory history.
"""

from __future__ import annotations

import argparse
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

MAX_PER_SID = 64
MAX_SIDS = 4096
TOKEN = os.environ.get("RDV_TOKEN", "")


class Store:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.data: dict[str, list[dict]] = {}

    def add(self, sid: str, seq: int, sender: str, to: str, blob: str) -> None:
        with self.lock:
            if len(self.data) >= MAX_SIDS and sid not in self.data:
                # Drop the oldest session; the experiment never needs this.
                self.data.pop(next(iter(self.data)), None)
            bucket = self.data.setdefault(sid, [])
            bucket.append(
                {"seq": seq, "sender": sender, "to": to, "blob": blob, "t": time.time()}
            )
            if len(bucket) > MAX_PER_SID:
                del bucket[: len(bucket) - MAX_PER_SID]

    def get(self, sid: str, after: int, to: str = "") -> list[dict]:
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

    def size(self) -> int:
        with self.lock:
            return len(self.data)


STORE = Store()


class Handler(BaseHTTPRequestHandler):
    server_version = "rdv/1"
    protocol_version = "HTTP/1.1"

    def _authorized(self) -> bool:
        return not TOKEN or self.headers.get("X-RDV-Token", "") == TOKEN

    def _json(self, code: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self) -> None:  # noqa: N802
        if urlparse(self.path).path != "/send":
            self._json(404, {"error": "not found"})
            return
        if not self._authorized():
            self._json(403, {"error": "forbidden"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            sid = str(body["sid"])
            seq = int(body["seq"])
            sender = str(body.get("sender", ""))
            to = str(body.get("to", ""))
            blob = str(body["blob"])
            if not sid or len(blob) > 65536:
                raise ValueError("bad message")
        except Exception as exc:  # noqa: BLE001
            self._json(400, {"error": f"bad request: {exc}"})
            return
        STORE.add(sid, seq, sender, to, blob)
        self._json(200, {"ok": True})

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            self._json(200, {"ok": True, "sids": STORE.size()})
            return
        if parsed.path != "/recv":
            self._json(404, {"error": "not found"})
            return
        if not self._authorized():
            self._json(403, {"error": "forbidden"})
            return
        try:
            query = parse_qs(parsed.query)
            sid = query.get("sid", [""])[0]
            after = int(query.get("after", ["0"])[0])
            to = query.get("to", [""])[0]
        except Exception as exc:  # noqa: BLE001
            self._json(400, {"error": f"bad request: {exc}"})
            return
        self._json(200, {"messages": STORE.get(sid, after, to)})

    def log_message(self, fmt: str, *args) -> None:
        # Keep one line per request; the experiment also logs client-side.
        print(f"{time.strftime('%H:%M:%S')} {self.address_string()} {fmt % args}", flush=True)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8080)
    args = ap.parse_args()
    ThreadingHTTPServer.request_queue_size = 128
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"rendezvous listening on {args.host}:{args.port} token={'set' if TOKEN else 'none'}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
