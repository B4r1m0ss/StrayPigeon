"""HTTP rendezvous signaling channel (experiment control arm).

This is deliberately a *synchronous* channel: both peers poll a small
rendezvous service with a short interval. It is the control condition for
measuring the price of replacing a server with a mailbox. The protocol is
one JSON object per candidate, keyed by ``(sid, seq)``; the server keeps a
short in-memory history so a late poller still sees the message.

Wire format (both directions are JSON):

    POST /send   {"sid": "...", "seq": 1, "sender": "A", "blob": "<b64>"}
    GET  /recv?sid=...&after=0
                 -> {"messages": [{"seq": 1, "sender": "A", "blob": "<b64>"}]}

The channel never interprets the blob; it is the same PSK-sealed candidate
envelope used by the SMTP channel.
"""

from __future__ import annotations

import base64
import http.client
import json
import time
import urllib.parse


class HttpRendezvousChannel:
    def __init__(
        self,
        url: str,
        sender: str,
        peer: str = "",
        token: str = "",
        timeout: float = 5.0,
        retries: int = 3,
    ) -> None:
        self.url = url.rstrip("/")
        self.sender = sender
        self.peer = peer
        self.token = token
        self.timeout = timeout
        self.retries = retries
        parsed = urllib.parse.urlparse(self.url)
        self.host = parsed.hostname or "127.0.0.1"
        self.port = parsed.port or 80
        self.base = parsed.path.rstrip("/")
        self._conn: http.client.HTTPConnection | None = None

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["X-RDV-Token"] = self.token
        return headers

    def _request(self, path: str, data: bytes | None = None, method: str = "GET") -> dict:
        last: Exception | None = None
        for attempt in range(self.retries):
            try:
                if self._conn is None:
                    self._conn = http.client.HTTPConnection(
                        self.host, self.port, timeout=self.timeout
                    )
                self._conn.request(method, self.base + path, body=data, headers=self._headers())
                resp = self._conn.getresponse()
                payload = resp.read()
                if resp.status != 200:
                    raise RuntimeError(f"HTTP {resp.status}")
                return json.loads(payload.decode("utf-8"))
            except Exception as exc:  # noqa: BLE001
                last = exc
                if self._conn is not None:
                    try:
                        self._conn.close()
                    except Exception:  # noqa: BLE001
                        pass
                    self._conn = None
                time.sleep(0.05 * (attempt + 1))
        raise RuntimeError(f"rendezvous request failed: {last}")

    def send(self, sid: str, seq: int, blob: bytes) -> None:
        body = json.dumps(
            {
                "sid": sid,
                "seq": int(seq),
                "sender": self.sender,
                "to": self.peer,
                "blob": base64.b64encode(blob).decode("ascii"),
            }
        ).encode("utf-8")
        self._request("/send", data=body, method="POST")

    def recv(self, sid: str, after: int) -> list[tuple[int, bytes]]:
        query = urllib.parse.urlencode(
            {"sid": sid, "after": int(after), "to": self.sender}
        )
        payload = self._request("/recv?" + query)
        out: list[tuple[int, bytes]] = []
        for item in payload.get("messages", []):
            try:
                out.append((int(item["seq"]), base64.b64decode(item["blob"])))
            except Exception:
                continue
        return out

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:  # noqa: BLE001
                pass
            self._conn = None
