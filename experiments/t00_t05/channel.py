"""Delayed file signaling channel for T00/T05 local experiments.

Simulates the mailbox signaling channel without touching real mailboxes:
every candidate envelope is written atomically to a shared directory, but it
only becomes visible to the peer after a configurable per-direction delay
(``hop1`` for A->B, ``hop2`` for B->A).

The implementation keeps the ``FileChannel`` interface used by
``p2p.session.Session`` (``send(sid, seq, blob)`` / ``recv(sid, after)`` /
``close()``) and adds a metadata-only transcript (timestamps, sizes, no
plaintext or ciphertext blobs) used for derived hop metrics.  A delay of 0
reproduces the stock ``FileChannel`` behaviour.
"""

from __future__ import annotations

import base64
import json
import os
import threading
import time
from pathlib import Path
from typing import Any


class DelayedChannel:
    """File channel with per-sender visibility delay.

    Parameters
    ----------
    shared_dir:
        Shared directory; the sender writes into ``<shared_dir>/<self_name>/``
        and reads from ``<shared_dir>/<peer_name>/`` (same layout as
        ``p2p.signal.file.FileChannel``).
    self_name, peer_name:
        Session names (``alice`` / ``bob``).
    delay_s:
        Visibility delay applied to every message sent by this side
        (``time.time()`` seconds until ``recv`` may return it).
    transcript:
        Optional list shared by both sides of a round.  Only metadata is
        recorded: sender, receiver, seq, sid, send/visible/observation
        timestamps and blob length.  Envelope blobs are never copied here.
    """

    def __init__(
        self,
        shared_dir: str | Path,
        self_name: str,
        peer_name: str,
        delay_s: float = 0.0,
        transcript: list[dict[str, Any]] | None = None,
    ) -> None:
        self.root = Path(shared_dir)
        self.self_name = self_name
        self.peer_name = peer_name
        self.delay_s = max(0.0, float(delay_s))
        self.out = self.root / self_name
        self.inp = self.root / peer_name
        self.out.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.inp.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.transcript = transcript if transcript is not None else []
        self._lock = threading.Lock()
        self._reported: set[tuple[Any, ...]] = set()
        self.sent = 0

    # -- FileChannel API -------------------------------------------------
    def send(self, sid: str, seq: int, blob: bytes) -> None:
        now = time.time()
        seq_i = int(seq)
        visible_at = now + self.delay_s
        rec = {
            "sender": self.self_name,
            "to": self.peer_name,
            "sid": sid,
            "seq": seq_i,
            "sent_at": now,
            "visible_at": visible_at,
            "blob": base64.b64encode(blob).decode("ascii"),
        }
        dst = self.out / f"{seq_i:020d}.json"
        tmp = self.out / f".{seq_i:020d}.{time.time_ns()}.tmp"
        tmp.write_text(json.dumps(rec), encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, dst)
        self.sent += 1
        with self._lock:
            self.transcript.append(
                {
                    "event": "send",
                    "from": self.self_name,
                    "to": self.peer_name,
                    "seq": seq_i,
                    "sid": sid,
                    "t": now,
                    "visible_at": visible_at,
                    "bytes": len(blob),
                }
            )

    def recv(self, sid: str, after: int) -> list[tuple[int, bytes]]:
        now = time.time()
        out: list[tuple[int, bytes]] = []
        for path in sorted(self.inp.glob("*.json")):
            try:
                rec = json.loads(path.read_text(encoding="utf-8"))
                if rec.get("to") not in (None, self.self_name):
                    continue
                if float(rec.get("visible_at", 0.0)) > now:
                    continue
                seq = int(rec["seq"])
                if seq <= after:
                    continue
                if sid and rec.get("sid") not in ("", sid):
                    continue
                out.append((seq, base64.b64decode(rec["blob"])))
                key = (rec.get("sender"), seq, rec.get("sid"), self.self_name)
                if key not in self._reported:
                    self._reported.add(key)
                    with self._lock:
                        self.transcript.append(
                            {
                                "event": "observed_by_recv",
                                "by": self.self_name,
                                "from": rec.get("sender"),
                                "seq": seq,
                                "sid": rec.get("sid"),
                                "t": now,
                                "sent_at": rec.get("sent_at"),
                                "visible_at": rec.get("visible_at"),
                            }
                        )
            except (OSError, ValueError, KeyError, TypeError):
                continue
        out.sort(key=lambda item: item[0])
        return out

    def close(self) -> None:
        return None

    # -- helpers ---------------------------------------------------------
    def stats(self) -> dict[str, Any]:
        """Return visibility-aware channel stats for this side."""
        with self._lock:
            records = list(self.transcript)
        sent = [r for r in records if r.get("event") == "send" and r.get("from") == self.self_name]
        seen = [
            r
            for r in records
            if r.get("event") == "observed_by_recv" and r.get("by") == self.self_name
        ]
        return {
            "side": self.self_name,
            "delay_s": self.delay_s,
            "sent": len(sent),
            "observed": len(seen),
        }
