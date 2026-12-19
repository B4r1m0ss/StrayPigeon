from __future__ import annotations

import base64
import email
import imaplib
import os
import time
from typing import Any, Callable

from ..imap_id import needs_id, send_id
from ..tls import (
    imap_ssl_context,
    resolve_imap_ca_file,
    resolve_imap_port,
    resolve_imap_verify,
)


def resolve_imap_baseline(baseline_existing: bool | None = None) -> bool:
    """Resolve whether pre-existing mailbox UIDs are snapshotted at connect.

    Explicit booleans win; otherwise ``P2P_IMAP_BASELINE`` is consulted and
    defaults to ``0`` (legacy behaviour: fetch every uncached UID).
    """
    if baseline_existing is not None:
        return bool(baseline_existing)
    raw = os.environ.get("P2P_IMAP_BASELINE", "").strip().lower()
    if not raw:
        return False
    return raw in ("1", "true", "yes", "on")


class ImapStoreChannel:
    """Shared-mailbox store. EXPERIMENTAL: not used by the v0.1 demo.

    Both peers use the same mailbox and folder. Messages are appended without
    SMTP delivery. The body is base64; v0.2 wraps it in the AEAD envelope.

    SECURITY:
    - the password is passed in by the caller from an environment variable;
    - it is never logged and never written to disk;
    - use a dedicated mailbox + app password, never the main password.
    - TLS certificate verification and hostname checking are required by
      default (CA bundle via ``P2P_IMAP_CA_FILE``); disabling verification
      requires an explicit ``verify=False`` / ``P2P_IMAP_VERIFY=0``.
    - ``baseline_existing=True`` (or ``P2P_IMAP_BASELINE=1``) snapshots the
      UIDs already in the folder right after SELECT without fetching their
      bodies, so a first poll in a large mailbox does not spend seconds
      re-downloading old p2p1 mails.
    """

    def __init__(
        self,
        host: str,
        user: str,
        password: str,
        folder: str = "p2p-demo",
        search: str = "ALL",
        uid_cache: bool = True,
        port: int | None = None,
        ca_file: str = "",
        verify: bool | None = None,
        baseline_existing: bool | None = None,
        on_event: Callable[[str, dict[str, Any]], None] | None = None,
    ):
        self.host = host
        self.user = user
        self._password = password
        self.folder = folder
        self.search = search
        self.uid_cache = uid_cache
        # TLS / port settings: explicit args override env, else secure defaults
        # (P2P_IMAP_PORT=993, P2P_IMAP_CA_FILE="", P2P_IMAP_VERIFY=1).
        self.port = resolve_imap_port(port)
        self.ca_file = resolve_imap_ca_file(ca_file)
        self.verify = resolve_imap_verify(verify)
        # Stable names used by subclasses (SmtpMailChannel reuses ``ca_file``
        # for its SMTP CA, so IMAP settings live under imap_*).
        self.imap_port = self.port
        self.imap_ca_file = self.ca_file
        self.imap_verify = self.verify
        self.baseline_existing = resolve_imap_baseline(baseline_existing)
        self._on_event = on_event
        # Diagnostics for baseline snapshots (T06): populated after SELECT.
        self.baseline_count: int = 0
        self.baseline_done: bool = False
        self.baseline_snapshot_ms: float = 0.0
        self._baseline_uids: set[int] = set()
        self.conn: imaplib.IMAP4_SSL | None = None
        self._fetched_uids: set[int] = set()
        self._messages: dict[int, tuple[str, int, bytes]] = {}

    def _emit_event(self, name: str, fields: dict[str, Any]) -> None:
        if self._on_event is None:
            return
        try:
            self._on_event(name, fields)
        except Exception:  # noqa: BLE001 - observability must not break polling
            pass

    def _snapshot_baseline(self) -> None:
        """Record currently visible UIDs so later polls only fetch new mail."""
        started = time.time()
        count = 0
        error = ""
        try:
            typ, data = self.conn.uid("SEARCH", None, "ALL")  # type: ignore[union-attr]
            if typ != "OK":
                raise RuntimeError(f"SEARCH ALL returned {typ}")
            raw = data[0] if data and data[0] else b""
            for token in raw.split():
                try:
                    uid = int(token)
                except (TypeError, ValueError):
                    continue
                if uid > 0:
                    self._baseline_uids.add(uid)
                    self._fetched_uids.add(uid)
            count = len(self._baseline_uids)
        except Exception as exc:  # noqa: BLE001 - fall back to legacy scan
            error = f"{type(exc).__name__}: {exc}"
            count = -1
        self.baseline_snapshot_ms = round((time.time() - started) * 1000.0, 3)
        self.baseline_count = count
        self.baseline_done = not error
        fields: dict[str, Any] = {
            "count": count,
            "elapsed_ms": self.baseline_snapshot_ms,
            "folder": self.folder,
            "done": self.baseline_done,
        }
        if error:
            fields["error"] = error
        self._emit_event("IMAP_BASELINE", fields)

    def _connect(self) -> None:
        if self.conn is not None:
            return
        context = imap_ssl_context(self.imap_ca_file, self.imap_verify)
        self.conn = imaplib.IMAP4_SSL(self.host, self.imap_port, ssl_context=context)
        self.conn.login(self.user, self._password)
        # Bound blocking IMAP calls so a GUI Disconnect cannot hang forever.
        try:
            self.conn.sock.settimeout(10.0)
        except Exception:  # noqa: BLE001
            pass
        if needs_id(self.host):
            try:
                send_id(self.conn)
            except Exception as exc:  # noqa: BLE001
                raise RuntimeError(f"IMAP ID failed for {self.host}") from exc
        try:
            self.conn.create(self.folder)
        except imaplib.IMAP4.error:
            pass
        self.conn.select(self.folder)
        if self.baseline_existing and not self.baseline_done:
            self._snapshot_baseline()

    def send(self, sid: str, seq: int, blob: bytes) -> None:
        self._connect()
        body = base64.b64encode(blob).decode("ascii")
        msg = (
            f"Subject: p2p1/{sid}/{seq}\r\n"
            "Content-Type: text/plain; charset=us-ascii\r\n"
            "Content-Transfer-Encoding: 7bit\r\n"
            f"\r\n{body}\r\n"
        )
        typ, _ = self.conn.append(
            self.folder, "", imaplib.Time2Internaldate(time.time()), msg.encode("ascii")
        )
        if typ != "OK":
            raise RuntimeError("IMAP APPEND failed")

    def recv(self, sid: str, after: int) -> list[tuple[int, bytes]]:
        self._connect()
        typ, data = self.conn.uid("SEARCH", None, self.search)
        if typ != "OK" or not data:
            return []
        for raw_uid in data[0].split():
            try:
                uid = int(raw_uid)
            except (TypeError, ValueError):
                continue
            if uid in self._baseline_uids:
                continue
            if self.uid_cache and uid in self._fetched_uids:
                continue
            typ, msg_data = self.conn.uid("FETCH", raw_uid, "(RFC822)")
            if typ != "OK" or not msg_data or not isinstance(msg_data[0], tuple):
                continue
            if self.uid_cache:
                self._fetched_uids.add(uid)
            raw = msg_data[0][1]
            try:
                parsed = email.message_from_bytes(raw)
                subject = str(parsed.get("Subject", ""))
                parts = subject.split("/")
                if len(parts) != 3 or parts[0] != "p2p1":
                    continue
                msg_sid, msg_seq = parts[1], int(parts[2])
                payload = parsed.get_payload(decode=True) or b""
                blob = base64.b64decode(payload.strip())
            except Exception:  # noqa: BLE001
                continue
            self._messages[uid] = (msg_sid, msg_seq, blob)
        out: list[tuple[int, int, bytes]] = []
        for uid, (msg_sid, msg_seq, blob) in self._messages.items():
            if sid and msg_sid != sid:
                continue
            if msg_seq <= after:
                continue
            out.append((uid, msg_seq, blob))
        # Highest IMAP UID == newest email. Return newest first so a responder
        # does not pick an older p2p1/... candidate from a previous attempt.
        out.sort(key=lambda item: item[0], reverse=True)
        return [(msg_seq, blob) for _, msg_seq, blob in out]

    def close(self) -> None:
        if self.conn is not None:
            try:
                self.conn.sock.settimeout(2.0)
            except Exception:  # noqa: BLE001
                pass
            try:
                self.conn.logout()
            except Exception:  # noqa: BLE001
                pass
            self.conn = None
