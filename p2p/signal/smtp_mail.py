"""Peer-to-peer SMTP signaling (experimental).

Differences from `ImapStoreChannel`:
- `send` uses SMTP to the peer's address (not APPEND to a shared folder);
- `recv` reads the local INBOX and filters `Subject: p2p1/...`.

Requirements:
- a real mailbox with SPF/DKIM (otherwise machine-generated mail is often
  classified as spam);
- SMTP over implicit TLS on port 465 (the common `SMTP_SSL` setup).

This channel has NOT been validated against a production mailbox. Use IMAP
first; SMTP is the compatibility mode.
"""

from __future__ import annotations

import base64
import smtplib
from email.message import EmailMessage
from typing import Any, Callable

from ..tls import resolve_smtp_ca_file, smtp_ssl_context
from .imap_store import ImapStoreChannel


class SmtpMailChannel(ImapStoreChannel):
    def __init__(
        self,
        smtp_host: str,
        smtp_port: int,
        my_email: str,
        peer_email: str,
        imap_host: str,
        user: str,
        password: str,
        folder: str = "INBOX",
        starttls: bool = False,
        uid_cache: bool = True,
        ca_file: str = "",
        imap_port: int | None = None,
        imap_ca_file: str = "",
        imap_verify: bool | None = None,
        baseline_existing: bool | None = None,
        on_event: Callable[[str, dict[str, Any]], None] | None = None,
    ):
        # SMTP/IMAP TLS settings are separate: ``ca_file`` is the SMTP CA
        # (default env P2P_SMTP_CA_FILE), while the IMAP side of this channel
        # uses ``imap_ca_file`` / P2P_IMAP_CA_FILE and P2P_IMAP_VERIFY.
        super().__init__(
            imap_host,
            user,
            password,
            folder,
            search='SUBJECT "p2p1/"',
            uid_cache=uid_cache,
            port=imap_port,
            ca_file=imap_ca_file,
            verify=imap_verify,
            baseline_existing=baseline_existing,
            on_event=on_event,
        )
        self.smtp_host = smtp_host
        self.smtp_port = smtp_port
        self.my_email = my_email
        self.peer_email = peer_email
        self.starttls = starttls
        self.smtp_ca_file = resolve_smtp_ca_file(ca_file)
        # ``ca_file`` on the SMTP channel refers to the SMTP CA; IMAP keeps
        # ``imap_ca_file`` (set by ImapStoreChannel.__init__).
        self.ca_file = self.smtp_ca_file

    def send(self, sid: str, seq: int, blob: bytes) -> None:
        body = base64.b64encode(blob).decode("ascii")
        msg = EmailMessage()
        msg["Subject"] = f"p2p1/{sid}/{seq}"
        msg["From"] = self.my_email
        msg["To"] = self.peer_email
        msg.set_content(body)
        context = smtp_ssl_context(self.smtp_ca_file)
        if self.starttls:
            with smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=15) as smtp:
                smtp.ehlo()
                smtp.starttls(context=context)
                smtp.ehlo()
                smtp.login(self.user, self._password)
                smtp.send_message(msg)
        else:
            with smtplib.SMTP_SSL(
                self.smtp_host, self.smtp_port, timeout=15, context=context
            ) as smtp:
                smtp.login(self.user, self._password)
                smtp.send_message(msg)

    def recv(self, sid: str, after: int) -> list[tuple[int, bytes]]:
        out = super().recv(sid, after)
        if out:
            return out
        # Some IMAP servers (e.g. 163) do not match SUBJECT "p2p1/"
        # even though the message is in INBOX. Fall back to ALL and let
        # ImapStoreChannel filter the Subject in Python.
        old = self.search
        self.search = "ALL"
        try:
            return super().recv(sid, after)
        finally:
            self.search = old
