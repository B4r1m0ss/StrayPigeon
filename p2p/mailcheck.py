"""Reusable IMAP capability check (no secret is printed)."""

from __future__ import annotations

import imaplib
import smtplib
import time
from email.message import EmailMessage

from .imap_id import needs_id, send_id
from .tls import (
    imap_ssl_context,
    resolve_imap_port,
    smtp_ssl_context,
)


class MailCheckError(RuntimeError):
    pass


def check_imap(
    host: str,
    user: str,
    password: str,
    folder_base: str = "p2p-check",
    timeout: float = 15.0,
    port: int | None = None,
    ca_file: str = "",
    verify: bool | None = None,
) -> str:
    """LOGIN -> ID -> CREATE -> APPEND -> SELECT -> SEARCH -> FETCH -> DELETE.

    Raises MailCheckError with a short stage message on failure. Never prints
    or logs the password. TLS verification is required by default; ``port`` /
    ``ca_file`` / ``verify`` default to env P2P_IMAP_PORT / P2P_IMAP_CA_FILE /
    P2P_IMAP_VERIFY.
    """
    folder = f"{folder_base}-{int(time.time())}"
    client = None
    try:
        resolved_port = resolve_imap_port(port)
        context = imap_ssl_context(ca_file, verify)
        client = imaplib.IMAP4_SSL(
            host, resolved_port, timeout=timeout, ssl_context=context
        )
        client.login(user, password)
        if needs_id(host):
            send_id(client)
        typ, _ = client.create(folder)
        if typ != "OK":
            raise MailCheckError("CREATE failed")
        msg = EmailMessage()
        msg["Subject"] = "p2p-check"
        msg["From"] = user
        msg["To"] = user
        msg.set_content("p2p-check-body")
        typ, _ = client.append(
            folder, "", imaplib.Time2Internaldate(time.time()), msg.as_bytes()
        )
        if typ != "OK":
            raise MailCheckError("APPEND failed")
        typ, _ = client.select(folder)
        if typ != "OK":
            raise MailCheckError("SELECT failed")
        typ, data = client.uid("SEARCH", None, "ALL")
        if typ != "OK" or not data or not data[0].strip():
            raise MailCheckError("SEARCH returned no message")
        typ, _ = client.uid("FETCH", data[0].split()[0], "(RFC822)")
        if typ != "OK":
            raise MailCheckError("FETCH failed")
        client.close()
        try:
            client.delete(folder)
        except Exception:  # noqa: BLE001
            pass
        return folder
    finally:
        if client is not None:
            try:
                client.logout()
            except Exception:  # noqa: BLE001
                pass


def check_smtp(
    host: str,
    port: int,
    user: str,
    password: str,
    starttls: bool = False,
    timeout: float = 15.0,
    ca_file: str = "",
) -> None:
    """Check SMTP login only; does not send an email.

    Raises the underlying exception on failure. Never prints the password.
    TLS verification is always required; ``ca_file`` defaults to env
    P2P_SMTP_CA_FILE.
    """
    context = smtp_ssl_context(ca_file)
    smtp = None
    try:
        if starttls:
            smtp = smtplib.SMTP(host, port, timeout=timeout)
            smtp.ehlo()
            smtp.starttls(context=context)
            smtp.ehlo()
        else:
            smtp = smtplib.SMTP_SSL(host, port, timeout=timeout, context=context)
        smtp.login(user, password)
        smtp.noop()
    finally:
        if smtp is not None:
            try:
                smtp.quit()
            except Exception:  # noqa: BLE001
                pass
