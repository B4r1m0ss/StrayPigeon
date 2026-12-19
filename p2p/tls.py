"""TLS policy helpers for the IMAP/SMTP signaling channels.

Defaults are secure:

* certificate verification is ``CERT_REQUIRED`` and hostnames are checked;
* a custom CA bundle can be supplied explicitly or via environment
  (``P2P_IMAP_CA_FILE`` / ``P2P_SMTP_CA_FILE``) for private test fixtures;
* IMAP verification can only be disabled explicitly (``verify=False`` or
  ``P2P_IMAP_VERIFY=0``) for self-signed laboratory servers.  SMTP always
  verifies.

Environment variables:

* ``P2P_IMAP_PORT`` -- default IMAP port (default ``993``);
* ``P2P_IMAP_CA_FILE`` -- CA bundle (file or directory) for IMAP TLS;
* ``P2P_IMAP_VERIFY`` -- ``1`` (default) verifies; ``0``/``false``/``no``/``off``
  disables IMAP verification (explicitly insecure);
* ``P2P_SMTP_CA_FILE`` -- CA bundle (file or directory) for SMTP TLS.
"""

from __future__ import annotations

import os
import ssl

IMAP_DEFAULT_PORT = 993

_FALSY = {"0", "false", "no", "off"}


def _env_str(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def resolve_imap_port(port: int | None = None, default: int = IMAP_DEFAULT_PORT) -> int:
    """Resolve the IMAP port from an explicit value, env, or the default."""
    raw: object = port
    if raw is None or raw == "":
        raw = _env_str("P2P_IMAP_PORT")
    if raw is None or raw == "":
        resolved = default
    else:
        try:
            resolved = int(raw)  # type: ignore[arg-type]
        except (TypeError, ValueError) as exc:
            raise ValueError(f"IMAP port must be an integer, got {raw!r}") from exc
    if not (1 <= resolved <= 65535):
        raise ValueError(f"IMAP port out of range: {resolved}")
    return resolved


def resolve_imap_verify(verify: bool | None = None) -> bool:
    """Resolve IMAP certificate verification.

    An explicit boolean wins.  Otherwise ``P2P_IMAP_VERIFY`` is consulted and
    defaults to verification enabled; only explicit falsy values disable it.
    """
    if verify is not None:
        return bool(verify)
    raw = _env_str("P2P_IMAP_VERIFY", "1").lower()
    if not raw:
        return True
    return raw not in _FALSY


def resolve_imap_ca_file(ca_file: str = "") -> str:
    """Resolve the IMAP CA bundle path (explicit value or env)."""
    if ca_file:
        return str(ca_file).strip()
    return _env_str("P2P_IMAP_CA_FILE")


def resolve_smtp_ca_file(ca_file: str = "") -> str:
    """Resolve the SMTP CA bundle path (explicit value or env)."""
    if ca_file:
        return str(ca_file).strip()
    return _env_str("P2P_SMTP_CA_FILE")


def _default_context(ca_file: str) -> ssl.SSLContext:
    """Build a verifying default context, optionally trusting ``ca_file``."""
    if ca_file:
        if os.path.isdir(ca_file):
            return ssl.create_default_context(capath=ca_file)
        return ssl.create_default_context(cafile=ca_file)
    return ssl.create_default_context()


def imap_ssl_context(ca_file: str = "", verify: bool | None = None) -> ssl.SSLContext:
    """SSL context for IMAP: required verification + hostname check by default."""
    ca = resolve_imap_ca_file(ca_file)
    check = resolve_imap_verify(verify)
    context = _default_context(ca)
    if not check:
        # Explicitly insecure: only for self-signed IMAP test fixtures.
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def smtp_ssl_context(ca_file: str = "") -> ssl.SSLContext:
    """SSL context for SMTP: verification + hostname check are always required."""
    return _default_context(resolve_smtp_ca_file(ca_file))
