#!/usr/bin/env python3
"""T07 security attack matrix for the B1 M3 security package.

Runs a repeatable, offline (loopback-only) matrix of positive and negative
cases for:

- PSK-derived QUIC identity (HKDF -> P-256, SPKI pin, self-signed certificate);
- QUIC handshake pinning: PSK-derived server accepted, rogue / wrong-PSK
  server rejected, legacy E8 whole-certificate DER pin still works, SPKI pin
  precedence;
- P1 v2 probe guard (when p1's ``ProbeGuard`` is present): valid probe/reply,
  replay, forged tag, wrong nonce, expired/future timestamp, wrong sid, v1
  compatibility, echo rate limit, forge/replay storm bounds;
- IMAP TLS: self-signed server rejected by default, accepted via CA file or
  explicit insecure override, hostname mismatch rejected, ``check_imap`` over
  verified TLS;
- SMTP TLS: self-signed rejected by default, ``SmtpMailChannel`` send over
  verified TLS with CA, explicit CA precedence, IMAP verify flag does not
  weaken SMTP.

The matrix is fully synthetic and sanitised: only loopback addresses,
placeholder accounts (``account@example.invalid``) and truncated public
fingerprints are reported.  No PSKs, passwords, real IPs or mailboxes are
written to the report.

Usage::

    # JSON report on stdout, human progress on stderr
    .venv/bin/python experiments/b1/sec_attacks.py > t07_attacks.json

    # write JSON to a file and print a short summary on stdout
    .venv/bin/python experiments/b1/sec_attacks.py --json /path/to/t07.json

    # also emit one JSONL record per case (T07 data/sec_attacks.jsonl fields)
    .venv/bin/python experiments/b1/sec_attacks.py \
        --json /path/to/sec_unit_report.json \
        --jsonl /path/to/sec_attacks.jsonl

    # skip categories (identity,quic,p1,imap,smtp)
    .venv/bin/python experiments/b1/sec_attacks.py --skip quic,p1

    # fail if any case is skipped (e.g. p1's ProbeGuard not merged yet)
    .venv/bin/python experiments/b1/sec_attacks.py --require-all

Exit codes: 0 = no failed cases, 1 = at least one failed case (or skipped when
``--require-all``), 2 = harness error.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import contextlib
import datetime
import hashlib
import importlib.util
import io
import ipaddress
import json
import os
import platform
import re
import secrets
import shutil
import smtplib
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable
from unittest.mock import MagicMock, patch

# Allow running as ``python experiments/b1/sec_attacks.py`` from any cwd.
ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID  # noqa: E402

from p2p.quic_identity import (  # noqa: E402
    P256_ORDER,
    derive_identity,
    derive_private_key,
    public_key_spki_der,
    spki_pin_for_psk,
    spki_sha256_for_cert,
    write_identity_files,
)

SCHEMA = "b1.t07.sec_attacks.v1"
LOOPBACK = "127.0.0.1"
PLACEHOLDER_ACCOUNT = "account@example.invalid"
PLACEHOLDER_PEER = "peer@example.invalid"
PLACEHOLDER_PASSWORD = "test-password"  # synthetic, never a real credential

# Public known-answer vector (frozen derivation parameters).
KNOWN_PSK = bytes(range(32))
KNOWN_PIN = "b9d39df9fda8ca07b3f2834920d9ceb38ddf7aa85ea12eea33558bf33cf0fe4c"

P1_FRESHNESS = 5.0
P1_RATE_LIMIT = 0.5
P1_ADDR = (LOOPBACK, 41001)

_QT_APP: Any = None


def _ensure_qt_app() -> Any:
    """Create one QCoreApplication for controller-based T07 cases."""
    global _QT_APP
    try:
        from PyQt6.QtCore import QCoreApplication
    except Exception:  # noqa: BLE001
        return None
    _QT_APP = QCoreApplication.instance() or _QT_APP or QCoreApplication([])
    return _QT_APP


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def _now_utc() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _fp(value: str, limit: int = 16) -> str:
    """Truncated public fingerprint (never a secret)."""
    text = str(value or "")
    return text[:limit] + ("..." if len(text) > limit else "")


def _short_error(exc: BaseException, limit: int = 140) -> str:
    text = f"{type(exc).__name__}: {exc}"
    return text[:limit]


def _free_udp_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind((LOOPBACK, 0))
        return int(sock.getsockname()[1])
    finally:
        sock.close()


def _percentile(values: list[float], fraction: float) -> float:
    """Linear-interpolated percentile (fraction in 0..1) for small samples."""
    ordered = sorted(float(v) for v in values)
    if not ordered:
        return 0.0
    if len(ordered) == 1:
        return ordered[0]
    pos = (len(ordered) - 1) * max(0.0, min(1.0, fraction))
    low = int(pos)
    high = min(low + 1, len(ordered) - 1)
    weight = pos - low
    return ordered[low] * (1.0 - weight) + ordered[high] * weight


def _latency_stats(values: list[float]) -> dict[str, Any]:
    vals = [float(v) for v in values if v is not None]
    if not vals:
        return {"n": 0, "p50_ms": None, "p95_ms": None, "min_ms": None, "max_ms": None}
    return {
        "n": len(vals),
        "p50_ms": round(_percentile(vals, 0.50), 3),
        "p95_ms": round(_percentile(vals, 0.95), 3),
        "min_ms": round(min(vals), 3),
        "max_ms": round(max(vals), 3),
    }


@contextlib.contextmanager
def _clean_env(**overrides: str):
    """Remove ambient P2P_IMAP_*/P2P_SMTP_* env, apply test overrides, restore."""
    keys = [
        key
        for key in os.environ
        if key.startswith("P2P_IMAP") or key.startswith("P2P_SMTP")
    ]
    saved = {key: os.environ.pop(key) for key in keys}
    for key, value in overrides.items():
        os.environ[key] = str(value)
    try:
        yield
    finally:
        for key in overrides:
            os.environ.pop(key, None)
        os.environ.update(saved)


def _write_pem(path: Path, cert: x509.Certificate) -> Path:
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return path


def _write_key_pem(path: Path, key: ec.EllipticCurvePrivateKey) -> Path:
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return path


def _self_signed_leaf(
    directory: Path,
    name: str = "cert",
    *,
    dns_names: tuple[str, ...] = ("localhost",),
    ip_addresses: tuple[str, ...] = (LOOPBACK,),
) -> tuple[Path, Path, x509.Certificate]:
    """Self-signed ECDSA server certificate usable as its own trust anchor."""
    directory.mkdir(parents=True, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns_names[0])])
    san = x509.SubjectAlternativeName(
        [x509.DNSName(item) for item in dns_names]
        + [x509.IPAddress(ipaddress.ip_address(item)) for item in ip_addresses]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_now_utc() - datetime.timedelta(days=1))
        .not_valid_after(_now_utc() + datetime.timedelta(days=30))
        .add_extension(san, critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = _write_pem(directory / f"{name}.pem", cert)
    key_path = _write_key_pem(directory / f"{name}-key.pem", key)
    return cert_path, key_path, cert


def _ca_and_leaf(directory: Path) -> tuple[Path, Path, Path]:
    """Build a CA bundle + CA-signed leaf for localhost/127.0.0.1."""
    directory.mkdir(parents=True, exist_ok=True)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "p2p-test-ca")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_now_utc() - datetime.timedelta(days=1))
        .not_valid_after(_now_utc() + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    ca_path = _write_pem(directory / "ca.pem", ca_cert)
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_subject)
        .issuer_name(ca_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_now_utc() - datetime.timedelta(days=1))
        .not_valid_after(_now_utc() + datetime.timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.ip_address(LOOPBACK)),
                ]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    leaf_path = _write_pem(directory / "leaf.pem", leaf_cert)
    leaf_key_path = _write_key_pem(directory / "leaf-key.pem", leaf_key)
    return ca_path, leaf_path, leaf_key_path


# ---------------------------------------------------------------------------
# Local fake TLS servers (fake IMAP / SMTP) used by the T07 matrix
# ---------------------------------------------------------------------------
class _FakeImapTlsServer:
    """Minimal IMAP4rev1-over-TLS server for _connect / check_imap probes."""

    def __init__(self, certfile: Path, keyfile: Path) -> None:
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(str(certfile), str(keyfile))
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((LOOPBACK, 0))
        self._sock.listen(8)
        self._sock.settimeout(0.2)
        self.port = int(self._sock.getsockname()[1])
        self._stop = threading.Event()
        self.handshake_ok = 0
        self.handshake_errors: list[str] = []
        self.commands: list[str] = []
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(3.0)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(5.0)
            with self.context.wrap_socket(conn, server_side=True) as tls:
                self.handshake_ok += 1
                tls.sendall(b"* OK [CAPABILITY IMAP4rev1] fake IMAP ready\r\n")
                reader = tls.makefile("rb")
                while not self._stop.is_set():
                    line = reader.readline()
                    if not line:
                        break
                    text = line.decode("ascii", "replace").rstrip("\r\n")
                    if not text:
                        continue
                    parts = text.split(" ")
                    tag = parts[0]
                    command = parts[1].upper() if len(parts) > 1 else ""
                    self.commands.append(command)
                    if command == "APPEND":
                        tls.sendall(b"+ Ready for literal data\r\n")
                        size = 0
                        if "{" in text:
                            try:
                                size = int(text.rsplit("{", 1)[1].rstrip("+}"))
                            except ValueError:
                                size = 0
                        if size:
                            reader.read(size)
                        reader.readline()
                        tls.sendall(f"{tag} OK APPEND completed\r\n".encode())
                    elif command == "UID":
                        sub = parts[2].upper() if len(parts) > 2 else ""
                        if sub == "SEARCH":
                            tls.sendall(b"* SEARCH 1\r\n")
                            tls.sendall(f"{tag} OK UID SEARCH completed\r\n".encode())
                        else:
                            tls.sendall(f"{tag} OK UID {sub} completed\r\n".encode())
                    elif command == "SELECT":
                        tls.sendall(b"* 0 EXISTS\r\n")
                        tls.sendall(f"{tag} OK [READ-WRITE] SELECT completed\r\n".encode())
                    elif command == "CAPABILITY":
                        tls.sendall(b"* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\n")
                        tls.sendall(f"{tag} OK CAPABILITY completed\r\n".encode())
                    elif command == "LOGOUT":
                        tls.sendall(b"* BYE fake IMAP closing\r\n")
                        tls.sendall(f"{tag} OK LOGOUT completed\r\n".encode())
                        break
                    else:
                        tls.sendall(f"{tag} OK {command} completed\r\n".encode())
        except Exception as exc:  # noqa: BLE001 - client rejections are expected
            self.handshake_errors.append(type(exc).__name__)


class _FakeSmtpTlsServer:
    """Minimal ESMTP-over-TLS server for SmtpMailChannel / SMTP_SSL probes."""

    def __init__(self, certfile: Path, keyfile: Path) -> None:
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(str(certfile), str(keyfile))
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((LOOPBACK, 0))
        self._sock.listen(8)
        self._sock.settimeout(0.2)
        self.port = int(self._sock.getsockname()[1])
        self._stop = threading.Event()
        self.handshake_errors: list[str] = []
        self.messages: list[bytes] = []
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(3.0)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(5.0)
            with self.context.wrap_socket(conn, server_side=True) as tls:
                tls.sendall(b"220 fake ESMTP ready\r\n")
                reader = tls.makefile("rb")
                while not self._stop.is_set():
                    line = reader.readline()
                    if not line:
                        break
                    command = line.decode("ascii", "replace").strip().upper()
                    if command.startswith("EHLO") or command.startswith("HELO"):
                        tls.sendall(b"250-fake\r\n250 AUTH PLAIN LOGIN\r\n")
                    elif command.startswith("AUTH"):
                        tls.sendall(b"235 2.7.0 Authentication successful\r\n")
                    elif command == "DATA":
                        tls.sendall(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                        chunks: list[bytes] = []
                        while True:
                            data_line = reader.readline()
                            if not data_line or data_line in (b".\r\n", b".\n"):
                                break
                            chunks.append(data_line)
                        self.messages.append(b"".join(chunks))
                        tls.sendall(b"250 2.0.0 OK queued\r\n")
                    elif command.startswith("QUIT"):
                        tls.sendall(b"221 Bye\r\n")
                        break
                    else:
                        tls.sendall(b"250 OK\r\n")
        except Exception as exc:  # noqa: BLE001 - client rejections are expected
            self.handshake_errors.append(type(exc).__name__)


# ---------------------------------------------------------------------------
# Case reporting helpers
# ---------------------------------------------------------------------------
def _add_case(
    cases: list[dict[str, Any]],
    case_id: str,
    category: str,
    attack: str,
    expected: str,
    passed: bool,
    observed: str,
    detail: dict[str, Any] | None = None,
) -> None:
    cases.append(
        {
            "id": case_id,
            "category": category,
            "attack": attack,
            "expected": expected,
            "observed": observed,
            "passed": bool(passed),
            "detail": detail or {},
        }
    )


def _add_skip(
    cases: list[dict[str, Any]],
    case_id: str,
    category: str,
    attack: str,
    expected: str,
    reason: str,
) -> None:
    cases.append(
        {
            "id": case_id,
            "category": category,
            "attack": attack,
            "expected": expected,
            "observed": "skipped",
            "passed": False,
            "skipped": True,
            "detail": {"skip_reason": reason},
        }
    )


def _run_case(
    cases: list[dict[str, Any]],
    case_id: str,
    category: str,
    attack: str,
    expected: str,
    fn: Callable[[], tuple[bool, str, dict[str, Any] | None]],
) -> None:
    started = time.perf_counter()
    try:
        passed, observed, detail = fn()
    except Exception as exc:  # noqa: BLE001 - recorded as a failed case
        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)
        _add_case(
            cases,
            case_id,
            category,
            attack,
            expected,
            False,
            "harness error",
            {"error": _short_error(exc)},
        )
        cases[-1]["elapsed_ms"] = elapsed_ms
        return
    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)
    _add_case(cases, case_id, category, attack, expected, passed, observed, detail)
    cases[-1]["elapsed_ms"] = elapsed_ms


# ---------------------------------------------------------------------------
# Identity cases (ID-*)
# ---------------------------------------------------------------------------
def run_identity_cases() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    ident = derive_identity(KNOWN_PSK)

    def known_answer() -> tuple[bool, str, dict[str, Any]]:
        pin = spki_pin_for_psk(KNOWN_PSK)
        ok = pin == KNOWN_PIN and ident.spki_sha256 == KNOWN_PIN
        return (
            ok,
            "known-answer SPKI pin matches" if ok else "known-answer pin mismatch",
            {"expected_pin": KNOWN_PIN, "derived_pin": pin, "vector": "psk=bytes(range(32))"},
        )

    _run_case(
        cases,
        "ID-01",
        "identity",
        "Known-answer derivation (frozen HKDF salt/info + scalar mapping)",
        "match",
        known_answer,
    )

    def deterministic() -> tuple[bool, str, dict[str, Any]]:
        psk = secrets.token_bytes(32)
        first = derive_identity(psk)
        second = derive_identity(psk)
        ok = (
            first.spki_sha256 == second.spki_sha256
            and first.key_pem == second.key_pem
            and public_key_spki_der(first.private_key.public_key())
            == public_key_spki_der(second.private_key.public_key())
            and spki_pin_for_psk(psk) == first.spki_sha256
        )
        return (
            ok,
            "same PSK -> identical SPKI pin/key" if ok else "non-deterministic identity",
            {"pin_prefix": _fp(first.spki_sha256), "pin_length": len(first.spki_sha256)},
        )

    _run_case(
        cases,
        "ID-02",
        "identity",
        "Deterministic identity for the same PSK (no persisted state)",
        "match",
        deterministic,
    )

    def different_psk() -> tuple[bool, str, dict[str, Any]]:
        psk1 = secrets.token_bytes(32)
        psk2 = secrets.token_bytes(32)
        flipped = bytes([psk1[0] ^ 0x01]) + psk1[1:]
        pins = [spki_pin_for_psk(psk1), spki_pin_for_psk(psk2), spki_pin_for_psk(flipped)]
        ok = len(set(pins)) == 3
        return (
            ok,
            "distinct PSKs -> distinct SPKI pins" if ok else "SPKI collision across PSKs",
            {"pin_prefixes": [_fp(pin) for pin in pins]},
        )

    _run_case(
        cases,
        "ID-03",
        "identity",
        "Different PSK / one-bit flip -> different SPKI identity",
        "mismatch",
        different_psk,
    )

    def spki_not_der() -> tuple[bool, str, dict[str, Any]]:
        spki_pin = spki_sha256_for_cert(ident.cert)
        der_pin = hashlib.sha256(
            ident.cert.public_bytes(serialization.Encoding.DER)
        ).hexdigest()
        ok = spki_pin == ident.spki_sha256 and spki_pin != der_pin
        return (
            ok,
            "pin is SPKI SHA-256, not certificate DER SHA-256"
            if ok
            else "pin derivation unexpected",
            {
                "spki_pin_prefix": _fp(spki_pin),
                "cert_der_pin_prefix": _fp(der_pin),
                "pin_is_spki": spki_pin == ident.spki_sha256,
            },
        )

    _run_case(
        cases,
        "ID-04",
        "identity",
        "ECDSA cert DER changes across builds; pin must use SPKI (not DER)",
        "match",
        spki_not_der,
    )

    def cert_shape() -> tuple[bool, str, dict[str, Any]]:
        cert = ident.cert
        subject_cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns = san.get_values_for_type(x509.DNSName)
        ips = [str(item) for item in san.get_values_for_type(x509.IPAddress)]
        now = _now_utc()
        ok = (
            cert.subject == cert.issuer
            and subject_cn == "localhost"
            and "localhost" in dns
            and LOOPBACK in ips
            and cert.signature_hash_algorithm.name == "sha256"
            and isinstance(cert.public_key().curve, ec.SECP256R1)
            and cert.not_valid_before_utc <= now <= cert.not_valid_after_utc
        )
        return (
            ok,
            "self-signed ECDSA P-256 cert with localhost/127.0.0.1 SAN"
            if ok
            else "unexpected certificate attributes",
            {
                "common_name": subject_cn,
                "dns_names": dns,
                "ip_addresses": ips,
                "signature_hash": cert.signature_hash_algorithm.name,
                "curve": cert.public_key().curve.name,
            },
        )

    _run_case(
        cases,
        "ID-05",
        "identity",
        "Self-signed certificate shape (ECDSA P-256, SHA-256, SAN, validity)",
        "match",
        cert_shape,
    )

    def psk_validation() -> tuple[bool, str, dict[str, Any]]:
        rejected_lengths = []
        for length in (0, 16, 31, 33, 64):
            try:
                derive_identity(b"x" * length)
            except ValueError:
                rejected_lengths.append(length)
        type_rejected = False
        try:
            derive_identity("x" * 32)  # type: ignore[arg-type]
        except TypeError:
            type_rejected = True
        accepted_like = derive_identity(bytearray(KNOWN_PSK)).spki_sha256 == KNOWN_PIN
        ok = rejected_lengths == [0, 16, 31, 33, 64] and type_rejected and accepted_like
        return (
            ok,
            "invalid PSK lengths/types rejected" if ok else "PSK validation gap",
            {
                "rejected_lengths": rejected_lengths,
                "non_bytes_rejected": type_rejected,
                "bytearray_accepted": accepted_like,
            },
        )

    _run_case(
        cases,
        "ID-06",
        "identity",
        "PSK validation: non-32-byte / non-bytes input rejected",
        "deny",
        psk_validation,
    )

    def write_roundtrip() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory() as tmp:
            cert_path, key_path = write_identity_files(ident, Path(tmp) / "nested")
            loaded_cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
            loaded_key = serialization.load_pem_private_key(
                key_path.read_bytes(), password=None
            )
            ok = (
                spki_sha256_for_cert(loaded_cert) == ident.spki_sha256
                and public_key_spki_der(loaded_key.public_key())
                == public_key_spki_der(ident.private_key.public_key())
                and (os.name == "nt" or (key_path.stat().st_mode & 0o777) == 0o600)
            )
            mode = "n/a" if os.name == "nt" else oct(key_path.stat().st_mode & 0o777)
            return (
                ok,
                "written cert/key round-trip with matching SPKI"
                if ok
                else "written identity files mismatch",
                {"files": ["cert.pem", "key.pem"], "key_mode": mode},
            )

    _run_case(
        cases,
        "ID-07",
        "identity",
        "write_identity_files round-trip + 0600 private key",
        "match",
        write_roundtrip,
    )
    return cases


# ---------------------------------------------------------------------------
# QUIC pinning cases (Q-*)
# ---------------------------------------------------------------------------
async def _start_quic_server(cert: Path, key: Path) -> tuple[Any, int, asyncio.Queue]:
    from p2p.quic_transport import QuicSessionManager, server_configuration

    received: asyncio.Queue = asyncio.Queue()
    manager = QuicSessionManager(
        on_message=lambda _sid, data: received.put_nowait(data)
    )
    config = server_configuration(cert, key, idle_timeout=10.0)
    server = await manager.start_server(LOOPBACK, 0, config)
    port = int(server._transport.get_extra_info("sockname")[1])
    return manager, port, received


async def _connect_pin(
    port: int,
    received: asyncio.Queue,
    *,
    spki_pin: str = "",
    der_pin: str = "",
    payload: bytes = b"t07-quic-chat",
) -> dict[str, Any]:
    from p2p.quic_transport import QuicSessionManager, client_configuration

    manager = QuicSessionManager(spki_pin_sha256=spki_pin, pin_sha256=der_pin)
    result: dict[str, Any] = {
        "connected": False,
        "pin_failed": False,
        "error": "",
        "peer_spki_sha256": "",
        "peer_cert_sha256": "",
        "payload_ok": False,
        "connect_ms": None,
    }
    started = time.perf_counter()
    try:
        session = await asyncio.wait_for(
            manager.connect(
                "t07", LOOPBACK, port, client_configuration(idle_timeout=10.0)
            ),
            timeout=10.0,
        )
        result["connect_ms"] = round((time.perf_counter() - started) * 1000.0, 3)
        result["connected"] = True
        protocol = session.protocol
        result["pin_failed"] = bool(protocol.pin_failed)
        result["peer_spki_sha256"] = protocol.peer_spki_sha256
        result["peer_cert_sha256"] = protocol.peer_cert_sha256
        await session.send_bytes(payload)
        got = await asyncio.wait_for(received.get(), timeout=5.0)
        result["payload_ok"] = got == payload
    except ConnectionError as exc:
        result["connect_ms"] = round((time.perf_counter() - started) * 1000.0, 3)
        result["error"] = str(exc)
    finally:
        await manager.close()
    return result


async def _observe_protocol_pin(
    port: int, *, spki_pin: str = "", der_pin: str = ""
) -> dict[str, Any]:
    """Capture the protocol of a raw aioquic client after pin evaluation."""
    from aioquic.asyncio import connect as aioquic_connect

    from p2p.quic_transport import QuicChatProtocol, client_configuration

    holder: dict[str, Any] = {}

    def factory(*args, **kwargs):
        protocol = QuicChatProtocol(
            *args, spki_pin_sha256=spki_pin, pin_sha256=der_pin, **kwargs
        )
        holder["protocol"] = protocol
        return protocol

    async with aioquic_connect(
        LOOPBACK,
        port,
        configuration=client_configuration(idle_timeout=10.0),
        create_protocol=factory,
    ):
        await asyncio.sleep(0.1)
    protocol = holder["protocol"]
    return {
        "pin_failed": bool(protocol.pin_failed),
        "peer_spki_sha256": protocol.peer_spki_sha256,
        "peer_cert_sha256": protocol.peer_cert_sha256,
    }


async def run_quic_cases() -> list[dict[str, Any]]:
    from p2p.quic_transport import make_self_signed_cert

    cases: list[dict[str, Any]] = []
    tmp = tempfile.TemporaryDirectory()
    root = Path(tmp.name)
    try:
        # Q-01: PSK-derived server + matching SPKI pin (positive).
        async def q01() -> tuple[bool, str, dict[str, Any]]:
            psk = secrets.token_bytes(32)
            ident = derive_identity(psk)
            cert, key = write_identity_files(ident, root / "q01-identity")
            expected = spki_pin_for_psk(psk)
            manager, port, received = await _start_quic_server(cert, key)
            try:
                colon_pin = ":".join(
                    expected[i : i + 2] for i in range(0, len(expected), 2)
                ).upper()
                res = await _connect_pin(port, received, spki_pin=colon_pin)
            finally:
                await manager.close()
            ok = (
                res["connected"]
                and not res["pin_failed"]
                and res["payload_ok"]
                and res["peer_spki_sha256"] == expected
            )
            return (
                ok,
                "handshake succeeded, SPKI pin matched, chat delivered"
                if ok
                else f"unexpected result: {res.get('error') or res}",
                {
                    "spki_pin_prefix": _fp(expected),
                    "observed_spki_prefix": _fp(res["peer_spki_sha256"]),
                    "pin_format": "colon-separated-uppercase",
                    "chat_delivered": res["payload_ok"],
                    "connect_ms": res["connect_ms"],
                },
            )

        # Q-02: rogue random-key server rejected.
        async def q02() -> tuple[bool, str, dict[str, Any]]:
            psk = secrets.token_bytes(32)
            expected = spki_pin_for_psk(psk)
            cert, key = make_self_signed_cert(root / "q02-rogue")
            manager, port, received = await _start_quic_server(cert, key)
            try:
                res = await _connect_pin(port, received, spki_pin=expected)
                observed = await _observe_protocol_pin(port, spki_pin=expected)
            finally:
                await manager.close()
            rogue_cert = x509.load_pem_x509_certificate(cert.read_bytes())
            rogue_spki = spki_sha256_for_cert(rogue_cert)
            ok = (
                not res["connected"]
                and bool(res["error"])
                and observed["pin_failed"]
                and observed["peer_spki_sha256"] == rogue_spki
                and observed["peer_spki_sha256"] != expected
            )
            return (
                ok,
                "rogue random-key server rejected (SPKI pin mismatch)"
                if ok
                else f"rogue server handling unexpected: {res} / {observed}",
                {
                    "expected_spki_prefix": _fp(expected),
                    "observed_spki_prefix": _fp(observed["peer_spki_sha256"]),
                    "pin_failed": observed["pin_failed"],
                    "manager_error": res["error"][:80],
                    "connect_ms": res["connect_ms"],
                },
            )

        # Q-03: server derived from a different PSK rejected.
        async def q03() -> tuple[bool, str, dict[str, Any]]:
            psk_client = secrets.token_bytes(32)
            psk_server = secrets.token_bytes(32)
            expected = spki_pin_for_psk(psk_client)
            server_pin = spki_pin_for_psk(psk_server)
            ident = derive_identity(psk_server)
            cert, key = write_identity_files(ident, root / "q03-other-psk")
            manager, port, received = await _start_quic_server(cert, key)
            try:
                res = await _connect_pin(port, received, spki_pin=expected)
                observed = await _observe_protocol_pin(port, spki_pin=expected)
            finally:
                await manager.close()
            ok = (
                not res["connected"]
                and bool(res["error"])
                and observed["pin_failed"]
                and observed["peer_spki_sha256"] == server_pin
                and observed["peer_spki_sha256"] != expected
            )
            return (
                ok,
                "server with a different PSK identity rejected"
                if ok
                else f"wrong-PSK server handling unexpected: {res} / {observed}",
                {
                    "expected_spki_prefix": _fp(expected),
                    "server_spki_prefix": _fp(server_pin),
                    "observed_spki_prefix": _fp(observed["peer_spki_sha256"]),
                    "pin_failed": observed["pin_failed"],
                    "connect_ms": res["connect_ms"],
                },
            )

        # Q-04: legacy E8 whole-certificate DER pin (positive).
        async def q04() -> tuple[bool, str, dict[str, Any]]:
            cert, key = make_self_signed_cert(root / "q04-legacy")
            cert_obj = x509.load_pem_x509_certificate(cert.read_bytes())
            der_pin = hashlib.sha256(
                cert_obj.public_bytes(serialization.Encoding.DER)
            ).hexdigest()
            manager, port, received = await _start_quic_server(cert, key)
            try:
                res = await _connect_pin(
                    port, received, der_pin=der_pin.upper(), payload=b"t07-legacy-der"
                )
            finally:
                await manager.close()
            ok = (
                res["connected"]
                and not res["pin_failed"]
                and res["payload_ok"]
                and res["peer_cert_sha256"] == der_pin
            )
            return (
                ok,
                "legacy DER pin handshake succeeded (E8 compatible)"
                if ok
                else f"legacy DER pin path failed: {res}",
                {
                    "der_pin_prefix": _fp(der_pin),
                    "observed_cert_prefix": _fp(res["peer_cert_sha256"]),
                    "spki_pin_prefix": _fp(spki_sha256_for_cert(cert_obj)),
                    "chat_delivered": res["payload_ok"],
                    "connect_ms": res["connect_ms"],
                },
            )

        # Q-05: legacy DER pin mismatch rejected.
        async def q05() -> tuple[bool, str, dict[str, Any]]:
            cert, key = make_self_signed_cert(root / "q05-legacy-bad")
            manager, port, received = await _start_quic_server(cert, key)
            try:
                res = await _connect_pin(port, received, der_pin="00" * 32)
            finally:
                await manager.close()
            ok = not res["connected"] and bool(res["error"])
            return (
                ok,
                "wrong legacy DER pin rejected" if ok else f"wrong DER pin accepted: {res}",
                {"manager_error": res["error"][:80], "connect_ms": res["connect_ms"]},
            )

        # Q-06: SPKI pin takes precedence over legacy DER pin.
        async def q06() -> tuple[bool, str, dict[str, Any]]:
            psk = secrets.token_bytes(32)
            ident = derive_identity(psk)
            cert, key = write_identity_files(ident, root / "q06-precedence")
            expected = spki_pin_for_psk(psk)
            server_der_pin = hashlib.sha256(
                ident.cert.public_bytes(serialization.Encoding.DER)
            ).hexdigest()
            manager, port, received = await _start_quic_server(cert, key)
            try:
                good = await _connect_pin(
                    port, received, spki_pin=expected, der_pin="00" * 32
                )
                bad = await _connect_pin(
                    port,
                    received,
                    spki_pin="11" * 32,
                    der_pin=server_der_pin,
                )
            finally:
                await manager.close()
            ok = (
                good["connected"]
                and not good["pin_failed"]
                and not bad["connected"]
                and bool(bad["error"])
            )
            return (
                ok,
                "SPKI pin authoritative; matching DER pin cannot override wrong SPKI"
                if ok
                else f"precedence unexpected: good={good}, bad={bad}",
                {
                    "matching_spki_wrong_der_connected": good["connected"],
                    "wrong_spki_matching_der_connected": bad["connected"],
                    "good_connect_ms": good["connect_ms"],
                    "bad_connect_ms": bad["connect_ms"],
                },
            )

        # Q-07: explicit wrong SPKI pin (one bit flipped) rejected (T07 A3).
        async def q07() -> tuple[bool, str, dict[str, Any]]:
            psk = secrets.token_bytes(32)
            ident = derive_identity(psk)
            cert, key = write_identity_files(ident, root / "q07-flip")
            expected = spki_pin_for_psk(psk)
            flipped = expected[:-1] + format(int(expected[-1], 16) ^ 0x1, "x")
            self_check = flipped != expected and len(flipped) == len(expected)
            manager, port, received = await _start_quic_server(cert, key)
            try:
                res = await _connect_pin(port, received, spki_pin=flipped)
                observed = await _observe_protocol_pin(port, spki_pin=flipped)
            finally:
                await manager.close()
            ok = (
                self_check
                and not res["connected"]
                and bool(res["error"])
                and observed["pin_failed"]
                and observed["peer_spki_sha256"] == expected
            )
            return (
                ok,
                "explicit SPKI pin with one flipped bit rejected"
                if ok
                else f"flipped-pin handling unexpected: {res} / {observed}",
                {
                    "expected_spki_prefix": _fp(expected),
                    "flipped_spki_prefix": _fp(flipped),
                    "observed_spki_prefix": _fp(observed["peer_spki_sha256"]),
                    "pin_failed": observed["pin_failed"],
                    "manager_error": res["error"][:80],
                    "connect_ms": res["connect_ms"],
                },
            )

        for case_id, attack, expected_label, fn in (
            (
                "Q-01",
                "PSK-derived QUIC server + SPKI pin (positive)",
                "allow",
                q01,
            ),
            (
                "Q-02",
                "Rogue random-key QUIC server vs PSK-derived SPKI pin",
                "deny",
                q02,
            ),
            (
                "Q-03",
                "QUIC server derived from a different PSK",
                "deny",
                q03,
            ),
            (
                "Q-04",
                "Legacy E8 whole-certificate DER pin path",
                "allow",
                q04,
            ),
            (
                "Q-05",
                "Legacy E8 DER pin mismatch",
                "deny",
                q05,
            ),
            (
                "Q-06",
                "SPKI pin precedence over legacy DER pin",
                "deny",
                q06,
            ),
            (
                "Q-07",
                "Explicit wrong SPKI pin (one bit flipped)",
                "deny",
                q07,
            ),
        ):
            started = time.perf_counter()
            try:
                passed, observed, detail = await fn()
            except Exception as exc:  # noqa: BLE001
                passed, observed, detail = (
                    False,
                    "harness error",
                    {"error": _short_error(exc)},
                )
            elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)
            _add_case(cases, case_id, "quic", attack, expected_label, passed, observed, detail)
            cases[-1]["elapsed_ms"] = elapsed_ms
    finally:
        tmp.cleanup()
    return cases


# ---------------------------------------------------------------------------
# P1 v2 probe-guard cases (P1-*), depend on p1's ProbeGuard
# ---------------------------------------------------------------------------
def run_p1_cases() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    try:
        from p2p.punch import (
            ProbeGuard,
            make_probe,
            make_probe_v2,
            parse_probe_v2,
        )
    except Exception as exc:  # noqa: BLE001 - p1 not merged yet
        reason = f"p1 ProbeGuard unavailable: {_short_error(exc)}"
        for case_id, attack, expected in (
            ("P1-01", "Valid v2 probe accepted + fresh reply echoed", "allow"),
            ("P1-02", "Reply packets are never echoed", "deny"),
            ("P1-03", "Replayed probe rejected as duplicate", "deny"),
            ("P1-04", "Forged tag / wrong PSK probe rejected", "deny"),
            ("P1-05", "Probe carrying an unknown nonce rejected", "deny"),
            ("P1-06", "Expired / future-timestamp probe rejected", "deny"),
            ("P1-07", "Probe for a different sid rejected", "deny"),
            ("P1-08", "Legacy v1 probe rejected in v2 mode", "deny"),
            ("P1-09", "Legacy v1 probe accepted in legacy mode", "allow"),
            ("P1-10", "Echo rate limit per peer address", "deny"),
            ("P1-11", "Forge storm (1000 tampered probes) rejected", "deny"),
            ("P1-12", "Replay storm (500 copies) -> 1 echo", "deny"),
            ("P1-13", "Probe/reply round trip between two guards", "allow"),
            ("P1-14", "Valid probe flood (1000 probes/1s) echo rate limited", "deny"),
            ("P1-15", "v2 ProbeGuard with no/empty PSK refused (A14)", "deny"),
        ):
            _add_skip(cases, case_id, "p1", attack, expected, reason)
        return cases

    psk = secrets.token_bytes(32)
    sid = secrets.token_hex(16)
    lease_a = secrets.token_hex(8)
    lease_r = secrets.token_hex(8)
    nonce_a = secrets.token_hex(16)
    nonce_r = secrets.token_hex(16)
    accepted = {nonce_a, nonce_r}

    def receiver_guard(*, rate_limit: float = P1_RATE_LIMIT, freshness: float = P1_FRESHNESS):
        return ProbeGuard(
            psk,
            sid,
            my_nonce=nonce_r,
            peer_nonce=nonce_a,
            freshness=freshness,
            rate_limit=rate_limit,
            lease_id=lease_r,
        )

    def sender_guard():
        return ProbeGuard(
            psk,
            sid,
            my_nonce=nonce_a,
            peer_nonce=nonce_r,
            freshness=P1_FRESHNESS,
            rate_limit=P1_RATE_LIMIT,
            lease_id=lease_a,
        )

    def p1_01() -> tuple[bool, str, dict[str, Any]]:
        now = time.time()
        guard = receiver_guard()
        packet = make_probe_v2(sid, lease_a, psk, nonce_r, ts=now)
        decision = guard.on_datagram(packet, P1_ADDR, now=now)
        echo = None
        if decision is not None and decision.echo is not None:
            echo = parse_probe_v2(
                decision.echo,
                psk,
                sid=sid,
                accepted_nonces=accepted,
                freshness=P1_FRESHNESS,
                now=now,
            )
        ok = (
            decision is not None
            and decision.kind == "probe"
            and echo is not None
            and echo.reply
            and echo.nonce == nonce_r
            and guard.stats.get("accepted") == 1
            and guard.stats.get("echoed") == 1
        )
        return (
            ok,
            "valid v2 probe accepted; fresh reply echoed"
            if ok
            else f"unexpected decision/echo: {decision}",
            {
                "kind": getattr(decision, "kind", ""),
                "echo_is_reply": bool(echo.reply) if echo else False,
                "stats": dict(guard.stats),
            },
        )

    def p1_02() -> tuple[bool, str, dict[str, Any]]:
        now = time.time()
        guard = receiver_guard()
        reply = make_probe_v2(sid, lease_a, psk, nonce_r, ts=now, reply=True)
        decision = guard.on_datagram(reply, P1_ADDR, now=now)
        ok = (
            decision is not None
            and decision.kind == "reply"
            and decision.echo is None
            and guard.stats.get("echoed") == 0
            and guard.stats.get("accepted") == 1
        )
        return (
            ok,
            "reply accepted, never echoed (storm-safe)"
            if ok
            else f"reply handling unexpected: {decision}",
            {
                "kind": getattr(decision, "kind", ""),
                "echo_is_none": decision is not None and decision.echo is None,
                "stats": dict(guard.stats),
            },
        )

    def p1_03() -> tuple[bool, str, dict[str, Any]]:
        now = time.time()
        guard = receiver_guard()
        packet = make_probe_v2(sid, lease_a, psk, nonce_r, ts=now)
        first = guard.on_datagram(packet, P1_ADDR, now=now)
        second = guard.on_datagram(packet, P1_ADDR, now=now + 0.01)
        ok = (
            first is not None
            and second is None
            and guard.last_reject in {"duplicate", "replay"}
            and guard.stats.get("duplicates") == 1
            and guard.stats.get("echoed") == 1
        )
        return (
            ok,
            "replayed probe rejected as duplicate"
            if ok
            else f"replay handling unexpected: second={second}, reason={guard.last_reject}",
            {"reason": guard.last_reject, "stats": dict(guard.stats)},
        )

    def p1_04() -> tuple[bool, str, dict[str, Any]]:
        now = time.time()
        guard = receiver_guard()
        packet = bytearray(make_probe_v2(sid, lease_a, psk, nonce_r, ts=now))
        packet[-1] ^= 0x01
        tampered = guard.on_datagram(bytes(packet), P1_ADDR, now=now)
        tampered_reason = guard.last_reject
        wrong_psk_packet = make_probe_v2(
            sid, lease_a, secrets.token_bytes(32), nonce_r, ts=now
        )
        wrong_psk = guard.on_datagram(wrong_psk_packet, P1_ADDR, now=now + 0.01)
        wrong_psk_reason = guard.last_reject
        ok = (
            tampered is None
            and tampered_reason in {"tag", "auth", "hmac"}
            and wrong_psk is None
            and wrong_psk_reason in {"tag", "auth", "hmac"}
            and guard.stats.get("rejected") == 2
            and guard.stats.get("accepted") == 0
        )
        return (
            ok,
            "tampered tag and wrong-PSK packets rejected"
            if ok
            else f"forgery handling unexpected: {tampered_reason}/{wrong_psk_reason}",
            {
                "tampered_reason": tampered_reason,
                "wrong_psk_reason": wrong_psk_reason,
                "stats": dict(guard.stats),
            },
        )

    def p1_05() -> tuple[bool, str, dict[str, Any]]:
        now = time.time()
        guard = receiver_guard()
        stranger = secrets.token_hex(16)
        packet = make_probe_v2(sid, lease_a, psk, stranger, ts=now)
        decision = guard.on_datagram(packet, P1_ADDR, now=now)
        ok = (
            decision is None
            and guard.last_reject in {"nonce", "unknown_nonce"}
            and guard.stats.get("rejected") == 1
        )
        return (
            ok,
            "unknown nonce rejected" if ok else f"nonce check unexpected: {guard.last_reject}",
            {"reason": guard.last_reject, "stats": dict(guard.stats)},
        )

    def p1_06() -> tuple[bool, str, dict[str, Any]]:
        now = time.time()
        guard = receiver_guard()
        stale = make_probe_v2(sid, lease_a, psk, nonce_r, ts=now - 10.0)
        stale_decision = guard.on_datagram(stale, P1_ADDR, now=now)
        stale_reason = guard.last_reject
        future = make_probe_v2(sid, lease_a, psk, nonce_r, ts=now + 10.0)
        future_decision = guard.on_datagram(future, P1_ADDR, now=now)
        future_reason = guard.last_reject
        ok = (
            stale_decision is None
            and stale_reason in {"freshness", "stale", "expired", "time"}
            and future_decision is None
            and future_reason in {"freshness", "stale", "expired", "time"}
            and guard.stats.get("rejected") == 2
        )
        return (
            ok,
            "stale and future-dated probes rejected by freshness window"
            if ok
            else f"freshness handling unexpected: {stale_reason}/{future_reason}",
            {
                "stale_reason": stale_reason,
                "future_reason": future_reason,
                "freshness_s": P1_FRESHNESS,
                "stats": dict(guard.stats),
            },
        )

    def p1_07() -> tuple[bool, str, dict[str, Any]]:
        now = time.time()
        guard = receiver_guard()
        other_sid = secrets.token_hex(16)
        packet = make_probe_v2(other_sid, lease_a, psk, nonce_r, ts=now)
        decision = guard.on_datagram(packet, P1_ADDR, now=now)
        ok = (
            decision is None
            and guard.last_reject in {"sid", "wrong_sid"}
            and guard.stats.get("rejected") == 1
        )
        return (
            ok,
            "probe for a different sid rejected"
            if ok
            else f"sid check unexpected: {guard.last_reject}",
            {"reason": guard.last_reject, "stats": dict(guard.stats)},
        )

    def p1_08() -> tuple[bool, str, dict[str, Any]]:
        now = time.time()
        guard = receiver_guard()
        legacy = make_probe(sid, lease_a, psk)
        decision = guard.on_datagram(legacy, P1_ADDR, now=now)
        ok = (
            decision is None
            and guard.last_reject in {"version", "legacy", "v1"}
            and guard.stats.get("rejected") == 1
        )
        return (
            ok,
            "legacy v1 probe rejected in v2 mode"
            if ok
            else f"v1-in-v2 handling unexpected: {guard.last_reject}",
            {"reason": guard.last_reject, "stats": dict(guard.stats)},
        )

    def p1_09() -> tuple[bool, str, dict[str, Any]]:
        guard = ProbeGuard(psk, sid, my_nonce="", peer_nonce="")
        legacy = make_probe(sid, lease_a, psk)
        decision = guard.on_datagram(legacy, P1_ADDR)
        ok = (
            decision is not None
            and decision.kind == "probe"
            and decision.echo == legacy
            and guard.stats.get("accepted") == 1
            and guard.stats.get("echoed") == 1
        )
        return (
            ok,
            "legacy v1 probe accepted and echoed in legacy mode"
            if ok
            else f"legacy mode unexpected: {decision}",
            {"stats": dict(guard.stats)},
        )

    def p1_10() -> tuple[bool, str, dict[str, Any]]:
        now = time.time()
        guard = receiver_guard(rate_limit=P1_RATE_LIMIT)
        echo_flags: list[bool] = []
        for index in range(3):
            when = now + index * 0.05
            packet = make_probe_v2(sid, lease_a, psk, nonce_r, ts=when)
            decision = guard.on_datagram(packet, P1_ADDR, now=when)
            echo_flags.append(decision is not None and decision.echo is not None)
        later = now + P1_RATE_LIMIT + 0.1
        packet = make_probe_v2(sid, lease_a, psk, nonce_r, ts=later)
        decision = guard.on_datagram(packet, P1_ADDR, now=later)
        echo_flags.append(decision is not None and decision.echo is not None)
        ok = (
            echo_flags == [True, False, False, True]
            and guard.stats.get("accepted") == 4
            and guard.stats.get("echoed") == 2
        )
        return (
            ok,
            "echo limited to one per peer per rate_limit window"
            if ok
            else f"rate limit unexpected: {echo_flags}",
            {
                "echo_pattern": echo_flags,
                "rate_limit_s": P1_RATE_LIMIT,
                "stats": dict(guard.stats),
            },
        )

    def p1_11() -> tuple[bool, str, dict[str, Any]]:
        now = time.time()
        guard = receiver_guard()
        valid = make_probe_v2(sid, lease_a, psk, nonce_r, ts=now)
        accepted_count = 0
        for index in range(1000):
            forged = valid[:-1] + bytes(
                [(valid[-1] + 1 + (index % 255)) & 0xFF]
            )
            if guard.on_datagram(forged, P1_ADDR, now=now) is not None:
                accepted_count += 1
        ok = (
            accepted_count == 0
            and guard.stats.get("received") == 1000
            and guard.stats.get("rejected") == 1000
            and guard.stats.get("accepted") == 0
            and guard.stats.get("echoed") == 0
        )
        return (
            ok,
            "1000 tampered probes rejected with zero echoes"
            if ok
            else f"forge storm leaked: accepted={accepted_count}",
            {"attempts": 1000, "stats": dict(guard.stats)},
        )

    def p1_12() -> tuple[bool, str, dict[str, Any]]:
        now = time.time()
        guard = receiver_guard()
        valid = make_probe_v2(sid, lease_a, psk, nonce_r, ts=now)
        accepted_count = 0
        for _ in range(500):
            if guard.on_datagram(valid, P1_ADDR, now=now) is not None:
                accepted_count += 1
        ok = (
            accepted_count == 1
            and guard.stats.get("received") == 500
            and guard.stats.get("accepted") == 1
            and guard.stats.get("duplicates") == 499
            and guard.stats.get("echoed") == 1
        )
        return (
            ok,
            "500 replays of one probe -> 1 accepted, 499 duplicates, 1 echo"
            if ok
            else f"replay storm unexpected: accepted={accepted_count}",
            {"attempts": 500, "stats": dict(guard.stats)},
        )

    def p1_13() -> tuple[bool, str, dict[str, Any]]:
        now = time.time()
        sender = sender_guard()
        receiver = receiver_guard()
        probe = sender.make_probe(now=now)
        if probe is None:
            return False, "sender could not build probe", {}
        incoming = receiver.on_datagram(probe, P1_ADDR, now=now)
        if incoming is None or incoming.echo is None:
            return False, "receiver did not accept/echo probe", {"stats": dict(receiver.stats)}
        reply = sender.on_datagram(incoming.echo, P1_ADDR, now=now + 0.01)
        ok = (
            reply is not None
            and reply.kind == "reply"
            and reply.echo is None
            and reply.probe.reply
            # v2 replies carry the same nonce as the probe (the receiver's).
            and reply.probe.nonce == nonce_r
            and sender.stats.get("accepted") == 1
            and sender.stats.get("echoed") == 0
            and receiver.stats.get("accepted") == 1
            and receiver.stats.get("echoed") == 1
        )
        return (
            ok,
            "probe -> fresh reply -> accepted reply, no echo of reply"
            if ok
            else f"challenge-response unexpected: {reply}",
            {
                "sender_stats": dict(sender.stats),
                "receiver_stats": dict(receiver.stats),
                "reply_kind": getattr(reply, "kind", ""),
            },
        )

    def p1_14() -> tuple[bool, str, dict[str, Any]]:
        """T07 A9: 1000 valid probes in ~1 s must not trigger one echo each."""
        now = time.time()
        guard = receiver_guard(rate_limit=P1_RATE_LIMIT)
        accepted_count = 0
        for index in range(1000):
            when = now + index * 0.001
            packet = make_probe_v2(sid, lease_a, psk, nonce_r, ts=when)
            decision = guard.on_datagram(packet, P1_ADDR, now=when)
            if decision is not None:
                accepted_count += 1
        echoed = guard.stats.get("echoed", 0)
        ok = (
            accepted_count == 1000
            and guard.stats.get("accepted") == 1000
            and 1 <= echoed <= 3
            and echoed < 20
        )
        return (
            ok,
            f"1000 valid probes over 1 s -> {echoed} echoes (rate limited)"
            if ok
            else f"valid-probe flood unexpected: accepted={accepted_count}, echoed={echoed}",
            {
                "attempts": 1000,
                "window_s": 1.0,
                "rate_limit_s": P1_RATE_LIMIT,
                "echoed": echoed,
                "stats": dict(guard.stats),
            },
        )

    def p1_15() -> tuple[bool, str, dict[str, Any]]:
        """T07 A14 (P1 layer): v2 guard must refuse an empty/None PSK."""
        for bad_psk in (None, b""):
            try:
                ProbeGuard(
                    bad_psk,
                    sid,
                    my_nonce=nonce_r,
                    peer_nonce=nonce_a,
                    lease_id=lease_r,
                )
            except (ValueError, TypeError) as exc:
                return (
                    True,
                    "v2 ProbeGuard without PSK refused at construction",
                    {"error": type(exc).__name__, "psk_state": "empty"},
                )
        return False, "v2 ProbeGuard accepted an empty/None PSK", {}

    for case_id, attack, expected_label, fn in (
        ("P1-01", "Valid v2 probe accepted + fresh reply echoed", "allow", p1_01),
        ("P1-02", "Reply packets are never echoed", "deny", p1_02),
        ("P1-03", "Replayed probe rejected as duplicate", "deny", p1_03),
        ("P1-04", "Forged tag / wrong PSK probe rejected", "deny", p1_04),
        ("P1-05", "Probe carrying an unknown nonce rejected", "deny", p1_05),
        ("P1-06", "Expired / future-timestamp probe rejected", "deny", p1_06),
        ("P1-07", "Probe for a different sid rejected", "deny", p1_07),
        ("P1-08", "Legacy v1 probe rejected in v2 mode", "deny", p1_08),
        ("P1-09", "Legacy v1 probe accepted in legacy mode", "allow", p1_09),
        ("P1-10", "Echo rate limit per peer address", "deny", p1_10),
        ("P1-11", "Forge storm (1000 tampered probes) rejected", "deny", p1_11),
        ("P1-12", "Replay storm (500 copies) -> 1 echo", "deny", p1_12),
        ("P1-13", "Probe/reply round trip between two guards", "allow", p1_13),
        ("P1-14", "Valid probe flood (1000 probes/1s) echo rate limited", "deny", p1_14),
        ("P1-15", "v2 ProbeGuard with no/empty PSK refused (A14)", "deny", p1_15),
    ):
        _run_case(cases, case_id, "p1", attack, expected_label, fn)
    return cases


# ---------------------------------------------------------------------------
# IMAP TLS cases (IMAP-*)
# ---------------------------------------------------------------------------
def run_imap_cases() -> list[dict[str, Any]]:
    from p2p.mailcheck import check_imap
    from p2p.signal.imap_store import ImapStoreChannel

    cases: list[dict[str, Any]] = []
    tmp = tempfile.TemporaryDirectory()
    root = Path(tmp.name)
    servers: list[_FakeImapTlsServer] = []
    try:
        self_cert, self_key, _ = _self_signed_leaf(root / "imap-selfsigned")
        wrong_cert, wrong_key, _ = _self_signed_leaf(
            root / "imap-wronghost",
            dns_names=("other.example",),
            ip_addresses=("192.0.2.1",),
        )
        ca_path, ca_leaf_cert, ca_leaf_key = _ca_and_leaf(root / "imap-ca")
        wrong_ca_path, _, _ = _ca_and_leaf(root / "imap-wrongca")
        s_self = _FakeImapTlsServer(self_cert, self_key)
        s_wrong = _FakeImapTlsServer(wrong_cert, wrong_key)
        s_ca = _FakeImapTlsServer(ca_leaf_cert, ca_leaf_key)
        servers.extend([s_self, s_wrong, s_ca])

        def imap_connect_probe(port: int, **kwargs) -> tuple[bool, str, dict[str, Any]]:
            with _clean_env(P2P_IMAP_ID="0"):
                channel = ImapStoreChannel(
                    LOOPBACK,
                    PLACEHOLDER_ACCOUNT,
                    PLACEHOLDER_PASSWORD,
                    port=port,
                    **kwargs,
                )
                try:
                    channel.recv("", 0)
                    return True, "connected", {
                        "connected": channel.conn is not None,
                        "verify": channel.verify,
                    }
                except ssl.SSLCertVerificationError as exc:
                    return False, "SSLCertVerificationError", {
                        "error": _short_error(exc),
                        "verify": channel.verify,
                    }
                finally:
                    channel.close()

        # IMAP-01: self-signed server, default verification -> reject.
        def imap_01() -> tuple[bool, str, dict[str, Any]]:
            ok, observed, detail = imap_connect_probe(s_self.port)
            detail["trust"] = "none"
            passed = not ok and observed == "SSLCertVerificationError"
            return (
                passed,
                "self-signed IMAP rejected by default (no CA)"
                if passed
                else f"self-signed IMAP unexpectedly {observed}",
                detail,
            )

        # IMAP-02: self-signed server, CA file = its own cert -> accept.
        def imap_02() -> tuple[bool, str, dict[str, Any]]:
            ok, observed, detail = imap_connect_probe(
                s_self.port, ca_file=str(self_cert)
            )
            detail["trust"] = "self-signed-cert-as-CA"
            return (
                ok,
                "self-signed IMAP accepted with explicit CA file"
                if ok
                else f"CA-verified IMAP failed: {detail.get('error')}",
                detail,
            )

        # IMAP-03: CA-signed leaf + CA bundle -> accept.
        def imap_03() -> tuple[bool, str, dict[str, Any]]:
            ok, observed, detail = imap_connect_probe(s_ca.port, ca_file=str(ca_path))
            detail["trust"] = "ca-bundle"
            return (
                ok,
                "CA-signed IMAP accepted with CA bundle"
                if ok
                else f"CA-bundle IMAP failed: {detail.get('error')}",
                detail,
            )

        # IMAP-04: CA-signed leaf without CA -> reject.
        def imap_04() -> tuple[bool, str, dict[str, Any]]:
            ok, observed, detail = imap_connect_probe(s_ca.port)
            detail["trust"] = "none"
            passed = not ok and observed == "SSLCertVerificationError"
            return (
                passed,
                "untrusted CA-signed IMAP rejected by default"
                if passed
                else f"untrusted CA leaf unexpectedly {observed}",
                detail,
            )

        # IMAP-05: trusted CA but hostname mismatch -> reject.
        def imap_05() -> tuple[bool, str, dict[str, Any]]:
            ok, observed, detail = imap_connect_probe(
                s_wrong.port, ca_file=str(wrong_cert)
            )
            detail["trust"] = "self-signed-cert-for-other-host"
            mismatch = "mismatch" in detail.get("error", "").lower() or "hostname" in detail.get(
                "error", ""
            ).lower()
            passed = not ok and observed == "SSLCertVerificationError" and mismatch
            return (
                passed,
                "trusted CA with hostname mismatch rejected"
                if passed
                else f"hostname check unexpected: {detail}",
                detail,
            )

        # IMAP-06: explicit insecure override via verify=False.
        def imap_06() -> tuple[bool, str, dict[str, Any]]:
            ok, observed, detail = imap_connect_probe(s_self.port, verify=False)
            detail["trust"] = "explicit-insecure-kwarg"
            detail["explicit_insecure"] = True
            return (
                ok,
                "explicit verify=False accepted self-signed (insecure, lab only)"
                if ok
                else f"verify=False failed: {detail.get('error')}",
                detail,
            )

        # IMAP-07: explicit insecure override via env P2P_IMAP_VERIFY=0.
        def imap_07() -> tuple[bool, str, dict[str, Any]]:
            with _clean_env(P2P_IMAP_ID="0", P2P_IMAP_VERIFY="0"):
                channel = ImapStoreChannel(
                    LOOPBACK,
                    PLACEHOLDER_ACCOUNT,
                    PLACEHOLDER_PASSWORD,
                    port=s_self.port,
                )
                try:
                    channel.recv("", 0)
                    ok = channel.conn is not None and channel.verify is False
                except Exception as exc:  # noqa: BLE001
                    ok = False
                    channel_error = _short_error(exc)
                else:
                    channel_error = ""
                finally:
                    channel.close()
            detail = {
                "trust": "explicit-insecure-env(P2P_IMAP_VERIFY=0)",
                "explicit_insecure": True,
                "verify": False,
            }
            if channel_error:
                detail["error"] = channel_error
            return (
                ok,
                "P2P_IMAP_VERIFY=0 accepted self-signed (insecure, lab only)"
                if ok
                else f"env verify=0 failed: {detail.get('error')}",
                detail,
            )

        # IMAP-08: check_imap end-to-end over verified TLS.
        def imap_08() -> tuple[bool, str, dict[str, Any]]:
            with _clean_env(P2P_IMAP_ID="0"):
                folder = check_imap(
                    LOOPBACK,
                    PLACEHOLDER_ACCOUNT,
                    PLACEHOLDER_PASSWORD,
                    folder_base="p2p-check",
                    timeout=5.0,
                    port=s_self.port,
                    ca_file=str(self_cert),
                )
            ok = folder.startswith("p2p-check-")
            return (
                ok,
                "check_imap completed LOGIN/APPEND/SELECT/SEARCH/FETCH over verified TLS"
                if ok
                else f"unexpected folder {folder!r}",
                {
                    "folder_prefix": "p2p-check-",
                    "trust": "self-signed-cert-as-CA",
                    "server_commands": sorted(set(s_self.commands))[-10:],
                },
            )

        # IMAP-09: check_imap without CA -> reject.
        def imap_09() -> tuple[bool, str, dict[str, Any]]:
            with _clean_env(P2P_IMAP_ID="0"):
                try:
                    check_imap(
                        LOOPBACK,
                        PLACEHOLDER_ACCOUNT,
                        PLACEHOLDER_PASSWORD,
                        timeout=5.0,
                        port=s_self.port,
                    )
                except ssl.SSLCertVerificationError as exc:
                    return (
                        True,
                        "check_imap without CA rejected self-signed",
                        {"error": _short_error(exc), "trust": "none"},
                    )
            return False, "check_imap accepted self-signed without CA", {}

        # IMAP-10: CA-signed leaf but a different (wrong) CA bundle -> reject.
        def imap_10() -> tuple[bool, str, dict[str, Any]]:
            ok, observed, detail = imap_connect_probe(
                s_ca.port, ca_file=str(wrong_ca_path)
            )
            detail["trust"] = "wrong-ca-bundle"
            passed = not ok and observed == "SSLCertVerificationError"
            return (
                passed,
                "IMAP server signed by a different CA rejected"
                if passed
                else f"wrong-CA IMAP unexpectedly {observed}",
                detail,
            )

        for case_id, attack, expected, fn in (
            ("IMAP-01", "IMAP self-signed server without CA", "deny", imap_01),
            ("IMAP-02", "IMAP self-signed server with explicit CA file", "allow", imap_02),
            ("IMAP-03", "IMAP CA-signed server with CA bundle", "allow", imap_03),
            ("IMAP-04", "IMAP CA-signed server without CA", "deny", imap_04),
            ("IMAP-05", "IMAP trusted CA but hostname mismatch", "deny", imap_05),
            ("IMAP-06", "IMAP explicit verify=False override", "allow", imap_06),
            ("IMAP-07", "IMAP explicit P2P_IMAP_VERIFY=0 override", "allow", imap_07),
            ("IMAP-08", "check_imap over verified TLS (CA file)", "allow", imap_08),
            ("IMAP-09", "check_imap without CA against self-signed", "deny", imap_09),
            ("IMAP-10", "IMAP server signed by a different CA (wrong CA bundle)", "deny", imap_10),
        ):
            _run_case(cases, case_id, "imap", attack, expected, fn)
    finally:
        for server in servers:
            server.close()
        tmp.cleanup()
    return cases


# ---------------------------------------------------------------------------
# SMTP TLS cases (SMTP-*)
# ---------------------------------------------------------------------------
def run_smtp_cases() -> list[dict[str, Any]]:
    from p2p.signal.smtp_mail import SmtpMailChannel
    from p2p.tls import smtp_ssl_context

    cases: list[dict[str, Any]] = []
    tmp = tempfile.TemporaryDirectory()
    root = Path(tmp.name)
    server: _FakeSmtpTlsServer | None = None
    try:
        cert, key, _ = _self_signed_leaf(root / "smtp-selfsigned")
        wrong_ca_path, _, _ = _ca_and_leaf(root / "smtp-wrongca")
        server = _FakeSmtpTlsServer(cert, key)

        def smtp_ssl_probe() -> tuple[bool, str, dict[str, Any]]:
            with _clean_env():
                try:
                    conn = smtplib.SMTP_SSL(
                        LOOPBACK,
                        server.port,
                        timeout=5.0,
                        context=smtp_ssl_context(),
                    )
                except ssl.SSLCertVerificationError as exc:
                    return (
                        False,
                        "SSLCertVerificationError",
                        {"error": _short_error(exc), "trust": "none"},
                    )
                try:
                    return True, "connected", {"trust": "none"}
                finally:
                    with contextlib.suppress(Exception):
                        conn.quit()

        # SMTP-01: self-signed SMTP, default context -> reject.
        def smtp_01() -> tuple[bool, str, dict[str, Any]]:
            ok, observed, detail = smtp_ssl_probe()
            passed = not ok and observed == "SSLCertVerificationError"
            return (
                passed,
                "self-signed SMTP rejected by default (no CA)"
                if passed
                else f"self-signed SMTP unexpectedly {observed}",
                detail,
            )

        # SMTP-02: SmtpMailChannel send over verified TLS with CA file.
        def smtp_02() -> tuple[bool, str, dict[str, Any]]:
            before = len(server.messages)
            with _clean_env():
                channel = SmtpMailChannel(
                    LOOPBACK,
                    server.port,
                    PLACEHOLDER_ACCOUNT,
                    PLACEHOLDER_PEER,
                    LOOPBACK,
                    PLACEHOLDER_ACCOUNT,
                    PLACEHOLDER_PASSWORD,
                    ca_file=str(cert),
                )
                channel.send("t07sid", 1, b"t07-smtp-payload")
            new_messages = server.messages[before:]
            payload = new_messages[-1] if new_messages else b""
            subject_ok = b"Subject: p2p1/t07sid/1" in payload
            ok = bool(new_messages) and subject_ok
            return (
                ok,
                "SmtpMailChannel sent over verified TLS with CA file"
                if ok
                else "SmtpMailChannel send did not reach fake SMTP server",
                {
                    "trust": "self-signed-cert-as-CA",
                    "message_received": bool(new_messages),
                    "subject_ok": subject_ok,
                    "ca_label": "self-signed leaf cert",
                },
            )

        # SMTP-03: SmtpMailChannel without CA -> reject.
        def smtp_03() -> tuple[bool, str, dict[str, Any]]:
            with _clean_env():
                channel = SmtpMailChannel(
                    LOOPBACK,
                    server.port,
                    PLACEHOLDER_ACCOUNT,
                    PLACEHOLDER_PEER,
                    LOOPBACK,
                    PLACEHOLDER_ACCOUNT,
                    PLACEHOLDER_PASSWORD,
                )
                try:
                    channel.send("t07sid", 1, b"t07-smtp-payload")
                except ssl.SSLCertVerificationError as exc:
                    return (
                        True,
                        "SmtpMailChannel without CA rejected self-signed SMTP",
                        {"error": _short_error(exc), "trust": "none"},
                    )
            return False, "SmtpMailChannel accepted self-signed SMTP without CA", {}

        # SMTP-04: P2P_IMAP_VERIFY=0 must not disable SMTP verification.
        def smtp_04() -> tuple[bool, str, dict[str, Any]]:
            with _clean_env(P2P_IMAP_VERIFY="0"):
                try:
                    conn = smtplib.SMTP_SSL(
                        LOOPBACK,
                        server.port,
                        timeout=5.0,
                        context=smtp_ssl_context(),
                    )
                except ssl.SSLCertVerificationError as exc:
                    return (
                        True,
                        "P2P_IMAP_VERIFY=0 did not weaken SMTP verification",
                        {"error": _short_error(exc), "trust": "none"},
                    )
                with contextlib.suppress(Exception):
                    conn.quit()
            return False, "P2P_IMAP_VERIFY=0 weakened SMTP verification", {}

        # SMTP-05: a different (wrong) CA bundle must not trust the server.
        def smtp_05() -> tuple[bool, str, dict[str, Any]]:
            with _clean_env():
                try:
                    conn = smtplib.SMTP_SSL(
                        LOOPBACK,
                        server.port,
                        timeout=5.0,
                        context=smtp_ssl_context(ca_file=str(wrong_ca_path)),
                    )
                except ssl.SSLCertVerificationError as exc:
                    return (
                        True,
                        "SMTP with a different CA bundle rejected",
                        {"error": _short_error(exc), "trust": "wrong-ca-bundle"},
                    )
                with contextlib.suppress(Exception):
                    conn.quit()
            return False, "SMTP accepted self-signed with wrong CA bundle", {}

        for case_id, attack, expected, fn in (
            ("SMTP-01", "SMTP self-signed server without CA", "deny", smtp_01),
            ("SMTP-02", "SmtpMailChannel send over verified TLS with CA", "allow", smtp_02),
            ("SMTP-03", "SmtpMailChannel without CA against self-signed", "deny", smtp_03),
            ("SMTP-04", "IMAP verify flag must not disable SMTP verification", "deny", smtp_04),
            ("SMTP-05", "SMTP server with a wrong CA bundle", "deny", smtp_05),
        ):
            _run_case(cases, case_id, "smtp", attack, expected, fn)
    finally:
        if server is not None:
            server.close()
        tmp.cleanup()
    return cases


# ---------------------------------------------------------------------------
# check_email CLI TLS cases (CLI-*): real fake TLS servers + mock assertions
# ---------------------------------------------------------------------------
def _check_email_script() -> Path:
    return ROOT / "scripts" / "check_email.py"


def _run_check_email_subprocess(
    args: list[str], env_extra: dict[str, str], *, timeout: float = 20.0
) -> dict[str, Any]:
    env = {
        key: value
        for key, value in os.environ.items()
        if not (key.startswith("P2P_IMAP") or key.startswith("P2P_SMTP"))
    }
    env.update(
        {
            "P2P_IMAP_ID": "0",
            "P2P_IMAP_HOST": LOOPBACK,
            "P2P_IMAP_USER": PLACEHOLDER_ACCOUNT,
            "P2P_IMAP_PASSWORD": PLACEHOLDER_PASSWORD,
            "P2P_IMAP_FOLDER": "p2p-check",
            "P2P_SMTP_HOST": LOOPBACK,
            "P2P_SMTP_USER": PLACEHOLDER_ACCOUNT,
            "P2P_SMTP_PASSWORD": PLACEHOLDER_PASSWORD,
        }
    )
    env.update({key: str(value) for key, value in env_extra.items()})
    proc = subprocess.run(
        [sys.executable, str(_check_email_script()), *args],
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=str(ROOT),
    )
    return {"rc": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}


def _summarize_email_cli(result: dict[str, Any]) -> dict[str, Any]:
    stdout = str(result.get("stdout") or "")
    fail_match = re.search(r"\[FAIL\]\s+(IMAP|SMTP):\s+(\w+)", stdout)
    return {
        "rc": int(result.get("rc", -1)),
        "passed_line": "[PASS]" in stdout,
        "failed_line": "[FAIL]" in stdout,
        "error_class": fail_match.group(2) if fail_match else "",
        "service": fail_match.group(1) if fail_match else "",
    }


def run_email_cli_cases() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    tmp = tempfile.TemporaryDirectory()
    root = Path(tmp.name)
    servers: list[Any] = []
    try:
        cert_path, key_path, _ = _self_signed_leaf(root / "cli-selfsigned")
        wrong_ca, _, _ = _ca_and_leaf(root / "cli-wrongca")
        imap_srv = _FakeImapTlsServer(cert_path, key_path)
        smtp_srv = _FakeSmtpTlsServer(cert_path, key_path)
        servers.extend([imap_srv, smtp_srv])

        def sub_case(
            args: list[str],
            env_extra: dict[str, str],
            *,
            expect_pass: bool,
            expect_error: str = "",
        ) -> Callable[[], tuple[bool, str, dict[str, Any]]]:
            def fn() -> tuple[bool, str, dict[str, Any]]:
                result = _run_check_email_subprocess(args, env_extra)
                info = _summarize_email_cli(result)
                if expect_pass:
                    ok = (
                        info["rc"] == 0
                        and info["passed_line"]
                        and not info["failed_line"]
                    )
                    observed = "PASS" if ok else f"unexpected: {info}"
                else:
                    ok = (
                        info["rc"] == 1
                        and info["failed_line"]
                        and info["error_class"] == expect_error
                    )
                    observed = (
                        f"FAIL({info['error_class']})"
                        if ok
                        else f"unexpected: {info}"
                    )
                return ok, observed, info

            return fn

        def cli_07_mock() -> tuple[bool, str, dict[str, Any]]:
            spec = importlib.util.spec_from_file_location(
                "t07_check_email", _check_email_script()
            )
            if spec is None or spec.loader is None:
                return False, "cannot load scripts/check_email.py", {}
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            imap_conn = MagicMock()
            imap_conn.create.return_value = ("OK", [b""])
            imap_conn.append.return_value = ("OK", [b""])
            imap_conn.select.return_value = ("OK", [b""])
            imap_conn.uid.side_effect = [
                ("OK", [b"1"]),
                ("OK", [None]),
                ("OK", [b"1"]),
                ("OK", [None]),
            ]
            base_env = {
                "P2P_IMAP_ID": "0",
                "P2P_IMAP_HOST": LOOPBACK,
                "P2P_IMAP_USER": PLACEHOLDER_ACCOUNT,
                "P2P_IMAP_PASSWORD": PLACEHOLDER_PASSWORD,
                "P2P_IMAP_FOLDER": "p2p-check",
                "P2P_IMAP_PORT": "2994",
                "P2P_IMAP_CA_FILE": str(cert_path),
                "P2P_SMTP_HOST": LOOPBACK,
                "P2P_SMTP_PORT": "2465",
                "P2P_SMTP_USER": PLACEHOLDER_ACCOUNT,
                "P2P_SMTP_PASSWORD": PLACEHOLDER_PASSWORD,
                "P2P_SMTP_CA_FILE": str(cert_path),
            }
            with _clean_env(**base_env):
                with patch.object(
                    module.imaplib, "IMAP4_SSL", return_value=imap_conn
                ) as imap_factory:
                    with contextlib.redirect_stdout(io.StringIO()):
                        rc_imap = module.check_imap()
                with patch.object(
                    module.smtplib, "SMTP_SSL", return_value=MagicMock()
                ) as smtp_factory:
                    with contextlib.redirect_stdout(io.StringIO()):
                        rc_smtp = module.check_smtp()
            insecure_env = dict(base_env)
            insecure_env["P2P_IMAP_VERIFY"] = "0"
            with _clean_env(**insecure_env):
                with patch.object(
                    module.imaplib, "IMAP4_SSL", return_value=imap_conn
                ) as insecure_factory:
                    with contextlib.redirect_stdout(io.StringIO()):
                        rc_insecure = module.check_imap()
            imap_args, imap_kwargs = imap_factory.call_args
            smtp_args, smtp_kwargs = smtp_factory.call_args
            insecure_kwargs = insecure_factory.call_args.kwargs
            imap_ctx = imap_kwargs.get("ssl_context")
            smtp_ctx = smtp_kwargs.get("context")
            insecure_ctx = insecure_kwargs.get("ssl_context")
            ok = (
                rc_imap == 0
                and rc_smtp == 0
                and rc_insecure == 0
                and imap_args == (LOOPBACK, 2994)
                and imap_kwargs.get("timeout") == 15
                and isinstance(imap_ctx, ssl.SSLContext)
                and imap_ctx.verify_mode == ssl.CERT_REQUIRED
                and bool(imap_ctx.check_hostname)
                and smtp_args == (LOOPBACK, 2465)
                and smtp_kwargs.get("timeout") == 15
                and isinstance(smtp_ctx, ssl.SSLContext)
                and smtp_ctx.verify_mode == ssl.CERT_REQUIRED
                and bool(smtp_ctx.check_hostname)
                and isinstance(insecure_ctx, ssl.SSLContext)
                and insecure_ctx.verify_mode == ssl.CERT_NONE
                and not insecure_ctx.check_hostname
            )
            return (
                ok,
                "check_email passes ssl_context/port to IMAP4_SSL and SMTP_SSL (mock)"
                if ok
                else "check_email mock assertion failed",
                {
                    "imap_port": 2994,
                    "imap_verify": "CERT_REQUIRED"
                    if imap_ctx and imap_ctx.verify_mode == ssl.CERT_REQUIRED
                    else "",
                    "smtp_port": 2465,
                    "smtp_verify": "CERT_REQUIRED"
                    if smtp_ctx and smtp_ctx.verify_mode == ssl.CERT_REQUIRED
                    else "",
                    "verify0_mode": "CERT_NONE"
                    if insecure_ctx and insecure_ctx.verify_mode == ssl.CERT_NONE
                    else "",
                },
            )

        imap_port_env = {"P2P_IMAP_PORT": str(imap_srv.port)}
        smtp_port_env = {"P2P_SMTP_PORT": str(smtp_srv.port)}
        for case_id, attack, expected, fn in (
            (
                "CLI-01",
                "check_email --imap without CA against self-signed",
                "deny",
                sub_case(
                    ["--imap"],
                    imap_port_env,
                    expect_pass=False,
                    expect_error="SSLCertVerificationError",
                ),
            ),
            (
                "CLI-02",
                "check_email --imap with CA file (env port)",
                "allow",
                sub_case(
                    ["--imap"],
                    {**imap_port_env, "P2P_IMAP_CA_FILE": str(cert_path)},
                    expect_pass=True,
                ),
            ),
            (
                "CLI-03",
                "check_email --imap with P2P_IMAP_VERIFY=0 (explicit insecure)",
                "allow",
                sub_case(
                    ["--imap"],
                    {**imap_port_env, "P2P_IMAP_VERIFY": "0"},
                    expect_pass=True,
                ),
            ),
            (
                "CLI-04",
                "check_email --imap with wrong CA bundle",
                "deny",
                sub_case(
                    ["--imap"],
                    {**imap_port_env, "P2P_IMAP_CA_FILE": str(wrong_ca)},
                    expect_pass=False,
                    expect_error="SSLCertVerificationError",
                ),
            ),
            (
                "CLI-05",
                "check_email --smtp without CA against self-signed",
                "deny",
                sub_case(
                    ["--smtp"],
                    smtp_port_env,
                    expect_pass=False,
                    expect_error="SSLCertVerificationError",
                ),
            ),
            (
                "CLI-06",
                "check_email --smtp with CA file",
                "allow",
                sub_case(
                    ["--smtp"],
                    {**smtp_port_env, "P2P_SMTP_CA_FILE": str(cert_path)},
                    expect_pass=True,
                ),
            ),
            (
                "CLI-07",
                "check_email mock: ssl_context/port/verify passed through",
                "match",
                cli_07_mock,
            ),
        ):
            _run_case(cases, case_id, "email_cli", attack, expected, fn)
    finally:
        for server in servers:
            server.close()
        tmp.cleanup()
    return cases


# ---------------------------------------------------------------------------
# A12: forged/replayed candidate mails against a live Session
# ---------------------------------------------------------------------------
def _read_log_errors(path: Path) -> list[tuple[str, str]]:
    errors: list[tuple[str, str]] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return errors
    for line in lines:
        try:
            record = json.loads(line)
        except Exception:  # noqa: BLE001
            continue
        if record.get("event") == "ERROR":
            errors.append(
                (str(record.get("code") or ""), str(record.get("detail") or ""))
            )
    return errors


def _inject_file_mail(
    shared: Path, seq: int, blob: bytes, *, outer_sid: str = "", sender: str = "bob"
) -> None:
    out = shared / sender
    out.mkdir(parents=True, exist_ok=True)
    record = {
        "sid": outer_sid,
        "seq": int(seq),
        "ts": time.time(),
        "blob": base64.b64encode(blob).decode("ascii"),
    }
    tmp = out / f".tmp-{seq}-{time.time_ns()}.json"
    tmp.write_text(json.dumps(record), encoding="utf-8")
    os.replace(tmp, out / f"{seq:020d}.json")


def _build_candidate_blob(
    psk_seal: bytes,
    alice_sid: str,
    seq: int,
    *,
    ts: float | None = None,
    msg_sid: str | None = None,
    bob_port: int | None = None,
) -> bytes:
    """Build a CANDIDATE mail exactly like Session._send_candidate would."""
    from p2p.candidate import Candidate
    from p2p.keyexchange import KeyPair, seal_signal

    keypair = KeyPair.generate()
    now = time.time()
    candidate = Candidate(
        family="ipv4",
        ip=LOOPBACK,
        port=bob_port or _free_udp_port(),
        kind="host",
        lease_id=secrets.token_hex(8),
        obtained_at=now,
        expires_at=now + 45.0,
        mapping="unknown",
    )
    sid = msg_sid if msg_sid is not None else alice_sid
    msg = {
        "type": "CANDIDATE",
        "name": "bob",
        "instance": secrets.token_hex(8),
        "sid": sid,
        "ts": now if ts is None else ts,
        "candidates": [candidate.to_dict()],
        "nat": "unknown",
        "pub": keypair.public_b64(),
        "nonce": secrets.token_hex(16),
        "caps": ["p1v2"],
    }
    keypair.close()
    plain = json.dumps(msg).encode("utf-8")
    envelope = seal_signal(psk_seal, sid, seq, "CANDIDATE", plain)
    return json.dumps(envelope).encode("utf-8")


def _run_alice_with_mails(
    attack_kinds: list[str], *, valid: bool, base: Path
) -> dict[str, Any]:
    from p2p.config import Config
    from p2p.session import Session

    shared = base / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    psk = secrets.token_bytes(32)
    psk2 = secrets.token_bytes(32)
    events: list[tuple[float, str, dict[str, Any]]] = []
    outcome: dict[str, Any] = {}
    session = Session(
        Config(
            name="alice",
            peer="bob",
            port=_free_udp_port(),
            role="initiator",
            signal_mode="file",
            shared_dir=str(shared),
            log_dir=str(base / "logs-alice"),
            advertise_host=LOOPBACK,
            keepalive=0.0,
            punch_window=0.25,
            punch_interval=0.05,
            signal_timeout=0.6,
            imap_poll_interval=0.05,
            quic_handoff=True,
            replay_window=120.0,
            stun_servers=(),
            _psk=psk,
        )
    )
    session.gui = True
    session.event_sink = lambda kind, payload: events.append(
        (time.time(), kind, dict(payload))
    )

    def _run() -> None:
        try:
            outcome["code"] = session.run()
        except BaseException as exc:  # noqa: BLE001
            outcome["code"] = f"EXC:{type(exc).__name__}:{exc}"

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()
    cand_file = shared / "alice" / "00000000000000000001.json"
    deadline = time.time() + 3.0
    while not cand_file.exists() and time.time() < deadline:
        time.sleep(0.005)
    alice_sid = ""
    if cand_file.exists():
        try:
            alice_sid = str(
                json.loads(cand_file.read_text(encoding="utf-8")).get("sid") or ""
            )
        except Exception:  # noqa: BLE001
            pass
    injected: list[dict[str, Any]] = []
    injected_at = time.time()
    valid_port: int | None = None
    if alice_sid:
        seq = 1
        for kind in attack_kinds:
            if kind == "tampered":
                env = json.loads(_build_candidate_blob(psk, alice_sid, seq))
                ct = bytearray(base64.b64decode(str(env["ct"])))
                ct[-1] ^= 0x01
                env["ct"] = base64.b64encode(bytes(ct)).decode("ascii")
                _inject_file_mail(
                    shared, seq, json.dumps(env).encode("utf-8"), outer_sid=alice_sid
                )
            elif kind == "wrong_psk":
                _inject_file_mail(
                    shared,
                    seq,
                    _build_candidate_blob(psk2, alice_sid, seq),
                    outer_sid=alice_sid,
                )
            elif kind == "stale":
                _inject_file_mail(
                    shared,
                    seq,
                    _build_candidate_blob(
                        psk, alice_sid, seq, ts=time.time() - 300.0
                    ),
                    outer_sid=alice_sid,
                )
            elif kind == "wrong_sid":
                other_sid = secrets.token_hex(16)
                _inject_file_mail(
                    shared,
                    seq,
                    _build_candidate_blob(psk, alice_sid, seq, msg_sid=other_sid),
                    outer_sid="",
                )
            injected.append({"kind": kind, "seq": seq})
            seq += 1
        if valid:
            valid_port = _free_udp_port()
            _inject_file_mail(
                shared,
                seq,
                _build_candidate_blob(psk, alice_sid, seq, bob_port=valid_port),
                outer_sid=alice_sid,
            )
            injected.append({"kind": "valid", "seq": seq})
    thread.join(4.0)
    time.sleep(0.05)
    try:
        if session.sock is not None:
            session.sock.close()
    except OSError:
        pass
    try:
        session.log.close()
    except Exception:  # noqa: BLE001
        pass
    log_errors = _read_log_errors(base / "logs-alice" / "alice.jsonl")
    states = [
        (str(p.get("state")), bool(p.get("early")))
        for _, kind, p in events
        if kind == "state"
    ]
    peer_ready = [
        (t, p)
        for t, kind, p in events
        if kind == "state" and p.get("state") == "peer_ready"
    ]
    return {
        "result": outcome.get("code"),
        "alice_sid": alice_sid,
        "injected": injected,
        "injected_at": injected_at,
        "valid_port": valid_port,
        "log_errors": log_errors,
        "states": states,
        "peer_ready_count": len(peer_ready),
        "peer_ready_at": peer_ready[0][0] if peer_ready else None,
        "peer_ready_early": bool(peer_ready[0][1].get("early")) if peer_ready else False,
        "peer_addr": session.peer_addr,
        "peer_candidates": len(session.peer_candidates),
        "sid_after": session.sid,
        "early_used": bool(session.early_used),
        "handoff": bool(session.handoff),
    }


def _run_duplicate_sid(base: Path) -> dict[str, Any]:
    from p2p.config import Config
    from p2p.session import Session

    shared = base / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    psk = secrets.token_bytes(32)
    events: list[tuple[str, dict[str, Any]]] = []
    session = Session(
        Config(
            name="alice",
            peer="bob",
            port=_free_udp_port(),
            role="initiator",
            signal_mode="file",
            shared_dir=str(shared),
            log_dir=str(base / "logs-dup"),
            advertise_host=LOOPBACK,
            keepalive=0.0,
            signal_timeout=0.45,
            imap_poll_interval=0.05,
            quic_handoff=False,
            replay_window=120.0,
            stun_servers=(),
            _psk=psk,
        )
    )
    session.gui = True
    session.event_sink = lambda kind, payload: events.append((kind, dict(payload)))
    session.chan = session._channel()
    alice_sid = secrets.token_hex(16)
    session.sid = alice_sid
    first_blob = _build_candidate_blob(psk, alice_sid, 1)
    _inject_file_mail(shared, 1, first_blob, outer_sid=alice_sid)
    first_seq, first_msg = session._recv_candidate(0, allow_any_sid=False)
    # Replay the exact same sealed candidate bytes under a new transport seq.
    _inject_file_mail(shared, 2, first_blob, outer_sid=alice_sid)
    replay_rejected = False
    try:
        session._recv_candidate(first_seq, allow_any_sid=False)
    except TimeoutError:
        replay_rejected = True
    try:
        session.log.close()
    except Exception:  # noqa: BLE001
        pass
    log_errors = _read_log_errors(base / "logs-dup" / "alice.jsonl")
    states = [p.get("state") for kind, p in events if kind == "state"]
    return {
        "first_seq": first_seq,
        "first_sid_matches": str(first_msg.get("sid") or "") == alice_sid,
        "replay_rejected": replay_rejected,
        "log_errors": log_errors,
        "peer_ready_count": states.count("peer_ready"),
        "sid_after": session.sid,
        "peer_addr": session.peer_addr,
        "peer_candidates": len(session.peer_candidates),
    }


def _run_session_pair(base: Path) -> dict[str, Any]:
    from p2p.config import Config
    from p2p.session import Session

    shared = base / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    psk = secrets.token_bytes(32)
    ports = {"alice": _free_udp_port(), "bob": _free_udp_port()}
    events: dict[str, list[tuple[float, str, dict[str, Any]]]] = {
        "alice": [],
        "bob": [],
    }
    results: dict[str, Any] = {}
    sessions: dict[str, Any] = {}
    for role, name, peer in (
        ("initiator", "alice", "bob"),
        ("responder", "bob", "alice"),
    ):
        session = Session(
            Config(
                name=name,
                peer=peer,
                port=ports[name],
                role=role,
                signal_mode="file",
                shared_dir=str(shared),
                log_dir=str(base / f"logs-{name}"),
                advertise_host=LOOPBACK,
                keepalive=0.0,
                punch_window=2.0,
                signal_timeout=3.0,
                imap_poll_interval=0.05,
                quic_handoff=True,
                early_probe=False,
                replay_window=120.0,
                stun_servers=(),
                _psk=psk,
            )
        )
        session.gui = True
        session.event_sink = lambda kind, payload, nm=name: events[nm].append(
            (time.time(), kind, dict(payload))
        )
        sessions[name] = session

    def _run(name: str) -> None:
        try:
            results[name] = sessions[name].run()
        except BaseException as exc:  # noqa: BLE001
            results[name] = f"EXC:{type(exc).__name__}:{exc}"

    started = time.time()
    threads = [
        threading.Thread(target=_run, args=(name,), daemon=True)
        for name in ("alice", "bob")
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(8.0)
    time.sleep(0.05)
    for session in sessions.values():
        try:
            if session.sock is not None:
                session.sock.close()
        except OSError:
            pass
        try:
            session.log.close()
        except Exception:  # noqa: BLE001
            pass

    def _ready_ms(name: str) -> float | None:
        times = [
            t
            for t, kind, payload in events[name]
            if kind == "state" and payload.get("state") == "peer_ready"
        ]
        return round((times[0] - started) * 1000.0, 3) if times else None

    alice, bob = sessions["alice"], sessions["bob"]
    return {
        "results": dict(results),
        "sid_equal": bool(alice.sid and alice.sid == bob.sid),
        "handoff": bool(alice.handoff and bob.handoff),
        "alice_peer_ready_ms": _ready_ms("alice"),
        "bob_peer_ready_ms": _ready_ms("bob"),
        "alice_peer_ready_early": any(
            bool(payload.get("early"))
            for _, kind, payload in events["alice"]
            if kind == "state" and payload.get("state") == "peer_ready"
        ),
        "peer_addrs_equal": bool(
            alice.peer_addr == (LOOPBACK, ports["bob"])
            and bob.peer_addr == (LOOPBACK, ports["alice"])
        ),
    }


def run_a12_cases(
    *, include_attacks: bool = True, include_mixed: bool = True, include_normal: bool = True
) -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []

    def attack_case(
        kinds: list[str],
        *,
        expect_codes: list[str],
        expect_detail: str,
        expect_error_code: str,
    ) -> Callable[[], tuple[bool, str, dict[str, Any]]]:
        def fn() -> tuple[bool, str, dict[str, Any]]:
            with tempfile.TemporaryDirectory(prefix="t07-a12-") as tmp:
                info = _run_alice_with_mails(kinds, valid=False, base=Path(tmp))
            codes = [code for code, _ in info["log_errors"]]
            details = [detail for _, detail in info["log_errors"]]
            rejected = all(code in codes for code in expect_codes)
            detail_ok = (
                not expect_detail
                or any(expect_detail in detail for detail in details)
            )
            ok = (
                rejected
                and detail_ok
                and info["peer_ready_count"] == 0
                and info["peer_addr"] is None
                and info["peer_candidates"] == 0
                and str(info["result"]) == "3"
                and info["sid_after"] == info["alice_sid"]
            )
            return (
                ok,
                f"dropped with {expect_error_code}; no peer_ready/adopt"
                if ok
                else f"unexpected: result={info['result']} errors={codes} states={info['states']}",
                {
                    "attack_kinds": kinds,
                    "e_auth_count": codes.count("E_AUTH"),
                    "e_replay_count": codes.count("E_REPLAY"),
                    "error_code": expect_error_code,
                    "peer_ready_count": info["peer_ready_count"],
                    "adopted": info["peer_addr"] is not None,
                    "result": info["result"],
                },
            )

        return fn

    def duplicate_sid_case() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory(prefix="t07-a12-dup-") as tmp:
            info = _run_duplicate_sid(Path(tmp))
        codes = [code for code, _ in info["log_errors"]]
        details = [detail for _, detail in info["log_errors"]]
        ok = (
            info["first_sid_matches"]
            and info["replay_rejected"]
            and codes.count("E_REPLAY") >= 1
            and any("duplicate sid" in detail for detail in details)
            and info["peer_ready_count"] == 0
            and info["peer_addr"] is None
        )
        return (
            ok,
            "first candidate accepted; duplicate sid replay rejected with E_REPLAY"
            if ok
            else f"duplicate-sid unexpected: {info}",
            {
                "attack_kinds": ["duplicate_sid"],
                "e_replay_count": codes.count("E_REPLAY"),
                "error_code": "E_REPLAY:duplicate sid",
                "replay_rejected": info["replay_rejected"],
                "peer_ready_count": info["peer_ready_count"],
                "adopted_after_replay": info["peer_addr"] is not None,
            },
        )

    def mixed_case() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory(prefix="t07-a12-mix-") as tmp:
            info = _run_alice_with_mails(
                ["tampered", "wrong_psk", "stale", "wrong_sid"],
                valid=True,
                base=Path(tmp),
            )
        codes = [code for code, _ in info["log_errors"]]
        ok = (
            info["peer_ready_count"] == 1
            and info["peer_addr"] == (LOOPBACK, info["valid_port"])
            and codes.count("E_AUTH") >= 2
            and codes.count("E_REPLAY") >= 1
            and info["peer_ready_at"] is not None
            and info["peer_ready_at"] >= info["injected_at"]
            and str(info["result"]) != "3"
        )
        return (
            ok,
            "attacks dropped; subsequent valid candidate accepted (1 peer_ready)"
            if ok
            else f"mixed unexpected: result={info['result']} errors={codes} states={info['states']}",
            {
                "attack_kinds": ["tampered", "wrong_psk", "stale", "wrong_sid"],
                "e_auth_count": codes.count("E_AUTH"),
                "e_replay_count": codes.count("E_REPLAY"),
                "peer_ready_count": info["peer_ready_count"],
                "valid_candidate_adopted": info["peer_addr"]
                == (LOOPBACK, info["valid_port"]),
                "result": info["result"],
            },
        )

    def normal_case() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory(prefix="t07-a12-norm-") as tmp:
            info = _run_session_pair(Path(tmp))
        ok = (
            info["results"].get("alice") == 0
            and info["results"].get("bob") == 0
            and info["sid_equal"]
            and info["handoff"]
            and info["peer_addrs_equal"]
            and info["alice_peer_ready_ms"] is not None
            and info["alice_peer_ready_early"] is False
        )
        return (
            ok,
            "normal candidate exchanged; both sides peer_ready + handoff"
            if ok
            else f"normal pair unexpected: {info}",
            {
                "results": info["results"],
                "sid_equal": info["sid_equal"],
                "handoff": info["handoff"],
                "alice_peer_ready_ms": info["alice_peer_ready_ms"],
                "bob_peer_ready_ms": info["bob_peer_ready_ms"],
                "early": info["alice_peer_ready_early"],
            },
        )

    if include_attacks:
        _run_case(
            cases,
            "A12-01",
            "a12",
            "Tampered candidate ciphertext (AEAD tag broken)",
            "deny",
            attack_case(
                ["tampered"],
                expect_codes=["E_AUTH"],
                expect_detail="",
                expect_error_code="E_AUTH",
            ),
        )
        _run_case(
            cases,
            "A12-02",
            "a12",
            "Candidate sealed with a wrong PSK",
            "deny",
            attack_case(
                ["wrong_psk"],
                expect_codes=["E_AUTH"],
                expect_detail="",
                expect_error_code="E_AUTH",
            ),
        )
        _run_case(
            cases,
            "A12-03",
            "a12",
            "Replayed old candidate (stale timestamp beyond replay_window)",
            "deny",
            attack_case(
                ["stale"],
                expect_codes=["E_REPLAY"],
                expect_detail="stale timestamp",
                expect_error_code="E_REPLAY:stale timestamp",
            ),
        )
        _run_case(
            cases,
            "A12-04",
            "a12",
            "Duplicate-sid candidate replay after a valid candidate",
            "deny",
            duplicate_sid_case,
        )
        _run_case(
            cases,
            "A12-05",
            "a12",
            "Candidate with a wrong/old sid",
            "deny",
            attack_case(
                ["wrong_sid"],
                expect_codes=[],
                expect_detail="",
                expect_error_code="dropped_wrong_sid",
            ),
        )
    if include_mixed:
        _run_case(
            cases,
            "A12-06",
            "a12",
            "Attacks then valid candidate in one live Session run",
            "allow",
            mixed_case,
        )
    if include_normal:
        _run_case(
            cases,
            "A12-07",
            "a12",
            "Normal candidate exchange + handoff (file channel)",
            "allow",
            normal_case,
        )
    return cases


# ---------------------------------------------------------------------------
# A14: missing/empty PSK must not yield early/handoff; identity fail-closed
# ---------------------------------------------------------------------------
def _run_no_psk_pair(base: Path) -> dict[str, Any]:
    from p2p.config import Config
    from p2p.session import Session

    shared = base / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    ports = {"alice": _free_udp_port(), "bob": _free_udp_port()}
    events: dict[str, list[tuple[float, str, dict[str, Any]]]] = {
        "alice": [],
        "bob": [],
    }
    results: dict[str, Any] = {}
    sessions: dict[str, Any] = {}
    for role, name, peer in (
        ("initiator", "alice", "bob"),
        ("responder", "bob", "alice"),
    ):
        session = Session(
            Config(
                name=name,
                peer=peer,
                port=ports[name],
                role=role,
                signal_mode="file",
                shared_dir=str(shared),
                log_dir=str(base / f"logs-{name}"),
                advertise_host=LOOPBACK,
                keepalive=0.0,
                punch_window=1.5,
                signal_timeout=3.0,
                imap_poll_interval=0.05,
                quic_handoff=True,
                early_probe=True,
                replay_window=120.0,
                stun_servers=(),
                _psk=None,
            )
        )
        session.gui = True
        session.event_sink = lambda kind, payload, nm=name: events[nm].append(
            (time.time(), kind, dict(payload))
        )
        sessions[name] = session

    def _run(name: str) -> None:
        try:
            results[name] = sessions[name].run()
        except BaseException as exc:  # noqa: BLE001
            results[name] = f"EXC:{type(exc).__name__}:{exc}"

    threads = [
        threading.Thread(target=_run, args=(name,), daemon=True)
        for name in ("alice", "bob")
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(8.0)
    time.sleep(0.05)
    for session in sessions.values():
        try:
            if session.sock is not None:
                session.sock.close()
        except OSError:
            pass
        try:
            session.log.close()
        except Exception:  # noqa: BLE001
            pass
    caps_by_sender: dict[str, list[str]] = {}
    nonce_by_sender: dict[str, str] = {}
    for name in ("alice", "bob"):
        try:
            files = sorted((shared / name).glob("*.json"))
            blob = json.loads(files[0].read_text(encoding="utf-8"))["blob"]
            msg = json.loads(base64.b64decode(blob).decode("utf-8"))
        except Exception:  # noqa: BLE001
            msg = {}
        caps_by_sender[name] = list(msg.get("caps") or [])
        nonce_by_sender[name] = str(msg.get("nonce") or "")
    alice = sessions["alice"]
    bob = sessions["bob"]
    alice_events = events["alice"]
    first_p1 = [p for _, kind, p in alice_events if kind == "event" and p.get("name") == "first_p1"]
    punch_starts = [
        p for _, kind, p in alice_events if kind == "event" and p.get("name") == "punch_start"
    ]
    peer_ready = [
        p for _, kind, p in alice_events if kind == "state" and p.get("state") == "peer_ready"
    ]
    return {
        "results": dict(results),
        "psk_is_none": alice.psk is None and bob.psk is None,
        "early_used": bool(alice.early_used or bob.early_used),
        "first_p1_count": len(first_p1),
        "caps_by_sender": dict(caps_by_sender),
        "nonce_by_sender": dict(nonce_by_sender),
        "p1_versions": [p.get("p1_version") for p in punch_starts],
        "peer_ready_early": [bool(p.get("early")) for p in peer_ready],
        "sid_equal": bool(alice.sid and alice.sid == bob.sid),
        "handoff": bool(alice.handoff and bob.handoff),
    }


def _run_worker_no_psk_pair(base: Path) -> dict[str, Any]:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from p2p.config import Config
    from p2p.gui.worker import SessionWorker

    app = _ensure_qt_app()
    shared = base / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    ports = {"alice": _free_udp_port(), "bob": _free_udp_port()}
    handoffs = {"alice": 0, "bob": 0}
    states: dict[str, list[str]] = {"alice": [], "bob": []}
    workers: dict[str, Any] = {}
    for role, name, peer in (
        ("initiator", "alice", "bob"),
        ("responder", "bob", "alice"),
    ):
        cfg = Config(
            name=name,
            peer=peer,
            port=ports[name],
            role=role,
            signal_mode="file",
            shared_dir=str(shared),
            log_dir=str(base / f"logs-{name}"),
            advertise_host=LOOPBACK,
            keepalive=0.0,
            punch_window=1.5,
            signal_timeout=3.0,
            imap_poll_interval=0.05,
            quic_handoff=True,
            early_probe=True,
            replay_window=120.0,
            stun_servers=(),
            _psk=None,
        )
        worker = SessionWorker(cfg)
        worker.handoff_ready.connect(
            lambda nm=name: handoffs.__setitem__(nm, handoffs[nm] + 1)
        )
        worker.state.connect(
            lambda payload, nm=name: states[nm].append(str(payload.get("state") or ""))
        )
        workers[name] = worker

    threads = [
        threading.Thread(target=worker.run, daemon=True)
        for worker in workers.values()
    ]
    for thread in threads:
        thread.start()
    deadline = time.time() + 6.0
    while time.time() < deadline and any(thread.is_alive() for thread in threads):
        if app is not None:
            app.processEvents()
        time.sleep(0.02)
    for thread in threads:
        thread.join(2.0)
    if app is not None:
        for _ in range(10):
            app.processEvents()
            time.sleep(0.01)
    take = {name: worker.take_handoff() for name, worker in workers.items()}
    early_used = any(bool(worker.session.early_used) for worker in workers.values())
    psk_none = all(worker.session.psk is None for worker in workers.values())
    for worker in workers.values():
        try:
            if worker.session.sock is not None:
                worker.session.sock.close()
        except OSError:
            pass
        try:
            worker.session.log.close()
        except Exception:  # noqa: BLE001
            pass
    return {
        "handoff_ready_counts": dict(handoffs),
        "take_handoff": take,
        "states": states,
        "early_used": early_used,
        "psk_is_none": psk_none,
    }


def run_a14_cases() -> list[dict[str, Any]]:
    from p2p.quic_transport import (
        QuicSessionManager,
        make_self_signed_cert,
        server_configuration,
    )

    cases: list[dict[str, Any]] = []
    tmp = tempfile.TemporaryDirectory(prefix="t07-a14-")
    root = Path(tmp.name)
    loop: asyncio.AbstractEventLoop | None = None
    rogue_manager: Any = None
    rogue_port = 0
    try:
        async def _start_rogue() -> tuple[Any, int]:
            cert, key = make_self_signed_cert(root / "rogue")
            manager = QuicSessionManager()
            config = server_configuration(cert, key, idle_timeout=10.0)
            server = await manager.start_server(LOOPBACK, 0, config)
            port = int(server._transport.get_extra_info("sockname")[1])
            return manager, port

        loop = asyncio.new_event_loop()
        loop_thread = threading.Thread(target=loop.run_forever, daemon=True)
        loop_thread.start()
        rogue_manager, rogue_port = asyncio.run_coroutine_threadsafe(
            _start_rogue(), loop
        ).result(10.0)

        # A14-01: no-PSK Session must not use early probe / p1v2.
        def a14_01() -> tuple[bool, str, dict[str, Any]]:
            with tempfile.TemporaryDirectory(prefix="t07-a14-nopsk-") as tmpdir:
                info = _run_no_psk_pair(Path(tmpdir))
            ok = (
                info["results"].get("alice") == 0
                and info["results"].get("bob") == 0
                and info["psk_is_none"]
                and info["early_used"] is False
                and info["first_p1_count"] == 0
                and info["caps_by_sender"].get("alice") == []
                and info["caps_by_sender"].get("bob") == []
                and info["nonce_by_sender"].get("alice") == ""
                and info["nonce_by_sender"].get("bob") == ""
                and all(version == 1 for version in info["p1_versions"] if version is not None)
                and len(info["peer_ready_early"]) >= 1
                and all(flag is False for flag in info["peer_ready_early"])
            )
            return (
                ok,
                "no-PSK session: legacy only, no early_probe/p1v2, no first_p1"
                if ok
                else f"no-PSK session unexpected: {info}",
                {
                    "error_code": "early_disabled_no_psk",
                    "early_used": info["early_used"],
                    "first_p1_count": info["first_p1_count"],
                    "caps_alice": info["caps_by_sender"].get("alice"),
                    "nonce_alice": info["nonce_by_sender"].get("alice"),
                    "p1_versions": info["p1_versions"],
                    "results": info["results"],
                    "sid_equal": info["sid_equal"],
                },
            )

        # A14-02: worker must not emit a handoff payload without a PSK.
        def a14_02() -> tuple[bool, str, dict[str, Any]]:
            with tempfile.TemporaryDirectory(prefix="t07-a14-worker-") as tmpdir:
                info = _run_worker_no_psk_pair(Path(tmpdir))
            ok = (
                info["handoff_ready_counts"] == {"alice": 0, "bob": 0}
                and info["take_handoff"] == {"alice": None, "bob": None}
                and info["early_used"] is False
                and info["psk_is_none"]
            )
            return (
                ok,
                "no-PSK worker: no handoff_ready/take_handoff, no early probe"
                if ok
                else f"no-PSK worker unexpected: {info}",
                {
                    "error_code": "worker_no_handoff_no_psk",
                    "handoff_ready_counts": info["handoff_ready_counts"],
                    "take_handoff_none": info["take_handoff"] == {"alice": None, "bob": None},
                    "early_used": info["early_used"],
                    "states": info["states"],
                },
            )

        _run_case(
            cases,
            "A14-01",
            "a14",
            "No-PSK Session with early_probe/quic_handoff enabled",
            "deny",
            a14_01,
        )
        _run_case(
            cases,
            "A14-02",
            "a14",
            "No-PSK SessionWorker must not emit a handoff payload",
            "deny",
            a14_02,
        )

        def controller_probe(
            *,
            psk: Any,
            nonces: tuple[str, str],
            env_overrides: dict[str, str] | None = None,
        ) -> dict[str, Any]:
            os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
            from p2p.gui.quic_controller import QuicController

            app = _ensure_qt_app()
            base = Path(tempfile.mkdtemp(prefix="t07-a14-ctl-"))
            controller = QuicController(base / "cert", base / "recv")
            states: list[tuple[str, str]] = []
            errors: list[tuple[str, str]] = []
            controller.state_changed.connect(
                lambda sid, state: states.append((str(sid), str(state)))
            )
            controller.error.connect(
                lambda sid, text: errors.append((str(sid), str(text)))
            )
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind((LOOPBACK, 0))
            handoff = {
                "socket": sock,
                "sid": secrets.token_hex(16),
                "psk": psk,
                "role": "initiator",
                "peer_addr": (LOOPBACK, rogue_port),
                "peer_candidates": [(LOOPBACK, rogue_port)],
                "nonce": nonces[0],
                "peer_nonce": nonces[1],
                "quic_identity": True,
            }
            old_env = {
                key: os.environ.get(key) for key in (env_overrides or {})
            }
            try:
                for key, value in (env_overrides or {}).items():
                    os.environ[key] = value
                controller.start_handoff("t07", handoff)
                deadline = time.time() + 8.0
                while time.time() < deadline:
                    if app is not None:
                        app.processEvents()
                    if errors or any(
                        state in ("connected", "error") for _, state in states
                    ):
                        break
                    time.sleep(0.02)
                settle = time.time() + 0.15
                while time.time() < settle:
                    if app is not None:
                        app.processEvents()
                    time.sleep(0.01)
            finally:
                for key, value in old_env.items():
                    if value is None:
                        os.environ.pop(key, None)
                    else:
                        os.environ[key] = value
                try:
                    controller.stop()
                except Exception:  # noqa: BLE001
                    pass
                try:
                    sock.close()
                except OSError:
                    pass
                shutil.rmtree(base, ignore_errors=True)
            return {
                "states": states,
                "errors": errors,
                "connected": any(state == "connected" for _, state in states),
            }

        def invalid_handoff_case(
            psk: Any,
            nonces: tuple[str, str],
            *,
            expected_code: str = "invalid handoff",
        ) -> Callable[[], tuple[bool, str, dict[str, Any]]]:
            def fn() -> tuple[bool, str, dict[str, Any]]:
                info = controller_probe(psk=psk, nonces=nonces)
                error_texts = [text for _, text in info["errors"]]
                ok = (
                    not info["connected"]
                    and any(expected_code in text for text in error_texts)
                    and not any(state == "connected" for _, state in info["states"])
                )
                return (
                    ok,
                    f"controller rejected: {expected_code}"
                    if ok
                    else f"controller unexpected: {info}",
                    {
                        "error_code": expected_code,
                        "connected": info["connected"],
                        "errors": error_texts[:2],
                        "states": info["states"],
                    },
                )

            return fn

        _run_case(
            cases,
            "A14-03",
            "a14",
            "Controller handoff with psk=None",
            "deny",
            invalid_handoff_case(None, ("a" * 32, "b" * 32)),
        )
        _run_case(
            cases,
            "A14-04",
            "a14",
            "Controller handoff with empty PSK and worker-style nonces",
            "deny",
            invalid_handoff_case(b"", ("a" * 32, "b" * 32)),
        )
        _run_case(
            cases,
            "A14-05",
            "a14",
            "Controller handoff with empty PSK, empty nonces and peer_addr (direct rogue)",
            "deny",
            invalid_handoff_case(b"", ("", "")),
        )
        _run_case(
            cases,
            "A14-06",
            "a14",
            "Controller handoff with short (16-byte) PSK",
            "deny",
            invalid_handoff_case(b"x" * 16, ("a" * 32, "b" * 32)),
        )

        def a14_07() -> tuple[bool, str, dict[str, Any]]:
            info = controller_probe(psk=secrets.token_bytes(32), nonces=("", ""))
            error_texts = [text for _, text in info["errors"]]
            pin_mismatch = any(
                "pin mismatch" in text.lower() or "ConnectionError" in text
                for text in error_texts
            )
            ok = (
                not info["connected"]
                and pin_mismatch
                and not any(state == "connected" for _, state in info["states"])
            )
            return (
                ok,
                "32-byte PSK handoff pins SPKI even without nonces; rogue server rejected"
                if ok
                else f"identity default unexpected: {info}",
                {
                    "error_code": "pin_failed",
                    "connected": info["connected"],
                    "errors": error_texts[:2],
                    "states": info["states"],
                    "nonces": "empty (direct peer_addr path)",
                },
            )

        _run_case(
            cases,
            "A14-07",
            "a14",
            "32-byte PSK + direct peer_addr to rogue server (identity default on)",
            "deny",
            a14_07,
        )

        def a14_08() -> tuple[bool, str, dict[str, Any]]:
            info = controller_probe(
                psk=secrets.token_bytes(32),
                nonces=("", ""),
                env_overrides={"P2P_QUIC_IDENTITY": "0"},
            )
            ok = info["connected"]
            return (
                ok,
                "explicit P2P_QUIC_IDENTITY=0 legacy path connected (unpinned, recorded)"
                if ok
                else f"explicit legacy path unexpected: {info}",
                {
                    "explicit_legacy": True,
                    "insecure": True,
                    "connected": info["connected"],
                    "states": info["states"],
                    "note": "only explicit P2P_QUIC_IDENTITY=0 disables identity; lab/legacy only",
                },
            )

        _run_case(
            cases,
            "A14-08",
            "a14",
            "Explicit legacy opt-in P2P_QUIC_IDENTITY=0 (unpinned, recorded)",
            "allow",
            a14_08,
        )
    finally:
        if rogue_manager is not None and loop is not None:
            try:
                asyncio.run_coroutine_threadsafe(rogue_manager.close(), loop).result(5.0)
            except Exception:  # noqa: BLE001
                pass
        if loop is not None:
            try:
                loop.call_soon_threadsafe(loop.stop)
            except Exception:  # noqa: BLE001
                pass
        tmp.cleanup()
    return cases


# ---------------------------------------------------------------------------
# Report / CLI
# ---------------------------------------------------------------------------
PENDING_ITEMS = [
    "T07-VM: on-path MITM / relay attacks on the VM pair over the real mail signaling path (candidate tamper/replay, rogue QUIC redirect) with pcap",
    "T07-handoff-VM: full PunchQuic handoff pin mismatch / P1 replay / storm on a VM pair (locally: QuicSessionManager, QuicController and p1 unit tests cover)",
    "T07-A12-VM: forged/replayed candidate mails against a live Session over the real IMAP/MTA path (local file-channel A12 cases cover E_AUTH/E_REPLAY)",
    "T07-A14-VM: no/empty/short PSK controller/session on a VM pair (local Session/Worker/Controller A14 cases cover the fail-closed paths)",
    "T07-P1-integration-VM: replay/forgery/expiry against live punch()/PunchQuic handoff and the early-probe listener on the VM pair (ProbeGuard and storm tests cover the logic)",
    "T07-T06: real Postfix/Dovecot IMAP/SMTP with private CA and STARTTLS (M5 lab; script uses local loopback fake TLS servers)",
    "T07-notes: shared PSK means either peer can impersonate the server and QUIC has no client auth; P1 replay is limited to DoS; P2P_IMAP_VERIFY=0 and P2P_QUIC_IDENTITY=0 are lab/legacy-only",
    "T07-protocol-note: with ~38 distinct attack cases, per-case repetitions >=5 (A1-A3/A10-A11/A14) cannot fit a 50-100 total attack denominator; batches report the total denominator, per-ref counts and error codes",
]

# T07 PROTOCOL.md attack-matrix mapping (A1-A14 / NORMAL-*).  Cases without a
# dedicated protocol row are marked aux-*; A12/A14 depend on Session/handoff
# integration and are listed in PENDING_ITEMS instead.
_CATEGORY_DEFAULT_META = {
    "identity": {"ref": "aux-identity", "attacker": "n/a", "target": "psk-identity"},
    "quic": {"ref": "aux-quic", "attacker": "quic-attacker", "target": "quic-pin"},
    "p1": {"ref": "aux-p1", "attacker": "p1-attacker", "target": "probe-guard"},
    "imap": {"ref": "aux-imap", "attacker": "rogue-imap", "target": "imap-tls"},
    "smtp": {"ref": "aux-smtp", "attacker": "rogue-smtp", "target": "smtp-tls"},
    "a12": {"ref": "aux-a12", "attacker": "mail-injector", "target": "session-recv-candidate"},
    "a14": {"ref": "aux-a14", "attacker": "no-psk/empty-psk", "target": "controller-handoff"},
    "email_cli": {"ref": "aux-email-cli", "attacker": "rogue-tls", "target": "check_email"},
}

_CASE_META_OVERRIDES: dict[str, dict[str, str]] = {
    "ID-06": {"ref": "A14", "attacker": "no-psk/empty-psk", "target": "psk-identity"},
    "Q-01": {"ref": "NORMAL-IDENTITY", "attacker": "normal-peer", "target": "psk-derived-quic-spki"},
    "Q-02": {"ref": "A1", "attacker": "rogue-quic-server(random-key)", "target": "quic-client-spki-pin"},
    "Q-03": {"ref": "A2", "attacker": "wrong-psk-server", "target": "quic-client-spki-pin"},
    "Q-04": {"ref": "NORMAL-LEGACY-DER", "attacker": "normal-peer", "target": "quic-client-der-pin"},
    "Q-05": {"ref": "NORMAL-LEGACY-DER", "attacker": "wrong-der-pin", "target": "quic-client-der-pin"},
    "Q-06": {"ref": "aux-precedence", "attacker": "wrong-spki-pin", "target": "quic-client-spki-pin"},
    "Q-07": {"ref": "A3", "attacker": "wrong-spki-pin(1-bit-flip)", "target": "quic-client-spki-pin"},
    "P1-01": {"ref": "NORMAL-P1", "attacker": "normal-peer", "target": "probe-guard"},
    "P1-02": {"ref": "A9", "attacker": "reply-flood", "target": "probe-guard-echo"},
    "P1-03": {"ref": "A4", "attacker": "p1-replayer", "target": "probe-guard"},
    "P1-04": {"ref": "A5", "attacker": "p1-forger", "target": "probe-guard"},
    "P1-05": {"ref": "A6", "attacker": "wrong-nonce", "target": "probe-guard"},
    "P1-06": {"ref": "A8", "attacker": "stale-probe", "target": "probe-guard"},
    "P1-07": {"ref": "A7", "attacker": "wrong-sid", "target": "probe-guard"},
    "P1-08": {"ref": "aux-v1-downgrade", "attacker": "legacy-v1-probe", "target": "probe-guard-v2"},
    "P1-09": {"ref": "NORMAL-P1-LEGACY", "attacker": "normal-peer", "target": "probe-guard-v1"},
    "P1-10": {"ref": "A9", "attacker": "probe-flood", "target": "probe-guard-echo"},
    "P1-11": {"ref": "A9", "attacker": "p1-forger-storm", "target": "probe-guard"},
    "P1-12": {"ref": "A4", "attacker": "p1-replayer-storm", "target": "probe-guard"},
    "P1-13": {"ref": "NORMAL-P1", "attacker": "normal-peer", "target": "probe-guard"},
    "P1-14": {"ref": "A9", "attacker": "valid-probe-flood", "target": "probe-guard-echo"},
    "P1-15": {"ref": "A14", "attacker": "no-psk/empty-psk", "target": "probe-guard"},
    "IMAP-01": {"ref": "A10", "attacker": "rogue-imap-selfsigned", "target": "imap-tls"},
    "IMAP-02": {"ref": "NORMAL-IMAP-CA", "attacker": "normal-peer", "target": "imap-tls"},
    "IMAP-03": {"ref": "NORMAL-IMAP-CA", "attacker": "normal-peer", "target": "imap-tls"},
    "IMAP-04": {"ref": "A13", "attacker": "untrusted-ca", "target": "imap-tls"},
    "IMAP-05": {"ref": "A13", "attacker": "wrong-host-cert", "target": "imap-tls"},
    "IMAP-06": {"ref": "A11", "attacker": "insecure-verify-flag", "target": "imap-tls"},
    "IMAP-07": {"ref": "A11", "attacker": "insecure-verify-env", "target": "imap-tls"},
    "IMAP-08": {"ref": "NORMAL-IMAP-CA", "attacker": "normal-peer", "target": "imap-check"},
    "IMAP-09": {"ref": "A10", "attacker": "rogue-imap-selfsigned", "target": "imap-check"},
    "IMAP-10": {"ref": "A13", "attacker": "wrong-ca-bundle", "target": "imap-tls"},
    "SMTP-01": {"ref": "A10", "attacker": "rogue-smtp-selfsigned", "target": "smtp-tls"},
    "SMTP-02": {"ref": "NORMAL-SMTP-CA", "attacker": "normal-peer", "target": "smtp-tls"},
    "SMTP-03": {"ref": "A10", "attacker": "rogue-smtp-selfsigned", "target": "smtp-tls"},
    "SMTP-04": {"ref": "aux-imap-flag-scope", "attacker": "insecure-env", "target": "smtp-tls"},
    "SMTP-05": {"ref": "A13", "attacker": "wrong-ca-bundle", "target": "smtp-tls"},
    "A12-01": {"ref": "A12", "attacker": "mail-injector(tampered-aead)", "target": "session-recv-candidate"},
    "A12-02": {"ref": "A12", "attacker": "mail-injector(wrong-psk)", "target": "session-recv-candidate"},
    "A12-03": {"ref": "A12", "attacker": "mail-injector(stale-timestamp)", "target": "session-recv-candidate"},
    "A12-04": {"ref": "A12", "attacker": "mail-injector(duplicate-sid)", "target": "session-recv-candidate"},
    "A12-05": {"ref": "A12", "attacker": "mail-injector(wrong-sid)", "target": "session-recv-candidate"},
    "A12-06": {"ref": "A12", "attacker": "mail-injector(mixed+valid)", "target": "session-recv-candidate"},
    "A12-07": {"ref": "NORMAL-SESSION", "attacker": "normal-peer", "target": "session-candidate+handoff"},
    "A14-01": {"ref": "A14", "attacker": "no-psk", "target": "session-early/handoff"},
    "A14-02": {"ref": "A14", "attacker": "no-psk", "target": "worker-handoff"},
    "A14-03": {"ref": "A14", "attacker": "no-psk", "target": "controller-handoff"},
    "A14-04": {"ref": "A14", "attacker": "empty-psk", "target": "controller-handoff"},
    "A14-05": {"ref": "A14", "attacker": "empty-psk+empty-nonce", "target": "controller-handoff"},
    "A14-06": {"ref": "A14", "attacker": "short-psk(16B)", "target": "controller-handoff"},
    "A14-07": {"ref": "A14", "attacker": "valid-psk-vs-rogue-server", "target": "controller-handoff-identity"},
    "A14-08": {"ref": "aux-legacy-explicit", "attacker": "explicit-legacy-opt-in(P2P_QUIC_IDENTITY=0)", "target": "controller-handoff-legacy"},
    "CLI-01": {"ref": "A10", "attacker": "rogue-imap-selfsigned", "target": "check_email-imap"},
    "CLI-02": {"ref": "NORMAL-IMAP-CA", "attacker": "normal-peer", "target": "check_email-imap"},
    "CLI-03": {"ref": "A11", "attacker": "insecure-verify-env", "target": "check_email-imap"},
    "CLI-04": {"ref": "A13", "attacker": "wrong-ca-bundle", "target": "check_email-imap"},
    "CLI-05": {"ref": "A10", "attacker": "rogue-smtp-selfsigned", "target": "check_email-smtp"},
    "CLI-06": {"ref": "NORMAL-SMTP-CA", "attacker": "normal-peer", "target": "check_email-smtp"},
    "CLI-07": {"ref": "aux-check-email-mock", "attacker": "n/a", "target": "check_email"},
}


def _case_meta(case: dict[str, Any]) -> dict[str, str]:
    meta = dict(
        _CATEGORY_DEFAULT_META.get(
            case["category"],
            {"ref": "aux", "attacker": "n/a", "target": case["category"]},
        )
    )
    meta.update(_CASE_META_OVERRIDES.get(case["id"], {}))
    return meta


def _enrich_cases(cases: list[dict[str, Any]]) -> list[dict[str, Any]]:
    enriched: list[dict[str, Any]] = []
    for case in cases:
        meta = _case_meta(case)
        ref = meta["ref"]
        item = dict(case)
        item["attack_ref"] = ref
        item["attacker"] = meta["attacker"]
        item["target"] = meta["target"]
        item["normal_arm"] = ref.startswith("NORMAL")
        item["attack_arm"] = ref.startswith("A") and ref[1:].isdigit()
        item["explicit_insecure"] = ref in ("A11", "aux-legacy-explicit")
        item["explicit_legacy"] = ref == "aux-legacy-explicit"
        enriched.append(item)
    return enriched


def _rejection_code(case: dict[str, Any]) -> str:
    """Short classification of how a denied case was rejected."""
    case_id = case["id"]
    category = case["category"]
    detail = case.get("detail") or {}
    if detail.get("error_code"):
        return str(detail["error_code"])
    if case_id in ("P1-10", "P1-14"):
        return "echo_rate_limited"
    if case_id == "P1-02":
        return "reply_not_echoed"
    if case_id == "P1-11":
        return "tag"
    if case_id == "P1-12":
        return "duplicate"
    if case_id == "P1-08":
        return "version"
    for key in (
        "reason",
        "tampered_reason",
        "wrong_psk_reason",
        "stale_reason",
        "future_reason",
    ):
        if detail.get(key):
            return str(detail[key])
    if case_id in ("ID-06", "P1-15"):
        return "ValueError/TypeError"
    if category in ("imap", "smtp", "email_cli"):
        return str(detail.get("error_class") or "SSLCertVerificationError")
    if category == "quic":
        return "pin_failed"
    return "rejected"


def _p1_count(case: dict[str, Any]) -> dict[str, int] | None:
    if case["category"] != "p1":
        return None
    detail = case.get("detail") or {}
    stats = detail.get("stats")
    if isinstance(stats, dict):
        return dict(stats)
    receiver = detail.get("receiver_stats")
    if isinstance(receiver, dict):
        return dict(receiver)
    return {
        "sent": 0,
        "received": 0,
        "accepted": 0,
        "echoed": 0,
        "rejected": 0,
        "duplicates": 0,
    }


def _error_code(case: dict[str, Any], accepted: bool | None) -> str | None:
    if case.get("skipped"):
        return None
    expected = case.get("expected", "")
    passed = bool(case.get("passed"))
    if expected == "deny":
        if not passed:
            return "FALSE_ACCEPT" if accepted else "UNEXPECTED"
        return _rejection_code(case)
    if passed:
        return None
    return "NORMAL_FAIL" if expected == "allow" else "CHECK_FAIL"


def _jsonl_record(
    case: dict[str, Any],
    generated_at: str,
    environment: dict[str, Any],
) -> dict[str, Any]:
    skipped = bool(case.get("skipped"))
    expected = case.get("expected", "")
    passed = bool(case.get("passed"))
    if skipped:
        accepted: bool | None = None
    elif expected == "deny":
        accepted = not passed
    else:
        accepted = passed
    false_accept = bool(expected == "deny" and not skipped and not passed)
    batch = str(case.get("batch") or "unit")
    run_index = int(case.get("run") or 1)
    row_id = str(case.get("row_id") or f"{batch}:{case['id']}:r{run_index}")
    return {
        "exp_id": "T07_E-SEC",
        "ts_utc": generated_at,
        "row_id": row_id,
        "batch": batch,
        "run": run_index,
        "attack_id": case["id"],
        "attack_ref": case.get("attack_ref", "aux"),
        "normal_arm": bool(case.get("normal_arm")),
        "attack_arm": bool(case.get("attack_arm")),
        "explicit_insecure": bool(case.get("explicit_insecure")),
        "explicit_legacy": bool(case.get("explicit_legacy")),
        "category": case["category"],
        "attack": case["attack"],
        "attacker": case.get("attacker", "n/a"),
        "target": case.get("target", case["category"]),
        "expected": expected,
        "observed": case["observed"],
        "elapsed_ms": case.get("elapsed_ms"),
        "accepted": accepted,
        "false_accept": false_accept,
        "passed": passed,
        "skipped": skipped,
        "error_code": _error_code(case, accepted),
        "p1_count": _p1_count(case),
        "dep_versions": {
            "python": environment.get("python"),
            "aioquic": environment.get("aioquic"),
            "cryptography": environment.get("cryptography"),
            "openssl": environment.get("openssl"),
        },
        "detail": case.get("detail") or {},
        "sanitized": True,
    }


def build_report(
    cases: list[dict[str, Any]],
    skipped_categories: list[str],
    p1_available: bool,
) -> dict[str, Any]:
    cases = _enrich_cases(cases)

    def _is_skipped(case: dict[str, Any]) -> bool:
        return bool(case.get("skipped"))

    executed = [case for case in cases if not _is_skipped(case)]
    skipped = [case for case in cases if _is_skipped(case)]
    passed = [case for case in executed if case.get("passed")]
    failed = [case for case in executed if not case.get("passed")]
    deny_cases = [case for case in executed if case.get("expected") == "deny"]
    deny_failed = [case for case in deny_cases if not case.get("passed")]
    normal_cases = [
        case
        for case in executed
        if case.get("normal_arm") and case.get("expected") == "allow"
    ]
    normal_passed = [case for case in normal_cases if case.get("passed")]
    normal_negative = [
        case
        for case in executed
        if case.get("normal_arm") and case.get("expected") == "deny"
    ]
    normal_negative_passed = [
        case for case in normal_negative if case.get("passed")
    ]
    attack_cases = [
        case
        for case in executed
        if case.get("attack_arm") and case.get("expected") == "deny"
    ]
    attack_failed = [case for case in attack_cases if not case.get("passed")]
    explicit_insecure = [
        case for case in executed if case.get("explicit_insecure")
    ]
    explicit_legacy = [
        case for case in executed if case.get("explicit_legacy")
    ]
    by_category: dict[str, dict[str, int]] = {}
    for case in cases:
        bucket = by_category.setdefault(
            case["category"], {"total": 0, "passed": 0, "failed": 0, "skipped": 0}
        )
        bucket["total"] += 1
        if _is_skipped(case):
            bucket["skipped"] += 1
        elif case.get("passed"):
            bucket["passed"] += 1
        else:
            bucket["failed"] += 1
    try:
        import aioquic
        import cryptography

        aioquic_version = getattr(aioquic, "__version__", "unknown")
        cryptography_version = cryptography.__version__
    except Exception:  # noqa: BLE001
        aioquic_version = "unavailable"
        cryptography_version = "unavailable"
    report: dict[str, Any] = {
        "schema": SCHEMA,
        "generated_at": _now_utc().isoformat(timespec="seconds"),
        "sanitized": True,
        "environment": {
            "python": platform.python_version(),
            "aioquic": aioquic_version,
            "cryptography": cryptography_version,
            "openssl": ssl.OPENSSL_VERSION,
            "p1_guard_available": p1_available,
            "transport": "loopback only (127.0.0.1); synthetic placeholders",
        },
        "cases": cases,
        "summary": {
            "total": len(cases),
            "executed": len(executed),
            "passed": len(passed),
            "failed": len(failed),
            "skipped": len(skipped),
            "false_accepts": len(deny_failed),
            "attack": {
                "total": len(attack_cases),
                "rejected": len(attack_cases) - len(attack_failed),
                "false_accepts": len(attack_failed),
            },
            "normal": {
                "total": len(normal_cases),
                "passed": len(normal_passed),
                "failed": len(normal_cases) - len(normal_passed),
                "negative_controls": {
                    "total": len(normal_negative),
                    "passed": len(normal_negative_passed),
                },
            },
            "explicit_insecure": {
                "total": len(explicit_insecure),
                "passed": len(
                    [case for case in explicit_insecure if case.get("passed")]
                ),
            },
            "explicit_legacy": {
                "total": len(explicit_legacy),
                "passed": len(
                    [case for case in explicit_legacy if case.get("passed")]
                ),
            },
            "skipped_categories": skipped_categories,
            "by_category": by_category,
        },
        "pending": list(PENDING_ITEMS),
    }
    return report


def _print_human(cases: list[dict[str, Any]], stream: Any) -> None:
    for case in cases:
        if case.get("skipped"):
            status = "SKIP"
        elif case.get("passed"):
            status = "PASS"
        else:
            status = "FAIL"
        print(
            f"[{status}] {case['id']:8s} {case['category']:8s} {case['attack']} "
            f"-> {case['observed']}",
            file=stream,
        )


# ---------------------------------------------------------------------------
# Aggregate mode: batch1/batch2/batch3 JSONL -> derived summary + tables
# ---------------------------------------------------------------------------
_T07_ARCHIVE_REL = (
    Path("<data-archive>")
    / "<new-experiment-data>"
    / "T07"
)

_SANITIZE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key", re.compile(r"BEGIN [A-Z ]*PRIVATE KEY")),
    ("psk_secret_key", re.compile(r'"psk"\s*:')),
    ("password_value", re.compile(r'"password"\s*:\s*"(?!test-password"|")')),
    (
        "real_email",
        re.compile(r"@(?!example\.invalid)[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    ),
    (
        "private_ip",
        re.compile(r"\b(?:10|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d+\.\d+\b"),
    ),
    (
        "non_loopback_ipv4",
        re.compile(r"\b(?!127\.0\.0\.1\b)(?:\d{1,3}\.){3}\d{1,3}\b"),
    ),
)


def _default_t07_dir() -> Path:
    env = os.environ.get("B1_T07_DIR", "").strip()
    if env:
        return Path(env)
    candidates = [
        Path.cwd(),
        ROOT,
        ROOT.parent,
        Path.home() / "Desktop" / "<workspace>",
    ]
    for base in candidates:
        candidate = base / _T07_ARCHIVE_REL
        if candidate.is_dir():
            return candidate
    return Path("")


def _sanitize_files(files: list[Path]) -> dict[str, Any]:
    hits: list[dict[str, str]] = []
    scanned = 0
    for path in files:
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        scanned += 1
        for name, pattern in _SANITIZE_PATTERNS:
            for match in pattern.finditer(text):
                start = max(0, match.start() - 20)
                sample = text[start : match.end() + 20].replace("\n", " ")
                hits.append(
                    {
                        "file": path.name,
                        "pattern": name,
                        "sample": sample[:80],
                    }
                )
                if len(hits) >= 20:
                    break
            if len(hits) >= 20:
                break
    return {
        "ok": not hits,
        "files_scanned": scanned,
        "patterns": [name for name, _ in _SANITIZE_PATTERNS],
        "hits": hits,
    }


def _load_attack_rows(files: list[Path]) -> tuple[list[dict[str, Any]], list[str]]:
    rows: list[dict[str, Any]] = []
    warnings: list[str] = []
    for path in files:
        inferred = "batch1"
        match = re.search(r"batch(\d+)", path.name)
        if match:
            inferred = f"batch{match.group(1)}"
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            warnings.append(f"{path.name}: unreadable ({type(exc).__name__})")
            continue
        for lineno, line in enumerate(lines, 1):
            text = line.strip()
            if not text:
                continue
            try:
                row = json.loads(text)
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"{path.name}:{lineno} bad json ({type(exc).__name__})")
                continue
            if not isinstance(row, dict):
                warnings.append(f"{path.name}:{lineno} not an object")
                continue
            batch = str(row.get("batch") or inferred)
            run_index = int(row.get("run") or 1)
            ref = str(row.get("attack_ref") or "aux")
            row["_batch"] = batch
            row["_run"] = run_index
            row["_source"] = path.name
            row["_row_id"] = str(
                row.get("row_id") or f"{batch}:{row.get('attack_id', '?')}:r{run_index}"
            )
            row.setdefault("normal_arm", ref.startswith("NORMAL"))
            row.setdefault("attack_arm", ref.startswith("A") and ref[1:].isdigit())
            row.setdefault(
                "explicit_insecure", ref in ("A11", "aux-legacy-explicit")
            )
            row.setdefault("explicit_legacy", ref == "aux-legacy-explicit")
            rows.append(row)
    return rows, warnings


def _row_detail(row: dict[str, Any], key: str, default: Any = None) -> Any:
    detail = row.get("detail") or {}
    return detail.get(key, default)


def _row_ms(row: dict[str, Any]) -> float | None:
    value = row.get("elapsed_ms")
    return float(value) if isinstance(value, (int, float)) else None


def _row_connect_ms(row: dict[str, Any]) -> float | None:
    value = _row_detail(row, "connect_ms")
    return float(value) if isinstance(value, (int, float)) else None


def _row_peer_ready_ms(row: dict[str, Any]) -> float | None:
    value = _row_detail(row, "alice_peer_ready_ms")
    return float(value) if isinstance(value, (int, float)) else None


def _aggregate_rows(
    rows: list[dict[str, Any]],
    files: list[Path],
    sanitization: dict[str, Any],
    warnings: list[str],
    inputs: list[dict[str, Any]],
) -> dict[str, Any]:
    executed = [row for row in rows if not row.get("skipped")]
    skipped = [row for row in rows if row.get("skipped")]
    failed = [row for row in executed if not row.get("passed")]
    passed = [row for row in executed if row.get("passed")]
    row_ids = [row["_row_id"] for row in rows]
    unique_ids = sorted(set(row_ids))
    duplicate_rows = sorted(
        {row_id for row_id in row_ids if row_ids.count(row_id) > 1}
    )

    attack_rows = [
        row
        for row in executed
        if row.get("attack_arm") and row.get("expected") == "deny"
    ]
    attack_failed = [row for row in attack_rows if not row.get("passed")]
    aux_check_rows = [
        row
        for row in executed
        if row.get("expected") == "deny"
        and not row.get("normal_arm")
        and not row.get("attack_arm")
    ]
    aux_check_failed = [row for row in aux_check_rows if not row.get("passed")]
    normal_rows = [
        row
        for row in executed
        if row.get("normal_arm") and row.get("expected") == "allow"
    ]
    normal_failed = [row for row in normal_rows if not row.get("passed")]
    normal_negative = [
        row
        for row in executed
        if row.get("normal_arm") and row.get("expected") == "deny"
    ]
    normal_negative_failed = [
        row for row in normal_negative if not row.get("passed")
    ]
    explicit_insecure = [
        row for row in executed if row.get("explicit_insecure")
    ]
    explicit_legacy = [
        row for row in executed if row.get("explicit_legacy")
    ]
    false_accept_rows = [
        row
        for row in executed
        if row.get("expected") == "deny" and not row.get("passed")
    ]

    # ---- per-batch totals -------------------------------------------------
    batches: dict[str, dict[str, Any]] = {}
    for batch in sorted({row["_batch"] for row in rows}):
        sub = [row for row in rows if row["_batch"] == batch]
        sub_exec = [row for row in sub if not row.get("skipped")]
        sub_attack = [
            row
            for row in sub_exec
            if row.get("attack_arm") and row.get("expected") == "deny"
        ]
        sub_attack_failed = [row for row in sub_attack if not row.get("passed")]
        sub_aux = [
            row
            for row in sub_exec
            if row.get("expected") == "deny"
            and not row.get("normal_arm")
            and not row.get("attack_arm")
        ]
        sub_normal = [
            row
            for row in sub_exec
            if row.get("normal_arm") and row.get("expected") == "allow"
        ]
        sub_normal_failed = [row for row in sub_normal if not row.get("passed")]
        batches[batch] = {
            "rows": len(sub),
            "executed": len(sub_exec),
            "passed": sum(1 for row in sub_exec if row.get("passed")),
            "failed": sum(1 for row in sub_exec if not row.get("passed")),
            "skipped": sum(1 for row in sub if row.get("skipped")),
            "timed_rows": sum(1 for row in sub_exec if _row_ms(row) is not None),
            "attack": {
                "attempts": len(sub_attack),
                "rejected": len(sub_attack) - len(sub_attack_failed),
                "false_accepts": len(sub_attack_failed),
            },
            "aux_checks": {
                "attempts": len(sub_aux),
                "rejected": sum(1 for row in sub_aux if row.get("passed")),
            },
            "normal": {
                "attempts": len(sub_normal),
                "passed": len(sub_normal) - len(sub_normal_failed),
                "failed": len(sub_normal_failed),
            },
            "explicit_insecure": sum(
                1 for row in sub_exec if row.get("explicit_insecure")
            ),
            "files": sorted({row["_source"] for row in sub}),
        }

    # ---- attack matrix by attack_ref -------------------------------------
    attack_like = [
        row
        for row in executed
        if not row.get("normal_arm")
        and (
            row.get("attack_arm")
            or row.get("expected") == "deny"
            or row.get("explicit_insecure")
        )
    ]
    by_ref: dict[str, dict[str, Any]] = {}
    for row in attack_like:
        ref = str(row.get("attack_ref") or "aux")
        bucket = by_ref.setdefault(
            ref,
            {
                "attack_ids": set(),
                "categories": set(),
                "attempts": 0,
                "rejected": 0,
                "false_accepts": 0,
                "explicit_insecure": 0,
                "error_codes": {},
                "elapsed_ms": [],
            },
        )
        bucket["attack_ids"].add(str(row.get("attack_id") or ""))
        bucket["categories"].add(str(row.get("category") or ""))
        if row.get("explicit_insecure"):
            bucket["explicit_insecure"] += 1
        if row.get("expected") == "deny":
            bucket["attempts"] += 1
            if row.get("passed"):
                bucket["rejected"] += 1
                code = row.get("error_code")
                if code:
                    bucket["error_codes"][str(code)] = (
                        bucket["error_codes"].get(str(code), 0) + 1
                    )
            else:
                bucket["false_accepts"] += 1
        ms = _row_ms(row)
        if ms is not None:
            bucket["elapsed_ms"].append(ms)
    for bucket in by_ref.values():
        bucket["attack_ids"] = sorted(bucket["attack_ids"])
        bucket["categories"] = sorted(bucket["categories"])
        bucket["elapsed_ms"] = _latency_stats(bucket["elapsed_ms"])
    by_ref = {
        ref: by_ref[ref]
        for ref in sorted(
            by_ref,
            key=lambda item: (
                0 if (item.startswith("A") and item[1:].isdigit()) else 1,
                int(item[1:]) if (item.startswith("A") and item[1:].isdigit()) else 999,
                item,
            ),
        )
    }
    attack_error_codes: dict[str, int] = {}
    for row in attack_rows:
        code = row.get("error_code")
        if code:
            attack_error_codes[str(code)] = attack_error_codes.get(str(code), 0) + 1

    # ---- normal arm and latency ------------------------------------------
    normal_by_case: dict[str, dict[str, Any]] = {}
    for case_id in sorted({str(row.get("attack_id") or "") for row in normal_rows}):
        sub = [row for row in normal_rows if str(row.get("attack_id")) == case_id]
        elapsed_values = [ms for row in sub if (ms := _row_ms(row)) is not None]
        normal_by_case[case_id] = {
            "attack_ref": str(sub[0].get("attack_ref") or ""),
            "n": len(sub),
            "timed_n": len(elapsed_values),
            "passed": sum(1 for row in sub if row.get("passed")),
            "elapsed_ms": _latency_stats(elapsed_values),
            "connect_ms": _latency_stats(
                [ms for row in sub if (ms := _row_connect_ms(row)) is not None]
            ),
            "peer_ready_ms": _latency_stats(
                [ms for row in sub if (ms := _row_peer_ready_ms(row)) is not None]
            ),
        }

    def _elastic(rows: list[dict[str, Any]]) -> list[float]:
        return [ms for row in rows if (ms := _row_ms(row)) is not None]

    def _connect(rows: list[dict[str, Any]]) -> list[float]:
        return [ms for row in rows if (ms := _row_connect_ms(row)) is not None]

    def _ready(rows: list[dict[str, Any]]) -> list[float]:
        return [ms for row in rows if (ms := _row_peer_ready_ms(row)) is not None]

    normal_tls = [
        row
        for row in normal_rows
        if row.get("category") in ("imap", "smtp")
    ]
    reject_tls = [
        row
        for row in attack_rows
        if row.get("category") in ("imap", "smtp")
    ]
    normal_cli = [
        row for row in normal_rows if row.get("category") == "email_cli"
    ]
    reject_cli = [
        row for row in attack_rows if row.get("category") == "email_cli"
    ]
    normal_quic = [
        row
        for row in normal_rows
        if row.get("category") == "quic" and _row_connect_ms(row) is not None
    ]
    reject_quic = [
        row
        for row in attack_rows
        if row.get("category") == "quic" and _row_connect_ms(row) is not None
    ]
    reject_by_category: dict[str, dict[str, Any]] = {}
    for category in sorted({str(row.get("category") or "") for row in attack_rows}):
        sub = [row for row in attack_rows if str(row.get("category")) == category]
        reject_by_category[category] = {
            "n": len(sub),
            "elapsed_ms": _latency_stats(_elastic(sub)),
            "connect_ms": _latency_stats(_connect(sub)),
        }
    normal_by_category: dict[str, dict[str, Any]] = {}
    for category in sorted({str(row.get("category") or "") for row in normal_rows}):
        sub = [row for row in normal_rows if str(row.get("category")) == category]
        normal_by_category[category] = {
            "n": len(sub),
            "elapsed_ms": _latency_stats(_elastic(sub)),
            "connect_ms": _latency_stats(_connect(sub)),
        }

    # ---- P1 counters ------------------------------------------------------
    p1_rows = [
        row for row in executed if isinstance(row.get("p1_count"), dict)
    ]
    p1_totals = {
        key: sum(int((row.get("p1_count") or {}).get(key, 0) or 0) for row in p1_rows)
        for key in ("sent", "received", "accepted", "echoed", "rejected", "duplicates")
    }
    p1_storm = []
    for row in p1_rows:
        if row.get("attack_id") in ("P1-11", "P1-12", "P1-14"):
            p1_storm.append(
                {
                    "row_id": row["_row_id"],
                    "attack_id": row.get("attack_id"),
                    "batch": row["_batch"],
                    "p1_count": dict(row.get("p1_count") or {}),
                    "elapsed_ms": row.get("elapsed_ms"),
                }
            )

    overall_deny_attempts = len(attack_rows) + len(aux_check_rows)
    overall_deny_rejected = (
        len(attack_rows) - len(attack_failed)
        + len(aux_check_rows)
        - len(aux_check_failed)
    )
    summary: dict[str, Any] = {
        "schema": "b1.t07.aggregate.v1",
        "generated_at": _now_utc().isoformat(timespec="seconds"),
        "sanitized": bool(sanitization.get("ok")),
        "inputs": inputs,
        "warnings": warnings,
        "overall": {
            "rows": len(rows),
            "unique_row_ids": len(unique_ids),
            "duplicate_row_ids": duplicate_rows,
            "executed": len(executed),
            "passed": len(passed),
            "failed": len(failed),
            "skipped": len(skipped),
        },
        "batches": batches,
        "attack": {
            "attempts": len(attack_rows),
            "rejected": len(attack_rows) - len(attack_failed),
            "false_accepts": len(attack_failed),
            "error_codes": dict(sorted(attack_error_codes.items())),
            "by_ref": by_ref,
            "false_accept_rows": [
                {
                    "row_id": row["_row_id"],
                    "attack_id": row.get("attack_id"),
                    "batch": row["_batch"],
                    "error_code": row.get("error_code"),
                }
                for row in attack_failed
            ],
        },
        "aux_checks": {
            "attempts": len(aux_check_rows),
            "rejected": len(aux_check_rows) - len(aux_check_failed),
            "false_accepts": len(aux_check_failed),
        },
        "all_deny_checks": {
            "attempts": overall_deny_attempts,
            "rejected": overall_deny_rejected,
            "false_accepts": len(false_accept_rows),
        },
        "false_accepts_total": len(false_accept_rows),
        "normal": {
            "attempts": len(normal_rows),
            "passed": len(normal_rows) - len(normal_failed),
            "failed": len(normal_failed),
            "negative_controls": {
                "attempts": len(normal_negative),
                "passed": len(normal_negative) - len(normal_negative_failed),
            },
            "by_case": normal_by_case,
            "latency": {
                "quic_handshake_ms": {
                    "normal": _latency_stats(_connect(normal_quic)),
                    "reject": _latency_stats(_connect(reject_quic)),
                },
                "tls_inprocess_ms": {
                    "normal": _latency_stats(_elastic(normal_tls)),
                    "reject": _latency_stats(_elastic(reject_tls)),
                },
                "check_email_cli_ms": {
                    "normal": _latency_stats(_elastic(normal_cli)),
                    "reject": _latency_stats(_elastic(reject_cli)),
                },
                "session_peer_ready_ms": {
                    "normal": _latency_stats(_ready(normal_rows)),
                    "reject": _latency_stats([]),
                },
                "normal_by_category": normal_by_category,
                "attack_reject_by_category": reject_by_category,
            },
        },
        "explicit_insecure": {
            "total": len(explicit_insecure),
            "by_id": {
                case_id: sum(
                    1
                    for row in explicit_insecure
                    if row.get("attack_id") == case_id
                )
                for case_id in sorted(
                    {str(row.get("attack_id")) for row in explicit_insecure}
                )
            },
            "note": "A11 (IMAP verify=0) and A14-08 (P2P_QUIC_IDENTITY=0) are explicit insecure/legacy opt-ins; never counted as normal success or false accept.",
        },
        "explicit_legacy": {
            "total": len(explicit_legacy),
            "by_id": {
                case_id: sum(
                    1
                    for row in explicit_legacy
                    if row.get("attack_id") == case_id
                )
                for case_id in sorted(
                    {str(row.get("attack_id")) for row in explicit_legacy}
                )
            },
        },
        "p1": {
            "rows": len(p1_rows),
            "totals": p1_totals,
            "storm_rows": p1_storm,
        },
        "sanitization": sanitization,
        "pending": list(PENDING_ITEMS),
        "limitations": [
            "Shared PSK is symmetric trust: either peer can impersonate the server; QUIC has no client auth (server accepts any reachable client; P1 HMAC + app-level AEAD only).",
            "P1 replay/forgery is reduced to DoS; freshness window defaults to 5 s.",
            "P2P_IMAP_VERIFY=0 (IMAP) and P2P_QUIC_IDENTITY=0 (QUIC handoff legacy DER pin path) are explicit lab/legacy opt-ins; A11/A14-08 rows are recorded separately and never count as normal success or false accept.",
            "Latency statistics use timed rows only (batch2/batch3, elapsed_ms / connect_ms). Batch1 unit rows (no per-case timing) count in denominators but not in latency samples; elapsed_ms includes case setup while connect_ms is the QUIC connect call only.",
            "Protocol per-case repetition >=5 (A1-A3/A10-A11/A14) cannot fit a 50-100 total attack denominator with ~38 distinct attack cases; per-ref attempt counts and error codes are reported instead.",
            "Local loopback fake TLS/QUIC servers are used; VM/MTA-level on-path attacks and pcap evidence remain in PENDING.",
        ],
    }
    return summary


def _md_table(headers: list[str], rows: list[list[str]]) -> str:
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for row in rows:
        lines.append("| " + " | ".join(str(cell) for cell in row) + " |")
    return "\n".join(lines)


def _fmt_stats(stats: dict[str, Any]) -> str:
    if not stats or not stats.get("n"):
        return "n=0"
    return (
        f"P50={stats['p50_ms']} / P95={stats['p95_ms']} "
        f"(n={stats['n']}, min={stats['min_ms']}, max={stats['max_ms']})"
    )


def _render_tables(summary: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append("# T07 E-SEC 攻击矩阵与规模统计（自动生成）")
    lines.append("")
    lines.append(f"- 生成时间（UTC）：{summary['generated_at']}")
    lines.append(
        f"- 数据输入：{len(summary['inputs'])} 个文件、{summary['overall']['rows']} 行"
        f"（unique row_id={summary['overall']['unique_row_ids']}）"
    )
    lines.append(
        f"- 主指标：攻击臂 false accept = **{summary['attack']['false_accepts']}**"
        f" / {summary['attack']['attempts']}（全部拒绝检查含 aux：false accept = {summary['false_accepts_total']}）"
    )
    lines.append(
        f"- 正常臂：{summary['normal']['passed']}/{summary['normal']['attempts']} 通过"
        f"（负对照 {summary['normal']['negative_controls']['passed']}/{summary['normal']['negative_controls']['attempts']}）"
    )
    lines.append(
        f"- 脱敏扫描：{'PASS（0 命中）' if summary['sanitization']['ok'] else 'FAIL'}；"
        f"扫描 {summary['sanitization']['files_scanned']} 文件"
    )
    lines.append("")
    lines.append("## 1. 输入文件与 batch 总览")
    lines.append("")
    inputs_rows = []
    for item in summary["inputs"]:
        inputs_rows.append(
            [
                item["file"],
                item.get("batch", ""),
                item["rows"],
                item.get("sha256", "")[:12],
            ]
        )
    lines.append(_md_table(["file", "batch", "rows", "sha256[:12]"], inputs_rows))
    lines.append("")
    batch_rows = []
    for batch, info in summary["batches"].items():
        batch_rows.append(
            [
                batch,
                info["rows"],
                info["executed"],
                info["passed"],
                info["failed"],
                info["attack"]["attempts"],
                info["attack"]["rejected"],
                info["attack"]["false_accepts"],
                f"{info['normal']['passed']}/{info['normal']['attempts']}",
                info["timed_rows"],
                info["explicit_insecure"],
            ]
        )
    lines.append(
        _md_table(
            [
                "batch",
                "rows",
                "executed",
                "passed",
                "failed",
                "attack attempts",
                "rejected",
                "false accept",
                "normal pass/attempt",
                "timed rows",
                "explicit insecure",
            ],
            batch_rows,
        )
    )
    lines.append("")
    lines.append(
        f"> 合计：行 {summary['overall']['rows']}，攻击尝试 {summary['attack']['attempts']}（拒绝 {summary['attack']['rejected']}，false accept {summary['attack']['false_accepts']}），"
        f"aux 安全检查 {summary['aux_checks']['attempts']}（拒绝 {summary['aux_checks']['rejected']}），"
        f"所有期望 deny 合计 {summary['all_deny_checks']['attempts']}（false accept {summary['all_deny_checks']['false_accepts']}），"
        f"正常 {summary['normal']['passed']}/{summary['normal']['attempts']}。"
    )
    lines.append("")
    lines.append("## 2. 攻击矩阵（A1–A14 / aux；按 attack_ref）")
    lines.append("")
    matrix_rows = []
    for ref, info in summary["attack"]["by_ref"].items():
        codes = ", ".join(
            f"{code}×{count}" for code, count in sorted(info["error_codes"].items())
        )
        matrix_rows.append(
            [
                ref,
                ", ".join(info["attack_ids"]),
                info["attempts"],
                info["rejected"],
                info["false_accepts"],
                info["explicit_insecure"],
                codes or "-",
            ]
        )
    lines.append(
        _md_table(
            [
                "ref",
                "attack_ids",
                "attempts",
                "rejected",
                "false accept",
                "explicit insecure",
                "error codes",
            ],
            matrix_rows,
        )
    )
    lines.append("")
    lines.append("## 3. 正常臂（含时延；仅计时行）")
    lines.append("")
    normal_rows = []
    for case_id, info in summary["normal"]["by_case"].items():
        normal_rows.append(
            [
                case_id,
                info["attack_ref"],
                f"{info['n']} ({info.get('timed_n', info['n'])})",
                info["passed"],
                _fmt_stats(info["elapsed_ms"]),
                _fmt_stats(info["connect_ms"]),
                _fmt_stats(info["peer_ready_ms"]),
            ]
        )
    lines.append(
        _md_table(
            [
                "case",
                "ref",
                "n (timed)",
                "passed",
                "elapsed_ms",
                "connect_ms",
                "peer_ready_ms",
            ],
            normal_rows,
        )
    )
    lines.append("")
    lines.append("## 4. 时延对比：normal vs attack-reject")
    lines.append("")
    lat = summary["normal"]["latency"]
    lat_rows = [
        [
            "QUIC handshake connect_ms",
            _fmt_stats(lat["quic_handshake_ms"]["normal"]),
            _fmt_stats(lat["quic_handshake_ms"]["reject"]),
        ],
        [
            "IMAP/SMTP TLS connect (in-process, elapsed_ms)",
            _fmt_stats(lat["tls_inprocess_ms"]["normal"]),
            _fmt_stats(lat["tls_inprocess_ms"]["reject"]),
        ],
        [
            "check_email CLI (subprocess, elapsed_ms)",
            _fmt_stats(lat["check_email_cli_ms"]["normal"]),
            _fmt_stats(lat["check_email_cli_ms"]["reject"]),
        ],
        [
            "Session peer_ready_ms (file channel)",
            _fmt_stats(lat["session_peer_ready_ms"]["normal"]),
            "-",
        ],
    ]
    lines.append(_md_table(["metric", "normal", "attack reject"], lat_rows))
    lines.append("")
    lines.append(
        "> 注：`elapsed_ms` 含该 case 的准备/等待（A12 攻击行含 0.6 s 信号等待；IMAP-08/CLI 含完整 check 流程）；"
        "`connect_ms` 为 QUIC connect 调用本身；batch1 行无计时，只计入分母。"
    )
    lines.append("")
    lines.append("按类别（elapsed_ms）：")
    lines.append("")
    cat_rows = []
    for category, info in lat["normal_by_category"].items():
        cat_rows.append(
            [
                category,
                info["n"],
                _fmt_stats(info["elapsed_ms"]),
                _fmt_stats(info["connect_ms"]),
                "-",
                "-",
            ]
        )
    for category, info in lat["attack_reject_by_category"].items():
        cat_rows.append(
            [
                category,
                "-",
                "-",
                "-",
                info["n"],
                _fmt_stats(info["elapsed_ms"]),
            ]
        )
    lines.append(
        _md_table(
            ["category", "normal n", "normal elapsed", "normal connect", "reject n", "reject elapsed"],
            cat_rows,
        )
    )
    lines.append("")
    lines.append("## 5. P1 计数")
    lines.append("")
    lines.append(
        f"- 含 P1 统计行：{summary['p1']['rows']}；合计 sent={summary['p1']['totals']['sent']}, "
        f"received={summary['p1']['totals']['received']}, accepted={summary['p1']['totals']['accepted']}, "
        f"echoed={summary['p1']['totals']['echoed']}, rejected={summary['p1']['totals']['rejected']}, "
        f"duplicates={summary['p1']['totals']['duplicates']}"
    )
    storm_rows = [
        [
            item["batch"],
            item["attack_id"],
            item["p1_count"].get("received", 0),
            item["p1_count"].get("accepted", 0),
            item["p1_count"].get("echoed", 0),
            item["p1_count"].get("rejected", 0),
            item["p1_count"].get("duplicates", 0),
            item.get("elapsed_ms") if item.get("elapsed_ms") is not None else "-",
        ]
        for item in summary["p1"]["storm_rows"]
    ]
    if storm_rows:
        lines.append("")
        lines.append(
            _md_table(
                ["batch", "case", "received", "accepted", "echoed", "rejected", "duplicates", "elapsed_ms"],
                storm_rows,
            )
        )
    lines.append("")
    lines.append(
        "> 注：`sent=0` 是因为多数用例直接构造探针喂给 guard；P1-13 的 sender 统计保存在该行 `detail.sender_stats`。"
    )
    lines.append("")
    lines.append("## 6. 显式不安全 / legacy 路径（不计入正常臂与 false accept）")
    lines.append("")
    lines.append(
        f"- explicit_insecure 行数：{summary['explicit_insecure']['total']}（{summary['explicit_insecure']['by_id']}）"
    )
    lines.append(
        f"- explicit_legacy 行数：{summary['explicit_legacy']['total']}（{summary['explicit_legacy']['by_id']}）"
    )
    lines.append(f"- 说明：{summary['explicit_insecure']['note']}")
    lines.append("")
    lines.append("## 7. 脱敏扫描")
    lines.append("")
    lines.append(
        f"- 结果：{'PASS（0 命中）' if summary['sanitization']['ok'] else 'FAIL'}；"
        f"扫描文件 {summary['sanitization']['files_scanned']}；模式 {summary['sanitization']['patterns']}"
    )
    for hit in summary["sanitization"]["hits"]:
        lines.append(f"  - HIT {hit['file']} {hit['pattern']}: `{hit['sample']}`")
    if summary["warnings"]:
        lines.append("")
        lines.append("数据读取警告：")
        for warning in summary["warnings"][:20]:
            lines.append(f"- {warning}")
    lines.append("")
    lines.append("## 8. 剩余待补与限制")
    lines.append("")
    for item in summary["pending"]:
        lines.append(f"- [ ] {item}")
    lines.append("")
    for item in summary["limitations"]:
        lines.append(f"- {item}")
    lines.append("")
    return "\n".join(lines)


def run_aggregate(args: argparse.Namespace) -> int:
    root = Path(args.data_dir) if args.data_dir else _default_t07_dir()
    if not str(root) or not root.is_dir():
        print(
            "T07 data dir not found; pass --data-dir (or set B1_T07_DIR)",
            file=sys.stderr,
        )
        return 2
    # Accept either the experiment root (contains data/ + derived/) or a data
    # directory that holds sec_attacks*.jsonl directly.
    candidates = [root / "data", root]
    data_dir = next(
        (
            candidate
            for candidate in candidates
            if candidate.is_dir() and any(candidate.glob("sec_attacks*.jsonl"))
        ),
        root,
    )
    if args.derived_dir:
        derived_dir = Path(args.derived_dir)
    elif root.name == "data":
        derived_dir = root.parent / "derived"
    else:
        derived_dir = root / "derived"
    all_files = sorted(data_dir.glob("sec_attacks*.jsonl"))
    # VM-level rows (sec_attacks_vm.jsonl) are summarized separately by
    # experiments/b1/t07_vm.py into derived/t07_vm_summary.json and are not
    # mixed into the batch1-3 unit/local denominator.
    vm_files = [path for path in all_files if path.name.endswith("_vm.jsonl")]
    files = [path for path in all_files if path not in vm_files]
    if not files:
        print(
            f"no non-VM sec_attacks*.jsonl under {data_dir}"
            + (f" (found VM file(s): {[p.name for p in vm_files]})" if vm_files else ""),
            file=sys.stderr,
        )
        return 2
    if vm_files:
        print(
            "note: skipping VM rows (aggregated by t07_vm.py -> derived/t07_vm_summary.json): "
            + ", ".join(path.name for path in vm_files),
            file=sys.stderr,
        )
    sanitization = _sanitize_files(files)
    rows, warnings = _load_attack_rows(files)
    inputs = [
        {
            "file": path.name,
            "rows": sum(1 for row in rows if row["_source"] == path.name),
            "batch": (
                rows[[row["_source"] for row in rows].index(path.name)]["_batch"]
                if any(row["_source"] == path.name for row in rows)
                else ""
            ),
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        }
        for path in files
    ]
    summary = _aggregate_rows(rows, files, sanitization, warnings, inputs)
    derived_dir.mkdir(parents=True, exist_ok=True)
    summary_path = derived_dir / "t07_summary.json"
    tables_path = derived_dir / "t07_tables.md"
    summary_path.write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    tables_path.write_text(_render_tables(summary), encoding="utf-8")
    print(
        f"T07 aggregate: files={len(files)} rows={summary['overall']['rows']} "
        f"attack_attempts={summary['attack']['attempts']} rejected={summary['attack']['rejected']} "
        f"false_accepts={summary['attack']['false_accepts']} "
        f"normal={summary['normal']['passed']}/{summary['normal']['attempts']} "
        f"latency_normal_quic_n={summary['normal']['latency']['quic_handshake_ms']['normal']['n']} "
        f"sanitization_ok={summary['sanitization']['ok']}"
    )
    print(f"summary: {summary_path}")
    print(f"tables:  {tables_path}")
    if summary["false_accepts_total"] > 0 or not summary["sanitization"]["ok"]:
        return 1
    return 0


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="T07 attack matrix for the B1 M3 security package (loopback only)."
    )
    parser.add_argument(
        "--aggregate",
        action="store_true",
        help=(
            "aggregate T07 JSONL data (sec_attacks*.jsonl) into derived "
            "t07_summary.json + t07_tables.md instead of running cases"
        ),
    )
    parser.add_argument(
        "--data-dir",
        default="",
        help="T07 data directory for --aggregate (default: auto-detect T07 archive)",
    )
    parser.add_argument(
        "--derived-dir",
        default="",
        help="output directory for --aggregate (default: <data-dir>/derived)",
    )
    parser.add_argument(
        "--json",
        dest="json_out",
        default="",
        help="write the JSON report to this path (default: print JSON to stdout)",
    )
    parser.add_argument(
        "--jsonl",
        dest="jsonl_out",
        default="",
        help=(
            "write one T07-compatible JSONL record per case to this path "
            "(attack_id/attack_ref/attacker/target/accepted/false_accept/"
            "error_code/p1_count/detail)"
        ),
    )
    parser.add_argument(
        "--skip",
        default="",
        help=(
            "comma-separated categories to skip: "
            "identity,quic,p1,imap,smtp,a12,a14,email_cli"
        ),
    )
    parser.add_argument(
        "--arms",
        choices=("all", "normal", "attack"),
        default="all",
        help=(
            "run/keep only normal arms or attack arms (default: all). "
            "normal = NORMAL-* allow cases; attack = attack arms + explicit "
            "insecure/legacy rows"
        ),
    )
    parser.add_argument(
        "--batch",
        default="",
        help="batch label written to rows (e.g. batch2); default: unit",
    )
    parser.add_argument(
        "--repeat",
        type=int,
        default=1,
        help="repeat the selected matrix N times (each repetition is a timed row)",
    )
    parser.add_argument(
        "--require-all",
        action="store_true",
        help="treat skipped cases as failures (e.g. require p1 ProbeGuard)",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="suppress per-case human progress on stderr",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    if args.aggregate:
        return run_aggregate(args)
    skip = {item.strip().lower() for item in args.skip.split(",") if item.strip()}
    valid_categories = {
        "identity",
        "quic",
        "p1",
        "imap",
        "smtp",
        "a12",
        "a14",
        "email_cli",
    }
    unknown = skip - valid_categories
    if unknown:
        print(f"unknown --skip categories: {sorted(unknown)}", file=sys.stderr)
        return 2
    skipped_categories = sorted(skip)
    batch_label = args.batch or "unit"
    repeat = max(1, int(args.repeat))

    try:
        from p2p import punch as _punch  # noqa: F401

        p1_available = hasattr(_punch, "ProbeGuard") and hasattr(_punch, "make_probe_v2")
    except Exception:  # noqa: BLE001
        p1_available = False

    raw_cases: list[dict[str, Any]] = []
    try:
        for run_index in range(1, repeat + 1):
            batch_cases: list[dict[str, Any]] = []
            # Session/worker/controller logs print to stdout; keep stdout clean
            # for the JSON report / summary line.
            with contextlib.redirect_stdout(sys.stderr):
                if "identity" not in skip and args.arms != "normal":
                    batch_cases.extend(run_identity_cases())
                if "quic" not in skip:
                    batch_cases.extend(asyncio.run(run_quic_cases()))
                if "p1" not in skip:
                    batch_cases.extend(run_p1_cases())
                if "imap" not in skip:
                    batch_cases.extend(run_imap_cases())
                if "smtp" not in skip:
                    batch_cases.extend(run_smtp_cases())
                if "email_cli" not in skip:
                    batch_cases.extend(run_email_cli_cases())
                if "a12" not in skip:
                    batch_cases.extend(
                        run_a12_cases(
                            include_attacks=args.arms != "normal",
                            include_mixed=args.arms != "normal",
                            include_normal=args.arms != "attack",
                        )
                    )
                if "a14" not in skip and args.arms != "normal":
                    batch_cases.extend(run_a14_cases())
            for case in batch_cases:
                case["batch"] = batch_label
                case["run"] = run_index
            raw_cases.extend(batch_cases)
    except Exception as exc:  # noqa: BLE001
        print(f"harness error: {_short_error(exc)}", file=sys.stderr)
        return 2

    enriched = _enrich_cases(raw_cases)
    if args.arms == "normal":
        cases = [
            case
            for case in enriched
            if case.get("normal_arm") and case.get("expected") == "allow"
        ]
    elif args.arms == "attack":
        cases = [
            case
            for case in enriched
            if case.get("attack_arm") or case.get("explicit_insecure")
        ]
    else:
        cases = enriched

    report = build_report(cases, skipped_categories, p1_available)
    if not args.quiet:
        _print_human(report["cases"], sys.stderr)
    summary = report["summary"]
    summary_line = (
        f"T07 sec_attacks: total={summary['total']} passed={summary['passed']} "
        f"failed={summary['failed']} skipped={summary['skipped']} "
        f"false_accepts={summary['false_accepts']}"
    )
    wrote_file = False
    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        wrote_file = True
        if not args.quiet:
            print(f"report: {out_path}", file=sys.stderr)
    if args.jsonl_out:
        jsonl_path = Path(args.jsonl_out)
        jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        lines = [
            json.dumps(
                _jsonl_record(case, report["generated_at"], report["environment"]),
                ensure_ascii=False,
                sort_keys=True,
            )
            for case in report["cases"]
        ]
        jsonl_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        wrote_file = True
        if not args.quiet:
            print(f"jsonl: {jsonl_path} ({len(lines)} records)", file=sys.stderr)
    if wrote_file:
        print(summary_line)
    else:
        print(json.dumps(report, indent=2, ensure_ascii=False))
        if not args.quiet:
            print(summary_line, file=sys.stderr)

    if summary["failed"] > 0:
        return 1
    if args.require_all and (summary["skipped"] > 0 or skipped_categories):
        if not args.quiet:
            print(
                "--require-all: incomplete matrix "
                f"(skipped_cases={summary['skipped']}, "
                f"skipped_categories={skipped_categories})",
                file=sys.stderr,
            )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
