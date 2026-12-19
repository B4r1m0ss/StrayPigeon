"""Tests for IMAP/SMTP TLS verification and IMAP baseline snapshots (M3).

Covers:
- default ssl contexts require certificate + hostname verification;
- self-signed IMAP server is rejected by default, accepted with a CA file or
  with an explicit insecure override (``verify=False`` / ``P2P_IMAP_VERIFY=0``);
- hostname mismatch is rejected even when the CA is trusted;
- all IMAP entry points pass ``ssl_context`` (and port/CA env) to
  ``IMAP4_SSL``; SMTP passes the context to ``SMTP_SSL`` / ``starttls``;
- ``ImapStoreChannel(baseline_existing=True)`` snapshots existing UIDs without
  fetching them so only new mail is fetched.
"""

from __future__ import annotations

import base64
import contextlib
import datetime
import imaplib
import ipaddress
import os
import socket
import ssl
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from p2p.mailcheck import check_imap, check_smtp
from p2p.signal.imap_store import ImapStoreChannel
from p2p.signal.mail_router import ImapMailbox
from p2p.signal.smtp_mail import SmtpMailChannel
from p2p.tls import (
    imap_ssl_context,
    resolve_imap_ca_file,
    resolve_imap_port,
    resolve_imap_verify,
    resolve_smtp_ca_file,
    smtp_ssl_context,
)


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


@contextlib.contextmanager
def _clean_env(**overrides: str):
    """Run with ambient P2P_IMAP_*/P2P_SMTP_* env removed, then apply overrides."""
    keys = [
        key
        for key in os.environ
        if key.startswith("P2P_IMAP") or key.startswith("P2P_SMTP")
    ]
    with patch.dict(os.environ, {}, clear=False):
        for key in keys:
            os.environ.pop(key, None)
        for key, value in overrides.items():
            os.environ[key] = str(value)
        yield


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
    ip_addresses: tuple[str, ...] = ("127.0.0.1",),
) -> tuple[Path, Path, x509.Certificate]:
    """Self-signed ECDSA server certificate (usable as its own trust anchor)."""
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
        .not_valid_before(_now() - datetime.timedelta(days=1))
        .not_valid_after(_now() + datetime.timedelta(days=30))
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
        .not_valid_before(_now() - datetime.timedelta(days=1))
        .not_valid_after(_now() + datetime.timedelta(days=30))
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
        .not_valid_before(_now() - datetime.timedelta(days=1))
        .not_valid_after(_now() + datetime.timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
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


class _FakeSocket:
    def settimeout(self, _timeout: float) -> None:
        pass


class _FakeImapConn:
    """Minimal imaplib-like connection for mock tests and baseline tests."""

    def __init__(self, uids: list[bytes] | None = None, *, fail_search_times: int = 0):
        self.sock = _FakeSocket()
        self.uids = list(uids or [])
        self.fail_search_times = fail_search_times
        self.search_calls: list[str] = []
        self.fetch_calls: list[str] = []
        self.commands: list[str] = []
        self._fetched = False

    def login(self, _user: str, _password: str):
        self.commands.append("login")
        return "OK", [b"logged in"]

    def create(self, _folder: str):
        self.commands.append("create")
        return "OK", [b""]

    def select(self, _folder: str):
        self.commands.append("select")
        return "OK", [b"0"]

    def append(self, *args):
        self.commands.append("append")
        return "OK", [b""]

    def close(self) -> None:
        self.commands.append("close")

    def delete(self, _folder: str):
        self.commands.append("delete")
        return "OK", [b""]

    def logout(self):
        self.commands.append("logout")
        return "BYE", [b""]

    def uid(self, command: str, *args):
        if command == "SEARCH":
            criterion = str(args[-1])
            self.search_calls.append(criterion)
            if self.fail_search_times > 0:
                self.fail_search_times -= 1
                return "NO", [b"SEARCH failed"]
            return "OK", [b" ".join(self.uids)]
        if command == "FETCH":
            uid = args[0]
            uid_text = uid.decode() if isinstance(uid, bytes) else str(uid)
            self.fetch_calls.append(uid_text)
            raw = _raw_mail("s", 1, b"body-" + uid_text.encode())
            return "OK", [(b"1 (RFC822 {n}", raw)]
        raise AssertionError(f"unexpected UID command {command}")


def _raw_mail(sid: str, seq: int, blob: bytes) -> bytes:
    body = base64.b64encode(blob).decode("ascii")
    return (
        f"Subject: p2p1/{sid}/{seq}\r\n"
        "Content-Type: text/plain; charset=us-ascii\r\n"
        "Content-Transfer-Encoding: 7bit\r\n"
        f"\r\n{body}\r\n"
    ).encode("ascii")


class _FakeImapTlsServer:
    """Tiny IMAP4rev1-over-TLS server for _connect / check_imap tests."""

    def __init__(self, certfile: Path, keyfile: Path) -> None:
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(str(certfile), str(keyfile))
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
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
                    elif command == "APPEND_DONE":
                        tls.sendall(f"{tag} OK\r\n".encode())
                    else:
                        tls.sendall(f"{tag} OK {command} completed\r\n".encode())
        except Exception as exc:  # noqa: BLE001 - client rejections are expected
            self.handshake_errors.append(type(exc).__name__)


class _FakeSmtpTlsServer:
    """Tiny ESMTP-over-TLS server for SMTP_SSL verification tests."""

    def __init__(self, certfile: Path, keyfile: Path) -> None:
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(str(certfile), str(keyfile))
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(8)
        self._sock.settimeout(0.2)
        self.port = int(self._sock.getsockname()[1])
        self._stop = threading.Event()
        self.handshake_errors: list[str] = []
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
                    elif command.startswith("QUIT"):
                        tls.sendall(b"221 Bye\r\n")
                        break
                    else:
                        tls.sendall(b"250 OK\r\n")
        except Exception as exc:  # noqa: BLE001 - client rejections are expected
            self.handshake_errors.append(type(exc).__name__)


class TlsPolicyTests(unittest.TestCase):
    def test_default_imap_context_is_secure(self) -> None:
        with _clean_env():
            context = imap_ssl_context()
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)

    def test_default_smtp_context_is_secure(self) -> None:
        with _clean_env():
            context = smtp_ssl_context()
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)

    def test_ca_file_is_passed_to_create_default_context(self) -> None:
        with _clean_env():
            with patch("p2p.tls.ssl.create_default_context") as factory:
                imap_ssl_context(ca_file="/tmp/fake-ca.pem", verify=True)
                factory.assert_called_once_with(cafile="/tmp/fake-ca.pem")
            with patch("p2p.tls.ssl.create_default_context") as factory:
                smtp_ssl_context(ca_file="/tmp/fake-smtp-ca.pem")
                factory.assert_called_once_with(cafile="/tmp/fake-smtp-ca.pem")

    def test_ca_directory_uses_capath(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with _clean_env():
                with patch("p2p.tls.ssl.create_default_context") as factory:
                    imap_ssl_context(ca_file=tmp, verify=True)
                    factory.assert_called_once_with(capath=tmp)

    def test_env_variables_are_honoured(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ca_path, _, _ = _ca_and_leaf(Path(tmp))
            with _clean_env(
                P2P_IMAP_PORT="1993",
                P2P_IMAP_CA_FILE=str(ca_path),
                P2P_IMAP_VERIFY="0",
                P2P_SMTP_CA_FILE=str(ca_path),
            ):
                self.assertEqual(resolve_imap_port(), 1993)
                self.assertEqual(resolve_imap_ca_file(), str(ca_path))
                self.assertFalse(resolve_imap_verify())
                self.assertEqual(resolve_smtp_ca_file(), str(ca_path))
                imap_ctx = imap_ssl_context()
                smtp_ctx = smtp_ssl_context()
        self.assertEqual(imap_ctx.verify_mode, ssl.CERT_NONE)
        self.assertFalse(imap_ctx.check_hostname)
        # P2P_IMAP_VERIFY must never disable SMTP verification.
        self.assertEqual(smtp_ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(smtp_ctx.check_hostname)

    def test_imap_verify_defaults_to_enabled(self) -> None:
        for env in ({}, {"P2P_IMAP_VERIFY": ""}, {"P2P_IMAP_VERIFY": "1"},
                    {"P2P_IMAP_VERIFY": "true"}, {"P2P_IMAP_VERIFY": "garbage"}):
            with _clean_env(**env):
                self.assertTrue(resolve_imap_verify(), env)
                self.assertEqual(imap_ssl_context().verify_mode, ssl.CERT_REQUIRED)
        for raw in ("0", "false", "no", "off", "FALSE"):
            with _clean_env(P2P_IMAP_VERIFY=raw):
                self.assertFalse(resolve_imap_verify(), raw)

    def test_explicit_arguments_override_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            explicit_ca, _, _ = _ca_and_leaf(Path(tmp))
            with _clean_env(
                P2P_IMAP_PORT="1993",
                P2P_IMAP_CA_FILE="/tmp/env-ca-does-not-exist.pem",
                P2P_IMAP_VERIFY="0",
            ):
                self.assertEqual(resolve_imap_port(143), 143)
                self.assertEqual(resolve_imap_ca_file(str(explicit_ca)), str(explicit_ca))
                self.assertTrue(resolve_imap_verify(True))
                ctx = imap_ssl_context(ca_file=str(explicit_ca), verify=True)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)

    def test_verify_false_is_explicitly_insecure(self) -> None:
        with _clean_env():
            context = imap_ssl_context(verify=False)
        self.assertEqual(context.verify_mode, ssl.CERT_NONE)
        self.assertFalse(context.check_hostname)

    def test_invalid_ports_raise(self) -> None:
        with _clean_env(P2P_IMAP_PORT="not-a-port"):
            with self.assertRaises(ValueError):
                resolve_imap_port()
        with _clean_env(P2P_IMAP_PORT="70000"):
            with self.assertRaises(ValueError):
                resolve_imap_port()
        with _clean_env():
            with self.assertRaises(ValueError):
                resolve_imap_port(0)
            self.assertEqual(resolve_imap_port(), 993)


class TlsHandshakeTests(unittest.TestCase):
    """Real TLS handshakes against local self-signed / CA-signed servers."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.cert, self.key, _cert_obj = _self_signed_leaf(self.root / "selfsigned")
        self.wrong_cert, self.wrong_key, _ = _self_signed_leaf(
            self.root / "wronghost", dns_names=("other.example",), ip_addresses=("192.0.2.1",)
        )
        self.ca_path, self.leaf_cert, self.leaf_key = _ca_and_leaf(self.root / "ca")
        self._servers: list[object] = []

    def tearDown(self) -> None:
        for server in self._servers:
            server.close()  # type: ignore[attr-defined]
        self._tmp.cleanup()

    def _imap_server(self, cert: Path | None = None, key: Path | None = None) -> _FakeImapTlsServer:
        server = _FakeImapTlsServer(cert or self.cert, key or self.key)
        self._servers.append(server)
        return server

    def _smtp_server(self, cert: Path | None = None, key: Path | None = None) -> _FakeSmtpTlsServer:
        server = _FakeSmtpTlsServer(cert or self.cert, key or self.key)
        self._servers.append(server)
        return server

    # ---- IMAP ---------------------------------------------------------
    def test_self_signed_imap_rejected_without_ca(self) -> None:
        server = self._imap_server()
        with _clean_env(P2P_IMAP_ID="0"):
            with self.assertRaises(ssl.SSLCertVerificationError):
                imaplib.IMAP4_SSL(
                    "127.0.0.1", server.port, timeout=5.0, ssl_context=imap_ssl_context()
                )
            channel = ImapStoreChannel(
                "127.0.0.1", "account@example.invalid", "test-password", port=server.port
            )
            with self.assertRaises(ssl.SSLCertVerificationError):
                channel.recv("", 0)
            self.assertIsNone(channel.conn)

    def test_self_signed_imap_accepted_with_ca_file(self) -> None:
        server = self._imap_server()
        with _clean_env(P2P_IMAP_ID="0"):
            with self.assertRaises(ssl.SSLCertVerificationError):
                imaplib.IMAP4_SSL(
                    "127.0.0.1", server.port, timeout=5.0, ssl_context=imap_ssl_context()
                )
            conn = imaplib.IMAP4_SSL(
                "127.0.0.1",
                server.port,
                timeout=5.0,
                ssl_context=imap_ssl_context(ca_file=str(self.cert)),
            )
            try:
                self.assertEqual(conn.noop()[0], "OK")
            finally:
                conn.logout()
            channel = ImapStoreChannel(
                "127.0.0.1",
                "account@example.invalid",
                "test-password",
                port=server.port,
                ca_file=str(self.cert),
            )
            try:
                self.assertEqual(channel.recv("", 0), [])
                self.assertIsNotNone(channel.conn)
                self.assertEqual(channel.baseline_count, 0)
            finally:
                channel.close()
        self.assertGreaterEqual(server.handshake_ok, 2)

    def test_ca_signed_leaf_trusted_via_ca_file(self) -> None:
        server = self._imap_server(self.leaf_cert, self.leaf_key)
        with _clean_env(P2P_IMAP_ID="0"):
            with self.assertRaises(ssl.SSLCertVerificationError):
                imaplib.IMAP4_SSL(
                    "127.0.0.1", server.port, timeout=5.0, ssl_context=imap_ssl_context()
                )
            conn = imaplib.IMAP4_SSL(
                "127.0.0.1",
                server.port,
                timeout=5.0,
                ssl_context=imap_ssl_context(ca_file=str(self.ca_path)),
            )
            try:
                self.assertEqual(conn.noop()[0], "OK")
            finally:
                conn.logout()

    def test_verify_zero_explicitly_accepts_self_signed(self) -> None:
        server = self._imap_server()
        with _clean_env(P2P_IMAP_ID="0", P2P_IMAP_VERIFY="0"):
            conn = imaplib.IMAP4_SSL(
                "127.0.0.1", server.port, timeout=5.0, ssl_context=imap_ssl_context()
            )
            try:
                self.assertEqual(conn.noop()[0], "OK")
            finally:
                conn.logout()
            channel = ImapStoreChannel(
                "127.0.0.1",
                "account@example.invalid",
                "test-password",
                port=server.port,
                verify=False,
            )
            try:
                self.assertEqual(channel.recv("", 0), [])
                self.assertFalse(channel.verify)
            finally:
                channel.close()
        self.assertGreaterEqual(server.handshake_ok, 2)

    def test_hostname_mismatch_rejected_with_trusted_ca(self) -> None:
        server = self._imap_server(self.wrong_cert, self.wrong_key)
        with _clean_env(P2P_IMAP_ID="0"):
            with self.assertRaises(ssl.SSLCertVerificationError) as caught:
                imaplib.IMAP4_SSL(
                    "127.0.0.1",
                    server.port,
                    timeout=5.0,
                    ssl_context=imap_ssl_context(ca_file=str(self.wrong_cert)),
                )
        message = str(caught.exception).lower()
        self.assertTrue("mismatch" in message or "hostname" in message, message)

    def test_env_settings_drive_channel_tls(self) -> None:
        server = self._imap_server()
        with _clean_env(
            P2P_IMAP_ID="0",
            P2P_IMAP_PORT=str(server.port),
            P2P_IMAP_CA_FILE=str(self.cert),
            P2P_IMAP_VERIFY="1",
        ):
            channel = ImapStoreChannel(
                "127.0.0.1", "account@example.invalid", "test-password"
            )
            self.assertEqual(channel.port, server.port)
            self.assertEqual(channel.ca_file, str(self.cert))
            self.assertTrue(channel.verify)
            try:
                self.assertEqual(channel.recv("", 0), [])
                self.assertIsNotNone(channel.conn)
            finally:
                channel.close()

    def test_check_imap_end_to_end_over_verified_tls(self) -> None:
        server = self._imap_server()
        with _clean_env(P2P_IMAP_ID="0"):
            folder = check_imap(
                "127.0.0.1",
                "account@example.invalid",
                "test-password",
                folder_base="p2p-check",
                timeout=5.0,
                port=server.port,
                ca_file=str(self.cert),
            )
            self.assertTrue(folder.startswith("p2p-check-"))
            with self.assertRaises(ssl.SSLCertVerificationError):
                check_imap(
                    "127.0.0.1",
                    "account@example.invalid",
                    "test-password",
                    timeout=5.0,
                    port=server.port,
                )
        self.assertIn("LOGIN", server.commands)
        self.assertIn("APPEND", server.commands)

    # ---- SMTP ---------------------------------------------------------
    def test_smtp_self_signed_rejected_by_default(self) -> None:
        server = self._smtp_server()
        import smtplib

        with _clean_env():
            with self.assertRaises(ssl.SSLCertVerificationError):
                smtplib.SMTP_SSL(
                    "127.0.0.1", server.port, timeout=5.0, context=smtp_ssl_context()
                )

    def test_smtp_self_signed_accepted_with_ca_file(self) -> None:
        server = self._smtp_server()
        import smtplib

        with _clean_env():
            smtp = smtplib.SMTP_SSL(
                "127.0.0.1",
                server.port,
                timeout=5.0,
                context=smtp_ssl_context(ca_file=str(self.cert)),
            )
            try:
                self.assertEqual(smtp.ehlo()[0], 250)
                self.assertEqual(smtp.login("user", "password")[0], 235)
                self.assertEqual(smtp.noop()[0], 250)
            finally:
                smtp.quit()


class ImapContextPassthroughTests(unittest.TestCase):
    """Mock tests pinning the ssl_context/port arguments at every entry point."""

    def test_imap_store_passes_ssl_context_and_port(self) -> None:
        conn = _FakeImapConn()
        with tempfile.TemporaryDirectory() as tmp:
            cert = _self_signed_leaf(Path(tmp))[0]
            with _clean_env(P2P_IMAP_ID="0"):
                with patch(
                    "p2p.signal.imap_store.imaplib.IMAP4_SSL", return_value=conn
                ) as factory:
                    channel = ImapStoreChannel(
                        "imap.example",
                        "u",
                        "p",
                        port=1993,
                        ca_file=str(cert),
                        verify=True,
                    )
                    self.assertEqual(channel.recv("", 0), [])
        factory.assert_called_once()
        args, kwargs = factory.call_args
        self.assertEqual(args, ("imap.example", 1993))
        context = kwargs["ssl_context"]
        self.assertIsInstance(context, ssl.SSLContext)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)

    def test_imap_store_env_defaults_and_insecure_override(self) -> None:
        conn = _FakeImapConn()
        with _clean_env(P2P_IMAP_ID="0", P2P_IMAP_PORT="2993", P2P_IMAP_VERIFY="0"):
            with patch(
                "p2p.signal.imap_store.imaplib.IMAP4_SSL", return_value=conn
            ) as factory:
                channel = ImapStoreChannel("imap.example", "u", "p")
                self.assertEqual(channel.port, 2993)
                self.assertFalse(channel.verify)
                channel.recv("", 0)
        args, kwargs = factory.call_args
        self.assertEqual(args, ("imap.example", 2993))
        self.assertEqual(kwargs["ssl_context"].verify_mode, ssl.CERT_NONE)
        self.assertFalse(kwargs["ssl_context"].check_hostname)

    def test_imap_mailbox_passes_ssl_context_and_env_port(self) -> None:
        conn = _FakeImapConn()
        with tempfile.TemporaryDirectory() as tmp:
            cert = _self_signed_leaf(Path(tmp))[0]
            with _clean_env(
                P2P_IMAP_PORT="2993",
                P2P_IMAP_CA_FILE=str(cert),
                P2P_IMAP_VERIFY="1",
            ):
                with patch(
                    "p2p.signal.mail_router.imaplib.IMAP4_SSL", return_value=conn
                ) as factory:
                    mailbox = ImapMailbox("imap.example.com", "u@example.invalid", "p")
                    self.assertEqual(mailbox.port, 2993)
                    self.assertEqual(mailbox.ca_file, str(cert))
                    self.assertTrue(mailbox.verify)
                    mailbox.fetch_after(0)
        factory.assert_called_once()
        args, kwargs = factory.call_args
        self.assertEqual(args, ("imap.example.com", 2993))
        context = kwargs["ssl_context"]
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)

    def test_imap_mailbox_verify_false_explicit(self) -> None:
        conn = _FakeImapConn()
        with _clean_env(P2P_IMAP_VERIFY="1"):
            with patch(
                "p2p.signal.mail_router.imaplib.IMAP4_SSL", return_value=conn
            ) as factory:
                mailbox = ImapMailbox("imap.example.com", "u", "p", verify=False)
                self.assertFalse(mailbox.verify)
                mailbox.fetch_after(0)
        _, kwargs = factory.call_args
        self.assertEqual(kwargs["ssl_context"].verify_mode, ssl.CERT_NONE)

    def test_check_imap_passes_ssl_context_and_resolves_port(self) -> None:
        conn = _FakeImapConn(uids=[b"1"])
        with tempfile.TemporaryDirectory() as tmp:
            cert = _self_signed_leaf(Path(tmp))[0]
            with _clean_env(P2P_IMAP_ID="0", P2P_IMAP_PORT="2994"):
                with patch(
                    "p2p.mailcheck.imaplib.IMAP4_SSL", return_value=conn
                ) as factory:
                    folder = check_imap(
                        "imap.example", "u", "p", timeout=7.0, ca_file=str(cert)
                    )
                    self.assertTrue(folder.startswith("p2p-check-"))
        args, kwargs = factory.call_args
        self.assertEqual(args, ("imap.example", 2994))
        self.assertEqual(kwargs["timeout"], 7.0)
        context = kwargs["ssl_context"]
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)

    def test_check_imap_explicit_port_verify(self) -> None:
        conn = _FakeImapConn(uids=[b"1"])
        with _clean_env():
            with patch(
                "p2p.mailcheck.imaplib.IMAP4_SSL", return_value=conn
            ) as factory:
                check_imap("imap.example", "u", "p", port=1430, verify=False)
        args, kwargs = factory.call_args
        self.assertEqual(args, ("imap.example", 1430))
        self.assertEqual(kwargs["ssl_context"].verify_mode, ssl.CERT_NONE)

    def test_smtp_mail_channel_passes_context_to_smtp_ssl(self) -> None:
        inner = MagicMock()
        inner.__enter__.return_value = inner
        with tempfile.TemporaryDirectory() as tmp:
            cert = _self_signed_leaf(Path(tmp))[0]
            with _clean_env():
                with patch(
                    "p2p.signal.smtp_mail.smtplib.SMTP_SSL", return_value=inner
                ) as factory:
                    channel = SmtpMailChannel(
                        "smtp.example",
                        465,
                        "me@example.invalid",
                        "peer@example.invalid",
                        "imap.example",
                        "u",
                        "p",
                        ca_file=str(cert),
                    )
                    channel.send("sid", 1, b"blob")
        self.assertEqual(channel.smtp_ca_file, str(cert))
        self.assertEqual(channel.ca_file, str(cert))
        self.assertEqual(channel.imap_ca_file, "")
        factory.assert_called_once()
        args, kwargs = factory.call_args
        self.assertEqual(args, ("smtp.example", 465))
        self.assertEqual(kwargs["timeout"], 15)
        context = kwargs["context"]
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)
        inner.login.assert_called_once_with("u", "p")

    def test_smtp_starttls_passes_context(self) -> None:
        inner = MagicMock()
        inner.__enter__.return_value = inner
        with tempfile.TemporaryDirectory() as tmp:
            ca_path, _, _ = _ca_and_leaf(Path(tmp))
            with _clean_env(P2P_SMTP_CA_FILE=str(ca_path)):
                with patch("p2p.signal.smtp_mail.smtplib.SMTP", return_value=inner):
                    channel = SmtpMailChannel(
                        "smtp.example",
                        587,
                        "me@example.invalid",
                        "peer@example.invalid",
                        "imap.example",
                        "u",
                        "p",
                        starttls=True,
                        ca_file="",
                    )
                    self.assertEqual(channel.smtp_ca_file, str(ca_path))
                    channel.send("sid", 1, b"blob")
        inner.starttls.assert_called_once()
        context = inner.starttls.call_args.kwargs["context"]
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)

    def test_smtp_channel_keeps_imap_tls_settings_separate(self) -> None:
        conn = _FakeImapConn()
        with tempfile.TemporaryDirectory() as tmp:
            smtp_ca, imap_cert, _ = _ca_and_leaf(Path(tmp) / "certs")
            with _clean_env(P2P_IMAP_ID="0", P2P_IMAP_VERIFY="1"):
                with patch(
                    "p2p.signal.imap_store.imaplib.IMAP4_SSL", return_value=conn
                ) as factory:
                    channel = SmtpMailChannel(
                        "smtp.example",
                        465,
                        "me@example.invalid",
                        "peer@example.invalid",
                        "imap.example",
                        "u",
                        "p",
                        ca_file=str(smtp_ca),
                        imap_port=1993,
                        imap_ca_file=str(imap_cert),
                    )
                    self.assertEqual(channel.smtp_ca_file, str(smtp_ca))
                    self.assertEqual(channel.imap_ca_file, str(imap_cert))
                    self.assertEqual(channel.port, 1993)
                    channel.recv("", 0)
        args, kwargs = factory.call_args
        self.assertEqual(args, ("imap.example", 1993))
        context = kwargs["ssl_context"]
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)

    def test_check_smtp_uses_verified_context(self) -> None:
        inner = MagicMock()
        with tempfile.TemporaryDirectory() as tmp:
            ca_path, _, _ = _ca_and_leaf(Path(tmp))
            with _clean_env():
                with patch(
                    "p2p.mailcheck.smtplib.SMTP_SSL", return_value=inner
                ) as factory:
                    check_smtp("smtp.example", 465, "u", "p", ca_file=str(ca_path))
        factory.assert_called_once()
        args, kwargs = factory.call_args
        self.assertEqual(args, ("smtp.example", 465))
        self.assertEqual(kwargs["timeout"], 15.0)
        context = kwargs["context"]
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)
        inner.login.assert_called_once_with("u", "p")


class ImapBaselineTests(unittest.TestCase):
    """baseline_existing snapshots old UIDs without fetching their bodies."""

    def test_baseline_true_skips_existing_uids_and_returns_new(self) -> None:
        conn = _FakeImapConn(uids=[b"101", b"102"])
        events: list[tuple[str, dict]] = []
        with _clean_env(P2P_IMAP_ID="0"):
            with patch("p2p.signal.imap_store.imaplib.IMAP4_SSL", return_value=conn):
                channel = ImapStoreChannel(
                    "imap.example",
                    "u",
                    "p",
                    baseline_existing=True,
                    on_event=lambda name, fields: events.append((name, fields)),
                )
                # Initially two old mails exist; only 103 arrives afterwards.
                out = channel.recv("", 0)
                self.assertEqual(out, [])
                conn.uids.append(b"103")
                out = channel.recv("", 0)
        self.assertEqual([blob for _, blob in out], [b"body-103"])
        self.assertEqual(conn.fetch_calls, ["103"])
        self.assertEqual(channel.baseline_count, 2)
        self.assertTrue(channel.baseline_done)
        self.assertGreaterEqual(channel.baseline_snapshot_ms, 0.0)
        self.assertEqual(len(events), 1)
        name, fields = events[0]
        self.assertEqual(name, "IMAP_BASELINE")
        self.assertEqual(fields["count"], 2)
        self.assertTrue(fields["done"])
        self.assertEqual(fields["folder"], "p2p-demo")
        self.assertIn("elapsed_ms", fields)

    def test_baseline_false_keeps_legacy_full_fetch(self) -> None:
        conn = _FakeImapConn(uids=[b"101", b"102", b"103"])
        events: list[tuple[str, dict]] = []
        with _clean_env(P2P_IMAP_ID="0"):
            with patch("p2p.signal.imap_store.imaplib.IMAP4_SSL", return_value=conn):
                channel = ImapStoreChannel(
                    "imap.example",
                    "u",
                    "p",
                    on_event=lambda name, fields: events.append((name, fields)),
                )
                self.assertFalse(channel.baseline_existing)
                out = channel.recv("", 0)
        self.assertEqual(
            [blob for _, blob in out], [b"body-103", b"body-102", b"body-101"]
        )
        self.assertEqual(conn.fetch_calls, ["101", "102", "103"])
        self.assertEqual(channel.baseline_count, 0)
        self.assertFalse(channel.baseline_done)
        self.assertEqual(events, [])

    def test_env_enables_baseline_and_explicit_arg_wins(self) -> None:
        with _clean_env(P2P_IMAP_BASELINE="1"):
            self.assertTrue(
                ImapStoreChannel("imap.example", "u", "p").baseline_existing
            )
            self.assertFalse(
                ImapStoreChannel(
                    "imap.example", "u", "p", baseline_existing=False
                ).baseline_existing
            )
        with _clean_env(P2P_IMAP_BASELINE="0"):
            self.assertFalse(
                ImapStoreChannel("imap.example", "u", "p").baseline_existing
            )
            self.assertTrue(
                ImapStoreChannel(
                    "imap.example", "u", "p", baseline_existing=True
                ).baseline_existing
            )
        with _clean_env(P2P_IMAP_BASELINE="garbage"):
            self.assertFalse(
                ImapStoreChannel("imap.example", "u", "p").baseline_existing
            )

    def test_smtp_channel_passes_baseline_flag(self) -> None:
        with _clean_env(P2P_IMAP_BASELINE="1"):
            channel = SmtpMailChannel(
                "smtp.example",
                465,
                "me@example.invalid",
                "peer@example.invalid",
                "imap.example",
                "u",
                "p",
            )
            self.assertTrue(channel.baseline_existing)
        with _clean_env():
            channel = SmtpMailChannel(
                "smtp.example",
                465,
                "me@example.invalid",
                "peer@example.invalid",
                "imap.example",
                "u",
                "p",
                baseline_existing=True,
            )
            self.assertTrue(channel.baseline_existing)

    def test_baseline_works_with_uid_cache_disabled(self) -> None:
        conn = _FakeImapConn(uids=[b"101"])
        with _clean_env(P2P_IMAP_ID="0"):
            with patch("p2p.signal.imap_store.imaplib.IMAP4_SSL", return_value=conn):
                channel = ImapStoreChannel(
                    "imap.example",
                    "u",
                    "p",
                    uid_cache=False,
                    baseline_existing=True,
                    search="ALL",
                )
                self.assertEqual(channel.recv("", 0), [])
                conn.uids.append(b"102")
                out = channel.recv("", 0)
        self.assertEqual([blob for _, blob in out], [b"body-102"])
        self.assertEqual(conn.fetch_calls, ["102"])

    def test_baseline_snapshot_failure_falls_back_and_emits_error(self) -> None:
        conn = _FakeImapConn(uids=[b"101"], fail_search_times=1)
        events: list[tuple[str, dict]] = []
        with _clean_env(P2P_IMAP_ID="0"):
            with patch("p2p.signal.imap_store.imaplib.IMAP4_SSL", return_value=conn):
                channel = ImapStoreChannel(
                    "imap.example",
                    "u",
                    "p",
                    baseline_existing=True,
                    on_event=lambda name, fields: events.append((name, fields)),
                )
                out = channel.recv("", 0)
        # Snapshot failed -> legacy behaviour fetches the old UID too.
        self.assertEqual([blob for _, blob in out], [b"body-101"])
        self.assertEqual(conn.fetch_calls, ["101"])
        self.assertEqual(channel.baseline_count, -1)
        self.assertFalse(channel.baseline_done)
        name, fields = events[0]
        self.assertEqual(name, "IMAP_BASELINE")
        self.assertEqual(fields["count"], -1)
        self.assertFalse(fields["done"])
        self.assertIn("error", fields)


if __name__ == "__main__":
    unittest.main()
