"""Deterministic QUIC identity derived from the shared PSK.

The signaling PSK already authenticates every candidate message.  Deriving the
QUIC P-256 key pair from that same PSK binds the QUIC handshake to the shared
secret without persisting anything, changing the invite format, or transmitting
a certificate fingerprint:

* both peers derive the same key pair from the PSK;
* a client pins the expected SPKI SHA-256, which it can compute locally;
* an attacker without the PSK cannot forge a server certificate.

ECDSA signatures are randomized, so the certificate DER (and therefore its
SHA-256) differs on every build even for the same key.  Always pin the SHA-256
of the ``SubjectPublicKeyInfo`` DER, never the certificate DER.
"""

from __future__ import annotations

import datetime
import hashlib
import ipaddress
import os
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

HKDF_SALT = b"p2p1-cert"
HKDF_INFO = b"p2p1-quic-identity-v1"
PSK_LEN = 32
CURVE = ec.SECP256R1()
# Order of the NIST P-256 (secp256r1) group.
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

# Wide, fixed validity window: the certificate is a deterministic identity
# container pinned by SPKI, not a calendar-bound credential.  Fixed dates also
# avoid regenerating different certs on hosts with skewed clocks.
CERT_NOT_BEFORE = datetime.datetime(2020, 1, 1, tzinfo=datetime.timezone.utc)
CERT_NOT_AFTER = datetime.datetime(2050, 1, 1, tzinfo=datetime.timezone.utc)
CERT_FILENAME = "cert.pem"
KEY_FILENAME = "key.pem"


@dataclass
class QuicIdentity:
    """A PSK-derived P-256 key pair plus its self-signed certificate."""

    private_key: ec.EllipticCurvePrivateKey
    cert: x509.Certificate
    cert_pem: bytes
    key_pem: bytes
    spki_sha256: str  # sha256(SubjectPublicKeyInfo DER), 64 lowercase hex chars


def _normalize_psk(psk: bytes) -> bytes:
    if isinstance(psk, (bytearray, memoryview)):
        psk = bytes(psk)
    if not isinstance(psk, bytes):
        raise TypeError("PSK must be bytes")
    if len(psk) != PSK_LEN:
        raise ValueError(f"PSK must be {PSK_LEN} bytes, got {len(psk)}")
    return psk


def public_key_spki_der(public_key: object) -> bytes:
    """Return the DER-encoded SubjectPublicKeyInfo for a public key."""
    return public_key.public_bytes(  # type: ignore[attr-defined]
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def spki_sha256_for_public_key(public_key: object) -> str:
    """SHA-256 hex digest of a public key's SPKI DER (the pin value)."""
    return hashlib.sha256(public_key_spki_der(public_key)).hexdigest()


def spki_sha256_for_cert(cert: x509.Certificate) -> str:
    """SHA-256 hex digest of a certificate's public key SPKI DER."""
    return spki_sha256_for_public_key(cert.public_key())


def derive_private_key(psk: bytes) -> ec.EllipticCurvePrivateKey:
    """HKDF(PSK) -> P-256 scalar in ``1..n-1`` -> deterministic private key."""
    psk = _normalize_psk(psk)
    ikm = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=HKDF_SALT,
        info=HKDF_INFO,
    ).derive(psk)
    scalar = int.from_bytes(ikm, "big") % (P256_ORDER - 1) + 1
    return ec.derive_private_key(scalar, CURVE)


def _build_cert(
    private_key: ec.EllipticCurvePrivateKey, common_name: str
) -> x509.Certificate:
    if not isinstance(common_name, str):
        raise TypeError("common_name must be a string")
    common_name = str(common_name).strip()
    if not common_name:
        raise ValueError("common_name must not be empty")
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    spki = public_key_spki_der(private_key.public_key())
    serial = int.from_bytes(
        hashlib.sha256(b"p2p1-quic-serial-v1" + spki).digest()[:16], "big"
    ) | 1
    dns_names = [common_name]
    if common_name.lower() != "localhost":
        dns_names.append("localhost")
    san = x509.SubjectAlternativeName(
        [x509.DNSName(name) for name in dns_names]
        + [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    )
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(private_key.public_key())
        .serial_number(serial)
        .not_valid_before(CERT_NOT_BEFORE)
        .not_valid_after(CERT_NOT_AFTER)
        .add_extension(san, critical=False)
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
        .sign(private_key, hashes.SHA256())
    )


def derive_identity(psk: bytes, common_name: str = "localhost") -> QuicIdentity:
    """Build the deterministic QUIC identity for a 32-byte PSK.

    The private key (and therefore the public key and SPKI pin) depends only on
    the PSK; ``common_name`` only affects the certificate subject/SAN.
    """
    private_key = derive_private_key(psk)
    cert = _build_cert(private_key, common_name)
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return QuicIdentity(
        private_key=private_key,
        cert=cert,
        cert_pem=cert_pem,
        key_pem=key_pem,
        spki_sha256=spki_sha256_for_cert(cert),
    )


def spki_pin_for_psk(psk: bytes) -> str:
    """Expected SPKI SHA-256 pin for the server identity derived from ``psk``."""
    return spki_sha256_for_public_key(derive_private_key(psk).public_key())


def write_identity_files(
    identity: QuicIdentity, directory: str | Path
) -> tuple[Path, Path]:
    """Write ``cert.pem`` / ``key.pem`` for ``identity``; return their paths.

    The private key file is created with mode ``0600``.
    """
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    cert_path = directory / CERT_FILENAME
    key_path = directory / KEY_FILENAME
    cert_path.write_bytes(identity.cert_pem)
    key_path.write_bytes(identity.key_pem)
    try:
        os.chmod(key_path, 0o600)
    except OSError:  # pragma: no cover - best effort on exotic filesystems
        pass
    return cert_path, key_path
