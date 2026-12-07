"""Identify the public-key algorithm of PEM certificates / public keys (RSA, EC, EdDSA, ML-DSA...)."""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives.serialization import load_pem_public_key

# OIDs for algorithms `cryptography` may not parse yet (FIPS 204 / FIPS 203).
_PQ_OIDS = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
    "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
}


def _oid_der(oid: str) -> bytes:
    parts = [int(p) for p in oid.split(".")]
    body = bytearray([parts[0] * 40 + parts[1]])
    for n in parts[2:]:
        chunk = [n & 0x7F]
        n >>= 7
        while n:
            chunk.append(0x80 | (n & 0x7F))
            n >>= 7
        body.extend(reversed(chunk))
    return bytes([0x06, len(body)]) + bytes(body)


_PQ_OID_DER = {_oid_der(k): v for k, v in _PQ_OIDS.items()}


@dataclass(frozen=True)
class KeyInfo:
    algorithm: str  # "RSA", "EC", "Ed25519", "ML-DSA-65", ...
    size: int | None = None
    curve: str | None = None

    @property
    def label(self) -> str:
        if self.algorithm == "RSA" and self.size:
            return f"RSA-{self.size}"
        if self.algorithm == "EC" and self.curve:
            return f"ECDSA {self.curve}"
        return self.algorithm

    @property
    def post_quantum(self) -> bool:
        return self.algorithm.startswith(("ML-DSA", "ML-KEM", "SLH-DSA"))


def _describe(pub: object) -> KeyInfo:
    if isinstance(pub, rsa.RSAPublicKey):
        return KeyInfo("RSA", pub.key_size)
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return KeyInfo("EC", pub.key_size, pub.curve.name)
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return KeyInfo("Ed25519", 256)
    if isinstance(pub, ed448.Ed448PublicKey):
        return KeyInfo("Ed448", 456)
    if isinstance(pub, dsa.DSAPublicKey):
        return KeyInfo("DSA", pub.key_size)
    return KeyInfo(type(pub).__name__)


def _scan_der_for_pq(pem: str) -> KeyInfo | None:
    blocks = re.findall(r"-----BEGIN [^-]+-----(.+?)-----END [^-]+-----", pem, re.DOTALL)
    for block in blocks:
        try:
            der = base64.b64decode("".join(block.split()))
        except ValueError:
            continue
        for oid, name in _PQ_OID_DER.items():
            if oid in der:
                return KeyInfo(name)
    return None


def certificate_key(pem: str) -> KeyInfo | None:
    """Key algorithm of the first certificate in a PEM bundle."""
    try:
        cert = x509.load_pem_x509_certificate(pem.encode() if isinstance(pem, str) else pem)
        return _describe(cert.public_key())
    except Exception:  # noqa: BLE001 - unsupported (e.g. ML-DSA in older cryptography) or malformed
        return _scan_der_for_pq(pem)


def public_key(pem: str) -> KeyInfo | None:
    try:
        return _describe(load_pem_public_key(pem.encode() if isinstance(pem, str) else pem))
    except Exception:  # noqa: BLE001
        return _scan_der_for_pq(pem)
