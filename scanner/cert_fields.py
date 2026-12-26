#!/usr/bin/env python3
"""
PQC-Monitor: X.509 field extraction shared by tls_probe (leaf certificate)
and chain_validator (every certificate of the chain).

  signature_name()  OID → name, including RSASSA-PSS, ML-DSA and SLH-DSA
  key_info()        (key_type, key_size_bits, curve). EC keys carry the
                    curve name (secp256r1, brainpoolP256r1, ...). Keys the
                    installed cryptography package cannot load (e.g. ML-DSA
                    before cryptography 44) are named from the SPKI OID
                    instead of failing the whole certificate.
  signature_hash()  hash of the signature, or None (EdDSA, ML-DSA, unknown)
  dn_string()       "OID=value,OID=value" (the format chain_validator has
                    always stored; reports/cbom.py rewrites it to RFC 4514)

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2024 PQC-Monitor Contributors
AI-assisted development: portions generated with Claude (Anthropic)
"""

from __future__ import annotations

SIG_OID_NAMES: dict[str, str] = {
    "1.2.840.113549.1.1.4":  "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5":  "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.14": "sha224WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.10": "rsassa-pss",
    "1.2.840.10045.4.1":     "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.1":   "ecdsa-with-SHA224",
    "1.2.840.10045.4.3.2":   "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3":   "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4":   "ecdsa-with-SHA512",
    "1.3.101.112":           "Ed25519",
    "1.3.101.113":           "Ed448",
    # FIPS 204 / FIPS 205 (NIST CSOR)
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}
for _i, _p in enumerate(("SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f",
                         "SHA2-256s", "SHA2-256f", "SHAKE-128s", "SHAKE-128f",
                         "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f")):
    SIG_OID_NAMES[f"2.16.840.1.101.3.4.3.{20 + _i}"] = f"SLH-DSA-{_p}"

# Public-key algorithm OIDs named when the key itself cannot be loaded.
_KEY_OID_NAMES: dict[str, str] = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.10045.2.1":    "ECDSA",
    "1.3.101.112":          "Ed25519",
    "1.3.101.113":          "Ed448",
    **{oid: name for oid, name in SIG_OID_NAMES.items()
       if name.startswith(("ML-DSA", "SLH-DSA"))},
}


def signature_name(cert) -> str:
    oid = cert.signature_algorithm_oid.dotted_string
    return SIG_OID_NAMES.get(oid, oid)


def signature_hash(cert):
    """cryptography hash object of the signature, or None."""
    try:
        return cert.signature_hash_algorithm
    except Exception:              # UnsupportedAlgorithm for unknown OIDs
        return None


def key_info(cert) -> tuple[str, int, str]:
    """(key_type, key_size_bits, curve) of the certificate's public key."""
    from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, ed448
    try:
        pub = cert.public_key()
    except Exception:
        pub = None
    if isinstance(pub, rsa.RSAPublicKey):
        return "RSA", pub.key_size, ""
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return "ECDSA", pub.key_size, pub.curve.name
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519", 256, ""
    if isinstance(pub, ed448.Ed448PublicKey):
        return "Ed448", 448, ""
    try:
        oid = cert.public_key_algorithm_oid.dotted_string
    except Exception:
        oid = ""
    if oid in _KEY_OID_NAMES:
        return _KEY_OID_NAMES[oid], 0, ""
    if pub is not None:
        return type(pub).__name__, 0, ""
    return oid or "unknown", 0, ""


def dn_string(name) -> str:
    """Compact 'OID=value,OID=value' DN (subject or issuer)."""
    return ",".join(f"{attr.oid.dotted_string}={attr.value}" for attr in name)
