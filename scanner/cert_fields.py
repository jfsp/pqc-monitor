#!/usr/bin/env python3
"""
PQC-Monitor: X.509 field extraction shared by tls_probe (leaf certificate)
and chain_validator (every certificate of the chain).

  signature_name()  OID → name, including RSASSA-PSS and the post-quantum
                    and composite algorithms standardised for X.509
  key_info()        (key_type, key_size_bits, curve). EC keys carry the
                    curve name (secp256r1, brainpoolP256r1, ...). Keys the
                    installed cryptography package cannot load (e.g. ML-DSA
                    before cryptography 44) are named from the SPKI OID
                    instead of failing the whole certificate.
  signature_hash()  hash of the signature, or None (EdDSA, ML-DSA, unknown)
  signer_ec_bits()  size of the EC key that signed the certificate
  has_embedded_scts()  Certificate Transparency timestamps present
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
    # FIPS 204 — RFC 9881
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}
# FIPS 205 — RFC 9909: pure SLH-DSA (.20-.31) and HashSLH-DSA (.35-.46)
for _i, (_p, _h) in enumerate((
        ("SHA2-128s", "SHA256"), ("SHA2-128f", "SHA256"),
        ("SHA2-192s", "SHA512"), ("SHA2-192f", "SHA512"),
        ("SHA2-256s", "SHA512"), ("SHA2-256f", "SHA512"),
        ("SHAKE-128s", "SHAKE128"), ("SHAKE-128f", "SHAKE128"),
        ("SHAKE-192s", "SHAKE256"), ("SHAKE-192f", "SHAKE256"),
        ("SHAKE-256s", "SHAKE256"), ("SHAKE-256f", "SHAKE256"))):
    SIG_OID_NAMES[f"2.16.840.1.101.3.4.3.{20 + _i}"] = f"SLH-DSA-{_p}"
    SIG_OID_NAMES[f"2.16.840.1.101.3.4.3.{35 + _i}"] = f"HashSLH-DSA-{_p}-{_h}"

# Stateful hash-based signatures (NIST SP 800-208) — RFC 9802
SIG_OID_NAMES.update({
    "1.2.840.113549.1.9.16.3.17": "HSS/LMS",
    "1.3.6.1.5.5.7.6.34":         "XMSS",
    "1.3.6.1.5.5.7.6.35":         "XMSSMT",
})

# Composite ML-DSA: one signature made of ML-DSA and a classical one — RFC 10073
COMPOSITE_OID_NAMES: dict[str, str] = {
    f"1.3.6.1.5.5.7.6.{37 + _i}": f"Composite-ML-DSA-{_p}" for _i, _p in enumerate((
        "44-RSA2048-PSS-SHA256", "44-RSA2048-PKCS15-SHA256", "44-Ed25519-SHA512",
        "44-ECDSA-P256-SHA256", "65-RSA3072-PSS-SHA512", "65-RSA3072-PKCS15-SHA512",
        "65-RSA4096-PSS-SHA512", "65-RSA4096-PKCS15-SHA512", "65-ECDSA-P256-SHA512",
        "65-ECDSA-P384-SHA512", "65-ECDSA-brainpoolP256r1-SHA512",
        "65-Ed25519-SHA512", "87-ECDSA-P384-SHA512",
        "87-ECDSA-brainpoolP384r1-SHA512", "87-Ed448-SHAKE256",
        "87-RSA3072-PSS-SHA512", "87-RSA4096-PSS-SHA512", "87-ECDSA-P521-SHA512"))
}
SIG_OID_NAMES.update(COMPOSITE_OID_NAMES)

# Post-quantum signature OIDs. RFC 9881, 9909, 9802 and 10073 use the same OID for
# the public key and the signature.
PQC_SIG_OID_NAMES: dict[str, str] = {
    oid: name for oid, name in SIG_OID_NAMES.items()
    if name.startswith(("ML-DSA", "SLH-DSA", "HashSLH-DSA", "HSS", "XMSS", "Composite"))
}

# FIPS 203 — RFC 9935 (public keys only)
ML_KEM_OID_NAMES: dict[str, str] = {
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
    "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
}

# Public-key algorithm OIDs named when the key itself cannot be loaded.
_KEY_OID_NAMES: dict[str, str] = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.10040.4.1":    "DSA",
    "1.2.840.10045.2.1":    "ECDSA",
    "1.3.101.112":          "Ed25519",
    "1.3.101.113":          "Ed448",
    **PQC_SIG_OID_NAMES,
    **ML_KEM_OID_NAMES,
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


def signer_ec_bits(cert) -> int:
    """
    Size (256, 384 or 521) of the ECDSA key that signed the certificate; 0 for
    other algorithms. The issuer's certificate is not needed: r and s are
    integers modulo the order of the signer's curve, so neither exceeds 256
    bits for P-256, while both staying that small with P-384 has a chance of
    about 2^-256. Curves of equal size (brainpool) are not told apart; the CA/B
    Forum Baseline Requirements allow only the NIST ones in public CAs.
    """
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    if not signature_name(cert).startswith("ecdsa-with-"):
        return 0
    try:
        size = max(n.bit_length() for n in decode_dss_signature(cert.signature))
    except ValueError:
        return 0
    return 256 if size <= 256 else 384 if size <= 384 else 521


def has_embedded_scts(cert) -> bool:
    """True if the certificate embeds SCTs (RFC 6962), as those of public CAs do."""
    from cryptography import x509
    try:
        cert.extensions.get_extension_for_oid(
            x509.ExtensionOID.PRECERT_SIGNED_CERTIFICATE_TIMESTAMPS)
        return True
    except x509.ExtensionNotFound:
        return False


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
