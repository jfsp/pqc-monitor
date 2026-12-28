#!/usr/bin/env python3
"""
PQC-Monitor: Certificate Transparency Monitor
Finds the certificates issued for monitored domains in Certificate Transparency
logs and classifies them for PQC usage, without any active scanning.

Detection strategy
──────────────────
1. Search the unexpired certificates of a domain and its subdomains
   (ct/providers.py: Cert Spotter, crt.sh, ctlogs.dev).
2. Parse each DER certificate and inspect:
   a. Subject Public Key Info OID  — detects PQC public keys.
   b. Signature algorithm OID      — detects hybrid or pure PQC signatures.
   c. Subject Alternative Names    — collects subdomain coverage.
   d. Issuer                       — identifies which CA is issuing PQC certs.
3. Store results in the `ct_certificates` table; emit structured findings.

A failed query sets CTSummary.error. A domain without certificates does not.

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2024 PQC-Monitor Contributors
AI-assisted development: portions generated with Claude (Anthropic)
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from typing import Optional

from ct.providers import CTError, normalise_domain, search

logger = logging.getLogger(__name__)

# ── Known PQC OID registry ────────────────────────────────────────────────────
# Sources:
#   IETF draft-ietf-lamps-dilithium-certificates
#   IETF draft-ietf-lamps-kyber-certificates (informational; KEM not in X.509 sig)
#   NIST FIPS 203/204/205 OID assignments (pending formal registry)
#   Open Quantum Safe project interim OIDs (1.3.9999.x)

PQC_SIGNATURE_OIDS: dict[str, str] = {
    # ML-DSA (CRYSTALS-Dilithium) — FIPS 204
    # draft-ietf-lamps-dilithium-certificates-04
    "1.3.6.1.4.1.2.267.12.4.4":  "ML-DSA-44",
    "1.3.6.1.4.1.2.267.12.6.5":  "ML-DSA-65",
    "1.3.6.1.4.1.2.267.12.8.7":  "ML-DSA-87",
    # SLH-DSA (SPHINCS+) — FIPS 205
    # draft-ietf-lamps-x509-slhdsa
    "1.3.9999.6.4.13": "SLH-DSA-SHA2-128s",
    "1.3.9999.6.4.16": "SLH-DSA-SHA2-128f",
    "1.3.9999.6.5.10": "SLH-DSA-SHA2-192s",
    "1.3.9999.6.5.12": "SLH-DSA-SHA2-192f",
    "1.3.9999.6.6.10": "SLH-DSA-SHA2-256s",
    "1.3.9999.6.6.12": "SLH-DSA-SHA2-256f",
    "1.3.9999.6.7.13": "SLH-DSA-SHAKE-128s",
    "1.3.9999.6.7.15": "SLH-DSA-SHAKE-128f",
    "1.3.9999.6.8.10": "SLH-DSA-SHAKE-192s",
    "1.3.9999.6.8.12": "SLH-DSA-SHAKE-192f",
    "1.3.9999.6.9.10": "SLH-DSA-SHAKE-256s",
    "1.3.9999.6.9.12": "SLH-DSA-SHAKE-256f",
    # Falcon — draft-ietf-lamps-falcon-certificates
    "1.3.9999.3.6":  "Falcon-512",
    "1.3.9999.3.9":  "Falcon-1024",
    "1.3.9999.3.11": "Falcon-padded-512",
    "1.3.9999.3.12": "Falcon-padded-1024",
    # XMSS / LMS (stateful; RFC 8391, RFC 8708)
    "0.4.0.127.0.15.1.1.13.0": "XMSS",
    "0.4.0.127.0.15.1.1.13.1": "XMSSMT",
    "1.2.840.113549.1.9.16.3.17": "LMS",
    # Hybrid: classical + PQC composite (draft-ounsworth-pq-composite-sigs)
    "2.16.840.1.114027.80.8.1.1":  "Composite-ML-DSA-44-RSA2048-PSS",
    "2.16.840.1.114027.80.8.1.2":  "Composite-ML-DSA-44-RSA2048-PKCS15",
    "2.16.840.1.114027.80.8.1.3":  "Composite-ML-DSA-44-Ed25519",
    "2.16.840.1.114027.80.8.1.4":  "Composite-ML-DSA-44-ECDSA-P256",
    "2.16.840.1.114027.80.8.1.21": "Composite-ML-DSA-65-RSA3072-PSS",
    "2.16.840.1.114027.80.8.1.22": "Composite-ML-DSA-65-RSA3072-PKCS15",
    "2.16.840.1.114027.80.8.1.23": "Composite-ML-DSA-65-ECDSA-P256",
    "2.16.840.1.114027.80.8.1.24": "Composite-ML-DSA-65-ECDSA-brainpoolP256r1",
    "2.16.840.1.114027.80.8.1.25": "Composite-ML-DSA-65-Ed25519",
    "2.16.840.1.114027.80.8.1.26": "Composite-ML-DSA-87-ECDSA-P384",
    "2.16.840.1.114027.80.8.1.27": "Composite-ML-DSA-87-ECDSA-brainpoolP384r1",
    "2.16.840.1.114027.80.8.1.28": "Composite-ML-DSA-87-Ed448",
    "2.16.840.1.114027.80.8.1.29": "Composite-ML-DSA-87-RSA4096-PSS",
}

# Public key OIDs (for SPKI inspection)
PQC_PUBKEY_OIDS: dict[str, str] = {
    # ML-KEM — FIPS 203 (KEM; used in TLS, not in X.509 sig itself)
    "1.3.6.1.4.1.22554.5.6.1": "ML-KEM-512",
    "1.3.6.1.4.1.22554.5.6.2": "ML-KEM-768",
    "1.3.6.1.4.1.22554.5.6.3": "ML-KEM-1024",
    # ML-DSA public keys
    "1.3.6.1.4.1.2.267.12.4.4": "ML-DSA-44",
    "1.3.6.1.4.1.2.267.12.6.5": "ML-DSA-65",
    "1.3.6.1.4.1.2.267.12.8.7": "ML-DSA-87",
    # Falcon public keys
    "1.3.9999.3.6":  "Falcon-512",
    "1.3.9999.3.9":  "Falcon-1024",
}

# OIDs that appear in experimental/pilot deployments before final assignments
EXPERIMENTAL_PQC_OID_PREFIXES = ("1.3.9999.", "1.3.6.1.4.1.22554.")


@dataclass
class CTCertificate:
    """Represents one certificate entry from CT logs."""
    # Identity
    cert_id: Optional[int]              # crt.sh ID; None from other providers
    sha256_fingerprint: str
    domain: str                         # queried domain
    subject_cn: str
    issuer_cn: str
    issuer_org: str

    # Validity
    not_before: str
    not_after: str
    days_to_expiry: int

    # Crypto
    signature_algorithm_oid: str
    signature_algorithm_name: str
    pubkey_algorithm_oid: str
    pubkey_algorithm_name: str
    pubkey_size_bits: int

    # PQC classification
    is_pqc_signature: bool
    is_pqc_pubkey: bool
    is_hybrid: bool
    pqc_algorithms: list = field(default_factory=list)

    # Metadata
    sans: list = field(default_factory=list)
    log_entries: list = field(default_factory=list)   # CT log names
    first_seen: str = ""
    queried_at: str = ""

    @property
    def has_any_pqc(self) -> bool:
        return self.is_pqc_signature or self.is_pqc_pubkey

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class CTSummary:
    """Aggregated CT findings for one domain."""
    domain: str
    queried_at: str
    total_certs_found: int
    pqc_certs_found: int
    hybrid_certs_found: int
    classical_certs_found: int
    pqc_issuers: list = field(default_factory=list)
    pqc_algorithms_seen: list = field(default_factory=list)
    earliest_pqc_cert_date: Optional[str] = None
    latest_pqc_cert_date: Optional[str] = None
    certificates: list = field(default_factory=list)   # list of CTCertificate dicts
    error: Optional[str] = None      # the query failed; the counts mean nothing
    source: str = ""                 # provider that answered
    note: str = ""                   # why the answer may be incomplete
    inspected_certs: int = 0         # certificates whose algorithms were read

    def to_dict(self) -> dict:
        return asdict(self)


# ── Certificate parsing ───────────────────────────────────────────────────────

def _name_attr(name, oid) -> str:
    attrs = name.get_attributes_for_oid(oid)
    return str(attrs[0].value) if attrs else ""


def _parse_certificate(der: bytes) -> Optional[dict]:
    """Crypto facts of a DER (pre)certificate, or None when it cannot be read."""
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.x509.oid import NameOID

        cert = x509.load_der_x509_certificate(der)
        sig_oid = cert.signature_algorithm_oid.dotted_string
        pk_oid, pk_name, pk_bits = _inspect_pubkey(cert)
        try:
            san = cert.extensions.get_extension_for_class(
                x509.SubjectAlternativeName).value
            sans = [str(n.value) for n in san
                    if isinstance(n, (x509.DNSName, x509.IPAddress))]
        except Exception:
            sans = []
        return {
            "subject_cn":  _name_attr(cert.subject, NameOID.COMMON_NAME),
            "issuer_cn":   _name_attr(cert.issuer, NameOID.COMMON_NAME),
            "issuer_org":  _name_attr(cert.issuer, NameOID.ORGANIZATION_NAME),
            "not_before":  cert.not_valid_before_utc,
            "not_after":   cert.not_valid_after_utc,
            "signature_algorithm_oid":  sig_oid,
            "signature_algorithm_name": _resolve_sig_name(cert, sig_oid),
            "pubkey_algorithm_oid":     pk_oid,
            "pubkey_algorithm_name":    pk_name,
            "pubkey_size_bits":         pk_bits,
            "sans":                     sans,
            "sha256_fingerprint":       cert.fingerprint(hashes.SHA256()).hex(),
        }
    except Exception as e:
        logger.debug(f"Certificate parse error: {e}")
        return None


# Algorithm names of the Cert Spotter API → (OID, name). Only needed for Merkle
# Tree Certificates, which have no DER form there. "mtc_proof" is an inclusion
# proof, not a signature algorithm, so it is not classified as PQC by itself.
_API_ALGORITHMS = {
    "mldsa44":   ("2.16.840.1.101.3.4.3.17", "ML-DSA-44"),
    "mldsa65":   ("2.16.840.1.101.3.4.3.18", "ML-DSA-65"),
    "mldsa87":   ("2.16.840.1.101.3.4.3.19", "ML-DSA-87"),
    "rsa":       ("1.2.840.113549.1.1.1", "RSA"),
    "ecdsa":     ("1.2.840.10045.2.1", "ECDSA"),
    "mtc_proof": ("", "Merkle Tree Certificate proof"),
}
_API_CURVES = {"P-256": ("secp256r1", 256), "P-384": ("secp384r1", 384),
               "P-521": ("secp521r1", 521)}


def _facts_from_meta(i: dict) -> Optional[dict]:
    """Crypto facts of a Cert Spotter issuance that has no DER certificate."""
    try:
        when = [datetime.fromisoformat(str(i[k]).replace("Z", "+00:00"))
                for k in ("not_before", "not_after")]
        pub    = i.get("pubkey") or {}
        issuer = (i.get("issuer") or {}).get("name_attrs") or {}
        sans   = [str(n) for n in i.get("dns_names") or []]
        sig = str(i.get("signature_alg") or "unknown")
        key = str(pub.get("type") or "unknown")
        sig_oid, sig_name = _API_ALGORITHMS.get(sig, ("", sig))
        pk_oid, pk_name   = _API_ALGORITHMS.get(key, ("", key))
        bits = int(pub.get("bit_length") or 0)
        if pub.get("curve") in _API_CURVES:
            curve, bits = _API_CURVES[pub["curve"]]
            pk_name = f"ECDSA-{curve}"
        return {
            "subject_cn": sans[0] if sans else "",
            "issuer_cn":  str((issuer.get("common_name") or [""])[0]),
            "issuer_org": str((issuer.get("organization") or [""])[0]),
            "not_before": when[0], "not_after": when[1],
            "signature_algorithm_oid": sig_oid, "signature_algorithm_name": sig_name,
            "pubkey_algorithm_oid": pk_oid, "pubkey_algorithm_name": pk_name,
            "pubkey_size_bits": bits, "sans": sans,
            "sha256_fingerprint": str(i.get("cert_sha256") or "").lower(),
        }
    except (KeyError, IndexError, TypeError, ValueError, AttributeError) as e:
        logger.debug(f"CT issuance without DER not usable: {e}")
        return None


def _resolve_sig_name(cert, oid: str) -> str:
    """Human-readable signature algorithm name."""
    # Check PQC registry first
    if oid in PQC_SIGNATURE_OIDS:
        return PQC_SIGNATURE_OIDS[oid]

    # Fall back to classical name mapping
    _classical = {
        "1.2.840.113549.1.1.5":  "sha1WithRSAEncryption",
        "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
        "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
        "1.2.840.10045.4.3.2":   "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3":   "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4":   "ecdsa-with-SHA512",
        "1.3.101.112":           "Ed25519",
        "1.3.101.113":           "Ed448",
    }
    if oid in _classical:
        return _classical[oid]

    # Try the cryptography library name
    try:
        h = cert.signature_hash_algorithm
        return h.name.upper() if h else oid
    except Exception:
        return oid


def _inspect_pubkey(cert) -> tuple[str, str, int]:
    """(SPKI algorithm OID, name, key size) of the certificate's public key."""
    from scanner.cert_fields import key_info
    # Keys the installed cryptography package cannot load are named from the OID.
    name, bits, curve = key_info(cert)
    if curve:
        name = f"ECDSA-{curve}"
    try:
        oid = cert.public_key_algorithm_oid.dotted_string   # cryptography ≥ 43
    except AttributeError:
        oid = {"RSA": "1.2.840.113549.1.1.1", "ECDSA": "1.2.840.10045.2.1",
               "Ed25519": "1.3.101.112", "Ed448": "1.3.101.113",
               }.get(name.split("-")[0], "")
    return oid, PQC_PUBKEY_OIDS.get(oid, name), bits


# ── PQC classification ────────────────────────────────────────────────────────

def _classify_pqc(sig_oid: str, pk_oid: str) -> tuple[bool, bool, bool, list]:
    """
    Returns (is_pqc_sig, is_pqc_pk, is_hybrid, pqc_algorithm_names).
    """
    pqc_algos = []
    is_pqc_sig = sig_oid in PQC_SIGNATURE_OIDS
    is_pqc_pk  = pk_oid in PQC_PUBKEY_OIDS

    if is_pqc_sig:
        pqc_algos.append(PQC_SIGNATURE_OIDS[sig_oid])
    if is_pqc_pk and PQC_PUBKEY_OIDS[pk_oid] not in pqc_algos:
        pqc_algos.append(PQC_PUBKEY_OIDS[pk_oid])

    # Experimental OID prefix detection (catch pre-assignment deployments)
    for oid in (sig_oid, pk_oid):
        if any(oid.startswith(p) for p in EXPERIMENTAL_PQC_OID_PREFIXES):
            if oid not in PQC_SIGNATURE_OIDS and oid not in PQC_PUBKEY_OIDS:
                pqc_algos.append(f"Experimental-PQC:{oid}")
                is_pqc_sig = True  # treat as PQC

    # Hybrid: name contains "Composite" or both classical and PQC OIDs in same cert
    is_hybrid = "Composite" in " ".join(pqc_algos)

    return is_pqc_sig, is_pqc_pk, is_hybrid, pqc_algos


# ── Main public API ───────────────────────────────────────────────────────────

def monitor_domain(domain: str, cfg: dict = None, max_certs: int = None,
                   deadline: float = None) -> CTSummary:
    """
    Search CT logs for *domain* and classify each certificate for PQC usage.

    cfg         "ct" section of the configuration (providers, API keys, limits)
    max_certs   overrides cfg["max_certs"]
    deadline    time.monotonic() value after which no request is started
    """
    now = datetime.now(timezone.utc)
    summary = CTSummary(
        domain=normalise_domain(domain) or str(domain)[:253],
        queried_at=now.isoformat(),
        total_certs_found=0,
        pqc_certs_found=0,
        hybrid_certs_found=0,
        classical_certs_found=0,
    )
    try:
        found = search(domain, cfg, max_certs=max_certs, deadline=deadline)
    except CTError as exc:
        summary.error = str(exc)
        return summary

    summary.source = found.source
    summary.note   = found.note
    summary.total_certs_found = len(found.entries)

    certs: dict = {}
    for n, entry in enumerate(found.entries):
        facts = None
        if entry.der:
            facts = _parse_certificate(entry.der)
        elif entry.meta:
            facts = _facts_from_meta(entry.meta)
        if not facts:
            continue
        is_pqc_sig, is_pqc_pk, is_hybrid, pqc_algos = _classify_pqc(
            facts["signature_algorithm_oid"], facts["pubkey_algorithm_oid"])
        not_after = facts.pop("not_after")
        facts["subject_cn"] = facts["subject_cn"] or (entry.names or [""])[0]
        facts["sans"]       = facts["sans"] or entry.names
        facts["not_before"] = facts["not_before"].isoformat()
        certs[facts["sha256_fingerprint"] or n] = CTCertificate(
            cert_id=entry.cert_id, domain=summary.domain,
            not_after=not_after.isoformat(), days_to_expiry=(not_after - now).days,
            is_pqc_signature=is_pqc_sig, is_pqc_pubkey=is_pqc_pk,
            is_hybrid=is_hybrid, pqc_algorithms=pqc_algos,
            first_seen=entry.first_seen, queried_at=summary.queried_at, **facts)
    certs_out = list(certs.values())

    # Aggregate
    summary.inspected_certs    = len(certs_out)
    summary.certificates       = [c.to_dict() for c in certs_out]
    pqc_certs                  = [c for c in certs_out if c.has_any_pqc]
    summary.pqc_certs_found    = len(pqc_certs)
    summary.hybrid_certs_found = sum(1 for c in certs_out if c.is_hybrid)
    summary.classical_certs_found = len(certs_out) - len(pqc_certs)
    if pqc_certs:
        summary.pqc_issuers = sorted({c.issuer_cn for c in pqc_certs if c.issuer_cn})
        summary.pqc_algorithms_seen = sorted({
            a for c in pqc_certs for a in c.pqc_algorithms
        })
        dates = [c.not_before for c in pqc_certs]
        summary.earliest_pqc_cert_date = min(dates)
        summary.latest_pqc_cert_date   = max(dates)

    logger.info(
        f"CT monitor {summary.domain}: {summary.total_certs_found} certs from "
        f"{summary.source} ({summary.inspected_certs} inspected), "
        f"{summary.pqc_certs_found} PQC, {summary.hybrid_certs_found} hybrid"
        + (f" — {summary.note}" if summary.note else "")
    )
    return summary


def monitor_domains(domains: list[str], cfg: dict = None, max_certs: int = None,
                    budget_secs: float = None) -> list[CTSummary]:
    """
    Monitor a list of domains one after the other. With budget_secs, domains not
    reached in time are returned with an error instead of being left out.
    """
    deadline = time.monotonic() + budget_secs if budget_secs else None
    results = []
    for n, domain in enumerate(domains):
        if n:
            time.sleep(1)   # polite pause between domains
        results.append(monitor_domain(domain, cfg, max_certs, deadline))
    return results
