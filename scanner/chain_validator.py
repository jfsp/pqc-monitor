#!/usr/bin/env python3
"""
PQC-Monitor: Certificate Chain Validator
Extracts and analyses the full TLS certificate chain, scoring every
intermediate and root CA for key size, hash algorithm, and validity.

Unlike tls_probe.py which only captures the leaf certificate,
this module retrieves the complete chain AS SENT by the server:
  1. SSLSocket.get_unverified_chain() (public, DER bytes, Python 3.13+), or
     the private _sslobj.get_unverified_chain() (_ssl.Certificate objects,
     Python 3.10-3.12)
  2. Fallback: the leaf only (getpeercert(binary_form=True))
  3. Stores per-cert findings so the assessor can penalise weak CAs

Until 2026-10 the code called get_verified_chain() and then .public_bytes()
with a cryptography Encoding. On 3.13 the items are already bytes, so it hit
AttributeError and silently fell back to the leaf: intermediates and roots
were never analysed (HANDOVER 8.8 #4).

Chain findings that are detected:
  - Leaf cert      : key size, hash alg, expiry, self-signed, SAN coverage
  - Intermediate   : key size, hash alg, path-length constraint violations
  - Root CA        : known-weak roots (MD5/SHA-1 signed), key size
  - P-256 CA keys  : distrusted by browsers and Windows in 2027, also when the
                     CA certificate is not sent (see p256_ca_finding)
  - Chain ordering : detects chains sent out of order by the server
  - Chain gaps     : issuer/subject mismatches indicating incomplete chains
  - Pinning hints  : HPKP header (deprecated) or Expect-CT presence

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2024 PQC-Monitor Contributors
AI-assisted development: portions generated with Claude (Anthropic)
"""

from __future__ import annotations

import hashlib
import logging
import socket
import ssl
from dataclasses import dataclass, field, asdict
from datetime import date, datetime, timezone
from typing import Optional

from scanner import net
from scanner.cert_fields import (SIG_OID_NAMES, dn_string, has_embedded_scts,
                                 key_info, signature_hash, signature_name,
                                 signer_ec_bits)

logger = logging.getLogger(__name__)

try:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, ed448
    from cryptography.x509.oid import NameOID
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False


# ── Data structures ──────────────────────────────────────────────────────────

@dataclass
class CertNode:
    """Represents one certificate in the chain (leaf, intermediate, or root)."""
    position: int               # 0 = leaf, 1 = first intermediate, …, -1 = root
    role: str                   # "leaf" | "intermediate" | "root"
    subject_cn: str
    subject_dn: str             # full distinguished name
    issuer_cn: str
    issuer_dn: str
    not_before: str
    not_after: str
    days_to_expiry: int
    serial_number: str
    fingerprint_sha256: str
    key_type: str
    key_size_bits: int
    signature_algorithm: str    # human-readable, e.g. "sha256WithRSAEncryption"
    hash_algorithm: str         # e.g. "SHA-256"
    is_self_signed: bool
    is_ca: bool
    path_length_constraint: Optional[int]
    san_domains: list = field(default_factory=list)
    key_curve: str = ""         # EC curve name (secp384r1, ...); "" for non-EC keys
    signer_ec_bits: int = 0     # size of the ECDSA key that signed it; 0 = not ECDSA
    has_sct: Optional[bool] = None   # embedded SCTs; None in older blobs

    # Weakness flags (set by _classify_cert_node)
    weak_key: bool = False
    weak_hash: bool = False
    broken_hash: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ChainAnalysis:
    """Complete analysis result for one TLS service endpoint."""
    domain: str
    port: int
    timestamp: str
    success: bool
    error: Optional[str] = None

    chain_length: int = 0
    chain_complete: bool = False   # leaf → root with no gaps
    chain_ordered: bool = True     # server sent certs in correct order
    certs: list = field(default_factory=list)   # list of CertNode dicts

    # Aggregated findings
    has_weak_intermediate: bool = False
    has_broken_intermediate: bool = False
    has_weak_root: bool = False
    weakest_link_position: int = -1
    weakest_link_bits: int = 0          # raw key size of the weakest cert
    weakest_link_strength: int = 0      # its security strength (bits), see
                                        # security_strength(); 0 = unknown
    weakest_hash: str = ""
    root_ca: str = ""                   # CN of the trust anchor (sent or not)

    # HTTP security metadata (populated if HTTP headers are fetched)
    has_hsts: bool = False
    hsts_max_age: int = 0
    has_expect_ct: bool = False
    has_caa_record: bool = False

    def to_dict(self) -> dict:
        d = asdict(self)
        return d


# ── OID → human-readable signature algorithm ─────────────────────────────────
# One table for tls_probe and chain_validator (scanner/cert_fields.py).
_SIG_OID_MAP = SIG_OID_NAMES

# Ports whose HTTP headers (HSTS / Expect-CT) are fetched and assessed. A
# chain analysed on a mail or directory port has no HSTS to report.
HTTP_PORTS = (443, 8443)

_BROKEN_HASHES  = {"MD5", "MD4", "SHA-1", "SHA1"}
_WEAK_HASHES    = {"SHA-224"}
_WEAK_RSA_BITS  = 2048   # below this → weak
_BROKEN_RSA_BITS = 1024  # at or below → broken
_WEAK_ECC_BITS  = 224


# ── Certificate parsing ──────────────────────────────────────────────────────

_dn_string = dn_string        # "OID=value,OID=value"


def _parse_cert_node(cert_der: bytes, position: int) -> Optional[CertNode]:
    """Parse a DER certificate into a CertNode."""
    if not HAS_CRYPTO or not cert_der:
        return None
    try:
        cert = x509.load_der_x509_certificate(cert_der)

        def _cn(name_obj):
            try:
                return name_obj.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
            except Exception:
                return ""

        subject_cn = _cn(cert.subject)
        issuer_cn  = _cn(cert.issuer)
        is_self_signed = cert.subject == cert.issuer

        # Validity
        now = datetime.now(timezone.utc)
        not_before = cert.not_valid_before_utc.isoformat()
        not_after  = cert.not_valid_after_utc.isoformat()
        days_to_expiry = (cert.not_valid_after_utc - now).days

        # Serial / fingerprint
        serial_hex = hex(cert.serial_number)
        fp = hashlib.sha256(cert_der).hexdigest()

        # Signature algorithm
        sig_name = signature_name(cert)
        try:
            hash_obj = signature_hash(cert)
            hash_alg = hash_obj.name.upper() if hash_obj else ""
            # Normalise: sha256 → SHA-256
            if hash_alg and not hash_alg.startswith("SHA-"):
                hash_alg = hash_alg.replace("SHA", "SHA-").replace("MD", "MD")
        except Exception:
            hash_alg = ""

        # Public key (curve kept; ML-DSA etc. named from the SPKI OID)
        key_type, key_bits, key_curve = key_info(cert)

        # CA flag + path length
        is_ca = False
        path_len: Optional[int] = None
        try:
            bc = cert.extensions.get_extension_for_class(x509.BasicConstraints)
            is_ca    = bc.value.ca
            path_len = bc.value.path_length
        except x509.ExtensionNotFound:
            pass

        # SANs (leaf only)
        sans: list[str] = []
        try:
            san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            # str(): an IPAddress SAN's value is an ipaddress.IPv4Address /
            # IPv6Address object, which is not JSON-serialisable.
            sans = [str(n.value) for n in san_ext.value
                    if isinstance(n, (x509.DNSName, x509.IPAddress))]
        except x509.ExtensionNotFound:
            pass

        # Determine role
        if position == 0:
            role = "leaf"
        elif is_self_signed and is_ca:
            role = "root"
        else:
            role = "intermediate"

        node = CertNode(
            position=position,
            role=role,
            subject_cn=subject_cn,
            subject_dn=_dn_string(cert.subject),
            issuer_cn=issuer_cn,
            issuer_dn=_dn_string(cert.issuer),
            not_before=not_before,
            not_after=not_after,
            days_to_expiry=days_to_expiry,
            serial_number=serial_hex,
            fingerprint_sha256=fp,
            key_type=key_type,
            key_size_bits=key_bits,
            signature_algorithm=sig_name,
            hash_algorithm=hash_alg,
            is_self_signed=is_self_signed,
            is_ca=is_ca,
            path_length_constraint=path_len,
            san_domains=sans,
            key_curve=key_curve,
            signer_ec_bits=signer_ec_bits(cert),
            has_sct=has_embedded_scts(cert),
        )
        _classify_cert_node(node)
        return node

    except Exception as e:
        logger.debug(f"parse_cert_node error pos={position}: {e}")
        return None


def _classify_cert_node(node: CertNode):
    """Set weak_key / weak_hash / broken_hash flags on a CertNode in-place."""
    h = node.hash_algorithm.upper()
    node.broken_hash = h in _BROKEN_HASHES
    node.weak_hash   = h in _WEAK_HASHES

    if node.key_type == "RSA":
        node.weak_key = node.key_size_bits < _WEAK_RSA_BITS
    elif node.key_type in ("ECDSA", "EC"):
        node.weak_key = node.key_size_bits < _WEAK_ECC_BITS


def security_strength(key_type: str, bits: int) -> int:
    """
    Classical security strength (bits) of a certificate key, after NIST
    SP 800-57 Part 1 Table 2: RSA/DSA 1024 → 80, 2048 → 112, 3072 → 128,
    7680 → 192, 15360 → 256; EC → half the field size; Ed25519 → 128,
    Ed448 → 224. 0 when unknown. Used to find the weakest link of a chain
    that mixes RSA and ECDSA (raw key sizes are not comparable: P-256 is
    stronger than RSA-2048).
    """
    kt = (key_type or "").upper()
    try:
        bits = int(bits or 0)
    except (TypeError, ValueError):
        bits = 0
    if kt in ("RSA", "DSA"):
        for floor, strength in ((15360, 256), (7680, 192), (3072, 128),
                                (2048, 112), (1024, 80)):
            if bits >= floor:
                return strength
        return 40 if bits > 0 else 0
    if kt in ("ECDSA", "EC"):
        return bits // 2
    if kt == "ED25519":
        return 128
    if kt == "ED448":
        return 224
    return 0


def weakest_strength(chain: dict) -> int:
    """
    Security strength of the weakest non-root certificate of a stored
    ChainAnalysis dict. Blobs written before 2026-10 have no
    weakest_link_strength; derive it from their certs.
    """
    if not isinstance(chain, dict):
        return 0
    if chain.get("weakest_link_strength"):
        return int(chain["weakest_link_strength"])
    vals = [security_strength(c.get("key_type"), c.get("key_size_bits"))
            for c in (chain.get("certs") or [])
            if isinstance(c, dict) and c.get("role") != "root"]
    vals = [v for v in vals if v > 0]
    return min(vals) if vals else 0


# ── P-256 CA keys ─────────────────────────────────────────────────────────────

# Windows removes P-256 roots (Microsoft Trusted Root Program, 2026-12-04).
P256_ROOT_DISTRUST = date(2027, 2, 23)
# Chrome, Edge, Firefox and Apple reject chains with any P-256 CA key, and Google
# Trust Services plans to revoke its P-256 intermediates (Mozilla bug 2104141).
P256_CA_DISTRUST = date(2027, 3, 15)


def _today() -> date:
    return datetime.now(timezone.utc).date()


def _is_p256_key(cert: dict) -> bool:
    if cert.get("key_curve"):
        return cert["key_curve"] == "secp256r1"
    # blobs written before the curve was stored
    return cert.get("key_type") in ("ECDSA", "EC") and cert.get("key_size_bits") == 256


def p256_ca_finding(certs: list) -> Optional[dict]:
    """
    One finding for the ECDSA P-256 CA keys above the server certificate, or None.
    *certs* are CertNode dicts as sent, leaf first. Only the leaf's own path is
    followed. An issuer that was not sent is judged by the signature it made.

    Severity: high, then critical from the date the CA stops being trusted (P-256
    root 2027-02-23, any other P-256 CA 2027-03-15). Low without embedded SCTs:
    that is most likely a private CA, which those dates do not cover.
    """
    certs = [c for c in certs or [] if isinstance(c, dict)]
    if not certs or certs[0].get("role") != "leaf":
        return None
    path, names, root = [certs[0]], [], False
    while not path[-1].get("is_self_signed"):
        cert = path[-1]
        issuer = next((c for c in certs if c not in path
                       and c.get("subject_dn") == cert.get("issuer_dn")), None)
        if issuer is None:
            if cert.get("signer_ec_bits") == 256:
                names.append(f"{(cert.get('issuer_cn') or 'unnamed CA')[:64]} (not sent)")
                root = root or len(path) > 1      # above an intermediate
            break
        path.append(issuer)
        if _is_p256_key(issuer):
            names.append((issuer.get("subject_cn") or "unnamed CA")[:64])
            root = root or bool(issuer.get("is_self_signed"))
    if not names:
        return None

    finding = {
        "category": "chain",
        "message": f"Certificate issued under an ECDSA P-256 CA key: {', '.join(names)}",
        "guideline": "all",
    }
    if certs[0].get("has_sct") is False:
        finding["severity"] = "low"
        finding["recommendation"] = (
            "The certificate has no embedded SCTs, so the CA is probably private and "
            "the 2027 browser and Windows dates do not apply. If it is a public CA, "
            "replace the certificate before 2027-02-23. Plan P-384 or RSA-3072+ CA keys: "
            "NIST disallows new P-256 signatures after 2027-12-31, in private PKIs too.")
    else:
        due = P256_ROOT_DISTRUST if root else P256_CA_DISTRUST
        finding["severity"] = "critical" if _today() >= due else "high"
        finding["recommendation"] = (
            "Replace the certificate with one issued under RSA or ECDSA P-384 CA keys, "
            "and check that automatic renewal uses the new CA. Windows stops trusting "
            "P-256 roots on 2027-02-23. Chrome, Edge, Firefox and Apple reject any "
            "P-256 CA key from 2027-03-15, when Google Trust Services also plans to "
            "revoke its P-256 intermediates. The server's own key is not affected.")
    return finding


# ── Chain extraction ──────────────────────────────────────────────────────────

def _peer_chain_der(tls_sock) -> list[bytes]:
    """
    Certificates exactly as the server sent them (leaf first), DER-encoded.
    Python 3.13+: SSLSocket.get_unverified_chain() → list[bytes].
    Python 3.10-3.12: SSLSocket._sslobj.get_unverified_chain() →
    list[_ssl.Certificate]. The unverified chain is used on purpose: with
    CERT_NONE nothing is verified anyway, and the order and completeness of
    what the server sends is what is being assessed.
    """
    fn = getattr(tls_sock, "get_unverified_chain", None)
    if fn is None:
        fn = getattr(getattr(tls_sock, "_sslobj", None), "get_unverified_chain", None)
    if fn is None:
        return []
    try:
        chain = fn() or []
    except Exception as e:
        logger.debug(f"get_unverified_chain failed: {e}")
        return []
    out: list[bytes] = []
    for c in chain:
        if isinstance(c, (bytes, bytearray)):
            out.append(bytes(c))
        elif hasattr(c, "public_bytes"):
            try:
                import _ssl
                out.append(c.public_bytes(_ssl.ENCODING_DER))
            except Exception as e:
                logger.debug(f"chain cert to DER failed: {e}")
                return []
    return out


def _extract_chain_ssl(domain: str, port: int,
                        timeout: int) -> Optional[list[bytes]]:
    """
    Extract the certificate chain as sent by the server.
    Returns list of DER bytes (leaf first) or None on failure.
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode    = ssl.CERT_NONE

    try:
        with net.create_connection((domain, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as tls_sock:
                chain = _peer_chain_der(tls_sock)
                if chain:
                    return chain
                # Fallback: at least get the leaf
                leaf_der = tls_sock.getpeercert(binary_form=True)
                return [leaf_der] if leaf_der else None

    except Exception as e:
        logger.debug(f"_extract_chain_ssl {domain}:{port}: {e}")
        return None


def _issued_by(child: CertNode, parent: CertNode) -> bool:
    """Name chaining: child's issuer DN is parent's subject DN (CN fallback)."""
    if child.issuer_dn and child.issuer_dn == parent.subject_dn:
        return True
    return bool(child.issuer_cn) and child.issuer_cn == parent.subject_cn


def _check_chain_continuity(nodes: list[CertNode]) -> tuple[bool, bool]:
    """
    Returns (chain_complete, chain_ordered).
    chain_complete: every certificate sent is reachable from the leaf by
                    following issuer → subject links (no unconnected
                    certificate, i.e. no missing intermediate between them).
    chain_ordered:  each certificate is issued by the next one in the order
                    sent. Only meaningful (and only False) for complete chains.
    A single certificate is reported complete: a leaf sent without its
    intermediate cannot be told apart from a leaf issued by a root here.
    """
    if len(nodes) <= 1:
        return True, True

    reached = {0}
    frontier = [0]
    while frontier:
        i = frontier.pop()
        if nodes[i].is_self_signed:
            continue
        for j, cand in enumerate(nodes):
            if j not in reached and _issued_by(nodes[i], cand):
                reached.add(j)
                frontier.append(j)
    complete = len(reached) == len(nodes)
    ordered = all(_issued_by(nodes[i], nodes[i + 1]) for i in range(len(nodes) - 1))
    return complete, (ordered if complete else True)


def _aggregate(result: ChainAnalysis, nodes: list[CertNode]):
    """Chain-level flags from the parsed nodes (in place)."""
    # Ensure last cert is classified as root if self-signed
    if nodes and nodes[-1].is_self_signed:
        nodes[-1].role = "root"

    result.certs = [n.to_dict() for n in nodes]
    result.chain_complete, result.chain_ordered = _check_chain_continuity(nodes)

    if nodes:
        top = nodes[-1]
        result.root_ca = top.subject_cn if top.is_self_signed else top.issuer_cn

    weakest = None
    for node in nodes:
        # The signature on a self-signed trust anchor is never verified, so
        # its hash (often SHA-1 on old roots) is not a weakness. Its key is.
        anchor = node.is_self_signed and node.role == "root"
        if node.broken_hash and node.role != "leaf" and not anchor:
            result.has_broken_intermediate = True
        if node.weak_hash and node.role != "leaf" and not anchor:
            result.has_weak_intermediate = True
        if node.role == "root" and (node.weak_key or (node.broken_hash and not anchor)):
            result.has_weak_root = True
        # Weakest key in chain (excluding root — we can't control it),
        # compared by security strength, not raw key size.
        if node.role != "root" and node.key_size_bits > 0:
            strength = security_strength(node.key_type, node.key_size_bits)
            if strength and (weakest is None or strength < weakest):
                weakest = strength
                result.weakest_link_position = node.position
                result.weakest_link_bits     = node.key_size_bits
                result.weakest_link_strength = strength
        if node.broken_hash and not anchor:
            result.weakest_hash = node.hash_algorithm


def _fetch_http_security_headers(domain: str, port: int = 443,
                                  timeout: int = 8) -> dict:
    """
    Make a HEAD request to collect security-relevant HTTP headers.
    Returns dict with hsts, hsts_max_age, expect_ct keys.
    """
    result = {"has_hsts": False, "hsts_max_age": 0, "has_expect_ct": False}
    try:
        from scanner.net import https_head      # bounded in time
        # follow redirects on the same host: "/" often redirects without
        # the header, the page it redirects to carries it
        headers = https_head(domain, port, timeout, "PQCMonitor/1.0",
                             follow_same_host=3)

        hsts = headers.get("strict-transport-security", "")
        if hsts:
            result["has_hsts"] = True
            for part in hsts.split(";"):
                part = part.strip()
                if part.lower().startswith("max-age="):
                    try:
                        result["hsts_max_age"] = int(part.split("=", 1)[1].strip())
                    except ValueError:
                        pass

        result["has_expect_ct"] = "expect-ct" in headers
    except Exception as e:
        logger.debug(f"HTTP header fetch {domain}:{port}: {e}")
    return result


def _check_caa(domain: str) -> bool:
    """Check whether the domain has DNS CAA records (passive DNS query)."""
    try:
        import dns.resolver
        dns.resolver.resolve(domain, "CAA")
        return True
    except Exception:
        return False


# ── Public API ────────────────────────────────────────────────────────────────

def analyse_chain(domain: str, port: int = 443,
                  timeout: int = 10,
                  check_http_headers: bool = True,
                  check_caa: bool = True) -> ChainAnalysis:
    """
    Perform a full certificate chain analysis for domain:port.

    Parameters
    ----------
    domain              Target hostname
    port                TCP port (default 443)
    timeout             Connection timeout in seconds
    check_http_headers  Fetch HTTPS HEAD to collect HSTS / Expect-CT
    check_caa           Query DNS for CAA record presence

    Returns
    -------
    ChainAnalysis dataclass
    """
    ts = datetime.now(timezone.utc).isoformat()
    result = ChainAnalysis(domain=domain, port=port, timestamp=ts, success=False)

    chain_ders = _extract_chain_ssl(domain, port, timeout)
    if not chain_ders:
        result.error = "chain_extraction_failed"
        return result

    result.success      = True
    result.chain_length = len(chain_ders)

    # Parse each cert
    nodes: list[CertNode] = []
    for i, der in enumerate(chain_ders):
        node = _parse_cert_node(der, i)
        if node:
            nodes.append(node)

    _aggregate(result, nodes)

    # HTTP security headers
    if check_http_headers and port in HTTP_PORTS:
        http_meta = _fetch_http_security_headers(domain, port, timeout)
        result.has_hsts     = http_meta["has_hsts"]
        result.hsts_max_age = http_meta["hsts_max_age"]
        result.has_expect_ct = http_meta["has_expect_ct"]

    # CAA records
    if check_caa:
        result.has_caa_record = _check_caa(domain)

    logger.debug(
        f"Chain {domain}:{port} length={result.chain_length} "
        f"complete={result.chain_complete} weak_int={result.has_weak_intermediate}"
    )
    return result


def chain_findings(analysis: ChainAnalysis) -> list[dict]:
    """
    Convert a ChainAnalysis into a list of Finding-compatible dicts
    that the CryptoAssessor can ingest alongside its own findings.
    """
    findings = []

    if not analysis.success:
        return findings

    if not analysis.chain_complete:
        findings.append({
            "severity": "high",
            "category": "chain",
            "message": "Incomplete certificate chain: issuer/subject gap detected",
            "guideline": "all",
            "recommendation": "Configure server to send the full chain including all intermediates",
        })

    if not analysis.chain_ordered:
        findings.append({
            "severity": "low",
            "category": "chain",
            "message": "Certificate chain sent out of order by server",
            "guideline": "all",
            "recommendation": "Reorder chain so leaf is first and root/intermediates follow",
        })

    p256 = p256_ca_finding(analysis.certs)
    if p256:
        findings.append(p256)

    for cert in analysis.certs:
        role = cert.get("role", "")
        cn   = cert.get("subject_cn", "?")
        pos  = cert.get("position", 0)

        if cert.get("broken_hash") and role != "leaf" and not (
                role == "root" and cert.get("is_self_signed")):
            findings.append({
                "severity": "critical",
                "category": "chain",
                "message": f"Intermediate/root CA uses broken hash: "
                           f"{cert.get('hash_algorithm','')} ({cn})",
                "guideline": "nist_800_131a",
                "recommendation": "The CA must reissue with SHA-256 or stronger. "
                                  "Consider switching to a CA with modern infrastructure.",
            })

        if cert.get("weak_key") and role == "intermediate":
            findings.append({
                "severity": "high",
                "category": "chain",
                "message": f"Intermediate CA has weak key: "
                           f"{cert.get('key_type','')} {cert.get('key_size_bits',0)} bits ({cn})",
                "guideline": "bsi_tr02102",
                "recommendation": "Intermediate CA key is below recommended minimum. "
                                  "The CA should reissue with a stronger key.",
            })

        if cert.get("days_to_expiry", 999) < 0 and role == "intermediate":
            findings.append({
                "severity": "critical",
                "category": "chain",
                "message": f"Intermediate CA certificate is EXPIRED ({cn})",
                "guideline": "all",
                "recommendation": "Server is presenting an expired intermediate. "
                                  "Update to the CA's current intermediate certificate.",
            })

        if role == "leaf" and cert.get("days_to_expiry", 999) < 14:
            # Very soon — supplement the main cert expiry finding
            findings.append({
                "severity": "critical",
                "category": "chain",
                "message": f"Leaf certificate expires in {cert.get('days_to_expiry')} days",
                "guideline": "all",
                "recommendation": "Renew the leaf certificate immediately.",
            })

    if analysis.has_weak_root:
        findings.append({
            "severity": "high",
            "category": "chain",
            "message": "Root CA certificate uses weak/broken hash or key size",
            "guideline": "nist_800_131a",
            "recommendation": "Transition to a CA whose root uses SHA-256+ and RSA-4096 or ECDSA P-384.",
        })

    if analysis.port not in HTTP_PORTS:
        pass                      # HSTS does not apply (mail / LDAP / ...)
    elif not analysis.has_hsts and analysis.success:
        findings.append({
            "severity": "medium",
            "category": "chain",
            "message": "HTTP Strict Transport Security (HSTS) header not present",
            "guideline": "all",
            "recommendation": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload'",
        })
    elif analysis.has_hsts and analysis.hsts_max_age < 15552000:  # 180 days
        findings.append({
            "severity": "low",
            "category": "chain",
            "message": f"HSTS max-age too short: {analysis.hsts_max_age}s (recommended ≥ 15552000s)",
            "guideline": "all",
            "recommendation": "Increase HSTS max-age to at least 180 days (15552000 seconds).",
        })

    if not analysis.has_caa_record:
        findings.append({
            "severity": "low",
            "category": "chain",
            "message": "No DNS CAA record found — any CA can issue for this domain",
            "guideline": "all",
            "recommendation": "Add CAA records to restrict which CAs may issue certificates.",
        })

    return findings
