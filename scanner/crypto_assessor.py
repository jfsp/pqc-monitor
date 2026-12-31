#!/usr/bin/env python3
"""
PQC-Monitor: Crypto Assessment Engine
Evaluates TLS probe results against versioned guidelines and produces
a PQC readiness score with detailed findings.

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2024 PQC-Monitor Contributors
AI-assisted development: portions generated with Claude (Anthropic)
"""

import json
import logging
import os
from typing import Optional
from dataclasses import dataclass, asdict, field

from scanner.chain_validator import p256_ca_finding, weakest_strength, HTTP_PORTS

logger = logging.getLogger(__name__)

try:
    from scanner.cipher_enum import _OPENSSL_TO_IANA
except ImportError:  # stand-alone / relative execution
    try:
        from cipher_enum import _OPENSSL_TO_IANA
    except ImportError:
        _OPENSSL_TO_IANA = {}

GUIDELINES_DIR = os.path.join(os.path.dirname(__file__), "..", "guidelines")
DEFAULT_GUIDELINES = ["nist_800_131a", "bsi_tr02102", "ccn_stic_221", "anssi_pg_083"]

# PQC readiness levels
LEVEL_CRITICAL = "critical"   # 0-25
LEVEL_WEAK     = "weak"       # 26-50
LEVEL_MODERATE = "moderate"   # 51-75
LEVEL_READY    = "ready"      # 76-100
LEVEL_NA       = "na"         # no TLS service — not applicable


# Score contribution of a PQC group that is offered but not selected for a
# browser's ClientHello: lower than PQC in use (95), higher than none (30).
SCORE_PQC_NOT_SELECTED = 60

# Highest score without post-quantum key exchange: the top of "moderate".
# Classical crypto alone, however strong, is not "ready".
MAX_SCORE_WITHOUT_PQC = 75

# Highest score once the certificate's P-256 CA key is no longer trusted: the top
# of "weak". Clients reject the certificate, whatever the rest of the setup.
MAX_SCORE_P256_CA_DISTRUSTED = 50


def score_to_level(score: int) -> str:
    if score <= 25:   return LEVEL_CRITICAL
    if score <= 50:   return LEVEL_WEAK
    if score <= 75:   return LEVEL_MODERATE
    return LEVEL_READY


@dataclass
class Finding:
    severity: str        # critical / high / medium / low / info
    category: str        # tls_version / cipher / key_size / hash / certificate / pqc
    message: str
    guideline: str       # which guideline triggered this
    recommendation: str = ""
    ciphers: list = field(default_factory=list)  # named suites (cipher_enum findings)


@dataclass
class DomainAssessment:
    domain: str
    scan_timestamp: str
    assessment_timestamp: str
    guidelines_used: list = field(default_factory=list)
    score: int = 0
    level: str = ""
    findings: list = field(default_factory=list)
    services_assessed: int = 0
    tls_versions_found: list = field(default_factory=list)
    cipher_suites_found: list = field(default_factory=list)
    key_types_found: list = field(default_factory=list)
    has_pqc: bool = False
    pqc_groups: list = field(default_factory=list)   # PQC KEX groups (e.g. X25519MLKEM768)
    offered_groups: list = field(default_factory=list)  # all KEX groups the server offers
    pqc_grading_basis: str = "negotiated"            # "offered" (authoritative) | "negotiated"
    pqc_hybrid_only: bool = False                    # all offered PQC is hybrid (preferred)
    certificate_expiry_days: Optional[int] = None
    errors: list = field(default_factory=list)
    # CDN context
    cdn_name: str = ""
    cdn_slug: str = ""
    cdn_pqc_support: str = ""
    # Service type tag (T2-1)
    service_type: Optional[str] = None

    def to_dict(self):
        d = asdict(self)
        d['findings'] = [asdict(f) if isinstance(f, Finding) else f for f in self.findings]
        return d


class CryptoAssessor:
    """
    Loads guideline JSON files and assesses scan results against them.
    Designed for re-assessment: pass new scan data OR existing scan data
    with updated guidelines.
    """

    def __init__(self, guideline_ids: list = None, guidelines_dir: str = None):
        self.guidelines_dir = guidelines_dir or GUIDELINES_DIR
        self.guidelines = {}
        active = guideline_ids or DEFAULT_GUIDELINES
        for gid in active:
            self._load_guideline(gid)

    def _load_guideline(self, gid: str):
        path = os.path.join(self.guidelines_dir, f"{gid}.json")
        try:
            with open(path) as f:
                self.guidelines[gid] = json.load(f)
            logger.debug(f"Loaded guideline: {gid} v{self.guidelines[gid].get('version','?')}")
        except FileNotFoundError:
            logger.warning(f"Guideline file not found: {path}")
        except json.JSONDecodeError as e:
            logger.error(f"Invalid JSON in {path}: {e}")

    def assess_domain(self, domain: str, scan_results: list,
                      assessment_ts: str = None,
                      chain_analysis: dict = None,
                      cipher_enum: dict = None,
                      cdn_result: dict = None,
                      group_enum: dict = None,
                      extra_findings: list = None,
                      service_type: str = None) -> DomainAssessment:
        """
        Assess a domain given per-port scan results plus optional enrichment data.

        scan_results    : list of dicts from TLSProbeResult.to_dict()
        chain_analysis  : ChainAnalysis.to_dict() from chain_validator
        cipher_enum     : CipherEnumResult.to_dict() from cipher_enum
        cdn_result      : CDNDetectionResult.to_dict() from cdn_detector
        group_enum      : GroupEnumResult.to_dict() from group_enum — the
                          AUTHORITATIVE source for PQC grading (offered groups).
        extra_findings  : pre-computed Finding dicts to merge in
        """
        from datetime import datetime, timezone
        if not assessment_ts:
            assessment_ts = datetime.now(timezone.utc).isoformat()

        scan_ts = scan_results[0].get("timestamp", "") if scan_results else ""
        assessment = DomainAssessment(
            domain=domain,
            scan_timestamp=scan_ts,
            assessment_timestamp=assessment_ts,
            guidelines_used=list(self.guidelines.keys()),
            service_type=service_type,
        )

        if not scan_results:
            assessment.errors.append("No scan data available")
            assessment.score = 0
            assessment.level = LEVEL_NA
            return assessment

        findings = []
        scores = []

        any_success = False
        for svc in scan_results:
            if not svc.get("success") and svc.get("source") != "shodan":
                if svc.get("error"):
                    assessment.errors.append(
                        f"Port {svc.get('port','?')}: {svc['error']}"
                    )
                continue
            any_success = True

            assessment.services_assessed += 1

            tls_ver = svc.get("tls_version", "")
            if tls_ver and tls_ver not in assessment.tls_versions_found:
                assessment.tls_versions_found.append(tls_ver)
            tls_score, tls_findings = self._assess_tls_version(tls_ver)
            scores.append(tls_score)
            findings.extend(tls_findings)

            cipher = svc.get("cipher_suite", "")
            cipher = _OPENSSL_TO_IANA.get(cipher, cipher)  # normalise to IANA
            if cipher and cipher not in assessment.cipher_suites_found:
                assessment.cipher_suites_found.append(cipher)
            cipher_score, cipher_findings = self._assess_cipher(cipher)
            scores.append(cipher_score)
            findings.extend(cipher_findings)

            cert = svc.get("certificate") or {}
            if cert:
                key_type = cert.get("key_type", "")
                if key_type and key_type not in assessment.key_types_found:
                    assessment.key_types_found.append(key_type)
                cert_score, cert_findings = self._assess_certificate(cert)
                scores.append(cert_score)
                findings.extend(cert_findings)
                if cert.get("days_to_expiry") is not None:
                    assessment.certificate_expiry_days = cert["days_to_expiry"]

            # NEGOTIATED PQC — fallback only. Depends on our client's group list,
            # so it can under-report a server that offers PQC. Superseded below
            # by group_enum (offered) whenever that data is available.
            if svc.get("has_pqc_kem") or svc.get("has_pqc_sig") or svc.get("has_pqc"):
                assessment.has_pqc = True
                grp = svc.get("key_group") or ""
                if grp and grp not in assessment.pqc_groups:
                    assessment.pqc_groups.append(grp)

        # ── PQC grading: OFFERED groups are authoritative ──────────
        # A server is PQC-ready if it OFFERS a PQC group, regardless of what any
        # particular client negotiates. Different browsers negotiate differently,
        # so the negotiated group is not a stable property of the server.
        if group_enum and group_enum.get("success"):
            assessment.pqc_grading_basis = "offered"
            assessment.offered_groups = list(group_enum.get("offered_groups") or [])
            assessment.has_pqc = bool(group_enum.get("has_pqc_kem"))
            assessment.pqc_groups = list(group_enum.get("pqc_groups") or [])
            assessment.pqc_hybrid_only = bool(group_enum.get("hybrid_only"))

        # ── Chain analysis score adjustment ───────────────────────
        if chain_analysis:
            chain_score, chain_penalty_findings = self._assess_chain(chain_analysis)
            scores.append(chain_score)
            findings.extend(chain_penalty_findings)

        # No service completed a TLS handshake (all connections failed /
        # refused / timed out). This is "no reachable TLS", identical to
        # having no scan data at all — return na rather than scoring the
        # domain purely on the PQC penalty (which would mislabel a host with
        # no TLS as "weak / 30"). Matters especially for re-assessment, which
        # replays stored failed scans through this method.
        if not any_success:
            assessment.errors.append("No reachable TLS service")
            assessment.score = 0
            assessment.level = LEVEL_NA
            assessment.findings = []
            return assessment

        # ── Cipher enumeration score adjustment ───────────────────
        if cipher_enum:
            enum_score, enum_penalty_findings = self._assess_cipher_enum(cipher_enum)
            scores.append(enum_score)
            findings.extend(enum_penalty_findings)

            # Merge the FULL enumerated cipher set (IANA names) so the
            # assessment record reflects everything the server accepts,
            # not just the single passively-negotiated suite per service.
            for c in cipher_enum.get("supported_ciphers", []) or []:
                if not isinstance(c, dict):
                    continue
                name = c.get("iana_name") or c.get("openssl_name")
                if name and name not in assessment.cipher_suites_found:
                    assessment.cipher_suites_found.append(name)
                ver = c.get("tls_version")
                if ver and ver not in assessment.tls_versions_found:
                    assessment.tls_versions_found.append(ver)

        # ── CDN context ───────────────────────────────────────────
        if cdn_result and cdn_result.get("detected"):
            assessment.cdn_name     = cdn_result.get("cdn_name", "")
            assessment.cdn_slug     = cdn_result.get("cdn_slug", "")
            assessment.cdn_pqc_support = cdn_result.get("pqc_support", "unknown")

        # ── Inject pre-computed extra findings ────────────────────
        if extra_findings:
            for f in extra_findings:
                if isinstance(f, dict):
                    findings.append(Finding(
                        severity=f.get("severity", "info"),
                        category=f.get("category", ""),
                        message=f.get("message", ""),
                        guideline=f.get("guideline", "all"),
                        recommendation=f.get("recommendation", ""),
                        ciphers=f.get("ciphers", []) or [],
                    ))

        # PQC bonus / penalty. PQC that the server offers but never selects
        # for a browser's ClientHello (group_enum.pqc_selected False, see
        # group_enum.probe_browser_selection) protects no browser traffic: it
        # scores between "used" (95) and "not offered" (30). Blobs without the
        # field (scanned before it existed) keep 95.
        not_selected = bool(
            assessment.has_pqc and assessment.pqc_grading_basis == "offered"
            and group_enum and group_enum.get("pqc_selected") is False)
        if assessment.has_pqc:
            scores.append(SCORE_PQC_NOT_SELECTED if not_selected else 95)
            grps = ", ".join(assessment.pqc_groups) or "detected"
            if assessment.pqc_grading_basis == "offered":
                msg = f"Server offers post-quantum key exchange: {grps}"
            else:
                msg = f"PQC key exchange negotiated: {grps}"
            findings.append(Finding(
                severity="info", category="pqc",
                message=msg,
                guideline="all",
                recommendation="Verify PQC implementation follows NIST FIPS 203/204/205"
            ))
            if not_selected:
                bg = str(group_enum.get("browser_group") or "a classical group")
                order = group_enum.get("server_group_order")
                why = (" (the server applies its own group order)" if order is True
                       else " (the server follows the client's order)" if order is False
                       else "")
                findings.append(Finding(
                    severity="medium", category="pqc",
                    message=(f"Server offers {grps} but selects {bg} for a browser's "
                             f"ClientHello{why}: browsers do not use post-quantum "
                             f"key exchange with it"),
                    guideline="all",
                    recommendation=("Rank the hybrid ML-KEM group (X25519MLKEM768) ahead "
                                    "of the classical groups in the server's TLS group "
                                    "preference, then verify with a current browser or "
                                    "testssl.sh"),
                ))
            if assessment.pqc_grading_basis == "offered" and not assessment.pqc_hybrid_only:
                findings.append(Finding(
                    severity="low", category="pqc",
                    message="Server offers pure (non-hybrid) ML-KEM key exchange",
                    guideline="all",
                    recommendation="Prefer hybrid groups (e.g. X25519MLKEM768) so the "
                                   "exchange stays secure if either primitive is broken"
                ))
        else:
            scores.append(30)
            if assessment.pqc_grading_basis == "offered":
                msg = ("Server offers no post-quantum key-exchange group "
                       "(harvest-now-decrypt-later exposure)")
            else:
                msg = ("No Post-Quantum Cryptography algorithms detected "
                       "(negotiated-only check — server may still offer PQC)")
            findings.append(Finding(
                severity="medium", category="pqc",
                message=msg,
                guideline="all",
                recommendation="Enable hybrid ML-KEM key exchange (RFC 10024, FIPS 203) as "
                               "soon as possible and plan ML-DSA (FIPS 204) certificates. "
                               "Until then prefer P-384 to 256-bit curves (NIST, BSI, ANSSI)"
            ))

        # Certificate expiry warning
        if assessment.certificate_expiry_days is not None:
            if assessment.certificate_expiry_days < 0:
                findings.append(Finding(
                    severity="critical", category="certificate",
                    message=f"Certificate EXPIRED {abs(assessment.certificate_expiry_days)} days ago",
                    guideline="all", recommendation="Renew certificate immediately"
                ))
                scores.append(0)
            elif assessment.certificate_expiry_days < 30:
                findings.append(Finding(
                    severity="high", category="certificate",
                    message=f"Certificate expires in {assessment.certificate_expiry_days} days",
                    guideline="all", recommendation="Renew certificate urgently"
                ))

        # Deduplicate by message. The finding kept names every guideline that
        # raised it, not only the first one loaded.
        seen: dict[str, Finding] = {}
        for f in findings:
            first = seen.setdefault(f.message, f)
            if f.guideline not in first.guideline.split(", "):
                first.guideline += f", {f.guideline}"
        deduped = list(seen.values())

        assessment.findings = deduped
        assessment.score = int(sum(scores) / len(scores)) if scores else 0
        assessment.score = max(0, min(100, assessment.score))
        if not assessment.has_pqc:
            assessment.score = min(assessment.score, MAX_SCORE_WITHOUT_PQC)
        p256 = p256_ca_finding((chain_analysis or {}).get("certs"))
        if p256 and p256["severity"] == "critical":
            assessment.score = min(assessment.score, MAX_SCORE_P256_CA_DISTRUSTED)
        assessment.level = score_to_level(assessment.score)

        return assessment

    def _assess_tls_version(self, tls_version: str) -> tuple[int, list]:
        findings = []
        scores = []

        for gid, guideline in self.guidelines.items():
            tls_rules = guideline.get("tls_versions", {})
            rule = tls_rules.get(tls_version)
            if not rule:
                # Unknown / not listed → treat as acceptable
                scores.append(60)
                continue

            status = rule.get("status", "")
            score = rule.get("score", 50)
            scores.append(score)

            if status == "disallowed":
                findings.append(Finding(
                    severity="critical",
                    category="tls_version",
                    message=f"Disallowed TLS version in use: {tls_version}",
                    guideline=gid,
                    recommendation="Disable TLS 1.0/1.1 and SSLv2/SSLv3 immediately. "
                                   "Enable TLS 1.3 only."
                ))
            elif status == "deprecated":
                findings.append(Finding(
                    severity="high",
                    category="tls_version",
                    message=f"Deprecated TLS version: {tls_version}",
                    guideline=gid,
                    recommendation="Migrate to TLS 1.3. Disable TLS 1.1."
                ))

        return (int(sum(scores)/len(scores)) if scores else 50), findings

    def _assess_cipher(self, cipher: str) -> tuple[int, list]:
        if not cipher:
            return 50, []

        findings = []
        scores = []
        cipher_upper = cipher.upper()

        for gid, guideline in self.guidelines.items():
            cipher_rules = guideline.get("cipher_suites", {})

            if any(c.upper() == cipher_upper for c in cipher_rules.get("recommended", [])):
                scores.append(90)
            elif any(c.upper() == cipher_upper for c in cipher_rules.get("acceptable", [])):
                scores.append(65)
            elif any(c.upper() == cipher_upper for c in cipher_rules.get("deprecated", [])):
                scores.append(35)
                findings.append(Finding(
                    severity="medium",
                    category="cipher",
                    message=f"Deprecated cipher suite: {cipher}",
                    guideline=gid,
                    recommendation="Upgrade to AEAD cipher suites (AES-GCM)"
                ))
            elif any(c.upper() == cipher_upper for c in cipher_rules.get("disallowed", [])):
                scores.append(0)
                findings.append(Finding(
                    severity="critical",
                    category="cipher",
                    message=f"Disallowed cipher suite: {cipher}",
                    guideline=gid,
                    recommendation="Disable RC4, DES, 3DES, NULL ciphers immediately"
                ))
            else:
                # Check for known-weak patterns
                if any(w in cipher_upper for w in ["RC4","DES","NULL","EXPORT","ANON","MD5"]):
                    scores.append(0)
                    findings.append(Finding(
                        severity="critical",
                        category="cipher",
                        message=f"Cipher suite contains weak element: {cipher}",
                        guideline=gid,
                        recommendation="Remove all export-grade, null, anonymous, and RC4 ciphers"
                    ))
                else:
                    scores.append(60)

        return (int(sum(scores)/len(scores)) if scores else 50), findings

    def _assess_certificate(self, cert: dict) -> tuple[int, list]:
        findings = []
        scores = []

        key_type = cert.get("key_type", "").upper()
        key_size = cert.get("key_size_bits", 0)
        hash_alg = (cert.get("hash_algorithm", "") or "").upper()
        sig_alg = cert.get("signature_algorithm", "")

        for gid, guideline in self.guidelines.items():
            key_rules = guideline.get("key_sizes", {})
            hash_rules = guideline.get("hash_functions", {})

            # RSA key size check
            if key_type == "RSA" and key_size and "RSA" in key_rules:
                rsa_rule = key_rules["RSA"]
                min_ok = rsa_rule.get("minimum_acceptable", 2048)
                recommended = rsa_rule.get("recommended", 3072)
                disallowed_below = rsa_rule.get("disallowed_below", 1024)

                if key_size <= disallowed_below:
                    scores.append(0)
                    findings.append(Finding(
                        severity="critical", category="key_size",
                        message=f"RSA key too small: {key_size} bits (minimum {disallowed_below})",
                        guideline=gid,
                        recommendation=f"Replace with RSA {recommended}+ or ECDSA P-384"
                    ))
                elif key_size < min_ok:
                    scores.append(20)
                    findings.append(Finding(
                        severity="high", category="key_size",
                        message=f"RSA key below minimum: {key_size} bits",
                        guideline=gid,
                        recommendation=f"Use at minimum RSA-{min_ok}"
                    ))
                elif key_size < recommended:
                    scores.append(60)
                    findings.append(Finding(
                        severity="medium", category="key_size",
                        message=f"RSA key size {key_size} bits is below recommended {recommended}",
                        guideline=gid,
                        recommendation=f"Use RSA-{recommended} or transition to ECDSA/PQC"
                    ))
                else:
                    scores.append(80)

            # ECDSA key size check
            elif key_type == "ECDSA" and key_size and "ECDSA" in key_rules:
                ecdsa_rule = key_rules["ECDSA"]
                min_bits = ecdsa_rule.get("minimum_bits", 224)
                if key_size < min_bits:
                    scores.append(10)
                    findings.append(Finding(
                        severity="high", category="key_size",
                        message=f"ECDSA key too small: {key_size} bits",
                        guideline=gid,
                        recommendation="Use ECDSA P-384 or a larger curve"
                    ))
                elif key_size < ecdsa_rule.get("recommended_bits", 0):
                    recommended = ecdsa_rule["recommended_bits"]
                    scores.append(60)
                    findings.append(Finding(
                        severity="medium", category="key_size",
                        message=f"ECDSA key size {key_size} bits is below recommended {recommended}",
                        guideline=gid,
                        recommendation=f"Reissue with ECDSA P-{recommended} or RSA-3072 or larger, "
                                       "until post-quantum certificates are available"
                    ))
                else:
                    scores.append(85)

            # Key types judged whatever their size (DSA, Ed25519)
            elif key_rules.get(key_type, {}).get("status"):
                disallowed = key_rules[key_type]["status"] == "disallowed"
                scores.append(0 if disallowed else 60)
                findings.append(Finding(
                    severity="critical" if disallowed else "medium",
                    category="key_size",
                    message=f"{'Disallowed' if disallowed else 'Deprecated'} "
                            f"certificate key type: {cert['key_type']}",
                    guideline=gid,
                    recommendation="Reissue with ECDSA P-384 or RSA-3072 or larger, "
                                   "until post-quantum certificates are available"
                ))

            # Hash algorithm check
            if hash_alg:
                hash_rule = hash_rules.get(hash_alg) or hash_rules.get(
                    hash_alg.replace("-","").replace("SHA","SHA-"), {}
                )
                if hash_rule:
                    h_status = hash_rule.get("status", "")
                    h_score = hash_rule.get("score", 50)
                    scores.append(h_score)
                    if h_status == "disallowed":
                        findings.append(Finding(
                            severity="critical", category="hash",
                            message=f"Disallowed hash algorithm in certificate: {hash_alg}",
                            guideline=gid,
                            recommendation="Replace certificate signed with MD5/SHA-1 immediately"
                        ))
                    elif "deprecated" in h_status:
                        findings.append(Finding(
                            severity="high", category="hash",
                            message=f"Deprecated hash algorithm: {hash_alg}",
                            guideline=gid,
                            recommendation="Reissue certificate with SHA-256 or SHA-384 signature"
                        ))

            # SHA-1 in signature algorithm string
            if sig_alg and "sha1" in sig_alg.lower():
                scores.append(10)
                findings.append(Finding(
                    severity="critical", category="hash",
                    message=f"Certificate uses SHA-1 signature: {sig_alg}",
                    guideline=gid,
                    recommendation="Reissue certificate with SHA-256/SHA-384 signature algorithm"
                ))

        return (int(sum(scores)/len(scores)) if scores else 60), findings

    # ── Chain analysis scoring ─────────────────────────────────────

    def _assess_chain(self, chain: dict) -> tuple[int, list]:
        """
        Derive a score contribution from ChainAnalysis data.
        Penalises incomplete chains, weak intermediates, missing HSTS/CAA.
        """
        findings = []
        score = 80   # start optimistic — chain issues are incremental penalties

        if not chain.get("chain_complete"):
            score -= 20

        if chain.get("has_broken_intermediate"):
            score -= 30
            findings.append(Finding(
                severity="critical", category="chain",
                message="Intermediate CA in chain uses broken hash algorithm",
                guideline="nist_800_131a",
                recommendation="Switch to a CA whose intermediate uses SHA-256 or stronger."
            ))

        if chain.get("has_weak_intermediate"):
            score -= 15

        if chain.get("has_weak_root"):
            score -= 10

        # Weakest non-root key by security strength (SP 800-57): RSA-1024
        # (80) -20, RSA-2048 / P-224 (112) -5, RSA-3072+ / P-256+ / Ed25519
        # nothing. Raw key sizes were compared before, which penalised every
        # ECDSA certificate as weaker than RSA-2048.
        weakest = weakest_strength(chain)
        if 0 < weakest < 112:
            score -= 20
        elif 0 < weakest < 128:
            score -= 5

        # P-256 CA key: as a weak intermediate now, as a broken one once distrusted.
        # The finding itself comes from chain_findings().
        p256 = p256_ca_finding(chain.get("certs"))
        if p256:
            score -= {"critical": 30, "high": 15}.get(p256["severity"], 0)

        if chain.get("port", 443) in HTTP_PORTS and not chain.get("has_hsts"):
            score -= 5

        if not chain.get("has_caa_record"):
            score -= 3

        return max(0, score), findings

    # ── Cipher enumeration scoring ─────────────────────────────────

    def _assess_cipher_enum(self, enum: dict) -> tuple[int, list]:
        """
        Score based on the full set of accepted cipher suites.
        A server that accepts broken ciphers scores much lower than
        the passive-handshake result alone would show.
        """
        findings = []
        score = 80

        if enum.get("has_null_cipher"):
            score -= 50
        if enum.get("has_export_cipher"):
            score -= 40
        if enum.get("has_anon_cipher"):
            score -= 40
        if enum.get("has_rc4"):
            score -= 35
        if enum.get("has_3des"):
            score -= 20
        if enum.get("has_no_forward_secrecy") and not enum.get("tls13_supported"):
            score -= 15

        disallowed = enum.get("disallowed_count", 0)
        deprecated = enum.get("deprecated_count", 0)
        score -= min(disallowed * 8, 30)
        score -= min(deprecated * 3, 15)

        if not enum.get("tls13_supported"):
            score -= 10

        return max(0, score), findings
