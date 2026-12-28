#!/usr/bin/env python3
"""
PQC-Monitor: Scan Orchestrator
Coordinates multi-domain scanning, Shodan fallback, and assessment storage.

Scan order per domain:
  1. Shodan API (if key configured and --shodan flag set)
  2. Service discovery (TCP connect to identify open TLS ports)
  3. Direct TLS probe on discovered ports + STARTTLS
  4. Certificate chain analysis (full chain + HSTS + CAA)
  5. Active cipher suite enumeration (multiple ClientHellos)
  6. CDN detection (CNAME / headers / IP / PTR)
  7. Crypto extraction + assessment against guidelines

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2024 PQC-Monitor Contributors
AI-assisted development: portions generated with Claude (Anthropic)
"""

import json
import logging
import os
import sys
import concurrent.futures
import threading
from typing import Optional

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from scanner import net
from scanner.tls_probe import probe_tls
from scanner.group_enum import enumerate_groups, enumerate_tls12_groups
from scanner.starttls_probe import probe_starttls
from scanner.service_discovery import (
    non_public_addresses,
    discover_tls_services, get_tlsa_records, check_dnssec, STARTTLS_PORTS,
    TLS_PORTS, STARTTLS_PROTOCOL,
)
from scanner.shodan_client import ShodanClient
from scanner.crypto_assessor import CryptoAssessor
from scanner.chain_validator import analyse_chain, chain_findings
from scanner.cipher_enum import enumerate_ciphers, cipher_enum_findings
from scanner.ssllabs_client import SSLLabsClient
from scanner.cdn_detector import detect_cdn, cdn_findings
from data.database import Database

logger = logging.getLogger(__name__)

DEFAULT_PORTS     = [443, 8443, 465, 993, 995, 636]
STARTTLS_PORT_SET = set(STARTTLS_PORTS.keys())

# T2-1: canonical service_type label per port number
SERVICE_TYPE_MAP: dict[int, str] = {
    443:   "web_primary",
    8443:  "web_secondary",
    4443:  "web_secondary",
    465:   "smtp",
    587:   "smtp",
    25:    "smtp",
    993:   "imap",
    143:   "imap",
    995:   "pop3",
    110:   "pop3",
    636:   "ldap",
    389:   "ldap",
    2096:  "web_secondary",
    2087:  "web_secondary",
    10000: "web_secondary",
    5061:  "sip",
    8883:  "mqtt",
}


def _port_to_service_type(port: int) -> str:
    """Return a service_type label for a port, falling back to 'other'."""
    return SERVICE_TYPE_MAP.get(port, "other")


# Port used for chain analysis, cipher and group enumeration (direct TLS
# only) when several services answered: web first, then mail and directory.
PRIMARY_PORT_PREFERENCE = (443, 8443, 465, 993, 995, 636, 5061)
_WEB_PORTS = (443, 8443, 4443)


def _ok(r: dict) -> bool:
    return isinstance(r, dict) and bool(r.get("success") or r.get("source") == "shodan")


def select_primary_port(results: list) -> Optional[int]:
    """
    The direct-TLS port the deeper probes (chain, cipher_enum, group_enum)
    run against: the first successful one in PRIMARY_PORT_PREFERENCE, else
    the lowest other successful direct-TLS port. None when only STARTTLS
    services (25/587/143/...) or nothing answered: chain and cipher
    enumeration speak TLS from the first byte; group_enum then runs over
    STARTTLS (select_starttls_port). It used to be 443 unconditionally, so
    mail-only hosts got no chain, cipher or offered-group data (HANDOVER
    8.8 #5).
    """
    direct = {r.get("port") for r in results if _ok(r) and r.get("port") in TLS_PORTS}
    for p in PRIMARY_PORT_PREFERENCE:
        if p in direct:
            return p
    return min(direct) if direct else None


# STARTTLS services the offered-group probe can upgrade, when a host has no
# direct-TLS service (LDAP STARTTLS is not implemented by starttls_probe).
STARTTLS_GROUP_PREFERENCE = (25, 587, 2525, 143, 110)


def select_starttls_port(results: list) -> Optional[int]:
    """First successful STARTTLS service in STARTTLS_GROUP_PREFERENCE."""
    ok = {r.get("port") for r in results if _ok(r)}
    for p in STARTTLS_GROUP_PREFERENCE:
        if p in ok:
            return p
    return None


def select_service_port(results: list, primary: Optional[int]) -> int:
    """Port whose service_type labels the assessment: the primary port, else
    the first successful STARTTLS port, else 443 (nothing answered)."""
    if primary is not None:
        return primary
    ports = sorted({r.get("port") for r in results if _ok(r) and r.get("port")},
                   key=lambda p: (p not in SERVICE_TYPE_MAP, p))
    return ports[0] if ports else 443


def _may_offer_tls12_ecdhe(enum_result) -> bool:
    """False only when cipher enumeration succeeded and accepted no TLS 1.2
    ECDHE suite; without enumeration data the TLS 1.2 probe decides."""
    if enum_result is None or not getattr(enum_result, "success", False):
        return True
    for c in getattr(enum_result, "supported_ciphers", None) or []:
        get = c.get if isinstance(c, dict) else (lambda k, _c=c: getattr(_c, k, ""))
        name = f"{get('iana_name') or ''} {get('openssl_name') or ''}".upper()
        if get("tls_version") == "TLSv1.2" and "ECDHE" in name:
            return True
    return False


class ScanOrchestrator:
    """Runs scans across a list of domains, stores results, and triggers assessment."""

    def __init__(self, config: dict = None):
        cfg = config or {}
        self.ports        = cfg.get("ports", DEFAULT_PORTS)
        self.timeout      = cfg.get("timeout", 10)
        self.max_workers  = cfg.get("max_workers", 20)
        self.use_starttls = cfg.get("use_starttls", True)
        self.allow_private = bool(cfg.get("allow_private_addresses", False))
        net.set_allow_private(self.allow_private)   # every scanner connection
        self._blocked: dict = {}                    # run_id -> refused domains
        self._blocked_lock = threading.Lock()
        self.do_chain     = cfg.get("chain_analysis", True)
        self.do_cipher_enum = cfg.get("cipher_enum", True)
        self.do_cdn       = cfg.get("cdn_detection", True)
        self.do_tls12_groups = cfg.get("tls12_group_enum", True)

        self.db = Database(cfg.get("db_path", "data/pqc_monitor.db"))
        self.shodan = ShodanClient(cfg.get("shodan_api_key", ""))
        self.ssllabs_enabled = cfg.get("ssllabs_enabled", True)
        self.ssllabs = SSLLabsClient(cfg.get("ssllabs_email", ""))

        guideline_ids  = cfg.get("guidelines",
                                  ["nist_800_131a", "bsi_tr02102", "ccn_stic_221"])
        guidelines_dir = cfg.get("guidelines_dir",
                                  os.path.join(os.path.dirname(__file__), "..", "guidelines"))
        self.assessor = CryptoAssessor(guideline_ids, guidelines_dir)

    def scan_domains(self, domains: list, sector: str = "", region: str = "",
                     country_code: str = "", country: str = "",
                     use_shodan: bool = False, progress_callback=None,
                     notes: str = "") -> str:
        """Scan a list of domains. Returns run_id. `notes` is stored on the
        scan run (e.g. "scheduled:#1 …" for scheduler-initiated runs)."""
        logger.info(
            f"Starting scan: {len(domains)} domains | "
            f"Shodan={'yes' if use_shodan and self.shodan.available else 'no'} | "
            f"chain={self.do_chain} | cipher_enum={self.do_cipher_enum} | "
            f"cdn={self.do_cdn}"
        )
        run_id = self.db.create_run(domains, sector=sector, region=region,
                                    country_code=country_code, country=country,
                                    notes=notes)
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as ex:
                futures = {
                    ex.submit(self._scan_domain, domain, run_id, use_shodan): domain
                    for domain in domains
                }
                completed = 0
                for future in concurrent.futures.as_completed(futures):
                    domain = futures[future]
                    completed += 1
                    try:
                        future.result()
                    except Exception as e:
                        logger.error(f"Scan failed for {domain}: {e}")
                    if progress_callback:
                        progress_callback(completed, len(domains), domain)
            self.db.finish_run(run_id, "completed")
            logger.info(f"Scan complete. run_id={run_id}")
        except Exception as e:
            self.db.finish_run(run_id, "failed")
            logger.error(f"Scan run {run_id} failed: {e}")
            raise
        finally:
            with self._blocked_lock:
                refused = self._blocked.pop(run_id, [])
            if refused:
                logger.warning(
                    f"{len(refused)} domain(s) not scanned because they resolve to "
                    f"non-public addresses: {', '.join(sorted(refused)[:10])}"
                    f"{' ...' if len(refused) > 10 else ''}. To scan internal "
                    f"hosts, {net.ALLOW_PRIVATE_HINT}")
        return run_id

    def reassess_run(self, run_id: str, guideline_ids: list = None) -> str:
        """
        Re-assess the domains of a previous run against (updated) guidelines.
        No network traffic. Scoring is shared with scripts/reassess_all.py
        (scanner/reassess.py): one probed run per domain, group_enum as the
        PQC basis, chain/cipher/CDN findings rebuilt from the stored blobs.
        """
        from scanner.reassess import reassess_domain
        logger.info(f"Re-assessing run {run_id} with guidelines: {guideline_ids}")
        original = self.db.get_run(run_id)
        if not original:
            raise ValueError(f"Run {run_id} not found")

        domains      = json.loads(original.get("domain_list") or "[]")
        new_assessor = CryptoAssessor(
            guideline_ids or list(self.assessor.guidelines.keys()),
            os.path.join(os.path.dirname(__file__), "..", "guidelines")
        )
        previous = {a["domain"]: a for a in self.db.get_latest_assessments(run_id)}
        new_run_id = self.db.create_run(
            domains,
            sector=original.get("sector", "") or "",
            region=original.get("region", "") or "",
            country_code=original.get("country_code", "") or "",
            country=original.get("country", "") or "",
            notes=f"Re-assessment of run {run_id}"
        )
        failed = 0
        for domain in domains:
            try:
                assessment = reassess_domain(
                    self.db, new_assessor, domain, run_id=run_id,
                    as_of=original.get("started_at"),
                    service_type=(previous.get(domain) or {}).get("service_type"),
                )
                self.db.save_assessment(new_run_id, assessment.to_dict())
            except Exception as e:
                failed += 1
                logger.error(f"Re-assessment of {domain} failed: {e}")
        self.db.finish_run(new_run_id, "completed" if not failed else "partial")
        logger.info(f"Re-assessment complete. new_run_id={new_run_id} "
                    f"domains={len(domains)} failed={failed}")
        return new_run_id

    def _scan_domain(self, domain: str, run_id: str, use_shodan: bool):
        """Full scan pipeline for one domain."""
        results = []

        # ── 0. Internal addresses are off limits unless enabled ───
        blocked = [] if self.allow_private else non_public_addresses(domain)
        if blocked:
            logger.warning(
                f"{domain!r} resolves to non-public address(es) "
                f"{', '.join(blocked)}: not scanned "
                f"(scanning.allow_private_addresses is off)")
            with self._blocked_lock:
                self._blocked.setdefault(run_id, []).append(domain)
            self.db.save_scan_result(run_id, {
                "domain": domain, "port": 0, "success": False,
                "error": "non_public_address"})
            self.db.save_assessment(run_id, self.assessor.assess_domain(
                domain, [], service_type=_port_to_service_type(443)).to_dict())
            return

        # ── 1. Shodan ─────────────────────────────────────────────
        if use_shodan and self.shodan.available:
            shodan_results = self.shodan.get_host_crypto(domain)
            if shodan_results:
                for r in shodan_results:
                    self.db.save_scan_result(run_id, r)
                results = shodan_results
                logger.debug(f"{domain}: {len(results)} services via Shodan")

        # ── 2. Direct probing ─────────────────────────────────────
        if not results:
            all_probe_ports = list(self.ports)
            if self.use_starttls:
                all_probe_ports += [p for p in STARTTLS_PORT_SET if p not in all_probe_ports]

            open_services = discover_tls_services(
                domain, ports=all_probe_ports,
                timeout=min(self.timeout, 5),
                include_starttls=self.use_starttls
            )

            tlsa       = get_tlsa_records(domain, 443)
            has_dnssec = check_dnssec(domain)

            probed_any = False
            for svc in open_services:
                probed_any = True
                r_dict = (
                    probe_tls(domain, svc.port, self.timeout).to_dict()
                    if svc.tls_direct
                    else probe_starttls(domain, svc.port, self.timeout)
                )
                r_dict["has_dane"]   = len(tlsa) > 0
                r_dict["has_dnssec"] = has_dnssec
                self.db.save_scan_result(run_id, r_dict)
                if r_dict.get("success"):
                    results.append(r_dict)

            if not probed_any:
                r_dict = probe_tls(domain, 443, self.timeout).to_dict()
                self.db.save_scan_result(run_id, r_dict)
                if r_dict.get("success"):
                    results.append(r_dict)

        primary_port = select_primary_port(results)
        service_port = select_service_port(results, primary_port)
        if results and primary_port is None:
            logger.debug(f"{domain}: no direct-TLS service; chain and cipher "
                         f"enumeration skipped")

        # Extract leaf cert SANs for CDN detection
        cert_sans: list[str] = []
        for r in results:
            cert = r.get("certificate") or {}
            if isinstance(cert, dict):
                cert_sans = cert.get("san_domains") or []
                if cert_sans:
                    break

        # ── 3. Certificate chain analysis ─────────────────────────
        chain_result = None
        chain_extra_findings: list[dict] = []
        if self.do_chain and primary_port is not None:
            try:
                chain_result = analyse_chain(
                    domain, port=primary_port, timeout=self.timeout
                )
                chain_extra_findings = chain_findings(chain_result)
                self.db.save_domain_extra(run_id, domain, "chain",
                                           chain_result.to_dict())
                logger.debug(
                    f"{domain} chain: len={chain_result.chain_length} "
                    f"complete={chain_result.chain_complete}"
                )
            except Exception as e:
                logger.debug(f"Chain analysis failed for {domain}: {e}")

        # ── 4. Active cipher enumeration ──────────────────────────
        enum_result = None
        enum_extra_findings: list[dict] = []
        if self.do_cipher_enum and primary_port is not None:
            try:
                enum_result = enumerate_ciphers(
                    domain, port=primary_port,
                    timeout=min(self.timeout, 6),
                    max_workers=8
                )
                enum_extra_findings = cipher_enum_findings(enum_result)
                self.db.save_domain_extra(run_id, domain, "cipher_enum",
                                           enum_result.to_dict())
                logger.debug(
                    f"{domain} cipher_enum: {len(enum_result.supported_ciphers)} ciphers "
                    f"dis={enum_result.disallowed_count}"
                )
            except Exception as e:
                logger.debug(f"Cipher enum failed for {domain}: {e}")

        # ── 4c. Offered key-exchange groups (authoritative for PQC) ─
        # Grades on what the server OFFERS, not what our client negotiates:
        # negotiation varies by client, offered support does not.
        # STARTTLS-only hosts (MX on 25/587, ...) are enumerated over the
        # upgraded connection, in server-preference order (few sessions).
        group_result = None
        group_port, group_starttls = primary_port, None
        if group_port is None:
            group_port = select_starttls_port(results)
            group_starttls = STARTTLS_PROTOCOL.get(group_port) if group_port else None
        if group_port is not None:
            try:
                group_result = enumerate_groups(
                    domain, port=group_port,
                    timeout=min(self.timeout, 6),
                    starttls=group_starttls,
                )
                # NOTE: PQC findings are emitted by the assessor (which knows the
                # grading basis) — not merged here, to avoid duplicate findings.
                self.db.save_domain_extra(run_id, domain, "group_enum",
                                           group_result.to_dict())
                logger.debug(
                    f"{domain} group_enum: offered={group_result.offered_groups} "
                    f"pqc={group_result.pqc_groups}"
                )
            except Exception as e:
                logger.debug(f"Group enumeration failed for {domain}: {e}")

        # ── 4d. TLS 1.2 ECDHE curves (inventory only; not scored) ──
        # Direct TLS on the primary port only (not over STARTTLS). Skipped when
        # cipher enumeration ran and found no TLS 1.2 ECDHE suite.
        if (self.do_tls12_groups and primary_port is not None
                and _may_offer_tls12_ecdhe(enum_result)):
            try:
                t12 = enumerate_tls12_groups(
                    domain, port=primary_port,
                    timeout=min(self.timeout, 6),
                )
                self.db.save_domain_extra(run_id, domain, "tls12_groups",
                                           t12.to_dict())
                logger.debug(f"{domain} tls12_groups: offered={t12.offered_groups}")
            except Exception as e:
                logger.debug(f"TLS 1.2 group enumeration failed for {domain}: {e}")

        # ── 4b. SSL Labs ─────────────────────────────────────────
        # Deliberately NOT queried inline. Verified 2026-09-19: on a cache
        # miss, analyze?fromCache=on STARTS a new assessment (IN_PROGRESS),
        # so an inline lookup per domain floods Qualys and is rejected with
        # HTTP 429 (2,915 of 3,168 domains on the 2026-09-04 monthly run).
        # SSL Labs data is collected by the throttled, separately scheduled
        # sweep in scanner/ssllabs_sweep.py.

        # ── 5. CDN detection ──────────────────────────────────────
        cdn_result = None
        cdn_extra_findings: list[dict] = []
        if self.do_cdn:
            try:
                # HTTP headers are read from a web port; DNS and SAN checks
                # work for any host.
                cdn_result = detect_cdn(
                    domain, port=primary_port if primary_port in _WEB_PORTS else 443,
                    cert_sans=cert_sans, timeout=self.timeout
                )
                cdn_extra_findings = cdn_findings(cdn_result)
                self.db.save_domain_extra(run_id, domain, "cdn",
                                           cdn_result.to_dict())
                if cdn_result.detected:
                    logger.debug(
                        f"{domain} CDN: {cdn_result.cdn_name} "
                        f"({cdn_result.confidence}) PQC={cdn_result.pqc_support}"
                    )
            except Exception as e:
                logger.debug(f"CDN detection failed for {domain}: {e}")

        # ── 6. Assess ─────────────────────────────────────────────
        assessment = self.assessor.assess_domain(
            domain, results,
            chain_analysis=chain_result.to_dict() if chain_result else None,
            cipher_enum=enum_result.to_dict() if enum_result else None,
            cdn_result=cdn_result.to_dict() if cdn_result else None,
            group_enum=group_result.to_dict() if group_result else None,
            extra_findings=(
                chain_extra_findings + enum_extra_findings + cdn_extra_findings
            ),
            service_type=_port_to_service_type(service_port),
        )
        self.db.save_assessment(run_id, assessment.to_dict())
