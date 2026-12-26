#!/usr/bin/env python3
"""
PQC-Monitor: choice of the port that chain analysis, cipher enumeration and
offered-group enumeration run against (ScanOrchestrator._scan_domain).

Regression cover: the port was hard-coded to 443, so mail-only hosts got
no chain / cipher / offered-group data (graded on the "negotiated" basis),
every service_type was web_primary, and a host serving only 8443 had its
deeper probes sent to a closed port.

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2024 PQC-Monitor Contributors
AI-assisted development: portions generated with Claude (Anthropic)
"""

import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import scanner.orchestrator as orch
from scanner.orchestrator import select_primary_port, select_service_port
from scanner.service_discovery import ServiceInfo, TLS_PORTS


class _R:
    """Stand-in for the probe dataclasses (attributes + to_dict())."""

    def __init__(self, **kw):
        self.__dict__.update(kw)
        self._d = kw

    def to_dict(self):
        return dict(self._d)


def _tls(domain, port, ok=True):
    d = {"domain": domain, "port": port, "success": ok,
         "timestamp": "2026-10-16T00:00:00+00:00"}
    if ok:
        d.update({"tls_version": "TLSv1.3", "cipher_suite": "TLS_AES_256_GCM_SHA384",
                  "certificate": {"key_type": "ECDSA", "key_size_bits": 256,
                                  "signature_algorithm": "ecdsa-with-SHA256",
                                  "hash_algorithm": "SHA256", "days_to_expiry": 200}})
    else:
        d["error"] = "handshake failed"
    return d


class TestSelection(unittest.TestCase):

    def test_preference(self):
        ok = lambda *ports: [{"port": p, "success": True} for p in ports]
        self.assertEqual(select_primary_port(ok(993, 465, 443)), 443)
        self.assertEqual(select_primary_port(ok(993, 465)), 465)
        self.assertEqual(select_primary_port(ok(8883, 2096)), 2096)
        self.assertIsNone(select_primary_port(ok(25, 587)))
        self.assertIsNone(select_primary_port([]))
        self.assertEqual(select_primary_port(
            [{"port": 443, "success": False}, {"port": 8443, "success": True}]), 8443)
        # Shodan rows carry source instead of success
        self.assertEqual(select_primary_port([{"port": 993, "source": "shodan"}]), 993)

    def test_service_port(self):
        ok = lambda *ports: [{"port": p, "success": True} for p in ports]
        self.assertEqual(select_service_port(ok(25, 465), 465), 465)
        self.assertEqual(select_service_port(ok(587, 25), None), 25)
        self.assertEqual(select_service_port([], None), 443)

    def test_starttls_port(self):
        from scanner.orchestrator import select_starttls_port
        ok = lambda *ports: [{"port": p, "success": True} for p in ports]
        self.assertEqual(select_starttls_port(ok(143, 587, 25)), 25)
        self.assertEqual(select_starttls_port(ok(143, 587)), 587)
        self.assertIsNone(select_starttls_port(ok(389)))


class TestScanDomainPorts(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.o = orch.ScanOrchestrator({"db_path": os.path.join(self.tmp, "p.db"),
                                        "timeout": 1})
        self.calls = {}

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def scan(self, open_ports, failing=()):
        domain = "host.example"
        services = [ServiceInfo(domain=domain, ip="192.0.2.1", port=p, service="x",
                                is_open=True, tls_direct=p in TLS_PORTS)
                    for p in open_ports]
        calls = self.calls

        def rec(name, result):
            def f(dom, port=443, **kw):
                calls[name] = port
                calls[name + ":kw"] = kw
                return result(port)
            return f

        probe = lambda d, p, t: _R(**_tls(d, p, p not in failing))
        starttls = lambda d, p, t: dict(_tls(d, p, p not in failing), source="starttls")
        chain = lambda p: _R(success=True, port=p, chain_length=1, chain_complete=True,
                             chain_ordered=True, certs=[], has_hsts=False,
                             hsts_max_age=0, has_caa_record=True)
        enum = lambda p: _R(success=True, port=p, supported_ciphers=[], disallowed_count=0)
        groups = lambda p: _R(success=True, port=p, offered_groups=["x25519"],
                              pqc_groups=[], has_pqc_kem=False, hybrid_only=False)
        cdn = lambda p: _R(detected=False)
        with mock.patch.multiple(
                orch,
                discover_tls_services=lambda *a, **k: services,
                get_tlsa_records=lambda *a, **k: [],
                check_dnssec=lambda *a, **k: False,
                probe_tls=probe, probe_starttls=starttls,
                analyse_chain=rec("chain", chain),
                chain_findings=lambda r: [],
                enumerate_ciphers=rec("cipher_enum", enum),
                cipher_enum_findings=lambda r: [],
                enumerate_groups=rec("group_enum", groups),
                detect_cdn=rec("cdn", cdn),
                cdn_findings=lambda r: []):
            run = self.o.db.create_run([domain])
            self.o._scan_domain(domain, run, False)
        return self.o.db.get_latest_assessments(run)[0]

    def test_mail_only_host_uses_implicit_tls_port(self):
        a = self.scan([25, 465, 993])
        self.assertEqual({k: self.calls.get(k) for k in ("chain", "cipher_enum", "group_enum")},
                         {"chain": 465, "cipher_enum": 465, "group_enum": 465})
        self.assertEqual(self.calls["cdn"], 443)          # headers from a web port
        self.assertEqual(a["service_type"], "smtp")

    def test_failed_443_falls_back_to_8443(self):
        a = self.scan([443, 8443], failing=(443,))
        self.assertEqual(self.calls["group_enum"], 8443)
        self.assertEqual(self.calls["cdn"], 8443)
        self.assertEqual(a["service_type"], "web_secondary")

    def test_web_host_unchanged(self):
        a = self.scan([443, 465])
        self.assertEqual(self.calls["chain"], 443)
        self.assertEqual(a["service_type"], "web_primary")

    def test_starttls_only_skips_direct_tls_probes(self):
        a = self.scan([25, 587])
        self.assertNotIn("chain", self.calls)
        self.assertNotIn("cipher_enum", self.calls)
        # offered groups over SMTP STARTTLS (delta 09)
        self.assertEqual(self.calls["group_enum"], 25)
        self.assertEqual(self.calls["group_enum:kw"].get("starttls"), "smtp")
        self.assertEqual(a["service_type"], "smtp")

    def test_direct_tls_group_enum_has_no_starttls(self):
        self.scan([25, 465])
        self.assertEqual(self.calls["group_enum"], 465)
        self.assertIsNone(self.calls["group_enum:kw"].get("starttls"))


class TestReassessServiceType(unittest.TestCase):

    def test_derived_from_scans(self):
        from scanner.reassess import _service_type
        scans = [_tls("h", 443, False), _tls("h", 465), _tls("h", 25)]
        # rows written before the fix always said web_primary
        self.assertEqual(_service_type(scans, "web_primary"), "smtp")
        self.assertEqual(_service_type([_tls("h", 443, False)], "web_primary"), "web_primary")
        self.assertIsNone(_service_type([], None))


class TestNoHstsOnMailPorts(unittest.TestCase):

    def test_chain_on_465(self):
        from scanner.chain_validator import ChainAnalysis, chain_findings
        from scanner.crypto_assessor import CryptoAssessor
        for port, expect_hsts in ((465, False), (443, True)):
            a = ChainAnalysis(domain="x", port=port, timestamp="", success=True,
                              chain_complete=True, has_caa_record=True)
            msgs = [f["message"] for f in chain_findings(a)]
            self.assertEqual(any("HSTS" in m for m in msgs), expect_hsts, port)
            score = CryptoAssessor()._assess_chain(a.to_dict())[0]
            self.assertEqual(score, 80 if port == 465 else 75)


if __name__ == "__main__":
    unittest.main()
