#!/usr/bin/env python3
"""
PQC-Monitor: scanner connections refuse non-public addresses
(scanner/net.py, scanning.allow_private_addresses).

HANDOVER 8.9 S2.4 checks a domain's addresses before it is scanned, but every
probe resolved the name again: a DNS answer that changed in between
(rebinding, TTL 0) sent the probes to this server or the internal network.
Covered here: the connection helper, an end-to-end rebinding scan against a
local listener, the HEAD request, the AXFR target and the end-of-run warning.

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2024 PQC-Monitor Contributors
AI-assisted development: portions generated with Claude (Anthropic)
"""

import os
import shutil
import socket
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from scanner import net

_real_getaddrinfo = socket.getaddrinfo


def _ai(ip, port=443):
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    addr = (ip, port, 0, 0) if fam == socket.AF_INET6 else (ip, port)
    return [(fam, socket.SOCK_STREAM, 6, "", addr)]


class TestPolicy(unittest.TestCase):

    def tearDown(self):
        net.set_allow_private(False)

    def test_is_public(self):
        for ip in ("8.8.8.8", "93.184.215.14", "2001:4860:4860::8888"):
            self.assertTrue(net.is_public(ip), ip)
        for ip in ("127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1",
                   "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1",
                   "::1", "fe80::1%eth0", "fd00::1", "::ffff:127.0.0.1"):
            self.assertFalse(net.is_public(ip), ip)

    def test_default_refuses_private(self):
        with mock.patch.object(net.socket, "getaddrinfo", return_value=_ai("10.0.0.5")), \
                self.assertLogs("scanner.net", "WARNING") as cm:
            with self.assertRaises(net.BlockedAddressError) as err:
                net.create_connection(("internal.example", 443), timeout=1)
        self.assertIsInstance(err.exception, OSError)    # probes treat it as a failure
        self.assertIn("allow_private_addresses", cm.output[0])

    def test_allowed_when_configured(self):
        net.set_allow_private(True)
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        try:
            net.create_connection(("127.0.0.1", srv.getsockname()[1]), timeout=2).close()
        finally:
            srv.close()

    def test_https_head_uses_policy(self):
        with mock.patch.object(net.socket, "getaddrinfo",
                               return_value=_ai("169.254.169.254")), \
                mock.patch.object(net.socket, "socket",
                                  side_effect=AssertionError("connected")):
            self.assertEqual(net.https_head("metadata.example", 443, 2), {})

    def test_axfr_skips_private_name_server(self):
        from scanner import dns_enumerator
        with mock.patch.object(dns_enumerator, "_resolve",
                               side_effect=lambda n, t, *a: ["10.0.0.53"] if t == "A" else []), \
                mock.patch.object(dns_enumerator.dns.query, "xfr",
                                  side_effect=AssertionError("AXFR sent")), \
                self.assertLogs("scanner.dns_enumerator", "WARNING"):
            dns_enumerator._passive_dns_enum("example.org", ["ns1.example.org."], 1)


class TestRebinding(unittest.TestCase):
    """The pre-scan check sees a public address, the probes then get 127.0.0.1."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(8)
        self.port = self.srv.getsockname()[1]
        self.accepted = 0

        def accept():
            while True:
                try:
                    c, _ = self.srv.accept()
                except OSError:
                    return
                self.accepted += 1
                c.close()
        threading.Thread(target=accept, daemon=True).start()

    def tearDown(self):
        net.set_allow_private(False)
        self.srv.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_probes_do_not_reach_rebound_address(self):
        import scanner.orchestrator as orch
        o = orch.ScanOrchestrator({
            "db_path": os.path.join(self.tmp, "p.db"), "ports": [self.port],
            "use_starttls": False, "timeout": 1, "chain_analysis": False,
            "cipher_enum": False, "cdn_detection": False, "ssllabs_enabled": False})
        answers = iter([_ai("93.184.215.14")])       # first lookup: the check

        def rebinding(host, port, *a, **k):
            if host == "rebind.example":
                return next(answers, None) or _ai("127.0.0.1", port or 0)
            return _real_getaddrinfo(host, port, *a, **k)

        with mock.patch("socket.getaddrinfo", side_effect=rebinding), \
                mock.patch("socket.gethostbyname", return_value="127.0.0.1"), \
                mock.patch.multiple(orch, get_tlsa_records=lambda *a, **k: [],
                                    check_dnssec=lambda *a, **k: False):
            run = o.db.create_run(["rebind.example"])
            o._scan_domain("rebind.example", run, False)
        self.assertEqual(self.accepted, 0)


class TestRunSummary(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        net.set_allow_private(False)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_refused_domains_summarised_with_hint(self):
        import scanner.orchestrator as orch
        o = orch.ScanOrchestrator({"db_path": os.path.join(self.tmp, "p.db")})
        with mock.patch("scanner.service_discovery.socket.getaddrinfo",
                        return_value=_ai("192.168.1.20")), \
                self.assertLogs("scanner.orchestrator", "WARNING") as cm:
            o.scan_domains(["intranet.example"])
        summary = cm.output[-1]
        self.assertIn("1 domain(s) not scanned", summary)
        self.assertIn("intranet.example", summary)
        self.assertIn(net.ALLOW_PRIVATE_HINT, summary)
        self.assertEqual(o._blocked, {})

    def test_orchestrator_sets_policy(self):
        import scanner.orchestrator as orch
        orch.ScanOrchestrator({"db_path": os.path.join(self.tmp, "a.db"),
                               "allow_private_addresses": True})
        self.assertTrue(net.allow_private())
        orch.ScanOrchestrator({"db_path": os.path.join(self.tmp, "b.db")})
        self.assertFalse(net.allow_private())


if __name__ == "__main__":
    unittest.main()
