#!/usr/bin/env python3
"""
PQC-Monitor: Unit Tests — Scanner Modules
Tests for tls_probe, service_discovery, and starttls_probe.
All tests are offline (no network activity).

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2024 PQC-Monitor Contributors
AI-assisted development: portions generated with Claude (Anthropic)
"""

import sys
import os
import ssl
import socket
import unittest
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from scanner.tls_probe import _infer_key_exchange, _detect_pqc
from scanner.service_discovery import _tcp_connect, _resolve_ip


# ── tls_probe helpers ─────────────────────────────────────────────────────────

class TestInferKeyExchange(unittest.TestCase):
    def test_ecdhe(self):
        self.assertEqual(_infer_key_exchange("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"), "ECDHE")

    def test_dhe(self):
        self.assertEqual(_infer_key_exchange("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"), "DHE")

    def test_tls13_cipher(self):
        # TLS 1.3 ciphers don't encode KEX in the name; fallback returns "RSA"
        # but probe passes tls_version; here we just test the function directly
        result = _infer_key_exchange("TLS_AES_256_GCM_SHA384")
        self.assertIn(result, ("RSA", "UNKNOWN", "TLS1.3", ""))

    def test_rsa_static(self):
        self.assertEqual(_infer_key_exchange("TLS_RSA_WITH_AES_256_CBC_SHA"), "RSA")


class TestDetectPQC(unittest.TestCase):
    def test_no_pqc(self):
        kem, sig, algos = _detect_pqc("TLS_AES_256_GCM_SHA384", "TLSv1.3")
        self.assertFalse(kem)
        self.assertFalse(sig)
        self.assertEqual(algos, [])

    def test_kyber_in_cipher(self):
        kem, sig, algos = _detect_pqc("X25519Kyber768", "TLSv1.3")
        self.assertTrue(kem)
        self.assertFalse(sig)

    def test_mlkem_in_cipher(self):
        kem, sig, algos = _detect_pqc("X25519MLKEM768", "TLSv1.3")
        self.assertTrue(kem)

    def test_dilithium_in_cipher(self):
        kem, sig, algos = _detect_pqc("dilithium3", "TLSv1.3")
        self.assertFalse(kem)
        self.assertTrue(sig)


# ── service_discovery (offline) ───────────────────────────────────────────────

class TestServiceDiscovery(unittest.TestCase):
    @patch("scanner.service_discovery.net.create_connection")
    def test_open_port_returns_service(self, mock_conn):
        mock_conn.return_value.__enter__ = MagicMock(return_value=MagicMock())
        mock_conn.return_value.__exit__ = MagicMock(return_value=False)
        ok, err = _tcp_connect("example.com", 443, timeout=1)
        self.assertTrue(ok)
        self.assertIsNone(err)

    @patch("scanner.service_discovery.net.create_connection",
           side_effect=ConnectionRefusedError)
    def test_refused_returns_false(self, _):
        ok, err = _tcp_connect("example.com", 9999, timeout=1)
        self.assertFalse(ok)
        self.assertEqual(err, "refused")

    @patch("scanner.service_discovery.net.create_connection",
           side_effect=socket.timeout)
    def test_timeout_returns_false(self, _):
        ok, err = _tcp_connect("example.com", 443, timeout=1)
        self.assertFalse(ok)
        self.assertEqual(err, "timeout")

    @patch("scanner.service_discovery.socket.gethostbyname", return_value="93.184.216.34")
    def test_resolve_ip(self, _):
        ip = _resolve_ip("example.com")
        self.assertEqual(ip, "93.184.216.34")

    @patch("scanner.service_discovery.socket.gethostbyname",
           side_effect=socket.gaierror)
    def test_resolve_ip_fails(self, _):
        ip = _resolve_ip("nonexistent.invalid")
        self.assertIsNone(ip)


# ── migrations ────────────────────────────────────────────────────────────────

class TestMigrations(unittest.TestCase):
    def test_migrations_apply_cleanly(self):
        import sqlite3, tempfile, os as _os
        tmp = tempfile.mktemp(suffix=".db")
        try:
            # Bootstrap schema then run migrations
            from data.database import Database
            db = Database(tmp)
            from data.migrations import apply_migrations, _current_version
            with db._connect() as conn:
                ver = _current_version(conn)
            self.assertGreater(ver, 0)
        finally:
            if _os.path.exists(tmp):
                _os.unlink(tmp)

    def test_idempotent(self):
        """Running migrations twice must not raise."""
        import sqlite3, tempfile, os as _os
        tmp = tempfile.mktemp(suffix=".db")
        try:
            from data.database import Database
            db = Database(tmp)
            from data.migrations import apply_migrations
            with db._connect() as conn:
                apply_migrations(conn)  # second run
        finally:
            if _os.path.exists(tmp):
                _os.unlink(tmp)


# ── report_generator ──────────────────────────────────────────────────────────

class TestReportGenerator(unittest.TestCase):
    def setUp(self):
        import tempfile, sys as _sys
        _sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
        from data.database import Database
        from tests.seed_demo_data import seed_run, DOMAIN_PROFILES
        from scanner.crypto_assessor import CryptoAssessor

        self.tmpdir = tempfile.mkdtemp()
        self.db = Database(os.path.join(self.tmpdir, "test.db"))
        assessor = CryptoAssessor(
            guidelines_dir=os.path.join(os.path.dirname(__file__), "..", "guidelines")
        )
        self.run_id = seed_run(
            self.db, assessor, DOMAIN_PROFILES[:5],
            sector="finance", region="Spain", days_ago=0
        )

    def test_csv_export_has_header(self):
        from reports.report_generator import export_csv
        csv = export_csv(self.db)
        self.assertIn("domain", csv)
        self.assertIn("score", csv)
        self.assertIn("level", csv)

    def test_csv_export_has_rows(self):
        from reports.report_generator import export_csv
        csv = export_csv(self.db)
        lines = [l for l in csv.strip().split("\n") if l]
        self.assertGreater(len(lines), 1)   # header + at least one data row

    def test_json_export_valid(self):
        import json
        from reports.report_generator import export_json
        raw = export_json(self.db)
        data = json.loads(raw)
        self.assertIn("export_metadata", data)
        self.assertIn("assessments", data)
        self.assertIn("summary", data)

    def test_json_has_tool_field(self):
        import json
        from reports.report_generator import export_json
        data = json.loads(export_json(self.db))
        self.assertIn("PQC-Monitor", data["export_metadata"]["tool"])

    def test_text_report_has_summary(self):
        from reports.report_generator import export_text_report
        txt = export_text_report(self.db)
        self.assertIn("SUMMARY", txt)
        self.assertIn("DOMAIN ASSESSMENTS", txt)
        self.assertIn("GUIDELINES APPLIED", txt)

    def test_text_report_has_domain_lines(self):
        from reports.report_generator import export_text_report
        txt = export_text_report(self.db)
        # Should contain at least one scored domain line
        scored_lines = [l for l in txt.split("\n")
                        if any(e in l for e in ("🔴", "🟠", "🟡", "🟢"))]
        self.assertGreater(len(scored_lines), 0)

    def test_run_specific_csv(self):
        from reports.report_generator import export_csv
        csv = export_csv(self.db, run_id=self.run_id)
        self.assertIn("domain", csv)

    def test_csv_for_missing_run_is_header_only(self):
        from reports.report_generator import export_csv
        csv = export_csv(self.db, run_id="nonexistent")
        lines = [l for l in csv.strip().split("\n") if l]
        self.assertEqual(len(lines), 1)   # header only


if __name__ == "__main__":
    unittest.main(verbosity=2)
