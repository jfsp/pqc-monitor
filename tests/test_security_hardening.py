#!/usr/bin/env python3
"""
Security audit 2026-12-26, delta S2: hardening.
Account enumeration, first admin password, audit log limits, CSV formulas,
download headers, third-party script, internal addresses, hostile banners.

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
import time
import unittest
from unittest import mock
from urllib.parse import quote

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

PW = "password-123"


def _join_mail():
    for t in threading.enumerate():
        if t.name == "reset-mail":
            t.join(10)


class _Base(unittest.TestCase):

    def setUp(self):
        import auth.auth_routes as _ar
        _ar._login_attempts.clear()
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def app(self, **cfg):
        from app_factory import create_app
        app = create_app({"db_path": os.path.join(self.tmp, "h.db"), "https_enabled": False,
                          "secret_key": "test-secret-32-chars-exactly!!!", **cfg})
        app.config["TESTING"] = True
        self.store = app.config["AUTH_STORE"]
        return app

    def admin(self, app):
        self.store.create_user("root", "root@example.org", PW, "admin")
        c = app.test_client()
        c.post("/login", data={"username": "root", "password": PW})
        return c


class TestFirstAdmin(_Base):

    def test_random_password_that_must_be_changed(self):
        with mock.patch.dict(os.environ):
            os.environ.pop("PQC_ADMIN_PASSWORD", None)
            with self.assertLogs("auth.store", "WARNING") as log:
                self.app()
        line = next(m for m in log.output if "Initial admin" in m)
        pw = line.split("password=")[1].split()[0]
        self.assertIsNone(self.store.authenticate("admin", "changeme123"))
        self.assertTrue(self.store.authenticate("admin", pw).must_change_password)

    def test_chosen_password_is_not_logged(self):
        with mock.patch.dict(os.environ, {"PQC_ADMIN_PASSWORD": "chosen-password"}):
            with self.assertLogs("auth.store", "WARNING") as log:
                self.app()
        self.assertNotIn("chosen-password", "".join(log.output))
        self.assertFalse(self.store.authenticate("admin", "chosen-password").must_change_password)


class TestAccountEnumeration(_Base):

    def test_disabled_and_locked_accounts_cost_a_hash(self):
        self.app()
        u = self.store.create_user("off", "off@example.org", PW, "analyst")
        self.store.update_user(u.id, is_active=False)
        self.store.create_user("lock", "lock@example.org", PW, "analyst")
        for _ in range(self.store.MAX_FAILED_ATTEMPTS):
            self.store.authenticate("lock", "x")
        import auth.store as st
        for name in ("off", "lock", "nobody"):
            with mock.patch.object(st, "check_password_hash", return_value=True) as h:
                self.assertIsNone(self.store.authenticate(name, PW), name)
            self.assertEqual(h.call_count, 1, name)

    def test_forgot_does_not_wait_for_smtp_and_is_throttled(self):
        app = self.app(reset={"base_url": "https://pqc.example.org"})
        self.store.create_user("v", "v@example.org", PW, "analyst")
        gate, sent = threading.Event(), []

        class Slow:
            enabled = True

            def send(self, *a):
                gate.wait(10)
                sent.append(a)
                return True

        app.config["MAILER"] = Slow()
        c = app.test_client()
        r = c.post("/forgot", data={"identifier": "v"})
        self.assertEqual((r.status_code, sent), (200, []))   # answered before the mail
        gate.set()
        _join_mail()
        link = sent[0][2].split("https://pqc.example.org/reset/")[1].split()[0]
        c.post("/forgot", data={"identifier": "v@example.org"})
        _join_mail()
        self.assertEqual(len(sent), 1)                       # throttled
        self.assertTrue(self.store.peek_reset_token(link))   # first link still valid


class TestAuditLog(_Base):

    def test_anonymous_username_is_truncated(self):
        app = self.app()
        app.test_client().post("/login", data={"username": "A" * 100000 + "\n", "password": "x"})
        self.assertEqual(max(len(e.username) for e in self.store.get_audit_log()), 128)

    def test_parameters(self):
        app = self.app()
        c = self.admin(app)
        for q, n in (("limit=abc&user_id=x", None), ("limit=-1", 1), ("limit=0", 1)):
            r = c.get("/admin/api/audit-log?" + q)
            self.assertEqual(r.status_code, 200, q)
            if n:
                self.assertEqual(len(r.get_json()), n, q)

    def test_oversized_body_refused(self):
        r = self.app().test_client().post("/login", data=b"x" * (3 * 1024 * 1024),
                                          content_type="application/x-www-form-urlencoded")
        self.assertEqual(r.status_code, 413)


class TestDownloads(_Base):

    def test_formulas_header_and_audit(self):
        app = self.app()
        c = self.admin(app)
        app.config["PQC_DB"].create_organisation('=HYPERLINK("http://x")', sector="@x",
                                                 region="R", country_code="ZZ")
        body = c.get("/app/api/countries/ZZ/report.csv").data.decode()
        self.assertIn("'=HYPERLINK", body)
        self.assertIn("'@x", body)
        r = c.get("/app/api/regions/" + quote("a;b\"é/..\\c") + "/report.csv")
        self.assertEqual(r.headers["Content-Disposition"],
                         'attachment; filename="region_a_b_c.csv"')
        self.assertEqual(sum(e.action == "report.export" for e in self.store.get_audit_log()), 2)

    def test_csv_safe_leaves_numbers_alone(self):
        from reports.report_generator import csv_safe
        self.assertEqual([csv_safe(v) for v in (-5, "", None, "ok", "-5")],
                         [-5, "", None, "ok", "'-5"])


class TestOwnScriptOnly(_Base):

    def test_chart_js_is_served_by_the_app(self):
        app = self.app()
        r = self.admin(app).get("/app/")
        self.assertIn(b'src="/assets/vendor/chart-4.4.1.umd.js"', r.data)
        self.assertNotIn(b"cdnjs", r.data)
        self.assertNotIn("cdnjs", r.headers["Content-Security-Policy"])
        js = app.test_client().get("/assets/vendor/chart-4.4.1.umd.js")
        self.assertEqual(js.status_code, 200)
        self.assertTrue(js.headers["Cache-Control"].startswith("private"))
        js.close()


class TestInternalAddresses(_Base):

    def _scan(self, addrs, **cfg):
        import scanner.orchestrator as orch
        o = orch.ScanOrchestrator({"db_path": os.path.join(self.tmp, "o.db"), **cfg})
        infos = [(0, 0, 0, "", (a, 0)) for a in addrs]
        run = o.db.create_run(["x.example"])
        with mock.patch("scanner.service_discovery.socket.getaddrinfo", return_value=infos), \
             mock.patch.object(orch, "discover_tls_services", side_effect=RuntimeError("probed")):
            o._scan_domain("x.example", run, False)
        return o, run

    def test_not_probed_by_default(self):
        for a in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "::1", "fe80::1%eth0",
                  "fd00::1", "::ffff:127.0.0.1", "100.64.0.1", "0.0.0.0"):
            with self.assertLogs("scanner.orchestrator", "WARNING"):
                o, run = self._scan(["93.184.215.14", a])
            self.assertEqual(o.db.get_latest_assessments(run)[0]["level"], "na", a)
            self.assertEqual(o.db.get_domain_scans("x.example", run)[0]["error"],
                             "non_public_address")

    def test_public_or_enabled_is_probed(self):
        for addrs, cfg in ((["93.184.215.14", "2606:4700::1111"], {}),
                           (["10.0.0.5"], {"allow_private_addresses": True})):
            with self.assertRaisesRegex(RuntimeError, "probed"):
                self._scan(addrs, **cfg)


class TestHostileBanner(unittest.TestCase):

    def _run(self, feed):
        from scanner.starttls_probe import starttls_upgrade
        a, b = socket.socketpair()
        stop = threading.Event()

        def server():
            try:
                while not stop.is_set():
                    feed(b)
            except OSError:
                pass
        t = threading.Thread(target=server, daemon=True)
        t.start()
        t0 = time.monotonic()
        try:
            starttls_upgrade(a, "smtp", 0.3)
        except OSError:
            pass
        finally:
            stop.set()
            a.close()
            b.close()
        return time.monotonic() - t0

    def test_endless_and_dripping_replies_end(self):
        self.assertLess(self._run(lambda s: s.sendall(b"220-" + b"x" * 500 + b"\r\n")), 5)
        self.assertLess(self._run(lambda s: (s.sendall(b"x"), time.sleep(0.05))), 5)


if __name__ == "__main__":
    unittest.main()
