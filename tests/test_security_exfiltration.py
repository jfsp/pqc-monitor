#!/usr/bin/env python3
"""
Security audit 2026-12-26, delta S1: paths that exposed accounts, e-mails or
password hashes.
  - server data written into the pages without escaping (stored XSS; the audit
    log shows the username of failed, i.e. unauthenticated, logins)
  - HTML injection into the PDF reports (WeasyPrint reads file:// URLs)
  - session key: template values refused, PQC_SECRET_KEY honoured
  - password-reset link host taken from the request
  - login redirect to another site
  - run domain lists in /api/summary; caching of per-user responses

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2024 PQC-Monitor Contributors
AI-assisted development: portions generated with Claude (Anthropic)
"""

import os
import re
import shutil
import sys
import tempfile
import threading
import unittest
from unittest import mock
from urllib.parse import quote

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

KEY = "test-secret-32-chars-exactly!!!"
# ${obj.field...} right after a tag or attribute quote, i.e. written raw.
_RAW = re.compile(r'[>"]\$\{\w+\??\.(\w+)')
# Numbers, booleans and expressions whose output is a literal or is escaped.
_RAW_OK = {
    "id", "org_count", "domain_count", "user_count", "is_active", "has_pqc", "score",
    "current_score", "score_after_phase1", "score_after_phase2", "score_after_phase3",
    "cert_expiry_days", "days_to_expiry", "chain_complete", "chain_length",
    "recommended_count", "acceptable_count", "deprecated_count", "disallowed_count",
    "length", "monitored", "stale_days", "avg_score", "critical", "weak", "moderate",
    "ready", "no_tls", "pqc_count", "enabled", "hybrid_certs", "total_certs",
    "interval_days", "map", "country_code", "tls_version",
}


class _Base(unittest.TestCase):

    def setUp(self):
        import auth.auth_routes as _ar
        _ar._login_attempts.clear()
        self.tmp = tempfile.mkdtemp()
        self.db_path = os.path.join(self.tmp, "s.db")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def app(self, **cfg):
        from app_factory import create_app
        app = create_app({"db_path": self.db_path, "https_enabled": False,
                          "secret_key": KEY, **cfg})
        app.config["TESTING"] = True
        return app

    def user(self, app, name, role, password="password-123"):
        u = app.config["AUTH_STORE"].create_user(name, f"{name}@example.org", password, role)
        c = app.test_client()
        c.post("/login", data={"username": name, "password": password})
        return u, c


class TestEscaping(_Base):

    def test_no_raw_string_fields_in_templates(self):
        from admin.routes import _ADMIN_HTML
        from dashboard.app import DASHBOARD_HTML
        for html in (_ADMIN_HTML, DASHBOARD_HTML):
            self.assertEqual(set(_RAW.findall(html)) - _RAW_OK, set())
        for f in ("username", "action", "resource||'—'", "ip_address||'—'", "detail||'—'"):
            self.assertIn("${esc(e.%s)}" % f, _ADMIN_HTML)
        for f in ("subject_cn", "issuer_cn"):
            self.assertIn("${esc(c.%s||'—')}" % f, DASHBOARD_HTML)
        self.assertNotIn("report_url) ||", DASHBOARD_HTML)


class TestPdfReports(_Base):

    def test_values_are_escaped_and_nothing_is_fetched(self):
        from reports import community_report as cr
        evil = '<link rel=attachment href="file:///etc/passwd">'
        seen = {}

        class FakeHTML:
            def __init__(self, string, url_fetcher=None):
                seen.update(html=string, fetcher=url_fetcher)

            def write_pdf(self):
                return b"%PDF"

        rows = [{"name": evil, "sector": evil, "country_code": evil, "avg_score": 50.0}]
        fake = mock.Mock(HTML=FakeHTML, CSS=None)
        with mock.patch.dict(sys.modules, {"weasyprint": fake}):
            cr.export_pdf(cr.build_report(evil, "Region", rows))
        self.assertNotIn("<link", seen["html"])
        self.assertGreaterEqual(seen["html"].count("&lt;link"), 4)
        with self.assertRaises(ValueError):
            seen["fetcher"]("file:///etc/passwd")

    def test_region_name_cannot_attach_the_database(self):
        try:
            import weasyprint  # noqa: F401
        except Exception:
            self.skipTest("weasyprint not available")
        app = self.app()
        _, cm = self.user(app, "cm", "community_manager")
        name = f'<link rel=attachment href="file://{self.db_path}">'
        for path in (f"/app/api/regions/{quote(name)}/report.pdf",
                     f"/app/api/countries/{quote(name, safe='')}/report.pdf"):
            r = cm.get(path)
            if r.status_code == 200:
                self.assertTrue(r.data.startswith(b"%PDF"))
                self.assertNotIn(b"EmbeddedFile", r.data)


class TestSessionKey(_Base):

    def test_template_and_short_keys_refused_in_production(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        with open(os.path.join(root, "systemd", "pqc-monitor.env")) as f:
            env_tpl = re.search(r"^PQC_SECRET_KEY=(.*)$", f.read(), re.M).group(1)
        for key in ("change-me-in-production", env_tpl, "dev", "", "short-key", None):
            with mock.patch.dict(os.environ, {"PQC_SECRET_KEY": ""}):
                with self.assertRaises(RuntimeError, msg=key):
                    self.app(secret_key=key, https_enabled=True)

    def test_environment_key_wins_unless_it_is_a_template(self):
        with mock.patch.dict(os.environ, {"PQC_SECRET_KEY": "e" * 64}):
            self.assertEqual(self.app(https_enabled=True).secret_key, "e" * 64)
        with mock.patch.dict(os.environ, {
                "PQC_SECRET_KEY": "change-this-to-a-random-64-character-hex-string"}):
            self.assertEqual(self.app(https_enabled=True).secret_key, KEY)

    def test_gunicorn_entry_point_fails_closed_without_config(self):
        import pqc_monitor
        from app_factory import create_app
        with mock.patch.object(pqc_monitor, "load_config", return_value={}):
            self.assertRaises(RuntimeError, create_app)
        with mock.patch.object(pqc_monitor, "load_config", side_effect=ValueError("yaml")):
            self.assertRaises(ValueError, create_app)


class TestResetAndRedirect(_Base):

    class _Mailer:
        enabled = True

        def __init__(self):
            self.sent = []

        def send(self, *a):
            self.sent.append(a)
            return True

    def _forgot(self, **cfg):
        app = self.app(**cfg)
        app.config["MAILER"] = m = self._Mailer()
        app.config["AUTH_STORE"].create_user("victim", "v@example.org", "password-123", "admin")
        r = app.test_client().post("/forgot", data={"identifier": "victim"},
                                   headers={"Host": "evil.example"})
        self.assertIn(b"If an account matches", r.data)
        for t in threading.enumerate():
            if t.name == "reset-mail":
                t.join(10)
        return m.sent

    def test_reset_link_never_uses_the_request_host(self):
        self.assertEqual(self._forgot(), [])

    def test_reset_link_uses_base_url(self):
        sent = self._forgot(reset={"base_url": "https://pqc.example.org/"})
        self.assertIn("https://pqc.example.org/reset/", sent[0][2])
        self.assertNotIn("evil.example", sent[0][2] + sent[0][3])

    def test_login_redirect_stays_on_site(self):
        app = self.app()
        app.config["AUTH_STORE"].create_user("u", "u@example.org", "password-123", "analyst")
        cases = {"/\t/evil.example": "/app/", "/\\evil.example": "/app/",
                 "//evil.example": "/app/", "https://h//evil.example": "/app/",
                 "javascript:alert(1)": "/app/", "http://[bad": "/app/",
                 "http://localhost/app/?a=1": "/app/?a=1", "/admin/": "/admin/"}
        for nxt, want in cases.items():
            import auth.auth_routes as _ar
            _ar._login_attempts.clear()
            r = app.test_client().post("/login?next=" + quote(nxt),
                                       data={"username": "u", "password": "password-123"})
            self.assertEqual(r.headers["Location"], want, repr(nxt))


class TestScopeAndCaching(_Base):

    def test_summary_runs_are_scoped_and_carry_no_domain_list(self):
        app = self.app()
        db = app.config["PQC_DB"]
        org = db.create_organisation("Mine")
        db.set_org_domains(org, ["mine.example"])
        for doms in (["mine.example", "other-bank.example"], ["other-bank.example"]):
            run = db.create_run(doms)
            for d in doms:
                db.save_assessment(run, {"domain": d, "score": 50, "level": "weak"})
        u, c = self.user(app, "an", "analyst")
        app.config["AUTH_STORE"].set_user_orgs(u.id, [org])
        r = c.get("/app/api/summary")
        self.assertNotIn(b"other-bank.example", r.data)
        runs = r.get_json()["recent_runs"]
        self.assertEqual([x["domain_count"] for x in runs], [1])

    def test_responses_are_not_cacheable(self):
        app = self.app()
        _, adm = self.user(app, "root", "admin")
        for path in ("/admin/api/users", "/admin/", "/app/", "/login",
                     "/app/api/countries/ES/report.csv", "/app/api/export"):
            r = adm.get(path)
            self.assertEqual(r.headers["Cache-Control"], "no-store", path)
            for d in ("object-src 'none'", "base-uri 'none'", "form-action 'self'"):
                self.assertIn(d, r.headers["Content-Security-Policy"])


if __name__ == "__main__":
    unittest.main()
