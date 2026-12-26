#!/usr/bin/env python3
"""
PQC-Monitor: /app/api/domain/<domain> TLS ports and scans.

Regression cover: after a score-only reassessment (which writes assessments
under a run without raw_scans) the domain view showed no TLS ports, because
the ports were read from the newest assessment's run.

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2024 PQC-Monitor Contributors
AI-assisted development: portions generated with Claude (Anthropic)
"""

import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("PQC_ADMIN_PASSWORD", "changeme123")

DOM = "mail.example"


def _scan(port, ok, ts, version="TLSv1.3"):
    d = {"domain": DOM, "port": port, "success": ok, "timestamp": ts}
    if ok:
        d.update({"tls_version": version, "cipher_suite": "TLS_AES_256_GCM_SHA384"})
    else:
        d["error"] = "timeout"
    return d


class TestDomainDetailPorts(unittest.TestCase):

    def setUp(self):
        from data.database import Database
        import auth.auth_routes as _ar
        _ar._login_attempts.clear()
        self.tmp = tempfile.mkdtemp()
        self.path = os.path.join(self.tmp, "d.db")
        db = self.db = Database(self.path)
        org = db.create_organisation("Org")
        db.set_org_domains(org, [DOM])

        self.probe1 = db.create_run([DOM])
        for s in (_scan(443, True, "2026-09-01T10:00:00+00:00"),
                  _scan(25, True, "2026-09-01T10:00:01+00:00", "TLSv1.2"),
                  _scan(8443, False, "2026-09-01T10:00:02+00:00")):
            db.save_scan_result(self.probe1, s)
        db.save_assessment(self.probe1, {"domain": DOM, "score": 60, "level": "moderate",
                                         "assessment_timestamp": "2026-09-01T10:01:00+00:00",
                                         "findings": []})
        # score-only reassessment: newer assessment, no raw_scans
        self.reassess = db.create_run([DOM])
        db.save_assessment(self.reassess, {"domain": DOM, "score": 62, "level": "moderate",
                                           "assessment_timestamp": "2026-09-05T00:00:00+00:00",
                                           "findings": []})
        from app_factory import create_app
        app = create_app({"db_path": self.path, "https_enabled": False,
                          "secret_key": "test-secret-32-chars-exactly!!!"})
        app.config["TESTING"] = True
        self.c = app.test_client()
        self.c.post("/login", data={"username": "admin", "password": "changeme123"},
                    follow_redirects=True)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def detail(self):
        r = self.c.get(f"/app/api/domain/{DOM}")
        self.assertEqual(r.status_code, 200)
        return r.get_json()

    def test_ports_survive_score_only_reassess(self):
        d = self.detail()
        self.assertEqual([(p["port"], p["tls_version"]) for p in d["tls_ports"]],
                         [(25, "TLSv1.2"), (443, "TLSv1.3")])
        self.assertEqual(d["probed_run_id"], self.probe1)
        self.assertEqual(len(d["scans"]), 3)

    def test_newer_probe_wins(self):
        probe2 = self.db.create_run([DOM])
        for s in (_scan(443, False, "2026-09-10T10:00:00+00:00"),
                  _scan(25, True, "2026-09-10T10:00:01+00:00")):
            self.db.save_scan_result(probe2, s)
        d = self.detail()
        self.assertEqual([p["port"] for p in d["tls_ports"]], [25])
        self.assertEqual(d["probed_run_id"], probe2)
        self.assertTrue(all(s["timestamp"].startswith("2026-09-10") for s in d["scans"]))

    def test_never_probed(self):
        self.db.set_org_domains(self.db.create_organisation("Other"), ["new.example"])
        r = self.c.get("/app/api/domain/new.example").get_json()
        self.assertEqual((r["tls_ports"], r["scans"], r["probed_run_id"]), ([], [], None))


if __name__ == "__main__":
    unittest.main()
