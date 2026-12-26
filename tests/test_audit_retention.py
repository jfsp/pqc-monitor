#!/usr/bin/env python3
"""
Audit log retention (delta S3): at least 13 months by default, configurable per
environment, never deletes on an invalid value.

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2024 PQC-Monitor Contributors
AI-assisted development: portions generated with Claude (Anthropic)
"""

import os
import shutil
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from data.database import Database
from scheduler.scan_scheduler import ScanScheduler


class TestAuditRetention(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = Database(os.path.join(self.tmp, "a.db"))
        now = datetime.now(timezone.utc)
        with self.db._connect() as conn:
            for days in (1, 100, 396, 402, 404, 900):
                conn.execute("INSERT INTO audit_log (username, action, timestamp) "
                             "VALUES ('u', ?, ?)",
                             (f"d{days}", (now - timedelta(days=days)).isoformat()))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def actions(self):
        with self.db._connect() as conn:
            return [r[0] for r in conn.execute("SELECT action FROM audit_log ORDER BY id")]

    def purge(self, **cfg):
        return ScanScheduler(None, self.db, cfg).purge_audit_log()

    def test_default_keeps_at_least_13_months(self):
        # 13 calendar months are 395-397 days
        self.assertEqual(self.purge(), 2)
        self.assertEqual(self.actions(), ["d1", "d100", "d396", "d402", "audit.purged"])
        self.assertEqual(self.purge(), 0)                       # nothing to log twice
        self.assertEqual(self.actions().count("audit.purged"), 1)

    def test_configured_values(self):
        self.assertEqual(self.purge(audit_retention_months="36"), 0)
        self.assertEqual(self.purge(audit_retention_months=0), 0)
        with self.assertLogs("scheduler.scan_scheduler", "WARNING") as log:
            self.assertEqual(self.purge(audit_retention_months=3), 5)
        self.assertIn("below the 13-month policy", log.output[0])

    def test_invalid_value_deletes_nothing(self):
        for bad in ("abc", "", None, -1, "1.5", [], "99999999999"):
            with self.assertLogs("scheduler.scan_scheduler", "ERROR"):
                self.assertEqual(self.purge(audit_retention_months=bad), 0, bad)
        self.assertEqual(len(self.actions()), 6)

    def test_daemon_purges_at_start(self):
        s = ScanScheduler(None, self.db, {}, tick_seconds=1)
        s.start()
        try:
            for _ in range(50):
                if "audit.purged" in self.actions():
                    break
                time.sleep(0.1)
        finally:
            s.stop()
        self.assertIn("audit.purged", self.actions())

    def test_config_and_environment(self):
        from pqc_monitor import load_config
        path = os.path.join(self.tmp, "c.yaml")
        for text, env, want in (("audit:\n", "", 13), ("x: 1\n", "", 13),
                                ("audit: {retention_months: 24}\n", "", 24),
                                ("audit: {retention_months: 0}\n", "", 0),
                                ("audit: {retention_months: 24}\n", "36", "36"),
                                ("audit: {retention_months: 24}\n", "0", "0")):
            with open(path, "w") as f:
                f.write(text)
            with mock.patch.dict(os.environ, {"PQC_AUDIT_RETENTION_MONTHS": env}):
                self.assertEqual(load_config(path)["audit_retention_months"], want)

    def test_purge_uses_the_timestamp_index(self):
        with self.db._connect() as conn:
            plan = conn.execute("EXPLAIN QUERY PLAN DELETE FROM audit_log "
                                "WHERE timestamp < 'x'").fetchall()
        self.assertIn("idx_audit_ts", " ".join(str(tuple(r)) for r in plan))


if __name__ == "__main__":
    unittest.main()
