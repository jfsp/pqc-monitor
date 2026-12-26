#!/usr/bin/env python3
"""
PQC-Monitor: `pqc_monitor.py community ...` uses the configured database.

Regression cover: the subcommands read ctx.obj.get("db_path") while ctx.obj
is {"config": {...}}, so they always opened (or created) the relative
data/pqc_monitor.db of the current directory.

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2024 PQC-Monitor Contributors
AI-assisted development: portions generated with Claude (Anthropic)
"""

import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))


class TestCommunityCli(unittest.TestCase):

    def setUp(self):
        from data.database import Database
        self.tmp = tempfile.mkdtemp()
        self.db_path = os.path.join(self.tmp, "conf.db")
        self.db = Database(self.db_path)
        self.org = self.db.create_organisation("Bank A")
        self.cfg = os.path.join(self.tmp, "config.yaml")
        with open(self.cfg, "w") as f:
            f.write(f"database:\n  path: {self.db_path}\n")
        self.cwd = os.getcwd()
        self.work = os.path.join(self.tmp, "work")
        os.makedirs(self.work)
        os.chdir(self.work)

    def tearDown(self):
        os.chdir(self.cwd)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_cli(self, *args):
        from click.testing import CliRunner
        import pqc_monitor
        r = CliRunner().invoke(pqc_monitor.cli, ["--config", self.cfg, "community", *args])
        self.assertEqual(r.exit_code, 0, r.output)
        return r.output

    def test_uses_configured_database(self):
        self.run_cli("create", "Banks", "-d", "test")
        cid = self.db.get_communities()[0]["id"]
        self.run_cli("add-org", str(cid), str(self.org))
        self.assertEqual([o["id"] for o in self.db.get_community_orgs(cid)], [self.org])
        self.assertIn("Banks", self.run_cli("list"))
        self.run_cli("remove-org", str(cid), str(self.org))
        self.assertEqual(self.db.get_community_orgs(cid), [])
        # nothing written relative to the working directory
        self.assertFalse(os.path.exists(os.path.join(self.work, "data")))


if __name__ == "__main__":
    unittest.main()
