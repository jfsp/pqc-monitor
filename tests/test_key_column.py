#!/usr/bin/env python3
"""
PQC-Monitor: the dashboard's Key column and the domain view's "Key:" line.

Both read a.key_type, a field no API returns (assessments has key_types, a
JSON list), so they always showed "—". They now read key_types.

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2024 PQC-Monitor Contributors
AI-assisted development: portions generated with Claude (Anthropic)
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from dashboard.app import DASHBOARD_HTML


def _js_function(name):
    m = re.search(r"function %s\(.*?\n}\n" % re.escape(name), DASHBOARD_HTML, re.S)
    assert m, name
    return m.group(0)


class TestKeyColumn(unittest.TestCase):

    def test_no_key_type_field_read(self):
        self.assertIsNone(re.search(r"\b[ab]\.key_type\b", DASHBOARD_HTML))

    def test_latest_assessments_carry_key_types(self):
        from data.database import Database
        tmp = tempfile.mkdtemp()
        try:
            db = Database(os.path.join(tmp, "k.db"))
            run = db.create_run(["a.example"])
            db.save_assessment(run, {"domain": "a.example", "score": 70,
                                     "level": "moderate", "findings": [],
                                     "services_assessed": 1,
                                     "key_types_found": ["ECDSA", "RSA"]})
            row = [r for r in db.get_latest_assessments() if r["domain"] == "a.example"][0]
            self.assertEqual(json.loads(row["key_types"]), ["ECDSA", "RSA"])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    @unittest.skipUnless(shutil.which("node"), "node not installed")
    def test_key_types_text(self):
        js = (_js_function("tryJSON") + _js_function("keyTypesText") + """
const out = [
  keyTypesText({key_types: '["ECDSA","RSA"]'}),
  keyTypesText({key_types: ['RSA']}),
  keyTypesText({key_types: null}),
  keyTypesText({key_types: 'not json'}),
  keyTypesText({key_types: '{"a":1}'}),
  keyTypesText({key_types: '[1,"RSA"]'}),
  keyTypesText(null),
];
console.log(JSON.stringify(out));
""")
        r = subprocess.run(["node", "-e", js], capture_output=True, text=True, timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout),
                         ["ECDSA, RSA", "RSA", "", "", "", "RSA", ""])


if __name__ == "__main__":
    unittest.main()
