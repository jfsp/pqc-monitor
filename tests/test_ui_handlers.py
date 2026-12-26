#!/usr/bin/env python3
"""
PQC-Monitor: dashboard and admin page script checks (HANDOVER 8.8 item 11,
UI part).

  * No inline handler builds a JS string from a template value:
    onclick="f('${esc(name)}')" is HTML-decoded by the browser before the
    JS runs, so a quote in an organisation / list / community / domain name
    broke out of the string (usernames were not even escaped). Values
    travel in data-* attributes instead.
  * ↻ Refresh re-reads the org / region / country selects instead of
    resetting the filters while the selects kept their values.

Verified in a browser with Playwright when written; these checks keep the
patterns from coming back.

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2024 PQC-Monitor Contributors
AI-assisted development: portions generated with Claude (Anthropic)
"""

import os
import re
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("PQC_ADMIN_PASSWORD", "changeme123")

# a template value interpolated into a quoted JS string inside an inline
# handler, e.g. onclick="f('${esc(name)}')" or onclick="f('${u.username}')"
_INLINE_ESC = re.compile(r"""on\w+="[^"]*['`]\$\{""")


class TestUiHandlers(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        import auth.auth_routes as _ar
        _ar._login_attempts.clear()
        from app_factory import create_app
        cls.tmp = tempfile.mkdtemp()
        app = create_app({"db_path": os.path.join(cls.tmp, "u.db"), "https_enabled": False,
                          "secret_key": "test-secret-32-chars-exactly!!!"})
        app.config["TESTING"] = True
        c = app.test_client()
        c.post("/login", data={"username": "admin", "password": "changeme123"},
               follow_redirects=True)
        cls.admin = c.get("/admin/").data.decode()
        cls.dash = c.get("/app/").data.decode()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_no_escaped_values_inside_inline_js_strings(self):
        self.assertIn("deleteOrg", self.admin)
        self.assertEqual(_INLINE_ESC.findall(self.admin), [])
        self.assertEqual(_INLINE_ESC.findall(self.dash), [])
        for fn in ("deleteList", "openOrgDomains", "deleteOrg", "deleteCommunity"):
            self.assertIn(f"{fn}(", self.admin)
        self.assertIn("this.dataset.name", self.admin)
        self.assertIn("removeMember(this.dataset.domain)", self.admin)
        self.assertIn("toggleKnown(this.dataset.domain, this.checked)", self.admin)
        self.assertIn("deleteUser(${u.id}, this.dataset.name)", self.admin)

    def test_refresh_keeps_filters(self):
        body = self.dash[self.dash.index("async function loadAssessments"):]
        body = body[:body.index("function populateOrgDropdown")]
        self.assertNotIn("_activeOrg      = '';", body)
        self.assertIn("_activeOrg     = document.getElementById('filter-org')?.value", body)


if __name__ == "__main__":
    unittest.main()
