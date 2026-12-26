#!/usr/bin/env python3
"""
PQC-Monitor: client IP resolution (auth/middleware._get_client_ip) used by
the /login and /forgot rate limits and the audit log.

The leftmost X-Forwarded-For element used to be trusted, so any client could
pick its own rate-limit bucket and forge audit IPs.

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


def _app(tmp, **extra):
    import auth.auth_routes as _ar
    _ar._login_attempts.clear()
    from app_factory import create_app
    cfg = {"db_path": os.path.join(tmp, "c.db"), "https_enabled": False,
           "secret_key": "test-secret-32-chars-exactly!!!"}
    cfg.update(extra)
    app = create_app(cfg)
    app.config["TESTING"] = True
    return app


class TestClientIp(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def ip(self, app, remote, headers):
        from auth.middleware import _get_client_ip
        with app.test_request_context("/", headers=headers,
                                      environ_base={"REMOTE_ADDR": remote}):
            return _get_client_ip()

    def test_default_x_real_ip_from_localhost(self):
        app = _app(self.tmp)
        self.assertEqual(self.ip(app, "127.0.0.1", {"X-Real-IP": "198.51.100.7"}),
                         "198.51.100.7")
        self.assertEqual(self.ip(app, "::1", {"X-Real-IP": "2001:db8::5"}), "2001:db8::5")

    def test_spoofed_x_forwarded_for_ignored(self):
        app = _app(self.tmp)
        h = {"X-Forwarded-For": "203.0.113.66, 198.51.100.7",
             "X-Real-IP": "198.51.100.7"}
        self.assertEqual(self.ip(app, "127.0.0.1", h), "198.51.100.7")

    def test_untrusted_peer_headers_ignored(self):
        app = _app(self.tmp)
        self.assertEqual(self.ip(app, "192.0.2.50", {"X-Real-IP": "203.0.113.66",
                                                     "CF-Connecting-IP": "203.0.113.66"}),
                         "192.0.2.50")

    def test_invalid_header_falls_back_to_peer(self):
        app = _app(self.tmp)
        self.assertEqual(self.ip(app, "127.0.0.1", {"X-Real-IP": "not-an-ip"}), "127.0.0.1")
        self.assertEqual(self.ip(app, "127.0.0.1", {}), "127.0.0.1")

    def test_cloudflare_header(self):
        app = _app(self.tmp, client_ip_header="CF-Connecting-IP")
        h = {"CF-Connecting-IP": "198.51.100.9", "X-Real-IP": "::1",
             "X-Forwarded-For": "203.0.113.66"}
        self.assertEqual(self.ip(app, "::1", h), "198.51.100.9")

    def test_x_forwarded_for_uses_rightmost(self):
        app = _app(self.tmp, client_ip_header="X-Forwarded-For")
        self.assertEqual(self.ip(app, "127.0.0.1",
                                 {"X-Forwarded-For": "203.0.113.66, 198.51.100.7"}),
                         "198.51.100.7")

    def test_trusted_proxies_string_and_invalid_entries(self):
        app = _app(self.tmp, trusted_proxies="10.0.0.0/8, bogus")
        self.assertEqual(self.ip(app, "10.1.2.3", {"X-Real-IP": "198.51.100.7"}),
                         "198.51.100.7")
        self.assertEqual(self.ip(app, "127.0.0.1", {"X-Real-IP": "198.51.100.7"}),
                         "127.0.0.1")

    def test_login_rate_limit_not_bypassed_by_xff(self):
        app = _app(self.tmp, client_ip_header="CF-Connecting-IP")
        c = app.test_client()
        env = {"REMOTE_ADDR": "::1"}
        for i in range(10):
            c.post("/login", data={"username": "x", "password": "y"},
                   headers={"CF-Connecting-IP": "198.51.100.9",
                            "X-Forwarded-For": f"203.0.113.{i}"},
                   environ_base=env)
        r = c.post("/login", data={"username": "x", "password": "y"},
                   headers={"CF-Connecting-IP": "198.51.100.9",
                            "X-Forwarded-For": "203.0.113.200"}, environ_base=env)
        self.assertIn(b"Too many login attempts", r.data)
        r = c.post("/login", data={"username": "x", "password": "y"},
                   headers={"CF-Connecting-IP": "198.51.100.10"}, environ_base=env)
        self.assertNotIn(b"Too many login attempts", r.data)


if __name__ == "__main__":
    unittest.main()
