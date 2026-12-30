#!/usr/bin/env python3
"""
PQC-Monitor: HSTS behind a same-host redirect (scanner/net.py https_head).

During testing it was observed that some sites answer HEAD / with a
redirect to a path on the same host and no Strict-Transport-Security
header, while the page it redirects to sends it. The scanner read only the
first response and reported "no HSTS". https_head(follow_same_host=N) now follows redirects that stay on
https://host:port; redirects to another host, scheme or port are not
followed.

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

from scanner import net
from scanner.net import _same_host_path, https_head
from tests.test_scanner_deadlines import _Dripper, _tls_ctx


def setUpModule():
    net.set_allow_private(True)


def tearDownModule():
    net.set_allow_private(False)


class TestSameHostPath(unittest.TestCase):

    def test_relative_and_absolute(self):
        self.assertEqual(_same_host_path("a.example", 443, "/", "/en/"), "/en/")
        self.assertEqual(_same_host_path("a.example", 443, "/x/", "y?z=1"), "/x/y?z=1")
        self.assertEqual(_same_host_path("a.example", 443, "/", "https://A.example/p"), "/p")
        self.assertEqual(_same_host_path("a.example", 443, "/", "https://a.example:443/p"), "/p")

    def test_not_followed(self):
        for loc in ("https://b.example/", "http://a.example/", "https://a.example:8443/",
                    "//b.example/", "", "/a b", "/a\r\nX: y", "/caf\u00e9",
                    "https://a.example/" + "x" * 3000):
            self.assertIsNone(_same_host_path("a.example", 443, "/", loc), loc)


class TestHeadRedirect(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.ctx = _tls_ctx(self.tmp)
        self.requests = []

    def tearDown(self):
        self.srv.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def serve(self, routes):
        """routes: path -> raw response head (without the final CRLF)."""
        def h(c, stop):
            line = c.recv(4096).split(b"\r\n", 1)[0].decode()
            path = line.split(" ")[1]
            self.requests.append(path)
            head = routes.get(path, "HTTP/1.1 404 Not Found")
            c.sendall(head.encode() + b"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        self.srv = _Dripper(h, self.ctx)
        return self.srv.port

    def test_hsts_after_redirect(self):
        port = self.serve({
            "/": "HTTP/1.1 301 Moved Permanently\r\nLocation: /en/",
            "/en/": "HTTP/1.1 200 OK\r\n"
                        "Strict-Transport-Security: max-age=31536000; includeSubDomains",
        })
        h = https_head("127.0.0.1", port, 4, follow_same_host=3)
        self.assertEqual(h.get("strict-transport-security"),
                         "max-age=31536000; includeSubDomains")
        self.assertEqual(self.requests, ["/", "/en/"])

    def test_default_does_not_follow(self):
        port = self.serve({"/": "HTTP/1.1 301 Moved\r\nLocation: /p",
                           "/p": "HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=1"})
        h = https_head("127.0.0.1", port, 4)
        self.assertNotIn("strict-transport-security", h)
        self.assertEqual(self.requests, ["/"])

    def test_hsts_on_redirect_itself(self):
        port = self.serve({"/": "HTTP/1.1 301 Moved\r\nLocation: /p\r\n"
                                "Strict-Transport-Security: max-age=5"})
        h = https_head("127.0.0.1", port, 4, follow_same_host=3)
        self.assertEqual(h.get("strict-transport-security"), "max-age=5")
        self.assertEqual(self.requests, ["/"])

    def test_other_host_not_followed(self):
        port = self.serve({"/": "HTTP/1.1 302 Found\r\nLocation: https://elsewhere.example/"})
        h = https_head("127.0.0.1", port, 4, follow_same_host=3)
        self.assertEqual(h.get("location"), "https://elsewhere.example/")
        self.assertEqual(self.requests, ["/"])

    def test_loop_bounded(self):
        port = self.serve({"/": "HTTP/1.1 301 Moved\r\nLocation: /"})
        https_head("127.0.0.1", port, 4, follow_same_host=3)
        self.assertEqual(len(self.requests), 4)

    def test_chain_validator_uses_it(self):
        from scanner.chain_validator import _fetch_http_security_headers
        port = self.serve({"/": "HTTP/1.1 301 Moved\r\nLocation: /p",
                           "/p": "HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=600"})
        r = _fetch_http_security_headers("127.0.0.1", port, 4)
        self.assertTrue(r["has_hsts"])
        self.assertEqual(r["hsts_max_age"], 600)


if __name__ == "__main__":
    unittest.main()
