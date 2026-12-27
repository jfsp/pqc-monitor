#!/usr/bin/env python3
"""
PQC-Monitor: scanner reads are bounded in time and size.

Regression cover (HANDOVER 8.9 S2.6 follow-up): socket timeouts
applied per recv(), so a scanned server sending one byte at a time kept a
probe running indefinitely. The scan run never finished, the scheduler kept
its scan lock and later scheduled scans never ran. Covered here: the
STARTTLS line readers (probe_starttls, group enumeration over STARTTLS),
the raw TLS record reader (group and cipher enumeration) and the HTTP HEAD
used for HSTS and CDN detection.

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2024 PQC-Monitor Contributors
AI-assisted development: portions generated with Claude (Anthropic)
"""

import datetime
import os
import shutil
import socket
import ssl
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

DRIP = 0.2          # seconds between bytes, below every timeout used here
# starttls_probe bounds each reply at about 6x the timeout (line reader 2x
# inside a 4x multi-line budget); a probe reads several replies. The bound
# checked here is "finishes", not a tight figure.
STARTTLS_BOUND = 15



def setUpModule():
    # Local test servers listen on 127.0.0.1, which scanner connections
    # refuse unless private addresses are allowed (scanner/net.py).
    from scanner import net
    net.set_allow_private(True)


def tearDownModule():
    from scanner import net
    net.set_allow_private(False)

class _Dripper:
    """Accepts connections and runs *handler(conn)*; closes on shutdown."""

    def __init__(self, handler, ctx=None):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.handler, self.ctx, self.stop = handler, ctx, threading.Event()
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while not self.stop.is_set():
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(c,), daemon=True).start()

    def _one(self, c):
        try:
            if self.ctx:
                c = self.ctx.wrap_socket(c, server_side=True)
            self.handler(c, self.stop)
        except Exception:
            pass
        finally:
            try:
                c.close()
            except Exception:
                pass

    def close(self):
        self.stop.set()
        self.sock.close()


def _drip(data_prefix, byte=b"x"):
    def h(c, stop):
        c.sendall(data_prefix)
        while not stop.is_set():
            c.sendall(byte)
            time.sleep(DRIP)
    return h


def _tls_ctx(tmp):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    now = datetime.datetime.now(datetime.timezone.utc)
    k = ec.generate_private_key(ec.SECP256R1())
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (x509.CertificateBuilder().subject_name(n).issuer_name(n)
            .public_key(k.public_key()).serial_number(1)
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=9)).sign(k, hashes.SHA256()))
    cp, kp = os.path.join(tmp, "c.pem"), os.path.join(tmp, "k.pem")
    with open(cp, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(kp, "wb") as f:
        f.write(k.private_bytes(serialization.Encoding.PEM,
                                serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cp, kp)
    return ctx


class TestScannerDeadlines(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.servers = []

    def tearDown(self):
        for s in self.servers:
            s.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def serve(self, handler, ctx=None):
        srv = _Dripper(handler, ctx)
        self.servers.append(srv)
        return srv.port

    def timed(self, fn, *args, **kw):
        t0 = time.monotonic()
        result = fn(*args, **kw)
        return result, time.monotonic() - t0

    def test_starttls_greeting_drip(self):
        from scanner import starttls_probe
        port = self.serve(_drip(b"220-"))
        starttls_probe._PORT_PROTOCOL[port] = "smtp"
        try:
            r, took = self.timed(starttls_probe.probe_starttls, "127.0.0.1", port, 1)
        finally:
            starttls_probe._PORT_PROTOCOL.pop(port, None)
        self.assertFalse(r["success"])
        self.assertLess(took, STARTTLS_BOUND)

    def test_endless_continuation_lines_capped(self):
        from scanner.starttls_probe import _recv_multiline, _MAX_REPLY
        port = self.serve(lambda c, stop: [c.sendall(b"250-" + b"a" * 60 + b"\r\n")
                                           for _ in range(20000) if not stop.is_set()])
        with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
            data, took = self.timed(_recv_multiline, s, 2)
        self.assertLessEqual(len(data), _MAX_REPLY + 4096)
        self.assertLess(took, 4)

    def test_group_enum_over_starttls_drip(self):
        from scanner.group_enum import enumerate_groups
        port = self.serve(_drip(b"220-"))
        r, took = self.timed(enumerate_groups, "127.0.0.1", port, timeout=1, starttls="smtp")
        self.assertFalse(r.success)
        self.assertLess(took, STARTTLS_BOUND)

    def test_tls_record_drip(self):
        from scanner.group_enum import enumerate_groups
        def h(c, stop):
            c.recv(4096)
            c.sendall(b"\x16\x03\x03\x40\x00")          # announces a 16 KB record
            while not stop.is_set():
                c.sendall(b"\x02")
                time.sleep(DRIP)
        port = self.serve(h)
        groups = {"x25519": 0x001D, "secp256r1": 0x0017}
        r, took = self.timed(enumerate_groups, "127.0.0.1", port, timeout=1, groups=groups)
        self.assertEqual(sorted(r.inconclusive_groups), sorted(groups))
        self.assertLess(took, 6)

    def test_oversized_record_refused(self):
        from scanner.group_enum import _recv_record
        port = self.serve(lambda c, stop: c.sendall(b"\x16\x03\x03\xff\xff"))
        with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
            with self.assertRaises(ValueError):
                _recv_record(s)

    def test_http_head_header_drip(self):
        from scanner.net import https_head
        def h(c, stop):
            c.recv(4096)
            c.sendall(b"HTTP/1.1 200 OK\r\nX-Slow: ")
            while not stop.is_set():
                c.sendall(b"y")
                time.sleep(DRIP)
        port = self.serve(h, _tls_ctx(self.tmp))
        headers, took = self.timed(https_head, "127.0.0.1", port, 1)
        self.assertEqual(headers, {})
        self.assertLess(took, 4)

    def test_http_head_normal(self):
        from scanner.net import https_head
        def h(c, stop):
            c.recv(4096)
            c.sendall(b"HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=600\r\n"
                      b"Content-Length: 0\r\n\r\n")
        port = self.serve(h, _tls_ctx(self.tmp))
        self.assertEqual(https_head("127.0.0.1", port, 3).get("strict-transport-security"),
                         "max-age=600")

    def test_normal_smtp_reply_still_parsed(self):
        from scanner.starttls_probe import _recv_multiline
        port = self.serve(lambda c, stop: c.sendall(
            b"220-mx.example ESMTP\r\n220 ready\r\n"))
        with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
            self.assertEqual(_recv_multiline(s, 2), b"220-mx.example ESMTP\r\n220 ready\r\n")


if __name__ == "__main__":
    unittest.main()
