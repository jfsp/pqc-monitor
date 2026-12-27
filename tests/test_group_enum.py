#!/usr/bin/env python3
"""
PQC-Monitor: offered key-exchange group enumeration (scanner/group_enum.py)
over direct TLS and over SMTP STARTTLS, against local OpenSSL servers.

The STARTTLS path enumerates in server preference order (offered + 1
sessions); it must find the same groups as the per-group direct probe.

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2024 PQC-Monitor Contributors
AI-assisted development: portions generated with Claude (Anthropic)
"""

import datetime
import os
import shutil
import socket
import ssl
import struct
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from scanner.group_enum import (GROUPS, enumerate_groups, _build_client_hello,
                                _enumerate_by_preference, GroupEnumResult)
from scanner.starttls_probe import probe_starttls



def setUpModule():
    # Local test servers listen on 127.0.0.1, which scanner connections
    # refuse unless private addresses are allowed (scanner/net.py).
    from scanner import net
    net.set_allow_private(True)


def tearDownModule():
    from scanner import net
    net.set_allow_private(False)

def _server_ctx(tmp):
    now = datetime.datetime.now(datetime.timezone.utc)
    k = ec.generate_private_key(ec.SECP256R1())
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n)
         .public_key(k.public_key()).serial_number(1)
         .not_valid_before(now - datetime.timedelta(days=1))
         .not_valid_after(now + datetime.timedelta(days=30)).sign(k, hashes.SHA256()))
    cp, kp = os.path.join(tmp, "c.pem"), os.path.join(tmp, "k.pem")
    with open(cp, "wb") as f:
        f.write(c.public_bytes(serialization.Encoding.PEM))
    with open(kp, "wb") as f:
        f.write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cp, kp)
    return ctx


class _Server:
    """Sequential TLS server; mode 'tls', 'smtp' (STARTTLS) or 'smtp-nostarttls'."""

    def __init__(self, ctx, mode):
        self.ctx, self.mode, self.connections = ctx, mode, 0
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    @staticmethod
    def _line(c):
        buf = b""
        while not buf.endswith(b"\n"):
            b = c.recv(1)
            if not b:
                break
            buf += b
        return buf

    def _serve(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            self.connections += 1
            c.settimeout(3)
            try:
                if self.mode.startswith("smtp"):
                    c.sendall(b"220-test.local ESMTP\r\n220 ready\r\n")
                    self._line(c)                                   # EHLO
                    if self.mode == "smtp":
                        c.sendall(b"250-test.local\r\n250-PIPELINING\r\n250 STARTTLS\r\n")
                        if not self._line(c).upper().startswith(b"STARTTLS"):
                            c.close()
                            continue
                        c.sendall(b"220 2.0.0 go ahead\r\n")
                    else:
                        c.sendall(b"250-test.local\r\n250 PIPELINING\r\n")
                        self._line(c)
                        c.close()
                        continue
                s = self.ctx.wrap_socket(c, server_side=True)
                try:
                    s.recv(1)
                except Exception:
                    pass
                s.close()
            except Exception:
                try:
                    c.close()
                except Exception:
                    pass

    def close(self):
        self.sock.close()


class TestClientHello(unittest.TestCase):

    def _groups_ext(self, rec):
        body = rec[5 + 4:]
        p = 2 + 32
        p += 1 + body[p]                                  # session id
        p += 2 + struct.unpack("!H", body[p:p + 2])[0]    # cipher suites
        p += 1 + body[p]                                  # compression
        end = p + 2 + struct.unpack("!H", body[p:p + 2])[0]
        p += 2
        while p < end:
            t, ln = struct.unpack("!HH", body[p:p + 4])
            if t == 0x000A:
                d = body[p + 4:p + 4 + ln]
                n = struct.unpack("!H", d[:2])[0]
                return [struct.unpack("!H", d[2 + i:4 + i])[0] for i in range(0, n, 2)]
            p += 4 + ln
        return None

    def test_single_and_list(self):
        self.assertEqual(self._groups_ext(_build_client_hello("a.example", 0x11EC)), [0x11EC])
        self.assertEqual(self._groups_ext(_build_client_hello("a.example", [0x11EC, 0x001D])),
                         [0x11EC, 0x001D])


class TestOfferedGroups(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.ctx = _server_ctx(cls.tmp)
        cls.tls = _Server(cls.ctx, "tls")
        cls.direct = enumerate_groups("127.0.0.1", cls.tls.port, timeout=3)

    @classmethod
    def tearDownClass(cls):
        cls.tls.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_direct_baseline(self):
        d = self.direct
        self.assertTrue(d.success)
        self.assertIn("x25519", d.offered_groups)
        self.assertIsNone(d.starttls)
        self.assertEqual(set(d.offered_groups) | set(d.unsupported_groups)
                         | set(d.inconclusive_groups), set(GROUPS))

    def test_preference_order_matches_per_group(self):
        r = GroupEnumResult(domain="127.0.0.1", port=self.tls.port, timestamp="", success=False)
        before = self.tls.connections
        _enumerate_by_preference("127.0.0.1", self.tls.port, GROUPS, 3, None, r)
        self.assertEqual(set(r.offered_groups), set(self.direct.offered_groups))
        self.assertEqual(self.tls.connections - before, len(r.offered_groups) + 1)
        self.assertEqual(r.inconclusive_groups, [])

    def test_smtp_starttls(self):
        srv = _Server(self.ctx, "smtp")
        try:
            r = enumerate_groups("127.0.0.1", srv.port, timeout=3, starttls="smtp")
        finally:
            srv.close()
        self.assertTrue(r.success, r.error)
        self.assertEqual(r.starttls, "smtp")
        self.assertEqual(set(r.offered_groups), set(self.direct.offered_groups))
        self.assertTrue(r.tls13_supported)
        # OpenSSL >= 3.5 offers X25519MLKEM768 by default, 3.0 does not:
        # compare with the direct-TLS baseline instead of assuming either.
        self.assertEqual(r.has_pqc_kem, self.direct.has_pqc_kem)
        self.assertEqual(srv.connections, len(r.offered_groups) + 1)
        self.assertEqual(r.to_dict()["starttls"], "smtp")

    def test_smtp_without_starttls(self):
        srv = _Server(self.ctx, "smtp-nostarttls")
        try:
            r = enumerate_groups("127.0.0.1", srv.port, timeout=3, starttls="smtp")
        finally:
            srv.close()
        self.assertFalse(r.success)
        self.assertEqual(srv.connections, 1)
        self.assertEqual(set(r.inconclusive_groups), set(GROUPS))

    def test_probe_starttls_still_works(self):
        """starttls_probe now shares starttls_upgrade() with group_enum."""
        srv = _Server(self.ctx, "smtp")
        try:
            # probe_starttls picks the protocol by port; map the test port
            from scanner import starttls_probe
            starttls_probe._PORT_PROTOCOL[srv.port] = "smtp"
            try:
                r = probe_starttls("127.0.0.1", srv.port, timeout=3)
            finally:
                starttls_probe._PORT_PROTOCOL.pop(srv.port, None)
        finally:
            srv.close()
        self.assertTrue(r["success"], r["error"])
        self.assertEqual(r["source"], "starttls")
        self.assertTrue(r["tls_version"].startswith("TLSv1."))
        srv = _Server(self.ctx, "smtp-nostarttls")
        try:
            from scanner import starttls_probe
            starttls_probe._PORT_PROTOCOL[srv.port] = "smtp"
            try:
                r = probe_starttls("127.0.0.1", srv.port, timeout=3)
            finally:
                starttls_probe._PORT_PROTOCOL.pop(srv.port, None)
        finally:
            srv.close()
        self.assertEqual(r["error"], "smtp_starttls_not_offered")


if __name__ == "__main__":
    unittest.main()
