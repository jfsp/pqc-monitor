#!/usr/bin/env python3
"""
PQC-Monitor: PQC offered but not selected for browsers.

www.bde.es offers X25519MLKEM768, but its own group order puts ffdhe4096,
ffdhe3072, ffdhe2048, secp384r1 and secp256r1 first: every browser in SSL
Labs' simulation negotiates secp384r1. group_enum.probe_browser_selection()
asks the server what it selects for a Chrome-like ClientHello (with real
X25519MLKEM768 + x25519 key shares, and without key shares); the assessor
raises a MEDIUM finding and scores 60 instead of 95 when the answer is not a
PQC group.

The server tests run OpenSSL 3.5 in child processes (see
test_group_enum_openssl35.py) with OpenSSL 3.5 group tuples: "a/b/c" puts
each group in its own tuple, so the server's order decides; "a:b:c" is one
tuple, where the server prefers a group the client sent a key share for.

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2024 PQC-Monitor Contributors
AI-assisted development: portions generated with Claude (Anthropic)
"""

import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from scanner.group_enum import (GROUPS, _build_client_hello, _mlkem768_encaps_key,
                                _browser_key_shares, enumerate_groups)
from tests.test_group_enum_openssl35 import OpenSSLServer, _HAS_35


def setUpModule():
    from scanner import net
    net.set_allow_private(True)


def tearDownModule():
    from scanner import net
    net.set_allow_private(False)


class TestKeyShares(unittest.TestCase):

    def test_encaps_key_well_formed(self):
        ek = _mlkem768_encaps_key()
        self.assertEqual(len(ek), 1184)                   # FIPS 203: 384k + 32, k = 3
        t = ek[:1152]
        for i in range(0, len(t), 3):                     # ByteDecode12, modulus check
            a = t[i] | ((t[i + 1] & 0x0F) << 8)
            b = (t[i + 1] >> 4) | (t[i + 2] << 4)
            self.assertLess(a, 3329)
            self.assertLess(b, 3329)
        self.assertNotEqual(ek, _mlkem768_encaps_key())

    def test_client_hello_carries_shares(self):
        shares = _browser_key_shares()
        self.assertEqual([(g, len(k)) for g, k in shares], [(0x11EC, 1216), (0x001D, 32)])
        rec = _build_client_hello("a.example", [0x11EC, 0x001D], (0x1301,), shares)
        want = struct.pack("!H", 1216 + 32 + 8)
        for g, k in shares:
            want += struct.pack("!HH", g, len(k)) + k
        self.assertIn(struct.pack("!HH", 0x0033, len(want)) + want, rec)
        # default: empty key_share, as before
        self.assertIn(b"\x00\x33\x00\x02\x00\x00", _build_client_hello("a.example", 0x11EC))


def _scan():
    return [{"domain": "a.example", "port": 443, "success": True,
             "timestamp": "2026-12-28T00:00:00+00:00", "tls_version": "TLSv1.3",
             "cipher_suite": "TLS_AES_256_GCM_SHA384",
             "certificate": {"key_type": "EC", "key_size_bits": 256,
                             "signature_algorithm": "ecdsa-with-SHA256",
                             "hash_algorithm": "SHA256", "days_to_expiry": 200}}]


def _genum(**kw):
    g = {"success": True, "offered_groups": ["secp384r1", "X25519MLKEM768", "x25519"],
         "has_pqc_kem": True, "pqc_groups": ["X25519MLKEM768"], "hybrid_only": True}
    g.update(kw)
    return g


class TestAssessor(unittest.TestCase):

    def assess(self, genum):
        from scanner.crypto_assessor import CryptoAssessor
        return CryptoAssessor().assess_domain("a.example", _scan(), group_enum=genum)

    def _not_used(self, a):
        return [f for f in a.findings if "do not use post-quantum" in f.message]

    def test_not_selected_scores_lower_with_medium_finding(self):
        used = self.assess(_genum(browser_group="X25519MLKEM768", pqc_selected=True))
        not_used = self.assess(_genum(browser_group="secp384r1", pqc_selected=False,
                                      server_group_order=True))
        unknown = self.assess(_genum())                    # blob from before the probe
        none = self.assess(_genum(offered_groups=["secp384r1"], has_pqc_kem=False,
                                  pqc_groups=[], hybrid_only=False))
        self.assertEqual(used.score, unknown.score)
        self.assertLess(not_used.score, used.score)
        self.assertGreater(not_used.score, none.score)
        self.assertTrue(not_used.has_pqc)
        [f] = self._not_used(not_used)
        self.assertEqual(f.severity, "medium")
        self.assertIn("secp384r1", f.message)
        self.assertIn("own group order", f.message)
        self.assertEqual(self._not_used(used), [])
        self.assertEqual(self._not_used(unknown), [])

    def test_reassess_uses_the_blob(self):
        """scanner/reassess.py passes the stored group_enum blob: the finding
        appears after a score-only reassessment of a rescanned domain."""
        a = self.assess(_genum(browser_group="x25519", pqc_selected=False))
        self.assertEqual(len(self._not_used(a)), 1)


class TestCBOM(unittest.TestCase):

    def test_service_properties(self):
        import shutil
        import tempfile
        from data.database import Database
        from reports import cbom as C
        from scanner.group_enum import GroupEnumResult
        from tests.test_cbom import build_fixture
        tmp = tempfile.mkdtemp()
        try:
            db = Database(os.path.join(tmp, "c.db"))
            fx = build_fixture(db)
            run = db.create_run(["www.bank.example"])
            g = GroupEnumResult(domain="www.bank.example", port=443,
                                timestamp="2026-12-28T00:00:00+00:00", success=True,
                                offered_groups=["secp384r1", "X25519MLKEM768"],
                                has_pqc_kem=True, pqc_groups=["X25519MLKEM768"],
                                hybrid_only=True, tls13_supported=True,
                                browser_group="secp384r1", browser_group_basis="key_share",
                                pqc_selected=False)
            db.save_domain_extra(run, "www.bank.example", "group_enum", g.to_dict())
            org = db.get_organisation(fx["org"])
            bom = C.generate_org_cbom(db, org, db.get_org_domains(fx["org"]))
            svc = [x for x in bom["services"] if x["name"] == "www.bank.example"][0]
            props = {p["name"]: p["value"] for p in svc["properties"]}
            self.assertEqual(props["pqc-monitor:browser-selected-group"], "secp384r1")
            self.assertEqual(props["pqc-monitor:pqc-selected-by-browser"], "false")
            other = [x for x in bom["services"] if x["name"] == "mail.bank.example"][0]
            self.assertNotIn("pqc-monitor:pqc-selected-by-browser",
                             {p["name"] for p in other.get("properties", [])})
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class _ClientOrderServer:
    """Answers every ClientHello with a HelloRetryRequest for the client's
    first supported group: a server that follows the client's order."""

    def __init__(self, offered):
        import socket
        import threading
        self.offered = set(offered)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()

    @staticmethod
    def _groups(rec):
        body = rec[9:]
        p = 34
        p += 1 + body[p]
        p += 2 + struct.unpack("!H", body[p:p + 2])[0]
        p += 1 + body[p]
        end = p + 2 + struct.unpack("!H", body[p:p + 2])[0]
        p += 2
        while p < end:
            t, ln = struct.unpack("!HH", body[p:p + 4])
            if t == 0x000A:
                d = body[p + 6:p + 4 + ln]
                return [struct.unpack("!H", d[i:i + 2])[0] for i in range(0, len(d), 2)]
            p += 4 + ln
        return []

    def _loop(self):
        from scanner.group_enum import _HRR_RANDOM
        from scanner.net import recv_exact
        import time
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            try:
                c.settimeout(3)
                hdr = recv_exact(c, 5, time.monotonic() + 3)
                rec = hdr + recv_exact(c, struct.unpack("!H", hdr[3:5])[0],
                                       time.monotonic() + 3)
                pick = [g for g in self._groups(rec) if g in self.offered]
                if not pick:
                    c.sendall(b"\x15\x03\x03\x00\x02\x02\x28")
                    continue
                ext = struct.pack("!HHH", 0x0033, 2, pick[0]) + struct.pack("!HHH", 0x002B, 2, 0x0304)
                body = (b"\x03\x03" + _HRR_RANDOM + b"\x00" + b"\x13\x01" + b"\x00"
                        + struct.pack("!H", len(ext)) + ext)
                hs = b"\x02" + struct.pack("!I", len(body))[1:] + body
                c.sendall(b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs)
            except Exception:
                pass
            finally:
                c.close()

    def close(self):
        self.sock.close()


class TestClientOrder(unittest.TestCase):

    def test_client_order_detected(self):
        srv = _ClientOrderServer({0x0018, 0x11EC, 0x001D})   # secp384r1, X25519MLKEM768, x25519
        try:
            r = enumerate_groups("127.0.0.1", srv.port, timeout=3)
        finally:
            srv.close()
        self.assertEqual(set(r.offered_groups), {"secp384r1", "X25519MLKEM768", "x25519"})
        self.assertEqual((r.browser_group, r.browser_group_basis), ("X25519MLKEM768", "key_share"))
        self.assertIs(r.server_group_order, False)
        self.assertIs(r.pqc_selected, True)


@unittest.skipUnless(_HAS_35, "needs OpenSSL >= 3.5 in the ssl module")
class TestAgainstOpenSSL(unittest.TestCase):

    def run_enum(self, groups, server_order, **kw):
        srv = OpenSSLServer(groups, server_order)
        try:
            return enumerate_groups("127.0.0.1", srv.port, timeout=3, **kw)
        finally:
            srv.close()

    def test_bde_like_server_order(self):
        r = self.run_enum("ffdhe4096/ffdhe3072/ffdhe2048/secp384r1/secp256r1/"
                          "X25519MLKEM768/x25519", server_order=True)
        self.assertTrue(r.has_pqc_kem)
        self.assertEqual((r.browser_group, r.browser_group_basis, r.browser_hrr_group),
                         ("secp384r1", "key_share", "secp384r1"))
        self.assertIs(r.server_group_order, True)
        self.assertIs(r.pqc_selected, False)

    def test_pqc_first(self):
        r = self.run_enum("X25519MLKEM768/x25519/secp256r1", server_order=True)
        self.assertEqual((r.browser_group, r.browser_group_basis),
                         ("X25519MLKEM768", "key_share"))
        self.assertIs(r.pqc_selected, True)

    def test_key_share_decides_within_a_tuple(self):
        """One tuple: the server takes the group it has a share for. The
        empty-key_share probe alone would have said secp384r1."""
        r = self.run_enum("secp384r1:X25519MLKEM768:x25519", server_order=True)
        self.assertEqual(r.browser_hrr_group, "secp384r1")
        self.assertEqual(r.browser_group, "X25519MLKEM768")
        self.assertIs(r.pqc_selected, True)

    def test_openssl_35_ignores_server_preference_option(self):
        """Without Options = ServerPreference OpenSSL 3.5 still applies its
        own tuple order to TLS 1.3 groups (observed with 3.5.9)."""
        r = self.run_enum("secp384r1/X25519MLKEM768/x25519", server_order=False)
        self.assertEqual(r.browser_group, "secp384r1")
        self.assertIs(r.pqc_selected, False)

    def test_not_probed_without_pqc_or_when_disabled(self):
        r = self.run_enum("secp384r1/x25519", server_order=True)
        self.assertFalse(r.has_pqc_kem)
        self.assertIsNone(r.browser_group)
        self.assertIsNone(r.pqc_selected)
        r = self.run_enum("secp384r1/X25519MLKEM768", server_order=True,
                          browser_probe=False)
        self.assertTrue(r.has_pqc_kem)
        self.assertIsNone(r.pqc_selected)


if __name__ == "__main__":
    unittest.main()
