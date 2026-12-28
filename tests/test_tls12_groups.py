#!/usr/bin/env python3
"""
PQC-Monitor: TLS 1.2 ECDHE curve enumeration tests
(scanner/group_enum.enumerate_tls12_groups, orchestrator gate, CBOM rendering).

A small fake TLS 1.2 server (pure Python, loopback) answers each ClientHello
with ServerHello + Certificate + ServerKeyExchange, or with an alert, so the
tests need neither network access nor OpenSSL.

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2024 PQC-Monitor Contributors
AI-assisted development: portions generated with Claude (Anthropic)
"""
import os
import shutil
import socket
import struct
import sys
import tempfile
import threading
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from scanner import group_enum as G  # noqa: E402



def setUpModule():
    # The fake servers listen on 127.0.0.1, which scanner connections refuse
    # unless private addresses are allowed (scanner/net.py).
    from scanner import net
    net.set_allow_private(True)


def tearDownModule():
    from scanner import net
    net.set_allow_private(False)


P256, P384, P521, X25519 = 0x0017, 0x0018, 0x0019, 0x001D
RSA_SUITE, ECDSA_SUITE = 0xC02F, 0xC02B


def _parse_client_hello(rec: bytes) -> dict:
    """Fields of a ClientHello record built by _build_tls12_client_hello."""
    assert rec[0] == 0x16
    hs = rec[5:]
    assert hs[0] == 1
    b = hs[4:]
    out = {"version": b[0:2]}
    p = 34
    p += 1 + b[p]
    n = struct.unpack("!H", b[p:p + 2])[0]
    out["suites"] = [struct.unpack("!H", b[p + 2 + i:p + 4 + i])[0] for i in range(0, n, 2)]
    p += 2 + n
    p += 1 + b[p]
    end = p + 2 + struct.unpack("!H", b[p:p + 2])[0]
    p += 2
    exts = {}
    while p < end:
        t, ln = struct.unpack("!HH", b[p:p + 4])
        exts[t] = b[p + 4:p + 4 + ln]
        p += 4 + ln
    out["exts"] = exts
    gl = exts.get(0x000A, b"\x00\x00")
    out["groups"] = [struct.unpack("!H", gl[2 + i:4 + i])[0] for i in range(0, len(gl) - 2, 2)]
    return out


def _records(ctype: int, data: bytes, size: int = 900) -> bytes:
    out = b""
    for i in range(0, len(data), size):
        chunk = data[i:i + size]
        out += bytes([ctype]) + b"\x03\x03" + struct.pack("!H", len(chunk)) + chunk
    return out


def _hs(mtype: int, body: bytes) -> bytes:
    return bytes([mtype]) + len(body).to_bytes(3, "big") + body


def _flight(suite: int, curve: int, ske: bool = True) -> bytes:
    sh = b"\x03\x03" + os.urandom(32) + b"\x00" + struct.pack("!H", suite) + b"\x00\x00\x00"
    msgs = _hs(2, sh) + _hs(11, os.urandom(2500))       # certificate spans records
    if ske:
        msgs += _hs(12, b"\x03" + struct.pack("!H", curve) + b"\x20" + os.urandom(32) + os.urandom(70))
    else:
        msgs += _hs(14, b"")
    return _records(0x16, msgs)


ALERT = b"\x15\x03\x03\x00\x02\x02\x28"                  # fatal handshake_failure


class FakeTls12Server:
    """
    Accepts TLS 1.2 ClientHellos. `curves` = curves it supports, in its
    preference order. cert = 'rsa' | 'ecdsa-p256' (ECDSA: P-256 must be among
    the client's groups). client_order = pick the client's first common curve.
    """

    def __init__(self, curves, cert="rsa", client_order=False, ecdhe=True):
        self.curves, self.cert = list(curves), cert
        self.client_order, self.ecdhe = client_order, ecdhe
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.hellos = []
        self._stop = False
        self.t = threading.Thread(target=self._serve, daemon=True)
        self.t.start()

    def _answer(self, ch: dict) -> bytes:
        offered = ch["groups"]
        if not self.ecdhe or ch["version"] != b"\x03\x03":
            return ALERT
        if self.cert == "ecdsa-p256" and P256 not in offered:
            return ALERT
        common = ([g for g in offered if g in self.curves] if self.client_order
                  else [g for g in self.curves if g in offered])
        if not common:
            return ALERT
        suite = ECDSA_SUITE if self.cert.startswith("ecdsa") else RSA_SUITE
        if suite not in ch["suites"]:
            return ALERT
        return _flight(suite, common[0])

    def _serve(self):
        while not self._stop:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            with c:
                try:
                    c.settimeout(2)
                    ctype, payload = G._recv_record(c)
                    ch = _parse_client_hello(bytes([ctype]) + b"\x03\x01"
                                             + struct.pack("!H", len(payload)) + payload)
                    self.hellos.append(ch)
                    c.sendall(self._answer(ch))
                    c.recv(1)
                except (OSError, ValueError, ConnectionError, AssertionError):
                    pass

    def close(self):
        self._stop = True
        self.sock.close()


class FakeSock:
    def __init__(self, data: bytes, step: int = 7):
        self.data, self.step = data, step

    def settimeout(self, t):
        self.timeout = t

    def recv(self, n):
        n = min(n, self.step)
        out, self.data = self.data[:n], self.data[n:]
        return out


# ══════════════════════════════════════════════════════════════════════════════

class TestClientHello(unittest.TestCase):

    def test_structure(self):
        ch = _parse_client_hello(G._build_tls12_client_hello("www.example.com", [X25519]))
        self.assertEqual(ch["version"], b"\x03\x03")
        self.assertEqual(ch["groups"], [X25519])
        self.assertTrue(ch["suites"])
        self.assertTrue(all(s in G._TLS12_SUITE_SET for s in ch["suites"]))
        self.assertNotIn(0x002B, ch["exts"])            # no supported_versions → TLS 1.2
        self.assertNotIn(0x0033, ch["exts"])            # no key_share
        self.assertIn(0x0000, ch["exts"])               # SNI
        self.assertEqual(ch["exts"][0x000B], b"\x01\x00")
        self.assertNotIn(0x0000, _parse_client_hello(
            G._build_tls12_client_hello("192.0.2.1", [P256]))["exts"])

    def test_suites_are_ecdhe(self):
        # every offered suite is an ECDHE suite of the IANA registry
        from reports.cbom import suite_identifiers  # noqa: F401  (import check only)
        self.assertEqual(len(G._TLS12_ECDHE_SUITES), len(G._TLS12_SUITE_SET))
        self.assertTrue(G._TLS12_ECDSA_SUITES <= G._TLS12_SUITE_SET)
        self.assertTrue(all(0xC000 <= s <= 0xCCFF for s in G._TLS12_ECDHE_SUITES))


class TestServerFlight(unittest.TestCase):

    def test_curve_across_records(self):
        self.assertEqual(G._tls12_server_curve(FakeSock(_flight(RSA_SUITE, X25519))),
                         ("curve", X25519, RSA_SUITE))

    def test_alert_and_others(self):
        self.assertEqual(G._tls12_server_curve(FakeSock(ALERT))[0], "alert")
        self.assertEqual(G._tls12_server_curve(FakeSock(_flight(0x002F, P256)))[0], "other")
        self.assertEqual(G._tls12_server_curve(FakeSock(_flight(RSA_SUITE, P256, ske=False)))[0],
                         "other")
        with self.assertRaises(ConnectionError):
            G._tls12_server_curve(FakeSock(b""))

    def test_deadline(self):
        import time as _t
        with self.assertRaises(socket.timeout):
            G._tls12_server_curve(FakeSock(_flight(RSA_SUITE, X25519)), _t.monotonic() - 1)

    def test_trickling_server_is_cut_off(self):
        import time as _t
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        stop = threading.Event()

        def trickle():
            c, _ = srv.accept()
            with c:
                data = _flight(RSA_SUITE, X25519)
                for i in range(len(data)):
                    if stop.wait(0.2):
                        return
                    try:
                        c.sendall(data[i:i + 1])
                    except OSError:
                        return
        threading.Thread(target=trickle, daemon=True).start()
        t0 = _t.monotonic()
        kind, _, _ = G._probe_tls12("127.0.0.1", port, [X25519], timeout=0.5)
        stop.set()
        srv.close()
        self.assertEqual(kind, "inconclusive")
        self.assertLess(_t.monotonic() - t0, 3)


class TestEnumerate(unittest.TestCase):

    def _run(self, srv):
        try:
            return G.enumerate_tls12_groups("127.0.0.1", srv.port, timeout=2)
        finally:
            srv.close()

    def test_rsa_server(self):
        r = self._run(FakeTls12Server([P384, X25519]))
        self.assertTrue(r.success)
        self.assertTrue(r.ecdhe_supported)
        self.assertEqual(r.preferred_group, "secp384r1")
        self.assertEqual(r.offered_groups, ["secp384r1", "x25519"])
        self.assertEqual(r.inconclusive_groups, [])
        self.assertIn("secp256r1", r.unsupported_groups)

    def test_no_ecdhe(self):
        r = self._run(FakeTls12Server([P256], ecdhe=False))
        self.assertTrue(r.success)
        self.assertFalse(r.ecdhe_supported)
        self.assertEqual(r.offered_groups, [])
        self.assertEqual(set(r.unsupported_groups), set(G.TLS12_EC_GROUPS))

    def test_ecdsa_only_client_order(self):
        r = self._run(FakeTls12Server([P256, X25519], cert="ecdsa-p256", client_order=True))
        self.assertEqual(r.offered_groups, ["secp256r1", "x25519"])
        self.assertEqual(r.inconclusive_groups, [])
        self.assertIn("secp384r1", r.unsupported_groups)

    def test_ecdsa_only_server_order(self):
        r = self._run(FakeTls12Server([X25519, P256], cert="ecdsa-p256"))
        self.assertEqual(r.preferred_group, "x25519")
        self.assertEqual(r.offered_groups, ["secp256r1", "x25519"])
        # cannot tell P-384 apart from "certificate curve required": inconclusive
        self.assertIn("secp384r1", r.inconclusive_groups)
        self.assertNotIn("secp384r1", r.unsupported_groups)

    def test_private_address_refused_by_default(self):
        from scanner import net
        srv = FakeTls12Server([P256])
        net.set_allow_private(False)
        try:
            r = G.enumerate_tls12_groups("127.0.0.1", srv.port, timeout=1)
        finally:
            net.set_allow_private(True)
            srv.close()
        self.assertFalse(r.success)
        self.assertEqual(srv.hellos, [])            # nothing was sent

    def test_unreachable(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        r = G.enumerate_tls12_groups("127.0.0.1", port, timeout=1)
        self.assertFalse(r.success)
        self.assertTrue(r.error)
        self.assertIn("offered_groups", r.to_dict())


class TestOrchestratorGate(unittest.TestCase):

    def test_gate(self):
        from scanner.orchestrator import _may_offer_tls12_ecdhe
        from scanner.cipher_enum import CipherEnumResult, CipherResult

        def res(*ciphers, ok=True):
            return CipherEnumResult(domain="d", port=443, timestamp="t", success=ok,
                                    supported_ciphers=list(ciphers))
        t13 = CipherResult("TLS_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256", "TLSv1.3",
                           128, "AEAD", "recommended")
        e12 = CipherResult("ECDHE-RSA-AES128-GCM-SHA256",
                           "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLSv1.2",
                           128, "ECDHE-AEAD-RSA", "recommended")
        r12 = CipherResult("AES128-SHA", "TLS_RSA_WITH_AES_128_CBC_SHA", "TLSv1.2",
                           128, "RSA-CBC", "deprecated")
        self.assertTrue(_may_offer_tls12_ecdhe(None))
        self.assertTrue(_may_offer_tls12_ecdhe(res(ok=False)))
        self.assertFalse(_may_offer_tls12_ecdhe(res(t13, r12)))
        self.assertTrue(_may_offer_tls12_ecdhe(res(t13, e12)))
        self.assertTrue(_may_offer_tls12_ecdhe(res({"tls_version": "TLSv1.2",
                                                    "openssl_name": "ECDHE-ARIA128-GCM-SHA256"})))


try:
    from test_cbom import HAS_CRYPTO, HAS_CDX, build_fixture
except Exception:                                           # pragma: no cover
    HAS_CRYPTO = HAS_CDX = False


@unittest.skipUnless(HAS_CRYPTO, "cryptography not installed")
class TestCbomTls12Groups(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        from data.database import Database
        cls.tmpdir = tempfile.mkdtemp()
        cls.db = Database(os.path.join(cls.tmpdir, "g.db"))
        cls.fx = build_fixture(cls.db)
        blob = G.Tls12GroupResult(domain="www.bank.example", port=443, timestamp="t",
                                  success=True, ecdhe_supported=True,
                                  preferred_group="secp256r1",
                                  offered_groups=["secp256r1", "brainpoolP256r1", "secp224r1"])
        cls.db.save_domain_extra(cls.fx["run"], "www.bank.example", "tls12_groups",
                                 blob.to_dict())
        cls.org = cls.db.get_organisation(cls.fx["org"])
        cls.domains = cls.db.get_org_domains(cls.fx["org"])

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmpdir, ignore_errors=True)

    def _bom(self, spec="1.6"):
        from reports.cbom import generate_org_cbom
        return generate_org_cbom(self.db, self.org, self.domains, spec=spec)

    def test_groups_rendered(self):
        bom = self._bom()
        algs = {c["name"]: c for c in bom["components"]
                if c["cryptoProperties"]["assetType"] == "algorithm"}
        for name, oid in (("ECDH-P-256", "1.2.840.10045.3.1.7"),
                          ("ECDH-brainpoolP256r1", "1.3.36.3.3.2.8.1.1.7"),
                          ("ECDH-P-224", "1.3.132.0.33")):
            self.assertEqual(algs[name]["cryptoProperties"]["oid"], oid)
            ctx = [o.get("additionalContext", "") for o in algs[name]["evidence"]["occurrences"]
                   if o["location"] == "https://www.bank.example:443"]
            self.assertTrue(ctx and "offered TLS 1.2 ECDHE group" in ctx[0], name)
        svc = [s for s in bom["services"] if s["name"] == "www.bank.example"][0]
        props = {p["name"]: p["value"] for p in svc["properties"]}
        self.assertEqual(props["pqc-monitor:tls12-ecdhe-groups"],
                         "secp256r1, brainpoolP256r1, secp224r1")

    def test_algo_search_finds_tls12_curve(self):
        from reports.algo_search import AlgorithmMatcher, search_org
        rows = search_org(self.db, self.org, self.domains,
                          AlgorithmMatcher("1.2.840.10045.3.1.7"))["rows"]
        self.assertIn(("ECDH-P-256", "offered TLS 1.2 ECDHE group; "
                                     "offered TLS 1.3 key-exchange group"),
                      {(r["algorithm"], r["context"]) for r in rows})

    @unittest.skipUnless(HAS_CDX, "cyclonedx-python-lib not installed")
    def test_schema_valid(self):
        from cyclonedx.validation.json import JsonStrictValidator
        from cyclonedx.schema import SchemaVersion
        from reports.cbom import dumps
        for spec, sv in (("1.6", SchemaVersion.V1_6), ("1.7", SchemaVersion.V1_7)):
            self.assertIsNone(JsonStrictValidator(sv).validate_str(dumps(self._bom(spec))), spec)


if __name__ == "__main__":
    unittest.main()
