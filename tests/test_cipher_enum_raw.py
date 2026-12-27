#!/usr/bin/env python3
"""
PQC-Monitor: cipher suite enumeration with raw ClientHellos
(scanner/cipher_enum.py) against local servers.

Regression cover:
  * TLS 1.3: only the server-preferred suite was found (the ssl module
    cannot restrict TLS 1.3 suites)
  * ECDSA-certificate servers: no CBC / 3DES / RC4 probe could match
  * OpenSSL 3 cannot offer 3DES, RC4, NULL, EXPORT, anonymous or SEED
    suites, so those critical findings never fired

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
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

import scanner.cipher_enum as ce
from scanner.cipher_enum import enumerate_ciphers, cipher_enum_findings



def setUpModule():
    # Local test servers listen on 127.0.0.1, which scanner connections
    # refuse unless private addresses are allowed (scanner/net.py).
    from scanner import net
    net.set_allow_private(True)


def tearDownModule():
    from scanner import net
    net.set_allow_private(False)

def _write_cert(tmp, key):
    now = datetime.datetime.now(datetime.timezone.utc)
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n)
         .public_key(key.public_key()).serial_number(7)
         .not_valid_before(now - datetime.timedelta(days=1))
         .not_valid_after(now + datetime.timedelta(days=30)).sign(key, hashes.SHA256()))
    cp, kp = os.path.join(tmp, "c.pem"), os.path.join(tmp, "k.pem")
    with open(cp, "wb") as f:
        f.write(c.public_bytes(serialization.Encoding.PEM))
    with open(kp, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    return cp, kp


class _Listener:
    def __init__(self, handler):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        self.handler = handler
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(c,), daemon=True).start()

    def _one(self, c):
        c.settimeout(3)
        try:
            self.handler(c)
        except Exception:
            pass
        finally:
            try:
                c.close()
            except Exception:
                pass

    def close(self):
        self.sock.close()


def _ssl_server(ctx):
    def h(c):
        s = ctx.wrap_socket(c, server_side=True)
        try:
            s.recv(1)
        except Exception:
            pass
        s.close()
    return _Listener(h)


def _read_client_hello(c):
    data = b""
    while len(data) < 5:
        data += c.recv(4096)
    ln = struct.unpack("!H", data[3:5])[0]
    while len(data) < 5 + ln:
        data += c.recv(4096)
    body = data[9:5 + ln]
    p = 34
    p += 1 + body[p]
    n = struct.unpack("!H", body[p:p + 2])[0]
    suites = [struct.unpack("!H", body[p + 2 + i:p + 4 + i])[0] for i in range(0, n, 2)]
    p += 2 + n
    p += 1 + body[p]
    exts = set()
    end = p + 2 + struct.unpack("!H", body[p:p + 2])[0]
    p += 2
    while p + 4 <= end:
        t, el = struct.unpack("!HH", body[p:p + 4])
        exts.add(t)
        p += 4 + el
    return suites, exts


def _fake_legacy_server(accept_ids):
    """Answers a TLS 1.2 ClientHello naming one of *accept_ids* with a
    ServerHello for it; everything else (incl. TLS 1.3) gets an alert."""
    def h(c):
        suites, exts = _read_client_hello(c)
        chosen = next((s for s in suites if s in accept_ids), None)
        if chosen is None or 0x002B in exts:
            c.sendall(b"\x15\x03\x03\x00\x02\x02\x28")      # handshake_failure
            return
        body = (struct.pack("!H", 0x0303) + os.urandom(32) + bytes([0])
                + struct.pack("!H", chosen) + bytes([0]) + struct.pack("!H", 0))
        hs = bytes([2]) + struct.pack("!I", len(body))[1:] + body
        c.sendall(b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs)
        time.sleep(0.2)
    return _Listener(h)


def _names(res, version=None):
    return {c["iana_name"] for c in res.supported_ciphers
            if version is None or c["tls_version"] == version}


class TestRawCipherEnum(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.servers = []

    def tearDown(self):
        for s in self.servers:
            s.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def serve(self, srv):
        self.servers.append(srv)
        return srv.port

    def test_tls13_all_suites_and_ecdsa_cbc(self):
        cp, kp = _write_cert(self.tmp, ec.generate_private_key(ec.SECP256R1()))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cp, kp)
        port = self.serve(_ssl_server(ctx))
        r = enumerate_ciphers("127.0.0.1", port, timeout=3, max_workers=8)
        self.assertTrue(r.tls13_supported and r.tls13_enumerated)
        # OpenSSL's default TLS 1.3 set: three suites, not just the preferred one
        self.assertEqual(_names(r, "TLSv1.3"), {"TLS_AES_256_GCM_SHA384",
                                                "TLS_CHACHA20_POLY1305_SHA256",
                                                "TLS_AES_128_GCM_SHA256"})
        tls12 = _names(r, "TLSv1.2")
        self.assertIn("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", tls12)   # new probe
        self.assertIn("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", tls12)
        self.assertFalse(any("_RSA_" in n for n in tls12))
        self.assertEqual(r.disallowed_count, 0)

    def test_null_and_anon_found_with_raw_probe(self):
        cp, kp = _write_cert(self.tmp, rsa.generate_private_key(65537, 2048))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers("NULL-SHA:AECDH-AES256-SHA:AES128-GCM-SHA256:@SECLEVEL=0")
        ctx.load_cert_chain(cp, kp)
        port = self.serve(_ssl_server(ctx))
        r = enumerate_ciphers("127.0.0.1", port, timeout=3)
        names = _names(r)
        self.assertIn("TLS_RSA_WITH_NULL_SHA", names)
        self.assertIn("TLS_ECDH_anon_WITH_AES_256_CBC_SHA", names)
        self.assertIn("TLS_RSA_WITH_AES_128_GCM_SHA256", names)
        self.assertFalse(r.tls13_supported)
        self.assertTrue(r.has_null_cipher and r.has_anon_cipher)
        crit = [f["message"] for f in cipher_enum_findings(r) if f["severity"] == "critical"]
        self.assertTrue(any("NULL" in m for m in crit))
        self.assertTrue(any("anonymous" in m for m in crit))

    def test_3des_and_rc4_found_with_raw_probe(self):
        port = self.serve(_fake_legacy_server({0x000A, 0xC012, 0x0005, 0xC007}))
        r = enumerate_ciphers("127.0.0.1", port, timeout=3)
        self.assertEqual(_names(r), {"TLS_RSA_WITH_3DES_EDE_CBC_SHA",
                                     "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
                                     "TLS_RSA_WITH_RC4_128_SHA",
                                     "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA"})
        self.assertTrue(r.has_3des and r.has_rc4)
        self.assertEqual(r.disallowed_count, 4)
        self.assertFalse(r.tls13_supported)

    @unittest.skipUnless(shutil.which("openssl"), "openssl CLI not installed")
    def test_tls13_non_default_suites(self):
        cp, kp = _write_cert(self.tmp, ec.generate_private_key(ec.SECP256R1()))
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        proc = subprocess.Popen(
            ["openssl", "s_server", "-quiet", "-accept", str(port), "-cert", cp, "-key", kp,
             "-tls1_3", "-ciphersuites", "TLS_AES_128_CCM_SHA256:TLS_AES_128_CCM_8_SHA256"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(50):
                try:
                    socket.create_connection(("127.0.0.1", port), timeout=1).close()
                    break
                except OSError:
                    time.sleep(0.1)
            res = ce._probe_tls13_raw("127.0.0.1", port, 3,
                                      __import__("concurrent.futures").futures
                                      .ThreadPoolExecutor(max_workers=1))
        finally:
            proc.terminate()
            proc.wait(5)
        results, conclusive = res
        self.assertTrue(conclusive)
        self.assertEqual([(c.iana_name, c.security_level) for c in results],
                         [("TLS_AES_128_CCM_SHA256", "recommended"),
                          ("TLS_AES_128_CCM_8_SHA256", "acceptable")])

    def test_fallback_when_raw_inconclusive(self):
        sentinel = [ce.CipherResult("TLS_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256",
                                    "TLSv1.3", 128, "TLS1.3-AEAD", "recommended")]
        port = self.serve(_Listener(lambda c: None))     # accepts, says nothing
        with mock.patch.object(ce, "_raw_probe", return_value="inconclusive"), \
                mock.patch.object(ce, "_probe_tls13", return_value=sentinel) as fb, \
                mock.patch.object(ce, "_probe_cipher", return_value=None):
            r = enumerate_ciphers("127.0.0.1", port, timeout=1)
        fb.assert_called_once()
        self.assertTrue(r.tls13_supported)
        self.assertFalse(r.tls13_enumerated)
        self.assertEqual(_names(r), {"TLS_AES_128_GCM_SHA256"})


class TestLegacySuitesInCbom(unittest.TestCase):

    def test_ids_and_auth(self):
        from reports.cbom import parse_suite, suite_identifiers
        for openssl_name, (sid, _bits) in ce._RAW_TLS12.items():
            iana = ce._OPENSSL_TO_IANA[openssl_name]
            self.assertEqual(suite_identifiers(iana),
                             [f"0x{sid >> 8:02X}", f"0x{sid & 0xFF:02X}"], iana)
        self.assertEqual(parse_suite("TLS_RSA_EXPORT_WITH_RC4_40_MD5")["auth"], "RSA")
        self.assertIsNone(parse_suite("TLS_DH_anon_WITH_AES_128_GCM_SHA256")["auth"])


class TestServerHelloParser(unittest.TestCase):

    def _sh(self, random, cipher, exts=b""):
        body = (struct.pack("!H", 0x0303) + random + bytes([32]) + b"\0" * 32
                + struct.pack("!H", cipher) + bytes([0])
                + struct.pack("!H", len(exts)) + exts)
        return bytes([2]) + struct.pack("!I", len(body))[1:] + body

    def test_hrr(self):
        sv = struct.pack("!HHH", 0x002B, 2, 0x0304)
        info = ce._server_hello(self._sh(ce._HRR_RANDOM, 0x1302, sv))
        self.assertEqual((info["cipher"], info["hrr"], info["selected_version"]),
                         (0x1302, True, 0x0304))

    def test_tls12(self):
        info = ce._server_hello(self._sh(os.urandom(32), 0xC02F))
        self.assertEqual((info["version"], info["cipher"], info["hrr"],
                          info["selected_version"]), (0x0303, 0xC02F, False, None))

    def test_not_server_hello(self):
        self.assertIsNone(ce._server_hello(b"\x0b\x00\x00\x00"))
        self.assertIsNone(ce._server_hello(b""))


if __name__ == "__main__":
    unittest.main()
