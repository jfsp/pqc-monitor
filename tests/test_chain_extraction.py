#!/usr/bin/env python3
"""
PQC-Monitor: certificate chain extraction and chain-level scoring
(scanner/chain_validator.py, CryptoAssessor._assess_chain).

Regression cover:
  * get_verified_chain() items are DER bytes on Python 3.13, so the old
    .public_bytes(Encoding.DER) call raised and only the leaf was analysed
  * an out-of-order chain was reported as "incomplete" (high)
  * a self-signed root's own SHA-1 signature counted as a broken CA hash
  * raw key sizes were compared across key types (P-256 < RSA-2048)

Uses local TLS servers on 127.0.0.1 with generated chains.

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
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from scanner.chain_validator import (
    analyse_chain, chain_findings, security_strength, weakest_strength,
    _aggregate, _peer_chain_der, ChainAnalysis, CertNode, _classify_cert_node)

NOW = datetime.datetime.now(datetime.timezone.utc)



def setUpModule():
    # Local test servers listen on 127.0.0.1, which scanner connections
    # refuse unless private addresses are allowed (scanner/net.py).
    from scanner import net
    net.set_allow_private(True)


def tearDownModule():
    from scanner import net
    net.set_allow_private(False)

def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(subject, issuer, pub, signer, ca, serial):
    b = (x509.CertificateBuilder().subject_name(_name(subject))
         .issuer_name(_name(issuer)).public_key(pub).serial_number(serial)
         .not_valid_before(NOW - datetime.timedelta(days=1))
         .not_valid_after(NOW + datetime.timedelta(days=90))
         .add_extension(x509.BasicConstraints(ca, None), True))
    if not ca:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
    return b.sign(signer, hashes.SHA256())


def _pem(*certs):
    return b"".join(c.public_bytes(serialization.Encoding.PEM) for c in certs)


class _Chain:
    """Root (RSA-4096) → intermediate (ECDSA P-384) → leaf (RSA-2048 or ECDSA)."""

    def __init__(self, leaf_key="rsa"):
        self.root_k = rsa.generate_private_key(65537, 4096)
        self.int_k = ec.generate_private_key(ec.SECP384R1())
        self.leaf_k = (rsa.generate_private_key(65537, 2048) if leaf_key == "rsa"
                       else ec.generate_private_key(ec.SECP256R1()))
        self.root = _cert("Test Root", "Test Root", self.root_k.public_key(),
                          self.root_k, True, 1)
        self.inter = _cert("Test Intermediate", "Test Root", self.int_k.public_key(),
                           self.root_k, True, 2)
        self.leaf = _cert("localhost", "Test Intermediate", self.leaf_k.public_key(),
                          self.int_k, False, 3)


class _Server:
    """One-shot-per-connection TLS server sending *certs* after the leaf."""

    def __init__(self, tmp, chain, extra):
        cp, kp = os.path.join(tmp, "c.pem"), os.path.join(tmp, "k.pem")
        with open(cp, "wb") as f:
            f.write(_pem(chain.leaf, *extra))
        with open(kp, "wb") as f:
            f.write(chain.leaf_k.private_bytes(serialization.Encoding.PEM,
                                               serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(cp, kp)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.sock.settimeout(10)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            try:
                s = self.ctx.wrap_socket(c, server_side=True)
                s.settimeout(2)
                try:
                    s.recv(1)
                except Exception:
                    pass
                s.close()
            except Exception:
                c.close()

    def close(self):
        self.sock.close()


class TestChainExtraction(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.chain = _Chain("rsa")

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.srv = None

    def tearDown(self):
        if self.srv:
            self.srv.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def analyse(self, extra):
        self.srv = _Server(self.tmp, self.chain, extra)
        return analyse_chain("127.0.0.1", self.srv.port, timeout=5,
                             check_http_headers=False, check_caa=False)

    def test_full_chain_as_sent(self):
        a = self.analyse([self.chain.inter, self.chain.root])
        self.assertTrue(a.success)
        self.assertEqual(a.chain_length, 3)
        self.assertEqual([c["role"] for c in a.certs], ["leaf", "intermediate", "root"])
        self.assertEqual([c["subject_cn"] for c in a.certs],
                         ["localhost", "Test Intermediate", "Test Root"])
        self.assertEqual(a.certs[1]["key_type"], "ECDSA")
        self.assertEqual(a.certs[1]["key_size_bits"], 384)
        self.assertTrue(a.chain_complete)
        self.assertTrue(a.chain_ordered)
        self.assertEqual(a.root_ca, "Test Root")
        # weakest by strength: RSA-2048 leaf (112), not the P-384 intermediate
        self.assertEqual((a.weakest_link_position, a.weakest_link_bits,
                          a.weakest_link_strength), (0, 2048, 112))
        self.assertFalse(a.has_broken_intermediate or a.has_weak_root)

    def test_chain_without_root(self):
        a = self.analyse([self.chain.inter])
        self.assertEqual(a.chain_length, 2)
        self.assertTrue(a.chain_complete)
        self.assertEqual(a.root_ca, "Test Root")      # issuer of the top cert

    def test_out_of_order_is_complete_but_unordered(self):
        a = self.analyse([self.chain.root, self.chain.inter])
        self.assertEqual(a.chain_length, 3)
        self.assertTrue(a.chain_complete)
        self.assertFalse(a.chain_ordered)
        sev = {f["message"]: f["severity"] for f in chain_findings(a)}
        self.assertIn("Certificate chain sent out of order by server", sev)
        self.assertFalse(any(m.startswith("Incomplete") for m in sev))

    def test_missing_intermediate(self):
        a = self.analyse([self.chain.root])
        self.assertFalse(a.chain_complete)
        self.assertTrue(any(f["message"].startswith("Incomplete")
                            for f in chain_findings(a)))

    def test_legacy_sslobj_path(self):
        """Python 3.10-3.12: chain only on _sslobj, as _ssl.Certificate objects."""
        ders = [self.chain.leaf.public_bytes(serialization.Encoding.DER),
                self.chain.inter.public_bytes(serialization.Encoding.DER)]

        class _Cert:
            def __init__(self, d):
                self.d = d

            def public_bytes(self, fmt):
                import _ssl
                assert fmt == _ssl.ENCODING_DER
                return self.d

        class _Obj:
            def get_unverified_chain(self):
                return [_Cert(d) for d in ders]

        class _Sock:
            _sslobj = _Obj()

        self.assertEqual(_peer_chain_der(_Sock()), ders)

        class _Sock313:
            def get_unverified_chain(self):
                return list(ders)

        self.assertEqual(_peer_chain_der(_Sock313()), ders)
        self.assertEqual(_peer_chain_der(object()), [])


def _node(position, role, subject, issuer, key_type="RSA", bits=2048,
          hash_alg="SHA-256", self_signed=False, ca=True):
    n = CertNode(position=position, role=role, subject_cn=subject,
                 subject_dn=f"2.5.4.3={subject}", issuer_cn=issuer,
                 issuer_dn=f"2.5.4.3={issuer}", not_before="", not_after="",
                 days_to_expiry=300, serial_number="0x1", fingerprint_sha256="00",
                 key_type=key_type, key_size_bits=bits, signature_algorithm="",
                 hash_algorithm=hash_alg, is_self_signed=self_signed, is_ca=ca,
                 path_length_constraint=None)
    _classify_cert_node(n)
    return n


class TestChainAggregation(unittest.TestCase):

    def agg(self, nodes):
        r = ChainAnalysis(domain="x", port=443, timestamp="", success=True,
                          has_hsts=True, hsts_max_age=31536000, has_caa_record=True)
        _aggregate(r, nodes)
        return r

    def test_sha1_self_signed_root_is_not_a_weakness(self):
        r = self.agg([_node(0, "leaf", "x", "Int", ca=False),
                      _node(1, "intermediate", "Int", "Old Root", bits=4096),
                      _node(2, "root", "Old Root", "Old Root", bits=4096,
                            hash_alg="SHA-1", self_signed=True)])
        self.assertFalse(r.has_broken_intermediate)
        self.assertFalse(r.has_weak_root)
        self.assertEqual(r.weakest_hash, "")
        self.assertFalse([f for f in chain_findings(r) if f["severity"] in ("critical", "high")])

    def test_sha1_intermediate_still_critical(self):
        r = self.agg([_node(0, "leaf", "x", "Int", ca=False),
                      _node(1, "intermediate", "Int", "Root", hash_alg="SHA-1")])
        self.assertTrue(r.has_broken_intermediate)
        self.assertEqual(r.weakest_hash, "SHA-1")
        self.assertIn("critical", [f["severity"] for f in chain_findings(r)])

    def test_weak_root_key_still_flagged(self):
        r = self.agg([_node(0, "leaf", "x", "Root", ca=False),
                      _node(1, "root", "Root", "Root", bits=1024, self_signed=True)])
        self.assertTrue(r.has_weak_root)

    def test_cross_signed_root_copy_is_complete(self):
        # same subject sent twice: cross-signed and self-signed
        r = self.agg([_node(0, "leaf", "x", "Int", ca=False),
                      _node(1, "intermediate", "Int", "Root X"),
                      _node(2, "intermediate", "Root X", "Old Root"),
                      _node(3, "root", "Root X", "Root X", self_signed=True)])
        self.assertTrue(r.chain_complete)


class TestStrengthScoring(unittest.TestCase):

    def test_security_strength(self):
        self.assertEqual(security_strength("RSA", 1024), 80)
        self.assertEqual(security_strength("RSA", 2048), 112)
        self.assertEqual(security_strength("RSA", 4096), 128)
        self.assertEqual(security_strength("ECDSA", 256), 128)
        self.assertEqual(security_strength("ECDSA", 384), 192)
        self.assertEqual(security_strength("Ed25519", 256), 128)
        self.assertEqual(security_strength("ML-DSA-65", 0), 0)

    def test_old_blob_without_strength(self):
        blob = {"certs": [{"role": "leaf", "key_type": "ECDSA", "key_size_bits": 256}],
                "weakest_link_bits": 256}
        self.assertEqual(weakest_strength(blob), 128)

    def _chain_score(self, certs):
        from scanner.crypto_assessor import CryptoAssessor
        blob = {"success": True, "chain_complete": True, "has_hsts": True,
                "has_caa_record": True, "certs": certs}
        return CryptoAssessor()._assess_chain(blob)[0]

    def test_ecdsa_leaf_not_penalised(self):
        ecdsa = self._chain_score([{"role": "leaf", "key_type": "ECDSA", "key_size_bits": 256}])
        rsa2k = self._chain_score([{"role": "leaf", "key_type": "RSA", "key_size_bits": 2048}])
        rsa1k = self._chain_score([{"role": "leaf", "key_type": "RSA", "key_size_bits": 1024}])
        self.assertEqual((ecdsa, rsa2k, rsa1k), (80, 75, 60))


if __name__ == "__main__":
    unittest.main()
