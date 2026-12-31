#!/usr/bin/env python3
"""
PQC-Monitor: ECDSA P-256 CA keys in the certificate chain.
Real certificates are generated here; no network.

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2024 PQC-Monitor Contributors
"""

import datetime
import os
import sys
import unittest
from datetime import date
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

from roadmap.generator import PHASE_1, generate_domain_roadmap
from scanner.cert_fields import signer_ec_bits
from scanner.chain_validator import (ChainAnalysis, _aggregate, _parse_cert_node,
                                     chain_findings, p256_ca_finding)
from scanner.crypto_assessor import CryptoAssessor

NOW = datetime.datetime.now(datetime.timezone.utc)
SCT_OID = x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.4.2")
BEFORE, ROOT_DAY, CA_DAY = date(2027, 2, 22), date(2027, 2, 23), date(2027, 3, 15)

P256, P384 = ec.SECP256R1(), ec.SECP384R1()
KEYS = {}


def setUpModule():
    KEYS.update(p256a=ec.generate_private_key(P256), p256b=ec.generate_private_key(P256),
                p384a=ec.generate_private_key(P384), p384b=ec.generate_private_key(P384),
                p521=ec.generate_private_key(ec.SECP521R1()),
                rsa=rsa.generate_private_key(65537, 2048))


def _cert(subject, issuer, key, signer, ca=True, sct=False):
    def name(cn):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    b = (x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name(issuer))
         .public_key(KEYS[key].public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(NOW - datetime.timedelta(days=1))
         .not_valid_after(NOW + datetime.timedelta(days=90))
         .add_extension(x509.BasicConstraints(ca, None), True))
    if sct:                                  # an empty SCT list
        b = b.add_extension(x509.UnrecognizedExtension(SCT_OID, b"\x04\x02\x00\x00"), False)
    return b.sign(KEYS[signer], hashes.SHA256())


def _nodes(*certs):
    return [_parse_cert_node(c.public_bytes(serialization.Encoding.DER), i).to_dict()
            for i, c in enumerate(certs)]


def _leaf(issuer, signer, key="p256b", sct=True):
    return _cert("www.bank.example", issuer, key, signer, ca=False, sct=sct)


def _on(day, certs):
    with mock.patch("scanner.chain_validator._today", return_value=day):
        return p256_ca_finding(certs)


class TestSignerSize(unittest.TestCase):

    def test_size_is_read_from_the_signature(self):
        for key, bits in (("p256a", 256), ("p384a", 384), ("p521", 521), ("rsa", 0)):
            for _ in range(20):
                self.assertEqual(signer_ec_bits(_cert("a", "b", "rsa", key)), bits, key)

    def test_ed25519_has_no_ec_size(self):
        KEYS["ed"] = ed25519.Ed25519PrivateKey.generate()
        b = _cert("a", "b", "rsa", "rsa")
        cert = (x509.CertificateBuilder().subject_name(b.subject).issuer_name(b.issuer)
                .public_key(b.public_key()).serial_number(1)
                .not_valid_before(b.not_valid_before_utc)
                .not_valid_after(b.not_valid_after_utc).sign(KEYS["ed"], None))
        self.assertEqual(signer_ec_bits(cert), 0)


class TestP256Finding(unittest.TestCase):

    def setUp(self):
        self.ca = _cert("P256 CA", "Big Root", "p256a", "p384a")      # under a P-384 root
        self.root = _cert("P256 Root", "P256 Root", "p256a", "p256a")

    def test_intermediate_sent(self):
        f = _on(BEFORE, _nodes(_leaf("P256 CA", "p256a"), self.ca))
        self.assertEqual(f["severity"], "high")
        self.assertTrue(f["message"].endswith("CA key: P256 CA"))

    def test_critical_from_the_browser_date(self):
        certs = _nodes(_leaf("P256 CA", "p256a"), self.ca)
        self.assertEqual(_on(ROOT_DAY, certs)["severity"], "high")
        self.assertEqual(_on(date(2027, 3, 14), certs)["severity"], "high")
        self.assertEqual(_on(CA_DAY, certs)["severity"], "critical")

    def test_root_is_critical_from_the_windows_date(self):
        certs = _nodes(_leaf("P256 Root", "p256a"), self.root)
        self.assertEqual(_on(BEFORE, certs)["severity"], "high")
        self.assertEqual(_on(ROOT_DAY, certs)["severity"], "critical")

    def test_issuer_not_sent(self):
        f = _on(ROOT_DAY, _nodes(_leaf("P256 CA", "p256a")))
        self.assertEqual(f["severity"], "high")        # an intermediate, not a root
        self.assertIn("P256 CA (not sent)", f["message"])

    def test_root_not_sent(self):
        inter = _cert("P384 CA", "P256 Root", "p384b", "p256a")
        f = _on(ROOT_DAY, _nodes(_leaf("P384 CA", "p384b"), inter))
        self.assertEqual(f["severity"], "critical")
        self.assertIn("P256 Root (not sent)", f["message"])

    def test_clean_chains(self):
        p384 = _cert("P384 CA", "Big Root", "p384b", "p384a")
        rsa_ca = _cert("RSA CA", "RSA Root", "rsa", "rsa")
        for certs in ((_leaf("P384 CA", "p384b"), p384),       # P-256 leaf key: fine
                      (_leaf("RSA CA", "rsa"), rsa_ca),
                      (_leaf("RSA CA", "rsa"),),
                      (_cert("www.bank.example", "www.bank.example", "p256a", "p256a", ca=False),)):
            self.assertIsNone(_on(CA_DAY, _nodes(*certs)))

    def test_unrelated_certificate_is_ignored(self):
        p384 = _cert("P384 CA", "Big Root", "p384b", "p384a")
        self.assertIsNone(_on(CA_DAY, _nodes(_leaf("P384 CA", "p384b"), p384, self.ca)))

    def test_private_ca_stays_low(self):
        f = _on(CA_DAY, _nodes(_leaf("P256 CA", "p256a", sct=False), self.ca))
        self.assertEqual(f["severity"], "low")

    def test_older_blob(self):
        certs = _nodes(_leaf("P256 CA", "p256a"), self.ca)
        for c in certs:
            for k in ("key_curve", "signer_ec_bits", "has_sct"):
                del c[k]
        self.assertEqual(_on(CA_DAY, certs)["severity"], "critical")
        self.assertIsNone(_on(CA_DAY, certs[:1]))       # issuer size unknown

    def test_bad_input(self):
        for certs in (None, [], ["x"], [{}], [{"role": "intermediate"}]):
            self.assertIsNone(p256_ca_finding(certs))

    def test_long_name_is_cut(self):
        with mock.patch("scanner.chain_validator._today", return_value=BEFORE):
            f = p256_ca_finding([{"role": "leaf", "issuer_cn": "x" * 5000, "signer_ec_bits": 256}])
        self.assertLess(len(f["message"]), 150)

    def test_same_name_loop_ends(self):
        a = {"role": "leaf", "subject_dn": "a", "issuer_dn": "b"}
        b = {"role": "intermediate", "subject_dn": "b", "issuer_dn": "a"}
        self.assertIsNone(p256_ca_finding([a, b, dict(b, position=2)]))


class TestP256Consumers(unittest.TestCase):

    def _analysis(self, *certs):
        r = ChainAnalysis(domain="www.bank.example", port=443, timestamp="", success=True,
                          has_hsts=True, hsts_max_age=31536000, has_caa_record=True)
        _aggregate(r, [_parse_cert_node(c.public_bytes(serialization.Encoding.DER), i)
                       for i, c in enumerate(certs)])
        return r

    def setUp(self):
        self.bad = self._analysis(_leaf("P256 CA", "p256a"),
                                  _cert("P256 CA", "Big Root", "p256a", "p384a"))
        self.good = self._analysis(_leaf("P384 CA", "p384b"),
                                   _cert("P384 CA", "Big Root", "p384b", "p384a"))

    def test_chain_findings_has_it_once(self):
        with mock.patch("scanner.chain_validator._today", return_value=BEFORE):
            self.assertEqual([f["severity"] for f in chain_findings(self.bad)], ["high"])
        self.assertEqual(chain_findings(self.good), [])

    def test_chain_score(self):
        score = lambda a: CryptoAssessor()._assess_chain(a.to_dict())[0]
        for day, penalty in ((BEFORE, 15), (CA_DAY, 30)):
            with mock.patch("scanner.chain_validator._today", return_value=day):
                self.assertEqual(score(self.good) - score(self.bad), penalty)

    def test_critical_finding_caps_the_level_at_weak(self):
        scan = [{"success": True, "tls_version": "TLSv1.3", "has_pqc_kem": True,
                 "cipher_suite": "TLS_AES_256_GCM_SHA384", "certificate": {}}]
        private = self._analysis(_leaf("P256 CA", "p256a", sct=False),
                                 _cert("P256 CA", "Big Root", "p256a", "p384a"))

        def level(day, analysis):
            with mock.patch("scanner.chain_validator._today", return_value=day):
                a = CryptoAssessor().assess_domain("www.bank.example", scan,
                                                   chain_analysis=analysis.to_dict())
            return a.score, a.level
        self.assertEqual(level(CA_DAY, self.bad), (50, "weak"))
        for day, analysis in ((BEFORE, self.bad), (CA_DAY, self.good), (CA_DAY, private)):
            self.assertEqual(level(day, analysis)[1], "ready")

    def _steps(self, severity, extra=()):
        f = {"severity": severity, "category": "chain", "guideline": "all",
             "message": "Certificate issued under an ECDSA P-256 CA key: P256 CA"}
        items = generate_domain_roadmap({
            "domain": "www.bank.example", "score": 70, "level": "moderate", "has_pqc": True,
            "tls_versions": ["TLSv1.3"], "findings_json": [f, *extra]}).items
        return [i["action"] for i in items if i["phase"] == PHASE_1]

    def test_roadmap_step(self):
        step = "Replace certificate issued under a P-256 CA key"
        fix = "Fix certificate chain (broken intermediate)"
        self.assertEqual(self._steps("high"), [step])
        self.assertEqual(self._steps("critical"), [step])       # not "broken hash"
        self.assertEqual(self._steps("low"), [])
        broken = {"severity": "critical", "category": "chain", "message": "EXPIRED"}
        self.assertEqual(sorted(self._steps("critical", [broken])), sorted([step, fix]))


if __name__ == "__main__":
    unittest.main()
