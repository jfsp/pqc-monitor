#!/usr/bin/env python3
"""
PQC-Monitor: Unit Tests — final PQC OIDs in X.509 (RFC 9881, 9909, 9935, 9802,
10073) in the CT Monitor and the CBOM.

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2024 PQC-Monitor Contributors
AI-assisted development: portions generated with Claude (Anthropic)
"""

import os
import sys
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from ct.ct_monitor import (PQC_PUBKEY_OIDS, PQC_SIGNATURE_OIDS, _classify_pqc,
                           _facts_from_meta, _parse_certificate)
from reports.cbom import key_algorithm_spec, signature_spec
from scanner.cert_fields import COMPOSITE_OID_NAMES
from tests.test_ct_providers import der, make_cert

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
    _MLDSA_KEY = mldsa.MLDSA65PrivateKey.generate()
except Exception:                       # cryptography or OpenSSL without ML-DSA
    _MLDSA_KEY = None

RSA_SIG, RSA_KEY = "1.2.840.113549.1.1.11", "1.2.840.113549.1.1.1"
NIST = "2.16.840.1.101.3.4"


class TestFinalOids(unittest.TestCase):
    def test_registry(self):
        for oid, name in {
            f"{NIST}.3.17": "ML-DSA-44", f"{NIST}.3.18": "ML-DSA-65",
            f"{NIST}.3.19": "ML-DSA-87",
            f"{NIST}.3.20": "SLH-DSA-SHA2-128s", f"{NIST}.3.31": "SLH-DSA-SHAKE-256f",
            f"{NIST}.3.35": "HashSLH-DSA-SHA2-128s-SHA256",
            f"{NIST}.3.46": "HashSLH-DSA-SHAKE-256f-SHAKE256",
            "1.2.840.113549.1.9.16.3.17": "HSS/LMS",
            "1.3.6.1.5.5.7.6.34": "XMSS", "1.3.6.1.5.5.7.6.35": "XMSSMT",
            "1.3.6.1.5.5.7.6.37": "Composite-ML-DSA-44-RSA2048-PSS-SHA256",
            "1.3.6.1.5.5.7.6.45": "Composite-ML-DSA-65-ECDSA-P256-SHA512",
            "1.3.6.1.5.5.7.6.51": "Composite-ML-DSA-87-Ed448-SHAKE256",
            "1.3.6.1.5.5.7.6.54": "Composite-ML-DSA-87-ECDSA-P521-SHA512",
        }.items():
            self.assertEqual(PQC_SIGNATURE_OIDS[oid], name)
            self.assertEqual(PQC_PUBKEY_OIDS[oid], name)
        self.assertEqual(PQC_PUBKEY_OIDS[f"{NIST}.4.2"], "ML-KEM-768")
        self.assertNotIn(f"{NIST}.4.2", PQC_SIGNATURE_OIDS)
        self.assertEqual(len(COMPOSITE_OID_NAMES), 18)

    def test_classification(self):
        self.assertEqual(_classify_pqc(f"{NIST}.3.18", f"{NIST}.3.18"),
                         (True, True, False, ["ML-DSA-65"]))
        # Classical CA, post-quantum key
        self.assertEqual(_classify_pqc(RSA_SIG, f"{NIST}.4.2"),
                         (False, True, False, ["ML-KEM-768"]))
        sig, _, hybrid, _ = _classify_pqc("1.3.6.1.5.5.7.6.45", RSA_KEY)
        self.assertTrue(sig and hybrid)
        # Neighbours in the same arcs: SHA-256, DSA, RSA with SHA3
        for oid in (f"{NIST}.2.1", f"{NIST}.3.2", f"{NIST}.3.14"):
            self.assertEqual(_classify_pqc(oid, RSA_KEY), (False, False, False, []))

    @unittest.skipUnless(_MLDSA_KEY, "cryptography without ML-DSA")
    def test_real_ml_dsa_certificate(self):
        f = _parse_certificate(der(make_cert(key=_MLDSA_KEY, alg=None)))
        self.assertEqual((f["signature_algorithm_name"], f["pubkey_algorithm_name"]),
                         ("ML-DSA-65", "ML-DSA-65"))
        self.assertEqual(f["pubkey_algorithm_oid"], f"{NIST}.3.18")
        self.assertTrue(_classify_pqc(f["signature_algorithm_oid"],
                                      f["pubkey_algorithm_oid"])[0])

    def test_composite_certificate_the_library_does_not_know(self):
        raw = der(make_cert(key=ec.generate_private_key(ec.SECP256R1()),
                            alg=hashes.SHA256()))
        ecdsa_sha256 = bytes.fromhex("06082a8648ce3d040302")
        composite_45 = bytes.fromhex("06082b0601050507062d")
        self.assertEqual(raw.count(ecdsa_sha256), 2)
        f = _parse_certificate(raw.replace(ecdsa_sha256, composite_45))
        self.assertEqual(f["signature_algorithm_oid"], "1.3.6.1.5.5.7.6.45")
        self.assertEqual(f["signature_algorithm_name"],
                         "Composite-ML-DSA-65-ECDSA-P256-SHA512")

    def test_merkle_tree_certificate(self):
        base = {"not_before": "2027-01-02T00:00:00Z", "not_after": "2027-01-09T00:00:00Z",
                "signature_alg": "mtc_proof", "dns_names": ["a.example"]}
        for key, pqc in (("mldsa44", True), ("ecdsa", False)):
            f = _facts_from_meta({**base, "pubkey": {"type": key}})
            got = _classify_pqc(f["signature_algorithm_oid"], f["pubkey_algorithm_oid"])
            self.assertEqual(got[:2], (False, pqc), key)


class TestCbomAlgorithms(unittest.TestCase):
    def test_composite_key_is_not_plain_ml_dsa(self):
        spec = key_algorithm_spec("Composite-ML-DSA-65-ECDSA-P256-SHA512", 0)
        self.assertEqual(spec["oid"], "1.3.6.1.5.5.7.6.45")
        self.assertEqual((spec["nistq"], spec["deps"][0]["name"]), (3, "ML-DSA-65"))
        self.assertIn(("hybrid", "true"), spec["props"])

    def test_other_pqc_keys(self):
        for name, primitive, level in (("ML-DSA-87", "signature", 5),
                                       ("ML-KEM-768", "kem", 3),
                                       ("SLH-DSA-SHA2-192s", "signature", 3),
                                       ("HashSLH-DSA-SHAKE-128f-SHAKE128", "signature", 1),
                                       ("HSS/LMS", "signature", None)):
            spec = key_algorithm_spec(name, 0)
            self.assertEqual((spec["name"], spec["primitive"], spec["nistq"]),
                             (name, primitive, level))
            self.assertTrue(spec["oid"])

    def test_every_composite_resolves(self):
        for oid, name in COMPOSITE_OID_NAMES.items():
            self.assertEqual(signature_spec(name)["oid"], oid)
            self.assertEqual(signature_spec("", sig_oid=oid)["name"], name)


if __name__ == "__main__":
    unittest.main(verbosity=2)
