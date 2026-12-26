#!/usr/bin/env python3
"""
PQC-Monitor: low-severity fixes from the 2026-10-16 review (HANDOVER 8.8
item 11), backend part:
  * get_latest_assessments returned one row per (domain, org)
  * get_latest_domain_extra read every blob of a domain
  * certificate parsing: EC curve name, full DNs, signature names for
    RSA-PSS / ML-DSA / SLH-DSA, keys the cryptography package cannot load

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2024 PQC-Monitor Contributors
AI-assisted development: portions generated with Claude (Anthropic)
"""

import datetime
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("PQC_ADMIN_PASSWORD", "changeme123")

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID

NOW = datetime.datetime.now(datetime.timezone.utc)


def _name(cn, org=None):
    attrs = [x509.NameAttribute(NameOID.COUNTRY_NAME, "ES")]
    if org:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, org))
    attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, cn))
    return x509.Name(attrs)


def _cert(key, signer=None, algorithm=hashes.SHA256(), **sign_kw):
    signer = signer or key
    b = (x509.CertificateBuilder().subject_name(_name("leaf.example", "Leaf, Inc."))
         .issuer_name(_name("Test CA")).public_key(key.public_key()).serial_number(5)
         .not_valid_before(NOW - datetime.timedelta(days=1))
         .not_valid_after(NOW + datetime.timedelta(days=60)))
    return b.sign(signer, algorithm, **sign_kw).public_bytes(serialization.Encoding.DER)


class TestLatestAssessments(unittest.TestCase):

    def setUp(self):
        from data.database import Database
        self.tmp = tempfile.mkdtemp()
        db = self.db = Database(os.path.join(self.tmp, "l.db"))
        self.zeta = db.create_organisation("Zeta Bank")
        self.alpha = db.create_organisation("Alpha Bank")
        db.set_org_domains(self.zeta, ["shared.example", "z.example"])
        db.set_org_domains(self.alpha, ["shared.example"])
        self.run = db.create_run(["shared.example", "z.example"])
        for dom in ("shared.example", "z.example"):
            db.save_assessment(self.run, {"domain": dom, "score": 50, "level": "weak",
                                          "assessment_timestamp": "2026-10-01T00:00:00+00:00",
                                          "findings": []})

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_one_row_per_domain(self):
        for rows in (self.db.get_latest_assessments(),
                     self.db.get_latest_assessments(self.run)):
            self.assertEqual(sorted(r["domain"] for r in rows),
                             ["shared.example", "z.example"])
            shared = next(r for r in rows if r["domain"] == "shared.example")
            # same choice as get_domain_org(): first org by name
            self.assertEqual(shared["org_name"], "Alpha Bank")
            self.assertEqual(shared["org_id"], self.alpha)
            self.assertEqual(self.db.get_domain_org("shared.example")["name"], "Alpha Bank")

    def test_unassigned_domain_kept(self):
        self.db.save_assessment(self.run, {"domain": "loose.example", "score": 10,
                                           "level": "critical", "findings": []})
        rows = self.db.get_latest_assessments(self.run)
        loose = next(r for r in rows if r["domain"] == "loose.example")
        self.assertIsNone(loose["org_id"])


    def test_dashboard_org_filter_uses_domain_list(self):
        """Rows now carry one org_id, so the client-side org filter must
        match a shared domain through the org's domain list."""
        import auth.auth_routes as _ar
        _ar._login_attempts.clear()
        from app_factory import create_app
        app = create_app({"db_path": os.path.join(self.tmp, "l.db"), "https_enabled": False,
                          "secret_key": "test-secret-32-chars-exactly!!!"})
        app.config["TESTING"] = True
        c = app.test_client()
        c.post("/login", data={"username": "admin", "password": "changeme123"},
               follow_redirects=True)
        self.assertIn("orgDomains.has(a.domain)", c.get("/app/").data.decode())
        orgs = {o["name"]: o for o in c.get("/app/api/organisations").get_json()}
        self.assertIn("shared.example", orgs["Zeta Bank"]["domains"])


class TestLatestDomainExtra(unittest.TestCase):

    def setUp(self):
        from data.database import Database
        self.tmp = tempfile.mkdtemp()
        db = self.db = Database(os.path.join(self.tmp, "e.db"))
        self.r1, self.r2 = db.create_run(["a.example"]), db.create_run(["a.example"])
        db.save_domain_extra(self.r1, "a.example", "chain", {"v": 1})
        db.save_domain_extra(self.r1, "a.example", "cdn", {"v": 1})
        db.save_domain_extra(self.r2, "a.example", "chain", {"v": 2})
        db.save_domain_extra(self.r1, "b.example", "chain", {"v": 9})

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_newest_per_type(self):
        all_ = self.db.get_latest_domain_extra("a.example")
        self.assertEqual({k: v["v"] for k, v in all_.items()}, {"chain": 2, "cdn": 1})
        self.assertEqual(all_["chain"]["_run_id"], self.r2)
        self.assertIn("_recorded_at", all_["chain"])
        only = self.db.get_latest_domain_extra("a.example", data_types=["cdn", "ssllabs"])
        self.assertEqual(list(only), ["cdn"])
        self.assertEqual(self.db.get_latest_domain_extra("none.example"), {})


class TestCertificateFields(unittest.TestCase):

    def parse_probe(self, der):
        from scanner.tls_probe import _parse_certificate
        info = _parse_certificate(der)
        self.assertIsNotNone(info)
        return info

    def test_ec_curve_and_dns(self):
        info = self.parse_probe(_cert(ec.generate_private_key(ec.SECP384R1())))
        self.assertEqual((info.key_type, info.key_size_bits, info.key_curve),
                         ("ECDSA", 384, "secp384r1"))
        self.assertEqual(info.subject_dn, "2.5.4.6=ES,2.5.4.10=Leaf, Inc.,2.5.4.3=leaf.example")
        self.assertEqual(info.issuer_dn, "2.5.4.6=ES,2.5.4.3=Test CA")
        self.assertEqual(info.signature_algorithm, "ecdsa-with-SHA256")
        # the CBOM turns the stored DN into RFC 4514 form
        from reports.cbom import _norm_probe_cert
        n = _norm_probe_cert(info.__dict__)
        self.assertEqual(n["subject_dn"], "C=ES, O=Leaf\\, Inc., CN=leaf.example")
        self.assertEqual(n["key_curve"], "secp384r1")

    def test_rsa_pss(self):
        k = rsa.generate_private_key(65537, 2048)
        der = _cert(k, rsa_padding=padding.PSS(padding.MGF1(hashes.SHA256()),
                                               padding.PSS.DIGEST_LENGTH))
        info = self.parse_probe(der)
        self.assertEqual((info.signature_algorithm, info.hash_algorithm, info.key_curve),
                         ("rsassa-pss", "SHA256", ""))

    def test_ml_dsa(self):
        try:
            from cryptography.hazmat.primitives.asymmetric import mldsa
            k = mldsa.MLDSA65PrivateKey.generate()
            der = _cert(k, algorithm=None)
        except Exception as e:                      # older cryptography / OpenSSL
            self.skipTest(f"ML-DSA certificates not supported here: {e}")
        info = self.parse_probe(der)
        self.assertEqual((info.key_type, info.signature_algorithm, info.hash_algorithm),
                         ("ML-DSA-65", "ML-DSA-65", ""))
        from scanner.chain_validator import _parse_cert_node
        node = _parse_cert_node(der, 0)
        self.assertEqual((node.key_type, node.signature_algorithm), ("ML-DSA-65", "ML-DSA-65"))
        from reports.cbom import signature_spec
        self.assertEqual(signature_spec(info.signature_algorithm)["oid"],
                         "2.16.840.1.101.3.4.3.18")

    def test_unloadable_key_named_from_oid(self):
        from scanner.cert_fields import key_info

        class _Cert:
            def public_key(self):
                raise ValueError("unsupported")
            public_key_algorithm_oid = x509.ObjectIdentifier("2.16.840.1.101.3.4.3.22")

        self.assertEqual(key_info(_Cert()), ("SLH-DSA-SHA2-192s", 0, ""))

    def test_chain_node_curve(self):
        from scanner.chain_validator import _parse_cert_node
        node = _parse_cert_node(_cert(ec.generate_private_key(ec.SECP256R1())), 0)
        self.assertEqual((node.key_type, node.key_curve), ("ECDSA", "secp256r1"))

    def test_cbom_resolves_every_signature_name(self):
        from scanner.cert_fields import SIG_OID_NAMES
        from reports.cbom import signature_spec
        for oid, name in SIG_OID_NAMES.items():
            self.assertEqual(signature_spec(name)["oid"], oid, name)


if __name__ == "__main__":
    unittest.main()
