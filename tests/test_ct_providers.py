#!/usr/bin/env python3
"""
PQC-Monitor: Unit Tests — CT search providers, monitor_domain() and the CT
subdomain harvest. Offline: requests.get is replaced by a fake that answers with
the formats of the real APIs and real (self-signed) certificates.

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2024 PQC-Monitor Contributors
AI-assisted development: portions generated with Claude (Anthropic)
"""

import base64
import json
import os
import sys
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from ct import providers
from ct.ct_monitor import monitor_domain, monitor_domains
from ct.providers import CTError, normalise_domain, search

NOW = datetime.now(timezone.utc).replace(microsecond=0)


def make_cert(cn="www.bank.example", serial=1, key=None, alg=hashes.SHA384(), san_ip=False):
    import ipaddress
    key = key or ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Bank")])
    sans = [x509.DNSName(cn)]
    if san_ip:
        sans.append(x509.IPAddress(ipaddress.ip_address("192.0.2.1")))
    return (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(serial)
            .not_valid_before(NOW - timedelta(days=1))
            .not_valid_after(NOW + timedelta(days=90))
            .add_extension(x509.SubjectAlternativeName(sans), False)
            .sign(key, alg))


def der(cert):
    return cert.public_bytes(serialization.Encoding.DER)


def pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def cs_item(i, cert=None, **extra):
    """Cert Spotter issuance object."""
    return {"id": str(i), "dns_names": [f"h{i}.bank.example"],
            "cert_der": base64.b64encode(der(cert)).decode() if cert else None,
            **extra}


class FakeResponse:
    def __init__(self, status=200, body=b""):
        self.status_code = status
        self.body = body if isinstance(body, bytes) else json.dumps(body).encode()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def iter_content(self, size):
        for i in range(0, len(self.body), size):
            yield self.body[i:i + size]


class FakeHTTP:
    """handler(url, params) → FakeResponse or an exception to raise."""
    def __init__(self, handler):
        self.handler, self.calls = handler, []

    def __call__(self, url, params=None, headers=None, **kw):
        self.calls.append((url, params, headers, kw))
        r = self.handler(url, params)
        if isinstance(r, Exception):
            raise r
        return r


class CTBase(unittest.TestCase):
    def use(self, handler):
        fake = FakeHTTP(handler)
        for target, new in (("ct.providers.requests.get", fake),
                            ("ct.providers.time.sleep", lambda s: None),
                            ("ct.ct_monitor.time.sleep", lambda s: None)):
            p = patch(target, new)
            p.start()
            self.addCleanup(p.stop)
        return fake


class TestNormaliseDomain(unittest.TestCase):
    def test_accepted(self):
        for value, want in ((" WWW.Bank.Example. ", "www.bank.example"),
                            ("*.bank.example", "bank.example"),
                            ("españa.es", "xn--espaa-rta.es"),
                            ("a-b.xn--p1ai", "a-b.xn--p1ai")):
            self.assertEqual(normalise_domain(value), want)

    def test_refused(self):
        for value in ("", None, 5, "localhost", "192.0.2.1", "a..es", "-a.es", "a_b.es",
                      "https://bank.es", "bank.es/x", "bank.es&output=x", "bank.es\nx.es",
                      "%.bank.es", "x" * 64 + ".es", ("a" * 60 + ".") * 5 + "es",
                      "[www.bank.es](https://www.bank.es)"):
            self.assertEqual(normalise_domain(value), "", repr(value))


class TestCertSpotter(CTBase):
    CFG = {"providers": ["certspotter"]}

    def test_pages_until_empty(self):
        cert = make_cert()
        pages = {None: [cs_item(1, cert), cs_item(2, cert)], "2": [cs_item(3, cert)], "3": []}
        fake = self.use(lambda u, p: FakeResponse(body=pages[dict(p).get("after")]))
        res = search("Bank.example", {**self.CFG, "certspotter_api_key": "k1"})
        self.assertEqual([len(res.entries), res.source, res.note], [3, "certspotter", ""])
        url, params, headers, kw = fake.calls[0]
        self.assertIn(("domain", "bank.example"), params)
        self.assertIn(("include_subdomains", "true"), params)
        self.assertIn(("expand", "cert_der"), params)
        self.assertEqual(headers["Authorization"], "Bearer k1")
        self.assertFalse(kw["allow_redirects"])
        self.assertNotIn("k1", url + str(params))

    def test_later_page_failure_keeps_results(self):
        cert = make_cert()
        self.use(lambda u, p: FakeResponse(429) if dict(p).get("after")
                 else FakeResponse(body=[cs_item(1, cert)]))
        s = monitor_domain("bank.example", self.CFG)
        self.assertIsNone(s.error)
        self.assertEqual(s.total_certs_found, 1)
        self.assertIn("429", s.note)

    def test_limit_is_reported(self):
        cert = make_cert()
        self.use(lambda u, p: FakeResponse(
            body=[cs_item(int(dict(p).get("after") or 0) + 1, cert)]))
        res = search("bank.example", {**self.CFG, "max_certs": 3})
        self.assertEqual(len(res.entries), 3)
        self.assertIn("max_certs", res.note)

    def test_no_certificates_is_not_an_error(self):
        self.use(lambda u, p: FakeResponse(body=[]))
        s = monitor_domain("bank.example", {"providers": ["certspotter", "crtsh"]})
        self.assertIsNone(s.error)
        self.assertEqual((s.total_certs_found, s.source), (0, "certspotter"))

    def test_merkle_tree_certificate_without_der(self):
        """From 2027 cert_der and cert_sha256 are null for MTCs."""
        item = cs_item(1, None, cert_sha256=None, not_before="2027-01-02T00:00:00Z",
                       not_after="2027-01-09T00:00:00Z", signature_alg="mtc_proof",
                       pubkey={"type": "ecdsa", "curve": "P-256"},
                       issuer={"name": "x", "name_attrs": {"common_name": ["MTC CA"]}})
        broken = cs_item(2, None)
        self.use(lambda u, p: FakeResponse(
            body=[] if dict(p).get("after") else [item, broken]))
        s = monitor_domain("bank.example", self.CFG)
        self.assertEqual((s.total_certs_found, s.inspected_certs), (2, 1))
        c = s.certificates[0]
        self.assertEqual(c["pubkey_algorithm_name"], "ECDSA-secp256r1")
        self.assertEqual((c["issuer_cn"], c["sha256_fingerprint"]), ("MTC CA", ""))


class TestCrtSh(CTBase):
    CFG = {"providers": ["crtsh"]}

    @staticmethod
    def row(i, serial, **kw):
        return {"id": i, "issuer_ca_id": 7, "serial_number": serial,
                "name_value": f"a{i}.bank.example\n*.bank.example", **kw}

    def test_precertificate_pair_counted_once(self):
        cert = make_cert()
        self.use(lambda u, p: FakeResponse(body=pem(cert)) if "d" in p else FakeResponse(
            body=[self.row(10, "aa"), self.row(12, "aa"), self.row(11, "bb")]))
        res = search("bank.example", self.CFG)
        self.assertEqual(sorted(e.cert_id for e in res.entries), [11, 12])
        self.assertTrue(all(e.der == der(cert) for e in res.entries))

    def test_empty_answer_is_inconclusive(self):
        self.use(lambda u, p: FakeResponse(body=[]))
        s = monitor_domain("bank.example", self.CFG)
        self.assertIn("not proof", s.error)

    def test_exact_name_when_wildcard_fails(self):
        def h(u, p):
            if "d" in p:
                return FakeResponse(body=pem(make_cert()))
            return (FakeResponse(502) if p["q"].startswith("%")
                    else FakeResponse(body=[self.row(1, "aa")]))
        self.use(h)
        res = search("bank.example", self.CFG)
        self.assertEqual(len(res.entries), 1)
        self.assertIn("exact name only", res.note)

    def test_downloads_stop_after_three_failures(self):
        fake = self.use(lambda u, p: FakeResponse(503) if "d" in p else FakeResponse(
            body=[self.row(i, f"{i}") for i in range(1, 21)]))
        s = monitor_domain("bank.example", self.CFG)
        self.assertEqual((s.total_certs_found, s.inspected_certs), (20, 0))
        self.assertIn("20 certificates not downloaded: HTTP 503", s.note)
        self.assertEqual(sum(1 for c in fake.calls if "d" in c[1]), 3)

    def test_deadline_stops_downloads(self):
        self.use(lambda u, p: FakeResponse(
            body=[self.row(i, f"{i}") for i in range(1, 5)]))
        res = search("bank.example", self.CFG, deadline=time.monotonic() + 1.5)
        self.assertEqual(len(res.entries), 4)
        self.assertIn("time limit", res.note)


class TestCtlogs(CTBase):
    CFG = {"providers": ["ctlogs"]}

    def test_search_and_download(self):
        cert = make_cert()
        good = {"id": "00000033f1c255d6", "matches": ["a.bank.example"],
                "not_after": "2099-01-01T00:00:00Z"}
        rows = [good, {**good, "id": "0" * 16, "not_after": "2020-01-01T00:00:00Z"},
                {**good, "id": "../../v1/usage"}, "junk"]

        def h(u, p):
            if "/subdomains/" in u:
                return FakeResponse(body={"rows": rows, "has_next": False, "next_cursor": ""})
            return FakeResponse(404) if u.endswith("final.der") else FakeResponse(body=der(cert))
        fake = self.use(h)
        s = monitor_domain("bank.example", self.CFG)
        self.assertEqual((s.total_certs_found, s.inspected_certs), (1, 1))
        self.assertTrue(fake.calls[-1][0].endswith("/cert/00000033f1c255d6/precert.der"))
        self.assertNotIn("Authorization", fake.calls[0][2])

    def test_keyless_download_cap(self):
        cert = der(make_cert())
        rows = [{"id": f"{i:016x}", "not_after": "2099-01-01T00:00:00Z"} for i in range(100)]
        self.use(lambda u, p: FakeResponse(body={"rows": rows, "has_next": False})
                 if "/subdomains/" in u else FakeResponse(body=cert))
        res = search("bank.example", self.CFG)
        self.assertIn("20 certificates not downloaded: limit of 80", res.note)
        res = search("bank.example", {**self.CFG, "ctlogs_api_key": "k"})
        self.assertEqual(res.note, "")


class TestSearch(CTBase):
    def test_fallback_order_and_note(self):
        cert = make_cert()

        def h(u, p):
            if "certspotter" in u:
                return FakeResponse(429)
            return FakeResponse(body=pem(cert)) if "d" in p else FakeResponse(
                body=[TestCrtSh.row(5, "aa")])
        self.use(h)
        s = monitor_domain("bank.example")
        self.assertEqual((s.source, s.inspected_certs), ("crtsh", 1))
        self.assertIn("certspotter: HTTP 429", s.note)

    def test_all_errors_reported(self):
        self.use(lambda u, p: requests.ConnectionError("https://secret.invalid/?key=abc"))
        s = monitor_domain("bank.example")
        self.assertIn("certspotter: connection error", s.error)
        self.assertIn("crtsh: connection error", s.error)
        self.assertNotIn("secret", s.error)

    def test_bad_answers(self):
        for r in (FakeResponse(302), FakeResponse(body=b"<html>"), FakeResponse(body={"a": 1})):
            self.use(lambda u, p, r=r: r)
            with self.assertRaises(CTError):
                search("bank.example")

    def test_oversized_answer(self):
        self.use(lambda u, p: FakeResponse(body=b"x" * 5000))
        with patch.object(providers, "MAX_BODY_BYTES", 1000), \
                self.assertRaisesRegex(CTError, "too large"):
            search("bank.example", {"providers": ["certspotter"]})

    def test_provider_list(self):
        f = providers.configured_providers
        self.assertEqual(f({}), ["certspotter", "crtsh"])
        self.assertEqual(f({"providers": None}), ["certspotter", "crtsh"])
        self.assertEqual(f({"providers": "ctlogs, crtsh"}), ["ctlogs", "crtsh"])
        self.assertEqual(f({"providers": ["merklemap"]}), ["certspotter", "crtsh"])

    def test_budget_reports_unreached_domains(self):
        self.use(lambda u, p: FakeResponse(body=[]))
        out = monitor_domains(["a.example", "b.example"], budget_secs=0.5)
        self.assertEqual(len(out), 2)
        self.assertTrue(all("time limit" in s.error for s in out))


class TestCertificateFacts(CTBase):
    def test_real_sha256_and_curve(self):
        """The fingerprint used the signature's hash (SHA-384 here)."""
        cert = make_cert(san_ip=True)
        self.use(lambda u, p: FakeResponse(
            body=[] if dict(p).get("after") else [cs_item(1, cert)]))
        s = monitor_domain("bank.example")
        c = s.certificates[0]
        self.assertEqual(c["sha256_fingerprint"], cert.fingerprint(hashes.SHA256()).hex())
        self.assertEqual(c["pubkey_algorithm_name"], "ECDSA-secp384r1")
        self.assertEqual(c["pubkey_algorithm_oid"], "1.2.840.10045.2.1")
        self.assertEqual(c["signature_algorithm_name"], "ecdsa-with-SHA384")
        self.assertIsNone(c["cert_id"])
        self.assertEqual(c["days_to_expiry"], 89)
        json.dumps(s.to_dict())         # IP address SANs were not serialisable


class TestSubdomainHarvest(CTBase):
    def test_names_only(self):
        from scanner.dns_enumerator import _ct_sans
        item = {"id": "1", "dns_names": ["*.api.bank.example", "WWW.bank.example",
                                         "evilbank.example", "bank.example", "x y"]}
        fake = self.use(lambda u, p: FakeResponse(
            body=[] if dict(p).get("after") else [item]))
        self.assertEqual(_ct_sans("Bank.example"),
                         ["api.bank.example", "bank.example", "www.bank.example"])
        self.assertNotIn(("expand", "cert_der"), fake.calls[0][1])

    def test_failure_is_reported(self):
        from scanner.dns_enumerator import enumerate_domain
        self.use(lambda u, p: FakeResponse(504))
        with patch("scanner.dns_enumerator._resolve", return_value=[]), \
             patch("scanner.dns_enumerator._cname_chain", return_value=[]), \
             patch("scanner.dns_enumerator._txt_records", return_value=("", "")), \
             patch("scanner.dns_enumerator._passive_dns_enum", return_value=[]):
            r = enumerate_domain("bank.example", use_wordlist=False)
        self.assertTrue(any("HTTP 504" in e for e in r.errors), r.errors)


class TestConfig(unittest.TestCase):
    def test_environment_overrides_config(self):
        import tempfile
        from pqc_monitor import load_config
        with tempfile.NamedTemporaryFile("w", suffix=".yaml") as f:
            f.write("ct:\n  providers: [ctlogs]\n  certspotter_api_key: file\n")
            f.flush()
            with patch.dict(os.environ, {"PQC_CERTSPOTTER_KEY": "env"}):
                ct = load_config(f.name)["ct"]
        self.assertEqual((ct["providers"], ct["certspotter_api_key"], ct["ctlogs_api_key"]),
                         (["ctlogs"], "env", ""))

    def test_section_missing_or_empty(self):
        import tempfile
        from pqc_monitor import load_config
        for text in ("a: 1\n", "ct:\n"):
            with tempfile.NamedTemporaryFile("w", suffix=".yaml") as f:
                f.write(text)
                f.flush()
                self.assertEqual(providers.configured_providers(load_config(f.name)["ct"]),
                                 ["certspotter", "crtsh"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
