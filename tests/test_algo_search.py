#!/usr/bin/env python3
"""
PQC-Monitor: algorithm search tests (reports/algo_search.py,
/app/api/organisations/<id>/algorithms, `pqc_monitor.py algo-search`).

Uses the CBOM fixture of tests/test_cbom.py (org "Banco Ejemplo, S.A." with
www/mail/old/new.bank.example, org "Other Bank" with other.example).

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2024 PQC-Monitor Contributors
AI-assisted development: portions generated with Claude (Anthropic)
"""
import csv
import io
import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from reports import algo_search as A  # noqa: E402
from test_cbom import HAS_CRYPTO, build_fixture  # noqa: E402

P256_OID = "1.2.840.10045.3.1.7"


def _csv(text):
    return list(csv.DictReader(io.StringIO(text)))


class TestQuery(unittest.TestCase):

    def test_parse_terms(self):
        self.assertEqual(A.parse_terms(" RSA, sha-1 ,,RSA"), ["RSA", "sha-1"])
        self.assertEqual(A.parse_terms(["RSA", "ECDH-P-256, x25519"]),
                         ["RSA", "ECDH-P-256", "x25519"])
        for bad in ("", " , ", "x" * 65, "RSA;DROP", "<script>", ".*", "a|b"):
            with self.assertRaises(ValueError, msg=bad):
                A.parse_terms(bad)
        with self.assertRaises(ValueError):
            A.parse_terms(",".join(f"t{i}" for i in range(11)))

    def test_matcher(self):
        m = A.AlgorithmMatcher("rsa, " + P256_OID)
        self.assertTrue(m.matches("RSA-2048"))
        self.assertTrue(m.matches("RSA-PKCS1-1.5-SHA-256"))
        self.assertTrue(m.matches("ECDSA-P-256", P256_OID))
        self.assertTrue(m.matches("ECDH-P-256", P256_OID))
        self.assertFalse(m.matches("ECDSA-P-384", "1.3.132.0.34"))
        self.assertFalse(m.matches("", ""))
        # an OID term never matches by name
        self.assertFalse(A.AlgorithmMatcher("1.2.840").matches("1.2.840.113549"))

    def test_exact(self):
        m = A.AlgorithmMatcher("SHA-1", exact=True)
        self.assertTrue(m.matches("sha-1"))
        self.assertFalse(m.matches("HMAC-SHA-1"))
        self.assertTrue(A.AlgorithmMatcher("SHA-1").matches("HMAC-SHA-1"))

    def test_csv_neutralises_formulas(self):
        out = _csv(A.rows_to_csv([{"organisation": "=HYPERLINK(1)", "domain": "+x",
                                   "context": "@a", "algorithm": "-1", "oid": "1.2"}]))
        self.assertEqual(out[0]["organisation"], "'=HYPERLINK(1)")
        self.assertEqual(out[0]["domain"], "'+x")
        self.assertEqual(out[0]["context"], "'@a")
        self.assertEqual(out[0]["algorithm"], "'-1")
        self.assertEqual(out[0]["oid"], "1.2")
        self.assertEqual(tuple(out[0].keys()), A.CSV_COLUMNS)

    def test_csv_filename(self):
        import datetime as dt
        now = dt.datetime(2026, 12, 3, tzinfo=dt.timezone.utc)
        self.assertEqual(A.csv_filename(None, now), "algo-search-20261203.csv")
        self.assertEqual(A.csv_filename({"id": 7, "name": "Banco Ñ, S.A."}, now),
                         "algo-search-banco-s-a-20261203.csv")
        self.assertEqual(A.csv_filename({"id": 7, "name": "ÑÑ"}, now),
                         "algo-search-org-7-20261203.csv")


@unittest.skipUnless(HAS_CRYPTO, "cryptography not installed")
class TestSearch(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        from data.database import Database
        cls.tmpdir = tempfile.mkdtemp()
        cls.db = Database(os.path.join(cls.tmpdir, "s.db"))
        cls.fx = build_fixture(cls.db)
        cls.org = cls.db.get_organisation(cls.fx["org"])
        cls.domains = cls.db.get_org_domains(cls.fx["org"])

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmpdir, ignore_errors=True)

    def _search(self, q, exact=False, ct=True):
        return A.search_org(self.db, self.org, self.domains,
                            A.AlgorithmMatcher(q, exact=exact), include_ct=ct)["rows"]

    def test_sha1_direct_and_as_part(self):
        rows = self._search("SHA-1")
        got = {(r["domain"], r["algorithm"], r["direct_use"], r["context"]) for r in rows}
        self.assertIn(("mail.bank.example", "RSA-PKCS1-1.5-SHA-1", "yes",
                       "server certificate: signature"), got)
        self.assertIn(("mail.bank.example", "SHA-1", "no",
                       "part of RSA-PKCS1-1.5-SHA-1"), got)
        self.assertIn(("www.bank.example", "HMAC-SHA-1", "yes", "TLS 1.2 cipher suites"), got)
        for r in rows:
            self.assertEqual(r["org_id"], self.fx["org"])
            self.assertEqual(r["organisation"], "Banco Ejemplo, S.A.")
            self.assertEqual(r["source"], "tls-scan")
            self.assertTrue(r["assessed_at"])
            self.assertTrue(r["endpoint"].endswith(r["domain"] + ":443")
                            or r["endpoint"].endswith(r["domain"] + ":25"))

    def test_oid_finds_group_key_and_ct(self):
        rows = self._search(P256_OID)
        got = {(r["domain"], r["algorithm"], r["source"], r["context"]) for r in rows}
        self.assertEqual(got, {
            ("www.bank.example", "ECDH-P-256", "tls-scan", "offered TLS 1.3 key-exchange group"),
            ("www.bank.example", "ECDSA-P-256", "tls-scan", "server certificate: key algorithm"),
            ("www.bank.example", "ECDSA-P-256", "ct-log", "CT log entry: key algorithm"),
        })
        ct = [r for r in rows if r["source"] == "ct-log"][0]
        self.assertEqual(ct["endpoint"], "https://crt.sh/?id=111")
        self.assertEqual(ct["assessed_at"], "")
        self.assertFalse([r for r in self._search(P256_OID, ct=False)
                          if r["source"] == "ct-log"])

    def test_chain_role_in_context(self):
        rows = self._search("RSA-3072", exact=True)
        self.assertEqual([r["context"] for r in rows],
                         ["certificate chain (root): key algorithm"])

    def test_hybrid_part_vs_standalone(self):
        rows = {r["algorithm"]: r for r in self._search("x25519, ML-KEM-768", exact=True)}
        self.assertEqual(rows["ML-KEM-768"]["direct_use"], "no")
        # x25519 is offered on its own as well as inside X25519MLKEM768
        self.assertEqual(rows["x25519"]["direct_use"], "yes")
        self.assertIn("part of X25519MLKEM768", rows["x25519"]["context"])

    def test_other_org_never_included(self):
        rows = self._search("RSA, ECDSA, SHA")
        self.assertTrue(rows)
        self.assertFalse([r for r in rows if "other.example" in r["domain"]])

    def test_inventory_and_no_match(self):
        res = A.search_org(self.db, self.org, self.domains, None)
        self.assertEqual(res["rows"], [])
        inv = {i["algorithm"]: i for i in res["inventory"]}
        self.assertEqual(inv["SHA-1"]["domains"], 2)
        self.assertEqual(inv["ML-DSA-65"]["ct_entries"], 1)
        self.assertEqual(inv["ML-DSA-65"]["endpoints"], 0)
        self.assertEqual(self._search("Camellia"), [])


@unittest.skipUnless(HAS_CRYPTO, "cryptography not installed")
class TestCTWithoutCrtShId(unittest.TestCase):
    """A CT source other than crt.sh gives no crt.sh id: the certificate is
    located by a crt.sh search on its SHA-256 and still found."""

    def test_located_by_sha256(self):
        import datetime as _dt
        from data.database import Database
        tmp = tempfile.mkdtemp()
        try:
            db = Database(os.path.join(tmp, "ct.db"))
            fx = build_fixture(db)
            now = _dt.datetime.now(_dt.timezone.utc).replace(tzinfo=None)
            fmt = "%Y-%m-%dT%H:%M:%S"
            db.save_ct_summary({"domain": "mail.bank.example", "certificates": [
                {"cert_id": None, "domain": "mail.bank.example",
                 "sha256_fingerprint": "ef" * 32,
                 "subject_cn": "mail.bank.example", "issuer_cn": "Some CA",
                 "not_before": (now - _dt.timedelta(days=5)).strftime(fmt),
                 "not_after": (now + _dt.timedelta(days=60)).strftime(fmt),
                 "signature_algorithm_oid": "1.2.840.113549.1.1.11",
                 "signature_algorithm_name": "sha256WithRSAEncryption",
                 "pubkey_algorithm_oid": "1.2.840.113549.1.1.1",
                 "pubkey_algorithm_name": "RSA", "pubkey_size_bits": 4096}]})
            org = db.get_organisation(fx["org"])
            rows = A.search_org(db, org, db.get_org_domains(fx["org"]),
                                A.AlgorithmMatcher("RSA-4096", exact=True))["rows"]
            self.assertEqual([(r["domain"], r["source"], r["endpoint"], r["context"])
                              for r in rows],
                             [("mail.bank.example", "ct-log",
                               "https://crt.sh/?q=" + "ef" * 32,
                               "CT log entry: key algorithm")])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


@unittest.skipUnless(HAS_CRYPTO, "cryptography not installed")
class TestAlgoSearchAPI(unittest.TestCase):

    def setUp(self):
        from data.database import Database
        from auth.store import AuthStore
        from auth.models import ROLE_ANALYST
        import auth.auth_routes as _ar
        _ar._login_attempts.clear()
        self.tmpdir = tempfile.mkdtemp()
        self.db_path = os.path.join(self.tmpdir, "api.db")
        self.db = Database(self.db_path)
        self.fx = build_fixture(self.db)
        self.store = AuthStore(self.db_path)
        ana = self.store.create_user("ana", "ana@e.com", "password1234", ROLE_ANALYST)
        self.store.set_user_orgs(ana.id, [self.fx["org"]])
        self.store.set_must_change_password(ana.id, False)
        from app_factory import create_app
        self.app = create_app({"db_path": self.db_path,
                               "secret_key": "test-secret-32-chars-exactly!!!",
                               "https_enabled": False})
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _login(self, user, pw):
        self.client.post("/login", data={"username": user, "password": pw},
                         follow_redirects=True)

    def _url(self, org, q=""):
        return f"/app/api/organisations/{org}/algorithms{q}"

    def test_requires_auth(self):
        self.assertEqual(self.client.get(self._url(self.fx["org"])).status_code, 401)

    def test_inventory_and_search_json(self):
        self._login("admin", "changeme123")
        r = self.client.get(self._url(self.fx["org"]))
        self.assertEqual(r.status_code, 200)
        d = r.get_json()
        self.assertEqual(d["query"], [])
        self.assertEqual(d["rows"], [])
        self.assertIn("RSA-2048", [i["algorithm"] for i in d["inventory"]])
        self.assertEqual(r.headers["Cache-Control"], "no-store")
        d = self.client.get(self._url(self.fx["org"], "?q=SHA-1&exact=1&ct=0")).get_json()
        self.assertEqual(d["query"], ["SHA-1"])
        self.assertTrue(d["exact"])
        self.assertFalse(d["ct"])
        self.assertEqual({r["algorithm"] for r in d["rows"]}, {"SHA-1"})
        self.assertEqual(d["total_rows"], len(d["rows"]))
        self.assertFalse(d["truncated"])
        ev = [e for e in self.store.get_audit_log(50) if e.action == "algo.search"]
        self.assertEqual(len(ev), 2)
        self.assertIn("q=SHA-1 exact=1 ct=0 format=json", ev[0].detail)

    def test_csv(self):
        self._login("admin", "changeme123")
        r = self.client.get(self._url(self.fx["org"], "?q=RSA&format=csv"))
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.content_type.startswith("text/csv"))
        self.assertRegex(r.headers["Content-Disposition"],
                         r'^attachment; filename="algo-search-banco-ejemplo-s-a-\d{8}\.csv"$')
        self.assertEqual(r.headers["X-Content-Type-Options"], "nosniff")
        rows = _csv(r.data.decode())
        self.assertTrue(rows)
        self.assertTrue(all("RSA" in x["algorithm"] for x in rows))
        # q is required for CSV
        self.assertEqual(self.client.get(self._url(self.fx["org"], "?format=csv")).status_code, 400)

    def test_bad_input(self):
        self._login("admin", "changeme123")
        for q in ("?q=%3Cscript%3E", "?q=" + "x" * 65, "?q=a&format=xml",
                  "?q=" + ",".join(f"t{i}" for i in range(11))):
            r = self.client.get(self._url(self.fx["org"], q))
            self.assertEqual(r.status_code, 400, q)
            self.assertNotIn("<script>", r.data.decode())
        self.assertEqual(self.client.get(self._url(9999)).status_code, 404)

    def test_analyst_scope(self):
        self._login("ana", "password1234")
        self.assertEqual(self.client.get(self._url(self.fx["org"], "?q=RSA")).status_code, 200)
        self.assertEqual(self.client.get(self._url(self.fx["other"], "?q=RSA")).status_code, 403)
        self.assertEqual(self.client.get(self._url(9999)).status_code, 403)

    def test_dashboard_view(self):
        self._login("admin", "changeme123")
        body = self.client.get("/app/").data.decode()
        self.assertIn('id="view-algorithms"', body)
        self.assertIn("showView('algorithms',this)", body)
        self.assertIn("function asSearch", body)
        self.assertIn("/app/api/organisations/${encodeURIComponent(_asShown.orgId)}/algorithms", body)


@unittest.skipUnless(HAS_CRYPTO, "cryptography not installed")
class TestAlgoSearchCLI(unittest.TestCase):

    def setUp(self):
        from data.database import Database
        self.tmpdir = tempfile.mkdtemp()
        self.db_path = os.path.join(self.tmpdir, "cli.db")
        self.fx = build_fixture(Database(self.db_path))
        self.cfg = os.path.join(self.tmpdir, "config.yaml")
        with open(self.cfg, "w") as f:
            f.write(f"database:\n  path: {self.db_path}\n")

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _run(self, *args):
        from click.testing import CliRunner
        import pqc_monitor
        return CliRunner().invoke(pqc_monitor.cli, ["--config", self.cfg, "algo-search", *args])

    def test_org_by_name_to_file(self):
        out = os.path.join(self.tmpdir, "o", "rsa.csv")
        r = self._run("--org", "banco ejemplo, s.a.", "-m", "RSA", "-m", "SHA-1", "-o", out)
        self.assertEqual(r.exit_code, 0, r.output)
        self.assertIn("2 domains in 1 of 1 organisations", r.output)
        with open(out, encoding="utf-8") as f:
            rows = _csv(f.read())
        self.assertEqual({x["domain"] for x in rows}, {"www.bank.example", "mail.bank.example"})

    def test_all_orgs_stdout(self):
        r = self._run("--all-orgs", "-m", "ECDSA-P-256", "--exact", "--no-ct", "-o", "-")
        self.assertEqual(r.exit_code, 0, r.output)
        rows = _csv(getattr(r, "stdout", None) or r.output)
        self.assertTrue(rows)
        self.assertEqual({x["source"] for x in rows}, {"tls-scan"})

    def test_argument_errors(self):
        self.assertEqual(self._run("-m", "RSA").exit_code, 2)
        self.assertEqual(self._run("--all-orgs", "--org", "1", "-m", "RSA").exit_code, 2)
        self.assertEqual(self._run("--all-orgs", "-m", "a|b").exit_code, 2)
        r = self._run("--org", "nope", "-m", "RSA")
        self.assertEqual(r.exit_code, 1)
        self.assertIn("not found", r.output)


if __name__ == "__main__":
    unittest.main()
