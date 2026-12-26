#!/usr/bin/env python3
"""
Login throttling (delta S4): an outsider who knows a username must not be able
to lock its owner out, and guessing must stay slow.

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2024 PQC-Monitor Contributors
AI-assisted development: portions generated with Claude (Anthropic)
"""

import os
import shutil
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import auth.store as store_mod

PW, NEW = "password-123", "new-password-456"


class _Clock(datetime):
    """datetime whose now() can be moved forward."""
    offset = timedelta()

    @classmethod
    def now(cls, tz=None):
        return datetime.now(tz) + cls.offset


class _Base(unittest.TestCase):

    def setUp(self):
        import auth.auth_routes as _ar
        _ar._login_attempts.clear()
        self.tmp = tempfile.mkdtemp()
        _Clock.offset = timedelta()
        patches = [mock.patch.object(store_mod, "datetime", _Clock),
                   # fast, predictable hashing: these tests make many attempts
                   mock.patch.object(store_mod, "generate_password_hash", lambda p: "h:" + p),
                   mock.patch.object(store_mod, "check_password_hash", lambda h, p: h == "h:" + p)]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(shutil.rmtree, self.tmp, True)
        from app_factory import create_app
        self.app = create_app({"db_path": os.path.join(self.tmp, "t.db"), "https_enabled": False,
                               "secret_key": "test-secret-32-chars-exactly!!!",
                               "reset": {"base_url": "https://pqc.example.org"}})
        self.app.config["TESTING"] = True
        self.store = self.app.config["AUTH_STORE"]
        self.uid = self.store.create_user("ana", "ana@example.org", PW, "analyst").id

    def fwd(self, seconds):
        _Clock.offset += timedelta(seconds=seconds)

    def count(self, table="users"):
        col = "id" if table == "users" else "user_id"
        with self.store._connect() as c:
            return [r[0] for r in c.execute(
                f"SELECT failed_logins FROM {table} WHERE {col}=? ORDER BY 1", (self.uid,))]

    def attack(self, failures):
        """Fail as an unknown browser, waiting out every pause."""
        while self.count()[0] < failures:
            self.store.authenticate("ana", "wrong")
            self.fwd(3601)


class TestStore(_Base):

    def test_waits_grow_and_are_capped(self):
        waits = []
        for _ in range(16):
            self.store.authenticate("ana", "wrong")
            with self.store._connect() as c:
                until = c.execute("SELECT locked_until FROM users WHERE id=?",
                                  (self.uid,)).fetchone()[0]
            left = 0 if not until else round(
                (datetime.fromisoformat(until) - _Clock.now(timezone.utc)).total_seconds())
            waits.append(max(0, left))
            self.fwd(left + 1)
        self.assertEqual(waits[:4], [0] * 4)
        self.assertEqual(waits[4:], [30, 60, 120, 240, 480, 960, 1920] + [3600] * 5)

    def test_attempts_during_a_wait_do_not_count(self):
        for _ in range(50):
            self.store.authenticate("ana", "wrong")
        self.assertEqual(self.count(), [5])
        self.fwd(31)
        self.assertIsNotNone(self.store.authenticate("ana", PW))
        self.assertEqual(self.count(), [0])

    def test_one_failure_after_a_wait_is_not_a_long_lock(self):
        """Before S4 the first failure after a lock locked again for 15 min."""
        for _ in range(5):
            self.store.authenticate("ana", "wrong")
        self.fwd(31)
        self.store.authenticate("ana", "wrong")
        self.fwd(61)
        self.assertIsNotNone(self.store.authenticate("ana", PW))

    def test_known_browser_is_not_affected_by_others(self):
        tok = self.store.remember_device(self.uid)
        self.attack(100)
        self.assertIsNone(self.store.authenticate("ana", PW))
        self.assertIsNone(self.store.authenticate("ana", PW, "forged-token"))
        self.assertIsNotNone(self.store.authenticate("ana", PW, tok))
        self.assertEqual(self.count(), [0])

    def test_guessing_stops_at_100_without_the_owner(self):
        self.attack(100)
        self.fwd(86400 * 365)
        self.store.authenticate("ana", "wrong")
        self.assertEqual(self.count(), [100])
        self.assertIsNone(self.store.authenticate("ana", PW))

    def test_known_browser_is_throttled_then_shares_the_count(self):
        tok = self.store.remember_device(self.uid)
        for _ in range(20):
            self.store.authenticate("ana", "wrong", tok)
        self.assertEqual((self.count("login_devices"), self.count()), ([5], [5]))
        self.assertIsNone(self.store.authenticate("ana", PW, tok))

    def test_token_is_bound_to_user_expires_and_is_hashed(self):
        other = self.store.create_user("bob", "bob@example.org", PW, "analyst").id
        bob = self.store.remember_device(other)
        ana = self.store.remember_device(self.uid)
        with self.store._connect() as c:
            self.assertNotIn(ana, str([tuple(r) for r in c.execute("SELECT * FROM login_devices")]))
        now = _Clock.now(timezone.utc)
        self.assertEqual(self.store._login_bucket(self.uid, bob, now)[0], "account")
        self.assertEqual(self.store._login_bucket(self.uid, ana, now)[0], "device")
        self.fwd(181 * 86400)
        self.assertEqual(self.store._login_bucket(self.uid, ana, _Clock.now(timezone.utc))[0],
                         "account")

    def test_rotation_limit_and_revocation(self):
        tok = self.store.remember_device(self.uid)
        tok2 = self.store.remember_device(self.uid, tok)
        self.assertEqual(len(self.count("login_devices")), 1)
        for _ in range(30):
            self.fwd(1)
            self.store.remember_device(self.uid)
        self.assertEqual(len(self.count("login_devices")), self.store.MAX_DEVICES)
        self.store.set_password(self.uid, NEW)
        self.assertEqual(self.count("login_devices"), [])
        self.assertEqual(self.store._login_bucket(self.uid, tok2, _Clock.now(timezone.utc))[0],
                         "account")
        self.store.remember_device(self.uid)
        self.store.delete_user(self.uid)
        self.assertEqual(self.count("login_devices"), [])

    def test_parallel_failures_are_all_counted(self):
        now = _Clock.now(timezone.utc)
        ts = [threading.Thread(target=self.store._count_failure, args=(("account", self.uid), now))
              for _ in range(8)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(self.count(), [8])

    def test_reset_links_do_not_cancel_each_other(self):
        links = []
        for _ in range(5):
            self.assertFalse(self.store.reset_limit_reached(self.uid))
            links.append(self.store.create_reset_token(self.uid))
            self.assertTrue(self.store.reset_limit_reached(self.uid))     # 2-minute gap
            self.fwd(121)
        self.assertTrue(self.store.reset_limit_reached(self.uid))         # five usable
        self.assertEqual(self.store.consume_reset_token(links[0]), self.uid)
        self.assertIsNone(self.store.consume_reset_token(links[4]))       # all cancelled by use


class TestRoutes(_Base):

    def post(self, c, path, **data):
        import auth.auth_routes as _ar
        _ar._login_attempts.clear()
        return c.post(path, data=data)

    def test_cookie_only_after_success_and_its_attributes(self):
        c = self.app.test_client()
        bad = self.post(c, "/login", username="ana", password="x")
        self.assertNotIn("pqc_device_", str(bad.headers))
        unknown = self.post(c, "/login", username="nobody", password="x")
        strip = lambda r: r.data.replace(b"ana", b"").split(b"csrf_token")[0]
        self.assertEqual(strip(bad), strip(unknown))
        ck = next(h for h in self.post(c, "/login", username="Ana ", password=PW)
                  .headers.getlist("Set-Cookie") if h.startswith("pqc_device_"))
        for part in ("HttpOnly", "SameSite=Lax", "Path=/", "Max-Age=15552000"):
            self.assertIn(part, ck)
        self.assertNotIn("Secure", ck)
        self.app.config["SESSION_COOKIE_SECURE"] = True
        r = self.post(self.app.test_client(), "/login", username="ana", password=PW)
        self.assertIn("Secure", next(h for h in r.headers.getlist("Set-Cookie")
                                     if h.startswith("pqc_device_")))

    def test_owner_signs_in_during_an_attack(self):
        owner = self.app.test_client()
        self.post(owner, "/login", username="ana", password=PW)
        owner.get("/logout")
        self.attack(100)
        r = self.post(self.app.test_client(), "/login", username="ana", password=PW)
        self.assertEqual(r.status_code, 200)                       # new browser: paused
        r = self.post(owner, "/login", username="ana", password=PW)
        self.assertEqual(r.status_code, 302)                       # known browser: in

    def test_emailed_reset_recovers_a_new_browser_during_an_attack(self):
        self.attack(100)
        new = self.app.test_client()
        r = self.post(new, "/reset/" + self.store.create_reset_token(self.uid),
                      new_password=NEW, confirm_password=NEW)
        self.assertIn(b"Password updated", r.data)
        self.attack(100)                                           # attacker goes on
        self.assertEqual(self.post(new, "/login", username="ana", password=NEW).status_code, 302)

    def test_password_change_keeps_this_browser_known(self):
        a, b = self.app.test_client(), self.app.test_client()
        for c in (a, b):
            self.post(c, "/login", username="ana", password=PW)
        r = self.post(a, "/change-password", current_password=PW, new_password=NEW,
                      confirm_password=NEW)
        self.assertIn(b"changed successfully", r.data)
        a.get("/logout")
        self.attack(100)
        self.assertEqual(self.post(b, "/login", username="ana", password=NEW).status_code, 200)
        self.assertEqual(self.post(a, "/login", username="ana", password=NEW).status_code, 302)

    def test_ten_characters_accepted_fifteen_recommended(self):
        c = self.app.test_client()
        self.post(c, "/login", username="ana", password=PW)
        self.assertIn(b"min 10 characters, 15 or more recommended", c.get("/change-password").data)
        r = self.post(c, "/change-password", current_password=PW, new_password="abcdefghij",
                      confirm_password="abcdefghij")
        self.assertIn(b"changed successfully", r.data)


class TestMigration(unittest.TestCase):

    def test_v18_database_is_upgraded_and_old_locks_cleared(self):
        import data.migrations as m
        from data.database import Database
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        path = os.path.join(tmp, "old.db")
        with mock.patch.object(m, "MIGRATIONS", [x for x in m.MIGRATIONS if x[0] <= 18]):
            db = Database(path)
        with db._connect() as c:
            c.execute("INSERT INTO users (username, email, password_hash, role, created_at, "
                      "failed_logins, locked_until) VALUES ('a','a@b','h','admin','x',12,'2099')")
        for _ in range(2):                                         # second run is a no-op
            db = Database(path)
        with db._connect() as c:
            self.assertEqual(c.execute("SELECT MAX(version) FROM schema_version").fetchone()[0],
                             max(x[0] for x in m.MIGRATIONS))
            self.assertEqual(tuple(c.execute(
                "SELECT failed_logins, locked_until FROM users").fetchone()), (0, None))
            self.assertEqual(c.execute("SELECT COUNT(*) FROM login_devices").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()
