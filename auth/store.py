#!/usr/bin/env python3
"""
PQC-Monitor: Auth Store
SQLite-backed user persistence, password hashing, and audit logging.

Designed to be the ONLY place that touches password_hash values.
All passwords are Werkzeug PBKDF2-SHA256 hashes (600 000 iterations).

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2024 PQC-Monitor Contributors
AI-assisted development: portions generated with Claude (Anthropic)
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Optional

from werkzeug.security import generate_password_hash, check_password_hash

from auth.models import User, AuditEvent, ROLE_ADMIN, ROLE_COMMUNITY_MANAGER, ROLE_ANALYST, ALL_ROLES

logger = logging.getLogger(__name__)


class AuthStore:
    """
    Manages users, domain-list assignments, and the audit log.
    Uses the same SQLite database as the rest of PQC-Monitor so there
    is a single file to back up.
    """

    def __init__(self, db_path: str):
        self.db_path = db_path
        self._init_schema()
        self._ensure_default_admin()

    def _connect(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    # ── Schema ────────────────────────────────────────────────────────────────

    def _init_schema(self):
        with self._connect() as conn:
            conn.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                username      TEXT UNIQUE NOT NULL COLLATE NOCASE,
                email         TEXT UNIQUE NOT NULL COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                role          TEXT NOT NULL DEFAULT 'analyst',
                full_name     TEXT DEFAULT '',
                is_active     INTEGER NOT NULL DEFAULT 1,
                created_at    TEXT NOT NULL,
                last_login    TEXT,
                failed_logins INTEGER DEFAULT 0,
                locked_until  TEXT
            );

            CREATE TABLE IF NOT EXISTS user_domain_lists (
                user_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                domain_list_id INTEGER NOT NULL REFERENCES domain_lists(id) ON DELETE CASCADE,
                granted_at     TEXT NOT NULL,
                granted_by     INTEGER REFERENCES users(id),
                PRIMARY KEY (user_id, domain_list_id)
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id     INTEGER,
                username    TEXT NOT NULL,
                action      TEXT NOT NULL,
                resource    TEXT DEFAULT '',
                ip_address  TEXT DEFAULT '',
                user_agent  TEXT DEFAULT '',
                timestamp   TEXT NOT NULL,
                detail      TEXT DEFAULT ''
            );

            CREATE INDEX IF NOT EXISTS idx_audit_user
                ON audit_log(user_id);
            CREATE INDEX IF NOT EXISTS idx_audit_ts
                ON audit_log(timestamp DESC);
            CREATE INDEX IF NOT EXISTS idx_user_domain_lists_user
                ON user_domain_lists(user_id);

            CREATE TABLE IF NOT EXISTS password_reset_tokens (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                token_hash  TEXT NOT NULL,
                created_at  TEXT NOT NULL,
                expires_at  TEXT NOT NULL,
                used_at     TEXT,
                request_ip  TEXT DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_prt_token
                ON password_reset_tokens(token_hash);
            CREATE INDEX IF NOT EXISTS idx_prt_user
                ON password_reset_tokens(user_id);
            """)

    def _ensure_default_admin(self):
        """
        Create the first admin account if no users exist. Its password is
        PQC_ADMIN_PASSWORD, or a random one that is logged once and must be
        changed at first login. There is no built-in default password.
        """
        with self._connect() as conn:
            count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if count:
            return
        chosen = os.environ.get("PQC_ADMIN_PASSWORD", "")
        password = chosen or secrets.token_urlsafe(12)
        try:
            user = self.create_user(
                username="admin",
                email="admin@localhost",
                password=password,
                role=ROLE_ADMIN,
                full_name="System Administrator",
            )
        except sqlite3.IntegrityError:
            return   # another Gunicorn worker created it first
        if chosen:
            logger.warning("Initial admin created with PQC_ADMIN_PASSWORD.")
        else:
            self.set_must_change_password(user.id, True)
            logger.warning(
                "Initial admin created: username=admin password=%s "
                "(shown once, must be changed at first login)", password)

    # ── User CRUD ─────────────────────────────────────────────────────────────

    # Permissive on purpose: real validation is deliverability, not regex.
    # Accepts local-domain addresses like admin@localhost.
    _EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+$")

    @classmethod
    def _valid_email(cls, email: str) -> bool:
        return bool(cls._EMAIL_RE.match((email or "").strip()))

    def create_user(self, username: str, email: str, password: str,
                    role: str = ROLE_ANALYST,
                    full_name: str = "",
                    created_by: int = None) -> User:
        if role not in ALL_ROLES:
            raise ValueError(f"Invalid role: {role!r}")
        if not self._valid_email(email):
            raise ValueError("Invalid email address")
        if len(password) < 10:
            raise ValueError("Password must be at least 10 characters")

        ts = datetime.now(timezone.utc).isoformat()
        pw_hash = generate_password_hash(password)

        with self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO users (username, email, password_hash, role, "
                "full_name, is_active, created_at) VALUES (?,?,?,?,?,1,?)",
                (username.strip(), email.strip().lower(),
                 pw_hash, role, full_name, ts)
            )
            user_id = cur.lastrowid

        logger.info(f"User created: {username} role={role} by={created_by}")
        return self.get_user_by_id(user_id)

    def get_user_by_id(self, user_id: int) -> Optional[User]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE id=?", (user_id,)
            ).fetchone()
        return self._row_to_user(row) if row else None

    def get_user_by_username(self, username: str) -> Optional[User]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE username=? COLLATE NOCASE",
                (username.strip(),)
            ).fetchone()
        return self._row_to_user(row) if row else None

    def list_users(self) -> list[User]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM users ORDER BY username"
            ).fetchall()
        return [self._row_to_user(r) for r in rows]

    def update_user(self, user_id: int, **fields) -> Optional[User]:
        """
        Update allowed user fields. Password is updated separately.
        Allowed: email, full_name, role, is_active.
        """
        allowed = {"email", "full_name", "role", "is_active"}
        updates = {k: v for k, v in fields.items() if k in allowed}
        if not updates:
            return self.get_user_by_id(user_id)
        if "role" in updates and updates["role"] not in ALL_ROLES:
            raise ValueError(f"Invalid role: {updates['role']!r}")
        if "email" in updates and not self._valid_email(updates["email"]):
            raise ValueError("Invalid email address")
        if "email" in updates:
            updates["email"] = updates["email"].strip().lower()

        cols = ", ".join(f"{k}=?" for k in updates)
        vals = list(updates.values()) + [user_id]
        with self._connect() as conn:
            conn.execute(f"UPDATE users SET {cols} WHERE id=?", vals)
        return self.get_user_by_id(user_id)

    def set_password(self, user_id: int, new_password: str):
        """
        Set a new password. Bumps session_epoch (invalidating all existing
        sessions for this user) and clears the must_change_password flag.
        Callers that want to force a change (admin temp password) should call
        set_must_change_password(user_id, True) afterwards.
        """
        if len(new_password) < 10:
            raise ValueError("Password must be at least 10 characters")
        pw_hash = generate_password_hash(new_password)
        with self._connect() as conn:
            conn.execute(
                "UPDATE users SET password_hash=?, failed_logins=0, "
                "locked_until=NULL, must_change_password=0, "
                "session_epoch=session_epoch+1 WHERE id=?",
                (pw_hash, user_id)
            )
            # Whoever knew the old password may hold a known-browser cookie.
            conn.execute("DELETE FROM login_devices WHERE user_id=?", (user_id,))

    def set_must_change_password(self, user_id: int, flag: bool = True):
        with self._connect() as conn:
            conn.execute(
                "UPDATE users SET must_change_password=? WHERE id=?",
                (1 if flag else 0, user_id)
            )

    def get_user_by_email(self, email: str) -> Optional[User]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE email=? COLLATE NOCASE",
                ((email or "").strip().lower(),)
            ).fetchone()
        return self._row_to_user(row) if row else None

    # ── Password reset tokens ────────────────────────────────────────────────

    @staticmethod
    def _hash_token(raw: str) -> str:
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def create_reset_token(self, user_id: int, ttl_minutes: int = 45,
                           request_ip: str = "") -> str:
        """
        Create a single-use password-reset token. Returns the RAW token
        (only the SHA-256 hash is stored). Earlier links stay valid until
        they expire or one of them is used: if a new request cancelled them,
        anyone could keep cancelling the link its owner is about to open.
        """
        raw = secrets.token_urlsafe(32)
        now = datetime.now(timezone.utc)
        expires = now + timedelta(minutes=max(1, ttl_minutes))
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO password_reset_tokens "
                "(user_id, token_hash, created_at, expires_at, request_ip) "
                "VALUES (?,?,?,?,?)",
                (user_id, self._hash_token(raw), now.isoformat(),
                 expires.isoformat(), (request_ip or "")[:128])
            )
        return raw

    def peek_reset_token(self, raw_token: str) -> Optional[int]:
        """Return user_id for a valid, unused, unexpired token WITHOUT consuming it."""
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT user_id FROM password_reset_tokens "
                "WHERE token_hash=? AND used_at IS NULL AND expires_at > ?",
                (self._hash_token(raw_token), now)
            ).fetchone()
        return row["user_id"] if row else None

    def reset_limit_reached(self, user_id: int, seconds: int = 120,
                            max_live: int = 5) -> bool:
        """True if this user got a reset link in the last `seconds`, or already
        has `max_live` usable ones. Keeps the public form from flooding a mailbox."""
        now = datetime.now(timezone.utc)
        with self._connect() as conn:
            newest, live = conn.execute(
                "SELECT MAX(created_at), COALESCE(SUM(used_at IS NULL AND expires_at > ?), 0) "
                "FROM password_reset_tokens WHERE user_id=?",
                (now.isoformat(), user_id)).fetchone()
        return live >= max_live or bool(
            newest and newest > (now - timedelta(seconds=seconds)).isoformat())

    def consume_reset_token(self, raw_token: str) -> Optional[int]:
        """
        Validate and consume a token atomically. Returns the user_id on
        success, marking the token used and invalidating any other outstanding
        tokens for that user. Returns None if invalid/expired/used.
        """
        token_hash = self._hash_token(raw_token)
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, user_id FROM password_reset_tokens "
                "WHERE token_hash=? AND used_at IS NULL AND expires_at > ?",
                (token_hash, now)
            ).fetchone()
            if not row:
                return None
            conn.execute(
                "UPDATE password_reset_tokens SET used_at=? WHERE user_id=? "
                "AND used_at IS NULL",
                (now, row["user_id"])
            )
        return row["user_id"]

    def purge_expired_reset_tokens(self):
        cutoff = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                "DELETE FROM password_reset_tokens WHERE expires_at < ?",
                (cutoff,)
            )

    def delete_user(self, user_id: int):
        with self._connect() as conn:
            conn.execute("DELETE FROM users WHERE id=?", (user_id,))

    def _row_to_user(self, row) -> User:
        d = dict(row)
        # Load assigned domain list IDs
        with self._connect() as conn:
            dl_rows = conn.execute(
                "SELECT domain_list_id FROM user_domain_lists WHERE user_id=?",
                (d["id"],)
            ).fetchall()
            org_rows = conn.execute(
                "SELECT org_id FROM user_organisations WHERE user_id=?",
                (d["id"],)
            ).fetchall()
        dl_ids  = [r["domain_list_id"] for r in dl_rows]
        org_ids = [r["org_id"] for r in org_rows]
        try:
            with self._connect() as conn:
                comm_rows = conn.execute(
                    "SELECT community_id FROM user_communities WHERE user_id=?",
                    (d["id"],)
                ).fetchall()
            community_ids = [r["community_id"] for r in comm_rows]
        except Exception:
            community_ids = []
        return User(
            id=d["id"],
            username=d["username"],
            email=d["email"],
            role=d["role"],
            full_name=d.get("full_name", ""),
            is_active=bool(d.get("is_active", True)),
            created_at=d.get("created_at", ""),
            last_login=d.get("last_login") or "",
            password_hash=d["password_hash"],
            domain_list_ids=dl_ids,
            org_ids=org_ids,
            community_ids=community_ids,
            must_change_password=bool(d.get("must_change_password", 0)),
            session_epoch=int(d.get("session_epoch", 0) or 0),
        )

    def set_user_orgs(self, user_id: int, org_ids: list,
                       granted_by: int = None):
        """Replace a user's full org assignment atomically."""
        ts = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                "DELETE FROM user_organisations WHERE user_id=?", (user_id,)
            )
            for oid in org_ids:
                conn.execute(
                    "INSERT OR IGNORE INTO user_organisations "
                    "(user_id, org_id, granted_at, granted_by) VALUES (?,?,?,?)",
                    (user_id, oid, ts, granted_by)
                )

    def set_user_communities(self, user_id: int, community_ids: list,
                              granted_by: int = None):
        """Replace a user's community assignments atomically.
        Auto-promotes analyst → community_manager when communities are assigned.
        """
        ts = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                "DELETE FROM user_communities WHERE user_id=?", (user_id,)
            )
            for cid in community_ids:
                conn.execute(
                    "INSERT OR IGNORE INTO user_communities "
                    "(user_id, community_id, granted_at, granted_by) VALUES (?,?,?,?)",
                    (user_id, cid, ts, granted_by)
                )
            # Auto-promote: analyst → community_manager when communities assigned
            if community_ids:
                conn.execute(
                    "UPDATE users SET role=? WHERE id=? AND role=?",
                    (ROLE_COMMUNITY_MANAGER, user_id, ROLE_ANALYST)
                )

    def get_user_domains(self, user_id: int) -> list[str]:
        """
        Return the flat list of domain strings accessible to a user,
        derived from:
          1. domain lists directly assigned to the user
          2. domain_organisations rows for orgs the user belongs to
        Results are deduplicated and sorted.
        """
        import json
        domains: list[str] = []
        seen: set[str] = set()

        with self._connect() as conn:
            # Domain-list path (existing)
            dl_rows = conn.execute("""
                SELECT dl.domains_json
                FROM user_domain_lists udl
                JOIN domain_lists dl ON dl.id = udl.domain_list_id
                WHERE udl.user_id = ?
            """, (user_id,)).fetchall()
            for row in dl_rows:
                try:
                    for d in json.loads(row["domains_json"]):
                        if d not in seen:
                            seen.add(d)
                            domains.append(d)
                except Exception:
                    pass

            # Organisation path (new)
            org_rows = conn.execute("""
                SELECT DISTINCT do2.domain
                FROM user_organisations uo
                JOIN domain_organisations do2 ON do2.org_id = uo.org_id
                WHERE uo.user_id = ?
                ORDER BY do2.domain
            """, (user_id,)).fetchall()
            for row in org_rows:
                d = row["domain"]
                if d not in seen:
                    seen.add(d)
                    domains.append(d)

            # Community path (additive): orgs via user_communities
            try:
                comm_rows = conn.execute("""
                    SELECT DISTINCT do2.domain
                    FROM user_communities uc
                    JOIN community_organisations co ON co.community_id = uc.community_id
                    JOIN domain_organisations do2 ON do2.org_id = co.org_id
                    WHERE uc.user_id = ?
                    ORDER BY do2.domain
                """, (user_id,)).fetchall()
                for row in comm_rows:
                    d = row["domain"]
                    if d not in seen:
                        seen.add(d)
                        domains.append(d)
            except Exception:
                pass  # user_communities table absent on old schema

        return sorted(domains)

    # ── Authentication ────────────────────────────────────────────────────────

    # Throttling (NIST SP 800-63B-4 §3.2.2, OWASP "device cookies"). Failures are
    # counted per known browser, and per account for all other browsers together,
    # so an outsider who knows a username cannot lock its owner out.
    FREE_ATTEMPTS       = 5      # failures before the first wait
    MAX_WAIT_SECONDS    = 3600   # 30 s, doubling with every failure up to this
    MAX_FAILED_ATTEMPTS = 100    # then only the e-mailed reset link (or an admin)
    DEVICE_DAYS         = 180    # life of a known-browser cookie
    MAX_DEVICES         = 20     # per user, newest kept

    # A precomputed hash to compare against when the user does not exist, so
    # response timing does not reveal whether a username is registered.
    _DUMMY_HASH = generate_password_hash("pqc-monitor-timing-equaliser")

    def authenticate(self, username: str, password: str,
                     device_token: str = "") -> Optional[User]:
        """
        Validate credentials. Returns User on success, None on failure.
        device_token: the known-browser cookie of this user, if there is one.
        """
        user = self.get_user_by_username(username)
        if not user or not user.is_active:
            # Flatten timing / avoid username enumeration.
            check_password_hash(self._DUMMY_HASH, password)
            return None

        now = datetime.now(timezone.utc)
        bucket = self._login_bucket(user.id, device_token, now)
        if bucket is None:
            logger.warning(f"Login blocked (throttled): {user.username!r}")
            check_password_hash(self._DUMMY_HASH, password)   # same timing
            return None

        if not check_password_hash(user.password_hash, password):
            self._count_failure(bucket, now)
            return None

        # Success: earlier failures no longer count, for any browser.
        ts = now.isoformat()
        with self._connect() as conn:
            conn.execute(
                "UPDATE users SET failed_logins=0, locked_until=NULL, last_login=? WHERE id=?",
                (ts, user.id)
            )
            conn.execute(
                "UPDATE login_devices SET failed_logins=0, locked_until=NULL "
                "WHERE user_id=? AND failed_logins > 0", (user.id,))
        user.last_login = ts
        return user

    # Where failures are counted: UPDATE target per bucket kind (constants).
    _BUCKETS = {"device": ("login_devices", "token_hash"), "account": ("users", "id")}

    def _login_bucket(self, user_id: int, device_token: str, now: datetime):
        """
        (kind, key) of the failure counter for this attempt, or None if it has
        to wait. A known browser that used up its attempts is treated like an
        unknown one.
        """
        def is_open(row) -> bool:
            return (row["failed_logins"] or 0) < self.MAX_FAILED_ATTEMPTS and not (
                row["locked_until"] and row["locked_until"] > now.isoformat())

        with self._connect() as conn:
            if device_token:
                key = self._hash_token(device_token)
                oldest = (now - timedelta(days=self.DEVICE_DAYS)).isoformat()
                row = conn.execute(
                    "SELECT failed_logins, locked_until FROM login_devices "
                    "WHERE token_hash=? AND user_id=? AND created_at > ?",
                    (key, user_id, oldest)).fetchone()
                if row and is_open(row):
                    return "device", key
            row = conn.execute(
                "SELECT failed_logins, locked_until FROM users WHERE id=?",
                (user_id,)).fetchone()
        return ("account", user_id) if row and is_open(row) else None

    def _count_failure(self, bucket, now: datetime):
        """Add one failure and set the wait before the next attempt."""
        kind, key = bucket
        table, col = self._BUCKETS[kind]
        with self._connect() as conn:
            # One atomic UPDATE first: Gunicorn workers count in parallel.
            conn.execute(f"UPDATE {table} SET failed_logins=COALESCE(failed_logins,0)+1 "
                         f"WHERE {col}=?", (key,))
            row = conn.execute(f"SELECT failed_logins FROM {table} WHERE {col}=?",
                               (key,)).fetchone()
            extra = (row[0] if row else 0) - self.FREE_ATTEMPTS
            if extra >= 0:
                wait = min(30 * 2 ** min(extra, 10), self.MAX_WAIT_SECONDS)
                conn.execute(f"UPDATE {table} SET locked_until=? WHERE {col}=?",
                             ((now + timedelta(seconds=wait)).isoformat(), key))
                logger.warning("Login failures for %s %s: %d, next attempt in %d s",
                               kind, str(key)[:8], row[0], wait)

    def remember_device(self, user_id: int, old_token: str = "") -> str:
        """
        Make this browser known after a successful login or e-mailed reset.
        Returns the cookie value; only its SHA-256 is stored. The browser's
        previous token is replaced.
        """
        token = secrets.token_urlsafe(32)
        now = datetime.now(timezone.utc)
        with self._connect() as conn:
            conn.execute("DELETE FROM login_devices WHERE token_hash=? AND user_id=?",
                         (self._hash_token(old_token or ""), user_id))
            conn.execute("INSERT INTO login_devices (token_hash, user_id, created_at) "
                         "VALUES (?,?,?)",
                         (self._hash_token(token), user_id, now.isoformat()))
            conn.execute("DELETE FROM login_devices WHERE created_at < ?",
                         ((now - timedelta(days=self.DEVICE_DAYS)).isoformat(),))
            conn.execute("DELETE FROM login_devices WHERE user_id=? AND token_hash NOT IN "
                         "(SELECT token_hash FROM login_devices WHERE user_id=? "
                         "ORDER BY created_at DESC LIMIT ?)",
                         (user_id, user_id, self.MAX_DEVICES))
        return token

    # ── Domain list assignment ────────────────────────────────────────────────

    def assign_domain_list(self, user_id: int, domain_list_id: int,
                            granted_by: int = None):
        ts = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO user_domain_lists "
                "(user_id, domain_list_id, granted_at, granted_by) VALUES (?,?,?,?)",
                (user_id, domain_list_id, ts, granted_by)
            )

    def revoke_domain_list(self, user_id: int, domain_list_id: int):
        with self._connect() as conn:
            conn.execute(
                "DELETE FROM user_domain_lists WHERE user_id=? AND domain_list_id=?",
                (user_id, domain_list_id)
            )

    def set_domain_lists(self, user_id: int, domain_list_ids: list,
                          granted_by: int = None):
        """Replace a user's full domain-list assignment atomically."""
        ts = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                "DELETE FROM user_domain_lists WHERE user_id=?", (user_id,)
            )
            for dl_id in domain_list_ids:
                conn.execute(
                    "INSERT OR IGNORE INTO user_domain_lists "
                    "(user_id, domain_list_id, granted_at, granted_by) VALUES (?,?,?,?)",
                    (user_id, dl_id, ts, granted_by)
                )

    # ── Audit log ─────────────────────────────────────────────────────────────

    def log(self, user_id: Optional[int], username: str, action: str,
            resource: str = "", ip_address: str = "",
            user_agent: str = "", detail: str = ""):
        ts = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO audit_log "
                "(user_id, username, action, resource, ip_address, "
                "user_agent, timestamp, detail) VALUES (?,?,?,?,?,?,?,?)",
                # username can come from an anonymous login attempt
                (user_id, username[:128], action[:64], resource[:512],
                 ip_address[:128], user_agent[:256], ts, detail[:512])
            )

    def get_audit_log(self, limit: int = 200,
                       user_id: int = None) -> list[AuditEvent]:
        with self._connect() as conn:
            if user_id:
                rows = conn.execute(
                    "SELECT * FROM audit_log WHERE user_id=? "
                    "ORDER BY timestamp DESC LIMIT ?",
                    (user_id, limit)
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM audit_log ORDER BY timestamp DESC LIMIT ?",
                    (limit,)
                ).fetchall()
        return [AuditEvent(**dict(r)) for r in rows]
