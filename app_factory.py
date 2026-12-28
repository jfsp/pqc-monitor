#!/usr/bin/env python3
"""
PQC-Monitor: Application Factory (with RBAC)
Creates the Flask application with:
  - Auth blueprint  (/login, /logout, /change-password)
  - Admin blueprint (/admin/*)
  - App blueprint   (/app/* — analyst dashboard)
  - Redirect /  →  /login
  - Security headers middleware
  - Session configuration for internet-facing deployment

This is the only application factory (dashboard/app.py holds the UI only).

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2024 PQC-Monitor Contributors
AI-assisted development: portions generated with Claude (Anthropic)
"""

import logging
import os
import sys
from datetime import timedelta

from flask import Flask, redirect, url_for, request, jsonify

sys.path.insert(0, os.path.dirname(__file__))

from auth.store    import AuthStore
from auth.middleware import LocalAuthProvider, SESSION_LIFETIME_SECONDS

from data.database import Database
from scanner.orchestrator import ScanOrchestrator
from domain_discovery.domain_finder import DomainDiscovery

logger = logging.getLogger(__name__)

# Session-signing keys published in this repository (code defaults and config
# templates). Anyone can forge an admin session signed with one of these.
_PUBLIC_SECRETS = {
    "", "dev", "changeme", "pqcmonitor-dev-key",
    "change-me-in-production",                        # config.yaml.example
    "change-this-to-a-random-64-character-hex-string",  # systemd/pqc-monitor.env
}
_MIN_SECRET_LEN = 16


def _pick_secret(*candidates) -> str:
    """First usable session key, or "" when all are missing, public or short."""
    for c in candidates:
        c = str(c or "").strip()
        if c not in _PUBLIC_SECRETS and len(c) >= _MIN_SECRET_LEN:
            return c
    return ""


def create_app(config: dict = None) -> Flask:
    # When called by gunicorn with no arguments, load config from the standard
    # location so db_path and other settings are not left as relative defaults.
    if config is None:
        # Fail closed: an unreadable or missing config.yaml used to start the
        # app on an empty database with the default admin account.
        from pqc_monitor import load_config
        cfg = load_config()
        if not cfg:
            raise RuntimeError("config/config.yaml is missing or empty")
    else:
        cfg = config

    # Import blueprint modules inside create_app and reload them so that each
    # call gets fresh Blueprint instances. This is required for test isolation —
    # Flask raises AssertionError if the same Blueprint object is registered on
    # two different app instances.
    import importlib
    import auth.auth_routes as _auth_mod
    import admin.routes     as _admin_mod
    import app_routes       as _app_mod
    for _mod in (_auth_mod, _admin_mod, _app_mod):
        importlib.reload(_mod)
    from auth.auth_routes import auth_bp
    from admin.routes     import admin_bp
    from app_routes       import app_bp

    # ── Flask setup ───────────────────────────────────────────────────────────
    # /assets, not /static: the sample nginx config aliases /static/ to a
    # directory the nginx user cannot read.
    app = Flask(__name__, static_url_path="/assets")

    https_enabled = cfg.get("https_enabled", cfg.get("cookie_secure", False))

    # Environment first, as for the other credentials (install.sh generates it).
    secret = _pick_secret(os.environ.get("PQC_SECRET_KEY"), cfg.get("secret_key"))
    if not secret:
        if https_enabled:
            # Production (TLS) with no persistent secret would silently break
            # sessions across gunicorn workers and every restart. Fail loudly.
            raise RuntimeError(
                "No usable SECRET_KEY: it is missing, shorter than "
                f"{_MIN_SECRET_LEN} characters or a published template value. "
                "Set PQC_SECRET_KEY (or dashboard.secret_key in config.yaml) "
                "before running with https_enabled/production."
            )
        import secrets as _sec
        secret = _sec.token_hex(32)
        logger.warning(
            "No SECRET_KEY configured — generated a random one (dev only). "
            "Set PQC_SECRET_KEY for persistence."
        )
    app.secret_key = secret

    # ── Client IP source (rate limits, audit) ─────────────────────────────────
    from auth.middleware import (parse_trusted_proxies, DEFAULT_CLIENT_IP_HEADER)
    app.config["CLIENT_IP_HEADER"] = (cfg.get("client_ip_header")
                                      or os.environ.get("PQC_CLIENT_IP_HEADER")
                                      or DEFAULT_CLIENT_IP_HEADER)
    app.config["TRUSTED_PROXIES"] = parse_trusted_proxies(
        cfg.get("trusted_proxies") or os.environ.get("PQC_TRUSTED_PROXIES"))
    logger.info("Client IP: %s from %s", app.config["CLIENT_IP_HEADER"],
                ", ".join(str(n) for n in app.config["TRUSTED_PROXIES"]) or "no proxy")

    # ── Session security ──────────────────────────────────────────────────────
    # cookie_secure must be False when running over plain HTTP.
    # Set https_enabled: true in config.yaml (or pass cookie_secure: true)
    # only when a TLS-terminating reverse proxy is in front.

    app.config.update(
        SESSION_COOKIE_SECURE   = https_enabled,
        SESSION_COOKIE_HTTPONLY = True,
        SESSION_COOKIE_SAMESITE = "Lax",
        PERMANENT_SESSION_LIFETIME = timedelta(seconds=SESSION_LIFETIME_SECONDS),
        MAX_CONTENT_LENGTH = 2 * 1024 * 1024,   # largest body: a pasted domain list
    )

    # ── Database ──────────────────────────────────────────────────────────────
    db_path = cfg.get("db_path", "data/pqc_monitor.db")
    db      = Database(db_path)
    app.config["PQC_DB"] = db

    # ── Auth store + provider ─────────────────────────────────────────────────
    store    = AuthStore(db_path)
    provider = LocalAuthProvider(store)
    app.config["AUTH_STORE"]    = store
    app.config["AUTH_PROVIDER"] = provider

    # ── Mailer + password-reset settings ──────────────────────────────────────
    from auth.mailer import Mailer
    app.config["MAILER"] = Mailer(cfg.get("mail", {}))
    _reset = cfg.get("reset", {}) or {}
    app.config["RESET_TOKEN_TTL_MIN"] = int(_reset.get("token_ttl_minutes", 45))
    app.config["RESET_BASE_URL"]      = _reset.get("base_url", "")

    # ── Scan orchestrator + discovery ─────────────────────────────────────────
    orchestrator = ScanOrchestrator(cfg)
    discovery    = DomainDiscovery(
        anthropic_api_key=cfg.get("anthropic_api_key", ""),
        model=cfg.get("model", "claude-sonnet-4-20250514"),
    )
    app.config["ORCHESTRATOR"] = orchestrator
    app.config["DISCOVERY"]    = discovery
    app.config["DNS_ENUM_CONFIG"] = {
        "dnsdumpster_api_key": cfg.get("dnsdumpster_api_key", ""),
        "use_wordlist":        cfg.get("dns_use_wordlist", True),
        "use_ct":              cfg.get("dns_use_ct", True),
    }
    app.config["CT_CONFIG"] = cfg.get("ct") or {}
    app.config["SSLLABS_EMAIL"] = (
        cfg.get("ssllabs_email", "") if cfg.get("ssllabs_enabled", True) else ""
    )

    # ── Blueprints ────────────────────────────────────────────────────────────
    app.register_blueprint(auth_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(app_bp)

    # ── Security before_request hooks ─────────────────────────────────────────
    from auth.csrf import csrf_protect
    from auth.middleware import current_user as _current_user

    @app.before_request
    def _csrf_guard():
        return csrf_protect()

    # Forced password change: once flagged (admin temp password), the user can
    # only reach the change-password page (and log out) until they set a new one.
    _PW_CHANGE_ALLOWED = {
        "auth_bp.change_password", "auth_bp.logout", "auth_bp.login",
        "api_version", "root",
    }

    @app.before_request
    def _force_password_change():
        from flask import request as _req
        if _req.method in ("GET", "HEAD", "OPTIONS") \
                and _req.endpoint in _PW_CHANGE_ALLOWED:
            return None
        user = _current_user()
        if not user or not getattr(user, "must_change_password", False):
            return None
        if _req.endpoint in _PW_CHANGE_ALLOWED:
            return None
        if "/api/" in _req.path:
            return jsonify({"error": "password change required"}), 403
        return redirect(url_for("auth_bp.change_password"))

    # ── Root redirect ─────────────────────────────────────────────────────────
    @app.route("/")
    def root():
        return redirect(url_for("auth_bp.login"))

    # ── Version endpoint ──────────────────────────────────────────────────────
    from version import VERSION
    app.config["PQC_VERSION"] = VERSION

    @app.route("/api/version")
    def api_version():
        return jsonify({"version": VERSION, "name": "PQC-Monitor"})

    # ── Security headers (internet-facing) ────────────────────────────────────
    @app.after_request
    def add_security_headers(response):
        response.headers["X-Content-Type-Options"]    = "nosniff"
        response.headers["X-Frame-Options"]           = "DENY"
        response.headers["X-XSS-Protection"]          = "1; mode=block"
        response.headers["Referrer-Policy"]           = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"]        = "geolocation=(), camera=(), microphone=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src https://fonts.gstatic.com; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "object-src 'none'; base-uri 'none'; form-action 'self'; "
            "frame-ancestors 'none';"
        )
        # Pages, API answers and report downloads are per user: keep them out of
        # browser and proxy caches (Cloudflare caches *.csv and *.pdf by default).
        response.headers["Cache-Control"] = (
            "private, max-age=86400" if request.endpoint == "static" else "no-store")
        if https_enabled:
            response.headers["Strict-Transport-Security"] = (
                "max-age=31536000; includeSubDomains"
            )
        return response

    logger.info("PQC-Monitor v%s application factory initialised (RBAC enabled)", VERSION)
    return app
