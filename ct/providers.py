#!/usr/bin/env python3
"""
PQC-Monitor: Certificate Transparency search providers

  certspotter  SSLMate Cert Spotter API v1. Returns the DER certificate in the
               search answer. Free tier: 10 full-domain queries per hour.
  crtsh        crt.sh. No key, but often answers 502/504, its index lags, and
               every certificate is a separate download.
  ctlogs       ctlogs.dev API v1. One request per certificate. Free use is
               non-commercial and needs a visible link to https://ctlogs.dev.

search() tries the configured providers in order and returns the first answer.
A failure is always a CTError, never an empty result: "no certificates" and
"could not ask" must not look the same.

Answers come from third parties: bodies are bounded in size and time, redirects
are not followed (the API key travels in a header) and names are validated
before they reach a URL.

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2024 PQC-Monitor Contributors
AI-assisted development: portions generated with Claude (Anthropic)
"""

from __future__ import annotations

import base64
import json
import logging
import re
import ssl
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import quote

import requests

logger = logging.getLogger(__name__)

CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances"
CRTSH_URL       = "https://crt.sh/"
CTLOGS_URL      = "https://api.ctlogs.dev/v1"

DEFAULT_PROVIDERS = ("certspotter", "crtsh")
DEFAULT_MAX_CERTS = 500

REQUEST_TIMEOUT = 30                  # seconds, whole request
MAX_BODY_BYTES  = 16 * 1024 * 1024    # small VM: never buffer more than this
RATE_LIMIT_SECS = 1.1                 # between crt.sh certificate downloads
CTLOGS_KEYLESS_CERTS = 80             # keyless limit is 100 requests per hour

_LABEL  = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
_DOMAIN = re.compile(rf"(?=.{{4,253}}\Z)({_LABEL}\.)+(?!\d+\Z){_LABEL}\Z")


class CTError(Exception):
    """A provider could not answer. The message is safe to show to users."""


@dataclass
class CTEntry:
    """One certificate as a provider reports it."""
    names: list
    der: Optional[bytes] = None       # None: not downloaded, or not available
    cert_id: Optional[int] = None     # crt.sh id only; other id spaces overlap
    first_seen: str = ""
    meta: Optional[dict] = None       # Cert Spotter issuance without DER (MTC)
    ref: str = ""                     # provider's own id, to download the DER


@dataclass
class CTResult:
    source: str
    entries: list = field(default_factory=list)
    note: str = ""                    # why the answer may be incomplete


def normalise_domain(value) -> str:
    """Lower-case ASCII (punycode) DNS name, or "" when it is not one."""
    v = str(value or "").strip().rstrip(".").lower()
    if v.startswith("*."):
        v = v[2:]
    try:
        v = v.encode("idna").decode("ascii")
    except UnicodeError:
        return ""
    return v if _DOMAIN.match(v) else ""


# ── HTTP ──────────────────────────────────────────────────────────────────────

def _fetch(url: str, params=None, key: str = "", deadline: float = None) -> bytes:
    """GET bounded in size and total time. CTError on anything but HTTP 200."""
    now  = time.monotonic()
    stop = now + REQUEST_TIMEOUT
    if deadline is not None:
        stop = min(stop, deadline)
    if stop - now < 1:
        raise CTError("time limit reached")
    headers = {"User-Agent": "PQCMonitor/1.0 CT-research"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    try:
        with requests.get(url, params=params, headers=headers, stream=True,
                          timeout=stop - now, allow_redirects=False) as r:
            if r.status_code == 429:
                raise CTError("HTTP 429 (rate limit reached)")
            if r.status_code != 200:
                raise CTError(f"HTTP {r.status_code}")
            body = bytearray()
            for chunk in r.iter_content(8192):
                body += chunk
                if len(body) > MAX_BODY_BYTES:
                    raise CTError("answer too large")
                if time.monotonic() > stop:
                    raise CTError("timeout")
            return bytes(body)
    except requests.Timeout:
        raise CTError("timeout") from None
    except requests.RequestException as exc:
        # The exception text holds the full URL; the type is enough for users.
        logger.debug("CT request to %s failed: %s", url, exc)
        raise CTError(f"connection error ({type(exc).__name__})") from None


def _fetch_json(url: str, expect: type, **kw):
    try:
        data = json.loads(_fetch(url, **kw))
    except ValueError:
        raise CTError("invalid JSON answer") from None
    if not isinstance(data, expect):
        raise CTError("unexpected answer format")
    return data


def _names(values) -> list:
    return [str(n) for n in (values or []) if n]


# ── Cert Spotter ──────────────────────────────────────────────────────────────

def _certspotter(domain, cfg, details, max_certs, deadline) -> CTResult:
    # https://sslmate.com/help/reference/ct_search_api_v1
    params = [("domain", domain), ("include_subdomains", "true"),
              ("expand", "dns_names")]
    if details:
        # The fields after cert_der describe Merkle Tree Certificates, for
        # which cert_sha256 and cert_der are null from 2027.
        params += [("expand", f) for f in ("cert_der", "pubkey", "signature_alg",
                                           "issuer.name_attrs")]
    res, after = CTResult("certspotter"), ""
    while True:
        try:
            page = _fetch_json(CERTSPOTTER_URL, list, deadline=deadline,
                               params=params + ([("after", after)] if after else []),
                               key=cfg.get("certspotter_api_key", ""))
        except CTError as exc:
            if not res.entries:
                raise
            res.note = f"stopped after {len(res.entries)} certificates: {exc}"
            break
        page = [i for i in page if isinstance(i, dict)]
        if not page:
            break           # documented end of the list; page size is not fixed
        for i in page:
            der = None
            if i.get("cert_der"):
                try:
                    der = base64.b64decode(i["cert_der"], validate=True)
                except (ValueError, TypeError):
                    pass
            res.entries.append(CTEntry(
                names=_names(i.get("dns_names")), der=der,
                meta=i if details and not der else None))
        last, after = after, str(page[-1].get("id") or "")
        if not after or after == last:
            break
        if len(res.entries) >= max_certs:
            # Oldest first: the certificates left out are the newest ones.
            res.note = (f"stopped at the ct.max_certs limit ({max_certs}); "
                        "newer certificates may be missing")
            break
    return res


# ── crt.sh ────────────────────────────────────────────────────────────────────

def _crtsh(domain, cfg, details, max_certs, deadline) -> CTResult:
    res = CTResult("crtsh")

    def query(q):
        return _fetch_json(CRTSH_URL, list, deadline=deadline, params={
            "q": q, "output": "json", "exclude": "expired"})
    try:
        rows = query(f"%.{domain}")
    except CTError as exc:
        rows = query(domain)
        res.note = f"exact name only, subdomain search failed: {exc}"
    if not rows:
        # Seen with names that do have valid certificates (index lag).
        raise CTError("empty answer, not proof that there are no certificates")

    # Precertificate and certificate are two rows with the same serial number.
    unique: dict = {}
    for r in rows:
        if not isinstance(r, dict) or not isinstance(r.get("id"), int):
            continue
        k = ((r.get("issuer_ca_id"), r["serial_number"])
             if r.get("serial_number") else r["id"])
        if k not in unique or r["id"] > unique[k]["id"]:
            unique[k] = r
    for r in unique.values():
        res.entries.append(CTEntry(
            names=_names(str(r.get("name_value") or "").split()),
            cert_id=r["id"], first_seen=str(r.get("entry_timestamp") or "")))

    if details:
        _download(res, max_certs, deadline, pause=RATE_LIMIT_SECS, get=lambda e:
                  ssl.PEM_cert_to_DER_cert(_fetch(
                      CRTSH_URL, params={"d": e.cert_id},
                      deadline=deadline).decode("ascii").strip()))
    return res


# ── ctlogs.dev ────────────────────────────────────────────────────────────────

def _ctlogs(domain, cfg, details, max_certs, deadline) -> CTResult:
    # https://api.ctlogs.dev/openapi.json
    key = cfg.get("ctlogs_api_key", "")
    res, after = CTResult("ctlogs"), ""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    while True:
        try:
            page = _fetch_json(f"{CTLOGS_URL}/subdomains/{quote(domain, safe='')}",
                               dict, params={"after": after} if after else None,
                               key=key, deadline=deadline)
        except CTError as exc:
            if not res.entries:
                raise
            res.note = f"stopped after {len(res.entries)} certificates: {exc}"
            break
        for r in page.get("rows") or []:
            cid = str(r.get("id") or "") if isinstance(r, dict) else ""
            # The list also holds certificates expired in the last 90 days.
            if (not re.fullmatch(r"[0-9a-f-]{8,80}", cid)
                    or str(r.get("not_after") or "") < now):
                continue
            res.entries.append(CTEntry(
                names=_names(r.get("matches") or [r.get("match")]), ref=cid))
        last, after = after, str(page.get("next_cursor") or "")
        if not page.get("has_next") or not after or after == last:
            break
        if len(res.entries) >= max_certs:
            res.note = (f"stopped at the ct.max_certs limit ({max_certs}); "
                        "older certificates may be missing")
            break

    def body(e):
        url = f"{CTLOGS_URL}/cert/{e.ref}"
        try:
            return _fetch(f"{url}/final.der", key=key, deadline=deadline)
        except CTError as exc:
            if "404" not in str(exc):
                raise
            return _fetch(f"{url}/precert.der", key=key, deadline=deadline)
    if details:
        _download(res, max_certs if key else min(max_certs, CTLOGS_KEYLESS_CERTS),
                  deadline, get=body)
    return res


def _download(res: CTResult, limit: int, deadline, get, pause: float = 0):
    """Fill in entry.der one request at a time. Stops at the limit, at the
    deadline and after three failures in a row, and says so in res.note."""
    failures, reason = 0, ""
    for n, e in enumerate(res.entries):
        if n >= limit:
            reason = f"limit of {limit} downloads"
            break
        if deadline is not None and time.monotonic() + pause > deadline - 1:
            reason = "time limit reached"
            break
        if pause and n:
            time.sleep(pause)
        try:
            e.der = get(e)
            failures = 0
        except (CTError, ValueError) as exc:
            reason = str(exc) if isinstance(exc, CTError) else "invalid certificate"
            failures += 1
            if failures == 3:
                break
    missing = sum(1 for e in res.entries if not e.der)
    if missing:
        text = f"{missing} certificates not downloaded: {reason}"
        res.note = f"{res.note}; {text}" if res.note else text


# ── Public API ────────────────────────────────────────────────────────────────

_PROVIDERS = {"certspotter": _certspotter, "crtsh": _crtsh, "ctlogs": _ctlogs}


def configured_providers(cfg: dict = None) -> list:
    """Known provider names from ct.providers, in order; the default if none."""
    names = (cfg or {}).get("providers") or DEFAULT_PROVIDERS
    if isinstance(names, str):
        names = names.replace(",", " ").split()
    known = [n for n in dict.fromkeys(names) if n in _PROVIDERS]
    unknown = [n for n in names if n not in _PROVIDERS]
    if unknown:
        logger.warning("ct.providers: unknown provider(s) %s ignored; known: %s",
                       unknown, sorted(_PROVIDERS))
    return known or list(DEFAULT_PROVIDERS)


def search(domain: str, cfg: dict = None, *, details: bool = True,
           max_certs: int = None, deadline: float = None) -> CTResult:
    """
    Unexpired certificates for `domain` and its subdomains, from the first
    provider that answers. details=False returns names only (cheaper).
    deadline is a time.monotonic() value. Raises CTError when all fail.
    """
    cfg = cfg or {}
    name = normalise_domain(domain)
    if not name:
        raise CTError("not a valid domain name")
    limit = max(1, int(max_certs or cfg.get("max_certs") or DEFAULT_MAX_CERTS))
    errors = []
    for provider in configured_providers(cfg):
        try:
            res = _PROVIDERS[provider](name, cfg, details, limit, deadline)
        except CTError as exc:
            logger.warning("CT provider %s failed for %s: %s", provider, name, exc)
            errors.append(f"{provider}: {exc}")
            continue
        if errors:
            text = "fallback used (" + "; ".join(errors) + ")"
            res.note = f"{text}; {res.note}" if res.note else text
        return res
    raise CTError("; ".join(errors))
