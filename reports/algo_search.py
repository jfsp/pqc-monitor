"""
PQC-Monitor: algorithm search over an organisation's CBOM.

Answers "which services of this organisation use algorithm X?", e.g. when a
classical algorithm, curve or hash is deprecated or broken. The search runs
over the CycloneDX CBOM built by reports/cbom.py, so names, OIDs and the
places where an algorithm was seen are exactly those of the CBOM export:
every algorithm component lists its `evidence.occurrences` (TLS endpoint URI
or crt.sh entry) with a context label ("offered TLS 1.3 key-exchange group",
"server certificate: signature", "part of X25519MLKEM768", ...).

Matching (case-insensitive):
  * a dotted OID matches the component OID exactly
    (1.2.840.10045.3.1.7 → ECDH-P-256 groups and ECDSA-P-256 keys);
  * any other term matches a fragment of the algorithm name
    ("RSA" → RSA-2048, RSA-PKCS1-1.5-SHA-256, ...), or the whole name
    with exact=True.

Coverage is what PQC-Monitor observes from outside: TLS on the scanned ports,
certificate chains and CT-log certificates. See docs/CBOM-algorithm-search.md.

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2024 PQC-Monitor Contributors
AI-assisted development: portions generated with Claude (Anthropic)
"""
from __future__ import annotations

import csv
import io
import re
from datetime import datetime, timezone
from typing import Iterable, Optional

from reports.cbom import PROP, generate_org_cbom
from reports.report_generator import csv_safe

MAX_TERMS = 10
MAX_TERM_LEN = 64
MAX_JSON_ROWS = 2000            # rows returned to the browser (CSV is complete)

_TERM_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._+\-/()]*")
_OID_RE = re.compile(r"[0-2](?:\.(?:0|[1-9][0-9]*))+")
_CT_PREFIX = "https://crt.sh/"
_PART_OF = "part of "

CSV_COLUMNS = (
    "org_id", "organisation", "domain", "endpoint", "source", "algorithm",
    "oid", "primitive", "nist_quantum_level", "classical_security_level",
    "direct_use", "context", "assessed_at",
)


# ── Query ───────────────────────────────────────────────────────────────────

def parse_terms(raw) -> list:
    """
    Search terms from a comma-separated string or an iterable of strings.
    Raises ValueError for an empty query, more than MAX_TERMS terms, a term
    longer than MAX_TERM_LEN or a character outside [A-Za-z0-9 ._+-/()].
    """
    items = [raw] if isinstance(raw, str) else list(raw or [])
    terms, seen = [], set()
    for item in items:
        for t in str(item or "").split(","):
            t = t.strip()
            if not t:
                continue
            if len(t) > MAX_TERM_LEN:
                raise ValueError(f"search term longer than {MAX_TERM_LEN} characters")
            if not _TERM_RE.fullmatch(t):
                # The rejected text is not echoed back.
                raise ValueError("invalid search term: use letters, digits "
                                 "and . _ + - / ( ) only")
            if t.lower() not in seen:
                seen.add(t.lower())
                terms.append(t)
    if not terms:
        raise ValueError("no search term")
    if len(terms) > MAX_TERMS:
        raise ValueError(f"at most {MAX_TERMS} search terms")
    return terms


class AlgorithmMatcher:
    """Matches algorithm components by name fragment (or whole name) or OID."""

    def __init__(self, terms, exact: bool = False):
        self.terms = parse_terms(terms)
        self.exact = bool(exact)
        self.oids = {t for t in self.terms if _OID_RE.fullmatch(t)}
        self.names = [t.lower() for t in self.terms if t not in self.oids]

    def matches(self, name: str, oid: str = "") -> bool:
        if oid and oid in self.oids:
            return True
        n = (name or "").lower()
        if not n:
            return False
        if self.exact:
            return n in self.names
        return any(t in n for t in self.names)


# ── BOM reading ─────────────────────────────────────────────────────────────

def _props(obj: dict) -> dict:
    return {p.get("name"): p.get("value") for p in obj.get("properties") or []
            if isinstance(p, dict)}


def _host_of(uri: str) -> str:
    """'https://www.example.com:443' → 'www.example.com'."""
    rest = uri.split("://", 1)[-1]
    return rest.rsplit(":", 1)[0] if ":" in rest else rest


def _ct_domains(bom: dict) -> dict:
    """crt.sh location → sorted domains whose CT query found that certificate."""
    out: dict = {}
    for c in bom.get("components") or []:
        if (c.get("cryptoProperties") or {}).get("assetType") != "certificate":
            continue
        doms = _props(c).get(f"{PROP}:ct:domain") or ""
        doms = [d.strip() for d in doms.split(",") if d.strip()]
        for o in (c.get("evidence") or {}).get("occurrences") or []:
            loc = o.get("location") or ""
            if loc.startswith(_CT_PREFIX) and doms:
                out.setdefault(loc, set()).update(doms)
    return {k: sorted(v, key=str.lower) for k, v in out.items()}


def _assessed_at(bom: dict) -> dict:
    return {(s.get("name") or "").lower(): _props(s).get(f"{PROP}:assessed-at") or ""
            for s in bom.get("services") or []}


def _algorithms(bom: dict):
    for c in bom.get("components") or []:
        cp = c.get("cryptoProperties") or {}
        if cp.get("assetType") == "algorithm":
            yield c, cp, cp.get("algorithmProperties") or {}


def _level(v) -> str:
    return "" if v is None else str(v)


def find_matches(bom: dict, matcher: AlgorithmMatcher,
                 org: Optional[dict] = None) -> list:
    """One row per (matching algorithm, place seen, domain). Sorted."""
    org = org or {}
    ct_doms = _ct_domains(bom)
    assessed = _assessed_at(bom)
    rows = []
    for c, cp, ap in _algorithms(bom):
        name, oid = c.get("name") or "", cp.get("oid") or ""
        if not matcher.matches(name, oid):
            continue
        for o in (c.get("evidence") or {}).get("occurrences") or []:
            loc = o.get("location") or ""
            ctx = o.get("additionalContext") or ""
            labels = [x.strip() for x in ctx.split(";") if x.strip()]
            direct = any(not x.startswith(_PART_OF) for x in labels) or not labels
            if loc.startswith(_CT_PREFIX):
                source, domains = "ct-log", ct_doms.get(loc) or [""]
            else:
                source, domains = "tls-scan", [_host_of(loc)]
            for d in domains:
                rows.append({
                    "org_id": org.get("id", ""),
                    "organisation": org.get("name", ""),
                    "domain": d,
                    "endpoint": loc,
                    "source": source,
                    "algorithm": name,
                    "oid": oid,
                    "primitive": ap.get("primitive") or "",
                    "nist_quantum_level": _level(ap.get("nistQuantumSecurityLevel")),
                    "classical_security_level": _level(ap.get("classicalSecurityLevel")),
                    "direct_use": "yes" if direct else "no",
                    "context": ctx,
                    "assessed_at": assessed.get(d.lower(), "") if source == "tls-scan" else "",
                })
    rows.sort(key=lambda r: (r["domain"].lower(), r["source"] != "tls-scan",
                             r["endpoint"], r["algorithm"].lower()))
    return rows


def inventory(bom: dict) -> list:
    """Every algorithm of the BOM with where-seen counts, by name."""
    out = []
    for c, cp, ap in _algorithms(bom):
        occ = (c.get("evidence") or {}).get("occurrences") or []
        locs = [o.get("location") or "" for o in occ]
        tls = [x for x in locs if x and not x.startswith(_CT_PREFIX)]
        out.append({
            "algorithm": c.get("name") or "",
            "oid": cp.get("oid") or "",
            "primitive": ap.get("primitive") or "",
            "nist_quantum_level": _level(ap.get("nistQuantumSecurityLevel")),
            "endpoints": len(set(tls)),
            "domains": len({_host_of(x).lower() for x in tls}),
            "ct_entries": len(locs) - len(tls),
        })
    out.sort(key=lambda r: r["algorithm"].lower())
    return out


def search_org(db, org: dict, domains: Iterable[str],
               matcher: Optional[AlgorithmMatcher], *, include_ct: bool = True,
               scope_note: str = "") -> dict:
    """
    Build the organisation's CBOM (findings and no-TLS services left out) and
    search it. matcher=None returns the inventory only.
    """
    bom = generate_org_cbom(db, org, domains, include_findings=False,
                            include_ct=include_ct, include_no_tls=False,
                            scope_note=scope_note)
    return {"inventory": inventory(bom),
            "rows": find_matches(bom, matcher, org) if matcher else []}


# ── CSV ─────────────────────────────────────────────────────────────────────

def rows_to_csv(rows: Iterable[dict], header: bool = True) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    if header:
        w.writerow(CSV_COLUMNS)
    for r in rows:
        w.writerow([csv_safe("" if r.get(k) is None else r.get(k)) for k in CSV_COLUMNS])
    return buf.getvalue()


def csv_filename(org: Optional[dict] = None, now: Optional[datetime] = None) -> str:
    """algo-search[-<org-slug>]-<YYYYMMDD>.csv (ASCII only, safe for headers)."""
    now = now or datetime.now(timezone.utc)
    slug = ""
    if org:
        name = (org.get("name") or "").encode("ascii", "ignore").decode("ascii")
        slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:60] \
            or f"org-{org.get('id', 'x')}"
    return f"algo-search-{slug + '-' if slug else ''}{now.strftime('%Y%m%d')}.csv"
