#!/usr/bin/env python3
"""
PQC-Monitor: Analyst App Blueprint
Serves the main dashboard SPA at /app/* and wraps all existing
/api/* routes with authentication and domain-scoping.

Admins see everything. Analysts see only domains from their assigned lists.

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2024 PQC-Monitor Contributors
AI-assisted development: portions generated with Claude (Anthropic)
"""

import json
import logging
import os
import re
import sys

from flask import (
    Blueprint, jsonify, request, render_template_string,
    current_app, redirect, url_for, Response
)

from auth.middleware import (
    require_auth, require_community_manager, current_user, filter_assessments,
    _audit
)
from auth.models import ROLE_ADMIN

logger = logging.getLogger(__name__)
app_bp = Blueprint("app_bp", __name__, url_prefix="/app")

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))


def _db():
    return current_app.config["PQC_DB"]

def _orchestrator():
    return current_app.config["ORCHESTRATOR"]

def _discovery():
    return current_app.config["DISCOVERY"]

def _dns_config() -> dict:
    """Return dns_enumeration config block from app config (or defaults)."""
    return current_app.config.get("DNS_ENUM_CONFIG", {})

def _visible_domains(user) -> set | None:
    """Domains `user` may see, or None for admins (no restriction)."""
    if user.is_admin:
        return None
    return set(current_app.config["AUTH_STORE"].get_user_domains(user.id))


def _allowed_org_ids(user, db) -> set | None:
    """
    Return the set of org IDs visible to `user`, or None for admins
    (meaning no restriction). Community managers see only the orgs that
    belong to their assigned communities (plus any directly assigned orgs).
    """
    if user.is_admin:
        return None
    allowed = set(user.org_ids)
    for cid in user.community_ids:
        for o in db.get_community_orgs(cid):
            allowed.add(o["id"])
    return allowed

# ── Root redirect ─────────────────────────────────────────────────────────────

@app_bp.route("/")
@require_auth
def dashboard_home():
    """Render the full dashboard HTML directly, injecting auth context and version."""
    from version import VERSION
    from dashboard.app import DASHBOARD_HTML
    user = current_user()

    # Inject fetch rewrite so all /api/... calls become /app/api/...
    fetch_rewrite = """<script>
(function(){
  const _orig = window.fetch;
  window.fetch = function(url, opts) {
    if (typeof url === 'string' && url.startsWith('/api/')) {
      url = '/app' + url;
    }
    return _orig.call(this, url, opts);
  };
})();
</script>"""

    # Render DASHBOARD_HTML as a full Jinja2 template with all needed variables
    html = DASHBOARD_HTML.replace(
        "<script src=",
        fetch_rewrite + "\n<script src=",
        1  # inject fetch rewrite before the first <script src=
    )
    return render_template_string(
        html,
        version=VERSION,
        user=user,
        is_admin=user.is_admin,
        can_view_group_report=user.can_view_group_report,
        can_algo_search=user.can("cbom.export"),
    )


# ── Protected API wrappers ────────────────────────────────────────────────────
# Every endpoint requires a login and applies the user's domain scoping;
# registered by app_factory.create_app().

@app_bp.route("/api/summary")
@require_auth
def api_summary():
    db   = _db()
    user = current_user()
    stats = db.get_summary_stats()
    # No domain_list, and only runs over the user's own domains (as /api/runs).
    runs  = db.list_runs_brief(5, domains=_visible_domains(user))
    # For analysts: recalculate stats over their visible domains only
    if not user.is_admin:
        allowed = set(current_app.config["AUTH_STORE"].get_user_domains(user.id))
        assessments = db.get_latest_assessments()
        visible = [a for a in assessments if a.get("domain") in allowed]
        scored  = [a for a in visible if a.get("level") != "na"]
        scores  = [a.get("score", 0) for a in scored]
        stats = {
            "total_domains":   len(visible),
            "avg_score":       round(sum(scores)/len(scores), 1) if scores else 0,
            "critical_count":  sum(1 for a in scored if a.get("level") == "critical"),
            "weak_count":      sum(1 for a in scored if a.get("level") == "weak"),
            "moderate_count":  sum(1 for a in scored if a.get("level") == "moderate"),
            "ready_count":     sum(1 for a in scored if a.get("level") == "ready"),
            "pqc_count":       sum(1 for a in visible if a.get("has_pqc")),
            "na_count":        sum(1 for a in visible if a.get("level") == "na"),
        }
        stats["unresolvable_count"] = _unresolvable_count(
            db, [a["domain"] for a in visible if a.get("level") == "na"])
    else:
        from scheduler.schedule_audit import _known_by_service
        stats = dict(stats)
        stats["unresolvable_count"] = _unresolvable_count(db, _known_by_service(db)[1])
    return jsonify({"stats": stats, "recent_runs": runs})


@app_bp.route("/api/assessments")
@require_auth
def api_assessments():
    db           = _db()
    user         = current_user()
    run_id       = request.args.get("run_id")
    service_type = request.args.get("service_type")  # T2-1 filter
    org_id_raw   = request.args.get("org_id")
    region       = request.args.get("region")         # filter by org.region
    country_code = request.args.get("country_code")   # filter by org.country_code (ISO 3166-1 alpha-2)

    org_id = int(org_id_raw) if org_id_raw and org_id_raw.isdigit() else None

    if service_type:
        all_ = db.get_assessments_by_service_type(run_id=run_id,
                                                    service_type=service_type)
    elif org_id is not None:
        all_ = db.get_assessments_by_org(org_id, run_id=run_id)
    else:
        all_ = db.get_latest_assessments(run_id)

    # Region filter: match org.region via a domain→org join in memory
    # (avoids a complex SQL join; assessment lists are typically <10k rows)
    if region:
        region_lc = region.lower().strip()
        # Build domain→org map for the visible set
        def _org_for(domain):
            return db.get_domain_org(domain) or {}
        all_ = [
            a for a in all_
            if (_org_for(a.get("domain", "")).get("region", "")).lower() == region_lc
        ]

    # Country filter: match org.country_code (case-insensitive) via domain→org join
    if country_code:
        cc_upper = country_code.upper().strip()
        def _org_for_cc(domain):
            return db.get_domain_org(domain) or {}
        all_ = [
            a for a in all_
            if (_org_for_cc(a.get("domain", "")).get("country_code", "")).upper() == cc_upper
        ]

    visible = filter_assessments(all_, user)
    _attach_dns_status(db, visible)
    return jsonify(visible)


def _attach_dns_status(db, rows):
    """Add 'dns_status' (+ 'dns_since') to no-TLS rows. One bulk query."""
    if not any(r.get("level") == "na" for r in rows):
        return
    try:
        from scanner.dns_status import DATA_TYPE
        dns = db.latest_extra_bulk(DATA_TYPE)
    except Exception:
        return
    for r in rows:
        if r.get("level") != "na":
            continue
        blob = dns.get(r.get("domain"))
        if isinstance(blob, dict) and blob.get("status"):
            r["dns_status"] = blob["status"]
            r["dns_since"]  = blob.get("since")


def _unresolvable_count(db, na_domains) -> int:
    try:
        from scanner.dns_status import unresolvable_domains
        return len(set(unresolvable_domains(db)) & set(na_domains))
    except Exception:
        return 0


@app_bp.route("/api/organisations")
@require_auth
def api_organisations():
    """Return organisations visible to the current user."""
    user = current_user()
    db   = _db()
    if user.is_admin:
        return jsonify(db.get_organisations())
    # Analysts see their assigned orgs; community managers also the orgs of
    # their communities (same set as the Group Report, _allowed_org_ids).
    org_ids = sorted(_allowed_org_ids(user, db) or set()) \
        if user.is_community_manager else list(user.org_ids)
    orgs = []
    for oid in org_ids:
        o = db.get_organisation(oid) if oid else None
        if o:
            # domains/domain_count: the dashboard's region and country filters
            # read o.domains (the admin listing already includes them).
            o["domains"] = db.get_org_domains(oid)
            o["domain_count"] = len(o["domains"])
            orgs.append(o)
    orgs.sort(key=lambda o: (o.get("name") or "").lower())
    return jsonify(orgs)


# ── CBOM export (one organisation at a time) ──────────────────────────────────

_FALSE_ARGS = {"0", "false", "no", "off"}


def _flag_arg(name: str, default: bool = True) -> bool:
    v = request.args.get(name)
    if v is None or v == "":
        return default
    return v.strip().lower() not in _FALSE_ARGS


def _cbom_scope(user, db, org_id: int):
    """
    Domains of `org_id` that `user` may export, plus the scope note written
    into the CBOM. Returns (None, None) when the org is outside the user's scope.

      admin              any organisation, all of its domains
      community_manager  orgs of its communities + directly assigned orgs
                         (_allowed_org_ids, as the Group Report), all domains
      analyst            directly assigned orgs only, limited to the domains
                         the analyst can already see (get_user_domains)
    """
    if user.is_admin:
        allowed = None
    elif user.is_community_manager:
        allowed = _allowed_org_ids(user, db) or set()
    else:
        allowed = set(user.org_ids)
    if allowed is not None and org_id not in allowed:
        return None, None
    domains = db.get_org_domains(org_id)
    if user.is_admin or user.is_community_manager:
        return domains, "organisation"
    visible = set(current_app.config["AUTH_STORE"].get_user_domains(user.id))
    scoped = [d for d in domains if d in visible]
    if len(scoped) == len(domains):
        return scoped, "organisation"
    return scoped, (f"organisation, restricted to the {len(scoped)} of "
                    f"{len(domains)} domains visible to the requesting user")


@app_bp.route("/api/organisations/<int:org_id>/cbom")
@require_auth
def api_org_cbom(org_id):
    """
    CycloneDX CBOM (Cryptography Bill of Materials) of ONE organisation.

    Query: spec=1.6 (default) | 1.7; findings=0, ct=0, notls=0 drop the
    PQC-Monitor findings, the CT-log certificates and the services without
    TLS. There is deliberately no all-organisations variant.
    """
    from reports.cbom import (SPEC_VERSIONS, DEFAULT_SPEC, generate_org_cbom,
                              dumps, media_type, cbom_filename)
    user = current_user()
    if not user.can("cbom.export"):
        return jsonify({"error": "forbidden"}), 403
    db = _db()
    domains, note = _cbom_scope(user, db, org_id)
    if domains is None:
        return jsonify({"error": "forbidden"}), 403
    org = db.get_organisation(org_id)
    if not org:
        return jsonify({"error": "organisation not found"}), 404
    spec = (request.args.get("spec") or DEFAULT_SPEC).strip()
    if spec not in SPEC_VERSIONS:
        return jsonify({"error": f"spec must be one of {', '.join(SPEC_VERSIONS)}"}), 400
    include_findings = _flag_arg("findings")
    include_ct       = _flag_arg("ct")
    include_no_tls   = _flag_arg("notls")
    try:
        bom = generate_org_cbom(db, org, domains, spec=spec,
                                include_findings=include_findings,
                                include_ct=include_ct,
                                include_no_tls=include_no_tls,
                                scope_note=note)
    except Exception:
        logger.exception("CBOM export failed for org %s", org_id)
        return jsonify({"error": "CBOM generation failed"}), 500
    _audit("cbom.export", resource=f"org:{org_id}",
           detail=(f"spec={spec} domains={len(domains)} "
                   f"components={len(bom.get('components', []))} "
                   f"findings={int(include_findings)} ct={int(include_ct)} "
                   f"notls={int(include_no_tls)}"))
    return Response(
        dumps(bom),
        content_type=f"{media_type(spec)}; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{cbom_filename(org)}"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@app_bp.route("/api/organisations/<int:org_id>/algorithms")
@require_auth
def api_org_algorithms(org_id):
    """
    Algorithm search over ONE organisation's CBOM (reports/algo_search.py).

    Query: q=<terms> (comma-separated name fragments or dotted OIDs, max 10),
    exact=1 (whole names), ct=0 (leave out CT-log certificates),
    format=json (default) | csv (needs q). Without q: the inventory only.
    Same permission and scope as the CBOM export.
    """
    from reports.algo_search import (AlgorithmMatcher, search_org, rows_to_csv,
                                     csv_filename, MAX_JSON_ROWS)
    user = current_user()
    if not user.can("cbom.export"):
        return jsonify({"error": "forbidden"}), 403
    db = _db()
    domains, note = _cbom_scope(user, db, org_id)
    if domains is None:
        return jsonify({"error": "forbidden"}), 403
    org = db.get_organisation(org_id)
    if not org:
        return jsonify({"error": "organisation not found"}), 404
    fmt = (request.args.get("format") or "json").strip().lower()
    if fmt not in ("json", "csv"):
        return jsonify({"error": "format must be json or csv"}), 400
    q = (request.args.get("q") or "").strip()
    exact = _flag_arg("exact", default=False)
    include_ct = _flag_arg("ct")
    matcher = None
    if q:
        try:
            matcher = AlgorithmMatcher(q, exact=exact)
        except ValueError as e:
            return jsonify({"error": str(e)}), 400
    elif fmt == "csv":
        return jsonify({"error": "q is required for the CSV export"}), 400
    try:
        res = search_org(db, org, domains, matcher, include_ct=include_ct,
                         scope_note=note)
    except Exception:
        logger.exception("Algorithm search failed for org %s", org_id)
        return jsonify({"error": "algorithm search failed"}), 500
    rows = res["rows"]
    _audit("algo.search", resource=f"org:{org_id}",
           detail=(f"q={','.join(matcher.terms) if matcher else '-'} "
                   f"exact={int(exact)} ct={int(include_ct)} format={fmt} "
                   f"rows={len(rows)}"))
    if fmt == "csv":
        return Response(
            rows_to_csv(rows),
            content_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="{csv_filename(org)}"',
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
            },
        )
    resp = jsonify({
        "org": {"id": org["id"], "name": org.get("name", "")},
        "scope": note,
        "query": matcher.terms if matcher else [],
        "exact": exact,
        "ct": include_ct,
        "inventory": res["inventory"],
        "total_rows": len(rows),
        "truncated": len(rows) > MAX_JSON_ROWS,
        "rows": rows[:MAX_JSON_ROWS],
    })
    resp.headers["Cache-Control"] = "no-store"
    return resp


# TCP port -> service label. Direct-TLS ports plus the STARTTLS set; anything
# not listed is rendered as "port N" by the caller.
_PORT_SERVICE = {
    443:  "HTTPS",
    8443: "HTTPS-alt",
    465:  "SMTPS",
    993:  "IMAPS",
    995:  "POP3S",
    636:  "LDAPS",
    5061: "SIP-TLS",
    25:   "SMTP (STARTTLS)",
    587:  "Submission (STARTTLS)",
    2525: "Submission-alt (STARTTLS)",
    143:  "IMAP (STARTTLS)",
    110:  "POP3 (STARTTLS)",
    389:  "LDAP (STARTTLS)",
}


def _tls_ports_for(scans):
    """
    Ports on which *scans* (the raw probes of one run) negotiated TLS, as a
    port-sorted list of {port, service, tls_version}. Empty for no-service
    domains.
    """
    by_port = {}
    for s in scans:
        if not isinstance(s, dict) or not s.get("success"):
            continue
        port = s.get("port")
        if port in (None, 0):
            continue
        entry = by_port.get(port)
        # Prefer the record that actually carries a TLS version.
        if entry is None or (not entry.get("tls_version") and s.get("tls_version")):
            by_port[port] = {
                "port":        port,
                "service":     _PORT_SERVICE.get(port, f"port {port}"),
                "tls_version": s.get("tls_version", "") or "",
            }
    return [by_port[p] for p in sorted(by_port)]


@app_bp.route("/api/domain/<domain>")
@require_auth
def api_domain_detail(domain):
    db   = _db()
    user = current_user()
    if not user.is_admin:
        allowed = set(current_app.config["AUTH_STORE"].get_user_domains(user.id))
        if domain not in allowed:
            return jsonify({"error": "forbidden"}), 403
    _audit("view_domain", resource=domain)
    history = db.get_domain_history(domain)
    extra   = db.get_latest_domain_extra(
        domain, data_types=["cipher_enum", "chain", "cdn", "ssllabs",
                            "group_enum", "dns_status"])
    # Ports and scans come from the newest run that actually PROBED the
    # domain, not the newest assessment's run: a score-only reassessment
    # (/api/reassess, scripts/reassess_all.py) has no raw_scans, so the TLS
    # ports used to vanish after one. This also avoids reading every raw
    # scan of every run only to return five.
    probe = db.latest_network_scans_for([domain]).get(domain) or {}
    scans = probe.get("scans") or []
    return jsonify({"domain": domain, "history": history,
                    "scans": scans[:5], "extra": extra,
                    "tls_ports": _tls_ports_for(scans),
                    "probed_run_id": probe.get("run_id"),
                    "probed_at": probe.get("scanned_at")})


def _ssllabs_client():
    from scanner.ssllabs_client import SSLLabsClient
    cfg = current_app.config
    return SSLLabsClient(cfg.get("SSLLABS_EMAIL", "") or "")


def _check_domain_access(user, domain):
    if user.is_admin:
        return True
    allowed = set(current_app.config["AUTH_STORE"].get_user_domains(user.id))
    return domain in allowed


@app_bp.route("/api/ssllabs/<domain>")
@require_auth
def api_ssllabs_status(domain):
    """
    Poll SSL Labs for the current assessment state of *domain*.
    Persists the summary to domain_extra when READY.
    """
    db   = _db()
    user = current_user()
    if not _check_domain_access(user, domain):
        return jsonify({"error": "forbidden"}), 403
    client = _ssllabs_client()
    if not client.available:
        return jsonify({"status": "unavailable",
                        "error": "SSL Labs not configured (ssllabs.email)"}), 200
    status, summary = client.poll(domain)
    if status == "READY" and summary:
        run_id = db.get_latest_run_id_for_domain(domain)
        if run_id:
            db.save_domain_extra(run_id, domain, "ssllabs", summary)
    return jsonify({"status": status, "report": summary})


@app_bp.route("/api/ssllabs/<domain>/refresh", methods=["POST"])
@require_auth
def api_ssllabs_refresh(domain):
    """
    Trigger a FRESH SSL Labs assessment (startNew=on, publish=off).
    Restricted to users with scan permission — this causes external
    scanning activity by Qualys against the target host.
    """
    if not current_user().can("scan.run"):
        return jsonify({"error": "forbidden"}), 403
    client = _ssllabs_client()
    if not client.available:
        return jsonify({"status": "unavailable",
                        "error": "SSL Labs not configured (ssllabs.email)"}), 200
    _audit("ssllabs.refresh", resource=domain)
    status, summary = client.start_assessment(domain)
    if status == "READY" and summary:
        db = _db()
        run_id = db.get_latest_run_id_for_domain(domain)
        if run_id:
            db.save_domain_extra(run_id, domain, "ssllabs", summary)
    return jsonify({"status": status, "report": summary})


def _trend_scope(user, db, scope: str):
    """
    Resolve a trends scope string to (domains | None, label).

      all              admin: every domain (None); others: their visible domains
      org:<id>         domains of one organisation the user may see
      community:<id>   domains of every organisation in a community

    Raises PermissionError / ValueError for forbidden or malformed scopes.
    """
    scope = (scope or "all").strip()
    if scope == "all":
        if user.is_admin:
            return None, "All domains"
        return (current_app.config["AUTH_STORE"].get_user_domains(user.id),
                "My domains")
    kind, _, raw = scope.partition(":")
    if not raw.isdigit():
        raise ValueError("bad scope")
    sid = int(raw)
    if kind == "org":
        allowed = _allowed_org_ids(user, db)
        if allowed is not None and sid not in allowed:
            raise PermissionError
        org = db.get_organisation(sid)
        if not org:
            raise ValueError("unknown organisation")
        return db.get_org_domains(sid), f"Organisation: {org.get('name', sid)}"
    if kind == "community":
        if not user.is_admin and sid not in set(user.community_ids or []):
            raise PermissionError
        comm = next((c for c in db.get_communities() if c["id"] == sid), None)
        if not comm:
            raise ValueError("unknown community")
        domains: set[str] = set()
        for o in db.get_community_orgs(sid):
            domains.update(db.get_org_domains(o["id"]))
        return sorted(domains), f"Community: {comm.get('name', sid)}"
    raise ValueError("bad scope")


# ── Trends result cache ───────────────────────────────────────────────────────
# Per-process LRU. Keyed on the assessments data version (count / max id /
# latest assessed_at), the exact domain set of the scope and every request
# parameter, so a new scan, a deleted row or an org re-assignment all miss.
# The TTL keeps the in-progress "now" bucket from going stale.
import hashlib as _hashlib
import threading as _threading
import time as _time
from collections import OrderedDict as _OrderedDict

_TRENDS_CACHE: "_OrderedDict[tuple, tuple[float, dict]]" = _OrderedDict()
_TRENDS_CACHE_LOCK = _threading.Lock()
_TRENDS_CACHE_TTL = 300      # seconds
_TRENDS_CACHE_MAX = 64       # entries (each ~25-60 KB)


def _trends_cache_get(key):
    with _TRENDS_CACHE_LOCK:
        hit = _TRENDS_CACHE.get(key)
        if not hit:
            return None
        if _time.monotonic() - hit[0] > _TRENDS_CACHE_TTL:
            _TRENDS_CACHE.pop(key, None)
            return None
        _TRENDS_CACHE.move_to_end(key)
        return hit[1]


def _trends_cache_put(key, value):
    with _TRENDS_CACHE_LOCK:
        _TRENDS_CACHE[key] = (_time.monotonic(), value)
        _TRENDS_CACHE.move_to_end(key)
        while len(_TRENDS_CACHE) > _TRENDS_CACHE_MAX:
            _TRENDS_CACHE.popitem(last=False)


def _domains_key(domains) -> str:
    if domains is None:
        return "ALL"
    norm = sorted({d.lower().strip() for d in domains if d})
    return _hashlib.sha1("\n".join(norm).encode()).hexdigest()


@app_bp.route("/api/trends")
@require_auth
def api_trends():
    """
    Time-bucketed trends (data/trends.py), scoped to what the user may see.

    Query: scope=all|org:<id>|community:<id>  range=30d|90d|180d|365d|730d|all
           granularity=auto|day|week|month|quarter  mode=snapshot|activity
           stale_days=<int> (optional override)
    Results are cached per process (see _TRENDS_CACHE); meta.cached and
    meta.compute_ms report what happened.
    """
    from data.trends import compute_trends, GRANULARITIES, MODES, RANGE_DAYS
    t0   = _time.perf_counter()
    db   = _db()
    user = current_user()
    scope = request.args.get("scope", "all")
    try:
        domains, label = _trend_scope(user, db, scope)
    except PermissionError:
        return jsonify({"error": "forbidden"}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    gran = request.args.get("granularity", "auto")
    gran = gran if gran in GRANULARITIES else None
    mode = request.args.get("mode", "snapshot")
    mode = mode if mode in MODES else "snapshot"
    rng  = request.args.get("range", "all")
    rng  = rng if rng in RANGE_DAYS else "all"
    stale_raw = request.args.get("stale_days", "")
    stale = int(stale_raw) if stale_raw.isdigit() and int(stale_raw) > 0 else None

    intervals = db.get_scan_schedule_intervals(domains)
    key = (db.get_assessments_version(), _domains_key(domains),
           gran, mode, rng, stale, tuple(sorted(intervals)))
    result = _trends_cache_get(key)
    cached = result is not None
    if not cached:
        result = compute_trends(
            db.get_trend_rows(domains),
            granularity=gran, mode=mode, range_key=rng, stale_days=stale,
            min_interval_days=min(intervals) if intervals else None,
            max_interval_days=max(intervals) if intervals else None,
        )
        _trends_cache_put(key, result)
    # Shallow-copy meta so per-request fields never leak into the cache.
    out = {"meta": dict(result["meta"]), "buckets": result["buckets"]}
    out["meta"].update(
        scope=scope, scope_label=label,
        scope_domains=None if domains is None else len(set(domains)),
        cached=cached,
        compute_ms=round((_time.perf_counter() - t0) * 1000),
    )
    return jsonify(out)


@app_bp.route("/api/trends/domains")
@require_auth
def api_trend_domains():
    """Assessed domains in a trends scope (for the per-domain history picker)."""
    db   = _db()
    user = current_user()
    try:
        domains, _ = _trend_scope(user, db, request.args.get("scope", "all"))
    except PermissionError:
        return jsonify({"error": "forbidden"}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    return jsonify(db.get_trend_domains(domains))


@app_bp.route("/api/trends/scopes")
@require_auth
def api_trend_scopes():
    """Scopes selectable on the Trends tab for the current user."""
    db   = _db()
    user = current_user()
    out = [{"value": "all",
            "label": "All domains" if user.is_admin else "My domains",
            "group": ""}]
    if user.is_admin:
        comms = db.get_communities()
    else:
        comms = db.get_user_communities(user.id)
    for c in comms:
        out.append({"value": f"community:{c['id']}", "label": c["name"],
                    "group": "Communities"})
    allowed = _allowed_org_ids(user, db)
    for o in db.get_organisations():
        if allowed is None or o["id"] in allowed:
            out.append({"value": f"org:{o['id']}", "label": o["name"],
                        "count": o.get("domain_count"),
                        "group": "Organisations"})
    return jsonify(out)


@app_bp.route("/api/runs")
@require_auth
def api_runs():
    """
    Recent scan runs. No domain_list (thousands of names per run): a
    domain_count instead. Non-admins only see runs that assessed one of their
    domains, and the count is of their domains only.
    """
    return jsonify(_db().list_runs_brief(20, domains=_visible_domains(current_user())))


@app_bp.route("/api/domain-lists")
@require_auth
def api_domain_lists():
    db   = _db()
    user = current_user()
    if user.is_admin:
        return jsonify(db.get_domain_lists())
    # Analyst: only their assigned lists
    store = current_app.config["AUTH_STORE"]
    assigned_ids = set(user.domain_list_ids)
    all_lists = db.get_domain_lists()
    return jsonify([dl for dl in all_lists if dl["id"] in assigned_ids])


@app_bp.route("/api/discover", methods=["POST"])
@require_auth
def api_discover():
    if not current_user().can("scan.run"):
        return jsonify({"error": "forbidden"}), 403
    data       = request.get_json() or {}
    query      = data.get("query", "")
    max_domains = int(data.get("max_domains", 50))
    validate   = data.get("validate", True)
    if not query:
        return jsonify({"error": "query is required"}), 400
    result = _discovery().discover(query, max_domains, validate)
    return jsonify(result)


# T3-1: DNS deep-dive endpoint
@app_bp.route("/api/dns-enumerate", methods=["POST"])
@require_auth
def api_dns_enumerate():
    """
    Run DNS deep-dive enumeration for one or more domains.
    Returns DnsEnumerationResult for each domain and optionally stores
    results in domain_extra (requires a run_id).

    Request body:
      {
        "domains": ["example.com", ...],
        "run_id": "<uuid>",          # optional — store in domain_extra
        "use_wordlist": true,
        "use_ct": true,
        "use_dnsdumpster": true
      }
    """
    if not current_user().can("scan.run"):
        return jsonify({"error": "forbidden"}), 403

    data    = request.get_json() or {}
    domains = data.get("domains", [])
    run_id  = data.get("run_id")

    # Merge request flags with server-side config defaults
    dns_cfg = _dns_config()
    use_wl  = data.get("use_wordlist", dns_cfg.get("use_wordlist", True))
    use_ct  = data.get("use_ct",       dns_cfg.get("use_ct", True))
    # DNSDumpster is opt-in: only enabled if an API key is configured
    # OR the caller explicitly passes use_dnsdumpster=true
    dd_key  = dns_cfg.get("dnsdumpster_api_key", "")
    use_dd  = data.get("use_dnsdumpster", bool(dd_key))

    if not domains:
        return jsonify({"error": "domains list is required"}), 400

    from scanner.dns_enumerator import enumerate_domain
    db = _db()
    results = {}

    for domain in domains:
        try:
            enum_result = enumerate_domain(
                domain,
                use_wordlist=use_wl,
                use_ct=use_ct,
                use_dnsdumpster=use_dd,
                dnsdumpster_api_key=dd_key,
                ct_config=current_app.config.get("CT_CONFIG"),
            )
            results[domain] = enum_result.to_dict()
            if run_id:
                db.save_domain_extra(run_id, domain, "dns_enum", enum_result.to_dict())
            _audit("dns.enumerate", resource=domain,
                   detail=(f"{len(enum_result.subdomains)} subdomains, "
                           f"{len(enum_result.tls_candidates)} candidates"))
        except Exception as exc:
            logger.error(f"DNS enumeration failed for {domain}: {exc}")
            results[domain] = {"error": str(exc)}

    return jsonify(results)


@app_bp.route("/api/scan", methods=["POST"])
@require_auth
def api_scan():
    if not current_user().can("scan.run"):
        return jsonify({"error": "forbidden"}), 403
    data    = request.get_json() or {}
    domains = data.get("domains", [])
    if not domains:
        return jsonify({"error": "domains list is required"}), 400
    _audit("scan.run", resource=",".join(domains[:5]),
           detail=f"{len(domains)} domains")
    try:
        run_id = _orchestrator().scan_domains(
            domains,
            sector=data.get("sector", ""),
            region=data.get("region", ""),
            use_shodan=data.get("use_shodan", False),
        )
        return jsonify({"run_id": run_id, "status": "completed",
                        "domains_scanned": len(domains)})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app_bp.route("/api/reassess", methods=["POST"])
@require_auth
def api_reassess():
    if not current_user().can("scan.run"):
        return jsonify({"error": "forbidden"}), 403
    data   = request.get_json() or {}
    run_id = data.get("run_id")
    if not run_id:
        return jsonify({"error": "run_id is required"}), 400
    try:
        new_id = _orchestrator().reassess_run(run_id, data.get("guidelines"))
        return jsonify({"new_run_id": new_id, "status": "completed"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app_bp.route("/api/save-domains", methods=["POST"])
@require_auth
def api_save_domains():
    """
    Save a domain list.  Pass dns_enumerate=true to run DNS deep-dive
    on each domain immediately; results stored in domain_extra if run_id given.
    """
    if not current_user().can("domain_list.manage"):
        return jsonify({"error": "forbidden"}), 403
    data    = request.get_json() or {}
    name    = data.get("name", "unnamed")
    domains = data.get("domains", [])
    query   = data.get("query", "")
    run_id  = data.get("run_id")
    do_enum = data.get("dns_enumerate", False)

    list_id = _db().save_domain_list(name, domains, query)
    response: dict = {"list_id": list_id, "count": len(domains)}

    if do_enum and domains:
        from scanner.dns_enumerator import enumerate_domain
        db = _db()
        enum_summary: dict = {}
        for domain in domains:
            try:
                enum_result = enumerate_domain(
                    domain, ct_config=current_app.config.get("CT_CONFIG"))
                if run_id:
                    db.save_domain_extra(run_id, domain, "dns_enum",
                                         enum_result.to_dict())
                enum_summary[domain] = {
                    "subdomains": len(enum_result.subdomains),
                    "tls_candidates": len(enum_result.tls_candidates),
                    "errors": enum_result.errors,
                }
            except Exception as exc:
                enum_summary[domain] = {"error": str(exc)}
        response["dns_enumeration"] = enum_summary

    return jsonify(response)


# ── CT endpoints (scoped) ─────────────────────────────────────────────────────

@app_bp.route("/api/ct/stats")
@require_auth
def api_ct_stats():
    return jsonify(_db().get_ct_stats(domains=_visible_domains(current_user())))


@app_bp.route("/api/ct/summaries")
@require_auth
def api_ct_summaries():
    user   = current_user()
    domain = request.args.get("domain") or None
    if domain and not user.is_admin:
        allowed = set(current_app.config["AUTH_STORE"].get_user_domains(user.id))
        if domain not in allowed:
            return jsonify({"error": "forbidden"}), 403
    rows = _db().get_ct_summaries(domain=domain, limit=100)
    if not user.is_admin and not domain:
        allowed = set(current_app.config["AUTH_STORE"].get_user_domains(user.id))
        rows = [r for r in rows if r.get("domain") in allowed]
    return jsonify(rows)


@app_bp.route("/api/ct/certificates")
@require_auth
def api_ct_certificates():
    user   = current_user()
    domain = request.args.get("domain") or None
    if domain and not user.is_admin:
        allowed = set(current_app.config["AUTH_STORE"].get_user_domains(user.id))
        if domain not in allowed:
            return jsonify({"error": "forbidden"}), 403
    certs = _db().get_ct_pqc_certificates(domain=domain, limit=200)
    if not user.is_admin and not domain:
        allowed = set(current_app.config["AUTH_STORE"].get_user_domains(user.id))
        certs = [c for c in certs if c.get("domain") in allowed]
    return jsonify(certs)


@app_bp.route("/api/ct/timeline")
@require_auth
def api_ct_timeline():
    return jsonify(_db().get_ct_timeline(domains=_visible_domains(current_user())))


# The worker is busy while the CT providers answer: stay below the Gunicorn and
# proxy timeouts (120 s). The CLI has no time limit.
CT_WEB_BUDGET_SECS = 80
CT_WEB_MAX_DOMAINS = 20


@app_bp.route("/api/ct/monitor", methods=["POST"])
@require_auth
def api_ct_monitor():
    if not current_user().can("ct.run"):
        return jsonify({"error": "forbidden"}), 403
    data    = request.get_json()
    domains = data.get("domains") if isinstance(data, dict) else None
    if not domains or not isinstance(domains, list):
        return jsonify({"error": "domains list required"}), 400
    from ct.ct_monitor import monitor_domains
    from ct.providers import normalise_domain
    names = list(dict.fromkeys(normalise_domain(d) for d in domains))
    if "" in names:
        bad = [str(d)[:80] for d in domains if not normalise_domain(d)]
        return jsonify({"error": "Not a valid domain name: " + ", ".join(bad[:5])}), 400
    if len(names) > CT_WEB_MAX_DOMAINS:
        return jsonify({"error": f"At most {CT_WEB_MAX_DOMAINS} domains per run; "
                                 "use the ct-monitor command for more"}), 400
    db = _db()
    summaries = monitor_domains(names, current_app.config.get("CT_CONFIG"),
                                budget_secs=CT_WEB_BUDGET_SECS)
    for s in summaries:
        db.save_ct_summary(s.to_dict())
    return jsonify({
        "domains_processed":  len(summaries),
        "domains_failed":     sum(1 for s in summaries if s.error),
        "results": [{
            "domain": s.domain, "source": s.source, "error": s.error, "note": s.note,
            "total_certs": s.total_certs_found, "inspected_certs": s.inspected_certs,
            "pqc_certs": s.pqc_certs_found, "hybrid_certs": s.hybrid_certs_found,
        } for s in summaries],
        "pqc_certs_found":    sum(s.pqc_certs_found for s in summaries),
        "hybrid_certs_found": sum(s.hybrid_certs_found for s in summaries),
    })


# ── Roadmap endpoints (scoped) ────────────────────────────────────────────────

@app_bp.route("/api/roadmap/stats")
@require_auth
def api_roadmap_stats():
    return jsonify(_db().get_roadmap_stats(domains=_visible_domains(current_user())))


@app_bp.route("/api/roadmap")
@require_auth
def api_roadmap():
    user   = current_user()
    db     = _db()
    run_id = request.args.get("run_id") or None
    domain = request.args.get("domain") or None
    from roadmap.generator import generate_sector_roadmap, generate_domain_roadmap
    stored = db.get_roadmaps(run_id=run_id, domain=domain)
    if stored:
        return jsonify(filter_assessments(stored, user))
    assessments = filter_assessments(db.get_latest_assessments(run_id), user)
    if domain:
        assessments = [a for a in assessments if a.get("domain") == domain]
    if not assessments:
        return jsonify([])
    if domain and len(assessments) == 1:
        return jsonify([generate_domain_roadmap(assessments[0]).to_dict()])
    sr = generate_sector_roadmap(assessments)
    return jsonify(sr.domains)


@app_bp.route("/api/roadmap/domain/<domain_name>")
@require_auth
def api_roadmap_domain(domain_name):
    user = current_user()
    if not user.is_admin:
        allowed = set(current_app.config["AUTH_STORE"].get_user_domains(user.id))
        if domain_name not in allowed:
            return jsonify({"error": "forbidden"}), 403
    db = _db()
    from roadmap.generator import generate_domain_roadmap
    stored = db.get_roadmaps(domain=domain_name)
    if stored:
        return jsonify(stored[0])
    assessments = db.get_latest_assessments()
    a = next((x for x in assessments if x.get("domain") == domain_name), None)
    if not a:
        return jsonify({"error": "domain not found"}), 404
    return jsonify(generate_domain_roadmap(a).to_dict())


@app_bp.route("/api/roadmap/generate", methods=["POST"])
@require_auth
def api_roadmap_generate():
    if not current_user().can("roadmap.generate"):
        return jsonify({"error": "forbidden"}), 403
    data   = request.get_json() or {}
    run_id = data.get("run_id") or None
    save   = data.get("save", False)
    db     = _db()
    from roadmap.generator import generate_domain_roadmap, generate_sector_roadmap
    assessments = filter_assessments(db.get_latest_assessments(run_id), current_user())
    if not assessments:
        return jsonify({"error": "no assessment data"}), 400
    if run_id:
        for a in assessments:
            extra = db.get_domain_extra(a.get("domain", ""), run_id)
            cdn = extra.get("cdn", {})
            if cdn.get("detected"):
                a["cdn_name"] = cdn.get("cdn_name", "")
    generated = 0
    for a in assessments:
        dr = generate_domain_roadmap(a)
        if save:
            db.save_roadmap(run_id or "manual", dr.to_dict())
        generated += 1
    runs = db.list_runs(50)
    run_meta = next((r for r in runs if r.get("run_id") == run_id), {})
    sr = generate_sector_roadmap(
        assessments,
        sector=run_meta.get("sector", ""),
        region=run_meta.get("region", ""),
    )
    return jsonify({
        "domains_processed": generated, "saved": save,
        "avg_current_score": sr.avg_current_score,
        "critical_domains":  sr.critical_domains,
        "total_effort_min":  sr.total_effort_days_min,
        "total_effort_max":  sr.total_effort_days_max,
    })


# ── Export (scoped) ───────────────────────────────────────────────────────────

@app_bp.route("/api/export")
@require_auth
def api_export():
    if not current_user().can("report.export"):
        return jsonify({"error": "forbidden"}), 403
    fmt    = request.args.get("format", "csv")
    run_id = request.args.get("run_id") or None
    from reports.report_generator import export_csv, export_json, export_text_report
    # Scoped like every other domain endpoint (HANDOVER §9.5): admins get all
    # domains, everyone else only the domains they can see.
    domains = _visible_domains(current_user())
    _audit("report.export",
           detail=f"format={fmt} run={run_id or 'latest'} "
                  f"scope={'all' if domains is None else len(domains)}")
    if fmt == "json":
        content  = export_json(_db(), run_id, domains=domains)
        mimetype = "application/json"
        filename = "pqc_report.json"
    elif fmt == "text":
        content  = export_text_report(_db(), run_id, domains=domains)
        mimetype = "text/plain"
        filename = "pqc_report.txt"
    else:
        content  = export_csv(_db(), run_id, domains=domains)
        mimetype = "text/csv"
        filename = "pqc_report.csv"
    return Response(
        content, mimetype=mimetype,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'}
    )


# ── Schedules ─────────────────────────────────────────────────────────────────

_SCHEDULE_PUBLIC_FIELDS = ("id", "name", "interval_days", "next_run", "last_run",
                           "enabled")


@app_bp.route("/api/schedules")
@require_auth
def api_schedules():
    """
    Schedules. Admins get the full rows. Everyone else gets only schedules
    whose domain list contains one of their domains, or that have no list
    (estate-wide jobs such as the SSL Labs sweep), reduced to name, interval,
    next/last run and status: no list id, no config.
    """
    from scheduler.scan_scheduler import ScanScheduler
    db = _db()
    rows = ScanScheduler(_orchestrator(), db).list_schedules()
    visible = _visible_domains(current_user())
    if visible is None:
        return jsonify(rows)
    visible_lc = {d.lower() for d in visible}
    out = []
    for r in rows:
        list_id = r.get("domain_list_id")
        if list_id:
            names = db.get_domain_list_by_id(list_id) or []
            if not any((n or "").lower() in visible_lc for n in names):
                continue
        out.append({k: r.get(k) for k in _SCHEDULE_PUBLIC_FIELDS})
    return jsonify(out)


@app_bp.route("/api/schedules", methods=["POST"])
@require_auth
def api_add_schedule():
    if not current_user().can("schedule.manage"):
        return jsonify({"error": "forbidden"}), 403
    data           = request.get_json() or {}
    domain_list_id = data.get("domain_list_id")
    interval_days  = int(data.get("interval_days", 90))
    name           = data.get("name", "unnamed")
    sector         = data.get("sector", "")
    region         = data.get("region", "")
    if not domain_list_id:
        return jsonify({"error": "domain_list_id required"}), 400
    from scheduler.scan_scheduler import ScanScheduler
    sched    = ScanScheduler(_orchestrator(), _db())
    sched_id = sched.add_schedule(name, domain_list_id, interval_days,
                                   sector=sector, region=region)
    return jsonify({"schedule_id": sched_id})


# ── Current user info ─────────────────────────────────────────────────────────


# ══════════════════════════════════════════════════════════════════════════════
# Community & Group Report API
# ══════════════════════════════════════════════════════════════════════════════

def _download(data, kind: str, name: str, ext: str) -> Response:
    """Group report as an audited attachment. `name` may come from the URL, so
    only safe characters reach the header."""
    _audit("report.export", resource=f"{kind}:{name}", detail=f"format={ext}")
    slug = re.sub(r"[^A-Za-z0-9_-]+", "_", name).strip("_")[:80] or "report"
    return Response(
        data, mimetype={"csv": "text/csv", "pdf": "application/pdf"}[ext],
        headers={"Content-Disposition": f'attachment; filename="{kind}_{slug}.{ext}"'})


@app_bp.route("/api/communities")
@require_auth
def api_communities():
    """List communities visible to the current user."""
    db   = _db()
    user = current_user()
    if user.is_admin:
        communities = db.get_communities()
    else:
        communities = db.get_user_communities(user.id)
    # Attach org list to each community
    for c in communities:
        c["orgs"] = db.get_community_orgs(c["id"])
    return jsonify(communities)


@app_bp.route("/api/communities/<int:cid>/report")
@require_community_manager
def api_community_report(cid):
    """Return aggregate PQC-readiness report for a community as JSON."""
    db   = _db()
    user = current_user()
    comm = db.get_community(cid)
    if not comm:
        return jsonify({"error": "not found"}), 404
    if not user.is_admin and cid not in user.community_ids:
        return jsonify({"error": "forbidden"}), 403
    from reports.community_report import build_report
    rows   = db.get_community_aggregate(cid)
    report = build_report(comm["name"], "Community", rows)
    return jsonify(report)


@app_bp.route("/api/communities/<int:cid>/report.csv")
@require_community_manager
def api_community_report_csv(cid):
    """Download community report as CSV."""
    db   = _db()
    user = current_user()
    comm = db.get_community(cid)
    if not comm:
        return jsonify({"error": "not found"}), 404
    if not user.is_admin and cid not in user.community_ids:
        return jsonify({"error": "forbidden"}), 403
    from reports.community_report import build_report, export_csv
    rows   = db.get_community_aggregate(cid)
    report = build_report(comm["name"], "Community", rows)
    csv_data = export_csv(report)
    return _download(csv_data, "community", comm["name"], "csv")


@app_bp.route("/api/communities/<int:cid>/report.pdf")
@require_community_manager
def api_community_report_pdf(cid):
    """Download community report as PDF."""
    db   = _db()
    user = current_user()
    comm = db.get_community(cid)
    if not comm:
        return jsonify({"error": "not found"}), 404
    if not user.is_admin and cid not in user.community_ids:
        return jsonify({"error": "forbidden"}), 403
    from reports.community_report import build_report, export_pdf
    rows   = db.get_community_aggregate(cid)
    report = build_report(comm["name"], "Community", rows)
    try:
        pdf_bytes = export_pdf(report)
    except ImportError as e:
        return jsonify({"error": str(e)}), 503
    return _download(pdf_bytes, "community", comm["name"], "pdf")


@app_bp.route("/api/regions")
@require_community_manager
def api_regions():
    """List distinct regions from all organisations visible to the user."""
    db   = _db()
    user = current_user()
    orgs = db.get_organisations()
    allowed = _allowed_org_ids(user, db)
    if allowed is not None:
        orgs = [o for o in orgs if o["id"] in allowed]
    regions = sorted({o["region"] for o in orgs if o.get("region")})
    return jsonify(regions)


@app_bp.route("/api/regions/<path:region>/report")
@require_community_manager
def api_region_report(region):
    """Return aggregate PQC-readiness report for a region as JSON."""
    db   = _db()
    user = current_user()
    from reports.community_report import build_report
    rows   = db.get_region_aggregate(region, allowed_org_ids=_allowed_org_ids(user, db))
    report = build_report(region, "Region", rows)
    return jsonify(report)


@app_bp.route("/api/regions/<path:region>/report.csv")
@require_community_manager
def api_region_report_csv(region):
    """Download region report as CSV."""
    db   = _db()
    user = current_user()
    from reports.community_report import build_report, export_csv
    rows     = db.get_region_aggregate(region, allowed_org_ids=_allowed_org_ids(user, db))
    report   = build_report(region, "Region", rows)
    csv_data = export_csv(report)
    return _download(csv_data, "region", region, "csv")



@app_bp.route("/api/countries")
@require_community_manager
def api_countries():
    """List distinct country_code/country pairs from all orgs visible to user."""
    db   = _db()
    user = current_user()
    countries = db.get_countries()
    allowed = _allowed_org_ids(user, db)
    if allowed is not None:
        orgs = db.get_organisations()
        visible_ccs = {o["country_code"] for o in orgs
                       if o["id"] in allowed and o.get("country_code")}
        countries = [c for c in countries if c["country_code"] in visible_ccs]
    return jsonify(countries)


@app_bp.route("/api/countries/<string:country_code>/report")
@require_community_manager
def api_country_report(country_code):
    """Return aggregate PQC-readiness report for a country as JSON."""
    db   = _db()
    user = current_user()
    countries = db.get_countries()
    match = next((c for c in countries
                  if c["country_code"].upper() == country_code.upper()), None)
    label = match["country"] if match else country_code.upper()
    from reports.community_report import build_report
    rows   = db.get_country_aggregate(country_code, allowed_org_ids=_allowed_org_ids(user, db))
    report = build_report(label, "Country", rows)
    return jsonify(report)


@app_bp.route("/api/countries/<string:country_code>/report.csv")
@require_community_manager
def api_country_report_csv(country_code):
    """Download country report as CSV."""
    db   = _db()
    user = current_user()
    countries = db.get_countries()
    match = next((c for c in countries
                  if c["country_code"].upper() == country_code.upper()), None)
    label = match["country"] if match else country_code.upper()
    from reports.community_report import build_report, export_csv
    rows     = db.get_country_aggregate(country_code, allowed_org_ids=_allowed_org_ids(user, db))
    report   = build_report(label, "Country", rows)
    csv_data = export_csv(report)
    return _download(csv_data, "country", country_code.upper(), "csv")


@app_bp.route("/api/countries/<string:country_code>/report.pdf")
@require_community_manager
def api_country_report_pdf(country_code):
    """Download country report as PDF."""
    db   = _db()
    user = current_user()
    countries = db.get_countries()
    match = next((c for c in countries
                  if c["country_code"].upper() == country_code.upper()), None)
    label = match["country"] if match else country_code.upper()
    from reports.community_report import build_report, export_pdf
    rows   = db.get_country_aggregate(country_code, allowed_org_ids=_allowed_org_ids(user, db))
    report = build_report(label, "Country", rows)
    try:
        pdf_bytes = export_pdf(report)
    except ImportError as e:
        return jsonify({"error": str(e)}), 503
    return _download(pdf_bytes, "country", country_code.upper(), "pdf")

@app_bp.route("/api/regions/<path:region>/report.pdf")
@require_community_manager
def api_region_report_pdf(region):
    """Download region report as PDF."""
    db   = _db()
    user = current_user()
    from reports.community_report import build_report, export_pdf
    rows   = db.get_region_aggregate(region, allowed_org_ids=_allowed_org_ids(user, db))
    report = build_report(region, "Region", rows)
    try:
        pdf_bytes = export_pdf(report)
    except ImportError as e:
        return jsonify({"error": str(e)}), 503
    return _download(pdf_bytes, "region", region, "pdf")


@app_bp.route("/api/me")
@require_auth
def api_me():
    return jsonify(current_user().to_dict())


# ── App shell HTML ─────────────────────────────────────────────────────────────
# Injects the original dashboard but with an auth header and user context.
# The JS fetch() calls use /app/api/* automatically because they are relative.

_APP_SHELL = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>PQC-Monitor v{{ version }}</title>
<!-- The dashboard CSS/JS is injected inline via the original DASHBOARD_HTML template
     which is rendered from within the create_app factory.  Here we provide the
     outer authenticated shell only. -->
<style>
:root { --bg:#0a0e1a; --panel:#0f1629; --border:#1e2d4a; --accent:#00d4ff;
        --accent2:#7c3aed; --text:#e2e8f0; --muted:#64748b; }
* { box-sizing:border-box; margin:0; padding:0; }
body { background:var(--bg); color:var(--text);
       font-family:'Inter',system-ui,sans-serif; }
.top-bar {
  background:linear-gradient(135deg,#0f1629,#1a1040);
  border-bottom:1px solid var(--border);
  height:48px; display:flex; align-items:center;
  justify-content:space-between; padding:0 1.25rem;
  position:sticky; top:0; z-index:50;
}
.top-bar .brand { font-family:'Space Mono',monospace; color:var(--accent);
                  font-size:.95rem; letter-spacing:.05em; }
.top-bar .brand em { color:var(--accent2); font-style:normal; }
.top-bar .user-bar { display:flex; align-items:center; gap:1rem; font-size:.8rem; }
.top-bar .user-bar .username { color:var(--text); }
.top-bar .user-bar .role-badge {
  background:rgba(124,58,237,.2); color:#a78bfa;
  padding:.15rem .5rem; border-radius:4px; font-size:.7rem;
}
.top-bar .user-bar .role-badge.admin { background:rgba(239,68,68,.15); color:#fca5a5; }
.top-bar .user-bar a { color:var(--muted); text-decoration:none; }
.top-bar .user-bar a:hover { color:var(--accent); }
.scope-banner {
  background:rgba(0,212,255,.06); border-bottom:1px solid rgba(0,212,255,.15);
  padding:.4rem 1.25rem; font-size:.75rem; color:var(--muted);
  display:none;
}
.scope-banner.show { display:block; }
</style>
</head>
<body>
<div class="top-bar">
  <div class="brand">PQC<em>-</em>Monitor <span style="color:var(--muted);font-size:.7rem;margin-left:.4rem">v{{ version }}</span></div>
  <div class="user-bar">
    {% if is_admin %}
    <a href="/admin">Admin Panel</a>
    {% endif %}
    <span class="username">{{ user.username }}</span>
    <span class="role-badge {% if user.role == 'admin' %}admin{% endif %}">{{ user.role }}</span>
    <a href="/change-password">Password</a>
    <a href="/logout">Sign out</a>
  </div>
</div>
{% if not is_admin %}
<div class="scope-banner show" id="scope-banner">
  Viewing: domains from your assigned lists only
</div>
{% endif %}

<!-- The original dashboard HTML is rendered below this point.
     All its fetch() calls go to /app/api/* because the page is at /app/ -->
<div id="pqc-dashboard-root"></div>

<script>
// Rewrite the dashboard's API base to /app/api instead of /api
// This is done by intercepting fetch before the dashboard JS loads.
const _origFetch = window.fetch;
window.fetch = function(url, opts) {
  if (typeof url === 'string' && url.startsWith('/api/')) {
    url = '/app' + url;
  }
  return _origFetch.call(this, url, opts);
};
</script>

<!-- Dashboard SPA content injected here -->
{{ dashboard_content | safe }}

</body>
</html>"""
