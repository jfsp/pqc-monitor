# PQC-Monitor — Developer Handover Document

**Version:** 1.13.0 (released, tag `v1.13.0`)
**Date:** 2026-12-30
**Status:** Active development — v1.13.0: per-organisation CycloneDX CBOM export and algorithm search; offered groups over STARTTLS, TLS 1.2 curves and the "PQC offered but not selected by browsers" check; Cert Spotter as CT source; audit log retention; login throttling (**schema v19**). It also closes the code review of 2026-10-16 (§8.8) and the security audit of 2026-12-26 (§8.9), with three critical vulnerabilities. Release contents and upgrade steps: §2.12h. Production is a small VM (2 vCPU, ~1 GB RAM) behind a Cloudflare Tunnel — keep per-request work index-only and bounded (see §2.12c)
**Purpose:** Context transfer for continuing development in a new session
**Repository:** https://github.com/jfsp/pqc-monitor

---

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [Version History](#2-version-history)
3. [Repository Layout](#3-repository-layout)
4. [Architecture](#4-architecture)
5. [Database Schema](#5-database-schema)
6. [API Reference](#6-api-reference)
7. [Authentication & RBAC](#7-authentication--rbac)
8. [Known Issues & Technical Debt](#8-known-issues--technical-debt)
9. [Critical Implementation Notes](#9-critical-implementation-notes)
10. [Planned Features — Prioritised Backlog](#10-planned-features--prioritised-backlog)
11. [Consistency Prevention Roadmap](#11-consistency-prevention-roadmap)

---

## 1. Project Overview

PQC-Monitor is an open-source platform for assessing the Post-Quantum Cryptography (PQC) readiness of internet-facing services within a sector or region. It performs passive TLS/certificate reconnaissance, scores each domain against regulatory guidelines (NIST transition timelines (2026-12-30), BSI TR-02102-1, CCN-STIC-221, ANSSI-PG-083), tracks migration progress over time, and generates actionable migration roadmaps.

**Technology stack:**
Python 3.10+ · Flask 3.x · SQLite (WAL mode) · Gunicorn (production) · Werkzeug password hashing · dnspython · Chart.js (dashboard) · Jinja2 templates. The scheduler is a DB-driven ticker thread since v1.12.0 (APScheduler was dropped from `requirements.txt` in v1.13.0).

**Deployment model:**
Two systemd services — `pqc-monitor-web` (Gunicorn) and `pqc-monitor-scheduler` (DB-driven scheduler daemon, `pqc_monitor.py scheduler-daemon`) — managed by `pqc-monitor.target`. Since v1.12.0 the scheduler `Wants=` (not `Requires=`) the web service, so web restarts no longer restart it. Nginx reverse proxy (behind a Cloudflare Tunnel in production). Runs as the `pqcmonitor` system user. Runtime data under `/var/lib/pqc-monitor/`, code under `/opt/pqc-monitor/`.

**License:** GPL-3.0-or-later
**AI-assisted:** Substantial portions generated with Claude (Anthropic). All code reviewed by developer.

### Git Workflow for AI-Assisted Development

When continuing work with Claude, the expected workflow is:

1. Share the updated zip **or** paste individual files that need changing
2. Claude delivers modified files **plus** ready-to-apply git commits
   (one logical commit per concern, conventional commit format: `type(scope): message`)
3. Stage and commit each change:
   ```bash
   git add <changed-files>
   git commit -m "feat(scope): description"
   git push origin main
   ```

**Commit format:**
```
type(scope): short description (≤72 chars)

- bullet explaining what changed and why

files/changed.py
```
Types: `feat`, `fix`, `refactor`, `test`, `docs`, `chore`

**No tested sites in the repository.** Live sites used for testing in a session
are never named in commits, code, comments, tests, help texts or documentation.
Describe observations in general terms ("During testing it has been observed
that some sites…") and use reserved names (RFC 2606: `example.com`,
`bank.example`, `a.example`) in examples and tests. Generic, well-known sites
(e.g. `www.google.com`, `www.cloudflare.com`) may be used where a reachable host
is needed.

### Deployment Workflow

```bash
scripts/deploy.sh --dry-run      # preview
sudo scripts/deploy.sh           # deploy last commit
sudo scripts/deploy.sh --from abc1234
```

`deploy.sh` does **not** install systemd unit files — after a unit changes,
copy it to `/etc/systemd/system/` and `systemctl daemon-reload` by hand.

---

## 2. Version History

| Version | Key additions |
|---------|--------------|
| 1.0.0 | Core scan engine, TLS probe, assessor, guidelines, dashboard SPA, CLI, scheduler |
| 1.1.0 | RBAC (admin/analyst roles), systemd units, VERSION file |
| 1.1.1–1.1.3 | Login loop fix, tab visibility fixes, sortable columns |
| 1.2.0 | T2-1 service_type; T3-1 dns_enumerator (CT SANs + wordlist + DNSDumpster) |
| 1.3.0 | DNSDumpster API key; Organisation grouping (v14); analyst org scoping |
| 1.3.1 | 10 production deployment fixes (systemd, gunicorn, nginx, DB path, sessions) |
| 1.4.0 | level=na for no-TLS; analyst tab scoping; deploy.sh; fix_notls_level.py |
| 1.5.0 | Country on organisations (v15); country filter in dashboard |
| 1.5.1 | Country + region on scan runs (v16); TLD-based geo-inference |
| 1.5.2 | Fix: country edits not persisting; fix: silent migration failures |
| 1.6.0 | Community concept; ROLE_COMMUNITY_MANAGER; Group Report tab; schema v17 |
| 1.6.1 | Fix: deploy.sh had data/ in PROTECTED list |
| 1.6.2 | Fix: DATABASE→PQC_DB key error in community/region endpoints |
| 1.6.3 | Fix: deploy.sh restart guard broke on non-root systemctl is-active |
| 1.7.0 | Group Report: By Country; SVG charts; sortable table; bulk_assign.py |
| 1.8.0 | Fix: community report scoping; DNS enum quota detection + passive fallback; --skip-scanned; test scripts |
| 1.9.0 | Full cipher detail in UI (drill-down view); findings name specific ciphers; CAMELLIA/SEED probes; SSL Labs API v4 integration (T3-3, display-only) |
| 1.9.1 | Fix: MX priority/non-FQDN normalisation (+ DB repair script); SMTP/STARTTLS reported no-TLS on 465/587/2525 (protocol-based dispatch, added 2525) |
| 1.11.0 | User management Phase 1 (mailer, `/forgot` + `/reset`, `session_epoch`, `must_change_password`, CSRF, auth hardening; **schema v18**); schedule coverage audit + monthly auto-schedule; dashboard shows TLS-serving ports |
| 1.10.0 | **PQC detection was broken for every server ever scanned** — rewritten to enumerate the key-exchange groups the server *offers* (raw ClientHello + HelloRetryRequest). New `scanner/group_enum.py`, `scripts/pqc_selftest.py`, GREASE soundness control, `domain_extra` index fix (full table scan → indexed) |
| 1.12.0 | Time-based **Trends** (`data/trends.py`: calendar buckets, auto granularity, snapshot/activity, org/community scope, RBAC fix, result cache, covering index `idx_assessments_trend`); DB-driven scheduler (`next_run` source of truth, APScheduler removed); no-TLS monthly rescan + `dns_status`; throttled SSL Labs sweep (inline scan lookup removed); domain detail screen (`#domain/<name>`); dashboard loading state; fix: IP-address SANs dropped the domain's result; fix: `/api/domain` never returned `group_enum` |
| 1.13.0 | **CBOM export** per organisation (CycloneDX 1.6 / 1.7) and **algorithm search** over it (§2.12d–e); scanner: TLS 1.2 ECDHE curves, `ffdhe4096` + brainpool groups, groups over STARTTLS, **PQC offered but not selected for browsers** (§2.12f–g), full certificate chain, primary TLS port, all TLS 1.3 and legacy suites (§8.8); **security audit** fixes, login throttling (**schema v19**), audit log retention (§8.9); CT providers and final PQC OIDs (§8.10); legacy dashboard app removed |

### 2.8 — v1.8.0 detail

**Bug fixes: community report scoping, DNS enumeration, scan deduplication + test scripts**

#### Fix 1 — Community manager group reports showed all orgs (not just community's)

`api_region_report`, `api_country_report` and their CSV/PDF variants called
`db.get_region_aggregate()` / `db.get_country_aggregate()` with no user context,
returning every org in the region/country regardless of the user's community.

**Fix:**
- `data/database.py`: added `allowed_org_ids` optional parameter to
  `get_region_aggregate()` and `get_country_aggregate()`; filters the org list
  post-query when provided.
- `app_routes.py`: added `_allowed_org_ids(user, db)` helper — returns `None`
  for admins (no filter), or a `set` of org IDs for community managers
  (direct `user.org_ids` ∪ orgs from all `user.community_ids`). Applied to
  all 6 report endpoints. `api_regions()` and `api_countries()` refactored to
  reuse the same helper.

#### Fix 2 — DNSDumpster quota detection did not work

DNSDumpster returns `{"error":"Daily quota exceeded"}` as the **body of a HTTP
429**. The previous code branched on `resp.status_code == 429` *before* reading
the body, entering an infinite sleep-and-retry loop.

**Fix (`scanner/dns_enumerator.py`):**
- Read `resp.text` immediately after every request, *before* any status-code
  branching. If the text contains "quota" or "daily", set
  `_DNSDUMPSTER_QUOTA_EXHAUSTED = True` and raise `DnsDumpsterQuotaError`.
- Genuine per-request 429s (no quota language in body) still sleep and retry.
- `_DNSDUMPSTER_QUOTA_EXHAUSTED` is a module-level session flag; once set,
  `_dnsdumpster_subdomains()` raises immediately without making any HTTP request.
- `is_dnsdumpster_quota_exhausted()` public accessor for the CLI to surface a
  one-time warning to stderr.

**Also fixed:** the file had been doubled (two complete copies of every function)
by a prior bad `str_replace`; Python silently used the second (old) definition
of every function. Rebuilt from backup with surgical patches. Always run
`grep -c "def _dnsdumpster_api" scanner/dns_enumerator.py` after edits to this
file — the answer must be `1`.

#### Added — Passive DNS fallback

`_passive_dns_enum(domain, ns_hosts, timeout)` activates automatically when:
- DNSDumpster quota is hit, **or**
- DNSDumpster is not configured

Techniques (all passive, dnspython only, no external APIs):
- **SRV records**: probes 20 well-known service prefixes (`_https._tcp`,
  `_smtp._tcp`, `_imaps._tcp`, `_ldap._tcp`, etc.)
- **AXFR (zone transfer)**: attempts against each authoritative NS; refused by
  virtually all public servers, but catches misconfigured ones silently
- **PTR reverse lookup**: resolves apex A records back to hostnames

#### Added — `--skip-scanned` / `--force` CLI flags

`pqc_monitor.py scan` now accepts:
- `--skip-scanned`: queries `db.get_assessed_domains(domain_list)` before
  starting; prints the skipped list; exits cleanly if nothing remains
- `--force`: overrides `--skip-scanned`, scans everything regardless

`data/database.py`: `get_assessed_domains(domains)` — single IN-clause query,
returns `set` of domains with at least one existing assessment.

#### Added — Test scripts

Two new scripts in `scripts/`:

**`scripts/shodan-test.sh`**: verifies Shodan API key from config. Runs two
lookups:
1. `8.8.8.8` — always accessible on oss plan; confirms key validity
2. `google.com` — CDN IP outside free dataset; 403 = oss plan, success = paid

Reports `"capability": "full"` or `"restricted (oss/free)"`. Exit 0 if key
valid; exit 1 on key error; exit 2 if shodan library not installed.

**`scripts/dnsdumpster-test.sh`**: verifies DNSDumpster API key from config.
Calls `GET https://api.dnsdumpster.com/domain/<domain>` with `X-API-Key`
header. Reports record counts per type (a, aaaa, cname, mx, ns, txt) and
sample hostnames. Detects quota exhaustion. Exit 0 on success; exit 1 on
key/quota error.

**Shodan plan note (important for operations):**
The `oss` (free) plan gives access to a shared dataset of well-known IPs only.
CDN/anycast IPs resolved from `gethostbyname("google.com")` return 403 even
with a valid key — this is a plan restriction, not an authentication error.
`8.8.8.8` and `1.1.1.1` are reliable test targets on any plan. The scan
orchestrator's `shodan_client.py` already handles 403 gracefully; no change
needed there.

**Files changed:** `app_routes.py`, `data/database.py`,
`scanner/dns_enumerator.py`, `pqc_monitor.py`, `scripts/shodan-test.sh` (new),
`scripts/dnsdumpster-test.sh` (new).

---

### 2.9 — v1.9.0 detail

**Full TLS cipher detail + SSL Labs integration (T3-3)**

> **Partly superseded in v1.12.0.** The SSL Labs design below assumed
> `fromCache=on` is a read-only cache lookup. It is not: on a cache miss it
> **starts** a new assessment. The inline scan-time lookup was removed and
> replaced by the throttled sweep (§2.12b). The `view-domain-full` drill-down
> was folded into the domain detail screen (§2.12a).

#### Fix 1 — Domain detail did not show the full accepted cipher set

Root cause: the full enumeration lived in `domain_extra['cipher_enum']` but
`assessments.cipher_suites` only stored the single passively-negotiated suite
per service, `/api/domain/<domain>` never returned `domain_extra`, and the
modal truncated to 2 ciphers which meant it never reached the dashboard.

- `scanner/crypto_assessor.py`: merges all enumerated suites (IANA) into
  `cipher_suites_found` / `tls_versions_found`; passive cipher names are
  normalised OpenSSL→IANA before `_assess_cipher()` (this also fixed a latent
  bug: guideline cipher lists are IANA, so passive names never matched and
  always fell through to the generic 60 score).
- `data/database.py`: `get_latest_domain_extra(domain, data_types)` (latest
  blob per type across runs, `_recorded_at`/`_run_id` provenance) and
  `get_latest_run_id_for_domain(domain)`.
- `app_routes.py` + legacy `dashboard/app.py` endpoint: domain detail now
  returns `"extra": {cipher_enum, chain, cdn, ssllabs}`.
- `dashboard/app.py` UI: modal shows cipher counts by security level, an
  SSL Labs grade badge with link, and a **Full TLS Details →** button opening
  the new `view-domain-full` drill-down (sibling view in `.main`, depth
  verified with the §9.2 checker; no nav tab — reached from the modal only).
  The full view renders every accepted suite (IANA name, protocol, bits,
  category, colour-coded assessment), chain summary, and the SSL Labs panel.

  Now: the assessor merges the full enumerated suite set (IANA names) into `assessments.cipher_suites`; `/api/domain/<domain>` returns the latest `cipher_enum`/`chain`/`cdn`/ `ssllabs` blobs; the modal shows a per-security-level summary with a **Full TLS Details** drill-down view (`view-domain-full`) listing every accepted suite (protocol, bits, category, colour-coded assessment).

- **CAMELLIA / SEED probes** added to `cipher_enum.py` (coverage gap vs SSL
  Labs on European servers).
- **SSL Labs API v4 integration** (`scanner/ssllabs_client.py`): cache-only
  during scan runs (`fromCache=on`, never triggers external assessments
  inline — **wrong, see note above**); on-demand fresh assessment from the
  detail view (`startNew=on`, `publish=off`, `scan.run` permission), polled
  by the UI. Grade + report link shown in the modal/detail. **Display only —
  does not affect the PQC score** (explicit decision). Requires one-time
  `register_email()` with an organisational email; config `ssllabs.email` or
  `PQC_SSLLABS_EMAIL`.
- **`scripts/reassess_all.py`**: reassess every existing domain. Score-only
  by default (no traffic/CPU-light, reuses stored blobs, regenerates named
  findings); `--rescan` for a resource-guarded network rescan
  (`--workers`/`--sleep`/`--limit`/`--only-missing`/`--dry-run`).

#### Fix 2 — CIPHER_ENUM findings now name the ciphers to remove

`cipher_enum_findings()` appends the sorted IANA names to every finding
message (truncated at 20 with "+N more") and adds a `ciphers` list field.
Note: `extra_findings` are computed at scan time and persisted in
`findings_json` — existing assessments keep their old messages until the
domain is re-scanned (`reassess` reuses stored extras but findings are
regenerated from the stored `cipher_enum` blob, so a reassess run also
picks up the named lists).

#### Added — CAMELLIA/SEED probes

7 new entries in `TLS12_CIPHER_GROUPS` + `_OPENSSL_TO_IANA`, all
`deprecated` (non-NIST-approved): ECDHE/DHE/RSA CAMELLIA CBC variants and
SEED-SHA. Closes the visible gap vs SSL Labs on European servers.

#### Added — SSL Labs API v4 (`scanner/ssllabs_client.py`)

- **Design (v1.9.0)**: cache-only during scan runs (`fromCache=on`, maxAge
  168h) — fresh SSL Labs assessments take 60+ s and are concurrency-limited,
  so they are only triggered on demand from the detail view (`startNew=on`,
  `publish=off`) and polled by the UI (5 s → 10 s backoff, 40 attempts).
  **Superseded in v1.12.0** — see §2.12b.
- **Grade is display-only** — it does NOT feed the PQC score (decided
  2026-07-09).
- **Registration**: v4 requires a one-time registration with an
  organisational email (free-mail providers rejected). Helper:
  `python3 -c "from scanner.ssllabs_client import register_email; print(register_email('First','Last','Org','you@org.example'))"`.
  Config `ssllabs.email` (or env `PQC_SSLLABS_EMAIL`); empty = disabled.
  `app_factory.py` exposes it as `app.config["SSLLABS_EMAIL"]`.
- **Endpoints** (`app_routes.py`): `GET /api/ssllabs/<domain>` (auth +
  domain-scoping; persists summary to `domain_extra` when READY) and
  `POST /api/ssllabs/<domain>/refresh` (requires `scan.run` — it causes
  external scanning by Qualys against the target; audited as
  `ssllabs.refresh`).
- **Storage**: `domain_extra['ssllabs']` = {host, status, status_message
  (v1.12.0), grade (worst across endpoints), grades, endpoints[],
  engine_version, criteria_version, test_time, retrieved_at, report_url}.
- **Rate limits**: 429 (client cool-off) and 529 (service overload) are
  surfaced as `rate_limited`; scan-time lookups fail soft.

**Files changed:** `scanner/cipher_enum.py`, `scanner/crypto_assessor.py`,
`scanner/orchestrator.py`, `scanner/ssllabs_client.py` (new),
`data/database.py`, `app_routes.py`, `app_factory.py`, `dashboard/app.py`,
`pqc_monitor.py`, `config/config.yaml.example`,
`tests/test_ssllabs_and_cipher_detail.py` (new), `tests/test_assessor.py`, `scripts/reassess_all.py` (new).

---

### 2.10 — v1.9.1 detail

**Bug fix 1 — MX records stored as "5 SMTP.domain.com"**

MX rdata is `<priority> <exchange>`. The direct-DNS MX path
(`_resolve(domain,"MX")` → `parts[-1]`) split it, but the DNSDumpster
harvest (`record.get("host")`) and passive-DNS paths let the raw
priority-prefixed string through into `mx_hosts`, `subdomains` and
`tls_candidates[].host`.

- `scanner/dns_enumerator.py`: new `_normalise_mx_host(value)` — strips a
  leading numeric priority, lower-cases, removes the trailing dot, and
  rejects anything that is not a hostname (a lone `5`; the `.` from a
  null-MX `0 .`; hosts without a dot). Applied in the direct MX loop, the
  DNSDumpster `mx` section, and as a final guard in `_build_candidates()`
  (which also skips any candidate whose host still isn't a usable FQDN).
- `scripts/fix_mx_entries.py` (new): repairs existing `dns_enum` blobs
  in `domain_extra` in place. Cleans `mx_hosts`, `subdomains` and
  `tls_candidates[].host`, dedupes, drops unusable entries, and only
  rewrites a blob when something changed. No network, idempotent,
  `--dry-run`/`--config`/`--db`. Self-contained normaliser (no dnspython
  import) with a test asserting it agrees with the scanner's.

  UPDATE (post-1.9.1): on the production DB the malformed values were NOT in
  `dns_enum` blobs (that DB had 0 such blobs) but in the `domain`
  PRIMARY-KEY column of real rows — `5 smtp.domain.org`,
  `20 mail01.otherdomain.org`, even `primary DNS domain`. The script now
  ALSO repairs the `domain` column across all 7 domain-keyed tables
  (raw_scans, assessments, ct_queries, ct_certificates, domain_extra,
  roadmaps, domain_organisations): RENAME → normalised FQDN; MERGE (drop the
  duplicate) when a correct row already exists; DROP rows with no
  recoverable hostname. Idempotent. Run `--dry-run` first — it prints every
  rename/merge/drop before you commit.

**Bug fix 2 — SMTP with TLS reported as "no TLS"; 465/587/2525 not scanned**

Root cause: `probe_starttls()` selected the EHLO/STARTTLS upgrade with a
hardcoded `if port in (25, 587)`. Any other SMTP port fell through the
`if/elif` chain and attempted a *direct* `ctx.wrap_socket()` on a still-
plaintext socket → handshake failure → recorded as no TLS. Port 2525 was
in neither `TLS_PORTS` nor `STARTTLS_PORTS`, so it was never even probed.

- `scanner/starttls_probe.py`: dispatch by **protocol family**
  (`_PORT_PROTOCOL[port]` → smtp/imap/pop3/ldap), not port number, so
  25/587/2525 all take the SMTP path. Unknown ports now return an explicit
  `starttls_protocol_unknown_for_port:<n>` error instead of wrapping a
  plaintext socket. Greeting/EHLO parser hardened: dropped the IMAP
  `endswith("OK")` heuristic (misfired on SMTP banners), added an
  `if b"STARTTLS" not in ehlo` guard, and IMAP now reads a tagged
  multiline response.
- `scanner/service_discovery.py`: added 2525 (`submission-alt`) to
  `STARTTLS_PORTS` + new `STARTTLS_PROTOCOL` map; deduped probe ports so
  callers that already include STARTTLS ports don't double-probe. Implicit-
  TLS ports (465/993/995) stay in `TLS_PORTS` and are wrapped directly.
- `scanner/orchestrator.py`: `DEFAULT_PORTS` now includes 995;
  `_build_candidates()` MX ports are 25/587/465/2525.
- `pqc_monitor.py` + `config/config.yaml.example`: `scanning.use_starttls`
  is now actually read (was always the hardcoded default `True`); mail
  ports documented.

Verified with a mock STARTTLS server: 2525 and 587 both complete the
upgrade and report TLS 1.3.

**Files changed:** `scanner/dns_enumerator.py`, `scanner/starttls_probe.py`,
`scanner/service_discovery.py`, `scanner/orchestrator.py`, `pqc_monitor.py`,
`config/config.yaml.example`, `scripts/fix_mx_entries.py` (new),
`tests/test_mx_and_smtp.py` (new).


### 2.11 — v1.10.0 detail

**PQC detection rewritten: grade on OFFERED key-exchange groups**

#### The bug (critical — affected every scan ever performed)

`has_pqc` was decided by regex-matching PQC indicators (`mlkem`, `kyber`, …)
against the **cipher suite name** (`tls_probe._detect_pqc`,
`crypto_extractor.PQC_KEM_PATTERNS`). In TLS 1.3 the cipher suite encodes only
AEAD + hash (`TLS_AES_256_GCM_SHA384`). The key-exchange group — where ML-KEM
actually lives — is carried in the `supported_groups` / `key_share` extensions
and **never appears in the suite name**. The regex therefore could not fire for
any real server.

Consequence: **`has_pqc` was `False` for every domain in the database,
regardless of the truth.** The entire historical PQC column is uninformative —
not merely stale. Discovered because a production domain showed "not PQC" while
testssl/SSL Labs both reported `X25519MLKEM768`.

#### Design decision: offered, not negotiated

The *negotiated* group is a property of the **client-server pair** — different
browsers negotiate different groups against the same server — so it is not a
stable measure of server readiness. Grading is therefore based on the groups the
server **offers**. `pqc_grading_basis` records which basis was used
(`"offered"` = authoritative; `"negotiated"` = fallback, no group_enum data).
Since 2026-12-28 the score also takes into account whether a browser's
ClientHello gets the PQC group (§2.12g, delta 6); `has_pqc` is still "offered".

#### Why a raw ClientHello, and not the `ssl` module

There is **no way to enumerate offered groups via Python's `ssl` module** on
current interpreters. Verified on the production box (Python 3.13.5, OpenSSL
3.5.6):

| API | Status |
|-----|--------|
| `SSLSocket.group()` | **Does NOT exist in 3.13** — part of unmerged CPython proposal gh-136306. `hasattr(...) == False` |
| `SSLContext.set_ecdh_curve()` w/ group list | Accepts a group list via `SSL_CTX_set1_groups_list` only from **Python 3.14** |
| `SSLContext.set_groups()` | Unmerged proposal |

So `scanner/group_enum.py` speaks TLS 1.3 directly (RFC 8446 §4.1.4):

> For each candidate group G, send a ClientHello with
> `supported_groups = [G]` and an **EMPTY `key_share`**.
> A server that supports G cannot proceed without key material, so it replies
> with a **HelloRetryRequest naming G**. A server that does not support G sends
> a fatal alert (`handshake_failure` / `insufficient_security`).
>
> `HelloRetryRequest naming G` → **G is OFFERED**  ·  `fatal alert` → not offered

The handshake is **never completed**, so **no local ML-KEM implementation is
needed**. This is stack-independent — it kept working correctly even while our
assumptions about the interpreter were wrong, which is precisely why it was
chosen over any `ssl`-module approach.

Cost: one TCP connection per candidate group (~15/domain), on top of cipher enum.

**STARTTLS (delta 09).** Hosts with no direct-TLS service are enumerated over
SMTP (25 > 587 > 2525), IMAP 143 or POP3 110 STARTTLS
(`enumerate_groups(..., starttls="smtp")`; the plaintext upgrade is
`starttls_probe.starttls_upgrade()`, shared with `probe_starttls`). Mail servers
rate-limit connections, so this path enumerates in **server preference order**:
offer all remaining groups with an empty key_share, record the group the HRR
selects, drop it, repeat until an alert. That is offered + 1 sessions (8 against a
default OpenSSL 3.0 server, vs 15). `offered_groups` is then in server preference
order, and the blob has `starttls: "smtp"`.

#### Soundness control (GREASE)

`group_enum.probe_negative_control()` probes RFC 8701 GREASE codepoints
(`0x0A0A`, `0xDADA`) which **no conformant server may ever select**. If the
enumerator reports one as "offered", it is producing false positives and every
result is suspect. This is **host-independent** — unlike a "known-classical
host" baseline, which is unreliable because any public host can sit behind a
PQC-enabled CDN (`example.com` resolves to a Cloudflare edge and duly offers
Cloudflare's PQC groups — this caused a spurious FAIL during development).

The self-test runs this gate before anything else. **If it trips, ignore the
rest of the output.**

#### Validation

`scripts/pqc_selftest.py` — standalone, not wired into startup. Exercises the
real scanner path against reference hosts and cross-checks against **testssl.sh**.

- **testssl, not sslscan.** testssl reports `KEMs offered: MLKEM1024
  X25519MLKEM768` — the offered set, the exact property we grade on. **sslscan
  (2.1.5) reports only `Server Key Exchange Group(s)` — the NEGOTIATED group** —
  so it structurally cannot corroborate offered groups and will look like a false
  negative. Wrong instrument, at any OpenSSL version.
- testssl must be a **full checkout** (needs its `etc/` data files). Installed at
  `/opt/testssl/`; honours `$PQC_TESTSSL`.
- testssl scans **every A record** by default (why `google.com` timed out at
  130 s). Flags used: `--ip one --nodns min --warnings batch --quiet --color 0`,
  with a separate `--testssl-timeout` (default 300 s).

Verified: our probe returned `[X25519MLKEM768, MLKEM1024]` for `www.google.com`,
an **exact match** with testssl's `KEMs offered`.

#### Performance fix (found while backfilling 5 094 domains)

`get_latest_domain_extra()` filters `WHERE domain=?`, but the only index led with
`run_id` — **wrong leading column, so SQLite did a full table scan on every
call** (`EXPLAIN QUERY PLAN` → `SCAN domain_extra`). At 5 094 domains × 30 runs
this was ~31 ms/domain → **~2.6 minutes of silent grinding** before the first log
line.

- New index `idx_domain_extra_domain ON domain_extra(domain, data_type,
  recorded_at)` — created automatically via `CREATE INDEX IF NOT EXISTS` at DB
  init, **no migration step**. Expect a one-off pause while SQLite builds it.
- New bulk helpers `domains_with_successful_extra()` / `latest_extra_bulk()` —
  one query instead of one per domain.
- **This index was pre-existing debt**, not introduced here: the score-only
  reassess path and the dashboard domain-detail view were also full-scanning.
  Both should be noticeably faster now.

#### Reading the logs

- `Group enum host:443: 0 offered (none) — PQC: no` — usually means the host
  **does not support TLS 1.3** (our ClientHello offers TLS 1.3 only, so a
  TLS 1.2-only server rejects every probe). `has_pqc=False` is correct here;
  the wording is just terse.
- `pqc_grading_basis: "negotiated"` on a row means it has **no group_enum data**
  and its PQC status should not be trusted.

**Files changed:** `scanner/group_enum.py` (new), `scanner/tls_probe.py`,
`scanner/cipher_enum.py`, `scanner/crypto_assessor.py`, `scanner/orchestrator.py`,
`dashboard/app.py`, `data/database.py`, `scripts/reassess_all.py`,
`scripts/pqc_selftest.py` (new).

---

### 2.12 — v1.11.0 detail (delivered 2026-07-29/31, released as tag `v1.11.0`)

Four independently-deployable changes were delivered across these sessions as
ready-to-deploy zips + conventional-commit messages, and all shipped together in
**v1.11.0** (the earlier drafts of this section proposed v1.11.0/v1.12.0 — that
split was not used).

- **Schedule coverage audit + monthly auto-schedule** (v1.11.0).
  New `scheduler/schedule_audit.py` (logic) + `scripts/schedule_audit.py` (CLI).
  Reports which assessed domains are in no enabled schedule and can create/
  refresh ONE auto-managed monthly schedule (`--create-monthly`, default 30d,
  `--interval-days` overrides). Idempotent/cron-safe; decoupled from
  APScheduler (writes tables directly). **`level=na` (no-service) domains are
  excluded by default** — scanning them is the worst-case unit of work
  (~13 timeout-bound connects); `--include-na` opts them back in. Selection is
  by *current* latest level, so na→service domains reconcile in and vice-versa.
  No live reload: after a write, restart `pqc-monitor-scheduler`.
  **Superseded in v1.12.0:** `--create-monthly` now manages three auto
  schedules and the daemon re-reads schedules every minute (§2.12b).

- **Dashboard shows TLS-serving ports** (v1.11.0). `app_routes.py`
  `api_domain_detail` now returns `tls_ports` (from the latest run's successful
  probes, not the truncated `scans[:5]`; since delta 06 the latest run that
  *probed* the domain, see §8.8 #7); `dashboard/app.py` renders a
  "TLS ports" line in the summary box and "TLS-serving ports" in the drill-down.
  `_PORT_SERVICE` labels direct-TLS + STARTTLS ports; unknown → "port N".

- **User management Phase 1 — self-service password reset + auth hardening**
  (v1.11.0). See `HANDOVER_user_mgmt.md` for the full spec. Summary:
  optional SMTP mailer (`auth/mailer.py`; local MTA or authenticated relay);
  public `/forgot` + `/reset/<token>` (single-use, hashed, expiring tokens;
  generic responses; per-IP rate limit); **session invalidation on password
  change** via `users.session_epoch`; `users.must_change_password` + forced-
  change flow; **app-wide CSRF** (`auth/csrf.py` — form synchronizer token +
  same-origin guard for the JSON API, skipped under TESTING); email-format
  validation; constant-time auth for unknown users; `secret_key` hard-fails in
  production instead of a silent random fallback. **Schema migration v18**
  (see numbering note below). 95/95 existing auth tests pass.

- **Mail follow-up** (v1.11.0). `scripts/mail_selftest.py` verifies relay
  credentials from the shell, and `relay_password` now supports config-or-env
  (`PQC_MAIL_PASSWORD` overrides `mail.relay_password`), matching the other API
  keys.

> **Test gap (open):** the Phase 1 commit message announced new unit and Flask
> integration tests for token lifecycle, mailer transports, CSRF block/allow,
> session-kill and `must_change`. Those tests are **not in `tests/`** on `main`;
> only the 95 pre-existing auth tests cover this area. Add them before Phase 2
> touches the login flow.

> **Migration numbering:** the auth reset feature consumed **schema v18**
> (`password_reset_tokens`, `users.must_change_password`, `users.session_epoch`).
> The §10 backlog previously earmarked v18 for T1-2 (geography on domain lists)
> — that and any other pending schema change must use the **next free version**.
> v19 is the login throttling (§8.9 S4); Phase 2 (2FA) is planned for **v20**.

### 2.12a — v1.12.0: domain detail screen and dashboard loading (2026-09-19)

Frontend-only change (`dashboard/app.py`) plus a small login-page script
(`auth/auth_routes.py`). No schema change and no new API routes.

- **New `view-domain`** replaces three older pieces: the inline `#domain-detail`
  panel under the dashboard table, the `view-domain-full` drill-down ("Full TLS
  Details →") and the Roadmap tab's `#rm-domain-detail` drawer. One screen per
  domain with four sections: Summary, Findings & Recommendations (sorted by
  severity, with a count per severity), TLS Details (`renderDomainFull()`, now
  rendered inline) and Migration Action Plan (`/api/roadmap/domain/<d>`).
- **Routing:** the view is driven by `location.hash` = `#domain/<name>[/<section>]`,
  where section is one of `summary|findings|tls|plan`. Opening a domain pushes a
  history entry. Choosing another domain inside the view uses replaceState, so
  browser Back always returns to the tab it came from (Dashboard or Roadmap).
  That tab is restored without reloading, so filters, sort and scroll position
  are kept. Clicking a nav tab while in the view clears the hash (`_dvLeave()`
  in `showView`).
- **Domain switcher:** an `<input list>` backed by a `<datalist>` built from
  `/api/assessments` (already scoped to the user, cached for 60 s). The user can
  enter an exact name or any unique substring. **No-TLS (`level=na`) domains
  are excluded** from the list and from the name match.
- **Deep links:** `/app/#domain/example.com` can be bookmarked. The login page
  copies `location.hash` onto the form action so the fragment survives the
  post-login 302. The server never sees the fragment.
- Stale async renders are dropped through `_dvRenderToken`. The SSL Labs poll
  timer is cleared on every domain change or exit. Content from the findings
  and the action plan now goes through `esc()`, and table links pass the
  domain through `data-domain` instead of string-building it into `onclick`.
- **Dashboard loading state (fix).** The table's initial HTML was the
  empty-state message "No scan data yet. Run a scan first.", and
  `loadAssessments()` replaced it only after `/api/assessments` and
  `/api/organisations` both returned — so on a large estate the empty-state
  message showed for the whole load. It now shows "Loading assessments…"; a
  non-200 or non-array response shows an error row with a Retry link (it used
  to render as "No assessment data"); a load token (`_assessLoadToken`) drops
  out-of-order responses (Refresh vs a run's "View").
- Known, not caused by this change: the header nav bar overflows horizontally
  below ~600 px width.

### 2.12b — v1.12.0: scheduler, no-TLS rescan, SSL Labs sweep (2026-09-19)

**Diagnosis (from production data, 2026-09-19)**
- Schedule #1 (created 07-29, `next_run` 08-28) fired on **09-04 06:38:17**,
  30 days after a scheduler process start. APScheduler's `IntervalTrigger`
  counted from process start and ignored `next_run`, which was never updated.
  The unit's `Requires=pqc-monitor-web` restarted the scheduler on every web
  deploy, so with deploys less than 30 days apart the monthly job would never
  fire. Two restarts on 09-19 pushed it to 10-19. Schedules were also read
  only at daemon start.
- The auto list covered 3,168 of 5,248 assessed domains: 2,046 no-TLS
  (excluded by design) and 34 serviceable domains added or changed after the
  list was built on 07-29 (the list was a snapshot).
- Scheduled runs were indistinguishable from manual CLI runs in Scan History
  (empty sector, no notes).
- SSL Labs: `analyze?fromCache=on` **starts** an assessment on a cache miss
  (verified: `IN_PROGRESS`). The inline lookup asked Qualys for one per domain
  and got HTTP 429 for 2,915 of 3,168 (journal: `SSL Labs rate-limited (429)`
  × 2,915 on 09-04). Only 141 domains ever had a report.
- Certificates with IP-address SANs failed with
  `IPv4Address is not JSON serializable` (2 occurrences since July), dropping
  that domain's whole result.

**Design**
- `scheduler/scan_scheduler.py`: no APScheduler. A ticker thread (60 s) reads
  `scheduled_scans` and starts enabled rows with `next_run <= now`. On finish:
  `last_run = now`, `next_run = start + interval`. A shutdown mid-run leaves
  `next_run` unchanged, so the job re-runs on start. Scan jobs are serialised
  by a lock; the SSL Labs sweep runs alongside. On start: runs left `running`
  with notes `scheduled:%` are marked `interrupted`, and stale `next_run`
  (`last_run >= next_run`) is repaired to `last_run + interval`
  (`schedule_audit.repair_stale_next_run`, also called by `--create-monthly`).
  A row with `next_run` NULL gets `now + interval` (never fires immediately).
  Constructing `ScanScheduler` has no side effects (the web app uses it only to
  list/add schedules).
- Scheduled runs carry `scan_runs.notes = "scheduled:#<id> <name>"`
  (`orchestrator.scan_domains(notes=…)`).
- Job kind is in `config_json.kind`: `scan` (default) or `ssllabs_sweep`.
  Auto scans carry `config_json.auto` = `serviceable` or `na_resolvable`;
  row #1 predates the key and is recognised by name, then tagged by
  `--create-monthly`. `reconcile_auto_list()` rebuilds the list before each
  auto run.
- **DNS status** (`scanner/dns_status.py`): status is `resolvable`,
  `nxdomain`, `no_address` or `dns_error` (A, then AAAA, one retry on
  errors), stored as `domain_extra.data_type='dns_status'` under the domain's
  latest run with `status`, `label`, `since`, `checked_at`, `addresses` (≤4)
  and `previous_status`. `since` is carried forward while the status is
  unchanged. Unresolvable = `nxdomain` or `no_address`. Only `resolvable`
  domains are rescanned. `dns_error` domains are neither scanned nor marked.
  Unresolvable names are re-checked (DNS only) every cycle and rejoin the
  rescan if they resolve again. **No migration: v19 stays reserved for
  TOTP.** A new index `idx_domain_extra_type(data_type, recorded_at)` is
  created in `_init_schema` (same pattern as `idx_domain_extra_domain`).
- **SSL Labs sweep** (`scanner/ssllabs_sweep.py`). Targets: latest level is
  not `na` and the latest run had a successful handshake on 443, minus
  domains with an `ssllabs` record newer than `sweep_max_age_days` (default
  6). Concurrency is `min(sweep_concurrency (6), maxAssessments -
  currentAssessments - 1)`; starts are spaced by `newAssessmentCoolOff`.
  - First call per host: `fromCache=on&maxAge=<h>` (READY → stored at once;
    otherwise it has started an assessment and is polled). Never `startNew`.
  - 429: global pause of 60 s, doubling up to 10 min; concurrency drops by 1;
    the domain is re-queued.
  - 529/503: 15 min pause.
  - 401/403/441: abort.
  - Network errors: 3 attempts per host.
  - Polls every 15 s, with a 20 min cap per host.
  - READY and ERROR results are stored under the latest run, the same place
    the UI refresh uses; ERROR records (`status_message`) prevent retrying
    untestable hosts until the next sweep.
  - Progress logged every 50 hosts; summary on finish. An interrupted sweep
    resumes (fresh records are skipped).
  - The inline lookup is removed from `orchestrator._scan_domain`.
  - Throughput at concurrency 6: ~200–250 hosts/hour (~13 h for 3,168).
- Auto schedules (`ensure_auto_schedules`, run by
  `scripts/schedule_audit.py --create-monthly`):
  - `All Domains — monthly (auto)`, 30 d
  - `No-TLS Domains — monthly rescan (auto)`, 30 d, first run now + 1 d
  - `SSL Labs sweep — weekly (auto)`, 7 d, first run now + 10 min, no list
- **CLI**: `pqc_monitor.py ssllabs-sweep [--dry-run] [--limit N]
  [--concurrency N] [--max-age-days D] [--domain X …]`;
  `list-schedules` shows the job kind; `scheduler-daemon` prints each
  schedule's next run at start. `scripts/schedule_audit.py` gained
  `--refresh-dns`, `--no-ssllabs`, `--sweep-interval-days`, reports no-TLS
  coverage and unresolvable counts, and flags schedules overdue by > 1 day.
- **Config** (`ssllabs:` section): `sweep_concurrency` (6),
  `sweep_max_age_days` (6).
- UI: "No DNS" label and tooltip for unresolvable no-TLS domains; "N not in
  DNS" on the No TLS card; DNS line in the domain view; SSL Labs error
  state ("assessment failed — <reason>"); Scan History Source (Scheduled
  #id / reassess-all / manual) and Domains columns.
- API: `/api/summary` adds `unresolvable_count`; `/api/assessments` adds
  `dns_status` / `dns_since` to no-TLS rows; `/api/domain` (`app_routes.py`)
  now also returns `group_enum` (it was missing, so production never showed
  offered groups) and `dns_status`.
- **Fixes**: SAN values stringified in `tls_probe._parse_certificate()` and
  `chain_validator._parse_cert_node()`; `save_scan_result()` writes
  `raw_json` with `default=str` as a backstop.
- systemd: scheduler `Requires=` → `Wants=` pqc-monitor-web.
  `deploy.sh`: `scheduler/` added to `WEB_TRIGGERS` (the web app imports
  `scheduler.schedule_audit` / `ScanScheduler`).
- Tests: `tests/test_scheduler_sweep_dns.py` (30).

**Deploy steps**
1. Deploy the code (web and scheduler both restart).
2. Install the updated unit: `sudo cp systemd/pqc-monitor-scheduler.service
   /etc/systemd/system/ && sudo systemctl daemon-reload && sudo systemctl
   restart pqc-monitor-scheduler`. `deploy.sh` does not sync units.
3. `sudo -u pqcmonitor .venv/bin/python3 scripts/schedule_audit.py
   --create-monthly --refresh-dns`. This checks DNS for all ~2,000 no-TLS
   names (a few minutes), creates the no-TLS and SSL Labs schedules, and
   repairs #1's `next_run` to 2026-10-04.
4. Confirm: `journalctl -u pqc-monitor-scheduler` lists 3 schedules with
   `next run`. The sweep starts about 10 min later; watch for
   `SSL Labs sweep progress` lines.

**Status / open (2026-09-19):** deployed and confirmed working; further
debugging continues in a separate session. To review after the first weekly
sweep: the `SSL Labs sweep … finished` summary (ready / error / timeout /
429 counts) — tune `sweep_concurrency` from it. After the first no-TLS
rescan: DNS status counts and how many no-TLS domains gained a service.

### 2.12c — v1.12.0: time-based Trends (2026-09-19)

**Problem.** The Trends tab plotted one point per `scan_run` on a category
axis: runs minutes apart and months apart were spaced equally, and partial
runs (one-domain rescans, ad-hoc batches) were averaged as if they were the
whole portfolio (average swinging 0–78, PQC count dropping to 0 between
monthly sweeps). `/app/api/trends` was also not RBAC-scoped.

**Design** (`data/trends.py`, pure functions, unit-tested)
- Calendar buckets in UTC: day / week (ISO, Monday) / month / quarter.
- Auto granularity: start from the fastest enabled *scan* schedule (SSL Labs
  sweeps excluded), then go finer/coarser to get 8–90 points over the range.
  Manual override capped at 1000 points. Range presets 30d…730d / all.
- **Snapshot** (default): each domain's latest assessment carried forward to
  the end of the bucket; stale after 3 × the longest scan interval (clamped
  7–400 d; 90 d for monthly). **Activity**: only assessments made in the
  bucket (latest per domain).
- Per bucket: monitored, scored, na, level counts, avg_score (na excluded),
  pqc, pqc_pct (of TLS-serving domains), assessed, new_domains, stale.
- Frontend: linear epoch-ms x axis with calendar ticks (no Chart.js date
  adapter, no extra CDN); score + domains on a second axis; readiness levels
  as % share (toggle counts) incl. No-TLS; PQC adoption % + count.
- Scope selector: all visible / community / organisation, validated
  server-side (`_trend_scope()`; 403 outside the user's assignments).

**Endpoints:** `/api/trends`, `/api/trends/scopes`, `/api/trends/domains`
(see §6).

**Performance on the production VM — lessons**
- A free worker answers a trends request in ~0.4 s; the 4–5 s first seen
  were requests queued behind `/api/assessments` on the 2 sync workers. The
  Trends tab no longer calls `/api/assessments`, and the domain picker
  request is sent only after the trends response.
- Result cache per worker (LRU 64, TTL 300 s) keyed on
  `get_assessments_version()` = `COUNT(*), MAX(id)`. **Never** add an
  unindexed aggregate there: `MAX(assessed_at)` full-scanned the table
  (with `findings_json`) on every request and caused nginx 504s. A test
  checks the query plan.
- Covering index `idx_assessments_trend(domain, assessed_at, score, level,
  has_pqc)` keeps trend reads off the table rows. Created once by
  `scripts/add_trend_index.py`; not in `_init_schema()` on purpose (building
  it takes the write lock, and 2 workers + scheduler starting together would
  hit "database is locked").

**Deploy steps**
1. Deploy the code (web restarts).
2. Once per database, with services stopped:
   ```bash
   sudo systemctl stop pqc-monitor.target
   sudo -u pqcmonitor /opt/pqc-monitor/.venv/bin/python \
        /opt/pqc-monitor/scripts/add_trend_index.py --db /var/lib/pqc-monitor/pqc_monitor.db
   sudo systemctl start pqc-monitor.target
   ```
   Output must show `USING COVERING INDEX idx_assessments_trend`.
3. Check nginx timings (`apm_cf` log format): trends requests well under 1 s,
   repeats `cached=true` in the JSON `meta`.

**Production front end (recorded 2026-09-19).** Published through a
Cloudflare Tunnel (`cloudflared` → nginx on localhost, plain HTTP). nginx
therefore sees `::1`; real client IP needs `set_real_ip_from 127.0.0.1;
set_real_ip_from ::1; real_ip_header CF-Connecting-IP;` and `$ssl_*`
variables are empty. Access log uses the `apm_cf` format (request_time,
upstream timings, cf_ray, request id).

### 2.12d — v1.13.0: CBOM export per organisation (2026-10-16)

**Goal.** An organisation can take its cryptographic inventory out of
PQC-Monitor and load it into its own tools. The format is a CycloneDX
*Cryptography Bill of Materials*: the CBOM model that IBM/CBOM upstreamed
into CycloneDX 1.6, as described in the OWASP *Authoritative Guide to CBOM*
(2nd ed., CycloneDX 1.7). It is generated for **one organisation at a time**.
There is deliberately no export of all organisations.

**Spec version.** 1.6 is the default. CBOMkit-coeus (the viewer) reads
the 1.6 relation fields: `signatureAlgorithmRef`, `subjectPublicKeyRef`,
`algorithmRef` and `cryptoRefArray`. cyclonedx-core-java
(Dependency-Track, CBOMkit) and cyclonedx-python-lib also read 1.6.
`?spec=1.7` adds certificate `serialNumber`, `fingerprint`,
`certificateState`, `certificateExtensions` (SAN, basicConstraints) and
`relatedCryptographicAssets`, plus `algorithmFamily` and `ellipticCurve` from
the CycloneDX cryptography registry. Fields deprecated in 1.7 are not
emitted in 1.7. Verified for both versions: JSON-schema strict validation
with cyclonedx-python-lib and @cyclonedx/cyclonedx-library (ajv), and
deserialisation with cyclonedx-python-lib. The CBOMkit viewer source was
checked to confirm it reads these relation fields.

**Model** (`reports/cbom.py`, module docstring):

| CycloneDX element | Content |
|---|---|
| `metadata.component` | `platform` "<org> — internet-facing services", `bom-ref org/<id>`; supplier = organisation; `lifecycles: discovery`; org/scope counts as `pqc-monitor:*` properties |
| `services[]` | one per domain (`service/<host>`); `endpoints` = URIs of ports that completed a handshake (`https://h:443`, `smtp://h:25` for STARTTLS, …); score, level, has-pqc, grading basis, offered/PQC groups, CDN, SSL Labs grade, HSTS/DANE/DNSSEC, finding counts as properties. No-TLS (`level=na`, with `dns-status`) and not-yet-assessed domains have no endpoints |
| `protocol` | one per endpoint and TLS version (`crypto/protocol/tls1.3@h:443`): cipher suites with algorithm refs and IANA code points (two-byte form `["0x13","0x01"]`, as in the schema example), offered TLS 1.3 groups in `cryptoRefArray` (1.6) / `relatedCryptographicAssets` and `tlsGroups` (1.7), `pqc-monitor:pqc-key-exchange` = offered / not offered / unknown, `cipher-suites-source` = enumerated / negotiated / server-preferred |
| `algorithm` | deduplicated (`crypto/algorithm/<name>`); names follow cryptography-defs patterns (`AES-128-GCM`, `ECDH-P-256`, `RSA-PKCS1-1.5-SHA-256`, `ML-KEM-768`, …); `nistQuantumSecurityLevel`, `classicalSecurityLevel`, OIDs. Hybrid TLS groups are `kem` components that depend on their parts (X25519MLKEM768 → ML-KEM-768 + x25519) |
| `certificate` | `crypto/certificate/sha256:<fp>`; leaf per endpoint, CA chain from the `chain` blob (issuer linked through dependencies), valid CT-log certificates (≤ 20 per domain, crt.sh URL by id or SHA-256 as occurrence). The same fingerprint seen in several places merges into one component (role/source properties) |
| `related-crypto-material` | public key of each certificate (size, state, algorithm ref) |
| `evidence.occurrences` | every endpoint / crt.sh entry where the asset was seen (`additionalContext` says how) |
| `dependencies` | org → services → protocols + leaf certs → algorithms / keys / issuer cert; every node declared |
| `annotations` | one per PQC-Monitor finding on the domain's service (severity, category, guideline, message, recommendation) |
| `compositions` | `incomplete`: only externally observable crypto |

**Data source.** The source is the newest assessment per domain, together with
the raw scans of the newest run that *actually probed* the domain
(`latest_network_scans_for`), not those of the newest assessment's run. A
score-only reassessment writes a run that has no raw scans. Enrichment data
is the newest blob per type (`chain`, `cipher_enum`, `group_enum`, `cdn`,
`ssllabs`, `dns_status`). Assessment names are matched exactly, with a
case-insensitive fallback, because domains are not normalised on write.
Domains in the org list with no assessment become "not assessed" services.

**Performance (small VM).** Four new `Database` readers
(`latest_assessments_for`, `latest_network_scans_for`, `latest_extra_for`,
`ct_certificates_for`) do one indexed seek per domain inside one connection.
`+run_id` keeps the planner on `idx_raw_scans_domain`, and
`idx_domain_extra_domain` serves `(domain, data_type)`. The only scan is the
case-insensitive fallback, which is index-only on `idx_assessments_domain`.
Measured: 500 domains × 10 runs in about 0.5 s, producing a 6 MB file.

**RBAC.** The new permission `cbom.export` is granted to all three roles; `_cbom_scope()` in
`app_routes.py` applies it:
- admin: any org, all domains.
- community_manager: orgs in `_allowed_org_ids()` (communities + direct), all
  domains. Those domains are already visible to them, because
  `get_user_domains()` includes the community path.
- analyst: directly assigned orgs only (`user.org_ids`), intersected with
  `get_user_domains()`; the scope note in the CBOM says so if restricted.
  Unknown and foreign org ids both return 403.
Every export is audited: `cbom.export`, resource `org:<id>`, detail with
spec/domain/component counts and flags.

**UI.** The Dashboard has a "⬇ CBOM" button and a "CycloneDX 1.6/1.7"
selector next to the organisation filter. The button is disabled until an
organisation is selected. The Group Report has a new CBOM column with one
button per organisation row (it uses the version chosen on the Dashboard).
Admin → Organisations has a "⬇ CBOM" link that exports 1.6. Downloads go to
`/app/api/...` directly with `window.location`; they are not `fetch()` calls,
so no path rewrite is needed. `/api/organisations` now returns community
orgs to community managers, and `domains`/`domain_count` to non-admins. This
also fixes the region and country filters for non-admins, which did nothing
before.

**Known limits** (from the scanner, not the exporter):
- chain-of-trust certificates appear for domains scanned after delta 07
  (§8.8 item 4);
- TLS 1.3 suites in `cipher_enum` blobs written before delta 10 are the
  server-preferred suite only (`cipher-suites-source = server-preferred`); newer
  blobs carry `tls13_enumerated: true` and every accepted suite (§8.8 item 9);
- offered groups and full cipher lists exist for one port per domain: the
  primary direct-TLS port since delta 08 (443 before), or offered groups over
  STARTTLS for mail-only hosts since delta 09 (§8.8 item 5). Other ports carry
  the negotiated suite only;
- EC curves are inferred from the key size (P-256/384/521) for certificates
  scanned before delta 12, which stored no curve name. The property
  `curve-inferred-from-key-size` marks this case. Since delta 12, probe and chain
  certificates carry `key_curve`, and leaf certificates carry full subject and
  issuer DNs. CT certificates always carried the real curve.

**Files:** `reports/cbom.py` (new), `data/database.py`, `app_routes.py`,
`auth/models.py`, `dashboard/app.py`, `admin/routes.py`, `pqc_monitor.py`,
`tests/test_cbom.py` (new, 42 tests), `requirements-dev.txt` (new),
`CHANGELOG.md`, `README.md`, `HANDOVER.md`, `docs/PQC-Monitor-USER_MANUAL.md`.
No schema change. No new runtime dependency. `deploy.sh` already triggers a
web restart on `reports/`, `data/`, `auth/`, `admin/` and `dashboard/`.

**Deploy / verify**
1. Deploy (web restarts; scheduler restarts because `data/` changed).
2. As admin: Dashboard → pick an organisation → ⬇ CBOM. Check that
   `audit_log` has a `cbom.export` row.
3. Optional: drop the file into CBOMkit-coeus, or run
   `cyclonedx-cli validate --input-file <file>`.
4. CLI: `sudo -u pqcmonitor .venv/bin/python pqc_monitor.py --config
   /etc/pqc-monitor/config.yaml cbom --org <id> -o /tmp/org.cdx.json`.

### 2.12e — v1.13.0: algorithm search over the CBOM (2026-12-03, ported 2026-12-28)

**Why.** When a classical algorithm, curve, key size or hash is deprecated or
broken, operators need the list of services that use it. The per-organisation
CBOM (§2.12d) already holds every observed algorithm with the places it was
seen (`evidence.occurrences`), so the search is a filter over it — no new
data, no schema change.

**Design** (`reports/algo_search.py`)
- `search_org()` builds the org's CBOM (`include_findings=False`,
  `include_no_tls=False`) and filters algorithm components with
  `AlgorithmMatcher`: dotted OID → exact OID match; other terms →
  case-insensitive name fragment, or whole name with `exact`. Terms are
  validated (max 10, ≤ 64 chars, `[A-Za-z0-9 ._+-/()]`; no regex, so no ReDoS;
  rejected input is not echoed).
- One row per (algorithm, occurrence, domain). `crt.sh` occurrences are tied
  to domains through the certificate property `pqc-monitor:ct:domain`.
  `direct_use = no` when every context label is `part of …`.
- `inventory()` gives every algorithm with endpoint/domain/CT counts (the
  Algorithms tab's chips).
- CSV via `rows_to_csv()`, cells through `report_generator.csv_safe()` (§8.9 S2.8).
- UI values all go through `esc()`; the domain link passes the name in
  `data-domain` (§8.9 rules, `tests/test_ui_handlers.py`).
- CBOM change: certificate key/signature occurrences now carry the
  certificate's role (`server certificate: signature`, `certificate chain
  (root): key algorithm`, `CT log entry: …`), and go through
  `_Builder.algorithm()` so a signature's hash gets a `part of …` occurrence
  (a SHA-1 search by OID now finds SHA-1-signed certificates).
- CT certificates from Cert Spotter or ctlogs.dev have no crt.sh id; delta 29
  locates them as `https://crt.sh/?q=<sha256>`, and the search maps that
  location to the domain like a crt.sh id (`tests/test_algo_search.py`
  `TestCTWithoutCrtShId`).

**Access.** Same permission and scope as the CBOM export (`cbom.export`,
`_cbom_scope()`), one organisation per request. The CLI `--all-orgs` builds
one CBOM at a time and streams CSV rows, so memory stays bounded.

**Cost.** One request = one CBOM build for one org (the same work as a CBOM
download). Nothing is cached; nothing is run on page load except the
inventory of the selected org.

**Files:** `reports/algo_search.py` (new), `reports/cbom.py`,
`app_routes.py`, `dashboard/app.py`, `pqc_monitor.py` (`algo-search`;
`_resolve_org()` shared with `cbom`), `tests/test_algo_search.py` (new),
`docs/CBOM-algorithm-search.md` (new), `CHANGELOG.md`, `README.md`,
`HANDOVER.md`.

**Deploy / verify**
1. Deploy (web and scheduler restart).
   If the earlier build of this feature (made on `6cb7589`, 2026-12-03) is
   deployed, this commit replaces it.
2. Dashboard → **Algorithms** → pick an organisation → click `RSA-2048` in
   the inventory → rows appear → ⬇ CSV. `audit_log` has `algo.search` rows.
3. CLI: `sudo -u pqcmonitor .venv/bin/python pqc_monitor.py --config
   /etc/pqc-monitor/config.yaml algo-search --org <id> -m SHA-1 -o -`.

### 2.12f — v1.13.0: TLS 1.2 ECDHE curve enumeration (2026-12-03, ported 2026-12-28)

**Gap.** `group_enum` probes TLS 1.3 only. For TLS 1.2 the curve is not in
the suite name and the `ssl` module cannot report it (3.13), so the CBOM
showed `ECDHE` without a curve, and a search for e.g. P-256
(`docs/CBOM-algorithm-search.md`) missed every TLS 1.2-only server.

**Design** (`scanner/group_enum.py`, `enumerate_tls12_groups()`)
- Raw TLS 1.2 ClientHello (no `supported_versions`): ECDHE suites only (RSA
  and ECDSA auth, incl. CAMELLIA/ARIA/3DES/RC4 for legacy stacks),
  `ec_point_formats`, `signature_algorithms`, `renegotiation_info`, SNI.
- Probe 1 offers all 9 curves → alert = no TLS 1.2 ECDHE (`success`,
  nothing offered); ServerKeyExchange → preferred curve; no answer →
  `success=False`. Then one probe per remaining curve with
  `supported_groups=[G]`: SKE naming G = accepted; alert = not accepted.
  The flight is read up to ServerKeyExchange with `_recv_record()` (per
  record: size cap and deadline, §8.9 delta 25), across records within one
  overall deadline of 2 × timeout and 128 KB; the handshake is never
  completed. Connections go through `_connect()` → `net.create_connection()`,
  so non-public addresses are refused unless `scanning.allow_private_addresses`
  (§8.9 delta 26). `_build_client_hello()` (TLS 1.3) is unchanged.
- ECDSA-only servers (probe 1 chose an ECDSA suite) may refuse G only
  because their certificate curve is missing (RFC 8422 §5.1; OpenSSL does
  this). One extra probe with the curve list reversed tells whether the
  server follows the client's order; a refused G is retried as
  `[G, all others]`: G chosen → accepted; another curve → not accepted
  (client order) or *inconclusive* (server order).
- Result `Tls12GroupResult` → `domain_extra['tls12_groups']`: `success`,
  `error`, `ecdhe_supported`, `preferred_group`, `offered_groups`,
  `unsupported_groups`, `inconclusive_groups`.
- Orchestrator step 4d, after `group_enum`, on the primary direct-TLS port
  (`select_primary_port()`), only when `_may_offer_tls12_ecdhe(enum_result)`:
  false only if cipher enumeration succeeded and accepted no TLS 1.2 ECDHE
  suite. STARTTLS-only hosts are skipped: mail servers rate-limit, and up to
  18 sessions per host is too many (a preference-order variant, as for
  `group_enum` over STARTTLS, would be a follow-up). Config key
  `tls12_group_enum` (default on; like the other scan-step flags it is not
  read from `config.yaml`).
- **Not scored.** The assessor and `scanner/reassess.py` do not read it; no
  score drift. A finding for weak curves (`secp224r1`) is a possible follow-up.
- CBOM: `EXTRA_TYPES` + `tls12_groups`; `_endpoints()` adds `groups12`;
  the TLS 1.2 protocol gets `offered TLS 1.2 ECDHE group` occurrences; the
  service gets `pqc-monitor:tls12-ecdhe-groups`. `_TLS_GROUPS` gains
  `secp224r1` and brainpool P256r1/P384r1/P512r1; `_CURVES` gains the
  brainpool curves (RFC 5639 OIDs; 1.7 `brainpool/…`).

**Cost.** Up to 9 connections per domain with TLS 1.2 ECDHE (up to ~18 on
ECDSA-only servers), each reading the certificate chain (a few KB). None for
domains whose cipher enumeration shows no TLS 1.2 ECDHE suite.

**Verified** against local `openssl s_server` (OpenSSL 3.0): RSA and ECDSA
certs, server and client curve order, brainpool, TLS 1.3-only, no-ECDHE —
all correct, before and after the port; end-to-end through
`ScanOrchestrator` on a TLS 1.2-only server. Not yet run against internet
hosts: cross-check a few with testssl.sh (its forward-secrecy section lists
the elliptic curves offered).

**Files:** `scanner/group_enum.py`, `scanner/orchestrator.py`,
`reports/cbom.py`, `scripts/audit_db_consistency.py` (also adds the missing
`group_enum`/`dns_status` known types), `tests/test_tls12_groups.py` (new,
16 tests, fake TLS 1.2 server on 127.0.0.1 with `net.set_allow_private`), `docs/CBOM-algorithm-search.md`,
`CHANGELOG.md`, `HANDOVER.md`. No schema change.

**Deploy / verify**
1. Deploy after the algorithm-search delta (both restart web and scheduler).
2. Data appears as domains are rescanned (monthly schedule). For a quick
   check: `scripts/reassess_all.py --rescan --limit 5 --workers 1`, then
   `SELECT domain, json_extract(json_data,'$.offered_groups') FROM
   domain_extra WHERE data_type='tls12_groups' ORDER BY recorded_at DESC LIMIT 5;`
3. Algorithms tab → search `1.2.840.10045.3.1.7`: TLS 1.2-only servers now
   show `ECDH-P-256` with `offered TLS 1.2 ECDHE group`.

### 2.12g — v1.13.0: fixes from a comparison with testssl.sh and SSL Labs (2026-12-28)

PQC-Monitor's results for a production domain were compared with testssl.sh 3.2
and SSL Labs on 2026-12-28. Each difference is fixed in its own delta (3–6, after
the TLS 1.2 curve delta). Rule: live sites used for testing are never named in
code, comments, tests, documentation or commits; describe what was observed in
general terms.

- **Groups (delta 3).** During testing, some servers listed `ffdhe4096` first in
  their group order; `GROUPS` stopped at `ffdhe3072`. Added `ffdhe4096` (0x0102, RFC 7919) and the
  TLS 1.3 brainpool groups `brainpoolP256r1tls13` / `P384r1tls13` /
  `P512r1tls13` (0x001F–0x0021, RFC 8734; TLS 1.2 uses 0x001A–0x001C). 19 probes
  per domain instead of 15 (§8.3a). The CBOM maps them to the same curve
  components as the TLS 1.2 code points. `ffdhe6144`/`ffdhe8192` are still not
  probed. `tests/test_group_enum_openssl35.py` runs OpenSSL 3.5 servers whose
  group list is set through `OPENSSL_CONF` (skipped on OpenSSL < 3.5).

- **HSTS (delta 4).** During testing it was observed that some sites answer
  `HEAD /` with a redirect to a path on the same host (e.g. a language prefix)
  that carries no `Strict-Transport-Security`, while the page it redirects to sends
  it. `https_head()` read only the first response, so such domains got a false
  "no HSTS" finding. `net.https_head(..., follow_same_host=N)` follows
  up to N redirects (301/302/303/307/308) that stay on `https://host:port` while no
  HSTS header has been seen, within the same overall timeout. Another host, scheme
  or port is not followed: its header would not apply to the scanned host
  (RFC 6797 §8.1). Paths with spaces, control or non-ASCII characters and paths
  over 2 KB are refused. `chain_validator` uses N = 3; `cdn_detector` keeps 0 (it
  fingerprints the first response). The finding changes only after a rescan:
  `has_hsts` is stored in the `chain` blob. Tests: `tests/test_hsts_redirect.py`.

- **Key column (delta 5).** The Dashboard's Key column, its sort and the domain
  view's "Key:" line read `a.key_type`, which no API returns (the column is
  `assessments.key_types`, a JSON list such as `["RSA"]`), so they always showed
  "—". `keyTypesText()` in `dashboard/app.py` reads `key_types`. Rows written
  between 2026-07-12 and delta 01 have `key_types` only after
  `scripts/backfill_services_assessed.py` (§8.8 #1). Tests: `tests/test_key_column.py`.

- **PQC offered but not selected (delta 6).** During testing, SSL Labs reported
  for some servers a group order with FFDHE and NIST curves ahead of
  X25519MLKEM768, and client simulations (Chrome 131 included) that negotiated
  secp384r1. PQC-Monitor grades on *offered* groups (§2.11), which stays the basis
  for `has_pqc`, so it could not tell whether a server that offers ML-KEM also
  uses it with browsers. Delta 6 measures that.
  - **Verified in production (2026-12-30): SSL Labs client simulations are not a
    reference for PQC selection.** On a server where SSL Labs showed every
    simulated client on secp384r1, the probe found `browser_group`
    X25519MLKEM768 (basis `key_share`), `browser_hrr_group` secp384r1,
    `server_group_order` true, so no finding. A real Chrome confirmed it (DevTools
    Security panel: "TLS 1.3, X25519MLKEM768, AES_256_GCM"). `openssl s_client`
    3.5 with `-groups X25519MLKEM768:x25519:…` negotiated X25519MLKEM768; with
    `x25519` first (key share for x25519 only) it got X25519, not secp384r1. Such
    servers rank secp384r1 first only when the client sends no usable key share,
    like the one-tuple OpenSSL 3.5 case below. The simulations are not known to
    send an ML-KEM key share: verify with a real browser or `openssl s_client`.
  - `group_enum.probe_browser_selection()` runs inside `enumerate_groups()` when a
    PQC group is offered, direct TLS only (not over STARTTLS: mail clients are not
    browsers, and mail servers rate-limit). Three connections:
    1. `key_share`: Chrome 131+'s `supported_groups` (X25519MLKEM768, x25519,
       secp256r1, secp384r1; GREASE left out) with real key shares for
       X25519MLKEM768 and x25519. The ServerHello names the group used, or a
       HelloRetryRequest names the one the server wants instead. This is what
       a browser gets.
    2. `hello_retry`: the same list with an empty key_share. Used when probe 1
       gets no answer.
    3. The list reversed, empty key_share: the same choice as probe 2 means the
       server applies its own order. Run only when at least two browser groups
       are offered.
  - The ML-KEM-768 encapsulation key is random coefficients below q = 3329
    (ByteEncode12, 1152 bytes) plus a random 32-byte seed. It passes the FIPS 203
    §7.2 modulus check, so the server encapsulates to it. There is no
    decapsulation key, and the handshake is never completed. The X25519MLKEM768
    share is the ML-KEM key followed by X25519 (draft-ietf-tls-ecdhe-mlkem).
    Verified against OpenSSL 3.5.9: the server answers with a real ServerHello
    (1,210 bytes).
  - New `group_enum` blob fields: `browser_group`, `browser_group_basis`
    (`key_share` | `hello_retry`), `browser_hrr_group`, `server_group_order`
    (True = the server's own order) and `pqc_selected` (None = not probed or no
    answer).
  - Assessor: when `pqc_selected` is False, the domain gets a **MEDIUM** `pqc`
    finding ("Server offers X but selects Y for a browser's ClientHello …"), and
    the PQC part of the score is `SCORE_PQC_NOT_SELECTED` = 60 instead of 95 (no
    PQC offered stays at 30). The value is a judgement call and can be changed in
    `scanner/crypto_assessor.py`. `has_pqc` stays true. Blobs without the field
    (scanned earlier) keep 95.
  - CBOM: service properties `pqc-monitor:browser-selected-group` and
    `pqc-monitor:pqc-selected-by-browser`. The TLS details show "Selected for a
    browser's ClientHello: …".
  - **Score drift.** Scores of affected domains drop after their next rescan, by
    (95 − 60) / number of score components, typically 4–9 points. Trends show a
    step at the first monthly rescan. As with §2.14, this is a change in what is
    measured, not a regression by the organisation: mention it in reports that
    span the boundary. A score-only reassessment does not change anything until
    the domain has been rescanned.
  - Lab observation (OpenSSL 3.5.9): TLS 1.3 groups follow the server's tuple
    order whether or not `Options = ServerPreference` is set. Within one tuple
    (`a:b:c`), the server takes a group the client sent a key share for, so
    probe 2 alone would be wrong there (`secp384r1:X25519MLKEM768:x25519` → HRR
    secp384r1, but Chrome gets X25519MLKEM768). This is why probe 1 decides.
  - Not covered: Firefox also sends ffdhe2048/ffdhe3072, so a server that ranks
    FFDHE first can give Firefox a different group than Chrome. Only the Chrome
    list is probed.
  - Open: `roadmap/generator.py` treats `has_pqc` as done, so its plan has no
    "rank ML-KEM first" step. The finding (category `pqc`, MEDIUM) is listed but
    produces no roadmap item.
  - Tests: `tests/test_pqc_selection.py` (OpenSSL 3.5 servers in child processes
    with a strict server order that ranks secp384r1 first, PQC first and one
    tuple; a fake client-order server; assessor; CBOM).
  - Cost: +3 connections per domain that offers PQC.

### 2.12h — v1.13.0: release summary and upgrade (2026-12-30)

v1.13.0 is everything committed after `v1.12.0`. It was delivered as numbered
deltas ("delta NN" in this document) and all of them are in the release: CBOM (§2.12d),
01–14 and 24–28 (§8.8, §8.9), S1–S4 (§8.9), 29–30 (§8.10), algorithm search
(§2.12e), TLS 1.2 curves (§2.12f) and the later deltas 3–6 (§2.12g).

**Upgrading an installation from v1.12.0** (details in CHANGELOG 1.13.0, Upgrade notes)
1. Back up the database. Migration v19 runs at the first start. Checked on a
   database created by v1.12.0: it migrates, and v1.12.0 still opens it afterwards.
2. Before restarting, check `PQC_SECRET_KEY`, `reset.base_url`,
   `PQC_CLIENT_IP_HEADER` (`CF-Connecting-IP` behind cloudflared),
   `scanning.allow_private_addresses` and `audit.retention_months`.
3. Deploy with `scripts/deploy.sh --from v1.12.0`. Web and scheduler restart. No
   systemd unit changed since v1.12.0.
4. Once: `scripts/backfill_services_assessed.py`, then `scripts/reassess_all.py`
   (score-only); `--dry-run` first.
5. Check `https://<host>/api/version`.

An installation that already runs the deltas only needs the two release commits
(roadmap dates, documentation): `scripts/deploy.sh --from <last deployed commit>`.
The web service restarts because `roadmap/` changed.

**Roadmap dates** (`roadmap/generator.py`). Phase 2 dates were counted back from
`PHASE_2_DEADLINE` (2026-12-31) and `_NOW` was fixed at import. Now `_today()` is read
per plan, Phase 2 starts at `PHASE_2_START_DAYS` (180) with the same 30-day spacing
(180–300 days, inside the documented 6–18 months), and Phase 3 keeps its fixed dates
unless the domain's own Phase 2 ends later. Rows in `roadmaps` keep their old dates
until regenerated with *Save to database*: the API serves a stored plan when there is
one. Tests: `tests/test_roadmap.py` `TestTargetDates`.

**Tests:** 839 pass on Python 3.13 with OpenSSL 3.5.9.

**Open after this release**
- Roadmap dates are estimates from the generation date (below), not regulatory
  deadlines. Milestones per jurisdiction (EU, ES, DE, …) are a separate feature.
- The roadmap has no "rank ML-KEM first" step for servers that offer PQC but do
  not select it (§2.12g).
- The CSP still needs `'unsafe-inline'` (§8.9).
- Phase 2 of user management: TOTP 2FA (schema v20), self-service e-mail change.

### 2.12i — Unreleased: national guidelines, December 2026 (2026-12-30)

Rules updated from the primary documents in the Project, and France added.

| File | Now based on | Effect on findings |
|---|---|---|
| `nist_800_131a.json` | Transition timelines of 2026-12-30, which supersede the dates of IR 8547 and SP 800-131A | ECDSA below 384 bits and Ed25519 medium; DSA critical; SHA-1 disallowed |
| `bsi_tr02102.json` | TR-02102-1 and TR-02102-2 2026-01; update of 2026-12-18 | RSA-2048 high (was medium); ECDSA below 384 bits medium |
| `ccn_stic_221.json` | v3.0 (Nov 2026); CCN-STIC-807 §6 | RSA-2048 high (was medium); TLS 1.2 suites acceptable (H) instead of recommended |
| `anssi_pg_083.json` (new) | PG-083 v3.00; notice of 2026-12-18; SDE-NT-35 v1.2 for TLS | RSA-2048 medium; ECDSA below 384 bits medium |

**Mapping.** CCN: R → recommended, H → acceptable, not listed → deprecated. IDs did not
change: `config.yaml` and `assessments.guidelines_used` refer to them.

**Code.**
- `crypto_assessor.py`: `DEFAULT_GUIDELINES` is the only default list (it was repeated in
  four files; `None` from the config means default). New key
  `key_sizes.ECDSA.recommended_bits`, same treatment as RSA `recommended`. Duplicate
  findings are merged and name all their guidelines (the later ones used to be lost).
- `MAX_SCORE_WITHOUT_PQC` = 75: no `ready` without PQC key exchange. The score is capped,
  not only the level, so `level == score_to_level(score)` still holds everywhere.
- `community_report.py` and `grLevel()` treated 75 as Ready; now Moderate.
- `roadmap/generator.py`: separate step for ECDSA; `HYBRID_KEX_TARGET` = 2027-12-31.
- Keys the assessor reads: `tls_versions`, `cipher_suites`, `hash_functions`, RSA
  (`minimum_acceptable`, `recommended`, `disallowed_below`), ECDSA (`minimum_bits`,
  `recommended_bits`), and `status` of any other key type (`DSA`, `ED25519`, upper case):
  `disallowed` is critical, any other value medium. The rest (`DH`, `pqc_algorithms`, curves, `notes`) is reference only.

**Score impact** (synthetic, TLS 1.3 with a clean chain):

| Server | Before | After |
|---|---|---|
| RSA-2048, classical | 74 moderate | 72 moderate |
| RSA-2048, PQC | 85 ready | 83 ready |
| RSA-3072 or larger, or ECDSA, classical | 77 **ready** | 75 **moderate** |
| ECDSA P-256, PQC | 88 ready | 86–87 ready |
| RSA-3072 or larger, or ECDSA P-384, PQC | 87–88 ready | unchanged |

TLS 1.2 servers lose 1 to 3 points. Trends show a step on the day of the reassessment.

**Deploy**
1. `scripts/deploy.sh --dry-run`, then deploy. Web and scheduler restart (`scanner/`).
2. Add `- anssi_pg_083` under `guidelines.active` in `/etc/pqc-monitor/config.yaml` and
   restart both services. A list there replaces the default.
3. Count the domains that will leave `ready` because of the cap:
   ```sql
   SELECT COUNT(*) FROM assessments a
   JOIN (SELECT domain, MAX(assessed_at) AS m FROM assessments GROUP BY domain) l
     ON l.domain = a.domain AND l.m = a.assessed_at
   WHERE a.level = 'ready' AND a.has_pqc = 0;
   ```
   Then reassess (score-only, no network): `scripts/reassess_all.py --dry-run`, then
   without `--dry-run`.
4. Regenerate saved roadmaps with *Save to database*.

**Open**
- P-256 CA keys: done, see §2.12j.
- **On 2028-01-01** set `ECDSA.minimum_bits` to 384 and `ED25519.status` to `disallowed`
  in `nist_800_131a.json`: NIST disallows them from that day. On 2029-01-01 RSA and P-384
  become deprecated. No date logic in the code, because NIST says the dates may move.
- NIST does not name X25519MLKEM768. A disallowed scheme can stay as one input of a hybrid
  if another input is approved (ML-KEM), so the advice to enable it stands.
- NIST lists RSAES-PKCS1-v1_5 key transport (`TLS_RSA_*` suites) as disallowed; the JSON
  says deprecated. Left for later: it would add a critical finding for those servers.
- BSI TR-02102 is due early 2027, and ANSSI will revise its guides.
- BSI has recommended RSA PKCS #1 v1.5 signatures only until 2025 (TR-02102-2, Tables 7
  and 12). There is no finding for it: nearly every public RSA certificate uses them, and
  the site owner cannot choose the CA's padding.
- Offered groups are not graded per guideline: BSI lists neither x25519 nor ffdhe2048
  (TR-02102-2, Table 10); ffdhe2048 and MLKEM512 are not authorised by CCN; ANSSI accepts
  X25519MLKEM768 and SecP256r1MLKEM768 only transitionally.
- BSI suites come from TR-02102-2 2026-01, Tables 3 and 13. Its CBC suites need
  Encrypt-then-MAC, which is not scanned, so they are left out of the JSON on purpose.
- ChaCha20-Poly1305 is now listed only by CCN and ANSSI. NIST SP 800-52 Rev. 2,
  §3.3.1, allows only NIST-approved algorithms and never mentions it. Effect with BSI and
  NIST together: the cipher component falls by 15, the domain score by 2 to 3 with all six
  components (5 with three). No finding changes.
- SP 800-52 Rev. 2 also lists AES-CCM suites, which `nist_800_131a.json` does not have.
  NIST is revising it.
- A server that offers only draft Kyber groups still counts as PQC, so it is not capped.
- `guidelines/` is not a restart trigger in `deploy.sh`: after a JSON-only change, restart
  both services by hand.
- `POST /api/reassess` (admin) uses the `guidelines` ids from the request as file names
  without checking them against the known ids.
- Group Report bands (30/55/75) differ from the assessor's (25/50/75).
- `docs/PQC-Monitor-User-Manual.docx` was not updated; do it at the next release.

Tests: `test_assessor.py` (`TestNationalRules`, `TestReadyNeedsPQC`, `TestGuidelineJSON`),
`test_roadmap.py` (`TestCertificateKeySteps`), `test_communities.py` (`TestReadyThreshold`).

### 2.12j — Unreleased: ECDSA P-256 CA keys (2026-12-30)

| Date | Who | What stops being trusted |
|---|---|---|
| 2027-02-23 | Windows (Microsoft Trusted Root Program, 2026-12-04) | P-256 **roots** |
| 2027-03-15 | Chrome 164+, Edge, Firefox, Apple | Public chains with **any** P-256 CA key |
| 2027-03-15 | Google Trust Services | Plans to revoke WE1–WE5 and AE1 (Mozilla bug 2104141, update of 2026-12-28; the first notice said within 90 days) |

The key of the server certificate itself is not affected. Locally trusted private PKIs
are not affected in Chrome.

**Design.** `chain_validator.p256_ca_finding(certs)` follows the leaf's own path through the
certificates sent and returns one finding, or None. `chain_findings()` adds it,
`_assess_chain()` takes the penalty from it (high −15, critical −30 on the chain
component), and the roadmap adds a Phase 1 step.
- **CA not sent.** `cert_fields.signer_ec_bits()` reads the size of the signing key from the
  ECDSA signature: r and s are below the order of the signer's curve, so at most 256 bits
  for P-256. Stored as `CertNode.signer_ec_bits`.
- **Private CA.** Public certificates embed SCTs (`CertNode.has_sct`). Without them the
  finding is low. A public CA that delivers SCTs only in the TLS handshake would also be
  low; the text says so.
- **Severity** is high, then critical from `P256_ROOT_DISTRUST` or `P256_CA_DISTRUST`. If a
  vendor moves a date, change the constant and the texts (finding, roadmap).
- **CCADB index (X-2) not used.** The chain and the signature are enough for this check. The
  index would only add the CA owner and root program status, at the cost of a data file to
  refresh and several MB of memory per process.

**Stored data.** Blobs that include the CA certificate get the finding from a score-only
reassessment. The other two checks need a rescan (monthly schedule).

**Deploy**
1. Deploy; web and scheduler restart. Then `scripts/reassess_all.py`.
2. Affected domains, most urgent first:
   ```sql
   SELECT a.domain, json_extract(f.value, '$.severity') AS severity,
          json_extract(f.value, '$.message') AS finding
   FROM (SELECT domain, MAX(assessed_at) AS m FROM assessments GROUP BY domain) l
   JOIN assessments a ON a.domain = l.domain AND a.assessed_at = l.m,
        json_each(a.findings_json) f
   WHERE json_extract(f.value, '$.message') LIKE '%P-256 CA key%'
   ORDER BY severity, a.domain;
   ```
3. **Run `scripts/reassess_all.py` on 2027-02-23 and 2027-03-15**: severity is
   calculated when a domain is scanned or reassessed.

**Limits**
- Clients may build another path than the one sent (cross-signed CAs), so a P-256 key
  above the issuing CA can be avoidable. A P-256 *issuing* CA is not.
- STARTTLS-only hosts have no chain analysis, so mail-only servers are not covered.
- A critical finding caps the score at `MAX_SCORE_P256_CA_DISTRUSTED` = 50, the top of
  `weak`: clients reject the certificate. High and low findings do not cap it.

Tests: `tests/test_p256_ca.py` (18, with generated certificates).

### 2.13 — Production actions taken on the live DB (v1.10.0 session)

1. Ran `fix_mx_entries.py` — repaired malformed `domain` keys
   (`5 smtp.xxxx.xxxx` → `smtp.xxxxxx.xxx`, `20 xxxxx.xxxxxx.xxx` → …,
   `primary DNS domain` deleted).
2. Discovered a batch of no-TLS hosts showing **"30 weak"**.
   Root cause: a reassess run
   (`06b6e9c1`, 2026-07-10 08:53) executed with the **pre-fix assessor**.
   Confirmed via `services_assessed=0` on those rows.
4. Deleted the erroneous rows manually:
   `DELETE FROM assessments WHERE services_assessed=0 AND level!='na';`
   After the delete, the hosts correctly show **No TLS** again (the older
   `na` row became the newest).

The fixed assessor + reassess prevent recurrence: a re-run now writes a
correct `na` that becomes the newest row.

---

### 2.14 — Deployment checklist: v1.10.0 PQC backfill

**IN PROGRESS AT END OF SESSION — the PQC backfill rescan.**

Every domain scanned before v1.10.0 has an untrustworthy `has_pqc` (see 2.11).
A **full network rescan is required** — score-only reassess **cannot** fix it,
because `group_enum` blobs do not exist in historical rows and can only be
produced from the network.

Status at handover: started with `--limit 10`, verified working. **~4 909 of
5 094 domains still need the backfill.** (Note 2026-09-19: the 07-29/30
`reassess-all (rescan)` run covered 5,233 domains and the 09-04 scheduled run
3,168; re-check the `--only-missing-groups --dry-run` count before assuming
this is still outstanding.)

```bash
# 0. Verify the enumerator is sound on this host FIRST.
#    If the GREASE negative control fails, STOP — results are meaningless.
python3 scripts/pqc_selftest.py --testssl

# 1. Dry run — should list every domain lacking group_enum data
python3 scripts/reassess_all.py --rescan --only-missing-groups --dry-run

# 2. Resume the backfill (idempotent: domains drop out as they gain
#    group_enum blobs, so it is safe to interrupt and re-run)
python3 scripts/reassess_all.py --rescan --only-missing-groups --workers 2 --sleep 3
```

- `--only-missing-groups` treats a **failed** `group_enum` blob as missing, so
  errored domains are retried rather than silently masked.
- Keep `--workers` low (e2-micro). Group enum adds ~19 TCP connections/domain.
- If too slow, trim `GROUPS` in `scanner/group_enum.py` to the 8 PQC entries
  plus a classical sentinel or two — the classical groups are informational and
  not load-bearing for the score.

**Expect a step change in the PQC trend charts** once the backfill completes:
PQC-positive domains will jump from ~zero to their true count. This is a
**measurement artefact, not a migration event** — note it in any report that
spans the boundary.

### 2.15 — Still open / not verified

- **SSL Labs "not configured (ssllabs.email)"** — reported this session, root
  cause **not confirmed**. The repo code is correct (verified in a sandbox:
  `load_config()` → `app_factory` → `SSLLabsClient(...).available == True` with
  the email set). Most likely a **stale gunicorn worker** holding the pre-edit
  config (`app.config["SSLLABS_EMAIL"]` is computed once at worker boot, so a
  CLI test passes while the web app does not). Try first:
  ```bash
  sudo systemctl restart pqc-monitor-web
  ```
  If it persists, check for a diverged deployed tree:
  ```bash
  sudo -u pqcmonitor python3 -c "import sys; sys.path.insert(0,'/opt/pqc-monitor'); \
  from pqc_monitor import load_config; c=load_config(); \
  print('email=',repr(c.get('ssllabs_email')),'enabled=',c.get('ssllabs_enabled'))"
  grep -n "SSLLABS_EMAIL" /opt/pqc-monitor/app_factory.py
  ```
  (2026-09-19: the email is confirmed set in production config; the sweep and
  scheduler read it via `load_config()`.)
- **testssl timing** — flags were tuned to stop the 130 s timeouts, but the
  real-world timings were still being measured at end of session. May need
  further trimming.
- **Negotiated group is permanently blank** (`key_group=""`, UI shows `—`)
  until CPython merges gh-136306. The code is guarded with `hasattr` and will
  populate automatically when the API lands. This is expected, not a bug, and
  does **not** affect grading.

---

### 2.16 — Deployment checklist (when applying the v1.9.x fixes)

- Deliver as a zip (per workflow — never server-side patch scripts).
- After deploy, confirm the assessor fix is actually present:
  `grep -n "No reachable TLS service" /opt/pqc-monitor/scanner/crypto_assessor.py`
  (the deployed copy has diverged from the repo before — always verify).
- SSL Labs: one-time `register_email()`, then set `ssllabs.email` in
  `/etc/…/config.yaml` (empty = disabled; everything else still works).
- MX repair: `python3 scripts/fix_mx_entries.py --dry-run` against
  `/var/lib/pqc-monitor/pqc_monitor.db`, review, then apply. One-time.
- Reassess to propagate fixes to what's displayed (dashboard shows
  newest-per-domain): `python3 scripts/reassess_all.py` (score-only, no
  traffic). Use `--rescan --only-missing` only if `domain_extra` shows
  domains genuinely lacking cipher data. Mind the e2-micro: keep workers
  low (default 2), score-only unless a rescan is required.

### 2.17 — Open threads / suggestions

- ~~**Repo→/opt sync script**~~ — **delivered** as `scripts/sync-tree.sh`
  (full-tree audit/sync excluding `.git`; does not overwrite local `/opt`
  config unless forced).
- **`--service smtp` filter** for a targeted rescan (re-probe only
  mail-bearing hosts to pick up the STARTTLS fix without a full rescan).
- ~~**Group-report view absent from the rendered shell**~~ — **not a defect.**
  The view exists in `dashboard/app.py` as `id="view-group_report"` (underscore,
  not hyphen), rendered inside `{% if can_view_group_report %}` together with
  its nav button. Earlier greps for `view-group-report` simply missed it.
- General reminder: the dashboard shows **newest-per-domain**, so any
  assessor change only reaches the display after a reassess. A wrong newest
  row (from buggy logic) persists until overwritten or deleted.

---

## 3. Repository Layout

```
pqc-monitor/
├── app_factory.py          # Production Flask app factory (Gunicorn entry point)
├── app_routes.py           # Auth-protected /app/* blueprint (analyst + admin API)
├── pqc_monitor.py          # CLI entry point (scan, dashboard, schedule, reassess,
│                           #   scheduler-daemon, list-schedules, ssllabs-sweep)
├── version.py              # VERSION file reader
├── admin/
│   └── routes.py           # Admin-only /admin/* blueprint
├── auth/
│   ├── auth_routes.py      # /login (keeps #fragment deep links), /logout, /change-password, /forgot, /reset/<token>
│   ├── middleware.py       # require_auth, current_user (session_epoch check), filter_assessments
│   ├── models.py           # User, AuditEvent dataclasses; PERMISSIONS dict
│   ├── mailer.py           # Optional SMTP mailer: local MTA or authenticated relay (NEW v1.11.0)
│   ├── csrf.py             # Synchroniser token + same-origin guard for the JSON API (NEW v1.11.0)
│   └── store.py            # AuthStore: user/session/domain-list CRUD, reset tokens (SQLite)
├── ct/
│   ├── ct_monitor.py       # Certificate Transparency log monitor
│   └── providers.py        # CT search: Cert Spotter, crt.sh, ctlogs.dev (NEW v1.13.0)
├── dashboard/
│   └── app.py              # DASHBOARD_HTML SPA + legacy create_app() (dev only)
├── data/
│   ├── database.py         # Database class: all SQLite queries
│   ├── migrations.py       # Schema migration runner (current: v19)
│   ├── trends.py           # Time-bucketed trend aggregation, pure functions (NEW v1.12.0)
│   ├── geo_inference.py    # TLD-based country/region inference
│   └── tld_geo.csv         # ccTLD → country_code/country/region mapping
├── domain_discovery/
│   └── domain_finder.py    # AI-powered domain discovery (Claude API)
├── guidelines/             # JSON rule files (nist_800_131a, bsi_tr02102, ccn_stic_221, anssi_pg_083)
├── roadmap/
│   └── generator.py        # PQC migration roadmap generator
├── reports/
│   ├── report_generator.py # CSV/JSON/text export
│   ├── community_report.py # Group Report: build_report(), export_csv(), export_pdf()
│   ├── cbom.py             # CycloneDX CBOM per organisation (1.6 / 1.7) (NEW v1.13.0, §2.12d)
│   └── algo_search.py      # Algorithm search over an org's CBOM (NEW v1.13.0, §2.12e)
├── scanner/
│   ├── orchestrator.py     # Scan coordinator (no SSL Labs calls since v1.12.0)
│   ├── tls_probe.py        # TLS handshake prober
│   ├── crypto_assessor.py  # Scoring engine (guidelines → findings → score/level)
│   ├── cipher_enum.py      # Cipher suite enumerator
│   ├── group_enum.py       # OFFERED key-exchange group enumerator — raw TLS 1.3
│   │                       #   ClientHello + HelloRetryRequest. AUTHORITATIVE
│   │                       #   source for PQC grading (NEW v1.10.0). Also TLS 1.2
│   │                       #   ECDHE curves: enumerate_tls12_groups() (§2.12f)
│   ├── chain_validator.py  # Certificate chain analyser
│   ├── cert_fields.py      # X.509 fields (signature names incl. PSS/ML-DSA/SLH-DSA,
│   │                       #   key type + EC curve, DNs) for tls_probe and
│   │                       #   chain_validator (NEW v1.13.0)
│   ├── cdn_detector.py     # CDN fingerprinter
│   ├── dns_status.py       # DNS resolvability status for no-TLS names (NEW v1.12.0)
│   ├── dns_enumerator.py   # DNS deep-dive (CT SANs + wordlist + DNSDumpster + passive)
│   ├── reassess.py         # Score-only reassessment of one probed run (shared by
│   │                       #   /api/reassess and scripts/reassess_all.py) (NEW v1.13.0)
│   ├── net.py              # Outbound connections: public addresses only, overall deadlines,
│   │                       #   HTTP HEAD (NEW v1.13.0)
│   ├── service_discovery.py# Port scanner
│   ├── shodan_client.py    # Shodan integration
│   ├── ssllabs_client.py   # Qualys SSL Labs API v4 client (display-only grade)
│   ├── ssllabs_sweep.py    # Throttled SSL Labs collection job (NEW v1.12.0)
│   └── starttls_probe.py   # STARTTLS prober (SMTP/IMAP/POP3; LDAP explicitly unsupported)
├── scheduler/
│   ├── scan_scheduler.py   # DB-driven scheduler: next_run is the source of truth, 60 s tick (rewritten v1.12.0)
│   └── schedule_audit.py   # Coverage audit + auto schedules (main, no-TLS rescan, SSL Labs sweep)
├── scripts/                # See scripts/README.md for full usage
│   ├── deploy.sh           # Incremental git→deployment sync (does not install systemd units)
│   ├── sync-tree.sh        # Full-tree repo→/opt audit/sync
│   ├── add_trend_index.py  # One-time covering index for Trends; run with services stopped (NEW v1.12.0)
│   ├── audit_db_consistency.py # Read-only DB consistency audit (sections A–J)
│   ├── backfill_services_assessed.py # Backfill services_assessed / key_types
│   ├── fix_mx_entries.py   # Repair malformed MX host keys + dns_enum blobs
│   ├── mail_selftest.py    # Verify SMTP relay credentials (NEW v1.11.0)
│   ├── schedule_audit.py   # CLI for scheduler/schedule_audit.py (--create-monthly, --refresh-dns)
│   ├── fix_notls_level.py  # One-time DB fix: critical→na for no-TLS rows
│   ├── bulk_assign.py      # Bulk region/community assignment from org name list
│   ├── bulk_org_assign.py  # Bulk domain→org assignment by TLD
│   ├── diagnose.py         # API connectivity diagnostic
│   ├── pqc_selftest.py     # PQC detection self-test + testssl cross-check
│   │                       #   (standalone; NOT run at startup) (NEW v1.10.0)
│   ├── reassess_all.py     # Reassess/rescan every domain (--only-missing-groups)
│   ├── shodan-test.sh      # Shodan API key + plan capability test (NEW v1.8.0)
│   ├── dnsdumpster-test.sh # DNSDumpster API key test (NEW v1.8.0)
│   └── wait-for-db.sh      # DB readiness poll for systemd ExecStartPre
├── static/vendor/          # Chart.js, served under /assets/ (NEW v1.13.0)
├── systemd/
│   ├── pqc-monitor-web.service
│   ├── pqc-monitor-scheduler.service  # Wants= (not Requires=) web since v1.12.0
│   ├── pqc-monitor.target
│   ├── nginx-pqc-monitor.conf  # Sample reverse-proxy config
│   └── pqc-monitor.env     # Secrets template
├── docs/                   # DATABASE.md, CBOM-algorithm-search.md, historical handovers, presentation deck
├── install.sh              # --demo (dev) / --production installer
├── Dockerfile              # Container image (development convenience)
├── docker-compose.yml      # Compose stack for local runs
├── requirements.txt
├── requirements-dev.txt    # test-only: cyclonedx-python-lib (CBOM schema checks) (NEW v1.13.0)
├── tests/                  # 882 tests (839 at v1.13.0 + 43 since);
│                           #   (all passing)
└── config/
    └── config.yaml.example
```

---

## 4. Architecture

### Request flow (production)

```
Browser → Cloudflare Tunnel → nginx → Gunicorn → Flask
                                    ├── /login, /logout       auth/auth_routes.py
                                    ├── /app/*                app_routes.py  (RBAC)
                                    │    ├── /api/summary
                                    │    ├── /api/assessments
                                    │    ├── /api/communities
                                    │    ├── /api/regions
                                    │    ├── /api/countries
                                    │    ├── /api/roadmap
                                    │    ├── /api/scan  (admin)
                                    │    └── /api/ct    (admin)
                                    └── /admin/*              admin/routes.py (admin)
```

### Assessment pipeline

```
orchestrator.scan_domain(domain)
  └── service_discovery  → open ports
  └── tls_probe          → TLS handshake per port
  │   primary port = first successful direct-TLS port in
  │   443 > 8443 > 465 > 993 > 995 > 636 > 5061 > other (select_primary_port);
  │   none (STARTTLS-only host) → chain and cipher_enum are skipped;
  │   group_enum runs over STARTTLS (25 > 587 > 2525 > 143 > 110)
  └── chain_validator    → chain as sent, on the primary port
  └── cipher_enum        → enumerate cipher suites (primary port)
  └── group_enum         → offered key-exchange groups (PQC, primary port or STARTTLS)
  └── cdn_detector       → CDN fingerprint (HTTP headers from a web port)
  └── shodan_client      → Shodan enrichment (optional, oss plan: shared dataset only)
  └── crypto_assessor    → score + findings → DomainAssessment
       └── level = "na"  if no TLS service found (score=0, no findings)
  └── database.save_assessment()
```

SSL Labs is **not** part of the scan pipeline (since v1.12.0) — see the
scheduler jobs below.

### Scheduler (v1.12.0)

```
pqc-monitor-scheduler (pqc_monitor.py scheduler-daemon)
  start: mark orphaned 'scheduled:%' runs 'interrupted'; repair stale next_run
  every 60 s: SELECT scheduled_scans WHERE enabled AND next_run <= now
    kind=scan           (one at a time, scan lock)
      auto=serviceable   → list := domains whose latest level != na
      auto=na_resolvable → DNS-check every na domain (dns_status)
                           → list := na domains that resolve
      orchestrator.scan_domains(list, notes="scheduled:#<id> <name>")
    kind=ssllabs_sweep  (runs alongside scans)
      SSLLabsSweep: serviceable + TLS on 443 + no fresh ssllabs record
  on finish: last_run = now; next_run = start + interval
  on shutdown mid-run: next_run untouched → re-runs at next start
```

### DNS enumeration pipeline

```
enumerate_domain(domain)
  └── Direct DNS         → A, AAAA, MX, NS, CNAME, TXT (SPF/DMARC)
  └── CT SANs            → ct/providers.py, names only (use_ct=True)
  └── Wordlist brute     → ~120 prefixes resolved concurrently (use_wordlist=True)
  └── DNSDumpster API    → official REST API with X-API-Key header
       └── On quota hit  → DnsDumpsterQuotaError → _DNSDUMPSTER_QUOTA_EXHAUSTED=True
  └── Passive DNS        → always runs when DD quota hit OR DD not configured
       ├── SRV records   → 20 well-known service prefixes
       ├── AXFR attempt  → per NS host (silently refused by most; catches misconfigs)
       └── PTR lookup    → reverse-resolve apex A records
```

### Score levels

| Level | Score | Meaning |
|-------|-------|---------|
| `critical` | 0–25 | Broken/deprecated algorithms in active use |
| `weak` | 26–50 | Acceptable today but not PQC-ready |
| `moderate` | 51–75 | Good classical crypto. The highest level without PQC key exchange (§2.12i) |
| `ready` | 76–100 | PQC key exchange offered and good classical crypto |
| `na` | — | No TLS service found — not applicable |

`na` domains are excluded from all score averages, level counts, and roadmap generation.
Since v1.12.0 an `na` domain additionally carries a `dns_status`; the
unresolvable ones (`nxdomain` / `no_address`) are shown as "No DNS" and are
not scanned.

---

## 5. Database Schema

**Current schema version:** 19 (managed by `data/migrations.py`). v18 added the
auth reset tables/columns, v19 `login_devices` (login throttling, §8.9 S4). Phase 2
TOTP 2FA is v20. Always take the next free number: the runner skips lower ones.

### Key tables

> **v1.10.0:** `domain_extra` gained a `group_enum` `data_type` (offered
> key-exchange groups; authoritative for PQC) and a new index
> `idx_domain_extra_domain(domain, data_type, recorded_at)`. The pre-existing
> index led with `run_id`, so the domain-only lookups in
> `get_latest_domain_extra()` were full table scans. Created automatically at DB
> init — no migration step.

> **v1.12.0 (no migration):**
> - `domain_extra` gained `data_type='dns_status'` (`{status, label, since,
>   checked_at, addresses, previous_status}`) and the index
>   `idx_domain_extra_type(data_type, recorded_at)` for the bulk readers
>   (`latest_extra_bulk()` now also returns `_recorded_at`). Created in
>   `_init_schema`.
> - `domain_extra['ssllabs']` blobs gained `status_message`; ERROR results
>   are stored too (no grade).
> - `scheduled_scans.config_json` carries `kind` (`scan` | `ssllabs_sweep`)
>   and, for auto schedules, `auto` (`serviceable` | `na_resolvable` |
>   `ssllabs`). The sweep row has `domain_list_id` NULL.
> - `scan_runs.notes` = `scheduled:#<id> <name>` for scheduler runs;
>   `scan_runs.status` can be `interrupted` (scheduled run killed by a
>   restart).
> - `idx_assessments_trend` (covering) is created by
>   `scripts/add_trend_index.py`, not at init (§2.12c).

**`scan_runs`** — one row per scan job
```sql
run_id TEXT PK, started_at TEXT, finished_at TEXT, domain_list TEXT (JSON),
status TEXT, sector TEXT, region TEXT, notes TEXT,
country_code TEXT, country TEXT
```
`status`: `running` | `completed` | `failed` | `partial` | `interrupted`

**`assessments`** — one row per domain per scan run
```sql
id INTEGER PK, run_id TEXT FK, domain TEXT, assessed_at TEXT,
guidelines_used TEXT (JSON), score INTEGER, level TEXT,
findings_json TEXT (JSON), tls_versions TEXT (JSON),
cipher_suites TEXT (JSON), has_pqc INTEGER, cert_expiry_days INTEGER,
errors_json TEXT (JSON), service_type TEXT
```
`level` values: `critical` | `weak` | `moderate` | `ready` | `na`

**`organisations`** — org groupings
```sql
id INTEGER PK, name TEXT, sector TEXT, region TEXT, description TEXT,
country_code TEXT, country TEXT
```

**`communities`** (v17)
```sql
id INTEGER PK, name TEXT, description TEXT, created_at TEXT, created_by TEXT
```

**`community_organisations`** (v17)
```sql
community_id INTEGER FK, org_id INTEGER FK  -- PK: both cols
```

**`user_communities`** (v17)
```sql
user_id TEXT, community_id INTEGER FK  -- PK: both cols
```

**`password_reset_tokens`** (v18)
```sql
id INTEGER PK, user_id INTEGER FK → users(id) ON DELETE CASCADE,
token_hash TEXT (SHA-256), created_at TEXT, expires_at TEXT,
used_at TEXT, request_ip TEXT
```
Indexes: `idx_prt_token(token_hash)`, `idx_prt_user(user_id)`.

**`users`** (v18 additions)
```sql
must_change_password INTEGER NOT NULL DEFAULT 0,
session_epoch        INTEGER NOT NULL DEFAULT 0
```

**`login_devices`** (v19) — known browsers, for login throttling (§8.9 S4)
```sql
token_hash TEXT PK (SHA-256 of the cookie), user_id INTEGER FK → users(id) ON DELETE CASCADE,
created_at TEXT, failed_logins INTEGER, locked_until TEXT
```
Index: `idx_login_devices_user(user_id, created_at)`.

**`scheduled_scans`** — schedules (the scheduler's source of truth)
```sql
id INTEGER PK, name TEXT, domain_list_id INTEGER FK (NULL for the SSL Labs sweep),
interval_days INTEGER, next_run TEXT, last_run TEXT, enabled INTEGER,
config_json TEXT (JSON: kind, auto, sector, region, country_code, country, use_shodan),
sector TEXT, region TEXT
```

**`domain_organisations`** — domain ↔ org membership
**`domain_lists`** — saved domain lists with JSON domain array (auto lists: "All Domains (auto)", "No-TLS Domains (auto)")
**`domain_extra`** — keyed blob store (chain, cipher_enum, group_enum, tls12_groups, CDN, DNS, Shodan, ssllabs, dns_status)
**`raw_scans`** — raw probe results per port per domain per run
**`users`**, **`user_domain_lists`**, **`user_organisations`**, **`user_communities`** — RBAC tables
**`roadmaps`** — saved roadmap results
**`ct_queries`**, **`ct_certificates`** — CT monitor results (read via `get_ct_summaries()`)
**`audit_log`** — all auth and data-access events

> Naming trap: there is **no** `tls_results` or `ct_summaries` table. The raw
> probe rows live in `raw_scans`; `get_ct_summaries()` is a `Database` method
> over `ct_queries`. Earlier revisions of this document listed both incorrectly.

---

## 6. API Reference

All endpoints under `/app/api/` require authentication. Admin-only endpoints
additionally check `require_admin` or `user.can("permission")`.

### Summary & assessments

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/api/summary` | user | Dashboard stats (excludes `na`); `stats.unresolvable_count` = no-TLS domains not in DNS (v1.12.0) |
| GET | `/api/assessments` | user | Latest assessments (domain-scoped for analysts); `na` rows carry `dns_status` / `dns_since` (v1.12.0) |
| GET | `/api/assessments?run_id=X` | user | Assessments for a specific run |
| GET | `/api/assessments?service_type=X` | user | Filter by service type |
| GET | `/api/assessments?org_id=X` | user | Filter by organisation |
| GET | `/api/assessments?region=X` | user | Filter by region |
| GET | `/api/assessments?country_code=X` | user | Filter by country |
| GET | `/api/domain/<domain>` | user | Domain detail + history; `extra` = cipher_enum, chain, cdn, ssllabs, group_enum, dns_status; `tls_ports`, `scans` (≤5) and `probed_run_id`/`probed_at` from the newest run that probed the domain |
| GET | `/api/trends` | user | Time-bucketed trends. `scope=all\|org:<id>\|community:<id>`, `range=30d\|90d\|180d\|365d\|730d\|all`, `granularity=auto\|day\|week\|month\|quarter`, `mode=snapshot\|activity`, `stale_days=N`. Returns `{meta, buckets[]}` |
| GET | `/api/trends/scopes` | user | Scopes selectable on the Trends tab for the current user |
| GET | `/api/trends/domains` | user | Assessed domains in a trends scope (`scope=` as above) |

### Group Report (community_manager or admin)

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/communities` | List communities visible to user |
| GET | `/api/communities/<id>/report` | JSON aggregate report |
| GET | `/api/communities/<id>/report.csv` | CSV download |
| GET | `/api/communities/<id>/report.pdf` | PDF download (requires weasyprint) |
| GET | `/api/regions` | Distinct regions visible to user |
| GET | `/api/regions/<name>/report` | JSON aggregate by region |
| GET | `/api/regions/<name>/report.csv` | CSV download |
| GET | `/api/regions/<name>/report.pdf` | PDF download |
| GET | `/api/countries` | Distinct countries visible to user |
| GET | `/api/countries/<cc>/report` | JSON aggregate by country |
| GET | `/api/countries/<cc>/report.csv` | CSV download |
| GET | `/api/countries/<cc>/report.pdf` | PDF download |

**Community scoping:** all 12 group report endpoints call `_allowed_org_ids(user, db)`
which returns `None` for admins (no filter) or a `set` of org IDs for community
managers. The DB aggregate functions filter to that set when provided.

### Authentication (unauthenticated where noted)

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET/POST | `/login` | none | Login form + submit (a `#fragment` deep link survives the redirect) |
| GET | `/logout` | user | Ends the session |
| GET/POST | `/change-password` | user | Self-service change (requires current password; forced when `must_change_password`) |
| GET/POST | `/forgot` | none | Request a reset link (generic response, per-IP rate limited) |
| GET/POST | `/reset/<token>` | none | Single-use, expiring, hashed token; never auto-logs-in |

All state-changing routes are covered by the CSRF layer (`auth/csrf.py`):
synchroniser token on server-rendered forms, same-origin check on the JSON API.

### SSL Labs (v1.9.0)

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/app/api/ssllabs/<domain>` | user | Poll cached/in-flight assessment; persists when READY |
| POST | `/app/api/ssllabs/<domain>/refresh` | `scan.run` | Trigger a fresh assessment (`startNew=on`, `publish=off`) |

Bulk collection is the scheduled sweep (§2.12b), not an endpoint.

### Admin (`/admin/*`, admin only)

| Method | Path | Description |
|--------|------|-------------|
| GET/POST/PATCH/DELETE | `/admin/api/users[/<uid>]` | User CRUD |
| POST | `/admin/api/users/<uid>/password` | Admin password reset; accepts `{"must_change": true}` |

### Scanning (admin only)

| Method | Path | Description |
|--------|------|-------------|
| POST | `/api/scan` | Trigger a scan |
| POST | `/api/reassess` | Re-score existing scan data |
| POST | `/api/discover` | AI-powered domain discovery |
| POST | `/api/dns-enumerate` | DNS deep-dive enumeration |
| GET | `/api/runs` | 20 most recent scan runs with `notes` and a `domain_count` (no `domain_list` since delta 04). Non-admins: only runs that assessed one of their domains; the count covers their domains only |
| GET/POST | `/api/schedules` | List / add schedules (picked up by the daemon within a minute). GET for non-admins: only schedules whose list holds one of their domains, or that have no list, with id/name/interval/next/last/enabled only |

### Organisations

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/api/organisations` | user | Orgs visible to current user (community managers: + their communities' orgs); non-admin rows include `domains`, `domain_count` |
| GET | `/api/organisations/<id>/cbom` | `cbom.export` + scope | CycloneDX CBOM of one org (§2.12d). `spec=1.6\|1.7`, `findings=0`, `ct=0`, `notls=0`. 403 outside scope (incl. unknown ids for non-admins), 404 unknown id (admin), 400 bad spec. Audited `cbom.export` |
| GET | `/api/organisations/<id>/algorithms` | `cbom.export` + scope | Algorithm search over the org's CBOM (§2.12e). `q=` comma-separated name fragments / OIDs (max 10), `exact=1`, `ct=0`, `format=json\|csv` (csv needs q). No q → inventory only. JSON rows capped at 2,000 (`truncated`). 400 bad term/format. Audited `algo.search` |
| POST | `/api/organisations` | admin | Create org |
| PUT | `/api/organisations/<id>` | admin | Update org |
| DELETE | `/api/organisations/<id>` | admin | Delete org |

---

## 7. Authentication & RBAC

### Roles

| Role | Key permissions |
|------|----------------|
| `admin` | Everything: scan, discover, manage users/lists/orgs/communities, CT, roadmap |
| `community_manager` | View Group Report for assigned communities only; CBOM export of those orgs; cannot scan or manage |
| `analyst` | View assessments/roadmaps/CT for assigned domains only; CBOM export of directly assigned orgs (visible domains only) |

### Session and password handling (v1.11.0)

- Signed cookie session, `HttpOnly`, `SameSite=Lax`, `Secure` when HTTPS, 8 h.
- `users.session_epoch` is bumped by `set_password` and written into the session
  at login; `current_user()` rejects a cookie carrying a stale epoch. A reset or
  admin reset therefore signs out **all** sessions; a self-service change
  re-issues the current device, so only the other sessions drop. Legacy cookies
  without an epoch default to 0 and stay valid until the next change.
- `users.must_change_password` pins the user to `/change-password` (API returns
  403) until a new password is set.
- Reset tokens: single-use, SHA-256-hashed at rest, 45-minute default TTL,
  using one cancels the others, at most five usable per account, per-IP rate limited, audited; reset never auto-logs-in.
- The session key comes from `PQC_SECRET_KEY`, else `dashboard.secret_key`; template or
  short values are refused and startup hard-fails in production (§8.9 S1.3); `authenticate()` runs a constant-time dummy hash for
  unknown usernames.
- There is still **no server-side session id**, so individual sessions cannot be
  revoked selectively — only the epoch bump (all-sessions) exists.

### Community manager scoping

Access = union of:
1. Direct `user.org_ids`
2. All orgs in `user.community_ids` (via `db.get_community_orgs(cid)`)

Computed by `_allowed_org_ids(user, db)` in `app_routes.py`. Returns `None` for
admins. Applied to all group report endpoints, to `/api/organisations` for
community managers and to the CBOM export (`_cbom_scope`).

### Dashboard tab visibility

| Tab | Admin | Community Manager | Analyst |
|-----|-------|------------------|---------|
| Dashboard | ✓ | ✓ | ✓ |
| Group Report | ✓ | ✓ | hidden |
| Domain Discovery | ✓ | hidden | hidden |
| Scan | ✓ | hidden | hidden |
| Trends | ✓ | ✓ | ✓ |
| CT Monitor | ✓ | ✓ (view only) | ✓ (view only) |
| Roadmap | ✓ | ✓ (view only) | ✓ (view only) |
| Algorithms | ✓ any org | ✓ own communities' orgs | ✓ own orgs (visible domains) |
| Settings | ✓ | ✓ | ✓ |

The domain detail screen (`#domain/<name>`) has no tab; it is reachable from
Dashboard and Roadmap for any domain the user can see (`/api/domain` is
domain-scoped; out-of-scope domains show "You do not have access").

---

## 8. Known Issues & Technical Debt

### 8.1 Antivirus false positives

`scanner/cipher_enum.py` triggers AV heuristics (SSL stripping tool signatures).
Fix: move cipher strings to a JSON data file. See §10 T1-1.

### 8.2 `dashboard/app.py` is a monolith

~3200-line file with HTML+CSS+JS as a Python string (`DASHBOARD_HTML`, its
only content since delta 27). New views should use
`static/` + Jinja2 templates.

### 8.3a Group enumeration adds ~19 TCP connections per domain

`scanner/group_enum.py` opens one connection per candidate group. On a large
estate this is the dominant new scan cost. If it hurts, trim `GROUPS` to the
8 PQC entries plus a classical sentinel; the classical groups are informational
and do not affect the score. The probes are also trivially parallelisable
(`ThreadPoolExecutor`, as `cipher_enum` already does) — not done yet.
The preference-order method used for STARTTLS since delta 09
(`_enumerate_by_preference`, offered + 1 connections) would also cut direct-TLS
cost to about 5 per domain; it is not switched on there yet, because it reports
in a different order and has had less production exposure.

### 8.3b Negotiated key-exchange group is unreadable from Python

`SSLSocket.group()` does not exist in CPython (unmerged proposal gh-136306), so
`key_group` is always `""` and the UI shows `—`. Guarded with `hasattr`, so it
will populate automatically once the API lands. **Does not affect PQC grading**,
which uses offered groups. Do not "fix" this by reintroducing cipher-suite-name
matching — that is the original v1.10.0 bug.

### 8.3 Cipher enumeration is slow

One TCP connection per cipher group; 3–4 minutes per domain at full enumeration.
Consider caching results in `domain_extra`.

### 8.4 No rate limiting on scan endpoints

Only `/login` has rate limiting.

### 8.5 Shodan oss plan restriction

The `oss` (free) plan covers a shared dataset of well-known IPs only. CDN/anycast
IPs (e.g. resolved from `google.com`) return 403 even with a valid key. This is
expected and handled gracefully in `shodan_client.py`. Use `8.8.8.8` or `1.1.1.1`
to test connectivity. See `scripts/shodan-test.sh` for a two-tier test.

### 8.6 dns_enumerator.py is sensitive to str_replace

This file has been accidentally doubled twice during edits. After every change,
verify: `grep -c "def _dnsdumpster_api" scanner/dns_enumerator.py` must return `1`.
Also run `python3 -m py_compile scanner/dns_enumerator.py` before deploying.

### 8.7 Found during v1.12.0 (not yet addressed)

- ~~**`/api/runs` payload.**~~ Resolved in delta 04: `domain_count` instead of the list.
  Each run row included its full `domain_list` JSON
  (up to ~5,200 names); 20 runs ≈ MBs per Scan-tab load. Return a count
  instead.
- **`/api/assessments?region=` / `?country_code=`** call
  `db.get_domain_org()` once per row (N queries); the dashboard filters
  client-side so it is not on the default path.
- **A scheduled scan interrupted by a restart re-runs from the beginning**
  (the scan itself has no resume; the SSL Labs sweep does). Deploys that
  touch `scanner/`/`scheduler/` during a monthly run cost a full rerun.
- **Header nav overflows** horizontally below ~600 px.
- **`VERSION` is not a restart trigger** in `scripts/deploy.sh` / `sync-tree.sh`
  (found when preparing v1.13.0). A commit that changes only `VERSION` and
  documentation is copied without a restart, and the interface shows the old version
  until `sudo systemctl restart pqc-monitor-web`. Fix: add `VERSION` to
  `WEB_TRIGGERS` in both scripts.
- **`scripts/deploy.sh` does not delete** files removed from the repository; list
  them with `scripts/sync-tree.sh --prune`.
- Done in delta 28: `apscheduler` dropped from `requirements.txt` (with
  `pyOpenSSL`, `python-nmap`, `httpx`, `python-dateutil` and `rich`, none imported).

### 8.8 Code review 2026-10-16 (fixed in deltas 01–13)

Verified against `main` (v1.12.0 + docs commits). None of these items is fixed
by the CBOM delivery. Each is fixed in its own delta (01–13, stacked on the CBOM
commit and applied in order); items 12–14 were found while fixing the others.
Every item below says which delta fixed it. All are released in v1.13.0.

1. **`save_assessment` regression.** Commit `69a9259` (perf: index
   domain_extra…) reverted fix `ae26eef` an hour after it landed. The INSERT
   again omits `services_assessed` and `key_types`, so every row written
   since 2026-07-12 has `0`/`NULL`. The audit's invariant checks fire again,
   and `scripts/backfill_services_assessed.py` needs to run again after the
   fix. This is the P3 class of bug (§11).
   **Fixed — delta 01 (`fix(data)`, 2026-10-16).** INSERT restored;
   `tests/test_data_integrity.py` checks that no column is left NULL. After deploying,
   run `scripts/backfill_services_assessed.py --dry-run`, then run it without
   `--dry-run`. It now also fills rows of score-only reassessment runs from the latest
   probed run.
2. **`Orchestrator.reassess_run` loses PQC.** It is used by
   `POST /api/reassess`, `pqc_monitor.py reassess` and the legacy dashboard.
   It does not pass `group_enum`, so every reassessed row becomes
   `has_pqc=False` with basis "negotiated" and is then the newest row. It
   also drops the chain, cipher and CDN extra findings, and it feeds failed
   probes to the assessor. `scripts/reassess_all.py` does all of this
   correctly; reuse its logic.
   **Fixed — delta 03 (`fix(reassess)`).** `scanner/reassess.py` is shared by
   `Orchestrator.reassess_run` and `scripts/reassess_all.py`. Each domain is re-scored
   from one probed run: its raw scans, plus the chain, cipher_enum, cdn and group_enum
   blobs of that run only. Extra findings are rebuilt and `service_type` is kept.
   Re-assessing a re-assessment run falls back to the newest probed run at or before it.
   `/api/reassess` is still synchronous: about 3.4 ms per domain locally, so very large
   runs on the VM should use the script instead.
3. **RBAC leaks.**
   - `/api/export` has no scoping: analysts and community managers download
     every domain. The user manual (§10) says these exports are scoped; they
     are not.
   - The Scan tab's Export buttons call `/api/export` without `/app`, so they
     return 404 in production.
   - `/api/runs` sends every run's `domain_list` to all users (§8.7).
   - `GET /api/schedules` is unscoped.
   - `/api/ct/stats`, `/api/ct/timeline` and `/api/roadmap/stats` are global
     aggregates.
   **Fixed — delta 04 (`fix(rbac)`).** All six endpoints are scoped through
   `_visible_domains()`, and the Export buttons use `/app/api/export`. The user manual's
   claim in §10 ("exports are scoped") is now true. `tests/test_rbac_scoping.py` covers
   these endpoints.
4. **`chain_validator` analyses only the leaf.** On Python 3.13,
   `SSLSocket.get_verified_chain()` returns DER `bytes`. The code then calls
   `.public_bytes()` on them, hits `AttributeError` and silently falls back to
   the leaf. This was reproduced against a local 3-certificate chain on 3.13.
   Intermediate and root analysis has never run in production. Fix: use
   `get_unverified_chain()` (the chain as sent) and accept `bytes`.
   **Fixed — delta 07 (`fix(scanner)`).** `_peer_chain_der()` reads the chain as sent.
   Fixed in the same delta: out-of-order chains are no longer "incomplete"; self-signed
   roots' signature hashes are ignored; weakest link by security strength (#13).
   `tests/test_chain_extraction.py` uses local TLS servers with generated 2- and 3-cert
   chains. Chain data refreshes on the next scan of each domain;
   `scripts/reassess_all.py` applies only the scoring part to stored blobs.
5. **`primary_port` is hard-coded to 443** in `_scan_domain`. Chain, cipher
   and group enumeration always probe 443, so mail-only hosts (25/465/587)
   never get offered-group data and are graded on the "negotiated" basis;
   `service_type` is always web. Use the first successful direct-TLS port (or
   run per TLS port).
   **Fixed — delta 08 (`fix(scanner)`).** `orchestrator.select_primary_port()` /
   `select_service_port()`. STARTTLS-only hosts skip chain, cipher and group enumeration;
   delta 09 adds offered groups over SMTP STARTTLS. HSTS is assessed only for chains on
   443/8443. `tests/test_primary_port.py` covers it. The data changes on the next scan;
   `scripts/reassess_all.py` corrects `service_type` from stored scans.
   **STARTTLS part — delta 09 (`feat(scanner)`).** STARTTLS-only hosts get `group_enum`
   over SMTP/IMAP/POP3 STARTTLS (server-preference enumeration, §2.11 "STARTTLS (delta 09)").
   `tests/test_group_enum.py` runs it against local OpenSSL servers (direct TLS, SMTP
   with and without STARTTLS).
6. **Client IP is spoofable.** `_get_client_ip()` takes the leftmost
   `X-Forwarded-For` value, which the client controls, because nginx
   *appends*. The per-IP limits on `/login` and `/forgot`, and the audit IPs,
   can be forged. Use `X-Real-IP` set by nginx after `real_ip`, or ProxyFix
   with one trusted hop. Related: the login limiter is in memory per worker.
   **Fixed — delta 05 (`fix(auth)`).** One configurable header is trusted, and only from
   `trusted_proxies`. Production needs `PQC_CLIENT_IP_HEADER=CF-Connecting-IP` in
   `/etc/pqc-monitor/pqc-monitor.env`, followed by a web restart (§9.4).
7. **Domain view shows no TLS ports after a score-only reassess.**
   `_tls_ports_for` reads the raw scans of the newest *assessment's* run,
   which has none. Use the latest probed run, as
   `Database.latest_network_scans_for` does.
   **Fixed — delta 06 (`fix(api)`).** `tls_ports` and `scans` come from
   `latest_network_scans_for()` (two index seeks). The response adds `probed_run_id` and
   `probed_at`. `tests/test_domain_detail.py` covers it.
8. **Time-bomb tests.** `test_trends.TestTrendsAPI.test_admin_sees_all` and
   `test_analyst_scoped_to_own_domains` fail since about 2026-10: their
   fixtures are dated July/August and drop out of the 90-day stale window.
   Make the dates relative to now.
   **Fixed — delta 02 (`test(trends)`).** Fixture dates are relative to now.
9. **TLS 1.3 suites are not enumerated.** `_probe_tls13` stops after the
   server-preferred suite, because the ssl module cannot restrict TLS 1.3
   suites. A raw ClientHello (as in `group_enum`) would fix it. The TLS 1.2
   probe list also lacks the ECDHE-ECDSA CBC suites.
   **Fixed — delta 10 (`fix(scanner)`).** Raw TLS 1.3 ClientHello per suite
   (`_probe_tls13_raw`, reusing `group_enum._build_client_hello`) and raw TLS 1.2 probes
   for the legacy suites (#14). `tests/test_cipher_enum_raw.py` runs real OpenSSL servers
   (default suites; NULL and anonymous at SECLEVEL 0; `openssl s_server` with CCM-only
   TLS 1.3) and a fake server for 3DES and RC4.
10. **`community` CLI subcommands open the wrong DB.** They read
    `ctx.obj.get("db_path")`, but `ctx.obj` is `{"config": …}`, so they always
    open the relative `data/pqc_monitor.db`.
   **Fixed — delta 11 (`fix(cli)`).** `_db_path(ctx)`; `tests/test_cli_community.py`.
   Check for a stray `data/pqc_monitor.db` under the directories the CLI was run from
   (e.g. `/opt/pqc-monitor/data/` when it is not the configured path).
11. Low:
    - `get_latest_assessments` returns duplicate rows for domains in more
      than one org.
    - `get_latest_domain_extra` reads every blob of a domain and filters in
      Python.
    - The `tls_probe` certificate parser stores no EC curve name or full DN,
      and its signature map lacks PSS and ML-DSA.
    - After ↻ Refresh the Dashboard's org/region/country selects keep their
      value, but the table is unfiltered.
    - Admin org buttons put `esc(name)` inside a JS string in an `onclick`
      attribute. That is self-XSS by admins only, but should use
      `data-*` attributes.
   **Backend items fixed — delta 12 (`fix(data,scanner)`)**: one row per domain, per-type index
   seeks, `scanner/cert_fields.py` (curve, DNs, PSS/ML-DSA/SLH-DSA names, unloadable keys).
   `tests/test_low_fixes.py`. Not changed: the `/api/assessments` region and country
   filters still call `get_domain_org()` once per row. **UI items — delta 13.**
   **UI items fixed — delta 13 (`fix(ui)`)**: filters survive Refresh; inline handlers take
   values from `data-*` attributes. Checked in Chromium (Playwright) with an organisation
   named `O'Brien "Bank" & <b>Co</b>');alert(1);//`. `tests/test_ui_handlers.py` guards
   the pattern.
12. **`reassess_all.py` score-only mixed every past scan** (found while fixing
   #2). It used `get_domain_scans(domain)` across all runs, so historical scores were
   averaged in, TLS versions and suites were unioned, and the certificate expiry came
   from the oldest scan (possible false "EXPIRED" findings).
   **Fixed — delta 03.** It now scores the newest probed run only.
13. **Chain weakest-link penalty compared raw key sizes** (found while fixing #4).
   `_assess_chain` subtracted 20 for `weakest_link_bits < 2048`, so every ECDSA P-256/
   P-384 or Ed25519 certificate was scored as weaker than RSA-2048.
   **Fixed — delta 07.** `chain_validator.security_strength()` (SP 800-57) is used
   instead; old blobs are handled by `weakest_strength()`.
14. **Legacy TLS 1.2 suites were never offered** (found while fixing #9). Verified on
   OpenSSL 3.0.13: `set_ciphers()` rejects 3DES, RC4, SEED and EXPORT strings, and the
   default security level silently drops NULL and anonymous suites from the ClientHello.
   Production (3.5.6) should behave the same: weak suites have been compiled out by
   default since OpenSSL 1.1.0, and NULL/anonymous suites are dropped at security level
   1 and above. All 14 "disallowed" probes therefore failed locally, so
   `has_null_cipher`, `has_export_cipher`, `has_anon_cipher`, `has_rc4`, `has_3des` and
   `disallowed_count` were always false/0.
   **Fixed — delta 10.** Those suites are probed with a raw ClientHello (`_RAW_TLS12`).

### 8.9 Security audit 2026-12-26 (deltas S1–S2)

Full review of the web app, auth, admin panel, reports, scanners and deployment
files. Each finding was reproduced against the audited tree before it was fixed.
All fixes are released in v1.13.0.

**Delta S1 — exposure of accounts, e-mails and password hashes.**
Tests: `tests/test_security_exfiltration.py`.

| # | Severity | Finding | Fix |
|---|----------|---------|-----|
| S1.1 | Critical | Pre-auth stored XSS: the Audit Log rendered the username of failed logins as HTML. Reproduced in Chrome: one anonymous POST to `/login`, and an administrator opening the Audit Log created a second admin account. Also reachable by any user through `/api/export?format=`. About 50 more raw values in `admin/routes.py` and `dashboard/app.py` (CT certificate names, SSL Labs data, list and region names) | `esc()` on every value; SSL Labs URL built from the domain |
| S1.2 | Critical | Local file read through the PDF reports: `/api/regions/<name>/report.pdf` and `/api/countries/<cc>/report.pdf` put the URL segment into WeasyPrint HTML. As community manager, `<link rel=attachment href="file:///…db">` returned the whole database | `html.escape` on every value, `url_fetcher` that refuses everything |
| S1.3 | Critical if a template key is live | `PQC_SECRET_KEY` was never read by the web app when `config.yaml` existed, and the template key was accepted, so an `install.sh` installation signed its sessions with a public key | `_pick_secret()` in `app_factory.py`: environment first, then config; template and short keys are refused |
| S1.4 | High | Reset link host taken from the `Host` header when `reset.base_url` is blank | `base_url` is required |
| S1.5 | Medium | Open redirect after login (`/<TAB>/host`) | `_safe_next()` |
| S1.6 | Medium | `/api/summary` sent `domain_list` of the last 5 runs to every user (missed in §8.8 #3) | `list_runs_brief()` with the user's domains |
| S1.7 | Medium | Missing or invalid `config.yaml` → empty database with the default admin | Fail closed |
| S1.8 | Low | No `Cache-Control` on per-user data. Cloudflare caches `*.csv` and `*.pdf` by default; only the `Set-Cookie` header prevented it | `no-store` |

**Delta S2 — hardening.** Tests: `tests/test_security_hardening.py`.

| # | Severity | Finding | Fix |
|---|----------|---------|-----|
| S2.1 | High (Docker only) | `docker-compose.yml` started the legacy `dashboard/app.py` app: no login, CORS `*`, port 5000 on every interface | Gunicorn + `app_factory`; localhost only; CORS removed; the legacy module refuses to run on its own |
| S2.2 | Medium (new installs) | Default password `changeme123` with no forced change | `PQC_ADMIN_PASSWORD` or random + forced change |
| S2.3 | Medium | Account enumeration by response time: SMTP inside the `/forgot` request; no hash for disabled or locked accounts. No limit per account on reset e-mails | Background thread, equal hashing, one link per 2 min |
| S2.4 | Medium | A scanned domain's DNS could point the scanner at localhost, the metadata service or the internal network | `non_public_addresses()` check in `_scan_domain`; `scanning.allow_private_addresses` |
| S2.5 | Medium | Third-party script (cdnjs, no integrity hash) with full access to an admin session | Own copy from the npm package, `/assets/vendor/` |
| S2.6 | Low | Endless or dripping STARTTLS reply held a scan thread and grew memory | Size and time limits |
| S2.7 | Low | Anonymous login names stored without a length limit (disk) and logged raw (forged log lines) | Truncate, `%r`, `MAX_CONTENT_LENGTH` |
| S2.8 | Low | CSV formula injection; URL text in `Content-Disposition`; group report downloads not audited | `csv_safe()`, `_download()` |
| S2.9 | Low | E-mail addresses in the journal; HTTP 500 and unlimited rows on bad audit-log parameters | Removed; validated |

**Delta S3 — audit log retention.** Requirement: keep at least 13 months,
configurable per environment. `Database.purge_audit_log()` is called by the
scheduler daemon at start and daily; `audit.retention_months` /
`PQC_AUDIT_RETENTION_MONTHS`. A month counts as 31 days, so nothing is deleted
early. It covers the `audit_log` table only: journald and Cloud Logging have
their own retention. Tests: `tests/test_audit_retention.py`.

**Delta S4 — login throttling (schema v19).** Anyone who knew a username could
keep the account locked: ten failures locked it for 15 minutes, and then one more
locked it again. Design: OWASP "device cookies" and NIST SP 800-63B-4 §3.2.2.
Tests: `tests/test_login_throttle.py`.

- `AuthStore.authenticate(username, password, device_token)` counts failures in
  `login_devices` for a known browser, in `users` for all others. 5 free attempts,
  then 30 s doubling to 1 h, stop at 100. A known browser that is blocked falls
  back to the shared count. Attempts made during a wait are not counted.
- The `pqc_device_<hash of username>` cookie is a random token, stored as SHA-256
  like the reset tokens (revocable, unlike an HMAC cookie). It grants no access. It
  is set after a login, a password change and an e-mailed reset, and replaced
  each time. `set_password()` revokes all of the user's browsers.
- Any successful login clears all of the user's counts.
- Deviation from NIST: after 100 failures the password still works from known
  browsers.
- Recovery needs `mail.enabled`, `reset.base_url` and a real e-mail address on
  every account. Last resort, on the server:
  `UPDATE users SET failed_logins=0, locked_until=NULL WHERE username='…';`

Checked and found sound: SQL (parameterised; the f-strings only build column
allow-lists and placeholders), CSRF guard, password hashing, reset tokens
(hashed, single use, expiring), RBAC on every `/admin` and `/app` route,
`yaml.safe_load`, no shell execution or unsafe deserialisation, CBOM export
scoping and file name.

**Open (accepted or needs a decision):**
- The CSP still needs `'unsafe-inline'` (inline handlers), so it does not stop
  an XSS that gets past `esc()`. Fix together with [T4-4].
- Accepted (2026-12-26): reset tokens are part of the URL, so nginx, Gunicorn and
  Cloud Logging record them. They are single use and expire after 45 minutes.
- Delta S4 residual: during an attack, a user on a browser never used before has
  to go through the reset e-mail. Trying one password on many accounts is limited
  only per IP address.
- Fixed in delta 26: S2.4 resolved the name before connecting, so a DNS answer
  that changed in between (rebinding) was not caught.
- Fixed in delta 24: `get_latest_assessments()` had lost the delta 12
  de-duplication again (`test_low_fixes…test_one_row_per_domain`).

**Follow-up 2026-12-27 (deltas 14, 24–28).**
- 14: `test_group_enum…test_smtp_starttls` assumed OpenSSL offers no ML-KEM group;
  3.5 does. Compares with the direct-TLS result instead.
- 24: `get_latest_assessments()` one row per domain again; `get_latest_domain_extra()`
  one index seek per type (both delta 12 fixes had been lost).
- 25: S2.6 covered STARTTLS only. `group_enum._recv_record()` (also used by
  `cipher_enum`) and the HEAD request in `chain_validator` / `cdn_detector` now
  have an overall deadline: `scanner/net.py` (`recv_exact`, `https_head`).
  Tests: `tests/test_scanner_deadlines.py`.
- 26: `net.create_connection()` replaces `socket.create_connection()` in every
  scanner module (and `https_head()` via `HTTPConnection._create_connection`, a
  CPython attribute): one resolution, every address must be public unless
  `net.set_allow_private()` (set by `ScanOrchestrator.__init__` from the config).
  AXFR skips a non-public name server. `scan_domains()` logs one summary warning
  with the setting; the CLI shows it on stderr. Tests that start local servers on
  127.0.0.1 opt in with `setUpModule`. Tests: `tests/test_private_addresses.py`.
- 27: legacy `create_app()` removed from `dashboard/app.py` (§9.1). `TestCTAPIEndpoints`
  and `TestRoadmapAPIEndpoints` log in as admin on `app_factory` (`/app/api/...`).
- 28: dead code removed (CHANGELOG 1.13.0, Removed). The suite passes in a
  clean venv built from the new `requirements.txt`. `systemd/pqc-monitor-scheduler.service`
  still says "APScheduler daemon" in a comment; left alone so the unit is not
  redeployed for a comment.
- Fixed in v1.13.0 (§2.12h): `roadmap/generator.py` counted Phase 2 target dates back
  from a fixed 2026-12-31, so new roadmaps had them in the past.
- Not done (medium confidence, decision needed): methods used only by tests,
  config keys never read (`scanning.user_agent`, `scheduler.default_interval_days`,
  `logging.*`), `POST /api/dns-enumerate` (no UI caller), `dnsutils` in the image,
  one-off scripts and duplicate docs.

Rules for new code (from the audit):
- Every value inside an `innerHTML` template goes through `esc()`, wherever it
  comes from. A test fails on raw `${obj.field}` after a tag or quote; numeric
  fields are on an explicit allow-list there.
- Never build WeasyPrint HTML with unescaped values.

### 8.10 Certificate Transparency sources (delta 29, 2026-12-28)

**Symptom.** CT Monitor for a domain with about 100 valid certificates: "✓ Done. 1 domains processed. PQC certs: 0".
Confirmed in production: `ct_queries.error = 'no_results_or_network_error'`,
`total_certs = 0`.

**Root cause.** crt.sh answered 504. `_get()` logged it at DEBUG,
`monitor_domain()` used one value for "failed" and "empty", and
`/api/ct/monitor` returned neither the error nor the total. `_ct_sans()` in the
DNS enumerator hid the same failure.

**Design.**
- `ct/providers.py`: `search()` tries `ct.providers` in order. A failure is a
  `CTError`, never an empty list. All errors reach the UI, the CLI and
  `DnsEnumerationResult.errors`.
- `CTSummary.error` = nobody answered. `CTSummary.note` = answered, but may be
  incomplete (fallback used, quota hit on a later page, limit, time).
- Cert Spotter returns the DER in the search, so one query gives everything. It
  lists oldest first: certificates over `ct.max_certs` (500) are the *newest*.
  Pages are read until an empty one, as documented. Whether each page counts
  against the 10 full-domain queries per hour is not documented.
- From 2027 Cert Spotter returns `cert_der` and `cert_sha256` = null for Merkle
  Tree Certificates. `_facts_from_meta()` builds the record from the other
  fields. `signature_alg = "mtc_proof"` is not counted as PQC by itself.
- crt.sh: an empty answer counts as a failure. On 2026-12-28 it returned `[]` for a
  host with valid certificates at Cert Spotter and ctlogs.dev, and 502 for a
  `%.domain` search.
- ctlogs.dev: one request per certificate; 80 downloads per run without a key
  (limit: 100 requests per hour).
- `cert_id` is only set for crt.sh. The other providers' ids overlap with it and
  `UNIQUE(cert_id, domain) ON CONFLICT IGNORE` would drop rows silently.
- Answers are limited to 16 MB (1 GB VM), redirects are refused, API keys go in the
  `Authorization` header only.
- No schema change.

**Sources analysed** (2026-12):

| Source | Decision |
|--------|----------|
| SSLMate Cert Spotter | Primary |
| crt.sh | Fallback |
| ctlogs.dev | Optional, off by default (licence: non-commercial or paid key, visible link, no redistribution) |
| MerkleMap (merklemap.com) | Discarded: needs a paid subscription; its search returns host names and dates, not certificates |
| SSLBoard (sslboard.com) | Discarded: needs a subscription; no public API found |
| Shodan CT mirror (ctl.shodan.io) | Not used: one request per certificate, no published limits |

**Limits.** The CT Monitor is a manual tool for a few domains. A bulk
`--dns-enumerate` uses the same quota and will fall back to crt.sh after about ten
domains per hour. The same issuance can appear twice in a CBOM if crt.sh gave the
pre-certificate and Cert Spotter the certificate. Cert Spotter also reports
`revoked`; it is not stored, so revoked certificates still appear as valid.

**After deploying.** Query each domain once in CT Monitor: that replaces its old
rows. Domains not queried again keep them.
Tests: `tests/test_ct_providers.py`, `tests/test_ct.py`.

**Final PQC OIDs (delta 30).** `ct_monitor` only had draft and OQS OIDs, so a
certificate with the standard ML-DSA OID counted as classical.
`scanner/cert_fields.py` is now the one table for X.509 algorithm OIDs:

| Algorithm | OIDs | Source |
|-----------|------|--------|
| ML-DSA | 2.16.840.1.101.3.4.3.17–19 | RFC 9881 |
| SLH-DSA / HashSLH-DSA | …3.4.3.20–31 / …3.4.3.35–46 | RFC 9909 |
| ML-KEM (keys) | 2.16.840.1.101.3.4.4.1–3 | RFC 9935 |
| HSS/LMS, XMSS, XMSS^MT | 1.2.840.113549.1.9.16.3.17, 1.3.6.1.5.5.7.6.34, .35 | RFC 9802 |
| Composite ML-DSA | 1.3.6.1.5.5.7.6.37–54 | RFC 10073 |

- HashML-DSA is left out on purpose: RFC 9881 §8.3 does not allow it in PKIX
  certificates.
- Draft OIDs stay in `ct_monitor` to recognise pilots. Falcon (FN-DSA) has no final
  OID here: add it when its standard and the X.509 profile are published.
- Stored CT rows keep their old classification until the domain is queried again.
- Tests: `tests/test_pqc_oids.py`.

---

## 9. Critical Implementation Notes

### 9.1 One Flask app: app_factory.create_app()

`app_factory.create_app()` is the only application. `dashboard/app.py` holds
`DASHBOARD_HTML` only: its unauthenticated legacy `create_app()` (§8.9 S2.1)
was removed in delta 27, and the CT and roadmap API tests run against the
production app.

**Always work in `app_factory.py` + `app_routes.py` + `admin/routes.py`.**

### 9.2 HTML structure of dashboard views

All views are siblings inside `<div class="main">`. A missing `</div>` causes
all subsequent views to inherit `display:none`. Verify after edits:

```python
PQC_ADMIN_PASSWORD=check-password python3 -c "
from app_factory import create_app
app = create_app({'db_path':'/tmp/check.db','https_enabled':False})
c = app.test_client()
c.post('/login', data={'username':'admin','password':'check-password'}, follow_redirects=True)
body = c.get('/app/').data.decode()
main_open = body.find('<div class=\"main\">')
depth = 0; view_depths = {}; i = main_open
while i < len(body):
    if body[i:i+4] == '<div': depth += 1
    elif body[i:i+6] == '</div>': depth -= 1
    chunk = body[i:i+60]
    for v in ['view-dashboard','view-domain','view-domains','view-scan','view-trends',
              'view-ct','view-roadmap','view-settings','view-group_report']:
        if 'id=\"'+v+'\"' in chunk: view_depths[v] = depth
    i += 1
for v,d in view_depths.items(): print(f'  {\"OK\" if d==2 else \"WRONG depth=\"+str(d)}  {v}')
"
```

### 9.3 fetch() path rewrite

Dashboard JS uses `/api/...` paths. Under `/app/` the auth shell rewrites these
to `/app/api/...`. All new JS fetch calls must use `/api/...` paths.

### 9.4 Config: https_enabled and ProxyFix

```yaml
dashboard:
  https_enabled: true   # set true when behind nginx with TLS
```

nginx must pass: `proxy_set_header X-Forwarded-Proto $scheme;`

**Client IP (delta 05).** `auth/middleware._get_client_ip()` feeds the `/login`
and `/forgot` rate limits and the audit log. It honours ONE header,
`dashboard.client_ip_header` / `PQC_CLIENT_IP_HEADER` (default `X-Real-IP`), and
only when the direct peer is in `dashboard.trusted_proxies` /
`PQC_TRUSTED_PROXIES` (default loopback). For `X-Forwarded-For` it takes the
rightmost element. **Production (cloudflared → nginx): set
`PQC_CLIENT_IP_HEADER=CF-Connecting-IP`** in `/etc/pqc-monitor/pqc-monitor.env`,
or configure nginx `real_ip`. Otherwise every request carries X-Real-IP `::1`
and all clients share one rate-limit bucket. CF-Connecting-IP can be trusted only
while nginx is reachable only through the tunnel (listens on localhost, or is
firewalled). If nginx also accepts direct connections, use nginx `real_ip`
(`set_real_ip_from 127.0.0.1; set_real_ip_from ::1; real_ip_header
CF-Connecting-IP;`) and keep the default X-Real-IP: nginx then honours the header
only from cloudflared. The login limiter is still in memory per Gunicorn worker
(2 workers → effectively 2× the limit).

**Static files** live in `static/` and are served under `/assets/` (not `/static/`,
which the sample nginx config aliases). They need no login: never put data there.

### 9.5 Domain-list scoping in new endpoints

Every endpoint returning domain data **must** call `filter_assessments(data, user)`.
Aggregates and exports take a domain scope instead: `_visible_domains(user)` in
`app_routes.py` returns `None` for admins (no restriction) or the user's domain set,
and is passed as `domains=` to `export_*`, `list_runs_brief`, `get_ct_stats`,
`get_ct_timeline` and `get_roadmap_stats`.

### 9.6 Community scoping in group report endpoints

Every group report endpoint must call `_allowed_org_ids(user, db)` and pass the
result to the relevant DB function. Pattern:

```python
@app_bp.route("/api/regions/<path:region>/report")
@require_community_manager
def api_region_report(region):
    db   = _db()
    user = current_user()
    from reports.community_report import build_report
    rows   = db.get_region_aggregate(region, allowed_org_ids=_allowed_org_ids(user, db))
    report = build_report(region, "Region", rows)
    return jsonify(report)
```

### 9.7 DNSDumpster API key configuration

```yaml
dns_enumeration:
  dnsdumpster_api_key: "your-key"
```
Or export `PQC_DNSDUMPSTER_KEY`. Without a key, falls back to HTML scraping
(fragile, dev-only). Test with `scripts/dnsdumpster-test.sh`.

The API returns quota errors as `{"error":"Daily quota exceeded"}` in the body
of a HTTP 429. The enumerator detects this by inspecting `resp.text` before any
status-code branching. Once detected, `_DNSDUMPSTER_QUOTA_EXHAUSTED = True`
prevents all further API calls for the session; passive DNS fallback activates.

### 9.8 Database key in Flask config

The database instance is registered as `current_app.config["PQC_DB"]`, accessed
via `_db()` in `app_routes.py`. **Never use `config["DATABASE"]`** — that key
does not exist and will raise a KeyError.

### 9.9 systemd unit constraints

- No `${VAR:-default}` in `ExecStart` — declare defaults as `Environment=` lines
- `StartLimitIntervalSec`/`StartLimitBurst` belong in `[Unit]`, not `[Service]`
- No inline bash with shell variables in `ExecStartPre` — use a separate script
- `Type=simple` is correct for gunicorn
- The scheduler must **not** `Requires=` the web unit (a web restart would
  restart it and kill in-flight scheduled scans); use `Wants=` + `After=`.
- Unit files are not synced by `deploy.sh`; install them by hand.

### 9.10 level="na" — no-TLS domains

Must be excluded from: score averages, level counts, roadmap generation,
distribution charts, the domain-view switcher and the SSL Labs sweep. Present
in the "No TLS" stat card on the dashboard. Since v1.12.0 each na domain is
DNS-checked monthly (`dns_status`); resolvable ones are rescanned by the
no-TLS auto schedule, unresolvable ones are shown as "No DNS" and skipped.
A domain's latest `dns_status` may be stale once it becomes serviceable again
— always intersect `unresolvable_domains()` with the current na set.

### 9.11 deploy.sh trigger sets

`scripts/deploy.sh` restarts services only when files in their trigger sets are
synced. New Python modules must be added to `WEB_TRIGGERS` or `SCHEDULER_TRIGGERS`.
`scheduler/` is in **both** since v1.12.0 (the web app imports
`scheduler.schedule_audit` and `ScanScheduler`).

### 9.12 SSL Labs API behaviour (verified 2026-09-19)

- `analyze?fromCache=on&maxAge=H` returns a cached report when one exists,
  but on a cache **miss it starts a new assessment** (`DNS`/`IN_PROGRESS`).
  Never call it in bulk outside `SSLLabsSweep`.
- `/info` gives `maxAssessments`, `currentAssessments`,
  `newAssessmentCoolOff` (ms) for the registered email — the sweep derives
  its concurrency and start spacing from it.
- 429 = too many concurrent/new assessments for this client; 529 = service
  overloaded; 503 = maintenance; 441 = email not registered/invalid.
- SSL Labs tests HTTPS (443) only; mail-only hosts return ERROR
  ("Unable to connect to the server") — the sweep only targets domains with a
  successful 443 handshake in their latest run.

### 9.13 Scheduler rules (v1.12.0)

- `scheduled_scans.next_run` is authoritative; never rely on process uptime.
  Change a schedule by updating the row — the daemon picks it up within a
  minute.
- Run labels: anything started by the scheduler must pass
  `notes="scheduled:#<id> <name>"` to `scan_domains()` (the `interrupted`
  marking and the Scan History Source column depend on the prefix).
- Auto schedules are identified by `config_json.auto` (or, for legacy row #1,
  by name). Use `ensure_auto_schedules()` / `--create-monthly`, not manual
  INSERTs, to create them.
- Tests drive the scheduler synchronously with `tick()` + `wait_idle()` and a
  fake orchestrator (`tests/test_scheduler_sweep_dns.py`).

---

### Trends model (`data/trends.py`)

- `compute_trends()` is pure (no DB, no Flask); the routes pass rows from
  `Database.get_trend_rows(domains)` and schedule intervals from
  `Database.get_scan_schedule_intervals(domains)` (SSL Labs sweeps excluded;
  non-auto schedules only count if their list overlaps the scope).
- Snapshot = carry-forward of each domain's latest assessment to the end of
  each period; stale cut-off = 3 × longest scan interval, clamped 7–400 d.
  The last period is partial and plotted at "now".
- Buckets are UTC calendar periods (ISO weeks start Monday). The frontend x
  axis is linear epoch-ms with ticks placed by `trendTimeAxis()`, so no
  Chart.js date adapter or extra CDN is needed.
- `/api/trends` results are cached per Gunicorn worker (`_TRENDS_CACHE` in
  `app_routes.py`, LRU 64, TTL 300 s). Key: `db.get_assessments_version()`
  (count, max id), SHA-1 of the scope's domain set, all
  params and the schedule intervals. `meta.cached` / `meta.compute_ms` report
  it. The browser keeps its own 120 s cache per query string.
- Every query on the `/api/trends` request path must avoid a table scan of
  `assessments` (rows carry large `findings_json`; production has 1 GB RAM).
  `get_assessments_version()` is `COUNT(*), MAX(id)` only; a test checks the
  query plan. Run `scripts/add_trend_index.py` once per database (services
  stopped) to create `idx_assessments_trend`; the code works without it.
- Production runs behind a Cloudflare Tunnel (cloudflared → nginx on
  localhost). Measured: full read + daily compute ≈ 0.4 s; the 4–5 s seen
  were requests queued behind `/api/assessments` on 2 sync workers.
- `get_sector_trends()` (per-run aggregation) is kept only for the text
  report in `reports/report_generator.py`.
- Cost is O(rows + buckets × domains); ~36k rows × 53 weekly buckets × 3k
  domains takes ~0.1 s (daily over a year: ~0.3 s).

## 10. Planned Features — Prioritised Backlog

### Tier 1 — Config / data changes only

- **[T1-1]** Fix AV false positives — move cipher strings to JSON, replace dynamic imports
- **[T1-2]** Geography / region on domain lists — schema: next free version
  after 2FA (v20)
- **[T1-3]** Expiry warnings in dashboard — `cert_expiry_days` already stored
- **[T1-4]** Export roadmap as PDF/DOCX
- **[T1-5]** Asset criticality weighting

### Tier 2 — New columns + existing module extension

- **[T2-1]** Service type UI filtering (schema delivered v1.2.0; UI work remains)
- **[T2-2]** Per-domain resource aggregation view
- **[T2-3]** Geographic coordinates on assessments
- **[T2-4]** Executive PDF reporting
- **[T2-5]** Budget and resource estimation in roadmap

### Tier 3 — New modules, moderate complexity

- **[T3-2]** Geographic map view (choropleth + dot; requires T2-3; Leaflet.js)
- ~~**[T3-3]** SSL Labs integration~~ — **delivered in v1.9.0**; bulk collection
  reworked in v1.12.0 as the throttled weekly sweep (display-only grade)
- **[T3-4]** Sector benchmarking (AVG score by sector+region across all runs)

### Tier 4 — Significant architectural changes

- **[T4-1]** Multi-resource domain model
- **[T4-2]** Trend alerting and notifications (email/webhook)
- **[T4-3]** SAML / OIDC authentication
- **[T4-4]** Dashboard frontend separation (static/ + Jinja2 templates)

### User management (spec: `HANDOVER_user_mgmt.md`)

- **[UM-1]** ~~Self-service password reset by email + auth hardening~~ —
  **delivered in v1.11.0 (Phase 1)**. Old-password-on-change was already
  enforced for self-service. Follow-up: add the missing automated tests for the
  Phase 1 paths (see §2.12).
- **[UM-2]** **2FA (TOTP), optional per user — Phase 2, next session.** Schema
  **v20**; `pyotp` dependency; QR rendered client-side. Changes the login flow
  (intermediate pending-2FA state), backup codes, admin disable-path. Full
  design in `HANDOVER_user_mgmt.md` §Phase 2.
- **[UM-3]** Self-service **email change** (require current password; optional
  double-opt-in verification if the mailer is enabled). Parked in Phase 2.

### Scheduling

- **[SCH-1]** ~~Schedule coverage audit + monthly auto-schedule~~ —
  **delivered in v1.11.0** (`scheduler/schedule_audit.py` + `scripts/schedule_audit.py`).
  ~~Follow-up: a low-frequency discovery sweep for `level=na` domains~~ —
  **delivered in v1.12.0** as the monthly no-TLS rescan with DNS presence
  tracking.
- **[SCH-2]** Resume for interrupted scheduled scans (skip domains already
  assessed in the interrupted run) — see §8.7.
- **[SCH-3]** Surface schedule health on the dashboard (next run, last run,
  overdue flag, last sweep summary) — pairs with P7/P8.

---

## 11. Consistency Prevention Roadmap

**Added 2026-07-12.** `scripts/audit_db_consistency.py` (Appendix D) *detects*
inconsistencies; this section is the prioritised plan to *prevent* them at the
source. Ordered by benefit relative to the size of the change to the existing
code base — P1–P3 are small and eliminate whole bug classes; do them first.
Status: **proposed, not yet implemented** — run the audit on production first,
clean the ERRORs it reports (orphans, invariant rows, malformed domains), then
start here. Each item is sized S/M/L and lists the files to touch.

> **Delivered in v1.11.0 (auth path):** several security-hardening items
> adjacent to this roadmap shipped with User-Management Phase 1 —
> **CSRF protection** (`auth/csrf.py`), **`secret_key` hard-fail in production**
> (was a silent per-process random fallback that breaks multi-worker gunicorn
> sessions), **constant-time authentication** for unknown usernames, **email
> validation** in `create_user`/`update_user`, and **session invalidation on
> password change** (`users.session_epoch`). The new `password_reset_tokens`
> table declares its FK with `ON DELETE CASCADE` (relevant to P1).

### P1 — Enable `PRAGMA foreign_keys=ON` (S)

**Why:** SQLite ships with FK enforcement OFF, which is why orphan rows in
`domain_organisations`, `community_organisations`, `user_*` and scan-keyed
tables are possible at all. The schema already declares `ON DELETE CASCADE`;
it just isn't enforced.

**How:** in `data/database.py`, every place a connection is created (the
`Database` connection helper — search for `sqlite3.connect`) execute
`PRAGMA foreign_keys=ON` immediately after connect. Same in `auth/store.py`
if it opens its own connections.

**Gotchas:** enforcement applies to *new* operations only — existing orphans
don't fail, but a `DELETE FROM organisations` will now cascade for real. Run
the audit and remove orphans **before** enabling, then re-run
`PRAGMA foreign_key_check` to confirm clean. Note `scheduled_scans` and the
scan-keyed tables (`raw_scans.run_id` etc.) only benefit if their FKs are
declared — check the CREATE statements and add FK clauses via migration where
missing (table-rebuild pattern, or accept trigger-based checks from P3).
(v1.12.0: the SSL Labs sweep schedule row has `domain_list_id` NULL — keep the
FK nullable.)

**Test:** insert a `domain_organisations` row with a bogus `org_id` → must
raise `IntegrityError`.

### P2 — Single `canonical_domain()` choke point (S/M)

**Why:** the MX-priority bug class, case variants (`WWW.xxxxx.xxxx` vs
`www.xxxxx.xx`), trailing dots and punycode/unicode IDN duplicates all exist
because normalisation happens per-module, inconsistently. One function, called
at every ingress, removes four audit categories.

**How:** new `data/domains.py` with `canonical_domain(value) -> str`:
strip → lowercase → rstrip `'.'` → IDN unicode→punycode (`encode('idna')`)
→ validate against the FQDN regex (lift `_DOMAIN_RE` and `norm_domain()` from
`scripts/audit_db_consistency.py`) → return `''` on malformed input (callers
decide reject vs skip). Call it at: domain-list create/update endpoints
(dashboard API), scan-target expansion (scanner entry point), dns_enum
ingestion (consolidate with `normalise_mx_host` in
`scripts/fix_mx_entries.py` — move that logic here), org assignment
endpoints, and CT query submission.

**Gotchas:** decide the canonical IDN form once (punycode recommended —
ASCII-safe everywhere) and render unicode only at display time. Historic rows
stay as-is until cleaned with `fix_mx_entries.py`-style scripts.

**Test:** parametrised unit test with the fix_mx_entries cases plus IDN pairs
(`españa.es` ↔ `xn--espaa-rta.es`).

### P3 — DB-level invariants (S/M)

**Why:** the 1.9.1 scoring bug (`services_assessed=0` with `level='weak'`)
sat undetected because nothing at the storage layer forbids it. **Proven on
2026-07-12:** `save_assessment()` had silently dropped `services_assessed`
AND `key_types` from its INSERT since the columns were added — every row in
production carried the defaults. A `CHECK`/trigger would have made this an
insert failure on day one instead of 11,900 silently wrong rows. (Write path
fixed; historic rows reconstructed by
`scripts/backfill_services_assessed.py`.)

**How:** SQLite can't `ALTER TABLE … ADD CHECK`, so prefer **triggers** in a
new migration (avoids the table-rebuild pattern): `BEFORE INSERT` and
`BEFORE UPDATE` on `assessments` with
`SELECT RAISE(ABORT, '…') WHERE NEW.services_assessed=0 AND NEW.level!='na'`,
plus score-range and level-set triggers. Add
`CREATE UNIQUE INDEX idx_assess_run_domain ON assessments(run_id, domain)` —
**deduplicate first** (the audit's section G suggested-SQL keeps `MAX(id)`).

**Gotchas:** reassessment flows must UPDATE-or-replace rather than blind
INSERT once the unique index exists — check `reassess_all.py` and the
assessment writer in the scanner pipeline.

### P4 — Geo: derive, don't triplicate (M)

**Why:** `country_code`, `country`, `region` are three independently editable
columns on `organisations`; drift is guaranteed (audit section E).

**How:** treat `country_code` as the only stored fact. Resolve `country` and
`region` at read time through `data/geo_inference._load_table()` (index by
country_code), or keep the columns but add a `resync_geo()` maintenance
function (invoked at startup or from a script) that rewrites them from
`tld_geo.csv`. Restrict the org create/edit API to accept `country_code`
only.

**Gotchas:** codes absent from `tld_geo.csv` must keep their stored display
values; region granularity — if you want finer regions than the CSV
("Southern Europe" vs "Europe"), enrich the CSV rather than hand-editing
org rows, otherwise the audit will keep flagging them.

### P5 — Auto-inherit org assignment at discovery time (M)

**Why:** this is the workflow gap: scans (list- or TLD-driven) plus dns_enum
discovery create domains that never get grouped, so dashboards by org/
community silently under-count. Audit section H finds them after the fact;
this closes the gap at write time.

**How:** migration adds `source TEXT DEFAULT 'manual'` to
`domain_organisations`. In the scanner pipeline where discovered hosts
(dns_enum `tls_candidates`, MX hosts) become scan targets — and where scan
targets are first persisted — compute the registrable domain (lift
`registrable()` from the audit script into `data/domains.py`, P2) and look it
up against existing assignments: exactly one org → insert with
`source='inherited'`; several orgs → skip and log. Optionally surface a
"pending assignment" admin view for the skipped/ambiguous ones.

**Gotchas:** respect P2 normalisation before lookup; make the insert
idempotent (`INSERT OR IGNORE`, the PK is `(domain, org_id)`).

### P6 — Org create/edit guardrails in the UI/API (M)

**Why:** duplicate/similar org names and wrong geo values enter through the
admin forms.

**How:** on org create/update: (a) fuzzy-match the submitted name against
existing orgs — normalise (lowercase, strip accents/punctuation/legal
suffixes; lift `norm_org_name()` from the audit script) then
`difflib.SequenceMatcher ≥ 0.87` — and require an explicit confirm on match;
(b) run `infer_from_domains()` (already exists in `data/geo_inference.py`)
over the org's domains and warn when the submitted `country_code`
contradicts the inference.

### P7 — Scheduler run watchdog (S)

**Why:** crashed runs stay `status='running'` forever (audit section G).

**Partly delivered in v1.12.0:** at daemon start, runs with notes
`scheduled:%` still `running` are marked `interrupted`
(`Database.mark_interrupted_runs`). **Remaining:** manual / web-initiated
runs, and a periodic (not just startup) pass with a configurable timeout
(`config.yaml` key, default 24h), mirroring the audit's `STUCK_RUN_HOURS`.
Add it as a job kind in the DB-driven scheduler (no APScheduler).

### P8 — Schedule the audit itself (M)

**Why:** inconsistencies should surface days after they appear, not when a
dashboard number looks odd.

**How:** refactor `scripts/audit_db_consistency.py` so the checks are
importable (move the check functions + `Report` into `data/consistency.py`;
the script becomes a thin CLI). Add a weekly job kind to the DB-driven
scheduler that runs the checks and stores the ERROR/WARN/INFO counts (new
small table `consistency_reports` or an `audit_log` action). Dashboard admin
card shows the latest counts with a drill-down to the text report.

**Suggested order of work for the next session:**
1. Run the audit on production; apply reviewed fixes for ERRORs
   (orphans → FK cleanup; invariant rows → `reassess_all.py` /
   `fix_notls_level.py`; malformed domains → `fix_mx_entries.py`).
2. Implement P1 + P3 (lock the door), then P2 (normalisation), each as one
   conventional commit with tests.
3. P4–P8 in order as time allows; P5 depends on P2's `data/domains.py`.

---

## Appendix A — Running the Test Suite

Current suite: **882 tests** (839 at v1.13.0 + 43 added since). All pass
(the two date-dependent `test_trends.TestTrendsAPI` tests were made relative to
the clock in delta 02). `test_cbom.py` validates
against the CycloneDX schemas only when `pip install -r requirements-dev.txt`
has been run; without it that one test is skipped.

```bash
source .venv/bin/activate
python3 -m unittest discover -s tests -p 'test_*.py'
python3 -m unittest tests.test_auth -v   # specific module
python3 tests/seed_demo_data.py --runs 3  # seed demo data
python3 pqc_monitor.py dashboard          # → http://localhost:5000  admin / PQC_ADMIN_PASSWORD, else see the log
```

---

## Appendix B — Deployment Quick Reference

```bash
# Service management
sudo systemctl enable --now pqc-monitor.target
sudo systemctl status pqc-monitor-web
journalctl -u pqc-monitor-web -f
journalctl -u pqc-monitor-scheduler -f

# Config files
/etc/pqc-monitor/config.yaml       # perms: 640 root:pqcmonitor
/etc/pqc-monitor/pqc-monitor.env   # perms: 640 root:pqcmonitor

# Runtime data
/var/lib/pqc-monitor/pqc_monitor.db

# Deploy
sudo scripts/deploy.sh --dry-run
sudo scripts/deploy.sh
# after a systemd unit change (not handled by deploy.sh)
sudo cp systemd/pqc-monitor-scheduler.service /etc/systemd/system/ && sudo systemctl daemon-reload

# Schedules (v1.12.0 — no restart needed after changes)
./pqc_monitor.py list-schedules
python3 scripts/schedule_audit.py                                # read-only audit
python3 scripts/schedule_audit.py --create-monthly --dry-run
python3 scripts/schedule_audit.py --create-monthly --refresh-dns # create/refresh auto schedules + DNS check

# SSL Labs (normally the weekly sweep does this)
./pqc_monitor.py ssllabs-sweep --dry-run      # pending hosts + account limits
./pqc_monitor.py ssllabs-sweep --limit 20     # small manual batch

# Connectivity tests
bash scripts/shodan-test.sh         # tests 8.8.8.8 (free) + google.com (paid)
bash scripts/dnsdumpster-test.sh    # tests API key + quota status

# DNS enumeration
./pqc_monitor.py scan --domains list.txt --dns-enumerate
./pqc_monitor.py scan --domains list.txt --dns-enumerate --skip-scanned
./pqc_monitor.py scan --domains list.txt --dns-enumerate --skip-scanned --force

# One-time DB fix for existing installs (no-TLS → na)
python3 scripts/fix_notls_level.py --dry-run
python3 scripts/fix_notls_level.py
```

---

## Appendix C — Adding a New Feature: Checklist

1. **New DB columns** → add migration to `data/migrations.py`, next free number (v20 is planned for TOTP)
2. **New DB methods** → add to `data/database.py` `Database` class
3. **New scan step** → add module in `scanner/`, wire into `orchestrator._scan_domain`
   (external rate-limited services such as SSL Labs belong in a scheduled job, not the scan)
4. **New API endpoint** → `app_routes.py` (analyst/community_manager) or `admin/routes.py` (admin)
   - Always add `@require_auth` (or `@require_admin` / `@require_community_manager`)
   - Always call `filter_assessments()` for domain data
   - Always call `_allowed_org_ids()` for community-scoped group data
5. **New dashboard view** → add HTML view div inside `<div class="main">` in `dashboard/app.py`
   - Verify all view divs at depth=2 using script in §9.2
6. **New periodic job** → add a `kind` to `ScanScheduler._execute()` and create its row via `schedule_audit` (no APScheduler)
7. **New tests** → add to appropriate `tests/test_*.py`
8. **Version bump** → edit `VERSION` file, add row to §2 table, add §2.x detail section
9. **CHANGELOG** → add entry under new version heading
10. **RBAC** → add permission strings to `PERMISSIONS` in `auth/models.py` if needed
11. **Deploy script** → add new Python module to `WEB_TRIGGERS` / `SCHEDULER_TRIGGERS`
12. **Lint check** → `python3 -m py_compile <file>` before delivering any Python file

---

## Appendix D — Operational Scripts

| Script | Purpose |
|--------|---------|
| `scripts/deploy.sh` | Incremental git→/opt/pqc-monitor sync; restarts only affected services (does not install systemd units) |
| `scripts/sync-tree.sh` | Full-tree repo→/opt audit/sync (excludes `.git`; never clobbers local config unless forced) |
| `scripts/add_trend_index.py` | One-time covering index `idx_assessments_trend` for Trends; run with services stopped |
| `scripts/reassess_all.py` | Reassess/rescan every domain (`--rescan`, `--only-missing`, `--only-missing-groups`); score-only re-scores each domain's newest probed run via `scanner/reassess.py` (shared with `/api/reassess`) |
| `scripts/pqc_selftest.py` | PQC group-enum self-test (GREASE gate first) + testssl.sh cross-check |
| `scripts/fix_mx_entries.py` | Repair malformed MX host keys across domain-keyed tables + `dns_enum` blobs |
| `scripts/backfill_services_assessed.py` | Backfill `services_assessed` / `key_types` on old assessment rows |
| `scripts/mail_selftest.py` | Verify SMTP relay credentials from the shell (local + starttls + ssl) |
| `scripts/schedule_audit.py` | Schedule coverage audit; `--create-monthly` creates/refreshes the auto schedules (main, no-TLS rescan, SSL Labs sweep) and repairs stale `next_run`; `--refresh-dns`, `--no-ssllabs`, `--sweep-interval-days`, `--include-na` |
| `pqc_monitor.py ssllabs-sweep` | Run the throttled SSL Labs sweep now (`--dry-run`, `--limit`, `--concurrency`, `--max-age-days`, `--domain`) |
| `pqc_monitor.py list-schedules` | List schedules with kind, next and last run |
| `scripts/shodan-test.sh` | Two-tier Shodan key + plan test (8.8.8.8 free; google.com paid) |
| `scripts/dnsdumpster-test.sh` | DNSDumpster API key test; reports record counts per type |
| `scripts/fix_notls_level.py` | One-time retroactive fix for critical→na no-TLS rows |
| `scripts/bulk_assign.py` | Bulk region/community assignment from org name list |
| `scripts/bulk_org_assign.py` | Bulk domain→org assignment by TLD |
| `scripts/audit_db_consistency.py` | Read-only DB consistency audit (sections A–J) with commented fix SQL; see §11 |
| `scripts/diagnose.py` | Shodan/DNSDumpster connectivity diagnostic |
| `scripts/wait-for-db.sh` | DB readiness poll (systemd ExecStartPre for scheduler) |
