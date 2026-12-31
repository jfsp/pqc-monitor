# PQC-Monitor v1.13.0

**Post-Quantum Cryptography Readiness Monitor**

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](https://python.org)
[![AI-assisted](https://img.shields.io/badge/AI--assisted-Claude%2FAnthropic-purple)](https://anthropic.com)

---

## ⚠️ Disclaimer

> **This software was created with the assistance of Artificial Intelligence (Claude by Anthropic).**
> For informational and research purposes only. No warranties of any kind.
>
> **NON-INTRUSIVE passive reconnaissance only.** No exploit payloads, no malicious content,
> no denial-of-service. Users must have proper authorisation before scanning any systems.
>
> Automated assessments must be reviewed by qualified security professionals before making
> compliance or migration decisions.

---

## Overview

PQC-Monitor assesses the cryptographic posture of web services within a sector and region,
tracking readiness for Post-Quantum Cryptography (PQC) migration. It provides:

- TLS/certificate discovery and analysis across a list of domains
- Scoring against the NIST transition timelines, BSI TR-02102-1, CCN-STIC-221 and ANSSI-PG-083
- Detection of the post-quantum key-exchange groups a server offers, over HTTPS and
  mail STARTTLS, and of servers that offer one but still select a classical group
  for browsers
- Certificate Transparency log monitoring for PQC certificate deployments
- PQC migration roadmap generation with phased action plans
- Role-based web interface: **Admin**, **Community Manager** and **Analyst** roles,
  with domain-list and community scoping
- Periodic scan scheduling with time-based trend tracking: a monthly scan of
  all TLS-serving domains, a monthly rescan of no-TLS domains that still
  resolve in DNS (names that no longer resolve are recorded and skipped), and
  a weekly throttled Qualys SSL Labs sweep
- Per-domain detail screen with findings, recommendations, full TLS details and
  the migration action plan, linkable as `#domain/<name>`
- **CBOM export** per organisation: the observed cryptographic inventory
  (protocols, cipher suites, key-exchange groups including ML-KEM hybrids,
  certificates, keys, algorithms with NIST quantum security levels) as a
  CycloneDX 1.6 (or 1.7) Cryptography Bill of Materials, ready for CBOMkit,
  Dependency-Track or any CycloneDX tool
- **Algorithm search** over that inventory: which services use a given algorithm,
  curve, key size or hash

---

## Contents

- [Architecture](#architecture)
- [Version](#version)
- [Quick Start — Development](#quick-start--development)
- [Production Deployment](#production-deployment)
  - [System Requirements](#system-requirements)
  - [Installation](#installation)
  - [Systemd Services](#systemd-services)
  - [Reverse Proxy (nginx)](#reverse-proxy-nginx)
  - [First Login](#first-login)
- [Configuration](#configuration)
- [Web Interface](#web-interface)
- [Scheduled Jobs](#scheduled-jobs)
- [CLI Reference](#cli-reference)
- [Role-Based Access Control](#role-based-access-control)
- [Updating](#updating)
- [Running Tests](#running-tests)
- [Guidelines](#guidelines)
- [License](#license)

---

## Architecture

```
pqc-monitor/
├── VERSION                     # Single source of truth for version string
├── version.py                  # Python version module (reads VERSION)
├── pqc_monitor.py              # CLI entry point (15 commands + `community` group)
├── app_factory.py              # Flask application factory (RBAC, CSRF, mailer wiring)
├── app_routes.py               # Analyst / community-manager /app/* blueprint
├── install.sh                  # Installer: --demo (dev) / --production
├── Dockerfile                  # Container image (development convenience)
├── docker-compose.yml          # Compose stack for local runs
│
├── auth/                       # Authentication & authorisation
│   ├── models.py               # User, AuditEvent dataclasses; role/permission constants
│   ├── store.py                # SQLite user store, password hashing, reset tokens, audit log
│   ├── middleware.py           # Flask decorators, session helpers, AuthProvider
│   ├── auth_routes.py          # /login, /logout, /change-password, /forgot, /reset/<token>
│   ├── mailer.py               # Optional SMTP mailer (local MTA or authenticated relay)
│   └── csrf.py                 # Synchroniser token + same-origin guard for the JSON API
│
├── admin/
│   └── routes.py               # /admin/* — users, domain lists, orgs, communities, audit
│
├── scanner/                    # Scanning engine
│   ├── orchestrator.py         # Parallel scan coordinator
│   ├── service_discovery.py    # TCP-connect port discovery + DANE/DNSSEC
│   ├── tls_probe.py            # TLS handshake & certificate extraction
│   ├── starttls_probe.py       # SMTP/IMAP/POP3 STARTTLS upgrade (protocol-based dispatch)
│   ├── chain_validator.py      # Full certificate chain analysis
│   ├── cert_fields.py          # X.509 fields shared by tls_probe / chain_validator
│   ├── cipher_enum.py          # Active cipher suite enumeration
│   ├── group_enum.py           # Offered key-exchange group enumeration (authoritative for PQC)
│   ├── dns_enumerator.py       # CT SANs + wordlist + DNSDumpster + passive DNS fallback
│   ├── cdn_detector.py         # CDN detection (Cloudflare, Fastly, Akamai …)
│   ├── crypto_assessor.py      # Multi-guideline scoring engine
│   ├── reassess.py             # Score-only re-assessment of one stored scan
│   ├── net.py                  # Outbound connections: public addresses only, time limits
│   ├── ssllabs_client.py       # Qualys SSL Labs API v4 client (display-only grade)
│   ├── ssllabs_sweep.py        # Throttled SSL Labs collection job (weekly schedule)
│   ├── dns_status.py           # DNS presence check for no-TLS domains
│   └── shodan_client.py        # Optional Shodan API wrapper
│
├── ct/
│   ├── ct_monitor.py           # Certificate Transparency log monitor
│   └── providers.py            # CT search: Cert Spotter, crt.sh, ctlogs.dev
│
├── roadmap/
│   └── generator.py            # PQC migration roadmap generator
│
├── domain_discovery/
│   └── domain_finder.py        # NL → domain list (AI + offline)
│
├── dashboard/
│   └── app.py                  # Embedded dashboard HTML/JS (version-templated)
│
├── static/                     # Public files served under /assets/ (Chart.js)
│
├── data/
│   ├── database.py             # SQLite storage layer
│   ├── migrations.py           # Incremental schema versioning (current: v19)
│   ├── trends.py               # Time-bucketed trend aggregation (Trends tab)
│   ├── geo_inference.py        # TLD-based country/region inference
│   └── tld_geo.csv             # ccTLD → country_code/country/region mapping
│
├── scheduler/
│   ├── scan_scheduler.py       # DB-driven scheduler (scheduled_scans.next_run, 60 s tick)
│   └── schedule_audit.py       # Coverage audit + auto schedules (scan, no-TLS rescan, SSL Labs)
│
├── reports/
│   ├── report_generator.py     # CSV / JSON / plain-text export
│   ├── community_report.py     # Group Report build / CSV / PDF (weasyprint)
│   ├── cbom.py                 # CycloneDX CBOM export per organisation
│   └── algo_search.py          # Algorithm search over an organisation's CBOM
│
├── scripts/                    # Operational scripts — see scripts/README.md
│
├── guidelines/                 # Versioned cryptographic policy rules (JSON)
│   ├── nist_800_131a.json      # NIST transition timelines (2026-12-30)
│   ├── bsi_tr02102.json        # BSI TR-02102-1 (2026-01)
│   ├── ccn_stic_221.json       # CCN-STIC-221 v3.0 (Nov 2026)
│   └── anssi_pg_083.json       # ANSSI-PG-083 v3.00 (Mar 2026)
│
├── systemd/                    # Systemd deployment files
│   ├── pqc-monitor.target      # Service group target
│   ├── pqc-monitor-web.service # Gunicorn web service
│   ├── pqc-monitor-scheduler.service  # Scheduler daemon (Wants= the web service)
│   ├── pqc-monitor.env         # Environment file template
│   └── nginx-pqc-monitor.conf  # Sample nginx reverse proxy config
│
├── docs/                       # User manual, DATABASE.md, CBOM algorithm search, presentation
├── tests/                      # 882 unit tests
└── config/
    └── config.yaml.example     # Annotated configuration template
```

---

## Version

The version is stored in the `VERSION` file at the project root. It is the
single source of truth — all other components read from it:

```
cat VERSION         # 1.13.0
```

```python
from version import VERSION   # "1.13.0"
```

The version appears in:
- The browser UI (header bar, footer, Settings → About)
- The login page footer
- The admin panel header
- `pqc_monitor.py --version`
- `GET /api/version` → `{"version": "1.13.0", "name": "PQC-Monitor"}`

To release a new version, update `VERSION` and add a CHANGELOG entry.
No other source files need editing.

---

## Quick Start — Development

```bash
git clone https://github.com/your-org/pqc-monitor.git
cd pqc-monitor
./install.sh --demo          # creates .venv, installs deps, seeds demo data

source .venv/bin/activate
python3 pqc_monitor.py dashboard
# Open http://localhost:5000
# Login: admin / password logged at the first start (or set PQC_ADMIN_PASSWORD before)
```

---

## Production Deployment

### System Requirements

| Component | Minimum | Recommended |
|-----------|---------|-------------|
| OS | Debian 13 (trixie) or Ubuntu 22.04 LTS | Debian 13 (trixie) or Ubuntu 24.04 LTS |
| Python | 3.10 | 3.12 |
| RAM | 512 MB | 2 GB |
| Disk | 1 GB | 10 GB (for scan data over large periods of time) |
| CPU | 1 core | 2–4 cores |
| Network | Outbound TCP 443/80 | Outbound unrestricted |

The web service and scheduler run as a dedicated non-privileged system user
(`pqcmonitor`). A reverse proxy (nginx or Caddy) handles TLS termination.

### Installation

```bash
# 1. Clone or copy the project to the server
git clone https://github.com/your-org/pqc-monitor.git
cd pqc-monitor

# 2. Run the production installer (requires root)
sudo ./install.sh --production

# This will:
#   - Create the pqcmonitor system user
#   - Install files to /opt/pqc-monitor
#   - Create a Python venv at /opt/pqc-monitor/.venv
#   - Install systemd units
#   - Generate a random PQC_SECRET_KEY
#   - Create /etc/pqc-monitor/config.yaml and pqc-monitor.env
```

### Systemd Services

Three units are installed:

| Unit | Purpose |
|------|---------|
| `pqc-monitor.target` | Service group — manages both services together |
| `pqc-monitor-web.service` | Gunicorn WSGI server (Flask app) |
| `pqc-monitor-scheduler.service` | Scheduler daemon: runs the jobs in `scheduled_scans` (scans, SSL Labs sweep) |

```bash
# Start everything
sudo systemctl enable --now pqc-monitor.target

# Check status
sudo systemctl status pqc-monitor-web
sudo systemctl status pqc-monitor-scheduler

# Follow logs
journalctl -u pqc-monitor-web -f
journalctl -u pqc-monitor-scheduler -f

# Restart after a config change
sudo systemctl restart pqc-monitor-web

# Stop everything
sudo systemctl stop pqc-monitor.target
```

The web service and scheduler are independent. A scan initiated by the
scheduler will never block a user's web request — they run in separate processes.
The scheduler unit only `Wants=` the web unit, so restarting the web service
does not restart the scheduler or interrupt a running scheduled scan.

After the first start, create the automatic schedules once:

```bash
sudo -u pqcmonitor /opt/pqc-monitor/.venv/bin/python3 \
    /opt/pqc-monitor/scripts/schedule_audit.py --create-monthly --refresh-dns
```

See [Scheduled Jobs](#scheduled-jobs).

### Reverse Proxy (nginx)

The web service binds to `127.0.0.1:5000` by default. Put nginx (or Caddy) in
front for TLS termination:

```bash
sudo cp /opt/pqc-monitor/systemd/nginx-pqc-monitor.conf \
        /etc/nginx/sites-available/pqc-monitor
sudo ln -s /etc/nginx/sites-available/pqc-monitor \
           /etc/nginx/sites-enabled/pqc-monitor

# Edit the config to set your domain and certificate paths
sudo nano /etc/nginx/sites-available/pqc-monitor

# Get a free TLS certificate
sudo certbot --nginx -d your.domain.example

sudo nginx -t && sudo systemctl reload nginx
```

The sample config at `systemd/nginx-pqc-monitor.conf` configures:
- HTTP → HTTPS redirect
- TLS 1.2/1.3 with modern cipher suites
- HSTS with 2-year max-age
- Security headers
- Upstream proxy to Gunicorn with 120-second timeout for scan API calls

### Environment Configuration

Edit `/etc/pqc-monitor/pqc-monitor.env` (permissions: `640`, owner `root:pqcmonitor`):

```bash
# Secret key for session signing (auto-generated during install)
PQC_SECRET_KEY=<64-char hex string — change if compromised>

# Gunicorn bind address
PQC_BIND=127.0.0.1:5000

# Worker count: (2 × CPU cores) + 1
PQC_WEB_WORKERS=3

# Optional: Shodan API key for passive scanning
SHODAN_API_KEY=

# Optional: Anthropic API key for AI domain discovery
ANTHROPIC_API_KEY=
```

### Application Configuration

Edit `/etc/pqc-monitor/config.yaml`:

```yaml
database:
  path: "/var/lib/pqc-monitor/pqc_monitor.db"

scanning:
  timeout: 10
  max_workers: 20

dashboard:
  host: "127.0.0.1"
  port: 5000

logging:
  level: INFO
  file: "/var/log/pqc-monitor/pqc-monitor.log"
```

### First Login

After starting the services, navigate to `https://your.domain.example`.

**First login:** user `admin`. The initial password is random, logged once at
the first start, and must be changed at first login:

```bash
sudo journalctl -u pqc-monitor-web | grep 'Initial admin'
```

> To choose it yourself, set `PQC_ADMIN_PASSWORD` (10 characters or more) in the
> environment file before the first start and remove it afterwards. If the optional mailer is configured, users can also reset their
> own password from the **Forgot password?** link on the login page.

---

## Configuration

Full annotated example at `config/config.yaml.example`.

Key settings:

| Setting | Default | Description |
|---------|---------|-------------|
| `database.path` | `data/pqc_monitor.db` | SQLite database path |
| `scanning.timeout` | `10` | Seconds per connection attempt |
| `scanning.max_workers` | `20` | Parallel scan threads |
| `scanning.ports` | `[443,8443,465,993,995,636,5061]` | Direct-TLS ports to probe |
| `scanning.allow_private_addresses` | `false` | Scan names that resolve to private, loopback or link-local addresses. Only for internal deployments |
| `scanning.use_starttls` | `true` | Also probe STARTTLS ports (25/587/2525/143/110) |
| `scheduler.default_interval_days` | `90` | Present in the example config but not currently read; the auto schedules default to 30 days (`schedule_audit.py --interval-days`) and `schedule --interval` sets its own |
| `guidelines.active` | all four | Which guideline files to apply. A list in `config.yaml` replaces the default, so add new files to it |
| `mail.enabled` | `false` | Optional SMTP mailer (password-reset emails) |
| `mail.mode` | `local` | `local` (local MTA) or `relay` (authenticated submission) |
| `reset.token_ttl_minutes` | `45` | Password-reset token lifetime |
| `reset.base_url` | — | Absolute base URL used to build reset links. Required for the reset e-mails: none is sent while it is blank |
| `audit.retention_months` | `13` | Months of audit log to keep; the scheduler deletes older events daily. `0` keeps everything |
| `ssllabs.enabled` / `ssllabs.email` | — | Qualys SSL Labs API v4 (registered email) |
| `ssllabs.sweep_concurrency` | `6` | Max parallel SSL Labs assessments in the sweep (also capped by the account limit SSL Labs reports) |
| `ssllabs.sweep_max_age_days` | `6` | Hosts with an SSL Labs result newer than this are skipped |
| `dashboard.client_ip_header` | `X-Real-IP` | Header carrying the client IP (rate limits, audit log), honoured only from `trusted_proxies`. Behind Cloudflare / cloudflared use `CF-Connecting-IP` |
| `dashboard.trusted_proxies` | `127.0.0.1/32, ::1/128` | Peers allowed to set that header |

Environment variables override config file values:

| Variable | Config equivalent |
|----------|------------------|
| `PQC_SECRET_KEY` | `dashboard.secret_key` |
| `SHODAN_API_KEY` | `shodan.api_key` |
| `ANTHROPIC_API_KEY` | `ai.anthropic_api_key` |
| `PQC_MAIL_PASSWORD` | `mail.relay_password` (preferred; never commit to yaml) |
| `PQC_SSLLABS_EMAIL` | `ssllabs.email` |
| `PQC_CERTSPOTTER_KEY` | `ct.certspotter_api_key` |
| `PQC_CTLOGS_KEY` | `ct.ctlogs_api_key` |
| `PQC_AUDIT_RETENTION_MONTHS` | `audit.retention_months` |
| `PQC_CLIENT_IP_HEADER` | `dashboard.client_ip_header` |
| `PQC_TRUSTED_PROXIES` | `dashboard.trusted_proxies` (comma-separated CIDRs) |

### Certificate Transparency sources

The CT Monitor and the CT subdomain discovery try the providers in `ct.providers`
in order and use the next one only when one fails.

| Provider | Default | Notes |
|----------|---------|-------|
| `certspotter` | 1st | [SSLMate Cert Spotter](https://sslmate.com/ct_search_api/). Free tier: 10 full-domain queries per hour. SSLMate asks for a (free) API key in production |
| `crtsh` | fallback | [crt.sh](https://crt.sh/). No key; often unavailable, and one download per certificate |
| `ctlogs` | off | [ctlogs.dev](https://ctlogs.dev). **Read its [terms](https://ctlogs.dev/terms) before enabling it**: free use is non-commercial only and needs a visible link to the site (shown by the dashboard), commercial use needs a paid key, and redistribution is restricted |

Quotas and terms as of December 2026; check them with each provider.

---

## Web Interface

The web interface is served at the root URL. After login, two areas are accessible
depending on role:

### `/app` — Main Dashboard (all authenticated users)

| Tab | Description |
|-----|-------------|
| Dashboard | Summary cards, distribution chart, TLS coverage, domain table. No-TLS domains that no longer resolve in DNS are labelled "No DNS". Clicking a domain opens its detail screen |
| Group Report | By Community / Region / Country aggregates, charts, CSV+PDF export (admin + community manager) |
| Domain Discovery | Natural-language domain list generation |
| Scan | Manual scan, re-assessment, scan history (with source — scheduled / manual — and domain count) |
| Trends | Time-based trends (day/week/month/quarter, auto from schedule cadence): average score + domains monitored, readiness level share, PQC adoption; snapshot or scan-activity view; scope by organisation/community; per-domain history |
| CT Monitor | Certificate Transparency log monitoring |
| Roadmap | PQC migration plan generator |
| Algorithms | Algorithm inventory of one organisation and search for the services using an algorithm (name or OID), CSV download |
| Settings | Guidelines, scoring guide, version information |

Analysts see only domains from their assigned domain lists. Admins see all domains.

**CBOM export.** To export an organisation's cryptographic inventory as a
CycloneDX CBOM, select the organisation in the Dashboard's organisation filter,
choose CycloneDX 1.6 (default; widest tool support) or 1.7, and click
**⬇ CBOM**. The Group Report has a CBOM button on every organisation row, and
Admin → Organisations has one per organisation. The file
(`cbom-<org>-<date>.cdx.json`) contains:
- one service per domain, with its TLS endpoints and the PQC-Monitor score and
  level;
- per endpoint, the TLS protocol versions with their cipher suites and offered
  key-exchange groups;
- the certificates and their public keys;
- every algorithm with its NIST quantum security level;
- certificates seen in CT logs;
- the findings, as annotations.

Exports cover one organisation at a time. Admins can export any organisation,
community managers the organisations in their communities, and analysts the
organisations assigned to them. Every export is written to the audit log. API:
`GET /app/api/organisations/<id>/cbom?spec=1.6|1.7` (`findings=0`, `ct=0`,
`notls=0` leave those parts out).

**Algorithm search.** The **Algorithms** tab lists, for one organisation, every
algorithm observed in its CBOM and the services that use a given algorithm,
curve, key size or hash (name fragment such as `RSA` or `SHA-1`, or a dotted
OID), with a CSV download. Same access rules as the CBOM export; audited.
CLI: `pqc_monitor.py algo-search` (also across all organisations). API:
`GET /app/api/organisations/<id>/algorithms?q=…`. How to get the same answer
from a CBOM file with `jq`: [docs/CBOM-algorithm-search.md](docs/CBOM-algorithm-search.md).

**Domain detail screen.** Clicking a domain on the Dashboard or Roadmap tab
opens a full page with the score summary, all findings with their
recommendations, the full TLS details (protocols, ports, offered key-exchange
groups, accepted cipher suites, certificate chain, SSL Labs grade) and the
migration action plan. It has its own URL (`/app/#domain/example.com`, which
can be bookmarked and survives the login redirect), a searchable box to switch
to another domain, and a Back button that returns to the previous tab with its
filters and scroll position.

### `/admin` — Administration (Admin role only)

| Section | Description |
|---------|-------------|
| Users | Create, edit, disable, delete users; reset passwords (optionally forcing a change at next login) |
| Domain Lists | View all lists; see which users are assigned |
| Organisations | Create, edit, delete organisations; sector/region/country metadata |
| Communities | Create, edit, delete communities; assign organisations and community managers |
| Audit Log | Login/logout events, data access, scan initiations |

---

## Scheduled Jobs

The scheduler daemon reads the `scheduled_scans` table every minute and starts
any enabled job whose `next_run` has passed. `next_run` is the source of
truth: restarts do not reset the cadence, jobs that fell due while the daemon
was down run when it starts, and schedule changes take effect without a
restart. After each run `next_run` is set to the run's start time plus the
interval.

`scripts/schedule_audit.py --create-monthly` creates and maintains three
automatic schedules:

| Schedule | Interval | What it does |
|----------|----------|--------------|
| All Domains — monthly (auto) | 30 days | Scans every domain whose latest assessment found a TLS service |
| No-TLS Domains — monthly rescan (auto) | 30 days | Checks every no-TLS domain in DNS; rescans those that still resolve, so services that come online are detected. Names with no DNS entry or no A/AAAA record are recorded ("No DNS") with the date first seen and are not scanned; they are re-checked each month |
| SSL Labs sweep — weekly (auto) | 7 days | Collects Qualys SSL Labs results for TLS-serving HTTPS domains without a recent result, staying within the limits SSL Labs sets for your account and backing off when rate-limited |

Both domain lists are rebuilt right before each run, so newly added domains
are always included. Scheduled runs are marked `Scheduled #<id>` in Scan
History. SSL Labs is not contacted during scans; the grade is display-only and
does not affect the PQC score.

```bash
python3 pqc_monitor.py list-schedules                        # kind, next and last run
python3 scripts/schedule_audit.py                            # read-only coverage audit
python3 scripts/schedule_audit.py --create-monthly --dry-run
python3 scripts/schedule_audit.py --create-monthly --refresh-dns
python3 pqc_monitor.py ssllabs-sweep --dry-run               # pending hosts + account limits
```

---

## CLI Reference

```
python3 pqc_monitor.py --version
python3 pqc_monitor.py --help
```

| Command | Description |
|---------|-------------|
| `discover` | Generate domain list from natural-language query |
| `scan` | Scan domains for cryptographic posture |
| `dashboard` | Launch the web dashboard |
| `scheduler-daemon` | Run the periodic scan daemon (used by systemd) |
| `schedule` | Add a periodic scan schedule |
| `reassess` | Re-score existing scan data against updated guidelines |
| `ct-monitor` | Query CT logs for PQC certificate deployments |
| `roadmap` | Generate PQC migration roadmap |
| `export` | Export results to CSV, JSON, or text |
| `cbom` | Export one organisation's CBOM (CycloneDX 1.6/1.7): `--org <id\|name> [--spec 1.7] [-o file\|-]` |
| `algo-search` | CSV of the services using an algorithm (name fragment or OID): `-m <term> [--exact] (--org <id\|name> \| --all-orgs) [--no-ct] [-o file\|-]` |
| `report` | Generate a full text readiness report |
| `list-runs` | List recent scan runs |
| `list-schedules` | List configured schedules (kind, next and last run) |
| `ssllabs-sweep` | Run the throttled SSL Labs sweep now (normally weekly via the scheduler) |
| `community` | Command group: `create`, `list`, `add-org`, `remove-org`, `assign-user`, `report`, `region-report` |

```bash
# Examples
python3 pqc_monitor.py discover "financial institutions in Spain" -o domains.txt
python3 pqc_monitor.py scan --domains domains.txt --sector finance --region Spain
python3 pqc_monitor.py roadmap --format text
python3 pqc_monitor.py export --format csv -o results.csv
python3 pqc_monitor.py cbom --org "Banco Ejemplo" --spec 1.6 -o banco.cdx.json
python3 pqc_monitor.py algo-search --all-orgs -m RSA -m SHA-1 -o rsa-sha1.csv
python3 pqc_monitor.py ct-monitor --domain example.com
```

---

## Role-Based Access Control

### Roles

| Role | Capabilities |
|------|-------------|
| **Admin** | Full access: manage users, view all domains, run scans, access admin panel, view audit log |
| **Community Manager** | Group Report and CBOM export for assigned communities and organisations only; cannot scan or manage users |
| **Analyst** | Read-only access to assigned domain lists only; CBOM export of the organisations assigned to them |

### Domain-list scoping

Analysts are assigned one or more **domain lists** by an admin. They can only see
assessment data, CT results, roadmaps, and reports for domains in those lists.

Assignment workflow:
1. Admin creates domain lists (via Scanner → Scan → Save List, or CLI `discover`)
2. Admin navigates to `/admin` → Users → Edit → Assigned Domain Lists
3. Analyst logs in and sees only their scoped data

### Session security

- Sessions are signed cookies (HMAC-SHA256 via Flask/itsdangerous)
- 8-hour session lifetime; HttpOnly + SameSite=Lax flags
- Secure flag enabled in production (requires HTTPS)
- Failed logins are counted per known browser, and per account for all other
  browsers together: an outsider who knows a username cannot lock its owner out
  of a browser already used. After 5 failures the wait grows from 30 seconds to 1
  hour; after 100 in a row, new browsers need the e-mailed reset link
- Passwords: at least 10 characters, 15 or more recommended
- 10 login attempts per IP per minute rate limit
- `dashboard.secret_key` hard-fails at startup in production instead of falling
  back to a per-process random value (which breaks multi-worker Gunicorn)
- CSRF protection app-wide: synchroniser token on the server-rendered auth
  forms plus a strict same-origin check on the JSON API
- Changing or resetting a password bumps `users.session_epoch`, which signs out
  every other session immediately

### Password reset and forced change

- **Self-service:** `/forgot` → emailed link → `/reset/<token>`. Tokens are
  single-use, SHA-256-hashed at rest and expire (default 45 minutes); using one
  invalidates the others. At most five are usable at a time. Responses are identical whether or not
  the account exists; per-IP rate limited; every event audited; reset never
  auto-logs-in. Requires the optional mailer (`mail.enabled`) — without it,
  admin-mediated reset still works.
- **Forced change:** an admin reset may set `must_change_password`, pinning the
  user to `/change-password` until a new password is set.

### SAML / External IdP (future)

The auth layer uses an `AuthProvider` interface. To add SAML or OIDC:

1. Implement `class SAMLAuthProvider(AuthProvider)` in `auth/middleware.py`
2. In `app_factory.py`, replace `LocalAuthProvider(store)` with your provider
3. No route code needs to change

---

## Updating

```bash
# 1. Stop services
sudo systemctl stop pqc-monitor.target

# 2. Update code
cd /path/to/pqc-monitor-source
git pull

# 3. Re-run production installer (preserves config and database)
sudo ./install.sh --production

# 4. Restart services
sudo systemctl start pqc-monitor.target

# 4a. When upgrading from a version before 1.12.0: create the automatic schedules once
sudo -u pqcmonitor /opt/pqc-monitor/.venv/bin/python3 \
    /opt/pqc-monitor/scripts/schedule_audit.py --create-monthly --refresh-dns

# 5. Verify
sudo systemctl status pqc-monitor-web
journalctl -u pqc-monitor-web -n 20
```

**Upgrading to 1.13.0.** This release fixes critical security defects. Back up the
database first, and read the *Upgrade notes* in [CHANGELOG.md](CHANGELOG.md). In short:

- Set a random `PQC_SECRET_KEY` (16 characters or more). Template and short keys are
  refused, and with `https_enabled: true` the application does not start without a
  usable one. A new key signs everybody out once.
- Set `reset.base_url` if you use password-reset e-mails, and
  `PQC_CLIENT_IP_HEADER=CF-Connecting-IP` behind a Cloudflare Tunnel.
- Internal deployments: set `scanning.allow_private_addresses: true`.
- Audit events older than 13 months are deleted unless `audit.retention_months` says
  otherwise.
- Repair the stored assessments once (no network traffic; add `--dry-run` to preview):

```bash
cd /opt/pqc-monitor
sudo -u pqcmonitor .venv/bin/python3 scripts/backfill_services_assessed.py --config /etc/pqc-monitor/config.yaml
sudo -u pqcmonitor .venv/bin/python3 scripts/reassess_all.py --config /etc/pqc-monitor/config.yaml
```

The installer preserves `/etc/pqc-monitor/config.yaml` and
`/etc/pqc-monitor/pqc-monitor.env`. Database migrations run automatically
on first startup after an update. If you deploy with `scripts/deploy.sh`
instead of the installer, copy changed files from `systemd/` to
`/etc/systemd/system/` and run `systemctl daemon-reload` yourself — the deploy
script does not install unit files.

---

## Running Tests

```bash
# Development
source .venv/bin/activate
python3 -m unittest discover -s tests -p 'test_*.py' -v

# Production
sudo -u pqcmonitor /opt/pqc-monitor/.venv/bin/python3 \
    -m unittest discover -s /opt/pqc-monitor/tests -p 'test_*.py'
```

882 tests covering: scoring engine, database layer, guidelines JSON, scanner
modules, CDN detection, certificate chain validation, cipher enumeration,
STARTTLS/MX handling, SSL Labs client and sweep, scheduler, DNS status of
no-TLS domains, trends, CT monitor, roadmap generator, CBOM export,
algorithm search, communities/organisations, the RBAC auth layer, and regressions of
the security audit.

`pip install -r requirements-dev.txt` adds the official CycloneDX schema
validator, so `tests/test_cbom.py` also validates the generated CBOMs against
the CycloneDX 1.6 and 1.7 schemas. Without it that check is skipped.

---

## Guidelines

| ID | Name | Version | Source |
|----|------|---------|--------|
| `nist_800_131a` | NIST Algorithm Transition Timelines (replace the dates of IR 8547 and SP 800-131A) | 2026-12-30 | [csrc.nist.gov](https://csrc.nist.gov/projects/crypto-transitions/timelines) |
| `bsi_tr02102` | BSI TR-02102-1 and TR-02102-2 | 2026-01 | [bsi.bund.de/TG02102](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf) |
| `ccn_stic_221` | CCN-STIC-221 | 3.0 (Nov 2026) | [ccn-cert.cni.es](https://www.ccn-cert.cni.es) |
| `anssi_pg_083` | ANSSI-PG-083 | 3.00 (Mar 2026), with the notice of 2026-12-18; TLS suites from SDE-NT-35 v1.2 | [cyber.gouv.fr](https://messervices.cyber.gouv.fr/documents-guides/anssi-guide-mecanismes-crypto-3.00.pdf) |

When a guideline is updated: edit the JSON file, then re-assess existing scans
without rescanning:

```bash
python3 pqc_monitor.py reassess <run_id>
# or: Dashboard → Scan tab → Re-Assessment panel
```

---

## PQC Readiness Levels

| Level | Score | Meaning |
|-------|-------|---------|
| 🔴 Critical | 0–25 | Broken/deprecated: RC4, DES, MD5, RSA-1024, SHA-1 certs |
| 🟠 Weak | 26–50 | Below recommended minimums; no PQC |
| 🟡 Moderate | 51–75 | Good classical crypto (TLS 1.3, ECDHE, SHA-256). Highest level without PQC key exchange |
| 🟢 Ready | 76–100 | PQC key exchange offered (ML-KEM) and good classical crypto |
| ⚪ N/A (`na`) | — | No reachable TLS service; excluded from averages, level counts, roadmaps and the main monthly scan. Rescanned monthly if the name still resolves; shown as "No DNS" and not scanned if it does not |

---

## License

GNU General Public License v3.0 or later. See [LICENSE](LICENSE).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). See [CHANGELOG.md](CHANGELOG.md) for version history.

---

*AI-assisted development notice: substantial portions of this codebase were generated with
the assistance of Claude (Anthropic). All code reviewed and provided under GPL-3.0-or-later.*
