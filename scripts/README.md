# PQC-Monitor — Operational Scripts

All scripts are run from the **project root** (not from inside `scripts/`):

```bash
cd /opt/pqc-monitor
python3 scripts/<script>.py [options]
```

They load `config/config.yaml` automatically. Override with `--config`.

---

## reassess_all.py

Reassess **every domain already in the database** so existing rows pick up
the v1.9.0 fixes (full enumerated cipher set merged into `cipher_suites`;
findings that name the specific offending suites).

Two modes, very different resource profiles:

| Mode | Network | CPU | When |
|------|---------|-----|------|
| **score-only** (default) | none | light | Re-scores each domain's newest probed run (raw scans + chain/cipher_enum/cdn/group_enum blobs of that run; `scanner/reassess.py`). Fixes both v1.9.0 bugs on existing data — the `cipher_enum` blobs are already on disk. **Start here.** |
| `--rescan` | dozens of TCP conns/domain | heavy (~5–15 s/domain) | Only for domains whose `cipher_enum` blob is genuinely missing. |

It writes one new `scan_run` tagged `reassess-all (<mode>)`; old rows are
kept (history preserved), the dashboard shows the newest per domain.

### Options

| Flag | Description |
|------|-------------|
| `--config PATH` | config.yaml (db path, guidelines, SSL Labs email) |
| `--db PATH` | override the database path directly |
| `--rescan` | full network rescan (heavy); default is score-only |
| `--only-missing` | only domains lacking a `cipher_enum` blob |
| `--only-missing-groups` | only domains lacking a `group_enum` blob (use with `--rescan`) |
| `--workers N` | parallelism (default 2; capped at 4 with `--rescan`) |
| `--sleep S` | delay between domains (default 0 score-only, 2.0 rescan) |
| `--limit N` | process at most N domains (staged rollout / smoke test) |
| `--dry-run` | report only; write nothing |

### Recommended sequence

```bash
cd /opt/pqc-monitor
# 1. Preview
python3 scripts/reassess_all.py --dry-run
# 2. Fix existing data — no traffic, no API calls:
python3 scripts/reassess_all.py
# 3. (Optional) fill genuinely-missing cipher data, gently:
python3 scripts/reassess_all.py --rescan --only-missing --workers 2 --sleep 3
```

On the production Google Cloud VM, prefer the defaults (2 workers,
score-only). For a large `--rescan`, stage with `--limit 20` first and keep
`--sleep` ≥ 2 to spread outbound connections. SSL Labs is never
contacted by this script: its results come from the weekly sweep, or on demand
from the UI.

When upgrading to 1.13.0, run `backfill_services_assessed.py` first and then this
script in score-only mode.

---

## backfill_services_assessed.py

Fills `services_assessed` and `key_types` on assessment rows that were stored
without them (written between 2026-07-12 and the upgrade to 1.13.0). The values come
from the raw scans of the same run or, for score-only reassessments, of the
domain's newest probed run before it. No network. Run it once after upgrading.

| Flag | Description |
|------|-------------|
| `--config PATH` | config.yaml (to locate db_path) |
| `--db PATH` | override the database path directly |
| `--dry-run` | report changes without writing |
| `--same-run-only` | do not fall back to an earlier probed run |

---

## fix_mx_entries.py

Repair malformed **MX host entries** in the database. Older scans saved MX
values verbatim — e.g. `5 SMTP.domain.com` — which is not a hostname (it
carries the MX *priority*, irrelevant as a TLS scan target) and often has
the wrong case or a trailing dot. In some databases these bad values became
the **`domain` primary key** of real scan/assessment rows (because the bad
host was fed in as a scan target), not just enrichment data.

Repairs, in one pass:

1. The `domain` key column across every domain-keyed table (`raw_scans`,
   `assessments`, `ct_queries`, `ct_certificates`, `domain_extra`,
   `roadmaps`, `domain_organisations`). Per malformed value it **renames**
   to the normalised FQDN, **merges** (drops the duplicate) when a correct
   row already exists, or **drops** rows whose value has no recoverable
   hostname (e.g. `primary DNS domain`, a lone `5`).
2. The `dns_enum` blobs in `domain_extra` (`mx_hosts[]`, `subdomains[]`,
   `tls_candidates[].host`).

**No network, idempotent.** `--dry-run` prints exactly which rows would be
renamed / merged / dropped before you commit.

### Options

| Flag | Description |
|------|-------------|
| `--config PATH` | config.yaml (to locate db_path) |
| `--db PATH` | override the database path directly |
| `--dry-run` | report changes without writing |

```bash
cd /opt/pqc-monitor
python3 scripts/fix_mx_entries.py --dry-run     # preview
python3 scripts/fix_mx_entries.py               # apply
```

Run this once after upgrading to 1.9.1. New scans store MX hosts correctly,
so it does not need to be repeated.

---

## bulk_org_assign.py

Bulk-assign domains to an organisation by TLD pattern.

Given an organisation name and one or more TLD patterns, the script scans
every domain in the database (from `assessments` and `domain_lists`) and
assigns any that match to the named organisation, creating it if it does
not already exist.

**Matching rule:** domain `D` matches TLD `T` when `D == T` (exact) or
`D` ends with `.<T>` (any subdomain at any depth).

### Options

| Flag | Required | Description |
|------|----------|-------------|
| `--tld TLD` | Yes (repeatable) | Apex domain to match (e.g. `bank.example`) |
| `--org NAME` | Yes | Organisation name — created if absent |
| `--sector TEXT` | — | Sector label (e.g. `Financial Services`) |
| `--region TEXT` | — | Region label (e.g. `EU/Spain`) |
| `--description TEXT` | — | Free-text notes |
| `--no-update` | — | Do not update sector/region if org already exists |
| `--dry-run` / `-n` | — | Show changes without writing to the DB |
| `--verbose` / `-v` | — | Print every matched domain |
| `--config PATH` | — | Path to config.yaml |
| `--db PATH` | — | Direct path to SQLite file (overrides config) |

### Examples

```bash
# Preview — no changes written
python3 scripts/bulk_org_assign.py \
    --tld bank.example \
    --org "Example Bank" \
    --sector "Financial Services" \
    --region "EU/Spain" \
    --dry-run

# Live assign
python3 scripts/bulk_org_assign.py \
    --tld bank.example \
    --org "Example Bank" \
    --sector "Financial Services" \
    --region "EU/Spain"

# Multiple TLDs for the same org
python3 scripts/bulk_org_assign.py \
    --tld bank.example --tld bank-group.example \
    --org "Example Bank" \
    --sector "Financial Services" \
    --region "EU/Spain"

# Verbose — prints every matched domain
python3 scripts/bulk_org_assign.py \
    --tld example.com --org "Example Corp" --dry-run --verbose
```

### Notes

- Assignments are **additive** — existing org domains are never removed.
- The org's sector and region are updated if they differ (unless `--no-update`).
- Domains must already exist in the database (scanned or in a domain list).
  Run a scan first if the database is empty.

---

## diagnose.py

Checks Shodan and DNSDumpster integration against a live domain.

```bash
python3 scripts/diagnose.py \
    --config config/config.yaml \
    --domain example.com
```

Reports:
1. Config loading — confirms API keys are read correctly
2. Shodan API — calls `api.info()` and `api.host()`, shows SSL services
3. CLI flags — verifies `--shodan` and `--dns-enumerate` exist on `scan`
4. DNSDumpster API — live test with correct `X-API-Key` header, shows response structure

### Notes on Shodan free plan (`oss`)

`query_credits: 0` is **normal** on the free plan — it uses rate limiting,
not a credit bucket. `api.host()` still works. The diagnostic will tell
you if it actually fails.

### Notes on DNSDumpster

The API uses `X-API-Key` header (not `Authorization: Bearer`).
Rate limit: 1 request per 2 seconds. Free plan: 50 records.
Plus plan: 200 records/page with `?page=N` pagination.
