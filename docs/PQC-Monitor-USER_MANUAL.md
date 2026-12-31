# PQC-Monitor — User Manual

**Version:** applies to PQC-Monitor v1.13.0
**Audience:** Analysts and Community Managers
**Licence:** GPL-3.0 · https://github.com/jfsp/pqc-monitor

---

## 1. Scope of this manual

This manual documents the PQC-Monitor web interface from the point of view of a user with the
`analyst` or `community_manager` role. Administrative functions (user management, organisations,
domain lists, audit log, scan triggering, domain discovery, roadmap generation, CT monitor runs)
are **not** covered here — they belong to the `admin` role and are documented separately.

If a screen or button described here is missing from your session, it is almost always a role
scoping difference. See §3.3.

> **SCREENSHOT PLACEHOLDER — `01-landing-dashboard.png`**
> Full dashboard immediately after login: header, navigation bar, KPI cards, both charts and the
> top of the Domain Assessments table.

---

## 2. Concepts you need before using the tool

### 2.1 What PQC-Monitor measures

PQC-Monitor performs **non-intrusive, passive assessment** of the TLS posture of internet-facing
services and grades how prepared each service is for the post-quantum transition. It does not
exploit, brute-force or stress anything; it negotiates TLS, enumerates offered cipher suites and
key-exchange groups, inspects certificates and chains, and queries public sources (Certificate
Transparency logs, Qualys SSL Labs).

Assessment rules come from four published guideline sets, shipped as JSON and versioned with the
tool:

| Guideline ID | Standard | Version in tool |
|---|---|---|
| `nist_800_131a` | NIST Algorithm Transition Timelines | 2026-12-30 |
| `bsi_tr02102` | BSI TR-02102-1 and TR-02102-2 | 2026-01 |
| `ccn_stic_221` | CCN-STIC-221 | 3.0 (2026-11) |
| `anssi_pg_083` | ANSSI-PG-083 | 3.00 (2026-03) |

A finding names every guideline that raises it. RSA-2048, for example, is **high** for BSI and
CCN (below their 3000-bit minimum) and **medium** for NIST (deprecated after 2028) and ANSSI
(usable until 2030). ECDSA P-256 is **medium** for NIST, BSI and ANSSI: NIST deprecates curves
below 384 bits and disallows them after 2027-12-31, and BSI and ANSSI advise at least 384 bits
as an interim measure. For NIST, an Ed25519 key is also **medium**, and a DSA key **critical**.

A certificate **issued under a P-256 CA key** is a different and more urgent finding (category
`chain`): the site will stop working for its visitors. It is **high** now and becomes
**critical** on 2027-02-23 for P-256 roots (Windows) and on 2027-03-15 for any P-256 CA (Chrome,
Edge, Firefox, Apple). The fix is a certificate from another CA hierarchy, not a new server key.
It is **low** when the certificate has no embedded SCTs, because the CA is then probably private
and those dates do not apply. "(not sent)" after a CA name means the server does not send that
certificate and its key size was read from the signature it made.

### 2.2 The PQC readiness score

Each assessment produces an integer score 0–100 and a level. The score is the mean of the
individual sub-scores produced by TLS version analysis, cipher analysis, certificate analysis,
chain analysis, cipher-enumeration analysis and the PQC key-exchange check, clamped to 0–100.
Without post-quantum key exchange the score is capped at 75, so the best level is Moderate.
A critical P-256 CA key finding (§2.1) caps it at 50, so the best level is Weak.

| Score | Level | Meaning |
|---|---|---|
| 0–25 | **Critical** | Broken or deprecated algorithms in use (MD5, RC4, DES, RSA-1024, SHA-1 signing) |
| 26–50 | **Weak** | Acceptable today but not PQC-ready (RSA-2048, TLS 1.2 only, no forward secrecy) |
| 51–75 | **Moderate** | Good classical crypto with TLS 1.3 and ECDHE. The highest level without PQC key exchange |
| 76–100 | **Ready** | PQC key exchange offered (ML-KEM) and good classical crypto |
| — | **N/A** | No reachable TLS service on the host. Excluded from average-score maths. |

Two things worth internalising as an analyst:

- **PQC presence is worth a lot.** A domain offering a post-quantum group contributes a 95
  sub-score; a domain offering none contributes 30. A domain that offers one but selects a
  classical group for browsers contributes 60. A "Moderate" domain with excellent classical
  hygiene is usually only one configuration change away from "Ready".
- **An expired certificate contributes a 0 sub-score** and a `critical` finding, which will drag
  an otherwise healthy domain down hard.

### 2.3 Offered vs negotiated PQC — the grading basis

PQC grading is based on the key-exchange groups the **server offers**, not on what a particular
client happens to negotiate. Negotiation depends on the client's own group list, so a
negotiated-only check systematically under-reports. The TLS Details section of the domain screen
labels this explicitly ("offered by server — client-independent").

**Offered is not always used.** Some servers offer a post-quantum group but rank a classical one
first, so browsers never get it. The scan checks this with a browser-like handshake. TLS Details then
shows "post-quantum offered but not used by browsers", the domain gets a `medium` finding and its
score drops. **PQC** still reads "Detected". The fix is a change of group order on the server.

Where a record predates the group-enumeration feature, TLS Details shows no key-exchange groups.
Treat its PQC status as lower-confidence and worth a re-scan request.

Hybrid groups (e.g. `X25519MLKEM768`) are the preferred deployment. A server offering a **pure,
non-hybrid ML-KEM** group generates a `low` finding recommending hybrid, because hybrid stays
secure if either primitive is broken.

### 2.4 Findings

Every assessment carries a list of findings. Each has:

- **Severity:** `critical`, `high`, `medium`, `low`, `info`
- **Category:** `tls_version`, `cipher`, `key_size`, `hash`, `certificate`, `chain`, `pqc`
- **Message**, **recommendation**, and the **guideline** that produced it

The Domain Assessments table summarises only the `critical` and `high` counts per row; open the
domain detail to see the full list.

### 2.5 Scoping

Analysts and community managers see **only the domains in the domain lists, organisations and
communities assigned to them** by an administrator. A banner under the header states this. All KPI cards, charts and tables — and
the average score — are recomputed over your visible subset, so your figures will legitimately
differ from another user's.

---

## 3. Getting started

### 3.1 Signing in

Open the tool URL and sign in with your username and password.

- After **5 failed attempts** you have to wait before trying again: 30 seconds at first, up to
  1 hour. Browsers you have signed in with before are counted separately, so other people's
  failed attempts do not affect them.
- After **100 failed attempts in a row**, a new browser can only sign in after a password reset by
  email.
- Browser sessions last **8 hours**.
- If an administrator issued you a temporary password, you are redirected to a forced
  password-change screen and cannot use the tool until you set a new one.
- Passwords must be **at least 10 characters**; **15 or more** are recommended.

> **SCREENSHOT PLACEHOLDER — `02-login.png`**
> Login form, including the "Forgot password" link.

### 3.2 Forgotten password

Use the **Forgot password** link. A single-use, time-limited reset link is emailed to the address
on your account. Opening it takes you to a reset form. For privacy, the response is identical
whether or not the address is registered.

Changing your password **invalidates all your other active sessions**, on every device.

> **SCREENSHOT PLACEHOLDER — `03-password-reset.png`**
> The reset form reached from the emailed link.

### 3.3 What your role gives you

| Capability | Analyst | Community Manager |
|---|---|---|
| Dashboard, domain detail screen | ✅ | ✅ |
| Trends, schedules (read-only) | ✅ | ✅ |
| CT Monitor (view stored results) | ✅ | ✅ |
| Roadmap (view generated plans) | ✅ | ✅ |
| Settings (reference) | ✅ | ✅ |
| **Group Report** tab | ❌ | ✅ |
| Report export | via API (§10) | Group Report CSV/PDF + API |
| **Algorithms** tab (§10.2) and **CBOM export** (CycloneDX, §10.1) | organisations assigned to you | organisations in your communities and assigned to you |
| Scan, Domain Discovery, roadmap generation, CT runs, admin panel | ❌ | ❌ |

If you need a domain scanned, a roadmap regenerated or a CT query executed, ask an administrator.

### 3.4 Header and navigation

The header shows the product version, your username, a role badge, a **Password** link (change
your own password) and **Sign out**. The navigation bar below it switches between views without
reloading the page.

> **SCREENSHOT PLACEHOLDER — `04-header-nav.png`**
> Close-up of the header: version, username, role badge, Password / Sign out links, and the
> navigation buttons as seen by an analyst (no Scan / Domain Discovery buttons).

---

## 4. Dashboard

The default view and your main working surface.

### 4.1 KPI cards

| Card | Content | Clickable filter |
|---|---|---|
| Domains Monitored | Count of domains visible to you | — |
| Avg PQC Score | Mean score, excluding N/A domains | — |
| Critical | Domains scoring 0–25 | ✅ |
| Weak | Domains scoring 26–50 | ✅ |
| Moderate | Domains scoring 51–75 | ✅ |
| PQC-Ready | Domains scoring 76–100 | ✅ |
| No TLS | Domains with no reachable TLS service, and how many of them are no longer in DNS | ✅ |
| PQC Detected | Domains offering a post-quantum group | ✅ |
| PQC Certs (CT) | PQC certificates seen in CT logs | — |
| Urgent Actions | Count of Phase 1 roadmap actions | — |

Clicking a filter card restricts the assessments table to that population and shows a filter badge
next to the table title. **✕ Clear filter** removes it.

> **SCREENSHOT PLACEHOLDER — `05-kpi-cards.png`**
> The KPI row with one filter card active (e.g. Critical) and the filter badge visible on the
> table header.

### 4.2 Charts

- **Readiness Distribution** — doughnut of Critical / Weak / Moderate / Ready / No TLS.
- **TLS Version Coverage** — how many of your domains serve each TLS version.

### 4.3 Domain Assessments table

Columns: **Domain · Score · Level · TLS · Key · PQC · Findings**.

- **Domain** is a link that opens the domain detail screen (§4.4).
- **Level** shows "No DNS" for a domain without TLS whose name no longer resolves.
- **Key** is the certificate key type (e.g. `RSA`, `ECDSA`).
- **PQC** shows a `✓ PQC` pill when a post-quantum group is offered.
- **Findings** shows counts of `critical` and `high` findings, or a green tick when there are none.
- Sort by clicking **Domain, Score, Level, Key, PQC** or **Findings**. Default sort is Score
  ascending, i.e. worst first.
- Three dropdown filters stack with the card filters: **All Organisations**, **All Regions**,
  **All Countries**.
- **⬇ CBOM** (next to the filters) downloads the Cryptography Bill of Materials of the
  organisation selected in **All Organisations**. It is disabled until an organisation is
  selected. Use the selector next to it to choose CycloneDX 1.6 (default) or 1.7. See §10.1.
- **↻ Refresh** re-fetches the latest assessment per domain and keeps your filters.

> **SCREENSHOT PLACEHOLDER — `06-assessments-table.png`**
> The table with the organisation/region/country dropdowns visible and a mix of levels in the rows.

### 4.4 Domain detail screen

Clicking a domain on the Dashboard, Roadmap or Algorithms tab opens its own page.

- **← Back** (or the browser's Back button) returns to the tab you came from, with its filters and
  scroll position.
- **Show another domain** switches to any other monitored domain with a TLS service. Type the name
  or a unique part of it.
- The page has its own address, `/app/#domain/<name>`, which you can bookmark or share with another
  user who can see the domain.

It has four sections:

1. **Summary**
   - the score, coloured by level, with the date of the last assessment. A domain without TLS shows
     its DNS status and since when;
   - **TLS** protocol versions, and **TLS ports** with the detected service and version;
   - **Ciphers accepted**: total, broken down into recommended / acceptable / deprecated / disallowed;
   - **Key** type, **PQC** (Detected / Not detected), and **Cert expires**, in red under 30 days;
   - the **SSL Labs** grade, when there is one.
2. **Findings & Recommendations**, sorted by severity, each with category, message, recommendation
   and originating guideline.
3. **TLS Details** (§4.5).
4. **Migration Action Plan** (§8).

> **SCREENSHOT PLACEHOLDER — `07-domain-detail.png`**
> Domain detail screen for a domain with several findings of mixed severity.

### 4.5 TLS Details section

1. **TLS protocols** and **TLS-serving ports**.
2. **Key-exchange groups** offered by the server. Post-quantum groups are highlighted in violet. A
   line below states whether PQC key exchange is offered and whether it is hybrid. When it is
   offered, another line gives the group the server selects for a browser (§2.3).
3. **Accepted cipher suites** — a table of IANA name, protocol, bits, category and assessment
   (RECOMMENDED / ACCEPTABLE / DEPRECATED / DISALLOWED). A footnote gives the enumeration timestamp
   and TLS 1.3/1.2 support, and warns that enumeration probes a curated suite list — very rare suites
   may not be covered.
4. **Certificate chain** — chain length, completeness, root CA.
5. **Qualys SSL Labs** — grade, per-endpoint IP grades and warning flags, assessment time, engine
   and criteria versions. Results are collected weekly. The grade is **informational only and does
   not affect the PQC score**. The "Request fresh SSL Labs assessment" button is admin-only.

> **SCREENSHOT PLACEHOLDER — `08-full-tls-details.png`**
> TLS Details for a domain that offers a hybrid PQC group, with the cipher table and SSL Labs
> panel visible.

---

## 5. Group Report (Community Managers)

Aggregate readiness across a set of organisations. Visible only to `community_manager` and `admin`.

**Controls (top row):**

- **View by** — Community, Region or Country
- **Group selector** — the specific community / region / country
- **Country filter** — appears only when the loaded group spans more than one country
- **⬇ CSV** and **⬇ PDF** — enabled once a report is loaded

**Executive summary** — a short generated paragraph above the charts.

**Charts** — a readiness-distribution donut and a score-by-organisation bar chart.

**Table** — one row per organisation: Organisation, CC (country code), Sector, Domains, Score,
Level, and counts for Crit / Weak / Mod / Ready / NTLS / PQC. Every column except Sector and
CBOM is sortable; click again to reverse. The **CBOM** column's ⬇ button downloads that
organisation's CBOM (§10.1), in the CycloneDX version selected on the Dashboard (1.6 unless
changed).

> **SCREENSHOT PLACEHOLDER — `09-group-report.png`**
> Group Report loaded for a community: summary paragraph, donut, bar chart and table.

> **SCREENSHOT PLACEHOLDER — `10-group-report-pdf.png`**
> First page of the exported PDF.

---

## 6. Trends

Longitudinal view, plotted over time (not per scan run).

**Controls:**

- **Scope** — all visible domains, one community or one organisation.
- **Range** — 3M, 6M, 1Y, 2Y or All.
- **Granularity** — Auto (default), day, week, month or quarter.
- **View** — **Snapshot** (default) shows the state of the portfolio at the end of each period, using
  the latest assessment of every domain; domains not rescanned for a long time drop out (the line
  under the controls says after how many days). **Scan activity** shows only the assessments made in
  each period.

**Charts:**

- **Average PQC Score & Domains Monitored** — average score, with the number of domains on a second
  axis.
- **Readiness Levels** — share of each level, including No TLS; **Count** switches to absolute numbers.
- **PQC Adoption** — percentage of the domains with TLS that offer PQC, and their number.
- **Per-Domain Score History** — pick a domain of the selected scope for its own score timeline.
  Useful for evidencing that a remediation actually landed.
- **Periodic Scan Schedules** — read-only list of the recurring jobs that concern your domains, with
  interval, last and next run. Domains without TLS are rescanned once a month if their name still
  resolves.

> A step in a chart can come from a change in the tool rather than in the sites. Version 1.13.0
> measures more (legacy cipher suites, mail servers, full certificate chains, PQC selection by
> browsers), so scores can move at the first scan after the upgrade. Say so in reports that span it.

> **SCREENSHOT PLACEHOLDER — `11-trends.png`**
> Trends view in Snapshot mode with the three charts populated.

> **SCREENSHOT PLACEHOLDER — `12-domain-history.png`**
> Per-Domain Score History for a domain that improved across runs.

---

## 7. CT Monitor

Passive analysis of Certificate Transparency logs for a few domains and their subdomains. The
sources are Cert Spotter and, when it fails, crt.sh (configurable, see the README). No active
scanning is involved. PQC and hybrid certificates are identified by OID classification.

**KPI cards:** Domains Monitored · Total Certs · PQC Certs Found · Hybrid Certs · Domains with PQC.

**Charts:** PQC Certificate Timeline and PQC Algorithm Distribution.

**Domain CT Summary table:** Domain, Queried (query time), Source, Total Certs (unexpired), PQC Certs, Hybrid,
Algorithms, Issuers.

**PQC & Hybrid Certificates Detected:** Domain, Subject CN, Issuer, Signature Algorithm, PQC
Algorithms, Type, Not Before, Expiry.

**PQC OID Registry:** the OIDs the tool recognises, with algorithm, type and standard: ML-DSA
(FIPS 204, RFC 9881), SLH-DSA (FIPS 205, RFC 9909), ML-KEM (FIPS 203, RFC 9935), HSS/LMS and XMSS
(SP 800-208, RFC 9802) and composite ML-DSA (RFC 10073, shown as hybrid). OIDs of drafts and of the Open
Quantum Safe project (`1.3.9999.*`) are also recognised; a hit there indicates a test or pilot
certificate rather than a production PQC rollout.

A row with **Query failed** means that no source answered: it says nothing about the certificates of
the domain, and the KPI cards keep the last successful result. A ⚠ next to the total means that the
answer may be incomplete; hover over it for the reason.

The **Run CT Monitor** panel is admin-only; analysts see stored results and can refresh the tables. A
run takes up to 20 domains and 80 seconds. For more, use the `ct-monitor` command.

> **SCREENSHOT PLACEHOLDER — `13-ct-monitor.png`**
> CT Monitor view: KPI cards, timeline chart and Domain CT Summary table.

> **SCREENSHOT PLACEHOLDER — `14-ct-pqc-certs.png`**
> The PQC & Hybrid Certificates Detected table with at least one row.

---

## 8. Roadmap

A phased migration plan derived from existing scan data — no additional scanning. Generation is
admin-triggered; analysts consume the generated plans.

**KPI cards:** Domains with Roadmap · Phase 1 Actions · Phase 2 Actions · Phase 3 (PQC) Actions ·
Est. Effort Range.

**Charts:** Score Projection by Phase, and Effort Distribution in person-days.

**Domain Migration Plans table:** Domain, Score Now, → Phase 1, → Phase 2, → Phase 3, action counts
per phase, Effort, Est. Completion. The arrow columns are the projected score after each phase —
the practical argument for prioritisation. Click a domain to open its detail screen at the action
plan.

**Migration Action Plan:** three phase summary boxes (action count and person-day range), an optional
CDN note, then each action with:

- the action title and an effort badge (LOW/MEDIUM/HIGH plus a min–max day range)
- target date (an estimate counted from the day the plan was generated, not a legal deadline) and
  guideline references
- **Now:** current state → **→** target state
- a detail paragraph

> A CDN note means the domain sits behind a CDN. The observed TLS posture is the CDN's, not the
> origin's; remediation may be a provider setting rather than a server change, and the origin
> should be assessed separately.

**Phase reference:**

| Phase | Horizon | Focus | Regulatory anchor |
|---|---|---|---|
| P1 | Now → 6 months | Disable broken crypto: TLS ≤1.1, RC4, DES, NULL, SHA-1 certs, RSA<2048 | Already non-compliant with NIST/BSI/CCN/ANSSI today |
| P2 | 6 → 18 months | Enable TLS 1.3, ECDHE-only, RSA ≥ 3072 or ECDSA ≥ P-384, HSTS, CAA records | BSI, CCN: RSA ≥ 3000 bits. NIST, BSI, ANSSI (Dec 2026): curves ≥ 384 bits; smaller disallowed by NIST after 2027 |
| P3 | 12 → 48 months | Deploy ML-KEM hybrid key exchange, plan ML-DSA cert migration, audit app-level crypto | EU roadmap: high risk by end 2030, medium by 2035. NIST: RSA and curves ≥ 384 bits deprecated after 2028, disallowed after 2032 (planned). ENS category ALTA: classical-only until end 2027 |

> **SCREENSHOT PLACEHOLDER — `15-roadmap-overview.png`**
> Roadmap view: KPI cards, both charts and the Domain Migration Plans table.

> **SCREENSHOT PLACEHOLDER — `16-roadmap-action-plan.png`**
> Migration Action Plan of one domain, showing Phase 1 and Phase 2 items.

---

## 9. Settings

Reference information only — nothing here is editable by an analyst.

- **Guidelines in Use** — the four guideline sets, their versions, publication dates and source
  links. Check this before quoting a finding in a report, so you cite the version actually applied.
- **PQC Readiness Score Guide** — the score/level table reproduced in §2.2.
- **About PQC-Monitor** — version, GPL-3.0 licence, AI-assisted development notice, and the
  disclaimer that the tool is for research and informational purposes and that users are
  responsible for having authorisation to scan target systems.

> **SCREENSHOT PLACEHOLDER — `17-settings.png`**
> Settings view with all three panels.

---

## 10. Exporting data

**Group Report (Community Managers):** the ⬇ CSV and ⬇ PDF buttons on the Group Report toolbar
export the currently loaded and filtered group.

**Full assessment export (all roles with export permission):** the export panel lives in the
admin-only Scan view, but the endpoint itself is available to analysts. Request it directly from
the browser while signed in:

```
/app/api/export?format=csv     # CSV — spreadsheet analysis
/app/api/export?format=json    # JSON — pipelines and further processing
/app/api/export?format=text    # Plain-text report — pasteable summary
```

Add `&run_id=<id>` to export a specific scan run; without it you get the latest assessment per
domain. Exports are scoped to your visible domains and are recorded in the audit log.

### 10.1 CBOM — Cryptography Bill of Materials (CycloneDX)

The CBOM hands an organisation its own cryptographic inventory in a standard format, so it can
be loaded into its tools: CBOMkit (viewer and compliance check), Dependency-Track,
`cyclonedx-cli`, an asset inventory or a CMDB. It follows the CycloneDX CBOM model, the IBM/CBOM
format that is now part of CycloneDX.

**Where:**
- Dashboard: select the organisation in **All Organisations**, then click **⬇ CBOM**.
- Group Report: use the ⬇ button in the organisation's row.
- Admin → Organisations: use the **⬇ CBOM** button (administrators).

The export is always for **one organisation**. There is no export of all organisations.

**Who:**
- Administrators can export any organisation.
- Community managers can export the organisations of their communities and the ones assigned
  to them.
- Analysts can export the organisations assigned to them, limited to the domains they can see.

Every export is recorded in the audit log (`cbom.export`).

**Version:** CycloneDX **1.6** (default) is read by the widest range of tools. **1.7** adds
certificate serial numbers, fingerprints, lifecycle state, extensions, and the standard
algorithm-family and elliptic-curve names. Choose 1.7 only if your tool supports it.

**What is inside** (file `cbom-<organisation>-<date>.cdx.json`):

| Part | Content |
|---|---|
| Services | One per domain: its TLS endpoints (`https://host:443`, `smtp://host:25`, …) and the PQC-Monitor score, level, PQC status, offered groups, CDN and SSL Labs grade. Domains without TLS, or not yet scanned, are listed without endpoints |
| Protocols | Per endpoint and TLS version: the accepted cipher suites (with IANA code points) and the offered key-exchange groups |
| Algorithms | Every algorithm in use, with its NIST quantum security level (0 = not quantum-safe) and classical strength. Hybrid groups such as X25519MLKEM768 reference their ML-KEM and ECDH parts |
| Certificates and keys | The certificate of each endpoint, the CA chain when analysed, still-valid certificates from CT logs, and their public keys |
| Findings | PQC-Monitor findings and recommendations, as annotations on the domain |
| Occurrences | For each asset, the endpoints (or CT-log entries) where it was seen |

**Limits:**
- It contains only what can be observed from the internet; it is marked as an *incomplete*
  inventory.
- Full cipher-suite and key-exchange-group lists come from one port per domain: the first that
  answers with direct TLS, 443 first. Hosts with only mail STARTTLS ports have their groups but not
  the full suite list. Other ports show the negotiated suite.
- Domains last scanned before version 1.13.0 have less detail (no CA chain, no TLS 1.2 curves, only
  the preferred TLS 1.3 suite) until they are rescanned.
- It reflects the latest scan; rescan first if the organisation has just changed its
  configuration.

**API / automation:** `GET /app/api/organisations/<id>/cbom?spec=1.6|1.7`. Add `findings=0`,
`ct=0` or `notls=0` to leave out the findings, the CT-log certificates or the services without
TLS. Administrators can also run `pqc_monitor.py cbom --org <id|name> -o file.cdx.json` on the
server.

### 10.2 Algorithm search (Algorithms tab)

Answers "which of our services use this algorithm?" for one organisation, for example when a curve,
key size or hash is deprecated. It searches the same data as the CBOM, with the same access rules.

1. Open **Algorithms** and choose an organisation. The tab lists every algorithm observed there with
   its number of domains; orange means not quantum-safe (NIST level 0).
2. Click an algorithm, or type names or OIDs separated by commas (e.g. `RSA, SHA-1` or
   `1.2.840.10045.3.1.7` for P-256). A name matches every algorithm that contains it; **Exact name**
   turns that off. Clear **CT-log certificates** to leave out certificates seen only in CT logs.
3. Each row gives the domain, where it was seen, the algorithm, the context (offered group, cipher
   suite, server or CA certificate, CT log), the NIST level and the date of the data. **Direct** = no
   means the algorithm is only part of another one, such as the X25519 half of X25519MLKEM768.
4. **⬇ CSV** downloads all rows; the page shows at most 2,000.

Every search is recorded in the audit log (`algo.search`). Names, OIDs and coverage limits are in
`docs/CBOM-algorithm-search.md`.

> **SCREENSHOT PLACEHOLDER — `18-algorithms.png`**
> Algorithms tab with an organisation selected, its inventory and the results of a search.

---

## 11. Analyst workflows

### 11.1 Weekly posture triage

1. Dashboard → click the **Critical** card.
2. Sort by **Score** ascending, work top-down.
3. Open each domain, read the findings, note anything with `critical` severity in the
   `certificate` category — expired or near-expiry certificates are the fastest wins.
4. Cross-check the Roadmap tab for the same domains: Phase 1 actions are already non-compliant
   with current guidance and carry the strongest remediation argument.

### 11.2 Answering "are we exposed to harvest-now-decrypt-later?"

1. Dashboard → **PQC Detected** card to see the population that already offers PQC.
2. Invert it mentally: everything else is exposed for the lifetime of the data in transit.
3. For any individual domain, read the offered key-exchange groups in **TLS Details** — that is the
   authoritative evidence. Check there too that browsers get the post-quantum group: a server that
   offers it but selects a classical one leaves their traffic exposed.
4. Use CT Monitor to check whether PQC or hybrid certificates exist for the same domains.

### 11.3 Building a remediation case for a business owner

1. Roadmap → click the domain to open its Migration Action Plan.
2. Take the Phase 1/2/3 effort ranges and the projected score after each phase.
3. Pull the guideline references from the individual actions — they map directly to NIST/BSI/CCN/ANSSI
   requirements.
4. Add the Trends per-domain history as before/after evidence once work completes.

### 11.4 Reporting on a community or region

1. Group Report → View by Community/Region/Country → select the group.
2. Apply the country filter if the group spans several.
3. Sort by Score ascending to lead with the weakest organisations, or by Crit to lead with the
   most acute.
4. Export PDF for distribution, CSV for your own analysis.

### 11.5 Handing an organisation its cryptographic inventory

1. Make sure the organisation's domains were scanned recently (Dashboard → filter by the
   organisation → check the assessment dates in the domain detail).
2. Download the CBOM (§10.1). Use 1.6 unless the receiving tool needs 1.7.
3. Point the organisation's team at the algorithms with NIST quantum security level 0
   (RSA/ECDH/ECDSA key exchange and signatures). Those are the migration targets. Annotated
   findings carry the recommendations.
4. Their own tooling can then track the remediation and compare later exports.

---

## 12. Troubleshooting

| Symptom | Explanation / action |
|---|---|
| Fewer domains than a colleague sees | Domain-list scoping. Your KPIs are computed over your assigned lists only. Ask an admin to widen your assignment. |
| No **Scan** or **Domain Discovery** tab | Admin-only. Request scans through an administrator. |
| No **Group Report** tab | Requires `community_manager` or `admin`. |
| "No assessment data. Run a scan first." | No assessments exist for your visible domains yet. |
| Trends shows "No assessments in this scope and range yet" | Choose a wider range or another scope. |
| Domain shows N/A / No TLS | No reachable TLS service. Excluded from the average score; rescanned monthly while its name resolves. |
| Domain shows No DNS | Its name no longer resolves. It is not scanned; DNS is checked again every month. |
| PQC detected, but the score dropped | The server offers a post-quantum group but selects a classical one for browsers (§2.3). |
| No cipher table, "No cipher enumeration data" | The host only serves STARTTLS (mail), or the record predates cipher enumeration. In the second case request a re-scan. |
| No key-exchange groups in TLS Details | Older record, graded before group enumeration existed. Lower confidence — request a re-scan. |
| "No SSL Labs report stored" | No result for that domain yet. Follow the ssllabs.com link, or ask an admin to request a fresh assessment. |
| **⬇ CBOM** is disabled | Select an organisation in **All Organisations** first. |
| Signed out unexpectedly | Either the 8-hour session expired, or a password change invalidated all your sessions. |
| Account locked | Repeated failed logins pause sign-in for 30 seconds to 1 hour. Wait, use a browser you have signed in with before, or reset the password by email. |

---

## 13. Screenshot index

| File | Section | Content |
|---|---|---|
| `01-landing-dashboard.png` | §1 | Dashboard immediately after login |
| `02-login.png` | §3.1 | Login form |
| `03-password-reset.png` | §3.2 | Password reset form |
| `04-header-nav.png` | §3.4 | Header and analyst navigation bar |
| `05-kpi-cards.png` | §4.1 | KPI row with an active filter |
| `06-assessments-table.png` | §4.3 | Domain Assessments table and filters |
| `07-domain-detail.png` | §4.4 | Domain detail screen with findings |
| `08-full-tls-details.png` | §4.5 | TLS Details section |
| `09-group-report.png` | §5 | Group Report loaded |
| `10-group-report-pdf.png` | §5 | Exported PDF, first page |
| `11-trends.png` | §6 | Trends view |
| `12-domain-history.png` | §6 | Per-domain score history |
| `13-ct-monitor.png` | §7 | CT Monitor overview |
| `14-ct-pqc-certs.png` | §7 | PQC/hybrid certificates table |
| `15-roadmap-overview.png` | §8 | Roadmap overview |
| `16-roadmap-action-plan.png` | §8 | Migration Action Plan of a domain |
| `17-settings.png` | §9 | Settings view |
| `18-algorithms.png` | §10.2 | Algorithms tab |

Suggested location in the repository: `docs/images/`, referenced from `docs/PQC-Monitor-USER_MANUAL.md`.
