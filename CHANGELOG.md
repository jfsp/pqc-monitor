# Changelog

All notable changes to PQC-Monitor are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project uses [Semantic Versioning](https://semver.org/).

---

## [Unreleased]

National guidelines updated to December 2026, and France added. Scores change once
domains are reassessed: read *Upgrade notes*.

### Added
- **ANSSI-PG-083 v3.00** as a fourth guideline (`guidelines/anssi_pg_083.json`), with
  the TLS versions and suites of the ANSSI TLS guide (SDE-NT-35 v1.2) and the notice of
  2026-12-18. Active by default.
- **ECDSA P-256 certificates**: medium finding for NIST, BSI and ANSSI. The last two since
  2026-12-18 advise curves of at least 384 bits as an interim measure. The roadmap has
  a matching step, "Reissue ECDSA certificate with P-384 or larger".
- **P-256 CA keys.** A certificate issued under an ECDSA P-256 CA key gets a high
  finding, which becomes critical when the CA stops being trusted: 2027-02-23 for P-256
  roots (Windows), 2027-03-15 for any P-256 CA key (Chrome, Edge, Firefox, Apple, and the
  revocation planned by Google Trust Services). It is found even if the server does not
  send the CA certificate. Certificates without embedded SCTs, most likely from a private
  CA, get a low finding. The chain score drops by 15, then 30, and Phase 1 of the roadmap
  has the step "Replace certificate issued under a P-256 CA key".

### Changed
- **NIST**: based on the transition timelines of 2026-12-30, which replace the dates of
  IR 8547 and SP 800-131A. Curves below 384 bits are deprecated now and disallowed after
  2027; RSA and larger curves are deprecated after 2028 and disallowed after 2032 (planned).
  ECDSA P-256 certificates are now a medium finding for NIST too.
- **DSA and Ed25519 certificate keys** had no finding. For NIST, DSA is now critical and
  Ed25519 medium. SHA-1 signatures are disallowed (they were already critical).
- **CCN-STIC-221 v3.0** (November 2026) replaces the 2023 edition. RSA below 3000 bits
  is a high finding (not accepted since December 2025). TLS 1.2 suites are legacy;
  CBC suites are not in the authorised list.
- **BSI TR-02102-1**: the 3000-bit RSA minimum is now applied (high finding for
  RSA-2048). The file said "mandatory from 2026", but nothing read that field.
- **A critical P-256 CA key finding caps the score at 50**, the top of Weak, because
  clients reject the certificate. The earliest date is 2027-02-23.
- **NIST TLS suites**: ChaCha20-Poly1305 removed. SP 800-52 Rev. 2 allows only suites made
  of NIST-approved algorithms. It scores as an unlisted suite, with no finding. Findings
  and the roadmap no longer suggest it: all four guidelines list AES-GCM.
- **BSI TLS suites** now follow TR-02102-2 2026-01. ChaCha20-Poly1305 was listed as
  recommended, but BSI does not list it: it scores as an unlisted suite, with no finding.
  AES-CCM is added. CBC suites stay unlisted: BSI recommends them only with
  Encrypt-then-MAC, which the scanner does not check.
- **"Ready" needs post-quantum key exchange.** Without it the score is capped at 75, the
  top of Moderate. A server with strong classical crypto only could reach 78.
- A finding raised by several guidelines names all of them, not only the first.
- **Roadmap**: hybrid key exchange (and the CDN step) is due by 2027-12-31 instead of
  2028-06-30. That is the date until which CCN-STIC-807 allows classical-only key
  exchange in ENS category ALTA systems. References and advice updated; no step
  recommends ECDSA P-256 any more. Certificates with a curve below 384 bits are due for
  replacement by 2027-12-31 at the latest (NIST).

### Fixed
- The Group Report counted an average score of exactly 75 as Ready; it is Moderate.

### Upgrade notes
- **Add `anssi_pg_083` to `guidelines.active` in `config.yaml`.** A list there replaces
  the default, so ANSSI stays off without it.
- Run `scripts/reassess_all.py` (score-only, no network) to apply the new rules. Trends
  show a step on that date: it is a change of rules, not of the servers.
- Saved roadmaps keep the old dates until they are regenerated with *Save to database*.
- **Run `scripts/reassess_all.py` again on 2027-02-23 and 2027-03-15.** Severity is
  calculated when a domain is scanned or reassessed, so stored findings stay high until
  then. P-256 CAs whose certificate the server does not send appear after the next rescan.

---

## [1.13.0] — 2026-12-30

PQC-Monitor can now export an organisation's cryptographic inventory (CBOM) and
search it by algorithm. The scanner sees more of each server: the full
certificate chain, every accepted suite, TLS 1.2 curves, mail servers, and whether
browsers really get the PQC group on offer.

**This release fixes three critical vulnerabilities, including a stored XSS that
needs no login. Upgrade any installation reachable from the internet**, and read the
*Upgrade notes* first. References like §8.8 are to `HANDOVER.md`.

### Security
- **Stored XSS (critical, no login needed).** The admin Audit Log wrote the
  username of failed logins into the page as HTML, so an anonymous login attempt
  could run script in the administrator's session. Every server value in the
  admin panel and the dashboard is now escaped, and SSL Labs links are built
  from the domain instead of the stored `report_url`.
- **File disclosure through PDF reports (critical).** The region, country and
  community PDF reports put names, including the region taken from the URL, into
  WeasyPrint HTML without escaping. A community manager could attach any file the
  service can read, such as the database or the environment file. Values are
  escaped and the renderer can no longer fetch any URL.
- **Session key (critical where a template value was in use).** The published
  template keys (`change-me-in-production` and the one in
  `systemd/pqc-monitor.env`) are refused like the other weak keys, and
  `PQC_SECRET_KEY` is now honoured as documented: it used to be ignored whenever
  `config.yaml` existed. With `https_enabled: true` the app does not start
  without a usable key. **Changing the key signs everybody out once.**
- **Data visible outside the user's scope** (§8.8 #3).
  - `/api/export` (CSV/JSON/text) returned every domain to any user with
    `report.export`. Non-admins now get their visible domains only, and the
    JSON/text summary covers just those rows. The all-domains trend section
    is left out of their text report.
  - `/api/runs` gave every user each run's full `domain_list`. It now returns
    a `domain_count` instead (this also removes the multi-MB payload), and
    non-admins only see runs that assessed one of their domains.
  - `GET /api/schedules` is reduced for non-admins to schedules touching their
    domains, plus estate-wide jobs, with name, interval, next/last run and
    status only.
  - `/api/ct/stats`, `/api/ct/timeline` and `/api/roadmap/stats` are now
    computed over the user's domains.
  - `/api/ct/stats` now counts the latest CT query per domain. It used to sum
    every query, so each CT run counted the same certificates again.
  - The Scan tab's Export buttons called `/api/export` without the `/app`
    prefix and got 404 in production.
  - CSV exports now fill the `key_types` column. Exports no longer repeat a
    domain that belongs to several organisations, and a run's metadata is
    found even when the run is older than the last 50.
- **Spoofable client IP** (§8.8 #6). The `/login` and `/forgot`
  rate limits and the audit log used the leftmost `X-Forwarded-For` value,
  which the client controls (nginx appends to it). They now trust a single
  configurable header, and only when the request comes from a trusted proxy:
  `dashboard.client_ip_header` (default `X-Real-IP`) and
  `dashboard.trusted_proxies` (default loopback), or `PQC_CLIENT_IP_HEADER`
  and `PQC_TRUSTED_PROXIES`. For `X-Forwarded-For` the rightmost element is
  used. **Behind the Cloudflare Tunnel, set
  `PQC_CLIENT_IP_HEADER=CF-Connecting-IP`** (or configure nginx `real_ip`).
  Use nginx `real_ip` instead if nginx also accepts connections that do not
  come through the tunnel. The nginx sample and the env template document both
  options.
- **Password-reset links** are built from `reset.base_url` only, never from the
  request's `Host` header. While it is blank no reset e-mail is sent. The example
  configuration no longer ships the maintainer's host name as the default.
- The post-login redirect could leave the site (`/<TAB>/evil.example`).
- `/api/summary` returned the full domain list of recent runs to every user.
- Per-user responses are sent with `Cache-Control: no-store`; the CSP adds
  `object-src`, `base-uri`, `form-action` and `frame-ancestors`.
- Gunicorn refuses to start when `config/config.yaml` is missing or unreadable
  (it used to start on an empty database with the default admin account).
- No built-in admin password any more. On an empty database the `admin` user gets
  `PQC_ADMIN_PASSWORD`, or a random password that is logged once and must be
  changed at first login.
- `/forgot` sends the e-mail in the background and disabled or locked accounts
  cost the same time as unknown ones, so neither form shows which accounts
  exist. One reset link per account every two minutes.
- **`scanning.allow_private_addresses`** (default `false`): names that resolve to
  private, loopback or link-local addresses are not scanned; a warning is logged.
- Limits: 2 MB request bodies, audit log field lengths and parameters, and
  STARTTLS replies from scanned servers.
- CSV exports neutralise spreadsheet formulas; report file names are sanitised;
  group report downloads are written to the audit log.
- Chart.js 4.4.1 is served by the application (`/assets/vendor/`) and cdnjs is
  removed from the CSP.
- `docker-compose.yml` ran the old dashboard without authentication and with CORS
  open to any site. Docker now runs the authenticated application under Gunicorn,
  published on localhost only. New `.dockerignore` keeps secrets and databases out of the image.
- User e-mail addresses are no longer written to the service log.
- Group and cipher enumeration (raw TLS records) and the HTTP HEAD request for
  HSTS and CDN detection are bounded in total time, not per read. A scanned server
  sending one byte at a time held a scan thread, and the scheduler's scan lock,
  for hours. TLS records over 2^14 + 256 bytes (RFC 8446 §5.2) are refused.
- Every scanner connection (TLS, STARTTLS, group and cipher enumeration, chain,
  HEAD) resolves the name once and connects to the address it checked, so a DNS
  answer that changes after the pre-scan check (rebinding) no longer reaches
  localhost or the internal network. Zone transfers are not attempted against a
  name server with a non-public address. A scan run ends with one warning that
  lists the domains not scanned and names `scanning.allow_private_addresses`.

### Added
- **CBOM export per organisation.** An organisation's cryptographic inventory
  can be downloaded as a CycloneDX Cryptography Bill of Materials and loaded
  into other tools (CBOMkit, Dependency-Track, cyclonedx-cli, …). CycloneDX
  **1.6** by default (the version CBOMkit and most tools read; IBM/CBOM is
  upstreamed there) or **1.7** on request (adds certificate serial number,
  fingerprint, lifecycle state and extensions, algorithm families and elliptic
  curves from the CycloneDX registry). New module `reports/cbom.py`.
- What the CBOM contains, per organisation:
  - one `service` per domain, with the endpoint URIs that completed a TLS
    handshake and the PQC-Monitor score, level, offered groups, CDN, SSL Labs
    grade and finding counts as `pqc-monitor:*` properties;
  - a `protocol` component per endpoint and TLS version, with the cipher
    suites (algorithm references and IANA code points) and the offered
    key-exchange groups;
  - `algorithm` components, deduplicated, with NIST quantum and classical
    security levels and OIDs. Hybrid groups (X25519MLKEM768,
    SecP256r1MLKEM768, SecP384r1MLKEM1024) depend on their ML-KEM and ECDH
    parts;
  - the leaf certificate of each endpoint, the CA chain when it was analysed,
    and the public keys of these certificates;
  - certificates found in CT logs that are still valid (up to 20 per domain);
  - domains without TLS and domains not yet assessed, as services without
    endpoints;
  - PQC-Monitor findings as CycloneDX `annotations` on the domain's service;
  - the endpoints (or crt.sh entries) where each asset was seen
    (`evidence.occurrences`), with the certificate's role (`server certificate:
    signature`, `certificate chain (root): key algorithm`, `CT log entry: …`) and
    the hash of each signature (`part of RSA-PKCS1-1.5-SHA-1`). The dependency
    graph runs organisation → services → protocols and certificates → algorithms
    and keys. Lifecycle phase is `discovery`, and the inventory is marked
    `incomplete` (externally observable cryptography only).
- `GET /app/api/organisations/<id>/cbom` returns the file
  `cbom-<org>-<date>.cdx.json`. Options: `spec=1.6|1.7`, and `findings=0`,
  `ct=0`, `notls=0` to leave those parts out. Exports are audited as
  `cbom.export`. There is no all-organisations export.
- Who can export (new permission `cbom.export`): admins can export any
  organisation; community managers the organisations in their communities and
  the ones assigned to them; analysts only the organisations assigned to them,
  limited to the domains they can already see.
- UI: a **⬇ CBOM** button with a CycloneDX version selector on the Dashboard,
  enabled once an organisation is selected in the organisation filter. A CBOM
  button on each organisation row of the Group Report and in Admin → Organisations.
- CLI: `pqc_monitor.py cbom --org <id|name> [--spec 1.7] [--no-findings]
  [--no-ct] [--no-notls] [-o file|-]`.
- CBOM: `offered TLS 1.2 ECDHE group` occurrences on the TLS 1.2 protocol and
  a `pqc-monitor:tls12-ecdhe-groups` service property; brainpool curves
  (RFC 5639 OIDs, CycloneDX 1.7 `brainpool/…`) and the `secp224r1` group.
- CBOM data comes from the latest scan that actually probed each domain, not the
  run of the latest assessment: a score-only reassessment writes a new run that
  has no raw scans. Intermediate and root certificates appear once a domain has
  been rescanned with this version. Reads are index seeks by domain: 500 domains
  × 10 runs took about 0.5 s on the test fixture and gave a 6 MB file.
- **Algorithm search.** Lists the services of an organisation that use a given
  algorithm, curve, key size or hash (for example after a deprecation
  announcement), from the organisation's CBOM. Terms are name fragments
  (`RSA`, `SHA-1`) or dotted OIDs (`1.2.840.10045.3.1.7` finds both the
  P-256 ECDH group and ECDSA P-256 keys); `exact` for whole names. Each row
  gives domain, endpoint (or CT-log entry), algorithm, OID, NIST quantum level,
  context (offered group, cipher suite, server/chain/CT certificate key or
  signature) and whether the algorithm is used directly or only as part of
  another one (hybrid KEM half, signature hash). New module
  `reports/algo_search.py`.
  - CLI: `pqc_monitor.py algo-search -m <term> [-m …] [--exact]
    (--org <id|name> … | --all-orgs) [--no-ct] [-o file.csv|-]` (CSV, one
    organisation at a time even with `--all-orgs`).
  - UI: new **Algorithms** tab — pick an organisation, see every algorithm
    observed there, click or type to search, download CSV.
  - API: `GET /app/api/organisations/<id>/algorithms?q=…&exact=1&ct=0&format=csv`.
    Same permission and scope as the CBOM export; audited as `algo.search`.
  - `docs/CBOM-algorithm-search.md`: how to extract the same answer from a
    CBOM file with `jq`, naming and OID tables, coverage limits.
- **PQC offered but not used by browsers.** A server can offer X25519MLKEM768 and
  still select a classical group for every browser, when its own order ranks that
  group first and does not take the browser's ML-KEM key share into account. When
  a PQC group is offered, the scan now sends a Chrome-like ClientHello
  (X25519MLKEM768 + x25519 key shares, plus the same list without key shares and
  reversed) and records the group the server selects (`group_enum`: `browser_group`, `pqc_selected`,
  `server_group_order`). Direct TLS only, 3 more connections. The domain view and
  the CBOM (`pqc-monitor:browser-selected-group`,
  `pqc-monitor:pqc-selected-by-browser`) show it.
- **TLS 1.2 ECDHE curves.** The scan now finds which curves a server accepts
  for TLS 1.2 ECDHE (secp256r1/384r1/521r1, x25519, x448, secp224r1,
  brainpoolP256r1/384r1/512r1). Until now a TLS 1.2 suite said only
  `ECDHE`, without the curve, so TLS 1.2-only servers had no curve data.
  New `enumerate_tls12_groups()` in `scanner/group_enum.py`: a raw TLS 1.2
  ClientHello with ECDHE suites only and one curve in `supported_groups`; the
  curve named in the ServerKeyExchange (or a fatal alert) is the answer, and
  the handshake is never completed. Stored as `domain_extra` type
  `tls12_groups`. Runs on the primary direct-TLS port only (not over
  STARTTLS) and is skipped when cipher enumeration found no TLS 1.2 ECDHE
  suite. Uses the scanner's bounded reads and public-address-only connections.
  Inventory only: **the score does not change.**
- **Offered key-exchange groups over STARTTLS** (§8.8 #5, second part). Hosts
  with no direct-TLS service (MX hosts on SMTP 25/587, IMAP 143, POP3 110) are
  now enumerated over the upgraded connection, so they are graded on the
  "offered" PQC basis like web hosts. The enumeration runs in server preference
  order: offer every remaining group, record the one the HelloRetryRequest
  selects, repeat. That takes offered + 1 sessions instead of one per
  candidate, because mail servers rate-limit. `group_enum` blobs gain
  `starttls`. `starttls_probe.starttls_upgrade()` is the shared
  plaintext-upgrade step.
- Group enumeration also probes `ffdhe4096` (RFC 7919) and the TLS 1.3 brainpool
  groups `brainpoolP256r1tls13`, `brainpoolP384r1tls13` and `brainpoolP512r1tls13`
  (RFC 8734): 19 probes per domain instead of 15. A server whose first choice was
  `ffdhe4096` showed only the groups after it. The CBOM maps them to the existing
  curve and FFDHE components.
- **Certificate Transparency providers.** The CT Monitor and the CT subdomain
  discovery search SSLMate Cert Spotter first and crt.sh when it fails.
  ctlogs.dev can be enabled (off by default, see its terms). New `ct:` section in
  `config.yaml`, `PQC_CERTSPOTTER_KEY` and `PQC_CTLOGS_KEY`.
- **Audit log retention.** `audit.retention_months` (default 13, environment
  override `PQC_AUDIT_RETENTION_MONTHS`, `0` keeps everything). The scheduler
  deletes older events at start and once a day and records it as `audit.purged`.
  An invalid value deletes nothing.
- `requirements-dev.txt` (`cyclonedx-python-lib[json-validation]`): the new
  `tests/test_cbom.py` validates generated CBOMs against the official
  CycloneDX 1.6 and 1.7 schemas when it is installed, and skips that check
  otherwise.

### Changed
- **Score:** a domain whose PQC group is offered but not selected for a browser's
  ClientHello gets a MEDIUM finding, and its PQC score component is 60 instead of
  95 (no PQC offered: 30). `has_pqc` is unchanged. Scores of such domains drop at
  their next rescan; Trends will show a step there.
- **Other scores also move** as domains are rescanned, because of the fixes below: chain
  scores of ECDSA sites rise, cipher scores fall where legacy suites are accepted,
  and mail-only hosts are graded on the PQC groups they offer. These are changes
  in what is measured, not in the monitored sites.
- **Login throttling replaces the 15-minute account lock** (schema **v19**).
  Browsers that signed in before get a cookie and their own count of failures,
  so an outsider can no longer lock a user out. All other browsers share one
  count per account: 5 free attempts, then waits from 30 seconds to 1 hour, and
  after 100 failures in a row only the e-mailed reset link (or an administrator)
  lets a new browser in. Completing a reset makes the browser known.
- A new reset link no longer cancels the earlier ones, which let anyone block a
  password recovery. At most five links per account are usable at a time.
- Password fields recommend 15 characters or more. The minimum stays at 10.
- The CT Monitor always reads the algorithms of the certificates: the "Download
  PEM" option is gone (`--fetch-pem` is accepted and ignored). A web run is limited
  to 20 domains and 80 seconds; the `ct-monitor` command has no limit and exits
  with status 2 when a domain could not be queried.
- `/api/ct/monitor` returns the result per domain (`results`), and
  `/api/ct/summaries` returns `source` and `note` instead of `raw_json`.
- `/api/organisations` returns, for community managers, the organisations of
  their communities as well as the ones assigned to them (the same set as the
  Group Report). For non-admins each organisation now includes `domains` and
  `domain_count`, so the Dashboard's region and country filters work for them.
  Before, these filters did nothing for non-admins because `domains` was
  missing.
- Documentation, CLI help, script usage examples and form placeholders use
  reserved example names (RFC 2606) instead of real organisations' domains.

### Removed
- The unauthenticated legacy `create_app()` in `dashboard/app.py` (about 330 lines,
  with open scan, discovery, CT and save-domain endpoints). It was what
  `docker-compose.yml` ran (see Security). `dashboard/app.py` now holds the
  dashboard HTML only.
- `scanner/crypto_extractor.py`, a parser from the first release that nothing
  imported (its 37 tests went with it), and code nothing called:
  `group_enum_findings`, `full_service_profile`, `probe_domain_all_ports`,
  `ShodanClient.search_sector`, `DomainDiscovery.load_domain_list`,
  `Database.get_user_org_ids`, `csrf_field`, `middleware.scope_domains`, the
  APScheduler compatibility shims and unused imports.
- Dependencies that nothing imports: `flask-cors`, `pyOpenSSL`, `python-nmap`,
  `httpx`, `APScheduler`, `python-dateutil` and `rich`; `nmap` in the Docker image.

### Fixed
- **`services_assessed` and `key_types` were not saved again** (§8.8 #1).
  Commit `69a9259` undid fix `ae26eef` an hour after it landed, so every
  assessment written since 2026-07-12 stored `0` / `NULL`. The `INSERT` writes
  both columns again, and `tests/test_data_integrity.py` now fails if any
  assessment column is left unwritten.
  `scripts/backfill_services_assessed.py` now also repairs rows from
  score-only reassessment runs, which have no raw scans of their own: it uses
  the domain's most recent probed run before the assessment.
  `--same-run-only` turns this off. **Run the backfill once after deploying.**
- **Re-assessment in the app wiped PQC status** (§8.8 #2). `POST /api/reassess`,
  `pqc_monitor.py reassess` and the legacy dashboard did not pass the
  offered-group data (`group_enum`), so every re-assessed domain became "no
  PQC" on the negotiated basis. They also dropped the chain, cipher and CDN
  findings, recorded failed probes as errors, and lost `service_type`.
  Re-assessing a re-assessment run turned every domain into "No TLS", because
  such runs have no raw scans. Re-assessment now lives in one place,
  `scanner/reassess.py`, used by both the app and the script.
  - The app re-scores the probe results and blobs of a single probed run:
    the selected run, or for a re-assessment run the newest run before it.
  - Runs older than the 20 most recent can now be re-assessed too.
  - If one domain fails, the rest of the run continues; the run is then
    marked `partial`.
- **`scripts/reassess_all.py` score-only mixed every past scan** (§8.8 #12).
  It fed the assessor every probe of every run. The score therefore averaged
  in old results, and the certificate expiry came from the *oldest* scan,
  which could add "Certificate EXPIRED" findings for certificates replaced
  long ago. It now scores each domain's newest probed run only, through the
  same `scanner/reassess.py`. Rows written by a score-only reassess before this
  fix are corrected by running it again.
- **Certificate chain analysis only saw the leaf** (§8.8 #4). On Python 3.13,
  `get_verified_chain()` returns DER bytes, so the `.public_bytes()` call failed
  and the code silently fell back to the leaf. Intermediate and root checks never
  ran in production. `chain_validator` now reads the chain as sent
  (`get_unverified_chain()`; on Python 3.10–3.12 the private `_sslobj` method).
  Turning the full chain on exposed three latent errors, which are fixed here:
  - out-of-order chains were reported as "incomplete" (high); they are now
    complete but unordered (low);
  - a self-signed root's own SHA-1/MD5 signature counted as a broken CA hash.
    That signature is never verified; the root's key still counts;
  - the weakest-link penalty compared raw key sizes across key types, so every
    ECDSA or Ed25519 certificate (256 < 2048) lost 20 chain points. It now
    compares SP 800-57 security strength: RSA-1024 −20, RSA-2048/P-224 −5,
    RSA-3072+/P-256+/Ed25519 0. **Chain scores of ECDSA sites rise.** Old chain
    blobs are rescored the same way by `scripts/reassess_all.py`.
  `ChainAnalysis` adds `weakest_link_strength` and `root_ca`. The domain view
  now shows the root, HTML-escaped because it comes from the server's
  certificate.
- **Deeper probes always targeted port 443** (§8.8 #5). Chain analysis,
  cipher enumeration and offered-group enumeration ran against 443 even when
  443 was closed or failed. Mail-only hosts therefore had no chain, cipher or
  offered-group data and were graded on the "negotiated" PQC basis, and every
  assessment said `service_type = web_primary`. They now use the first
  successful direct-TLS port (443 > 8443 > 465 > 993 > 995 > 636 > 5061, then
  any other). Hosts that answer only on STARTTLS ports skip the chain and cipher
  probes; their offered groups are read over STARTTLS (see Added). `service_type`
  follows the same port. CDN detection still reads HTTP headers from a web
  port. A chain analysed on a non-HTTP port no longer gets the "HSTS missing"
  finding or the −5 chain penalty, and the CBOM leaves `hsts` out for it.
  Score-only reassessment derives `service_type` from the scans, because older
  rows all say `web_primary`.
- **Cipher enumeration missed whole classes of suites** (§8.8 #9 and #14).
  - TLS 1.3: the ssl module cannot restrict TLS 1.3 suites, so only the
    server-preferred suite was recorded. Each of the five suites is now probed
    with a raw ClientHello (empty key_share; HelloRetryRequest naming the suite
    = accepted). Blobs carry `tls13_enumerated`. If no probe gets an answer, the
    old one-handshake method is used. `TLS_AES_128_CCM_8_SHA256` is rated
    "acceptable" (64-bit tag, IANA Recommended = N).
  - TLS 1.2 legacy suites: OpenSSL 3 cannot offer 3DES, RC4, NULL, EXPORT,
    anonymous or SEED suites. `set_ciphers()` rejects them or the security level
    drops them from the ClientHello, so the NULL / EXPORT / anonymous / RC4 /
    3DES findings could never fire. These 16 suites are now probed with a raw
    TLS 1.2 ClientHello and accepted when the ServerHello names the suite. No
    handshake is completed.
  - New probes: ECDHE-ECDSA CBC (4), ECDHE-ECDSA 3DES and RC4, DHE-RSA CBC (4).
    An ECDSA-certificate server could not match any CBC probe before.
  **Expect lower cipher scores** where these suites are accepted. The CBOM
  marks a single TLS 1.3 suite as `server-preferred` only in old blobs, and it
  now has IANA code points for the two EXPORT suites.
- **HSTS was reported missing on sites that redirect `/`.** The header check read
  only the response to `HEAD /`; when that is a redirect without the header (some
  sites redirect `/` to a language path), the domain got a "no HSTS" finding. Redirects that
  stay on the same host, scheme and port are now followed (at most 3, within the
  same timeout). Takes effect when a domain is rescanned.
- **Certificates with the final PQC OIDs were classified as classical.** The CT
  Monitor only knew draft and test OIDs. It now recognises ML-DSA (RFC 9881),
  SLH-DSA and HashSLH-DSA (RFC 9909), ML-KEM (RFC 9935), HSS/LMS and XMSS (RFC 9802)
  and composite ML-DSA (RFC 10073). Scans and the CBOM use the same table; the CBOM
  describes a composite key as such, not as plain ML-DSA.
- **CT Monitor reported "0 PQC certificates" when crt.sh had failed.** Errors were
  logged at debug level only and shown as an empty result, in the page, the
  command and the DNS enumeration. Each domain now shows its total, source and
  error, and a failed query no longer resets the counters.
- CT certificates: the SHA-256 fingerprint was the crt.sh id or, for certificates
  signed with SHA-384/512, that hash; both went into the CBOM. Certificates with IP
  address SANs made the run fail. crt.sh pre-certificates were counted twice.
  Querying a domain again now replaces its certificates and removes the rows with
  an invalid fingerprint.
- CT Monitor input is validated: names went into the crt.sh URL as typed.
- The Dashboard's Key column and the domain view's "Key:" line always showed "—":
  they read a field the API does not return. They show the certificate key types
  of the assessment (`key_types`).
- **Domain view lost its TLS ports after a score-only reassessment** (§8.8 #7).
  `/api/domain/<domain>` read the ports from the newest assessment's run, which
  has no raw scans after `/api/reassess` or `scripts/reassess_all.py`. Ports and
  `scans` now come from the newest run that probed the domain
  (`Database.latest_network_scans_for`), which the response names as
  `probed_run_id` / `probed_at`. This also stops the endpoint from loading every
  raw scan of every run to return five.
- **Roadmap target dates were in the past.** Phase 2 dates were counted back from a
  fixed 2026-12-31 deadline, so every new plan had them between July and November
  2026. They now follow the documented window, 6 to 18 months from the day the
  plan is generated. Phase 3 keeps its planned dates (2027-06-30 onwards), moved
  only when the domain's Phase 2 work ends later. "Today" is read when a plan is
  generated; it used to be the start date of the web process.
- **`pqc_monitor.py community …` used the wrong database** (§8.8 #10). The
  subcommands read `ctx.obj.get("db_path")`, but `ctx.obj` is
  `{"config": {...}}`, so they always opened, or silently created, the relative
  `data/pqc_monitor.db` of the current directory. They now use the configured
  database. Communities created from the CLI before this fix are in that stray
  file, not in production.
- **Low-severity backend items** (§8.8 #11).
  - `get_latest_assessments()` returned one row per (domain, organisation).
    Domains in two organisations were counted twice in the analyst summary,
    listed twice in the domain table and weighted twice in sector roadmaps. It
    now returns one row per domain, with the organisation `get_domain_org()`
    picks (first by name). The Dashboard's organisation filter now matches on
    the organisation's domain list, so a shared domain still shows under each
    of its organisations.
  - `get_latest_domain_extra()` read and parsed every blob of every run of a
    domain to keep a few. It now does one index seek per data type, as the
    CBOM reader does. This serves the domain view.
  - Certificate parsing moved to `scanner/cert_fields.py`, shared by
    `tls_probe` and `chain_validator`. Leaf and chain certificates now store the
    EC curve (`key_curve`); leaf certificates also store `subject_dn` and
    `issuer_dn`. Signature names now cover sha224WithRSA, RSASSA-PSS,
    ecdsa-with-SHA1, ML-DSA and SLH-DSA, so `tls_probe` no longer stores a bare
    OID for PSS. A key the installed `cryptography` cannot load (e.g. ML-DSA on
    older versions) is named from its SPKI OID; before, the whole certificate
    was dropped. The CBOM uses the stored curve and DNs.
- **Low-severity UI items** (§8.8 #11).
  - ↻ Refresh (and opening a run) reset the Dashboard's organisation, region
    and country filters while the selects kept showing them, so the table
    came back unfiltered. The filters are now re-read from the selects.
  - Inline handlers built JS strings from template values, e.g.
    `onclick="deleteOrg(1,'${esc(name)}')"`. The browser HTML-decodes the
    attribute before running it, so a quote in an organisation, domain-list,
    community or domain name broke out of the string; usernames were not
    escaped at all. These were admin-only (self-)XSS vectors. The values now
    travel in `data-*` attributes (`this.dataset.name`). This covers 8 admin
    handlers and 2 dashboard handlers.
- `scripts/audit_db_consistency.py` warned about the `group_enum` and
  `dns_status` enrichment types as unknown; they (and `tls12_groups`) are
  now known types.
- Two `test_trends.TestTrendsAPI` tests (`test_admin_sees_all`,
  `test_analyst_scoped_to_own_domains`) had been failing since 2026-10
  (§8.8 #8). Their fixture had fixed July/August 2026 dates, which aged out of
  the stale window because the API computes trends as of now. The dates are
  now relative to the clock.

### Upgrade notes
- **Back up the database first.** Schema migration **v19** (`login_devices`) runs
  at the first start. It also clears failed-login counts and existing account
  locks. TOTP 2FA, planned as v19 until now, moves to v20.
- **Session key.** Set `PQC_SECRET_KEY` to a random value of 16 characters or more.
  Template and shorter values are refused, and with `https_enabled: true` the
  application then does not start. If the key in use changes, every user has to
  sign in again. Where a template key was live, treat existing sessions as
  compromised and review the audit log.
- **Password-reset e-mails** need `reset.base_url`; none is sent while it is blank.
- **Client IP.** Behind a Cloudflare Tunnel set
  `PQC_CLIENT_IP_HEADER=CF-Connecting-IP`, or configure nginx `real_ip`.
  Otherwise all clients share one rate-limit bucket.
- **Internal deployments** must set `scanning.allow_private_addresses: true`, or
  names with private addresses are no longer scanned.
- **Audit log.** Events older than 13 months are deleted from the first scheduler
  start. Set `audit.retention_months` before upgrading to keep more (`0` = all).
- **Repair stored data** once, in this order (no network traffic):
  `scripts/backfill_services_assessed.py`, then `scripts/reassess_all.py`. Both
  accept `--dry-run`. The other scanner fixes reach each domain at its next scan.
- **CT Monitor:** query each monitored domain again to replace its stored
  certificates. A free Cert Spotter key (`PQC_CERTSPOTTER_KEY`) is recommended
  in production.
- **Roadmaps saved in the database** keep their old dates. Generate them again with
  *Save to database* ticked (Roadmap tab, administrators).
- **Docker** now needs `config/config.yaml` and a session key, and publishes the
  application on localhost only.
- No new runtime dependency; the ones removed can stay installed. The systemd units
  have not changed; the nginx sample and the environment template have new optional
  settings.
- `scripts/deploy.sh` does not delete files removed from the repository
  (`scanner/crypto_extractor.py`), and does not restart the services when only
  `VERSION` changes. Use `scripts/sync-tree.sh --prune` to list leftovers, and
  restart `pqc-monitor-web` if the interface still shows the old version.

### Known issues
- A roadmap has no action for servers that offer a PQC group but do not select it
  for browsers; the finding is shown in the domain view.

---

## [1.12.0] — 2026-09-19

### Changed
- **Trends tab plots time, not scan runs.** The x axis is now proportional to
  time and data is grouped into day / week / month / quarter periods
  (`data/trends.py`). Granularity is picked automatically from the fastest
  enabled scan schedule and the length of the range (8–90 points), and can be
  set manually; range presets 3M / 6M / 1Y / 2Y / All.
- Two views. **Snapshot** (default): each point is the portfolio at the end of
  the period, using every domain's latest assessment up to then. Domains not
  rescanned within 3× the longest schedule interval (90 d for monthly) drop
  out. **Scan activity**: only assessments made in the period, shown as bars.
- The score chart has a second y-axis: domains monitored (snapshot) or
  assessed (activity). Readiness levels are a stacked area chart that shows
  % share by default (toggle to counts) and include No-TLS. PQC adoption shows
  % of TLS-serving domains plus the absolute count on a second axis.
- Scope selector on the Trends tab: all visible domains, a community, or an
  organisation (limited to what the user may see).
- Per-domain score history uses the same time axis.
- **Trends load faster and show progress.** Results are cached per process
  (5 min TTL, keyed on the assessments data version, the scope's domain set
  and every parameter, so new scans invalidate it). The browser also keeps
  each result for 2 minutes, so switching back to a view is instant. Scopes
  of up to 900 domains are filtered in SQL. While loading, the caption shows
  "Loading…" and the charts dim; failures (HTTP error, non-JSON response,
  network error) are shown in the caption instead of leaving stale charts.
- The per-domain history picker loads from the new scoped
  `/api/trends/domains` and follows the selected scope. It no longer fetches
  the full `/api/assessments` payload, which queued trend requests behind it
  on the two sync Gunicorn workers (4–5 s in production).
- **Domain detail is now its own screen.** Clicking a domain on the Dashboard
  or Roadmap tab opens one page with the summary, all findings and their
  recommendations, the full TLS details and the migration action plan. It
  replaces the panel that opened at the bottom of the dashboard, the separate
  "Full TLS Details" view and the Roadmap drawer.
- The domain screen has its own URL (`#domain/<name>`). Browser Back/Forward
  work, and returning keeps the dashboard's filters, sort order and scroll
  position.
- A searchable box on the domain screen switches to any other monitored domain.
- **Scheduler rewritten around the database.** `next_run` in `scheduled_scans`
  is now the source of truth. A 60 s tick starts due jobs, jobs that fell due
  while the daemon was down run on start, and schedule changes apply without a
  restart. After each run `last_run` is set and
  `next_run = run start + interval`. Scheduled runs are marked
  `notes=scheduled:#<id> <name>`; runs left `running` by a killed daemon are
  marked `interrupted`. A stale `next_run` left by the old scheduler is
  repaired to `last_run + interval`.
- The auto domain lists are rebuilt right before each scheduled run, so
  domains added since the last run are included.
- **No-TLS monthly rescan.** A new auto schedule rescans `level=na` domains
  that still resolve (A/AAAA), so services that come online are detected.
  Names with no DNS entry (`nxdomain`) or no address (`no_address`) are
  recorded as `dns_status` in `domain_extra` with the date first seen, are not
  scanned, and are re-checked in DNS every cycle. The dashboard shows them as
  "No DNS" and counts them on the No TLS card. No schema change.
- **SSL Labs moved out of the scan.** A new throttled sweep
  (`scanner/ssllabs_sweep.py`, weekly auto schedule, manual
  `pqc_monitor.py ssllabs-sweep`) collects reports for serviceable HTTPS
  domains. It follows the `/info` limits and newAssessmentCoolOff, backs off
  on 429/529/503, stops on credential errors, skips fresh records (so an
  interrupted sweep resumes) and stores error results too.
- `scripts/schedule_audit.py --create-monthly` now creates or refreshes all
  three auto schedules (`--no-ssllabs`, `--sweep-interval-days`,
  `--refresh-dns`). Scan History shows a Source and a Domains column.
- systemd: the scheduler now `Wants=` instead of `Requires=` the web service,
  so web restarts no longer restart it.
- The scheduler no longer uses APScheduler; schedules added or edited from the
  UI or CLI are picked up by the running daemon within a minute.
  `list-schedules` shows each job's kind and `scheduler-daemon` logs every
  schedule's next run at start.
- `pqc_monitor.py ssllabs-sweep` (`--dry-run`, `--limit`, `--concurrency`,
  `--max-age-days`, `--domain`) runs the SSL Labs sweep on demand. New config
  keys `ssllabs.sweep_concurrency` (default 6, a ceiling below the account
  limit SSL Labs reports) and `ssllabs.sweep_max_age_days` (default 6).
  Stored SSL Labs results gain `status_message`; the domain view shows
  "assessment failed — <reason>" for hosts SSL Labs could not test.
- `scripts/schedule_audit.py` reports no-TLS coverage and the number of
  unresolvable names, and flags schedules overdue by more than a day.
- `/api/summary` returns `unresolvable_count`; `/api/assessments` adds
  `dns_status` / `dns_since` to no-TLS rows; `/api/domain` also returns
  `group_enum` and `dns_status`.

### Fixed
- **Trends returned HTTP 504 after the caching change.** The cache-validity
  check used `MAX(assessed_at)`, which has no index, so every request (cache
  hits included) scanned the whole assessments table including
  `findings_json`. On the 1 GB production VM that was disk-bound and exceeded
  nginx's 120 s timeout. The check is now `COUNT(*), MAX(id)` (index-only).
  New optional covering index `idx_assessments_trend`
  (`scripts/add_trend_index.py`) lets trend reads skip the table entirely.
  The domain picker request now waits for the trends response instead of
  running in parallel on the second Gunicorn worker.
- **Trend charts were averaging partial runs.** `get_sector_trends()` grouped
  by scan run, so one-domain rescans and ad-hoc batches were plotted as
  portfolio averages (swings between 0 and 78) and PQC adoption fell to 0
  between monthly sweeps.
- **`/app/api/trends` was not RBAC-scoped.** Analysts saw the global
  aggregate. It is now limited to the user's visible domains; `org:` /
  `community:` scopes are checked against the user's assignments (403
  otherwise).
- The per-domain history selector added duplicate entries every time the
  Trends tab was opened.
- **The monthly schedule depended on how long the scheduler had been up.**
  APScheduler's `IntervalTrigger` counted 30 days from process start and
  ignored `next_run`, and every web restart restarted the scheduler through
  `Requires=`. The 2026-09-04 run fired 30 days after a restart, a week after
  its `next_run`.
- **Scans set off SSL Labs rate limits.** `analyze?fromCache=on` starts a
  new assessment on a cache miss, so the scan asked for one per domain: HTTP
  429 for 2,915 of 3,168 domains on 2026-09-04.
- **Certificates with IP-address SANs dropped the whole domain's result**
  ("Object of type IPv4Address is not JSON serializable"). SAN values are now
  stored as strings, and `raw_json` is written with `default=str`.
- Production `/api/domain` did not return `group_enum`, so the TLS details
  view never showed the key-exchange groups offered by the server.
- A bookmarked `#…` deep link now survives the login redirect.
- Findings and action-plan text in the domain view are HTML-escaped.
- The dashboard table said "No scan data yet. Run a scan first." while it was
  still loading, because that message was the table's initial HTML. It now shows
  a loading row, and an error row with a Retry link if the request fails. If
  two loads overlap, a slower older response can no longer overwrite a newer one.
- The domain box on the domain screen now lists only domains with a TLS
  service; no-TLS (`level=na`) domains are excluded.
- `scripts/deploy.sh` did not restart the web service when only `scheduler/`
  changed, although the web app imports it; `scheduler/` is now in
  `WEB_TRIGGERS`.
- The 1.9.0 note that scan-time SSL Labs lookups were "cache-only" and never
  started assessments was wrong (see the SSL Labs item above).

### Upgrade notes
- No schema migration (still v18; v19 stays reserved for TOTP 2FA). New
  indexes: `idx_domain_extra_type` is created automatically at start-up;
  `idx_assessments_trend` is created once with `scripts/add_trend_index.py`
  while the services are stopped.
- `deploy.sh` does not install systemd units. Copy the updated
  `systemd/pqc-monitor-scheduler.service` to `/etc/systemd/system/` and run
  `systemctl daemon-reload`.
- Run `scripts/schedule_audit.py --create-monthly --refresh-dns` once to
  create the no-TLS and SSL Labs schedules, record DNS status for no-TLS
  domains and repair the stale `next_run` of the existing monthly schedule.
- New tests: `tests/test_trends.py`, `tests/test_scheduler_sweep_dns.py`.

---

## [1.11.0] — 2026-07-31

Released as tag `v1.11.0`. Three independently-deployable changes plus a
follow-up, delivered in the 2026-07-29/31 sessions and verified on the live
server.

### Added
- **User management Phase 1 — self-service password reset + auth hardening**
  (spec: `HANDOVER_user_mgmt.md`):
  - `auth/mailer.py` — optional SMTP mailer, `mode: local` (local MTA) or
    `relay` (STARTTLS/SSL: Gmail app-password, Proton Bridge). Pure stdlib
    `smtplib`; `send()` never raises into the request path.
  - Public `/forgot` and `/reset/<token>`: single-use SHA-256-hashed tokens,
    default 45-minute TTL, newest-token-wins, generic responses regardless of
    account existence, per-IP rate limit, fully audited, no auto-login.
  - **Session invalidation on password change** — `users.session_epoch` is
    bumped by `set_password`, written into the session at login and checked in
    `current_user()`. Reset and admin-reset sign out ALL sessions; a
    self-service change re-issues the current device so only OTHER sessions
    drop.
  - **Forced password change** — `users.must_change_password`; admin reset
    accepts `{"must_change": true}`; flagged users are pinned to
    `/change-password` (API returns 403) until they set a new password.
  - **App-wide CSRF** (`auth/csrf.py`) — form synchroniser token plus a strict
    same-origin (Origin/Referer) guard for the JSON API, enforced via
    `before_request`, skipped under `TESTING`.
  - Hardening: email-format validation in `create_user`/`update_user`;
    constant-time dummy hash in `authenticate()` for unknown users;
    `secret_key` hard-fails at startup in production instead of falling back to
    a silent per-process random value.
  - `scripts/mail_selftest.py` — verify relay credentials from the shell.
    `relay_password` is config-or-env (`PQC_MAIL_PASSWORD` overrides
    `mail.relay_password`).
  - **Schema v18**: `password_reset_tokens`, `users.must_change_password`,
    `users.session_epoch`.
- **Schedule coverage audit + monthly auto-schedule** —
  `scheduler/schedule_audit.py` (logic) + `scripts/schedule_audit.py` (CLI).
  Reports which assessed domains are in no enabled schedule and can
  create/refresh ONE auto-managed monthly schedule (`--create-monthly`, default
  30 days, `--interval-days` overrides). Idempotent and cron-safe; writes the
  schedule tables directly rather than going through APScheduler, so the
  scheduler service must be restarted after a write. `level=na` domains are
  **excluded by default** (`--include-na` opts them back in) — they are the
  worst-case unit of work (~13 timeout-bound connects). Selection is by the
  *current* latest level, so domains reconcile in and out automatically.
- **Dashboard shows TLS-serving ports** — `api_domain_detail` returns
  `tls_ports` derived from the latest run's successful probes (not the
  truncated `scans[:5]`); `dashboard/app.py` renders "TLS ports" in the summary
  box and "TLS-serving ports" in the drill-down. `_PORT_SERVICE` labels
  direct-TLS and STARTTLS ports; unknown ports render as "port N".

### Notes
- Migration numbering: v18 was consumed by the auth reset feature. The §10
  backlog previously earmarked v18 for T1-2 (geography on domain lists); that
  and any other pending schema change must take the next free version.
  Phase 2 (TOTP 2FA) is reserved for **v19**; the next schema feature after
  that is v20+.
- 95/95 existing auth tests pass. Automated coverage for the Phase 1 paths
  (token lifecycle, mailer transports, CSRF block/allow, session-kill,
  must_change) is **not yet in `tests/`** — see HANDOVER_user_mgmt.md.

---

## [1.10.0] — 2026-07-12

### Fixed
- **PQC detection was wrong for every domain ever scanned**: `has_pqc` was
  decided by regex-matching PQC indicators (`mlkem`, `kyber`, …) against the
  **cipher suite name**. In TLS 1.3 the suite encodes only AEAD + hash
  (`TLS_AES_256_GCM_SHA384`); the key-exchange group — where ML-KEM lives — is
  carried in the `supported_groups`/`key_share` extensions and never appears in
  the suite name, so the regex could not fire for any real server. `has_pqc`
  was therefore `False` for every row in the database. Detection now enumerates
  the key-exchange groups the server **offers**.
- **`get_latest_domain_extra()` full-table-scanned `domain_extra`**: the only
  index led with `run_id` while the query filters on `domain`. New index
  `idx_domain_extra_domain(domain, data_type, recorded_at)`, created via
  `CREATE INDEX IF NOT EXISTS` at DB init (no migration step). Also affected the
  score-only reassess path and the dashboard domain-detail view.

### Added
- **`scanner/group_enum.py`** — offered key-exchange group enumerator. Speaks
  TLS 1.3 directly (RFC 8446 §4.1.4): for each candidate group it sends a
  ClientHello with `supported_groups=[G]` and an **empty `key_share`**; a
  HelloRetryRequest naming G means G is offered, a fatal alert means it is not.
  The handshake is never completed, so no local ML-KEM implementation is
  required. Grading is on *offered*, not *negotiated*, groups — the negotiated
  group is a property of the client/server pair. `pqc_grading_basis` records
  which basis was used (`offered` = authoritative, `negotiated` = fallback).
  Cost: ~15 TCP connections per domain.
- **GREASE soundness control** — `probe_negative_control()` probes RFC 8701
  GREASE codepoints, which no conformant server may select. If one is reported
  as offered, the enumerator is producing false positives and every result is
  suspect.
- **`scripts/pqc_selftest.py`** — standalone self-test (not wired into
  startup): runs the GREASE gate first, then exercises the real scanner path
  against reference hosts and cross-checks against **testssl.sh** (which
  reports *offered* KEMs; sslscan reports only the negotiated group and cannot
  corroborate). Requires a full testssl checkout at `/opt/testssl/`; honours
  `$PQC_TESTSSL`.
- **`data/database.py`**: `domains_with_successful_extra()` and
  `latest_extra_bulk()` — bulk helpers replacing one query per domain.
- **`scripts/reassess_all.py`**: `--only-missing-groups` for the group-enum
  backfill; a failed `group_enum` blob counts as missing so errored domains are
  retried. A full network rescan is required to fix historical `has_pqc` —
  score-only reassess cannot, since no historical row has a `group_enum` blob.

---

## [1.9.1] — 2026-07-09

### Fixed
- **No-TLS domains scored "30 / weak" after re-assessment instead of "na"**:
  `assess_domain()` only returned the `na` level when `scan_results` was
  *empty*. A domain whose every stored scan *failed* (connection refused /
  timeout on all ports — a host with no reachable TLS) skipped that guard,
  fell through the per-service loop with zero services assessed, and was then
  scored purely on the unconditional PQC penalty (`+30`, "No PQC detected"),
  yielding score 30 / weak with a single PQC finding. Now, if no service
  completes a TLS handshake, the domain is `na` (score 0, no findings) — the
  same as having no scan data. This surfaced when re-assessing hosts that
  were previously (correctly) "No TLS": `scripts/reassess_all.py` replayed
  their stored failed scans through the assessor. The script now writes a
  fresh `na` assessment for such domains (so the newest row is always
  correct, rather than leaving a stale row as the latest).
- **MX records stored with priority prefix / non-FQDN** (e.g.
  `"5 SMTP.domain.com"`): MX rdata is `<priority> <exchange>`; the priority
  is a mail-routing preference, irrelevant as a scan target. The direct-DNS
  path already split it, but the DNSDumpster and passive-DNS paths let the
  raw string through into `mx_hosts`, `subdomains`, and
  `tls_candidates[].host`. Added `_normalise_mx_host()` (strips priority,
  lower-cases, removes trailing dot, rejects non-hostnames such as a lone
  `5` or the `.` from a null-MX `0 .`) and applied it at every MX ingestion
  point plus a final safety net in `_build_candidates()`.
- **SMTP/STARTTLS servers reported as "no TLS"; 465/587/2525 not scanned**:
  `probe_starttls()` hardcoded `if port in (25, 587)` for the EHLO/STARTTLS
  upgrade, so any other SMTP port fell through and attempted a *direct* TLS
  wrap on a plaintext socket — the handshake failed and the service was
  recorded as having no TLS. Port **2525** was in no port map at all.
  - STARTTLS handshake now dispatches by **protocol family** (smtp/imap/pop3),
    not port number, so alternative ports work identically.
  - Added **2525** to `STARTTLS_PORTS`/`STARTTLS_PROTOCOL`; MX scan candidates
    now include 25/587/465/2525; added 995 (POP3S) to the default probe set.
  - Unknown STARTTLS ports now fail with an explicit
    `starttls_protocol_unknown_for_port:<n>` error instead of silently
    wrapping a plaintext socket (which looked like "no TLS").
  - Hardened the SMTP greeting/EHLO parser: removed the IMAP
    `endswith("OK")` heuristic that could prematurely terminate an SMTP
    banner, and added an explicit check that the server advertises STARTTLS
    before issuing it.
  - `scanning.use_starttls` is now actually read from config (was always
    defaulting to the hardcoded `True`).

### Added
- **`scripts/fix_mx_entries.py`**: repairs malformed MX host entries in the
  database. Repairs BOTH (a) the `domain` primary-key column across every
  domain-keyed table — raw_scans, assessments, ct_queries, ct_certificates,
  domain_extra, roadmaps, domain_organisations — where a bad MX host was fed
  in as a scan target (e.g. `5 smtp.xxx.xxx`, `20 mail01.xxxx.xxxx`,
  `primary DNS domain`), and (b) the `dns_enum` enrichment blobs
  (`mx_hosts`, `subdomains`, `tls_candidates[].host`). Per malformed domain
  key it renames to the normalised FQDN, or — on collision with an existing
  correct row — drops the duplicate, or deletes rows whose value has no
  recoverable hostname. No network; idempotent; `--dry-run` / `--config`
  / `--db`.
- **Tests**: `tests/test_mx_and_smtp.py` (13 tests) — MX normalisation,
  candidate building, STARTTLS port coverage, protocol dispatch, and the
  repair-script cleaning logic.

---

## [1.9.0] — 2026-07-09

### Fixed
- **Domain detail showed only the passively-negotiated cipher suite**: the
  full active cipher enumeration (stored in `domain_extra['cipher_enum']`)
  never reached the UI, and the modal truncated `cipher_suites` to 2 entries.
  The assessor now merges the complete enumerated suite set (IANA names) into
  `assessments.cipher_suites`, `/api/domain/<domain>` returns the latest
  enrichment blobs (`cipher_enum`, `chain`, `cdn`, `ssllabs`), and the modal
  shows a per-security-level summary with a **Full TLS Details** drill-down
  view listing every accepted suite (protocol, bits, category, assessment).
- **CIPHER_ENUM findings did not name the offending suites**: every
  cipher-enumeration finding (NULL/EXPORT/ANON/RC4/3DES/no-FS/deprecated) now
  lists the specific IANA cipher suite names to remove, both in the message
  and in a machine-readable `ciphers` field.
- **Passive cipher names never matched guideline rules**: the passively
  negotiated cipher (OpenSSL notation, e.g. `ECDHE-RSA-AES128-GCM-SHA256`)
  is now normalised to IANA notation before `_assess_cipher()`, so guideline
  `recommended`/`deprecated` lists (which use IANA names) match correctly.
- **`tests/test_assessor.py`**: `test_empty_scan_list` still expected
  `level="critical"` for a no-TLS domain — stale since the v1.4.0 `na` change.

### Added
- **CAMELLIA and SEED cipher probes** (`scanner/cipher_enum.py`): 7 new
  probe entries + IANA mappings, closing the coverage gap vs SSL Labs on
  European servers (e.g. `TLS_RSA_WITH_CAMELLIA_128_CBC_SHA`).
- **SSL Labs integration (T3-3)** — `scanner/ssllabs_client.py`:
  - Qualys SSL Labs **API v4** client (one-time registration required;
    registered organisational email sent as auth header; helper
    `register_email()` included). v3 was deprecated 2023-12-31.
  - **Cache-only during scan runs** (`fromCache=on`, never triggers external
    assessments inline); summary stored in `domain_extra['ssllabs']`.
  - **On-demand fresh assessment** from the Full TLS Details view
    (`startNew=on`, `publish=off`), polled by the UI; restricted to users
    with `scan.run` permission. New endpoints:
    `GET /app/api/ssllabs/<domain>` (poll + persist when READY),
    `POST /app/api/ssllabs/<domain>/refresh`.
  - Grade + link to the public ssllabs.com report shown in the domain modal
    and detail view. **Display only — the grade does not affect the PQC
    score** (by design decision).
  - Config: `ssllabs.enabled` / `ssllabs.email` (or `PQC_SSLLABS_EMAIL`).
- **`data/database.py`**: `get_latest_domain_extra(domain, data_types)` —
  most recent enrichment blob per type across all runs (with `_recorded_at` /
  `_run_id` provenance); `get_latest_run_id_for_domain(domain)`.
- **Tests**: `tests/test_ssllabs_and_cipher_detail.py` (7 tests).
- **`scripts/reassess_all.py`**: reassess every existing domain to backfill
  the two fixes above. Score-only by default (no traffic/CPU-light —
  reuses stored `cipher_enum`/chain/CDN blobs and regenerates the named
  findings); `--rescan` for a resource-guarded network rescan
  (`--workers`/`--sleep`/`--limit`/`--only-missing`/`--dry-run`).
- **`scanner/crypto_assessor.py`**: `Finding` gains an optional machine-
  readable `ciphers` list, carried through from cipher-enum findings.

---

## [1.8.0] — 2026-06-27

### Fixed
- **`app_routes.py`**: community manager region/country Group Reports returned
  all organisations in the region/country instead of only those belonging to
  the user's assigned communities. Added `_allowed_org_ids(user, db)` helper
  that returns `None` for admins (no restriction) or a `set` of org IDs for
  community managers (direct `user.org_ids` + all orgs from their communities).
  Applied to all 6 region/country report endpoints (JSON, CSV, PDF variants).
  Refactored `api_regions()` and `api_countries()` list endpoints to reuse the
  same helper. Admins are unaffected.
- **`data/database.py`**: added `get_assessed_domains(domains)` — returns the
  subset of a domain list that already has at least one assessment record;
  used by `--skip-scanned` in the CLI.
- **`scanner/dns_enumerator.py`**: DNSDumpster quota exhaustion was not
  detected. The API returns `{"error":"Daily quota exceeded"}` as the body of
  a HTTP 429 response; the old code branched on status code before reading the
  body, entering an infinite 2-second retry loop. Fixed by inspecting
  `resp.text` for the word "quota" or "daily" before any status-code branching.
  Added `DnsDumpsterQuotaError` exception, session-level `_DNSDUMPSTER_QUOTA_EXHAUSTED`
  flag, and `is_dnsdumpster_quota_exhausted()` public accessor. Subsequent
  domains in the same scan session skip the API entirely once quota is hit.
  Also fixed: the file had been inadvertently doubled (two full copies of every
  function) by a prior edit; rebuilt cleanly from backup with surgical patches.

### Added
- **`scanner/dns_enumerator.py`**: passive DNS fallback (`_passive_dns_enum`)
  — activates automatically when DNSDumpster quota is exhausted or when
  DNSDumpster is not configured. Uses dnspython only, no external APIs.
  Techniques: SRV record probing (20 well-known service prefixes), zone
  transfer attempt (AXFR) against each authoritative NS (silently refused by
  virtually all public servers, catches misconfigured ones), PTR reverse lookup
  of apex A records.
- **`pqc_monitor.py`**: `scan` command gains `--skip-scanned` and `--force`
  flags. `--skip-scanned` queries `get_assessed_domains()` before starting,
  prints the skipped domain list, and exits cleanly if nothing remains.
  `--force` overrides `--skip-scanned` and scans all domains regardless.
- **`scripts/shodan-test.sh`**: new test script to verify the Shodan API key
  from config. Runs two lookups — `8.8.8.8` (in the oss free shared dataset,
  confirms key validity) and `google.com` (CDN IP, outside free dataset,
  confirms paid plan capability). Reports `"capability"` field: `"full"` or
  `"restricted (oss/free — shared dataset only)"`. Exit 0 if key is valid;
  exit 1 if key is broken/missing; exit 2 if shodan library not installed.
- **`scripts/dnsdumpster-test.sh`**: new test script to verify the DNSDumpster
  API key from config. Calls the API for a target domain, reports record counts
  per type and a sample of discovered hostnames. Detects quota exhaustion and
  key errors. Exit 0 on success or no-data; exit 1 on key/quota error.

### Changed
- **`scanner/dns_enumerator.py`**: passive DNS fallback now also runs when
  DNSDumpster is not configured (not just on quota exhaustion), ensuring
  SRV/AXFR/PTR probing always supplements CT and wordlist results.

---

## [1.7.0] — 2026-06-27

### Added
- **Group Report: By Country view** — new "By Country" option in the view
  selector; `/app/api/countries` lists distinct countries from visible orgs;
  `/app/api/countries/<cc>/report[.csv/.pdf]` return aggregate reports;
  `get_country_aggregate()` and `get_countries()` added to `data/database.py`
- **Group Report: Charts** — two inline SVG charts rendered above the table
  on report load: donut chart (org count by readiness level with legend) and
  horizontal bar chart (score per organisation, colour-coded by level, sorted
  by descending score)
- **Group Report: Sortable table** — clicking any column header sorts
  ascending/descending with ▲/▼ indicator; level column sorts by severity
  order (Critical → Weak → Moderate → Ready → N/A); text columns default to
  ascending, numeric columns default to descending on first click
- **`scripts/bulk_assign.py`** — standalone bulk-assignment tool:
  given a list of org names (file or stdin), sets a region and/or creates
  (if absent) and populates a community; supports `--dry-run`; case-insensitive
  org name matching; unmatched names reported as warnings; skips already-assigned

### Changed
- Group Report view: `grClearTable()` also hides the chart area on reset;
  country filter is still shown only when group spans >1 country

---

## [1.6.3] — 2026-06-27

### Fixed
- **`scripts/deploy.sh`**: `restart_service()` called `systemctl is-active --quiet`
  as a pre-flight guard before `systemctl restart`. On this server, running as a
  non-root user, `is-active --quiet` returns non-zero for active system services
  despite the service genuinely running — causing the deploy script to print
  "not running — skipping restart" and silently skip the restart.
  Fixed by removing the guard entirely: `systemctl restart` is idempotent and
  works on running, stopped, or failed units. If the unit doesn't exist it fails
  with a clear error message.

---

## [1.6.2] — 2026-06-27

### Fixed
- **`app_routes.py`**: all 8 community/region API endpoints used
  `current_app.config["DATABASE"]` which does not exist — the correct
  key registered by `app_factory.py` is `"PQC_DB"`, accessible via the
  existing `_db()` helper. This caused 500 errors on every call to
  `/app/api/communities`, `/app/api/regions`, and all report endpoints.
  Replaced all 8 occurrences with `_db()`.
- **`admin/routes.py`**: communities view div was injected outside
  `</div><!--/main-->`, making it invisible when selected. Moved inside
  the main content area. Table class `data-table` corrected to `tbl`
  (the only table class defined in the admin stylesheet). Added
  `loadCommunities()` call to `showView()` dispatch so the table
  populates on nav click.

---

## [1.6.1] — 2026-06-27

### Fixed
- **`scripts/deploy.sh`**: `data/` was listed in `PROTECTED` paths, causing
  `data/database.py`, `data/migrations.py`, `data/geo_inference.py`, and
  `data/tld_geo.csv` to be silently skipped on every deployment. The live
  database (`pqc_monitor.db`) and scan artefacts live in `/var/lib/pqc-monitor/`
  — a completely separate path that is never tracked by git — so they were
  never at risk of being overwritten. Removed `data/` from `PROTECTED`; added
  explanatory comment. `data/` remains in `WEB_TRIGGERS` and
  `SCHEDULER_TRIGGERS` so service restarts still fire correctly when DB or
  migration code changes.

---

## [1.6.0] — 2026-06-27

### Added
- Community concept: group organisations for scoped access and reporting
- `ROLE_COMMUNITY_MANAGER`: new role between analyst and admin; auto-promoted
  from analyst on first community assignment
- Group Report tab: By Community + By Region views, country filter, PDF/CSV
  export, executive summary paragraph
- `reports/community_report.py`: weasyprint PDF generation (A4 landscape)
- 8 new API endpoints under `/app/api/communities` and `/app/api/regions`
- `community` CLI group with 7 subcommands (create, list, add-org, remove-org,
  assign-user, report, region-report)
- Admin UI: Communities section with create/edit/delete and org assignment
- Schema v17: `communities`, `community_organisations`, `user_communities`
- 31 new tests

---

## [1.5.2] — 2026-06-27

### Fixed
- `data/database.py`: `update_organisation()` whitelist missing `country_code`
  and `country` — fields were silently dropped on every PATCH
- `admin/routes.py`: `syncCountryName()` referenced but never implemented —
  ReferenceError in browser prevented country value from being submitted
- `data/database.py`: migration failures logged at DEBUG and swallowed; now
  logged at ERROR and re-raised, causing hard startup failure with clear message

---

## [1.5.1] — 2026-06-27

### Added
- Country and region on scan runs (schema v16)
- TLD-based auto-inference via `data/tld_geo.csv` and `data/geo_inference.py`
- `--country-code` / `--country` on `scan` and `schedule` CLI commands
- `list-runs` output gains Country and Region columns
- 12 new tests in `TestGeoInference`

---

## [1.5.0] — 2026-06-27

### Added
- Country on organisations: `country_code` (ISO 3166-1 alpha-2) + `country`
  (display name); schema v15
- Country dropdown filter in dashboard Domain Assessments view
- `?country_code=` filter on `GET /api/assessments`
- 7 new tests

---

## [1.4.0] — 2026-06-27

### Fixed
- No-TLS domains shown as Critical → now level `na` (N/A)
- Analyst users could see tabs with forbidden actions
- Roadmap included entries for no-TLS (na) domains
- Scheduler service not starting due to DB path mismatch in systemd unit

### Added
- `scripts/deploy.sh`: incremental git→deployment sync
- `scripts/fix_notls_level.py`: one-time retroactive fix for existing na rows

---

## [1.3.1] — 2026-06-25

### Fixed
- 10 production deployment issues (systemd, gunicorn, nginx, DB path, sessions)

---

## [1.3.0] — 2026-06-12

### Added
- DNSDumpster official REST API key support
- Organisation grouping (schema v14): full org CRUD API + admin panel tab
- `?org_id=` and `?region=` filters on assessments
- Analyst org scoping in RBAC

---

## [1.2.0] — 2026-06-12

### Added
- T2-1: `service_type` column on assessments (schema v13)
- T3-1: `scanner/dns_enumerator.py` — CT SANs + wordlist + DNSDumpster
- `POST /api/dns-enumerate` endpoint
- `dns_enumerate` flag on `POST /api/save-domains`

---

## [1.1.3] — earlier

### Fixed
- CT/Roadmap/Settings tabs empty — missing `</div>` in `view-trends`

---

## [1.1.2] — earlier

### Fixed
- CT/Roadmap/Settings tabs empty (stray `return app`)
- `showView` used implicit `event.target`

### Added
- Dashboard card filtering and sortable columns

---

## [1.1.1] — earlier

### Fixed
- Login loop on plain HTTP (`SESSION_COOKIE_SECURE` defaulted True)
- Absolute `?next=` URL redirect

---

## [1.1.0] — earlier

### Added
- RBAC (admin/analyst roles), systemd units, `VERSION` file

---

## [1.0.0] — earlier

Initial release: core scan engine, TLS probe, assessor, guidelines, dashboard
SPA, CLI, scheduler.
