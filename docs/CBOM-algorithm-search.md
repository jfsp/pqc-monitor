# Finding the services that use an algorithm (CBOM search)

When a classical algorithm, curve, key size or hash is deprecated or broken,
the first question is: **which of our services use it, and where?**
PQC-Monitor answers it from the organisation's **CBOM** (CycloneDX
Cryptography Bill of Materials, `reports/cbom.py`). There are three ways to
do this:

| Way | For | Scope |
|-----|-----|-------|
| **A. `jq` on a downloaded CBOM** | Anyone with the CBOM file, also outside PQC-Monitor | One organisation per file |
| **B. CLI `pqc_monitor.py algo-search`** | Operators on the server; CSV for many organisations | `--org …` or `--all-orgs` |
| **C. Dashboard → Algorithms** (and its API) | Admins, community managers, analysts | One organisation, the user's CBOM scope |

B and C run the same code (`reports/algo_search.py`) on the same CBOM
that the CBOM export produces, so the three give the same answer.

---

## 1. What the CBOM covers

The CBOM holds what PQC-Monitor **observes from outside**. It is an inventory
of externally visible cryptography, not of the organisation's whole estate
(the CBOM is marked `incomplete`).

| Covered | Not covered |
|---------|-------------|
| TLS on the scanned ports: 443, 8443, 465, 993, 995, 636 and STARTTLS 25, 587, 2525, 143, 110 (389 is probed, but LDAP STARTTLS is not implemented) | SSH, IKE/IPsec, VPN, RDP, QUIC-only services |
| TLS 1.3 key-exchange groups the server **offers** (classical, hybrid, pure ML-KEM), also over SMTP/IMAP/POP3 STARTTLS for mail-only hosts | DNSSEC algorithms (only a yes/no flag is stored) |
| TLS 1.2 ECDHE curves the server accepts, on the direct-TLS port (`tls12_groups`; a domain last scanned before this was added shows only `ECDHE` until it is rescanned) | S/MIME, code signing, document signing, HSM and application keys |
| Cipher-suite algorithms (key exchange, authentication, bulk cipher, MAC/PRF), TLS 1.2 and TLS 1.3 | Internal services, anything not in an organisation |
| Server certificate, the CA chain as the server sends it, and CT-log certificates still valid (the newest 20 per domain; from Cert Spotter, crt.sh as fallback, optionally ctlogs.dev) | Client certificates, mutual-TLS trust stores |

Limits to keep in mind when reading results:

- **Full enumeration runs on one port per domain**: the first direct-TLS port
  that answered, in the order 443, 8443, 465, 993, 995, 636. Offered groups,
  accepted suites and the CA chain come from that port. Other ports contribute
  the suite and the certificate seen in one handshake. A host with only
  STARTTLS services (25, 587, 2525, 143, 110) gets its offered groups over
  STARTTLS, but no cipher-suite enumeration and no chain.
- **Older scans hold less.** A domain last scanned before deltas 07, 10 and 12
  (HANDOVER §8.8) has the leaf only (no `certificate chain (intermediate|root)`),
  only the server-preferred TLS 1.3 suite (`cipher-suites-source =
  server-preferred`), and an EC curve guessed from the key size
  (`curve-inferred-from-key-size`). Rescan to refresh.
- **Results are as of the last scan** (`assessed_at`). The monthly schedule
  means data can be up to a month old. For an urgent announcement, rescan the
  affected organisations first.
- **TLS 1.2 curves on ECDSA-only servers.** Such a server may refuse a curve
  offered on its own when it is not its certificate's curve (RFC 8422 §5.1).
  The scanner retries; when the server applies its own curve order it cannot
  tell, and records the curve as *inconclusive* — it is then not in the CBOM.
  The certificate's curve itself is always found.
- **CT-log certificates** were issued for the domain but are not necessarily
  deployed. They are flagged `source = ct-log`. Revoked certificates still
  appear (revocation is not stored), and one issuance can appear twice when
  crt.sh gave the pre-certificate and Cert Spotter the certificate
  (HANDOVER §8.10). CT rows keep the data of the last CT query of the domain.
- Only domains **assigned to an organisation** are searched.

---

## 2. Where the answer lives in the CBOM

Every algorithm is one deduplicated component:

```json
{
  "type": "cryptographic-asset",
  "bom-ref": "crypto/algorithm/ecdsa-p-256",
  "name": "ECDSA-P-256",
  "cryptoProperties": {
    "assetType": "algorithm",
    "oid": "1.2.840.10045.3.1.7",
    "algorithmProperties": {
      "primitive": "signature",
      "curve": "secp256r1",
      "classicalSecurityLevel": 128,
      "nistQuantumSecurityLevel": 0
    }
  },
  "evidence": {
    "occurrences": [
      {"location": "https://www.bank.example:443",
       "additionalContext": "server certificate: key algorithm"},
      {"location": "https://crt.sh/?id=111",
       "additionalContext": "CT log entry: key algorithm"}
    ]
  }
}
```

| Field | Meaning |
|-------|---------|
| `name` | PQC-Monitor's normalised algorithm name (table in §3) |
| `cryptoProperties.oid` | OID of the algorithm, curve or key type. Several names can share one OID (§3) |
| `algorithmProperties.primitive` | `key-agree`, `kem`, `signature`, `pke`, `ae`, `block-cipher`, `stream-cipher`, `mac`, `kdf`, `hash` |
| `nistQuantumSecurityLevel` | NIST PQC category; `0` = not quantum-safe |
| `classicalSecurityLevel` | Classical strength in bits, when known |
| `algorithmFamily`, `ellipticCurve` | CycloneDX **1.7** only (registry values, e.g. `ECDH`, `nist/P-256`) |
| `evidence.occurrences[].location` | Where it was seen: an endpoint URI `scheme://host:port`, or a CT entry: `https://crt.sh/?id=N`, or `https://crt.sh/?q=<sha256>` when the CT source gave no crt.sh id |
| `evidence.occurrences[].additionalContext` | Why it is there, `; `-separated (table below) |

Context labels:

| Label | Meaning |
|-------|---------|
| `offered TLS 1.3 key-exchange group` | The server accepts this group in TLS 1.3 |
| `offered TLS 1.2 ECDHE group` | The server accepts this curve for TLS 1.2 ECDHE |
| `TLS 1.x cipher suites` | Part of at least one accepted cipher suite of that version |
| `server certificate: key algorithm` / `: signature` | Server (leaf) certificate's key, or the algorithm that signed it |
| `certificate chain (leaf\|intermediate\|root): …` | Same, for a certificate in the analysed chain. A root or intermediate key belongs to the CA, not to the organisation |
| `CT log entry: …` | Same, for a certificate found in CT logs |
| `part of X` | Not used on its own here: it is a building block of algorithm `X` (the ML-KEM-768 and x25519 halves of `X25519MLKEM768`, the hash of a signature or an HMAC) |

Certificates are separate components (`assetType: certificate`). The
property `pqc-monitor:ct:domain` on a certificate names the domain(s) whose CT
query found it: this is how a `crt.sh` location is tied to a domain. Each
domain is a `service` whose `name` is the host and whose property
`pqc-monitor:assessed-at` gives the date of the data.

---

## 3. Algorithm names and OIDs

| Where seen | Name pattern | Examples | OID on the component |
|------------|--------------|----------|----------------------|
| TLS group (EC) | `ECDH-<curve>`, `x25519`, `x448` | `ECDH-P-256`, `ECDH-P-384`, `ECDH-brainpoolP256r1` | curve OID |
| TLS group (FFDHE) | `FFDHE-ffdhe<bits>` | `FFDHE-ffdhe2048` | — |
| TLS group (PQC) | IANA group name / `ML-KEM-<n>` | `X25519MLKEM768`, `SecP256r1MLKEM768`, `ML-KEM-768`, `Kyber-768` | ML-KEM-<n>: ML-KEM OID; hybrids: none |
| TLS 1.2 key exchange | `ECDHE`, `FFDHE`, `ECDH`, `FFDH`, `RSA-PKCS1-1.5` (RSA key transport) | | `RSA-PKCS1-1.5`: 1.2.840.113549.1.1.1 |
| TLS 1.2 authentication | `RSA`, `ECDSA`, `DSA` | | rsaEncryption, id-ecPublicKey, id-dsa |
| Bulk cipher | `<cipher>-<bits>-<mode>` | `AES-128-GCM`, `3DES-168-CBC`, `RC4-128`, `ChaCha20-Poly1305`, `CAMELLIA-256-CBC` | cipher OID |
| MAC / KDF | `HMAC-<hash>`, `HKDF-<hash>` | `HMAC-SHA-1`, `HKDF-SHA-384` | HMAC/HKDF OID |
| Hash | `MD5`, `SHA-1`, `SHA-256`, … | | hash OID |
| Certificate key | `RSA-<bits>`, `ECDSA-<curve>`, `Ed25519`, `ML-DSA-<n>` | `RSA-2048`, `ECDSA-P-256` | RSA: 1.2.840.113549.1.1.1; EC: **curve** OID |
| Certificate signature | `RSA-PKCS1-1.5-<hash>`, `RSA-PSS-<hash>`, `ECDSA-<hash>`, `DSA-<hash>`, `Ed25519`, `ML-DSA-<n>`, `SLH-DSA-…`, `HashSLH-DSA-…`, `HSS/LMS`, `XMSS`, `XMSSMT`, `Composite-ML-DSA-<n>-<classical>-<hash>` | `RSA-PKCS1-1.5-SHA-1`, `ECDSA-SHA-256`, `Composite-ML-DSA-65-ECDSA-P256-SHA512` | signature OID (final OIDs: RFC 9881, 9909, 9802, 10073) |

Useful consequences:

- **An EC curve OID finds both uses of the curve**: `1.2.840.10045.3.1.7`
  (P-256) matches the `ECDH-P-256` group and every `ECDSA-P-256` key.
- **`1.2.840.113549.1.1.1` (rsaEncryption) finds every RSA key, RSA key
  transport and RSA authentication**, but not RSA signatures, which carry the
  signature OID (e.g. `1.2.840.113549.1.1.11` for sha256WithRSAEncryption).
  The name fragment `RSA` finds all of them.
- **Hashes are recorded where they are used inside something else**:
  `SHA-1` finds `SHA-1` with context `part of RSA-PKCS1-1.5-SHA-1` or
  `part of HMAC-SHA-1`.

### Picking the search term

| Announcement about | Search | Notes |
|--------------------|--------|-------|
| RSA (any size) | `RSA` | Keys, key transport, authentication and signatures. Also composite ML-DSA signatures with an RSA part (`…-RSA3072-…`), which stay protected by ML-DSA |
| RSA keys below 3072 bits | `RSA-1024, RSA-2048` with exact | Key sizes appear only on certificate keys |
| A curve, e.g. P-256 | `1.2.840.10045.3.1.7` | Groups (TLS 1.3 and TLS 1.2) and certificate keys. Brainpool: `1.3.36.3.3.2.8.1.1.7` (P256r1), `.11` (P384r1), `.13` (P512r1) |
| CA keys on a curve (e.g. P-256) | `1.2.840.10045.3.1.7`, then keep the rows whose context is `certificate chain (intermediate)` or `(root)` | Needs the full chain (domains scanned since delta 07) |
| X25519 | `x25519` with exact | `direct = no` rows are the classical half of `X25519MLKEM768`, still protected by ML-KEM |
| Finite-field DH | `FFDH` | Matches `FFDHE`, `FFDH` and `FFDHE-ffdhe…` groups |
| SHA-1 | `SHA-1` or `1.3.14.3.2.26` | The fragment also matches `HMAC-SHA-1`, `RSA-PKCS1-1.5-SHA-1`, `ECDSA-SHA-1` |
| DSA | `DSA, 1.2.840.10040.4.3, 2.16.840.1.101.3.4.3.2` with exact | The fragments `DSA` and `DSA-` also match `ECDSA-…`, `ML-DSA-…` and `SLH-DSA-…`; the two OIDs are dsa-with-sha1 and dsa-with-sha256 |
| Everything not quantum-safe | `nistQuantumSecurityLevel == 0` (jq, §4) | Includes weak symmetric ciphers such as 3DES and RC4 |

---

## 4. A — `jq` on a downloaded CBOM

Download the CBOM (Dashboard → select an organisation → **⬇ CBOM**, the
Group Report row button, or `pqc_monitor.py cbom --org <id>`). The recipes
below work on CycloneDX 1.6 and 1.7 files.

**Inventory** (name, OID, primitive, NIST level, number of places seen):

```bash
jq -r '.components[] | select(.cryptoProperties.assetType=="algorithm")
  | [.name, (.cryptoProperties.oid // ""),
     .cryptoProperties.algorithmProperties.primitive,
     (.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel // "" | tostring),
     (.evidence.occurrences // [] | length)] | @tsv' cbom.cdx.json
```

**By name fragment** (case-insensitive):

```bash
jq -r --arg q 'sha-1' '.components[]
  | select(.cryptoProperties.assetType=="algorithm")
  | select(.name | ascii_downcase | contains($q))
  | .name as $n | .evidence.occurrences[]?
  | [$n, .location, (.additionalContext // "")] | @tsv' cbom.cdx.json
```

**By OID** (exact):

```bash
jq -r --arg oid '1.2.840.10045.3.1.7' '.components[]
  | select(.cryptoProperties.assetType=="algorithm" and .cryptoProperties.oid==$oid)
  | .name as $n | .evidence.occurrences[]?
  | [$n, .location, (.additionalContext // "")] | @tsv' cbom.cdx.json
```

**CSV with host and direct use** (`no` = only `part of` another algorithm;
`crt.sh` rows need the mapping below for their domain):

```bash
jq -r --arg q 'x25519' '.components[]
  | select(.cryptoProperties.assetType=="algorithm")
  | select(.name | ascii_downcase | contains($q)) | .name as $n
  | .evidence.occurrences[]? | (.additionalContext // "") as $c
  | [(.location | sub("^[a-z]+://"; "") | sub(":[0-9]+$"; "")), .location, $n,
     (if $c != "" and ($c | split("; ") | all(startswith("part of "))) then "no" else "yes" end),
     $c] | @csv' cbom.cdx.json
```

**CT entry → domain**:

```bash
jq '[.components[] | select(.cryptoProperties.assetType=="certificate")
  | {d: ((.properties // [])[] | select(.name=="pqc-monitor:ct:domain") | .value),
     o: (.evidence.occurrences // [])[].location}
  | select(.o | startswith("https://crt.sh/"))] | map({(.o): .d}) | add // {}' cbom.cdx.json
```

**Everything with NIST quantum level 0**:

```bash
jq -r '.components[] | select(.cryptoProperties.assetType=="algorithm")
  | select(.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel == 0)
  | .name' cbom.cdx.json
```

**By family** (CycloneDX 1.7 file only; certificate keys such as `RSA-2048`
have no family, so prefer names or OIDs):

```bash
jq -r --arg fam 'ECDH' '.components[]
  | select(.cryptoProperties.algorithmProperties.algorithmFamily? == $fam) | .name' cbom-1.7.cdx.json
```

**Date of each domain's data**:

```bash
jq -r '.services[] | [.name, ((.properties // [])[]
  | select(.name=="pqc-monitor:assessed-at") | .value)] | @tsv' cbom.cdx.json
```

---

## 5. B — CLI: `pqc_monitor.py algo-search`

```bash
# one organisation, two terms, CSV to the default file algo-search-<date>.csv
python3 pqc_monitor.py algo-search --org 12 -m RSA -m SHA-1

# every organisation, by OID, to a named file
python3 pqc_monitor.py algo-search --all-orgs -m 1.2.840.10045.3.1.7 -o p256.csv

# whole-name match, no CT certificates, to stdout
python3 pqc_monitor.py algo-search --org "Banco Ejemplo" -m x25519 --exact --no-ct -o -
```

| Option | Meaning |
|--------|---------|
| `-m/--match` | Name fragment or dotted OID; repeat or comma-separate (max 10; letters, digits, `. _ + - / ( )`) |
| `--exact` | Whole-name match instead of fragment |
| `--org` | Organisation id or exact name; repeatable |
| `--all-orgs` | Every organisation, one CBOM at a time (bounded memory) |
| `--no-ct` | Leave out CT-log certificates |
| `-o` | CSV file (`-` = stdout) |

The CLI runs with full access (like `cbom`). Run it as the service user
with the production configuration, e.g.
`sudo -u pqcmonitor /opt/pqc-monitor/.venv/bin/python3 /opt/pqc-monitor/pqc_monitor.py --config /etc/pqc-monitor/config.yaml algo-search …`.

### CSV columns

| Column | Content |
|--------|---------|
| `org_id`, `organisation` | Organisation |
| `domain` | Host (for `ct-log` rows: the domain whose CT query found the certificate) |
| `endpoint` | Endpoint URI, or the `crt.sh` entry |
| `source` | `tls-scan` or `ct-log` |
| `algorithm`, `oid`, `primitive` | Matching algorithm component |
| `nist_quantum_level`, `classical_security_level` | From the component (empty when unknown) |
| `direct_use` | `no` when every context label is `part of …` |
| `context` | Context labels (§2) |
| `assessed_at` | Date of the domain's data (`tls-scan` rows) |

Cells starting with `= + - @` are prefixed with `'` so spreadsheets do not
evaluate them.

---

## 6. C — Dashboard and API

**Dashboard → Algorithms.** Choose an organisation: the tab lists every
algorithm observed there (`name · domains`, orange = NIST level 0; hover for
OID and counts). Click one to search for it, or type terms. Domain links open
the domain screen; **⬇ CSV** downloads the full result.

Permission and scope are those of the CBOM export (`cbom.export`): admins any
organisation; community managers the organisations of their communities and
their own; analysts their own organisations, limited to the domains they can
see. One organisation per request, by design (the server is small and the
CBOM export has no all-organisations variant either). Every request is
audited as `algo.search`.

```
GET /app/api/organisations/<id>/algorithms
    ?q=<terms>      comma-separated fragments or OIDs (omit for the inventory only)
    &exact=1        whole-name match
    &ct=0           leave out CT-log certificates
    &format=csv     CSV download (needs q); default JSON
```

JSON: `org`, `scope`, `query`, `exact`, `ct`, `inventory[]`,
`total_rows`, `truncated` (more than 2,000 rows; the CSV has all),
`rows[]` (same fields as the CSV).

---

## 7. Acting on the result

1. **Refresh the data** for the organisations concerned (rescan) if their
   `assessed_at` is older than the announcement.
2. **Sort by `context`.** Each kind has a different owner and fix:
   - `offered … group` / `… cipher suites` → server or load-balancer TLS
     configuration (remove the group or suite; for TLS 1.3 offer a hybrid
     such as `X25519MLKEM768`, NIST FIPS 203);
   - `server certificate: …` → reissue the certificate with another key or
     signature algorithm;
   - `certificate chain (intermediate|root): …` → the CA's keys; change CA
     or chain, nothing to reissue on the server itself;
   - `CT log entry: …` → issued certificates that may be deployed elsewhere:
     inventory and revoke if no longer needed.
3. **`direct_use = no`** rows are lower priority: the algorithm is a part of
   another one (for example the x25519 half of a hybrid KEM, or the SHA-1 of a
   signature, which the signature row already covers).
4. **Mind what the scan cannot see** (§1): ask the organisation for the
   services outside the external TLS view.
