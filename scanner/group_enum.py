"""
PQC-Monitor: TLS 1.3 supported-group enumeration (OFFERED groups).

Determines which key-exchange groups a server *offers*, as opposed to the one
it happens to *negotiate* with a particular client. Negotiation depends on the
client's own group list and preference order — two browsers hitting the same
server can land on different groups — so "offered" is the only stable measure
of server-side PQC readiness.

Why not use the ssl module?
──────────────────────────
There is no way to control the offered group list from Python's ssl module on
Python <= 3.13:
  * SSLSocket.group()          → Python 3.13+, but reports only the NEGOTIATED group.
  * SSLContext.set_ecdh_curve()→ accepts a colon-separated group list (via
                                 SSL_CTX_set1_groups_list) only from Python 3.14.
  * SSLContext.set_groups()    → still an unmerged CPython proposal (gh-136306).
So we speak TLS 1.3 directly.

How it works (RFC 8446 §4.1.4)
──────────────────────────────
For each candidate group G we send a ClientHello advertising:
    supported_groups = [G]        (only G)
    key_share        = []         (EMPTY — we send no key material)
A server that supports G cannot complete the handshake without a key share, so
it replies with a HelloRetryRequest whose key_share extension names G as the
selected group. A server that does NOT support G has no common group and sends
a fatal alert (handshake_failure / insufficient_security).

    HelloRetryRequest naming G   → G is OFFERED
    fatal alert                  → G is NOT offered

Because we never complete the handshake, no local ML-KEM implementation is
required. This works on any Python/OpenSSL, including stacks that cannot
themselves perform a hybrid key exchange.

Cost: one TCP connection + one flight per group (~15 groups → ~15 probes).

STARTTLS services (SMTP 25/587, IMAP 143, POP3 110)
──────────────────────────────────────────────────
With starttls="smtp" etc. each connection first performs the plaintext
upgrade (scanner.starttls_probe.starttls_upgrade). Mail servers rate-limit
and greylist connections, so these hosts are enumerated in server preference
order instead: offer every candidate group at once (empty key_share), record
the group the HelloRetryRequest selects, drop it and repeat until the server
alerts. That costs (offered groups + 1) sessions, typically 4-6, instead of
one per candidate.

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2024 PQC-Monitor Contributors
AI-assisted development: portions generated with Claude (Anthropic)
"""
from __future__ import annotations

import logging
import os
import socket
import struct
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Optional

from scanner import net
from scanner.net import recv_exact

logger = logging.getLogger(__name__)

# ── IANA TLS supported-group registry (subset we probe) ───────────────────────
# https://www.iana.org/assignments/tls-parameters/
GROUPS: dict[str, int] = {
    # Classical ECC
    "secp256r1":              0x0017,
    "secp384r1":              0x0018,
    "secp521r1":              0x0019,
    "x25519":                 0x001D,
    "x448":                   0x001E,
    # Finite-field DH
    "ffdhe2048":              0x0100,
    "ffdhe3072":              0x0101,
    # PQC hybrids (RFC 9370 / draft-kwiatkowski-tls-ecdhe-mlkem)
    "X25519MLKEM768":         0x11EC,
    "SecP256r1MLKEM768":      0x11EB,
    "SecP384r1MLKEM1024":     0x11ED,
    # Pure ML-KEM (draft-connolly-tls-mlkem-key-agreement)
    "MLKEM512":               0x0200,
    "MLKEM768":               0x0201,
    "MLKEM1024":              0x0202,
    # Legacy draft hybrids (still seen in the wild)
    "X25519Kyber768Draft00":  0x6399,
    "P256Kyber768Draft00":    0x639A,
}

# Groups that constitute post-quantum key exchange.
PQC_GROUPS: frozenset[str] = frozenset({
    "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
    "MLKEM512", "MLKEM768", "MLKEM1024",
    "X25519Kyber768Draft00", "P256Kyber768Draft00",
})

# Hybrid = classical + PQC combined (defence in depth; NIST-recommended posture).
HYBRID_GROUPS: frozenset[str] = frozenset({
    "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
    "X25519Kyber768Draft00", "P256Kyber768Draft00",
})

# RFC 8701 GREASE values reserved for supported_groups. A server MUST NOT
# negotiate these. Used as a host-independent negative control: if a probe
# reports one as "offered", the probe logic is producing false positives.
GREASE_GROUPS: dict[str, int] = {
    "GREASE_0x0A0A": 0x0A0A,
    "GREASE_0xDADA": 0xDADA,
}

_HRR_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
)

_GROUP_BY_ID = {v: k for k, v in GROUPS.items()}


@dataclass
class GroupEnumResult:
    """Offered key-exchange groups for one endpoint."""
    domain: str
    port: int
    timestamp: str
    success: bool
    error: Optional[str] = None

    offered_groups: list = field(default_factory=list)   # names; probe order (direct TLS)
                                                         # or server preference (STARTTLS)
    unsupported_groups: list = field(default_factory=list)
    inconclusive_groups: list = field(default_factory=list)  # timeouts/resets

    # PQC posture, derived from OFFERED groups
    has_pqc_kem: bool = False
    pqc_groups: list = field(default_factory=list)
    hybrid_only: bool = False        # PQC offered, all of it hybrid (good)
    tls13_supported: bool = False
    starttls: Optional[str] = None   # "smtp" / "imap" / "pop3" when probed via STARTTLS

    def to_dict(self) -> dict:
        return asdict(self)


# ── ClientHello construction ─────────────────────────────────────────────────

def _ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(body)) + body


def _build_client_hello(host: str, group_id, cipher_suites=(0x1301,)) -> bytes:
    """TLS 1.3 ClientHello offering *group_id* (one id, or a list of ids in
    preference order) and an EMPTY key_share. *cipher_suites* defaults to
    TLS_AES_128_GCM_SHA256; cipher_enum passes one suite at a time."""
    gids = [group_id] if isinstance(group_id, int) else list(group_id)
    suites = b"".join(struct.pack("!H", c) for c in cipher_suites)
    # Extension: server_name (SNI) — omit for IP literals.
    exts = b""
    try:
        socket.inet_aton(host)
        is_ip = True
    except OSError:
        is_ip = False
    if not is_ip:
        hb = host.encode("idna")
        sni = struct.pack("!BH", 0, len(hb)) + hb          # name_type=host_name
        exts += _ext(0x0000, struct.pack("!H", len(sni)) + sni)

    # supported_versions: TLS 1.3 only
    exts += _ext(0x002B, bytes([2]) + struct.pack("!H", 0x0304))

    # supported_groups: ONLY the group(s) under test
    gl = b"".join(struct.pack("!H", g) for g in gids)
    exts += _ext(0x000A, struct.pack("!H", len(gl)) + gl)

    # key_share: EMPTY client_shares → forces HelloRetryRequest if group is supported
    exts += _ext(0x0033, struct.pack("!H", 0))

    # signature_algorithms (required by RFC 8446 for certificate auth)
    sigalgs = [0x0403, 0x0503, 0x0603,          # ECDSA P-256/384/521 + SHA2
               0x0804, 0x0805, 0x0806,          # RSA-PSS
               0x0401, 0x0501, 0x0601]          # RSA PKCS#1
    sa = b"".join(struct.pack("!H", s) for s in sigalgs)
    exts += _ext(0x000D, struct.pack("!H", len(sa)) + sa)

    # psk_key_exchange_modes — harmless, improves interop with strict stacks
    exts += _ext(0x002D, bytes([1, 1]))

    body = (
        struct.pack("!H", 0x0303)               # legacy_version = TLS 1.2
        + os.urandom(32)                        # random
        + bytes([32]) + os.urandom(32)          # legacy_session_id (compat mode)
        + struct.pack("!H", len(suites)) + suites           # default TLS_AES_128_GCM_SHA256
        + bytes([1, 0])                         # compression: null
        + struct.pack("!H", len(exts)) + exts
    )
    hs = bytes([1]) + struct.pack("!I", len(body))[1:] + body   # Handshake: ClientHello
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs    # TLS record


# ── Response parsing ─────────────────────────────────────────────────────────

# RFC 8446 section 5.1/5.2: a TLSPlaintext fragment is at most 2^14 bytes,
# a TLSCiphertext at most 2^14 + 256. Anything longer is not TLS.
_MAX_RECORD = 2 ** 14 + 256


def _recv_record(sock: socket.socket,
                 timeout: Optional[float] = None) -> tuple[int, bytes]:
    """Read one TLS record. Returns (content_type, payload). Raises on EOF,
    on a record over _MAX_RECORD, and when the whole record has not arrived
    within *timeout* (default: the socket's timeout). The timeout used to
    apply per recv, so a server dripping a 64 KB record held the probe for
    hours."""
    t = timeout if timeout is not None else (sock.gettimeout() or 10.0)
    deadline = time.monotonic() + t
    hdr = recv_exact(sock, 5, deadline)
    ctype, length = hdr[0], struct.unpack("!H", hdr[3:5])[0]
    if length > _MAX_RECORD:
        raise ValueError("oversized TLS record")
    return ctype, recv_exact(sock, length, deadline)


def _selected_group_from_server_hello(payload: bytes) -> Optional[int]:
    """Given a Handshake payload, if it is a (Hello)ServerHello, return the
    group id named in its key_share extension (HRR: selected_group)."""
    if len(payload) < 4 or payload[0] != 2:        # 2 = ServerHello
        return None
    body = payload[4:]
    if len(body) < 35:
        return None
    random = body[2:34]
    is_hrr = random == _HRR_RANDOM
    p = 34
    sid_len = body[p]; p += 1 + sid_len            # legacy_session_id_echo
    p += 2 + 1                                    # cipher_suite + compression
    if p + 2 > len(body):
        return None
    ext_len = struct.unpack("!H", body[p:p + 2])[0]; p += 2
    end = min(p + ext_len, len(body))
    while p + 4 <= end:
        etype, elen = struct.unpack("!HH", body[p:p + 4]); p += 4
        edata = body[p:p + elen]; p += elen
        if etype == 0x0033:                       # key_share
            if is_hrr and len(edata) >= 2:
                # HelloRetryRequest.key_share = selected_group (2 bytes)
                return struct.unpack("!H", edata[:2])[0]
            if len(edata) >= 2:
                # Real ServerHello: KeyShareEntry.group
                return struct.unpack("!H", edata[:2])[0]
    return None


# ── Probes ───────────────────────────────────────────────────────────────────

def _connect(host: str, port: int, timeout: float,
             starttls: Optional[str] = None) -> socket.socket:
    """TCP connection ready for a ClientHello (STARTTLS upgrade done)."""
    s = net.create_connection((host, port), timeout=timeout)
    s.settimeout(timeout)
    if starttls:
        from scanner.starttls_probe import starttls_upgrade
        try:
            err = starttls_upgrade(s, starttls, timeout)
        except Exception:
            s.close()
            raise
        if err:
            s.close()
            raise ConnectionError(err)
    return s


def _hello(host: str, port: int, gids, timeout: float,
           starttls: Optional[str] = None) -> tuple[str, Optional[int]]:
    """Send one ClientHello offering *gids*.
    Returns ('alert', None) | ('selected', group id) | ('inconclusive', None)."""
    try:
        with _connect(host, port, timeout, starttls) as s:
            s.sendall(_build_client_hello(host, gids))
            ctype, payload = _recv_record(s)
            if ctype == 0x15:                     # Alert
                # handshake_failure(40) / insufficient_security(71) → no common group
                return "alert", None
            if ctype == 0x16:                     # Handshake
                sel = _selected_group_from_server_hello(payload)
                if sel is not None:
                    return "selected", sel
            return "inconclusive", None
    except (socket.timeout, ConnectionError, OSError, ValueError) as e:
        logger.debug("group probe %s:%d %s: %s", host, port, gids, e)
        return "inconclusive", None


def _probe_group(host: str, port: int, name: str, gid: int,
                 timeout: float, starttls: Optional[str] = None) -> str:
    """Return 'offered' | 'unsupported' | 'inconclusive'."""
    verdict, sel = _hello(host, port, gid, timeout, starttls)
    if verdict == "alert":
        return "unsupported"
    if verdict == "selected":
        if sel == gid:
            return "offered"
        # Server named a different group than the only one we offered:
        # non-conformant; treat as not offered.
        logger.debug("%s:%d group %s → server selected 0x%04x", host, port, name, sel)
        return "unsupported"
    return "inconclusive"


def _enumerate_by_preference(host: str, port: int, groups: dict[str, int],
                             timeout: float, starttls: Optional[str],
                             result: "GroupEnumResult"):
    """Offer all remaining groups, record the one the server selects, drop
    it, repeat until it alerts. offered_groups ends up in server preference
    order; (offered + 1) connections."""
    remaining = dict(groups)
    by_id = {v: k for k, v in remaining.items()}
    while remaining:
        verdict, sel = _hello(host, port, list(remaining.values()), timeout, starttls)
        if verdict == "alert":
            result.unsupported_groups.extend(remaining)
            return
        name = by_id.get(sel) if verdict == "selected" else None
        if name is None or name not in remaining:
            if verdict == "selected":
                logger.debug("%s:%d server selected 0x%04x, not offered", host, port, sel)
            result.inconclusive_groups.extend(remaining)
            return
        result.offered_groups.append(name)
        del remaining[name]


# ── Public API ───────────────────────────────────────────────────────────────

def enumerate_groups(domain: str, port: int = 443, timeout: float = 6.0,
                     groups: Optional[dict[str, int]] = None,
                     starttls: Optional[str] = None) -> GroupEnumResult:
    """
    Enumerate the key-exchange groups *offered* by domain:port.

    Direct TLS: one TLS 1.3 ClientHello per candidate group. STARTTLS
    (starttls="smtp" / "imap" / "pop3"): server-preference enumeration after
    the plaintext upgrade, see the module docstring. Never completes a
    handshake, so it needs no local PQC crypto support.
    """
    groups = groups or GROUPS
    result = GroupEnumResult(
        domain=domain, port=port,
        timestamp=datetime.now(timezone.utc).isoformat(),
        success=False, starttls=starttls or None,
    )

    if starttls:
        _enumerate_by_preference(domain, port, groups, timeout, starttls, result)
    else:
        for name, gid in groups.items():
            verdict = _probe_group(domain, port, name, gid, timeout)
            if verdict == "offered":
                result.offered_groups.append(name)
            elif verdict == "unsupported":
                result.unsupported_groups.append(name)
            else:
                result.inconclusive_groups.append(name)

    # If every probe was inconclusive, the endpoint is unreachable / not TLS 1.3.
    if not result.offered_groups and not result.unsupported_groups:
        result.error = "no TLS 1.3 response to any group probe"
        return result

    result.success = True
    result.tls13_supported = bool(result.offered_groups)
    result.pqc_groups = [g for g in result.offered_groups if g in PQC_GROUPS]
    result.has_pqc_kem = bool(result.pqc_groups)
    result.hybrid_only = (
        result.has_pqc_kem
        and all(g in HYBRID_GROUPS for g in result.pqc_groups)
    )

    logger.info(
        "Group enum %s:%d%s: %d offered (%s) — PQC: %s",
        domain, port, f" ({starttls} STARTTLS)" if starttls else "",
        len(result.offered_groups),
        ", ".join(result.offered_groups) or "none",
        ", ".join(result.pqc_groups) or "no",
    )
    return result


def group_enum_findings(res: GroupEnumResult) -> list[dict]:
    """Findings derived from OFFERED groups (client-independent)."""
    findings: list[dict] = []
    if not res.success:
        return findings

    if res.has_pqc_kem:
        findings.append({
            "severity": "info", "category": "pqc",
            "message": "Server offers post-quantum key exchange: "
                       + ", ".join(res.pqc_groups),
            "guideline": "all",
            "recommendation": "Verify the implementation follows NIST FIPS 203 (ML-KEM).",
        })
        if not res.hybrid_only:
            findings.append({
                "severity": "low", "category": "pqc",
                "message": "Server offers pure (non-hybrid) ML-KEM key exchange.",
                "guideline": "all",
                "recommendation": "Prefer hybrid groups (e.g. X25519MLKEM768) so the "
                                  "exchange stays secure if either primitive fails.",
            })
    else:
        findings.append({
            "severity": "medium", "category": "pqc",
            "message": "Server offers no post-quantum key-exchange group "
                       "(harvest-now-decrypt-later exposure).",
            "guideline": "all",
            "recommendation": "Enable a hybrid group such as X25519MLKEM768 "
                              "(NIST FIPS 203 / ML-KEM).",
        })
    return findings


def probe_negative_control(domain: str, port: int = 443,
                           timeout: float = 6.0) -> dict:
    """Host-independent soundness check for the enumerator.

    Probes RFC 8701 GREASE codepoints, which no conformant server may ever
    select. Any "offered" verdict here means the probe reports false positives
    and every result from it is suspect.

    Returns {"sound": bool, "false_positives": [...], "verdicts": {...}}.
    """
    verdicts = {
        name: _probe_group(domain, port, name, gid, timeout)
        for name, gid in GREASE_GROUPS.items()
    }
    fps = [n for n, v in verdicts.items() if v == "offered"]
    return {"sound": not fps, "false_positives": fps, "verdicts": verdicts}
