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

Cost: one TCP connection + one flight per group (19 groups → 19 probes).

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
    # Brainpool for TLS 1.3 (RFC 8734; TLS 1.2 uses 0x001A-0x001C instead)
    "brainpoolP256r1tls13":   0x001F,
    "brainpoolP384r1tls13":   0x0020,
    "brainpoolP512r1tls13":   0x0021,
    # Finite-field DH (RFC 7919)
    "ffdhe2048":              0x0100,
    "ffdhe3072":              0x0101,
    "ffdhe4096":              0x0102,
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

    # What a browser gets (probe_browser_selection; direct TLS, PQC offered).
    # None = not probed or no answer.
    browser_group: Optional[str] = None       # group used for a Chrome-like ClientHello
    browser_group_basis: Optional[str] = None # "key_share" (real shares) | "hello_retry"
    browser_hrr_group: Optional[str] = None   # chosen from the browser list, no key share
    server_group_order: Optional[bool] = None # True: server's own order; False: client's
    pqc_selected: Optional[bool] = None       # browser_group is a PQC group

    def to_dict(self) -> dict:
        return asdict(self)


# ── ClientHello construction ─────────────────────────────────────────────────

def _ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(body)) + body


def _build_client_hello(host: str, group_id, cipher_suites=(0x1301,),
                        key_shares=()) -> bytes:
    """TLS 1.3 ClientHello offering *group_id* (one id, or a list of ids in
    preference order) and an EMPTY key_share. *cipher_suites* defaults to
    TLS_AES_128_GCM_SHA256; cipher_enum passes one suite at a time.
    *key_shares*: (group id, key_exchange bytes) entries to send instead of
    the empty key_share (probe_browser_selection)."""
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
    ks = b"".join(struct.pack("!HH", g, len(k)) + k for g, k in key_shares)
    exts += _ext(0x0033, struct.pack("!H", len(ks)) + ks)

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
           starttls: Optional[str] = None, key_shares=(),
           cipher_suites=(0x1301,)) -> tuple[str, Optional[int]]:
    """Send one ClientHello offering *gids*.
    Returns ('alert', None) | ('selected', group id) | ('inconclusive', None).
    The group is the one a HelloRetryRequest asks for or, when *key_shares*
    were sent, the one the ServerHello used."""
    try:
        with _connect(host, port, timeout, starttls) as s:
            s.sendall(_build_client_hello(host, gids, cipher_suites, key_shares))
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
                     starttls: Optional[str] = None,
                     browser_probe: bool = True) -> GroupEnumResult:
    """
    Enumerate the key-exchange groups *offered* by domain:port.

    Direct TLS: one TLS 1.3 ClientHello per candidate group, then (when a
    PQC group is offered and *browser_probe*) probe_browser_selection(),
    three more connections. STARTTLS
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
    if result.has_pqc_kem and not starttls and browser_probe:
        probe_browser_selection(domain, port, timeout, result)

    logger.info(
        "Group enum %s:%d%s: %d offered (%s) — PQC: %s%s",
        domain, port, f" ({starttls} STARTTLS)" if starttls else "",
        len(result.offered_groups),
        ", ".join(result.offered_groups) or "none",
        ", ".join(result.pqc_groups) or "no",
        f" — browser gets {result.browser_group}" if result.browser_group else "",
    )
    return result


# ── What a browser gets ──────────────────────────────────────────────────────
#
# Offering a PQC group is not enough: the server picks the group. A server
# whose own order ranks a classical group that browsers also send (secp384r1,
# x25519, ...) ahead of X25519MLKEM768 offers ML-KEM to the probe above, yet
# never uses it with a browser. Two views, three connections:
#
#   1. key_share:   the browser's supported_groups AND its key shares
#                   (X25519MLKEM768 + x25519, as Chrome sends them). The
#                   ServerHello names the group used; a HelloRetryRequest names
#                   the group the server wants instead (the browser then sends
#                   that). This is what a browser gets.
#   2. hello_retry: the same list with an empty key_share: the server's choice
#                   from the list, without key shares weighing in (OpenSSL 3.5
#                   prefers groups the client sent a share for). Used when 1
#                   gets no answer.
#   3. the list reversed, empty key_share: the same choice as 2 means the
#      server applies its own order (server_group_order True), otherwise the
#      client's.
#
# The ML-KEM-768 encapsulation key is 1152 bytes of random coefficients below
# q = 3329 (ByteEncode12) plus a random 32-byte seed. It passes the FIPS 203
# §7.2 input check, so the server encapsulates against it; there is no
# decapsulation key, and the handshake is never completed.

# Chrome 131+ supported_groups and key shares (GREASE omitted). Firefox sends
# X25519MLKEM768 and x25519 first as well.
BROWSER_GROUPS: tuple = ("X25519MLKEM768", "x25519", "secp256r1", "secp384r1")
BROWSER_KEY_SHARES: tuple = ("X25519MLKEM768", "x25519")
BROWSER_SUITES = (0x1301, 0x1302, 0x1303)
_MLKEM_Q = 3329


def _mlkem768_encaps_key() -> bytes:
    """Well-formed ML-KEM-768 encapsulation key (k = 3): 768 coefficients
    in [0, q) encoded with ByteEncode12, then a 32-byte seed rho."""
    coeffs: list = []
    while len(coeffs) < 3 * 256:
        b = os.urandom(3 * 128)
        for i in range(0, len(b), 3):
            d1 = b[i] | ((b[i + 1] & 0x0F) << 8)
            d2 = (b[i + 1] >> 4) | (b[i + 2] << 4)
            coeffs.extend(d for d in (d1, d2) if d < _MLKEM_Q)
    coeffs = coeffs[:3 * 256]
    out = bytearray()
    for i in range(0, len(coeffs), 2):
        a, c = coeffs[i], coeffs[i + 1]
        out += bytes((a & 0xFF, (a >> 8) | ((c & 0x0F) << 4), c >> 4))
    return bytes(out) + os.urandom(32)


def _browser_key_shares() -> list:
    x25519 = os.urandom(32)
    shares = {
        # X25519MLKEM768: ML-KEM-768 encapsulation key first, then X25519
        # (draft-ietf-tls-ecdhe-mlkem)
        "X25519MLKEM768": _mlkem768_encaps_key() + os.urandom(32),
        "x25519": x25519,
    }
    return [(GROUPS[g], shares[g]) for g in BROWSER_KEY_SHARES]


def _group_name(gid: Optional[int]) -> Optional[str]:
    if gid is None:
        return None
    return _GROUP_BY_ID.get(gid) or f"0x{gid:04X}"


def probe_browser_selection(domain: str, port: int, timeout: float,
                            result: GroupEnumResult) -> GroupEnumResult:
    """Fill result.browser_* / server_group_order / pqc_selected (direct
    TLS only). See the comment above."""
    gids = [GROUPS[g] for g in BROWSER_GROUPS]
    verdict, sel = _hello(domain, port, gids, timeout,
                          key_shares=_browser_key_shares(),
                          cipher_suites=BROWSER_SUITES)
    ks_group = _group_name(sel) if verdict == "selected" else None
    verdict, sel = _hello(domain, port, gids, timeout, cipher_suites=BROWSER_SUITES)
    hrr_group = _group_name(sel) if verdict == "selected" else None
    # the order only shows when at least two browser groups are offered
    if hrr_group and sum(g in result.offered_groups for g in BROWSER_GROUPS) >= 2:
        verdict, sel = _hello(domain, port, gids[::-1], timeout,
                              cipher_suites=BROWSER_SUITES)
        if verdict == "selected":
            result.server_group_order = _group_name(sel) == hrr_group
    result.browser_hrr_group = hrr_group
    if ks_group:
        result.browser_group, result.browser_group_basis = ks_group, "key_share"
    elif hrr_group:
        result.browser_group, result.browser_group_basis = hrr_group, "hello_retry"
    if result.browser_group:
        result.pqc_selected = result.browser_group in PQC_GROUPS
    return result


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


# ══════════════════════════════════════════════════════════════════════════════
# TLS 1.2 ECDHE curves
# ══════════════════════════════════════════════════════════════════════════════
#
# In TLS 1.2 the ECDHE curve is not part of the cipher-suite name and is not
# visible to the ssl module, so the CBOM could only say "ECDHE". This finds
# the curves a server ACCEPTS for TLS 1.2 ECDHE (RFC 8422):
#
#   ClientHello: TLS 1.2, ECDHE cipher suites only, supported_groups = [G]
#   A server without G cannot use an ECC suite with us (RFC 8422 §5.1) and
#   sends a fatal alert. A server with G sends ServerHello, Certificate and
#   ServerKeyExchange; the ServerKeyExchange names the curve, which must be G.
#
#       ServerKeyExchange names G → G accepted
#       fatal alert / other curve → not accepted
#
# Unlike the TLS 1.3 probe this reads past the Certificate message (a few KB),
# but it still never completes the handshake. One first probe offering every
# curve tells whether the server does TLS 1.2 ECDHE at all (and its preferred
# curve); only then are the curves probed one by one. Direct TLS only: the
# orchestrator calls this on the primary port, never over STARTTLS (mail
# servers rate-limit, and up to 18 sessions per host would be too many).
#
# ECDSA-only servers: such a server may refuse a curve offered alone when it is
# not its certificate's curve (RFC 8422 §5.1 lets it require the certificate
# curve in supported_groups; OpenSSL does). When the first probe negotiated an
# ECDSA suite, a refused curve G is retried with G first followed by all the
# others: a server that follows the client's order then picks G if it has it
# (another curve → G not accepted). For a server that applies its own order
# (detected by offering every curve in reverse order and getting the same
# choice), another curve leaves G inconclusive, not "unsupported".

TLS12_EC_GROUPS: dict[str, int] = {
    "secp256r1":        0x0017,
    "secp384r1":        0x0018,
    "secp521r1":        0x0019,
    "x25519":           0x001D,
    "x448":             0x001E,
    "secp224r1":        0x0015,     # legacy, 112-bit
    "brainpoolP256r1":  0x001A,     # RFC 7027
    "brainpoolP384r1":  0x001B,
    "brainpoolP512r1":  0x001C,
}

# ECDHE suites only, RSA and ECDSA authentication, modern first, then legacy
# (CAMELLIA/ARIA common on European servers; 3DES/RC4 on old stacks).
_TLS12_ECDHE_SUITES = (
    0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8,     # AES-GCM, ChaCha20
    0xC0AC, 0xC0AD,                                     # ECDSA AES-CCM
    0xC023, 0xC027, 0xC024, 0xC028,                     # AES-CBC SHA-2
    0xC009, 0xC013, 0xC00A, 0xC014,                     # AES-CBC SHA-1
    0xC05C, 0xC060, 0xC05D, 0xC061,                     # ARIA-GCM
    0xC072, 0xC076, 0xC073, 0xC077,                     # CAMELLIA-CBC
    0xC008, 0xC012, 0xC007, 0xC011,                     # 3DES, RC4
)
_TLS12_SUITE_SET = frozenset(_TLS12_ECDHE_SUITES)
_TLS12_ECDSA_SUITES = frozenset({
    0xC02B, 0xC02C, 0xCCA9, 0xC0AC, 0xC0AD, 0xC023, 0xC024, 0xC009, 0xC00A,
    0xC05C, 0xC05D, 0xC072, 0xC073, 0xC008, 0xC007,
})
_TLS12_MAX_HANDSHAKE = 128 * 1024        # stop reading after this many bytes
_TLS12_DEADLINE_FACTOR = 2               # whole first flight within 2 × timeout


@dataclass
class Tls12GroupResult:
    """TLS 1.2 ECDHE curves accepted by one endpoint."""
    domain: str
    port: int
    timestamp: str
    success: bool
    error: Optional[str] = None
    ecdhe_supported: bool = False     # any TLS 1.2 ECDHE handshake possible
    preferred_group: str = ""         # chosen when every curve is offered
    offered_groups: list = field(default_factory=list)
    unsupported_groups: list = field(default_factory=list)
    inconclusive_groups: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _build_tls12_client_hello(host: str, group_ids) -> bytes:
    """TLS 1.2 ClientHello: ECDHE suites only, supported_groups = group_ids."""
    exts = b""
    try:
        socket.inet_aton(host)
    except OSError:                                     # a name: send SNI
        hb = host.encode("idna")
        sni = struct.pack("!BH", 0, len(hb)) + hb
        exts += _ext(0x0000, struct.pack("!H", len(sni)) + sni)
    gl = b"".join(struct.pack("!H", g) for g in group_ids)
    exts += _ext(0x000A, struct.pack("!H", len(gl)) + gl)          # supported_groups
    exts += _ext(0x000B, bytes([1, 0]))                            # ec_point_formats: uncompressed
    sigalgs = [0x0403, 0x0503, 0x0603,                             # ECDSA + SHA-2
               0x0804, 0x0805, 0x0806,                             # RSA-PSS (rsae)
               0x0401, 0x0501, 0x0601,                             # RSA PKCS#1 + SHA-2
               0x0201, 0x0203]                                     # RSA / ECDSA + SHA-1 (legacy)
    sa = b"".join(struct.pack("!H", s) for s in sigalgs)
    exts += _ext(0x000D, struct.pack("!H", len(sa)) + sa)          # signature_algorithms
    exts += _ext(0xFF01, b"\x00")                                  # renegotiation_info (empty)
    suites = b"".join(struct.pack("!H", s) for s in _TLS12_ECDHE_SUITES)
    body = (
        struct.pack("!H", 0x0303)               # client_version = TLS 1.2
        + os.urandom(32)                        # random
        + b"\x00"                               # empty session_id
        + struct.pack("!H", len(suites)) + suites
        + bytes([1, 0])                         # compression: null
        + struct.pack("!H", len(exts)) + exts
    )
    hs = bytes([1]) + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def _tls12_server_curve(sock: socket.socket,
                        deadline: float = float("inf")) -> tuple[str, Optional[int], int]:
    """
    Read the server's first flight up to ServerKeyExchange, all of it before
    *deadline* (time.monotonic()) and within _TLS12_MAX_HANDSHAKE bytes.
    Returns (kind, curve id, cipher suite): ('curve', id, suite) |
    ('alert', None, 0) | ('other', None, 0).
    """
    buf = b""
    suite = 0
    total = 0
    while total < _TLS12_MAX_HANDSHAKE:
        left = deadline - time.monotonic()
        if left <= 0:
            raise socket.timeout("TLS 1.2 probe deadline")
        ctype, payload = _recv_record(sock, timeout=left)
        total += len(payload) + 5
        if ctype == 0x15:                                   # Alert
            return "alert", None, 0
        if ctype != 0x16:                                   # not Handshake
            return "other", None, 0
        buf += payload
        while len(buf) >= 4:
            mtype = buf[0]
            mlen = int.from_bytes(buf[1:4], "big")
            if len(buf) < 4 + mlen:
                break                                       # message continues in next record
            body, buf = buf[4:4 + mlen], buf[4 + mlen:]
            if mtype == 2:                                  # ServerHello
                if len(body) < 38 or body[0:2] != b"\x03\x03":
                    return "other", None, 0
                p = 35 + body[34]                           # after session_id
                if p + 2 > len(body):
                    return "other", None, 0
                suite = struct.unpack("!H", body[p:p + 2])[0]
                if suite not in _TLS12_SUITE_SET:
                    return "other", None, 0
            elif mtype == 12 and suite:                     # ServerKeyExchange
                if len(body) >= 3 and body[0] == 3:         # named_curve
                    return "curve", struct.unpack("!H", body[1:3])[0], suite
                return "other", None, 0
            elif mtype == 14:                               # ServerHelloDone, no SKE
                return "other", None, 0
    return "other", None, 0


def _probe_tls12(host: str, port: int, group_ids,
                 timeout: float) -> tuple[str, Optional[int], int]:
    """One TLS 1.2 probe over _connect() (public addresses only, see
    scanner/net.py): ('curve', id, suite) | ('alert', None, 0) |
    ('inconclusive', None, 0)."""
    try:
        with _connect(host, port, timeout) as s:
            s.sendall(_build_tls12_client_hello(host, group_ids))
            kind, gid, suite = _tls12_server_curve(
                s, time.monotonic() + _TLS12_DEADLINE_FACTOR * timeout)
            if kind in ("curve", "alert"):
                return kind, gid, suite
            return "inconclusive", None, 0
    except (socket.timeout, ConnectionError, OSError, ValueError) as e:
        logger.debug("tls12 group probe %s:%d %s: %s", host, port,
                     [hex(g) for g in group_ids], e)
        return "inconclusive", None, 0


def enumerate_tls12_groups(domain: str, port: int = 443, timeout: float = 6.0,
                           groups: Optional[dict[str, int]] = None) -> Tls12GroupResult:
    """
    Enumerate the curves domain:port accepts for TLS 1.2 ECDHE.

    A first probe offers every curve: an alert means no TLS 1.2 ECDHE at all
    (success, nothing offered); no answer means the endpoint could not be
    tested (success False). Then one probe per remaining curve.
    """
    groups = groups or TLS12_EC_GROUPS
    by_id = {v: k for k, v in groups.items()}
    result = Tls12GroupResult(
        domain=domain, port=port,
        timestamp=datetime.now(timezone.utc).isoformat(),
        success=False,
    )
    all_ids = list(groups.values())
    kind, gid, suite = _probe_tls12(domain, port, all_ids, timeout)
    if kind == "inconclusive":
        result.error = "no TLS 1.2 ECDHE response"
        return result
    result.success = True
    if kind == "alert":
        result.unsupported_groups = list(groups)
        logger.info("TLS 1.2 groups %s:%d: no ECDHE", domain, port)
        return result
    if gid not in by_id:
        # Picked a curve we did not offer: non-conformant, cannot enumerate.
        result.success = False
        result.error = f"server chose unoffered curve 0x{gid:04x}"
        return result
    result.ecdhe_supported = True
    result.preferred_group = by_id[gid]
    ecdsa_auth = suite in _TLS12_ECDSA_SUITES
    client_order = False
    if ecdsa_auth:
        k2, g2, _ = _probe_tls12(domain, port, all_ids[::-1], timeout)
        client_order = k2 == "curve" and g2 != gid

    for name, g in groups.items():
        if g == gid:
            result.offered_groups.append(name)
            continue
        kind, got, _ = _probe_tls12(domain, port, [g], timeout)
        if kind == "alert" and ecdsa_auth:
            # May only mean "certificate curve missing": offer G first, then all.
            kind, got, _ = _probe_tls12(domain, port,
                                        [g] + [x for x in all_ids if x != g], timeout)
            if kind == "curve" and got != g and not client_order:
                kind = "inconclusive"
        if kind == "curve" and got == g:
            result.offered_groups.append(name)
        elif kind in ("curve", "alert"):
            if kind == "curve":
                logger.debug("%s:%d TLS 1.2 curve %s → server chose 0x%04x",
                             domain, port, name, got)
            result.unsupported_groups.append(name)
        else:
            result.inconclusive_groups.append(name)

    logger.info("TLS 1.2 groups %s:%d: %s (preferred %s)", domain, port,
                ", ".join(result.offered_groups), result.preferred_group)
    return result
