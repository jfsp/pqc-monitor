#!/usr/bin/env python3
"""
PQC-Monitor: Active Cipher Suite Enumerator
Probes a TLS endpoint with multiple ClientHello messages to determine
the complete set of supported cipher suites — not just the single one
negotiated in a passive handshake.

Technique
─────────
TLS 1.3 (5 suites): raw ClientHello offering ONE suite, every group of
group_enum.GROUPS and an EMPTY key_share. A server that accepts the suite
answers with a HelloRetryRequest carrying it; otherwise a fatal alert. The
ssl module cannot restrict TLS 1.3 suites (set_ciphers() only affects
TLS <= 1.2), so until 2026-10 only the server-preferred suite was found.

TLS 1.2, modern suites: ssl.SSLContext.set_ciphers() with one suite per
probe and a full handshake.

TLS 1.2, legacy suites (3DES, RC4, NULL, EXPORT, anonymous, SEED): raw
ClientHello, accepted when the ServerHello names the suite. OpenSSL 3 cannot
offer them at all (set_ciphers() rejects them, or the security level drops
them from the ClientHello), so they were never detected before 2026-10.
No handshake is completed and nothing beyond a ClientHello is sent.

Rate: one TCP connection per probe attempt; parallelism is configurable.
On a typical server with ~20 cipher suites this takes 5–15 seconds at
default concurrency (8 workers).

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2024 PQC-Monitor Contributors
AI-assisted development: portions generated with Claude (Anthropic)
"""

from __future__ import annotations

import concurrent.futures
import logging
import os
import socket
import ssl
import struct
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Optional

from scanner import net
from scanner.group_enum import GROUPS, _HRR_RANDOM, _build_client_hello, _ext, _recv_record

logger = logging.getLogger(__name__)


# ── Cipher probe groups ───────────────────────────────────────────────────────
# OpenSSL cipher-string format; each group is offered as a single ClientHello.
# Ordering: strongest first so we detect the server's preference naturally.

# TLS 1.3 ciphers (fixed set per RFC 8446)
TLS13_CIPHERS: list[tuple[str, str]] = [
    ("TLS_AES_256_GCM_SHA384",         "TLSv1.3"),
    ("TLS_AES_128_GCM_SHA256",         "TLSv1.3"),
    ("TLS_CHACHA20_POLY1305_SHA256",   "TLSv1.3"),
    ("TLS_AES_128_CCM_SHA256",         "TLSv1.3"),
    ("TLS_AES_128_CCM_8_SHA256",       "TLSv1.3"),
]

# TLS 1.3 suites: IANA code point, key bits, security level. CCM_8 has a
# truncated 64-bit tag (IANA "Recommended: N"), hence only acceptable.
TLS13_SUITES: dict[str, tuple[int, int, str]] = {
    "TLS_AES_256_GCM_SHA384":       (0x1302, 256, "recommended"),
    "TLS_AES_128_GCM_SHA256":       (0x1301, 128, "recommended"),
    "TLS_CHACHA20_POLY1305_SHA256": (0x1303, 256, "recommended"),
    "TLS_AES_128_CCM_SHA256":       (0x1304, 128, "recommended"),
    "TLS_AES_128_CCM_8_SHA256":     (0x1305, 128, "acceptable"),
}

# TLS 1.2 cipher groups (OpenSSL cipher-string → canonical IANA name hint)
# Each tuple: (openssl_string, category, security_level)
TLS12_CIPHER_GROUPS: list[tuple[str, str, str]] = [
    # AEAD + ECDHE (best)
    ("ECDHE-ECDSA-AES256-GCM-SHA384",   "ECDHE-AEAD-ECDSA", "recommended"),
    ("ECDHE-RSA-AES256-GCM-SHA384",     "ECDHE-AEAD-RSA",   "recommended"),
    ("ECDHE-ECDSA-AES128-GCM-SHA256",   "ECDHE-AEAD-ECDSA", "recommended"),
    ("ECDHE-RSA-AES128-GCM-SHA256",     "ECDHE-AEAD-RSA",   "recommended"),
    ("ECDHE-ECDSA-CHACHA20-POLY1305",   "ECDHE-AEAD-ECDSA", "recommended"),
    ("ECDHE-RSA-CHACHA20-POLY1305",     "ECDHE-AEAD-RSA",   "recommended"),
    # AEAD + DHE
    ("DHE-RSA-AES256-GCM-SHA384",       "DHE-AEAD",         "acceptable"),
    ("DHE-RSA-AES128-GCM-SHA256",       "DHE-AEAD",         "acceptable"),
    ("DHE-RSA-CHACHA20-POLY1305",       "DHE-AEAD",         "acceptable"),
    # Static RSA key exchange (no forward secrecy)
    ("AES256-GCM-SHA384",               "RSA-AEAD",         "deprecated"),
    ("AES128-GCM-SHA256",               "RSA-AEAD",         "deprecated"),
    # CBC suites
    ("ECDHE-RSA-AES256-SHA384",         "ECDHE-CBC",        "deprecated"),
    ("ECDHE-RSA-AES128-SHA256",         "ECDHE-CBC",        "deprecated"),
    ("ECDHE-RSA-AES256-SHA",            "ECDHE-CBC",        "deprecated"),
    ("ECDHE-RSA-AES128-SHA",            "ECDHE-CBC",        "deprecated"),
    # ECDSA-certificate servers cannot negotiate any *-RSA suite above
    ("ECDHE-ECDSA-AES256-SHA384",       "ECDHE-CBC",        "deprecated"),
    ("ECDHE-ECDSA-AES128-SHA256",       "ECDHE-CBC",        "deprecated"),
    ("ECDHE-ECDSA-AES256-SHA",          "ECDHE-CBC",        "deprecated"),
    ("ECDHE-ECDSA-AES128-SHA",          "ECDHE-CBC",        "deprecated"),
    ("DHE-RSA-AES256-SHA256",           "DHE-CBC",          "deprecated"),
    ("DHE-RSA-AES128-SHA256",           "DHE-CBC",          "deprecated"),
    ("DHE-RSA-AES256-SHA",              "DHE-CBC",          "deprecated"),
    ("DHE-RSA-AES128-SHA",              "DHE-CBC",          "deprecated"),
    ("AES256-SHA256",                   "RSA-CBC",          "deprecated"),
    ("AES128-SHA256",                   "RSA-CBC",          "deprecated"),
    ("AES256-SHA",                      "RSA-CBC",          "deprecated"),
    ("AES128-SHA",                      "RSA-CBC",          "deprecated"),
    # CAMELLIA (non-NIST-approved; common on European servers)
    ("ECDHE-RSA-CAMELLIA256-SHA384",    "ECDHE-CBC",        "deprecated"),
    ("ECDHE-RSA-CAMELLIA128-SHA256",    "ECDHE-CBC",        "deprecated"),
    ("DHE-RSA-CAMELLIA256-SHA",         "DHE-CBC",          "deprecated"),
    ("DHE-RSA-CAMELLIA128-SHA",         "DHE-CBC",          "deprecated"),
    ("CAMELLIA256-SHA",                 "RSA-CBC",          "deprecated"),
    ("CAMELLIA128-SHA",                 "RSA-CBC",          "deprecated"),
    # SEED (non-NIST-approved legacy block cipher)
    ("SEED-SHA",                        "RSA-CBC",          "deprecated"),
    # 3DES (broken)
    ("ECDHE-RSA-DES-CBC3-SHA",          "3DES",             "disallowed"),
    ("ECDHE-ECDSA-DES-CBC3-SHA",        "3DES",             "disallowed"),
    ("DES-CBC3-SHA",                    "3DES",             "disallowed"),
    # RC4 (broken)
    ("RC4-SHA",                         "RC4",              "disallowed"),
    ("RC4-MD5",                         "RC4",              "disallowed"),
    ("ECDHE-RSA-RC4-SHA",               "RC4",              "disallowed"),
    ("ECDHE-ECDSA-RC4-SHA",             "RC4",              "disallowed"),
    # NULL (plaintext)
    ("NULL-SHA256",                     "NULL",             "disallowed"),
    ("NULL-SHA",                        "NULL",             "disallowed"),
    ("NULL-MD5",                        "NULL",             "disallowed"),
    # EXPORT (broken)
    ("EXP-RC4-MD5",                     "EXPORT",           "disallowed"),
    ("EXP-DES-CBC-SHA",                 "EXPORT",           "disallowed"),
    # Anonymous (no authentication)
    ("ADH-AES256-GCM-SHA384",           "ANON",             "disallowed"),
    ("ADH-AES128-GCM-SHA256",           "ANON",             "disallowed"),
    ("AECDH-AES256-SHA",                "ANON",             "disallowed"),
]

# Map OpenSSL name → canonical IANA TLS name (subset — extended as needed)
_OPENSSL_TO_IANA: dict[str, str] = {
    "ECDHE-ECDSA-AES256-GCM-SHA384":   "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "ECDHE-RSA-AES256-GCM-SHA384":     "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "ECDHE-ECDSA-AES128-GCM-SHA256":   "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    "ECDHE-RSA-AES128-GCM-SHA256":     "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "ECDHE-ECDSA-CHACHA20-POLY1305":   "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    "ECDHE-RSA-CHACHA20-POLY1305":     "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    "DHE-RSA-AES256-GCM-SHA384":       "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
    "DHE-RSA-AES128-GCM-SHA256":       "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
    "DHE-RSA-CHACHA20-POLY1305":       "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    "AES256-GCM-SHA384":               "TLS_RSA_WITH_AES_256_GCM_SHA384",
    "AES128-GCM-SHA256":               "TLS_RSA_WITH_AES_128_GCM_SHA256",
    "ECDHE-RSA-AES256-SHA384":         "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
    "ECDHE-RSA-AES128-SHA256":         "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
    "ECDHE-RSA-AES256-SHA":            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    "ECDHE-RSA-AES128-SHA":            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    "ECDHE-ECDSA-AES256-SHA384":       "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
    "ECDHE-ECDSA-AES128-SHA256":       "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
    "ECDHE-ECDSA-AES256-SHA":          "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    "ECDHE-ECDSA-AES128-SHA":          "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    "DHE-RSA-AES256-SHA256":           "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
    "DHE-RSA-AES128-SHA256":           "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
    "DHE-RSA-AES256-SHA":              "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
    "DHE-RSA-AES128-SHA":              "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
    "AES256-SHA256":                    "TLS_RSA_WITH_AES_256_CBC_SHA256",
    "AES128-SHA256":                    "TLS_RSA_WITH_AES_128_CBC_SHA256",
    "AES256-SHA":                       "TLS_RSA_WITH_AES_256_CBC_SHA",
    "AES128-SHA":                       "TLS_RSA_WITH_AES_128_CBC_SHA",
    "ECDHE-RSA-CAMELLIA256-SHA384":    "TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384",
    "ECDHE-RSA-CAMELLIA128-SHA256":    "TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256",
    "DHE-RSA-CAMELLIA256-SHA":         "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA",
    "DHE-RSA-CAMELLIA128-SHA":         "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA",
    "CAMELLIA256-SHA":                  "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA",
    "CAMELLIA128-SHA":                  "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA",
    "SEED-SHA":                         "TLS_RSA_WITH_SEED_CBC_SHA",
    "DES-CBC3-SHA":                     "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    "ECDHE-RSA-DES-CBC3-SHA":          "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
    "ECDHE-ECDSA-DES-CBC3-SHA":        "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
    "RC4-SHA":                          "TLS_RSA_WITH_RC4_128_SHA",
    "RC4-MD5":                          "TLS_RSA_WITH_RC4_128_MD5",
    "ECDHE-RSA-RC4-SHA":               "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
    "ECDHE-ECDSA-RC4-SHA":             "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
    "NULL-SHA256":                      "TLS_RSA_WITH_NULL_SHA256",
    "NULL-SHA":                         "TLS_RSA_WITH_NULL_SHA",
    "NULL-MD5":                         "TLS_RSA_WITH_NULL_MD5",
    "EXP-RC4-MD5":                      "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
    "EXP-DES-CBC-SHA":                  "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
    "ADH-AES256-GCM-SHA384":           "TLS_DH_anon_WITH_AES_256_GCM_SHA384",
    "ADH-AES128-GCM-SHA256":           "TLS_DH_anon_WITH_AES_128_GCM_SHA256",
    "AECDH-AES256-SHA":                "TLS_ECDH_anon_WITH_AES_256_CBC_SHA",
}

# Legacy TLS 1.2 suites probed with a raw ClientHello (OpenSSL 3 cannot
# offer them): OpenSSL name → (IANA code point, key bits).
_RAW_TLS12: dict[str, tuple[int, int]] = {
    "SEED-SHA":                  (0x0096, 128),
    "ECDHE-RSA-DES-CBC3-SHA":    (0xC012, 112),
    "ECDHE-ECDSA-DES-CBC3-SHA":  (0xC008, 112),
    "DES-CBC3-SHA":              (0x000A, 112),
    "RC4-SHA":                   (0x0005, 128),
    "RC4-MD5":                   (0x0004, 128),
    "ECDHE-RSA-RC4-SHA":         (0xC011, 128),
    "ECDHE-ECDSA-RC4-SHA":       (0xC007, 128),
    "NULL-SHA256":               (0x003B, 0),
    "NULL-SHA":                  (0x0002, 0),
    "NULL-MD5":                  (0x0001, 0),
    "EXP-RC4-MD5":               (0x0003, 40),
    "EXP-DES-CBC-SHA":           (0x0008, 40),
    "ADH-AES256-GCM-SHA384":     (0x00A7, 256),
    "ADH-AES128-GCM-SHA256":     (0x00A6, 128),
    "AECDH-AES256-SHA":          (0xC019, 256),
}


# ── Data structures ──────────────────────────────────────────────────────────

@dataclass
class CipherResult:
    """One accepted cipher suite found during enumeration."""
    openssl_name: str
    iana_name: str
    tls_version: str          # "TLSv1.2" or "TLSv1.3"
    bits: int
    category: str             # ECDHE-AEAD-RSA / ECDHE-AEAD-ECDSA / DHE-AEAD / RSA-AEAD / …
    security_level: str       # recommended / acceptable / deprecated / disallowed
    key_group: str = ""       # negotiated key-exchange group (TLS 1.3), e.g. X25519MLKEM768


@dataclass
class CipherEnumResult:
    """Complete cipher enumeration result for one endpoint."""
    domain: str
    port: int
    timestamp: str
    success: bool
    error: Optional[str] = None

    supported_ciphers: list = field(default_factory=list)   # list of CipherResult dicts
    tls13_supported: bool = False
    tls12_supported: bool = False
    tls13_enumerated: bool = False   # every TLS 1.3 suite probed (raw ClientHello);
                                     # False: server-preferred suite only (pre-2026-10
                                     # blobs, or the ssl-module fallback)
    key_group: str = ""          # negotiated TLS 1.3 key-exchange group (e.g. X25519MLKEM768)

    # Counts by security level
    recommended_count: int = 0
    acceptable_count: int = 0
    deprecated_count: int = 0
    disallowed_count: int = 0

    # Worst cipher accepted
    has_null_cipher: bool = False
    has_export_cipher: bool = False
    has_anon_cipher: bool = False
    has_rc4: bool = False
    has_3des: bool = False
    has_no_forward_secrecy: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


# ── Raw ClientHello probes ───────────────────────────────────────────────────

_TLS12_GROUPS = (0x001D, 0x0017, 0x0018, 0x0019)        # x25519, P-256/384/521
_TLS12_SIGALGS = (0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806,
                  0x0401, 0x0501, 0x0601, 0x0203, 0x0201)  # incl. SHA-1 for old servers


def _tls12_client_hello(host: str, suite_id: int) -> bytes:
    """TLS 1.2 ClientHello offering exactly one cipher suite."""
    exts = b""
    try:
        socket.inet_aton(host)
    except OSError:
        hb = host.encode("idna")
        sni = struct.pack("!BH", 0, len(hb)) + hb
        exts += _ext(0x0000, struct.pack("!H", len(sni)) + sni)
    gl = b"".join(struct.pack("!H", g) for g in _TLS12_GROUPS)
    exts += _ext(0x000A, struct.pack("!H", len(gl)) + gl)           # supported_groups
    exts += _ext(0x000B, bytes([1, 0]))                               # ec_point_formats
    sa = b"".join(struct.pack("!H", a) for a in _TLS12_SIGALGS)
    exts += _ext(0x000D, struct.pack("!H", len(sa)) + sa)           # signature_algorithms
    exts += _ext(0x0017, b"")                                         # extended_master_secret
    exts += _ext(0xFF01, bytes([0]))                                  # renegotiation_info
    body = (struct.pack("!H", 0x0303) + os.urandom(32) + bytes([0])
            + struct.pack("!HH", 2, suite_id) + bytes([1, 0])
            + struct.pack("!H", len(exts)) + exts)
    hs = bytes([1]) + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def _server_hello(payload: bytes) -> Optional[dict]:
    """Fields of a ServerHello / HelloRetryRequest handshake message:
    {version, cipher, hrr, selected_version}. None if not a ServerHello."""
    if len(payload) < 4 or payload[0] != 2:
        return None
    body = payload[4:4 + int.from_bytes(payload[1:4], "big")]
    if len(body) < 38:
        return None
    p = 34
    sid = body[p]
    p += 1 + sid
    if p + 3 > len(body):
        return None
    out = {"version": struct.unpack("!H", body[:2])[0],
           "cipher": struct.unpack("!H", body[p:p + 2])[0],
           "hrr": body[2:34] == _HRR_RANDOM, "selected_version": None}
    p += 3                                            # cipher + compression
    if p + 2 <= len(body):
        end = min(p + 2 + struct.unpack("!H", body[p:p + 2])[0], len(body))
        p += 2
        while p + 4 <= end:
            etype, elen = struct.unpack("!HH", body[p:p + 4])
            if etype == 0x002B and elen >= 2:         # supported_versions
                out["selected_version"] = struct.unpack("!H", body[p + 4:p + 6])[0]
            p += 4 + elen
    return out


def _raw_probe(domain: str, port: int, suite_id: int, tls13: bool,
               timeout: float) -> str:
    """Offer one suite with a raw ClientHello.
    Returns 'accepted' | 'rejected' | 'inconclusive'."""
    hello = (_build_client_hello(domain, list(GROUPS.values()), cipher_suites=(suite_id,))
             if tls13 else _tls12_client_hello(domain, suite_id))
    try:
        with net.create_connection((domain, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(hello)
            ctype, payload = _recv_record(s)
    except (socket.timeout, ConnectionError, OSError, ValueError) as e:
        logger.debug("raw probe %s:%d 0x%04x: %s", domain, port, suite_id, e)
        return "inconclusive"
    if ctype == 0x15:                                 # alert: suite not accepted
        return "rejected"
    sh = _server_hello(payload) if ctype == 0x16 else None
    if sh is None:
        return "inconclusive"
    if tls13:
        ok = sh["selected_version"] == 0x0304 and sh["cipher"] == suite_id
    else:
        ok = sh["version"] == 0x0303 and sh["selected_version"] is None \
            and sh["cipher"] == suite_id
    return "accepted" if ok else "rejected"


def _probe_tls13_raw(domain: str, port: int, timeout: float,
                     executor) -> tuple[list[CipherResult], bool]:
    """Every accepted TLS 1.3 suite. Returns (results, conclusive): not
    conclusive when no probe got an answer (then use _probe_tls13)."""
    futures = {name: executor.submit(_raw_probe, domain, port, sid, True, timeout)
               for name, (sid, _bits, _lvl) in TLS13_SUITES.items()}
    verdicts = {name: f.result() for name, f in futures.items()}
    results = []
    for name, _ver in TLS13_CIPHERS:                  # stable order
        if verdicts.get(name) == "accepted":
            _sid, bits, level = TLS13_SUITES[name]
            results.append(CipherResult(openssl_name=name, iana_name=name,
                                        tls_version="TLSv1.3", bits=bits,
                                        category="TLS1.3-AEAD", security_level=level))
    conclusive = any(v != "inconclusive" for v in verdicts.values())
    return results, conclusive


# ── Probing helpers ──────────────────────────────────────────────────────────

def _probe_cipher(domain: str, port: int, openssl_cipher: str,
                   tls_version_min: int, tls_version_max: int,
                   timeout: float) -> Optional[tuple[str, str, int]]:
    """
    Attempt a TLS handshake offering only *openssl_cipher*.
    Returns (negotiated_cipher_name, tls_version, bits) or None if rejected.
    """
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode    = ssl.CERT_NONE
        ctx.minimum_version = tls_version_min
        ctx.maximum_version = tls_version_max

        try:
            ctx.set_ciphers(openssl_cipher)
        except ssl.SSLError:
            return None  # cipher string not recognised by this OpenSSL build

        with net.create_connection((domain, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as tls_sock:
                cipher_tuple = tls_sock.cipher()
                if cipher_tuple:
                    return cipher_tuple[0], tls_sock.version() or "", cipher_tuple[2] or 0
    except (ssl.SSLError, ConnectionRefusedError, socket.timeout, OSError):
        pass
    except Exception as e:
        logger.debug(f"_probe_cipher {domain}:{port} {openssl_cipher}: {e}")
    return None


def _probe_tls13(domain: str, port: int, timeout: float) -> list[CipherResult]:
    """Server-preferred TLS 1.3 suite via the ssl module (one handshake).
    Fallback only, when no raw TLS 1.3 probe got an answer: set_ciphers()
    cannot restrict TLS 1.3 suites, so this finds just one."""
    results = []
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode    = ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    except AttributeError:
        return results  # TLS 1.3 not supported by this Python/OpenSSL

    for iana_name, _ in TLS13_CIPHERS:
        # TLS 1.3 ciphers are set via a different API
        try:
            ctx2 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx2.check_hostname = False
            ctx2.verify_mode    = ssl.CERT_NONE
            ctx2.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx2.maximum_version = ssl.TLSVersion.TLSv1_3
            # set_ciphers only affects TLS 1.2 on many builds;
            # accept whatever TLS 1.3 cipher the server picks
            with net.create_connection((domain, port), timeout=timeout) as sock:
                with ctx2.wrap_socket(sock, server_hostname=domain) as tls_sock:
                    c = tls_sock.cipher()
                    try:
                        grp = tls_sock.group() if hasattr(tls_sock, "group") else None
                    except (OSError, ssl.SSLError):
                        grp = None
                    if c and c[0] not in {r.openssl_name for r in results}:
                        results.append(CipherResult(
                            openssl_name=c[0],
                            iana_name=c[0],      # TLS 1.3 names are already IANA-like
                            tls_version="TLSv1.3",
                            bits=c[2] or 256,
                            category="TLS1.3-AEAD",
                            security_level="recommended",
                            key_group=grp or "",
                        ))
            break  # we got what the server prefers; TLS 1.3 set is small enough
        except Exception:
            break
    return results


# ── Main public API ──────────────────────────────────────────────────────────

def enumerate_ciphers(domain: str, port: int = 443, timeout: float = 6.0,
                       max_workers: int = 8) -> CipherEnumResult:
    """
    Actively enumerate supported TLS cipher suites on domain:port.

    Performs multiple TLS handshakes (one per cipher group) using
    concurrent TCP connections.  Each handshake is a standard TLS
    ClientHello — no exploit payloads, no malformed packets.

    Parameters
    ----------
    domain       Target hostname
    port         TCP port (default 443)
    timeout      Per-connection timeout in seconds (default 6)
    max_workers  Concurrent probe threads (default 8)

    Returns
    -------
    CipherEnumResult with the full list of accepted ciphers.
    """
    ts = datetime.now(timezone.utc).isoformat()
    result = CipherEnumResult(domain=domain, port=port, timestamp=ts, success=False)

    # Quick reachability check
    try:
        with net.create_connection((domain, port), timeout=timeout):
            pass
    except Exception as e:
        result.error = f"unreachable:{e}"
        return result

    result.success = True
    accepted: list[CipherResult] = []
    ex = concurrent.futures.ThreadPoolExecutor(max_workers=max_workers)

    # ── TLS 1.3 ──────────────────────────────────────────────────────────────
    try:
        tls13_results, conclusive = _probe_tls13_raw(domain, port, timeout, ex)
    except Exception as e:
        logger.debug(f"raw TLS 1.3 enumeration {domain}:{port}: {e}")
        tls13_results, conclusive = [], False
    result.tls13_enumerated = conclusive
    if not tls13_results and not conclusive:
        tls13_results = _probe_tls13(domain, port, timeout)
    if tls13_results:
        result.tls13_supported = True
        accepted.extend(tls13_results)

    # ── TLS 1.2 ──────────────────────────────────────────────────────────────
    try:
        tls12_min = ssl.TLSVersion.TLSv1_2
        tls12_max = ssl.TLSVersion.TLSv1_2
    except AttributeError:
        tls12_min = ssl.PROTOCOL_TLSv1_2
        tls12_max = ssl.PROTOCOL_TLSv1_2

    seen_names: set[str] = {r.openssl_name for r in accepted}

    def _probe_one(args):
        openssl_name, category, level = args
        raw = _RAW_TLS12.get(openssl_name)
        if raw:
            sid, bits = raw
            if _raw_probe(domain, port, sid, False, timeout) != "accepted":
                return None
            return CipherResult(
                openssl_name=openssl_name,
                iana_name=_OPENSSL_TO_IANA.get(openssl_name, openssl_name),
                tls_version="TLSv1.2", bits=bits,
                category=category, security_level=level,
            )
        hit = _probe_cipher(domain, port, openssl_name,
                             tls12_min, tls12_max, timeout)
        if hit:
            negotiated, ver, bits = hit
            if negotiated not in seen_names:
                seen_names.add(negotiated)
                return CipherResult(
                    openssl_name=negotiated,
                    iana_name=_OPENSSL_TO_IANA.get(negotiated, negotiated),
                    tls_version=ver or "TLSv1.2",
                    bits=bits,
                    category=category,
                    security_level=level,
                )
        return None

    with ex:
        futures = [ex.submit(_probe_one, g) for g in TLS12_CIPHER_GROUPS]
        for future in concurrent.futures.as_completed(futures):
            r = future.result()
            if r:
                result.tls12_supported = True
                accepted.append(r)

    # ── Aggregate ─────────────────────────────────────────────────────────────
    result.supported_ciphers = [c.__dict__ for c in accepted]

    for cr in accepted:
        lvl = cr.security_level
        if lvl == "recommended":
            result.recommended_count += 1
        elif lvl == "acceptable":
            result.acceptable_count += 1
        elif lvl == "deprecated":
            result.deprecated_count += 1
        elif lvl == "disallowed":
            result.disallowed_count += 1

        cat = cr.category
        result.has_null_cipher       |= "NULL"   in cat or "NULL" in cr.openssl_name
        result.has_export_cipher     |= "EXPORT" in cat
        result.has_anon_cipher       |= "ANON"   in cat
        result.has_rc4               |= "RC4"    in cat or "RC4" in cr.openssl_name
        result.has_3des              |= "3DES"   in cat
        result.has_no_forward_secrecy |= (
            cr.tls_version == "TLSv1.2" and
            "ECDHE" not in cat and "DHE" not in cat and "TLS1.3" not in cat
        )

    logger.debug(
        f"Cipher enum {domain}:{port}: {len(accepted)} ciphers found — "
        f"rec={result.recommended_count} dep={result.deprecated_count} "
        f"dis={result.disallowed_count}"
    )
    return result


def _cipher_names(enum_result: CipherEnumResult, predicate) -> list[str]:
    """IANA names of accepted ciphers matching *predicate(cipher_dict)*."""
    names = []
    for c in enum_result.supported_ciphers:
        d = c if isinstance(c, dict) else c.__dict__
        if predicate(d):
            names.append(d.get("iana_name") or d.get("openssl_name", "?"))
    return sorted(set(names))


def _fmt_names(names: list[str], limit: int = 20) -> str:
    """Comma-joined cipher list, truncated for very long sets."""
    if not names:
        return ""
    shown = names[:limit]
    tail  = f" (+{len(names) - limit} more)" if len(names) > limit else ""
    return ", ".join(shown) + tail


def cipher_enum_findings(enum_result: CipherEnumResult) -> list[dict]:
    """
    Convert a CipherEnumResult into Finding-compatible dicts
    for the CryptoAssessor.  Each finding names the specific
    cipher suites (IANA) that should be removed.
    """
    findings = []
    if not enum_result.success:
        return findings

    def _has(sub: str):
        return lambda d: sub in d.get("category", "") or sub in d.get("openssl_name", "")

    if enum_result.has_null_cipher:
        names = _cipher_names(enum_result, _has("NULL"))
        findings.append({
            "severity": "critical", "category": "cipher_enum",
            "message": "Server accepts NULL cipher suites (plaintext traffic possible): "
                       + _fmt_names(names),
            "guideline": "all",
            "recommendation": "Disable all NULL cipher suites immediately.",
            "ciphers": names,
        })

    if enum_result.has_export_cipher:
        names = _cipher_names(enum_result, lambda d: "EXPORT" in d.get("category", ""))
        findings.append({
            "severity": "critical", "category": "cipher_enum",
            "message": "Server accepts EXPORT-grade cipher suites (FREAK/DROWN attack surface): "
                       + _fmt_names(names),
            "guideline": "nist_800_131a",
            "recommendation": "Disable all EXPORT cipher suites immediately.",
            "ciphers": names,
        })

    if enum_result.has_anon_cipher:
        names = _cipher_names(enum_result, lambda d: "ANON" in d.get("category", ""))
        findings.append({
            "severity": "critical", "category": "cipher_enum",
            "message": "Server accepts anonymous (ADH/AECDH) cipher suites — no server "
                       "authentication: " + _fmt_names(names),
            "guideline": "all",
            "recommendation": "Disable all anonymous cipher suites.",
            "ciphers": names,
        })

    if enum_result.has_rc4:
        names = _cipher_names(enum_result, _has("RC4"))
        findings.append({
            "severity": "critical", "category": "cipher_enum",
            "message": "Server accepts RC4 cipher suites (broken stream cipher): "
                       + _fmt_names(names),
            "guideline": "nist_800_131a",
            "recommendation": "Disable RC4 cipher suites.",
            "ciphers": names,
        })

    if enum_result.has_3des:
        names = _cipher_names(enum_result, lambda d: "3DES" in d.get("category", ""))
        findings.append({
            "severity": "high", "category": "cipher_enum",
            "message": "Server accepts 3DES cipher suites (SWEET32 attack surface): "
                       + _fmt_names(names),
            "guideline": "bsi_tr02102",
            "recommendation": "Disable 3DES (DES-CBC3) cipher suites.",
            "ciphers": names,
        })

    if enum_result.has_no_forward_secrecy and not enum_result.tls13_supported:
        names = _cipher_names(
            enum_result,
            lambda d: d.get("tls_version") == "TLSv1.2"
                      and "ECDHE" not in d.get("category", "")
                      and "DHE" not in d.get("category", "")
        )
        findings.append({
            "severity": "high", "category": "cipher_enum",
            "message": "Server accepts RSA key-exchange cipher suites (no forward secrecy): "
                       + _fmt_names(names),
            "guideline": "bsi_tr02102",
            "recommendation": "Disable RSA key-exchange ciphers; require ECDHE or DHE.",
            "ciphers": names,
        })

    if enum_result.deprecated_count > 0:
        names = _cipher_names(
            enum_result, lambda d: d.get("security_level") == "deprecated")
        findings.append({
            "severity": "medium", "category": "cipher_enum",
            "message": f"Server accepts {enum_result.deprecated_count} deprecated "
                       f"cipher suite(s): " + _fmt_names(names),
            "guideline": "nist_800_131a",
            "recommendation": "Remove the listed suites; restrict to recommended "
                              "AEAD cipher suites only.",
            "ciphers": names,
        })

    if not enum_result.tls13_supported:
        findings.append({
            "severity": "medium", "category": "cipher_enum",
            "message": "TLS 1.3 is not supported",
            "guideline": "all",
            "recommendation": "Enable TLS 1.3 — it provides stronger AEAD-only cipher suites "
                               "and mandatory forward secrecy.",
        })

    return findings
