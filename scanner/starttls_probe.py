#!/usr/bin/env python3
"""
PQC-Monitor: STARTTLS Probe
Performs non-intrusive STARTTLS upgrades for SMTP (25/587), IMAP (143),
POP3 (110) and LDAP (389), then hands off to the same TLS extraction
pipeline used by tls_probe.py.

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2024 PQC-Monitor Contributors
AI-assisted development: portions generated with Claude (Anthropic)
"""

import ssl
import time
import socket
import logging
from datetime import datetime, timezone
from typing import Optional

from scanner import net
from scanner.tls_probe import _parse_certificate, _detect_pqc, _infer_key_exchange

logger = logging.getLogger(__name__)

# Protocol family per STARTTLS port. Selecting the handshake by PROTOCOL
# (not by a hardcoded port number) means alternative ports such as 2525
# work the same as the well-known ones.
_PORT_PROTOCOL = {
    25:   "smtp",
    587:  "smtp",
    2525: "smtp",
    143:  "imap",
    110:  "pop3",
    389:  "ldap",
}
_POP3_STARTTLS = b"STLS\r\n"


# Limits on what a scanned (untrusted) server may send: without them an endless
# or very slow banner kept a scan thread busy and grew the buffer for ever.
_MAX_LINE = 4096          # RFC 5321 reply lines are at most 512 octets
_MAX_REPLY = 64 * 1024


def _recv_line(sock: socket.socket, timeout: float = 5.0) -> bytes:
    """Read until CRLF with a simple byte-at-a-time loop (small banners)."""
    buf = b""
    sock.settimeout(timeout)
    deadline = time.monotonic() + 2 * timeout
    while (not buf.endswith(b"\n") and len(buf) < _MAX_LINE
           and time.monotonic() < deadline):
        try:
            c = sock.recv(1)
            if not c:
                break
            buf += c
        except socket.timeout:
            break
    return buf


def _recv_multiline(sock: socket.socket, timeout: float = 3.0,
                    imap_tag: bytes = None) -> bytes:
    """
    Read a multi-line SMTP/IMAP/POP3 greeting or response.

    SMTP/POP3: continuation lines use "<code>-<text>"; the final line uses
    "<code> <text>" (space at column 4). We stop on the first line whose
    4th byte is a space (or that is too short to be a continuation).

    IMAP: pass *imap_tag* (e.g. b"a001") to stop when the tagged response
    line arrives; otherwise falls back to the SMTP rule. We deliberately do
    NOT stop merely because a line ends in "OK"/"NO" — that misfires on
    banners/hostnames containing those letters.
    """
    buf = b""
    sock.settimeout(timeout)
    deadline = time.monotonic() + 4 * timeout
    while len(buf) < _MAX_REPLY and time.monotonic() < deadline:
        line = _recv_line(sock, timeout)
        buf += line
        if not line:
            break
        stripped = line.rstrip(b"\r\n")
        if imap_tag is not None:
            if stripped.startswith(imap_tag):
                break
            continue
        # SMTP/POP3 continuation is "<code>-…"; final line is "<code> …"
        if len(line) >= 4 and line[3:4] == b" ":
            break
        if len(line) < 4:
            break
    return buf


def starttls_upgrade(sock: socket.socket, proto: str, timeout: float) -> Optional[str]:
    """
    Run the plaintext part of a STARTTLS upgrade on a connected socket:
    greeting, then EHLO/STARTTLS (smtp), a001 STARTTLS (imap) or CAPA/STLS
    (pop3). Returns None when the next bytes on the socket should be a TLS
    ClientHello, else an error string. Raises socket errors to the caller.
    Shared by probe_starttls() and group_enum (offered groups over STARTTLS).
    """
    greeting = _recv_multiline(sock, timeout)
    logger.debug(f"STARTTLS {proto} greeting: {greeting[:80]!r}")

    if proto == "smtp":
        # SMTP/submission EHLO → STARTTLS (ports 25, 587, 2525)
        sock.sendall(b"EHLO pqcmonitor.local\r\n")
        ehlo = _recv_multiline(sock, timeout)
        if b"STARTTLS" not in ehlo.upper():
            return "smtp_starttls_not_offered"
        sock.sendall(b"STARTTLS\r\n")
        resp = _recv_line(sock, timeout)
        if not resp.startswith(b"220"):
            return f"smtp_starttls_rejected:{resp[:40]!r}"
        return None

    if proto == "imap":
        # IMAP STARTTLS (tagged)
        sock.sendall(b"a001 STARTTLS\r\n")
        resp = _recv_multiline(sock, timeout, imap_tag=b"a001")
        if b"OK" not in resp.upper():
            return f"imap_starttls_rejected:{resp[:40]!r}"
        return None

    if proto == "pop3":
        # POP3 STLS
        sock.sendall(b"CAPA\r\n")
        _recv_multiline(sock, timeout)
        sock.sendall(_POP3_STARTTLS)
        resp = _recv_line(sock, timeout)
        if not resp.startswith(b"+OK"):
            return f"pop3_stls_rejected:{resp[:40]!r}"
        return None

    return f"starttls_protocol_unsupported:{proto}"


def probe_starttls(domain: str, port: int, timeout: int = 10) -> dict:
    """
    Attempt a STARTTLS upgrade on the given port, then extract the TLS
    session and certificate metadata.

    Returns a dict compatible with TLSProbeResult.to_dict(), with
    source="starttls" added.
    """
    ts = datetime.now(timezone.utc).isoformat()
    base = {
        "domain": domain, "port": port, "timestamp": ts,
        "success": False, "source": "starttls",
        "tls_version": "", "cipher_suite": "", "cipher_bits": 0,
        "key_exchange": "", "has_pqc_kem": False, "has_pqc_sig": False,
        "pqc_algorithms": [], "certificate": None, "chain_length": 0,
        "raw_cipher_list": [], "error": None,
    }

    proto = _PORT_PROTOCOL.get(port)

    if proto == "ldap":
        base["error"] = "ldap_starttls_not_supported"
        return base
    if proto is None:
        # Unknown STARTTLS port: without a known upgrade sequence we cannot
        # safely negotiate. Report explicitly rather than silently wrapping a
        # plaintext socket (which would look like "no TLS").
        base["error"] = f"starttls_protocol_unknown_for_port:{port}"
        return base

    try:
        sock = net.create_connection((domain, port), timeout=timeout)
    except (socket.timeout, ConnectionRefusedError, OSError) as e:
        base["error"] = f"connect:{e}"
        return base

    try:
        sock.settimeout(timeout)

        # ── Greeting + protocol-level upgrade ─────────────────────
        err = starttls_upgrade(sock, proto, timeout)
        if err:
            base["error"] = err
            sock.close()
            return base

        # ── TLS upgrade ───────────────────────────────────────────
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        tls_sock = ctx.wrap_socket(sock, server_hostname=domain)

        base["success"] = True
        base["tls_version"] = tls_sock.version() or ""
        cipher = tls_sock.cipher()
        if cipher:
            base["cipher_suite"] = cipher[0]
            base["cipher_bits"] = cipher[2] or 0
            base["key_exchange"] = _infer_key_exchange(cipher[0])

        kem, sig, algos = _detect_pqc(base["cipher_suite"], base["tls_version"])
        base["has_pqc_kem"] = kem
        base["has_pqc_sig"] = sig
        base["pqc_algorithms"] = algos

        cert_der = tls_sock.getpeercert(binary_form=True)
        if cert_der:
            cert_info = _parse_certificate(cert_der)
            base["certificate"] = cert_info.__dict__ if cert_info else None

        try:
            chain = tls_sock.get_verified_chain()
            base["chain_length"] = len(chain) if chain else 1
        except AttributeError:
            base["chain_length"] = 1

        tls_sock.close()

    except ssl.SSLError as e:
        base["error"] = f"ssl:{e.reason}"
        sock.close()
    except socket.timeout:
        base["error"] = "timeout"
        sock.close()
    except Exception as e:
        base["error"] = f"error:{e}"
        try:
            sock.close()
        except Exception:
            pass

    return base
