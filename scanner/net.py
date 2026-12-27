#!/usr/bin/env python3
"""
PQC-Monitor: bounded network helpers shared by the scanner modules.

Scanned servers are untrusted. A socket timeout bounds each recv(), not the
exchange: a server sending one byte just inside the timeout keeps a reader
going for hours, and the scan run (and the scheduler's scan lock) with it.
The helpers here bound the whole exchange, in time and in bytes.

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2024 PQC-Monitor Contributors
AI-assisted development: portions generated with Claude (Anthropic)
"""

from __future__ import annotations

import http.client
import ipaddress
import logging
import socket
import ssl
import threading
import time

logger = logging.getLogger(__name__)

ALLOW_PRIVATE_HINT = "set scanning.allow_private_addresses: true in config.yaml"

# Set once from scanning.allow_private_addresses by ScanOrchestrator. Off: every
# scanner connection refuses loopback, private, link-local and other non-global
# addresses, whatever the name resolved to at the earlier check.
_allow_private = False
_warned: set = set()


def set_allow_private(enabled: bool):
    global _allow_private
    _allow_private = bool(enabled)


def allow_private() -> bool:
    return _allow_private


def is_public(ip: str) -> bool:
    """True for a global unicast address (IPv4-mapped IPv6 judged as IPv4)."""
    addr = ipaddress.ip_address(ip.split("%")[0])
    addr = getattr(addr, "ipv4_mapped", None) or addr
    return addr.is_global and not addr.is_multicast


class BlockedAddressError(OSError):
    """The name resolved to a non-public address and private scanning is off."""


def create_connection(address, timeout=socket._GLOBAL_DEFAULT_TIMEOUT,
                      source_address=None) -> socket.socket:
    """
    socket.create_connection() that resolves the name once and connects to
    the addresses it checked. The pre-scan check in ScanOrchestrator resolves
    the name separately; a DNS answer that changed in between (rebinding,
    TTL 0) used to send the probes to localhost or the internal network.
    All addresses must be public, as in the pre-scan check.
    """
    host, port = address[0], address[1]
    infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    if not _allow_private:
        bad = sorted({i[4][0] for i in infos if not is_public(i[4][0])})
        if bad:
            if host not in _warned:
                if len(_warned) > 1000:
                    _warned.clear()
                _warned.add(host)
                logger.warning("%r resolves to non-public address(es) %s: "
                               "connection refused (%s)", host, ", ".join(bad),
                               ALLOW_PRIVATE_HINT)
            raise BlockedAddressError(f"{host}: non-public address")
    err = None
    for family, stype, proto, _canon, sockaddr in infos:
        sock = None
        try:
            sock = socket.socket(family, stype, proto)
            if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                sock.settimeout(timeout)
            if source_address:
                sock.bind(source_address)
            sock.connect(sockaddr)
            return sock
        except OSError as e:
            err = e
            if sock is not None:
                sock.close()
    raise err if err else OSError(f"{host}: no address")


def recv_exact(sock: socket.socket, n: int, deadline: float) -> bytes:
    """Read exactly *n* bytes before time.monotonic() reaches *deadline*.
    Raises socket.timeout at the deadline, ConnectionError on EOF."""
    buf = bytearray()
    while len(buf) < n:
        left = deadline - time.monotonic()
        if left <= 0:
            raise socket.timeout("read deadline exceeded")
        sock.settimeout(left)
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed connection")
        buf += chunk
    return bytes(buf)


def _abort(conn: http.client.HTTPConnection):
    """Shut the connection's socket down so a blocked read returns. The
    plain socket method is used on purpose: SSLSocket.shutdown() also
    tears down the TLS object the reading thread is still using."""
    sock = conn.sock
    if sock is not None:
        try:
            socket.socket.shutdown(sock, socket.SHUT_RDWR)
        except OSError:
            pass


def https_head(host: str, port: int = 443, timeout: float = 8,
               user_agent: str = "PQCMonitor/1.0") -> dict[str, str]:
    """
    HEAD / over TLS without certificate verification (the scanner assesses
    the certificate separately). Returns the response headers with
    lower-case names, or {} on any failure. The whole exchange ends at
    *timeout*: http.client applies the timeout per recv, so a server
    dripping header bytes used to keep it reading indefinitely.
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    conn = http.client.HTTPSConnection(host, port=port, timeout=timeout, context=ctx)
    # CPython's HTTPConnection.connect() calls self._create_connection
    # (socket.create_connection by default); route it through the check.
    conn._create_connection = create_connection
    timer = threading.Timer(timeout, _abort, (conn,))
    timer.daemon = True
    timer.start()
    try:
        conn.request("HEAD", "/", headers={"Host": host, "User-Agent": user_agent})
        resp = conn.getresponse()
        return {k.lower(): v for k, v in resp.getheaders()}
    except Exception as e:
        logger.debug("HEAD %s:%s: %s", host, port, e)
        return {}
    finally:
        timer.cancel()
        conn.close()
