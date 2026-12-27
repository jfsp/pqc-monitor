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
import logging
import socket
import ssl
import threading
import time

logger = logging.getLogger(__name__)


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
