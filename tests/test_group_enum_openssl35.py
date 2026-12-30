#!/usr/bin/env python3
"""
PQC-Monitor: group enumeration against real OpenSSL 3.5 servers whose group
list and order are set through OPENSSL_CONF (system_default Groups /
Options = ServerPreference), as an operator would set them.

Each server runs in its own Python process, because OpenSSL reads its
configuration once per process. Skipped when this Python's ssl module is
linked against OpenSSL older than 3.5 (no ML-KEM groups); production runs
3.5.

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2024 PQC-Monitor Contributors
AI-assisted development: portions generated with Claude (Anthropic)
"""

import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from scanner.group_enum import enumerate_groups

_HAS_35 = ssl.OPENSSL_VERSION_INFO >= (3, 5)

_SERVER = r'''
import datetime, socket, ssl, sys
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
d = sys.argv[1]
now = datetime.datetime.now(datetime.timezone.utc)
k = ec.generate_private_key(ec.SECP256R1())
n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
c = (x509.CertificateBuilder().subject_name(n).issuer_name(n)
     .public_key(k.public_key()).serial_number(1)
     .not_valid_before(now - datetime.timedelta(days=1))
     .not_valid_after(now + datetime.timedelta(days=3)).sign(k, hashes.SHA256()))
open(d + "/c.pem", "wb").write(c.public_bytes(serialization.Encoding.PEM))
open(d + "/k.pem", "wb").write(k.private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption()))
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(d + "/c.pem", d + "/k.pem")
s = socket.socket()
s.bind(("127.0.0.1", 0))
s.listen(16)
print(s.getsockname()[1], flush=True)
while True:
    cl, _ = s.accept()
    cl.settimeout(3)
    try:
        ctx.wrap_socket(cl, server_side=True).close()
    except Exception:
        cl.close()
'''


def setUpModule():
    from scanner import net
    net.set_allow_private(True)


def tearDownModule():
    from scanner import net
    net.set_allow_private(False)


class OpenSSLServer:
    """TLS server in a child process with *groups* as its group list."""

    def __init__(self, groups: str, server_order: bool):
        self.tmp = tempfile.mkdtemp()
        cnf = os.path.join(self.tmp, "openssl.cnf")
        with open(cnf, "w") as f:
            f.write("openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\n"
                    "system_default = sd\n[sd]\n"
                    f"Groups = {groups}\n"
                    + ("Options = ServerPreference\n" if server_order else ""))
        script = os.path.join(self.tmp, "srv.py")
        with open(script, "w") as f:
            f.write(_SERVER)
        env = dict(os.environ, OPENSSL_CONF=cnf)
        self.proc = subprocess.Popen([sys.executable, "-I", script, self.tmp],
                                     stdout=subprocess.PIPE, env=env, text=True)
        self.port = int(self.proc.stdout.readline())

    def close(self):
        self.proc.kill()
        self.proc.wait()
        self.proc.stdout.close()
        shutil.rmtree(self.tmp, ignore_errors=True)


@unittest.skipUnless(_HAS_35, "needs OpenSSL >= 3.5 in the ssl module")
class TestNewGroups(unittest.TestCase):

    def test_ffdhe4096_and_brainpool_tls13(self):
        srv = OpenSSLServer("ffdhe4096:brainpoolP256r1tls13:x25519", server_order=True)
        try:
            r = enumerate_groups("127.0.0.1", srv.port, timeout=3)
        finally:
            srv.close()
        self.assertTrue(r.success)
        self.assertEqual(set(r.offered_groups),
                         {"ffdhe4096", "brainpoolP256r1tls13", "x25519"})
        self.assertIn("brainpoolP384r1tls13", r.unsupported_groups)


if __name__ == "__main__":
    unittest.main()
