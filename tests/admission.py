# SPDX-License-Identifier: AGPL-3.0-only
"""Test access to the Codi admission library, and an independent OpenSSL signer."""
import base64
import ctypes as c
import os
from pathlib import Path
import subprocess as sp
import tempfile

def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)

class Text(c.Structure):
    _fields_ = [("data", c.c_char_p), ("len", c.c_int64), ("owner", c.c_void_p)]

def text(value):
    raw = value.encode()
    return Text(raw, len(raw), None)

class CodiError(RuntimeError):
    pass

class Peers:
    """Codi decides. This class passes text and the time, and returns answers."""
    def __init__(self, path):
        self.lib = c.CDLL(str(Path(path).resolve(strict=True)))
        self.lib.peer_admission_text_free.argtypes = [c.POINTER(Text)]
        self.lib.peer_admission_text_free.restype = None
        self.lib.peer_admission_peers_free.argtypes = [c.c_void_p]
        self.lib.peer_admission_peers_free.restype = None
        self.lib.peer_admission_blocks.argtypes = []
        self.lib.peer_admission_blocks.restype = c.c_int64
        self.handle = c.c_void_p()
        self.handle = self.call("peers_new", [], c.c_void_p, handle=False)

    def take(self, value):
        try:
            return c.string_at(value.data, value.len).decode() if value.len else ""
        finally:
            self.lib.peer_admission_text_free(c.byref(value))

    def call(self, name, args, result=None, handle=True):
        f = getattr(self.lib, "peer_admission_" + name)
        given = ([c.c_void_p(self.handle)] if handle else []) + [text(a) if isinstance(a, str) else c.c_int64(a) for a in args]
        out, error = (result() if result else None), Text()
        f.restype = c.c_int
        f.argtypes = [type(a) for a in given] + ([c.POINTER(result)] if result else []) + [c.POINTER(Text)]
        status = f(*given, *([c.byref(out)] if result else []), c.byref(error))
        if status != 0:
            raise CodiError(self.take(error))
        if result is Text:
            return self.take(out)
        return out.value if result else None

    def provision(self, path, realm, recipient, peer, epoch, authority):
        self.call("provision", [path, realm, recipient, peer, epoch, authority], handle=False)
    def add(self, path, realm, recipient, peer, epoch, authority):
        return self.call("peers_add", [path, realm, recipient, peer, epoch, authority], c.c_int64)
    def receive(self, i, message, signature, now):
        return self.call("peers_receive", [i, message, signature, now], c.c_bool)
    def recover(self, i, message, signature, now):
        return self.call("peers_recover", [i, message, signature, now], c.c_bool)
    def tick(self, now):
        self.call("peers_tick", [now])
    def failed(self, now):
        self.call("peers_failed", [now])
    def wanted(self):
        return self.call("peers_wanted", [], Text)
    def next_end(self):
        return self.call("peers_next_end", [], c.c_int64)
    def outcome(self, i):
        return self.call("peers_outcome", [i], Text)
    def close(self):
        self.lib.peer_admission_peers_free(self.handle)
        self.handle = c.c_void_p()

class Signer:
    """Ed25519 through the openssl command, not through Codi."""
    def __init__(self, folder, name="authority"):
        self.folder = str(folder)
        self.key, self.public_path = (str(Path(folder) / (name + end)) for end in (".pem", ".pub"))
        old = os.umask(0o077)
        try:
            self.run("genpkey", "-algorithm", "ED25519", "-out", self.key)
            self.run("pkey", "-in", self.key, "-pubout", "-out", self.public_path)
        finally:
            os.umask(old)
        self.public = Path(self.public_path).read_text()

    def run(self, *args):
        result = sp.run(["openssl", *args], stdout=sp.PIPE, stderr=sp.PIPE, timeout=15)
        require(result.returncode == 0, "openssl command failed")
        return result.stdout

    def sign(self, message):
        with tempfile.NamedTemporaryFile(dir=self.folder) as f:
            f.write(message.encode()); f.flush()
            return base64.b64encode(self.run("pkeyutl", "-sign", "-rawin", "-inkey", self.key, "-in", f.name)).decode()

    def snapshot(self, key, addresses, revision, generation, issued, expires, action="grant", peer="b", recipient="a", realm="lab", epoch="epoch-one"):
        message = f"gcvpn-peer-snapshot-v2\n{realm}\n{recipient}\n{peer}\n{epoch}\n{key}\n{','.join(addresses)}\n{revision}\n{generation}\n{issued}\n{expires}\n{action}\n"
        return message, self.sign(message)

    def recovery(self, revision, issued, expires, peer="b", recipient="a", realm="lab", epoch="epoch-one"):
        message = f"gcvpn-clock-recovery-v1\n{realm}\n{recipient}\n{peer}\n{epoch}\n{revision}\n{issued}\n{expires}\n"
        return message, self.sign(message)
