# SPDX-License-Identifier: AGPL-3.0-only
"""Independent OpenSSL signer; fresh executable process for every decision."""
import base64
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

FAR_AHEAD = 5_000_000_000
ADDRESS = "100.64.0.2/32"

def run(*a, data=None, ok=True):
    p = sp.run(a, input=data, stdout=sp.PIPE, stderr=sp.PIPE, timeout=15)
    if ok and p.returncode != 0:
        raise RuntimeError("fixture command failed: " + p.stderr.decode(errors="replace")[:400])
    return p

exe = str(Path(sys.argv[1]).resolve(strict=True))
def require(condition, message):
    if not condition:
        raise RuntimeError(message)

with tempfile.TemporaryDirectory(prefix="gcvpn-vault-") as tmp:
    os.chmod(tmp, 0o700)
    p = Path(tmp)
    db, priv, pub = (str(p / n) for n in ("vault.sqlite", "signer.pem", "signer.pub"))
    old = os.umask(0o077)
    try:
        run("openssl", "genpkey", "-algorithm", "ED25519", "-out", priv)
        run("openssl", "pkey", "-in", priv, "-pubout", "-out", pub)
    finally:
        os.umask(old)
    k1 = base64.b64encode(b"A" * 32).decode()
    k2 = base64.b64encode(b"B" * 32).decode()
    def sign(msg, signer):
        # Ed25519 uses a regular input file with OpenSSL pkeyutl -rawin.
        with tempfile.NamedTemporaryFile(dir=tmp) as f:
            f.write(msg.encode()); f.flush()
            return base64.b64encode(run("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", signer, "-in", f.name).stdout).decode()
    def answer(*a, ok):
        result = run(exe, *a, ok=ok)
        return result.stdout.decode().strip() if result.returncode == 0 else "error"
    def consume(rev, gen=1, key=k1, action="grant", now=20, sign_rev=None, address=ADDRESS, sign_address=None, path=db, signer=priv, public=pub, ok=True):
        msg = f"gcvpn-peer-snapshot-v2\nlab\na\nb\nepoch-one\n{key}\n{sign_address or address}\n{rev if sign_rev is None else sign_rev}\n{gen}\n10\n100\n{action}\n"
        return answer("consume", path, public, key, address, str(rev), str(gen), action, sign(msg, signer), str(now), ok=ok)
    def recover(rev, now=30, issued=25, expires=60, sign_rev=None, path=db, signer=priv, public=pub, ok=True):
        msg = f"gcvpn-clock-recovery-v1\nlab\na\nb\nepoch-one\n{rev if sign_rev is None else sign_rev}\n{issued}\n{expires}\n"
        return answer("recover", path, public, str(rev), str(issued), str(expires), sign(msg, signer), str(now), ok=ok)
    def fresh(name):
        path = str(p / name)
        run(exe, "provision", path, pub)
        return path
    require(consume(1) == "missing-vault" and recover(1) == "missing-vault" and not Path(db).exists(), "missing vault recreated")
    print("PASS missing store refuses authorization without creation")
    require(run(exe, "provision", db, pub).stdout.strip() == b"provisioned", "provision failed")
    require(run(exe, "provision", db, pub, ok=False).returncode != 0, "reprovision succeeded")
    print("PASS explicit provisioning and duplicate refusal")
    require(consume(1) == "grant" and consume(1) == "replay", "restart replay accepted")
    print("PASS consumed revision rejected in a fresh process")
    require(consume(99, sign_rev=98) == "unverified" and consume(2) == "grant", "forged revision consumed")
    print("PASS tampering cannot advance persistent revision")
    require(consume(3, address="100.64.0.3/32", sign_address=ADDRESS) == "unverified", "changed address accepted")
    require(consume(3, address="0.0.0.0/0") == "unverified", "signed default route accepted as a peer address")
    require(consume(3, address="100.64.0.0/10") == "unverified", "signed network accepted as a peer address")
    print("PASS changed, default-route and network addresses are refused")
    require(consume(3, key=k2) == "key-binding" and consume(3) == "replay", "same generation key swap allowed")
    require(consume(4, gen=2, key=k1) == "key-binding", "generation reuse of old key accepted")
    require(consume(5, gen=2, key=k2) == "grant", "valid rotation failed")
    require(consume(6, gen=1) == "old-generation", "old generation accepted")
    require(consume(7, gen=3, key=k1) == "retired-key", "retired key reintroduced")
    print("PASS generation-to-key binding, rotation and retired key denial")
    require(consume(8, gen=2, key=k2, action="revoke") == "revoked" and consume(5, gen=2, key=k2) == "replay", "revocation replay allowed")
    print("PASS signed revocation persists across processes")
    require(consume(9, gen=2, key=k2, now=100) == "invalid-time", "expired grant accepted")
    print("PASS expired snapshot refused")
    # F1: a wrong clock far ahead, first with an old and then with a new genuine snapshot.
    ahead = fresh("ahead.sqlite")
    require(consume(1, path=ahead) == "grant", "first grant failed")
    require(consume(1, now=FAR_AHEAD, path=ahead) == "replay", "replay accepted with a wrong clock")
    require(consume(2, now=21, path=ahead) == "grant", "a replay with a wrong clock locked the peer out")
    require(consume(3, now=FAR_AHEAD, path=ahead) == "invalid-time", "expired snapshot accepted with a wrong clock")
    require(consume(4, now=22, path=ahead) == "grant", "a refused snapshot with a wrong clock locked the peer out")
    print("PASS refused snapshots never move the stored time")
    # The accepted clock still latches a fault, and only the authority clears it.
    require(consume(5, now=90, path=ahead) == "grant", "grant near the end of the lease failed")
    require(consume(6, now=30, path=ahead) == "clock-rollback" and consume(7, now=91, path=ahead) == "faulted", "clock fault not persistent")
    print("PASS clock rollback latches durable fault")
    priv2, pub2 = str(p / "alternate.pem"), str(p / "alternate.pub")
    run("openssl", "genpkey", "-algorithm", "ED25519", "-out", priv2)
    run("openssl", "pkey", "-in", priv2, "-pubout", "-out", pub2)
    require(recover(8, path=ahead, signer=priv2) == "unverified", "recovery by another signer accepted")
    require(recover(8, path=ahead, signer=priv2, public=pub2) == "wrong-vault", "recovery under another authority accepted")
    require(recover(8, sign_rev=7, path=ahead) == "unverified", "changed recovery accepted")
    require(recover(5, path=ahead) == "replay", "recovery with a used revision accepted")
    require(recover(8, now=60, path=ahead) == "invalid-time" and recover(8, now=24, path=ahead) == "invalid-time", "recovery outside its time accepted")
    require(consume(8, now=91, path=ahead) == "faulted", "refused recovery cleared the fault")
    print("PASS forged, reused and mistimed recovery refused")
    require(recover(8, path=ahead) == "recovered", "genuine recovery failed")
    require(recover(8, path=ahead) == "not-faulted", "recovery accepted without a fault")
    require(consume(5, now=31, path=ahead) == "replay" and consume(8, now=31, path=ahead) == "replay", "recovery reopened an old grant")
    require(consume(9, now=31, path=ahead) == "grant", "fresh grant after recovery failed")
    require(consume(10, now=29, path=ahead) == "clock-rollback" and recover(8, now=30, path=ahead) == "replay", "recovery message worked twice")
    print("PASS owner recovery works once and grants nothing by itself")
    # Concurrent duplicate on a fresh vault: both decisions cannot grant.
    db2 = fresh("parallel.sqlite")
    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(lambda _: consume(1, path=db2), range(2)))
    require(sorted(outcomes) == ["grant", "replay"], "concurrent duplicate was not serialized")
    print("PASS concurrent duplicate yields exactly one grant")
    # A genuine signature under an alternate authority cannot use pinned vault.
    require(consume(2, path=db2, signer=priv2, public=pub2) == "wrong-vault", "alternate authority accepted")
    require(consume(2, path=db2) == "grant", "alternate signer affected state")
    print("PASS pinned authority rejects replacement signer")
    corrupt = p / "corrupt.sqlite"; corrupt.write_bytes(b"not a database")
    require(consume(1, path=str(corrupt), ok=False) == "error" and recover(1, path=str(corrupt), ok=False) == "error", "corrupt vault granted or was silently reinitialized")
    print("PASS corrupt store cannot grant")
    link = p / "link.sqlite"; link.symlink_to(db2)
    require(consume(3, path=str(link)) == "invalid-vault" and recover(3, path=str(link)) == "invalid-vault", "symlink vault accepted")
    require(consume(3, path=db2) == "grant", "symlink altered real state")
    print("PASS symlink store refused")
    empty = p / "empty.sqlite"; empty.touch()
    require(consume(1, path=str(empty), ok=False) == "error", "unprovisioned store granted")
    print("PASS unprovisioned existing file refuses grant")
