# SPDX-License-Identifier: AGPL-3.0-only
"""The admission library through its C interface. No network and no privileges."""
import base64
import os
from pathlib import Path
import sys
import tempfile
from admission import CodiError, Peers, Signer, require

K = [base64.b64encode(bytes([65 + i]) * 32).decode() for i in range(4)]
A, B = "100.64.0.2/32", "100.64.0.3/32"
SIX = "fd00:0000:0000:0000:0000:0000:0000:0002/128"

def refused(f, *args):
    try:
        f(*args)
    except CodiError:
        return True
    return False

with tempfile.TemporaryDirectory(prefix="gcvpn-admission-") as tmp:
    os.chmod(tmp, 0o700)
    owner, stranger = Signer(tmp), Signer(tmp, "stranger")
    def start(*names, new=True):
        p = Peers(sys.argv[1])
        for name in names:
            path = str(Path(tmp) / (name + ".sqlite"))
            if new:
                p.provision(path, "lab", "a", name.split("-")[0], "epoch-one", owner.public)
            p.add(path, "lab", "a", name.split("-")[0], "epoch-one", owner.public)
        return p
    first = Peers(sys.argv[1])
    balance = first.lib.peer_admission_blocks()

    p = start("b", "c")
    require(p.wanted() == "" and p.next_end() == 0 and p.outcome(0) == "new", "a new peer is not closed")
    require(refused(p.receive, 2, "", "", 1) and refused(p.receive, -1, "", "", 1) and refused(p.outcome, 9), "unknown peer accepted")
    require(refused(p.add, str(Path(tmp) / "other"), "lab", "a", "b", "epoch-one", owner.public), "peer added twice")
    require(refused(p.add, str(Path(tmp) / "other"), "other", "a", "d", "epoch-one", owner.public), "peer of another network added")
    require(refused(p.add, str(Path(tmp) / "other"), "lab", "a", "d", "epoch-one", "no key"), "authority without a key added")
    print("PASS peers start closed and wrong setups are refused")

    grant = owner.snapshot(K[0], [A, SIX], 1, 1, 10, 100)
    require(p.receive(0, *grant, 20) and p.wanted() == f"b {K[0]} {A},{SIX}\n" and p.next_end() == 100, "genuine grant refused")
    print("PASS a signed grant gives exactly its key and addresses")

    for message, signature, outcome in (("", "", "malformed"), ("junk", "junk", "malformed"), (grant[0], "", "unverified"), (grant[0], "%%%", "unverified"),
            (*stranger.snapshot(K[1], [B], 9, 1, 10, 100), "unverified"), (grant[0].replace(A, B), grant[1], "unverified"), (*grant, "replay"),
            (*owner.snapshot(K[1], [B], 9, 1, 10, 100, peer="c"), "unverified"), (*owner.recovery(9, 10, 100), "malformed"), (grant[0] + "\n", grant[1], "malformed")):
        require(p.receive(0, message, signature, 21) and p.outcome(0) == outcome, "a foreign message ended the peer or was misread: " + outcome)
    require(p.wanted() == f"b {K[0]} {A},{SIX}\n" and p.next_end() == 100, "a foreign message changed the peer")
    print("PASS foreign, changed, misdirected and used messages change nothing")

    require(not p.receive(1, *owner.snapshot(K[1], [A], 1, 1, 10, 100, peer="c"), 22) and p.outcome(1) == "already-taken", "one address given to two peers")
    require(not p.receive(1, *owner.snapshot(K[0], [B], 2, 2, 10, 100, peer="c"), 22) and p.outcome(1) == "already-taken", "one key given to two peers")
    require(p.wanted() == f"b {K[0]} {A},{SIX}\n", "the first holder lost its address")
    require(p.receive(1, *owner.snapshot(K[3], [B], 3, 3, 10, 60, peer="c"), 22) and p.next_end() == 60, "second peer with its own address refused")
    print("PASS an address or key that another peer holds is refused")

    p.tick(60)
    require(p.wanted() == f"b {K[0]} {A},{SIX}\n" and p.next_end() == 100, "a finished lease did not end alone")
    require(p.receive(1, *owner.snapshot(K[3], [B], 4, 3, 50, 200, peer="c"), 61), "renewal refused")
    require(p.receive(1, *owner.snapshot(K[3], [A], 5, 3, 50, 200, peer="c"), 100), "address of a finished lease still held")
    require(p.wanted() == f"c {K[3]} {A}\n", "a finished lease did not end")
    print("PASS leases end on time and free their addresses")

    require(p.receive(0, *owner.snapshot(K[0], [B], 2, 1, 100, 300), 101), "fresh grant refused")
    require(not p.receive(0, *owner.snapshot(K[0], [B], 3, 1, 100, 300, action="revoke"), 102) and p.outcome(0) == "revoked", "revocation ignored")
    require(not p.receive(0, *owner.snapshot(K[2], [B], 4, 1, 100, 300), 103) and p.outcome(0) == "key-binding", "key changed without a new generation")
    require(p.receive(0, *owner.snapshot(K[2], [B], 5, 2, 100, 300), 104), "key rotation refused")
    require(not p.receive(0, *owner.snapshot(K[0], [B], 6, 3, 100, 300), 105) and p.outcome(0) == "retired-key", "retired key accepted")
    print("PASS revocation, rotation and retired keys")

    last = owner.snapshot(K[2], [B], 7, 2, 100, 300)
    require(p.receive(0, *last, 106), "grant before restart refused")
    p.close()
    p = start("b", "c", new=False)
    require(p.wanted() == "" and not p.receive(0, *last, 107) and p.outcome(0) == "replay", "a used grant opened after a restart")
    require(p.receive(0, *owner.snapshot(K[2], [B], 8, 2, 100, 300), 108), "fresh grant after a restart refused")
    print("PASS a restart starts closed and needs a fresh grant")

    require(not p.receive(0, *owner.snapshot(K[2], [B], 9, 2, 100, 300), 50) and p.outcome(0) == "faulted" and p.wanted() == "", "clock set back accepted")
    p.close()
    p = start("b", "c", new=False)
    require(not p.receive(0, *owner.snapshot(K[2], [B], 9, 2, 40, 300), 50) and p.outcome(0) == "clock-rollback", "stored time ignored")
    require(not p.receive(0, *owner.snapshot(K[2], [B], 10, 2, 100, 300), 110), "clock fault did not stay")
    require(not p.recover(0, *stranger.recovery(11, 100, 200), 110) and not p.recover(0, *owner.snapshot(K[2], [B], 11, 2, 100, 300), 110), "forged recovery accepted")
    require(p.recover(0, *owner.recovery(11, 100, 200), 110) and p.wanted() == "", "genuine recovery failed or opened the peer")
    require(p.receive(0, *owner.snapshot(K[2], [B], 12, 2, 100, 300), 111), "fresh grant after recovery refused")
    print("PASS clock fault, forged recovery and owner recovery")

    p.failed(112)
    require(p.wanted() == "" and not p.receive(0, *owner.snapshot(K[2], [B], 13, 2, 100, 300), 113), "a network failure did not close every peer")
    p.close()
    print("PASS a network failure closes every peer until a restart")

    (Path(tmp) / "b.sqlite").write_bytes(b"not a database")
    p = start("b", "c", new=False)
    require(not p.receive(0, *owner.snapshot(K[2], [B], 14, 2, 100, 300), 114) and p.outcome(0) == "storage-error", "damaged storage granted access")
    p.close()
    print("PASS damaged storage keeps the peer closed")
    require(first.lib.peer_admission_blocks() == balance, "Codi memory was not given back")
    first.close()
    print("PASS all Codi memory given back")
