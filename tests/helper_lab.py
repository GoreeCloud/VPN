#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""gcvpn-helper on real kernel WireGuard, inside disposable namespaces only.

This file plays the authority, the app that talks to the helper, the service
manager that cleans up after a crash, and the other device.
"""
import base64
import json
import os
from pathlib import Path
import select
import signal
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time
from admission import Signer, require

FOUR, OTHER, SIX = "100.64.0.2/32", "100.64.0.3/32", "fd00:0000:0000:0000:0000:0000:0000:0002/128"
NAME = "gcvpn-lab"

def run(*args, data=None, check=True):
    result = sp.run(args, input=data, stdout=sp.PIPE, stderr=sp.PIPE, timeout=15)
    require(not check or result.returncode == 0, "laboratory command failed")
    return result

require(os.getuid() == 0 and os.environ.get("VPN_PARENT_UID") not in ("", "0", None), "requires a normal user inside a user namespace")
own = os.readlink("/proc/self/ns/net")
require(own != os.environ["VPN_PARENT_NS"] and os.readlink("/proc/self/ns/user") != os.environ["VPN_PARENT_USERNS"], "refusing the host's namespaces")
wg, program = (str(Path(p).resolve(strict=True)) for p in sys.argv[1:3])
said = []  # everything that the helper ever wrote, to look for keys in it

def tool(action, settings):
    result = run(program, action, str(settings), check=False)
    said.append(result.stdout + result.stderr)
    text = (result.stdout + result.stderr).decode()
    require("LEAKED" not in text, "the helper lost memory")
    return result.returncode, "".join(x for x in text.splitlines(True) if not x.startswith("memory: "))

class Helper:
    def __init__(self, settings, path, up=True):
        self.path = str(path)
        self.process = sp.Popen([program, "run", str(settings)], stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE)
        self.lines, self.errors = [], []
        self.readers = [threading.Thread(target=lambda f=f, l=l: [l.append(x) or said.append(x) for x in f], daemon=True) for f, l in ((self.process.stdout, self.lines), (self.process.stderr, self.errors))]
        for r in self.readers:
            r.start()
        if up:
            until(lambda: b"ready\n" in self.lines or self.process.poll() is not None, 10, "the helper did not start")
            require(self.process.poll() is None, "the helper ended at once: " + b"".join(self.errors).decode())
    def call(self, data, wait=10):
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(wait)
            s.connect(self.path)
            s.sendall(data)
            out = b""
            while b"\n" not in out:
                piece = s.recv(65536)
                if not piece:
                    return None
                out += piece
            said.append(out)
            return json.loads(out)
    def ask(self, what, **more):
        return self.call(json.dumps({"do": what, **more}).encode() + b"\n")
    def send(self, signed, peer="b", what="receive"):
        answer = self.ask(what, peer=peer, message=signed[0], signature=signed[1])
        require(answer is not None and "error" not in answer, f"the helper refused to answer: {answer}")
        return answer["outcome"], [p["name"] for p in answer["peers"] if p["permitted"]]
    def grant(self, *args, **more):
        return self.send(owner.snapshot(*args, **more))
    def end(self, sig=signal.SIGTERM, wait=10):
        if sig:
            self.process.send_signal(sig)
        self.process.wait(timeout=wait)
        for r in self.readers:
            r.join(5)
        return self.process.returncode, b"".join(self.errors).decode()

def until(check, limit, reason):
    start = time.monotonic()
    while not check():
        require(time.monotonic() - start < limit, reason)
        time.sleep(.05)
    return time.monotonic() - start

passed = 0
def ok(what):
    global passed
    passed += 1
    print("PASS " + what, flush=True)

child = helper = None
with tempfile.TemporaryDirectory(prefix="gcvpn-helper-lab-") as tmp:
    tmp = Path(tmp)
    tmp.chmod(0o700)
    try:
        child = sp.Popen(["unshare", "-n", "--", "sleep", "300"], stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
        until(lambda: os.readlink(f"/proc/{child.pid}/ns/net") != own, 5, "no second namespace")
        require(os.readlink(f"/proc/{child.pid}/ns/net") != os.environ["VPN_PARENT_NS"], "second namespace is the host's")
        def b(*args, **more):
            return run("nsenter", "-t", str(child.pid), "-n", "--", *args, **more)
        run("ip", "link", "set", "lo", "up"); b("ip", "link", "set", "lo", "up")
        run("ip", "link", "add", "lab-a", "type", "veth", "peer", "name", "lab-b")
        run("ip", "link", "set", "lab-b", "netns", str(child.pid))
        for side, name, address in ((run, "lab-a", "192.0.2.1/30"), (b, "lab-b", "192.0.2.2/30")):
            side("ip", "addr", "add", address, "dev", name)
            side("ip", "link", "set", name, "up")
        def key():
            private = run(wg, "genkey").stdout
            return private, run(wg, "pubkey", data=private).stdout.decode("ascii").strip()

        # Settings, first with mistakes.
        owner, stranger = Signer(tmp), Signer(tmp, "stranger")
        state, place = tmp / "state", tmp / "helper.sock"
        settings = {"interface": NAME, "port": 51820, "addresses": ["100.64.0.1/24", "fd00::1/64"], "socket": str(place), "users": [], "state": str(state), "realm": "lab", "device": "a", "authority": owner.public,
                    "peers": [{"name": n, "epoch": "epoch-one", "endpoint": "192.0.2.2:51820"} for n in ("b", "c")]}
        config = tmp / "settings.json"
        def write(**more):
            config.write_text(json.dumps({**settings, **more})); config.chmod(0o600)
        def refused(action, why):
            code, text = tool(action, config)
            require(code != 0 and why in text, f"expected `{why}`, got: {text}")
        links = lambda: {l["ifname"] for l in json.loads(run("ip", "-j", "link").stdout)}
        before = links()
        write(interface="lab-a"); refused("run", "has to start with `gcvpn`")
        write(); config.chmod(0o666); refused("run", "others can change"); config.chmod(0o600)
        refused("run", "No such file"); require(not state.exists() and links() == before, "a refused start changed something")
        code, text = tool("provision", config)
        require(code == 0 and state.stat().st_mode & 0o777 == 0o700 and all(f.stat().st_mode & 0o077 == 0 for f in state.iterdir()), "files of the helper are open to others: " + text)
        secret = (state / "device.key").read_bytes(); vault = state / "b.epoch-one.vault"
        code, text = tool("provision", config); require(code == 0 and text == "" and (state / "device.key").read_bytes() == secret, "a second provision changed something")
        kept = vault.read_bytes(); vault.unlink(); refused("provision", "is lost"); refused("run", "has no vault"); vault.write_bytes(kept); vault.chmod(0o600)
        for path, mode, why in ((state, 0o755, "others can open"), (state / "device.key", 0o640, "others can open")):
            old = path.stat().st_mode & 0o777; path.chmod(mode); refused("run", why); path.chmod(old)
        require(links() == before and not place.exists(), "a refused start changed something"); ok("the helper refuses unsafe settings and files, and then changes nothing")

        # The other device also has addresses that were never signed for it.
        b("ip", "link", "add", "wg-lab", "type", "wireguard")
        for address in ("100.64.0.2/24", "100.64.0.3/24", "100.64.0.9/24"):
            b("ip", "addr", "add", address, "dev", "wg-lab")
        b("ip", "-6", "addr", "add", "fd00::2/64", "dev", "wg-lab", "nodad")
        def side_b(a_key):
            private, public = key()
            for old in b(wg, "show", "wg-lab", "peers").stdout.decode().split():
                b(wg, "set", "wg-lab", "peer", old, "remove")
            b(wg, "set", "wg-lab", "private-key", "/dev/stdin", "listen-port", "51820", data=private)
            b(wg, "set", "wg-lab", "peer", a_key, "allowed-ips", "100.64.0.1/32,fd00::1/128", "endpoint", "192.0.2.1:51820")
            b("ip", "link", "set", "wg-lab", "up")
            return public
        def reach(address):
            # A new key may need a second handshake, so a success gets some time.
            end = time.monotonic() + 8
            while time.monotonic() < end:
                if run("ping", "-I", NAME, "-c", "1", "-W", "1", address, check=False).returncode == 0:
                    return True
            return False
        def silent(*args, side=run):
            return side("ping", "-c", "2", "-W", "1", *args, check=False).returncode != 0
        def kernel():
            return run(wg, "show", NAME, "peers").stdout.decode("ascii").split()
        def allowed():
            return run(wg, "show", NAME, "allowed-ips").stdout.decode("ascii").split()

        # What an earlier run could have left: an open peer.
        ka, a_key = key(); b_key = side_b(a_key)
        run("ip", "link", "add", NAME, "type", "wireguard"); run("ip", "addr", "add", "100.64.0.1/24", "dev", NAME); run("ip", "addr", "add", "10.99.0.1/24", "dev", NAME)
        run(wg, "set", NAME, "private-key", "/dev/stdin", "listen-port", "51820", "peer", b_key, "allowed-ips", "100.64.0.0/24", "endpoint", "192.0.2.2:51820", data=ka); run("ip", "link", "set", NAME, "up")
        require(reach("100.64.0.2"), "leftover peer was not usable, so the next check proves nothing")
        helper = Helper(config, place)
        require(kernel() == [] and silent("-I", NAME, "100.64.0.2") and b"10.99.0.1" not in run("ip", "addr", "show", NAME).stdout, "something of an earlier run is left")
        ok("a start removes what an earlier run left")
        for side in (run, b):
            for family in ("-4", "-6"):
                require(not side("ip", family, "route", "show", "default").stdout, "unexpected default route")

        answer = helper.ask("status"); a_key = answer["public_key"]
        require(answer["port"] == 51820 and answer["peers"] == [{"name": n, "permitted": False, "until": 0, "outcome": "new"} for n in ("b", "c")], f"wrong status: {answer}")
        require(run(wg, "pubkey", data=base64.b64encode(secret)).stdout.decode().strip() == a_key == run(wg, "show", NAME, "public-key").stdout.decode().strip(), "the device does not use its key")
        b_key = side_b(a_key); ok("every peer starts closed, and the device shows only its public key")

        now = lambda: int(time.time()); t = now()
        first = owner.snapshot(b_key, [FOUR, SIX], 1, 1, t, t + 600)
        require(helper.send(first) == ("grant", ["b"]), "signed grant refused")
        require(reach("100.64.0.2") and reach("fd00::2"), "no traffic after a signed grant")
        require(allowed() == [b_key, "100.64.0.2/32", "fd00::2/128"], "kernel addresses are not the signed ones")
        row = helper.ask("status")["peers"][0]; require(abs(row["handshake"] - time.time()) < 60 and row["received"] > 0 and row["sent"] > 0 and row["until"] == t + 600, f"wrong status: {row}")
        ok("signed grant carries real IPv4 and IPv6 traffic with exactly the signed addresses")

        require(b("ping", "-I", "100.64.0.2", "-c", "2", "-W", "2", "100.64.0.1", check=False).returncode == 0, "signed source address refused")
        require(silent("-I", "100.64.0.9", "100.64.0.1", side=b) and silent("-I", NAME, "100.64.0.3"), "an address that was not signed passed")
        ok("addresses that were not signed are refused in both directions")

        for message, signature, outcome in (("junk", "junk", "malformed"), (*stranger.snapshot(b_key, [FOUR], 50, 1, t, t + 600, action="revoke"), "unverified"),
                (first[0].replace("100.64.0.2/32", "100.64.0.3/32"), first[1], "unverified"), (*first, "replay")):
            require(helper.send((message, signature)) == (outcome, ["b"]), "foreign message was misread or ended the peer")
        for data in (b"not json\n", b"{}\n", b"[]\n", b"null\n", b'{"do":1}\n', b'{"do":"shut"}\n', b'{"do":"receive"}\n', b'{"do":"receive","peer":"b","message":1,"signature":""}\n', b'{"do":"status","do":"status"}\n', b"\xff\xfe\n", b"[" * 4000 + b"\n"):
            require(helper.call(data) == {"error": "bad-request"}, f"a bad request was accepted: {data[:40]}")
        require(helper.ask("receive", peer="nobody", message=first[0], signature=first[1]) == {"error": "unknown-peer"}, "an unknown peer was accepted")
        require(helper.call(b"x" * 5000 + b"\n") is None and helper.process.poll() is None, "a long request was read")
        require(reach("100.64.0.2") and kernel() == [b_key], "bad requests ended the peer"); ok("foreign messages and bad requests do not interrupt real traffic")

        answers = []; hands = [threading.Thread(target=lambda i=i: answers.append(helper.send(first) if i % 2 else helper.ask("status")["public_key"])) for i in range(60)]
        [h.start() for h in hands]; [h.join() for h in hands]
        require(len(answers) == 60 and all(a in (("replay", ["b"]), a_key) for a in answers) and kernel() == [b_key], "requests at the same time disturbed each other"); ok("sixty requests at the same time are answered one after another")

        ours = sp.run([program, "run", str(config)], stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE, timeout=10)
        require(ours.returncode != 0 and b"another program is serving there" in ours.stderr and reach("100.64.0.2") and kernel() == [b_key], "a second helper disturbed the first"); ok("a second helper does not start and changes nothing")

        _, c_key = key()
        require(helper.send(owner.snapshot(c_key, [FOUR], 1, 1, t, t + 600, peer="c"), peer="c") == ("already-taken", ["b"]) and kernel() == [b_key] and reach("100.64.0.2"), "a second peer took the address")
        ok("an address in use cannot be given to a second peer")

        run(wg, "set", NAME, "peer", c_key, "allowed-ips", "100.64.0.7/32")
        until(lambda: kernel() == [b_key], 2, "a peer added by hand stayed"); ok("a peer added by hand is removed")

        require(helper.grant(b_key, [OTHER], 2, 1, t, t + 600) == ("grant", ["b"]), "changed address refused")
        require(reach("100.64.0.3") and silent("-I", NAME, "100.64.0.2") and allowed() == [b_key, "100.64.0.3/32"], "old address still works"); ok("a newly signed address replaces the old one")

        require(helper.grant(b_key, [OTHER], 3, 1, t, t + 600, action="revoke") == ("revoked", []) and kernel() == [] and silent("-I", NAME, "100.64.0.3"), "revocation did not end traffic")
        require(helper.send(first) == ("replay", []) and kernel() == [], "a used grant returned"); ok("revocation ends real traffic and a used grant stays used")

        old_key, b_key = b_key, side_b(a_key)
        require(helper.grant(b_key, [FOUR], 4, 2, t, t + 600) == ("grant", ["b"]) and reach("100.64.0.2") and kernel() == [b_key], "key rotation failed")
        require(helper.grant(old_key, [FOUR], 5, 3, t, t + 600) == ("retired-key", []) and kernel() == [], "retired key returned"); ok("key rotation works and the retired key stays out")

        # Callers that take every place and say nothing must not hold up the timer.
        idle = [socket.socket(socket.AF_UNIX) for _ in range(12)]
        t = now(); end = t + 6
        require(helper.grant(b_key, [FOUR], 6, 2, t, end) == ("grant", ["b"]) and reach("100.64.0.2"), "short lease refused")
        for s in idle:
            s.connect(str(place))
        require(time.time() < end, "laboratory too slow for the lease check")
        until(lambda: kernel() == [], end - time.time() + 3, "a lease did not end by itself")
        late = time.time() - end
        require(0 <= late < 1.5 and silent("-I", NAME, "100.64.0.2"), "a lease ended early or late")
        for s in idle:
            s.close()
        ok(f"a lease ends by itself, {late:.1f} s after its time, also while callers hold every place")

        t = now(); last = owner.snapshot(b_key, [FOUR], 7, 2, t, t + 600)
        require(helper.send(last) == ("grant", ["b"]) and reach("100.64.0.2"), "grant before the crash refused")
        helper.end(signal.SIGKILL)
        require(kernel() == [b_key], "the peer is gone after a crash, so the next check proves nothing")
        require(tool("close", config)[0] == 0 and kernel() == [] and silent("-I", NAME, "100.64.0.2"), "close left a peer"); require(tool("close", config)[0] == 0, "a second close failed")
        ok("after a crash, `close` removes every peer")
        helper = Helper(config, place)
        require(helper.ask("status")["public_key"] == a_key and helper.send(last) == ("replay", []) and kernel() == [], "a used grant opened after the crash")
        require(helper.grant(b_key, [FOUR], 8, 2, t, t + 600) == ("grant", ["b"]) and reach("100.64.0.2"), "no traffic after a restart")
        helper.end(signal.SIGKILL); helper = Helper(config, place)
        require(kernel() == [], "a restart kept the peer of a crashed helper"); ok("a restart after a crash keeps the key, starts closed and needs a fresh grant")

        require(helper.grant(b_key, [FOUR], 9, 2, t, t + 600) == ("grant", ["b"]) and kernel() == [b_key], "grant refused")
        code, errors = helper.end(); require(code == 0 and kernel() == [] and not place.exists() and "LEAKED" not in errors, f"a normal stop left something: {code} {errors}")
        require(NAME in links() and silent("-I", NAME, "100.64.0.2"), "the closed interface is gone"); ok("a normal stop removes every peer and leaves a closed door")

        for name, harm in (("removed", lambda: run("ip", "link", "del", NAME)), ("replaced", lambda: (run("ip", "link", "del", NAME), run("ip", "link", "add", NAME, "type", "dummy")))):
            helper = Helper(config, place); t = now()
            require(helper.grant(b_key, [FOUR], {"removed": 10, "replaced": 11}[name], 2, t, t + 600) == ("grant", ["b"]) and reach("100.64.0.2"), "grant refused")
            harm(); code, errors = helper.end(sig=None, wait=5); require(code != 0 and errors, "the helper went on without its network"); run("ip", "link", "del", NAME, check=False)
        helper = Helper(config, place); require(kernel() == [], "a peer returned by itself"); ok("if its network is taken away, the helper ends, and starts closed")

        # Two peers at the same moment: neither decision may undo the other.
        t = now(); rounds = []
        for n in range(12):
            action = "revoke" if n % 2 else "grant"
            rounds.append((action, [(owner.snapshot(b_key, [FOUR], 100 + n, 2, t, t + 600, action=action), "b"), (owner.snapshot(c_key, [OTHER], 100 + n, 1, t, t + 600, action=action, peer="c"), "c")]))
        for action, both in rounds:
            hands = [threading.Thread(target=helper.send, args=one) for one in both]
            [h.start() for h in hands]; [h.join() for h in hands]
            require(sorted(kernel()) == (sorted([b_key, c_key]) if action == "grant" else []), f"two peers at once: a {action} was lost")
        ok("two peers that change at the same moment do not undo each other")

        # WireGuard ignores a peer with the device's own key, so what is read back is not what was asked.
        require(helper.grant(b_key, [FOUR], 200, 2, t, t + 600) == ("grant", ["b"]) and kernel() == [b_key], "grant refused")
        message, signature = owner.snapshot(a_key, [OTHER], 200, 2, t, t + 600, peer="c")
        require(helper.ask("receive", peer="c", message=message, signature=signature) in ({"error": "closed"}, None), "a network that is not as asked was accepted")
        code, errors = helper.end(sig=None, wait=5); require(code != 0 and errors and kernel() == [], "the helper went on after a failed change"); helper = None
        ok("if a change does not arrive in the network, every peer is closed and the helper ends")

        everything = b"".join(said)
        for form in (secret, base64.b64encode(secret), secret.hex().encode()):
            require(form not in everything, "the private key was written somewhere")
        ok("the private key is in nothing that the helper ever said")
        print(f"{passed} checks passed")
    finally:
        if helper and helper.process.poll() is None:
            helper.process.kill(); helper.process.wait()
        if child:
            child.kill(); child.wait()
