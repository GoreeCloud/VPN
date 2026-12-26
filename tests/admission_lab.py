#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Signed grants on real kernel WireGuard, inside disposable namespaces only."""
import json
import os
from pathlib import Path
import select
import signal
import subprocess as sp
import sys
import tempfile
import time
from admission import Peers, Signer, require

FOUR, OTHER, SIX = "100.64.0.2/32", "100.64.0.3/32", "fd00:0000:0000:0000:0000:0000:0000:0002/128"

def run(*args, data=None, check=True):
    result = sp.run(args, input=data, stdout=sp.PIPE, stderr=sp.PIPE, timeout=15)
    require(not check or result.returncode == 0, "laboratory command failed")
    return result

require(os.getuid() == 0 and os.environ.get("VPN_PARENT_UID") not in ("", "0", None), "requires a normal user inside a user namespace")
own = os.readlink("/proc/self/ns/net")
require(own != os.environ["VPN_PARENT_NS"] and os.readlink("/proc/self/ns/user") != os.environ["VPN_PARENT_USERNS"], "refusing the host's namespaces")
wg, library = (str(Path(p).resolve(strict=True)) for p in sys.argv[1:3])

class Helper:
    def __init__(self, config):
        script = Path(__file__).with_name("admission_helper.py")
        self.process = sp.Popen([sys.executable, str(script), config], stdin=sp.PIPE, stdout=sp.PIPE)
        self.buffer = b""
        self.worker = self.answer()["worker"]
    def answer(self, wait=10):
        end = time.monotonic() + wait
        while b"\n" not in self.buffer:
            ready, _, _ = select.select([self.process.stdout], [], [], max(0, end - time.monotonic()))
            require(ready, "helper did not answer")
            data = os.read(self.process.stdout.fileno(), 65536)
            require(data, "helper closed")
            self.buffer += data
        line, self.buffer = self.buffer.split(b"\n", 1)
        return json.loads(line)
    def ask(self, message, signature, peer=0, **more):
        self.process.stdin.write(json.dumps({"peer": peer, "message": message, "signature": signature, **more}).encode() + b"\n")
        self.process.stdin.flush()
        return self.answer()
    def grant(self, *args, peer=0, **more):
        return self.ask(*owner.snapshot(*args, **more), peer=peer)
    def end(self):
        self.process.stdin.close(); self.process.stdout.close()
        self.process.wait(timeout=10)

def gone(pid):
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] == "Z"
    except FileNotFoundError:
        return True

def until(check, limit, reason):
    start = time.monotonic()
    while not check():
        require(time.monotonic() - start < limit, reason)
        time.sleep(.05)
    return time.monotonic() - start

child = helper = None
with tempfile.TemporaryDirectory(prefix="gcvpn-admission-lab-") as tmp:
    os.chmod(tmp, 0o700)
    try:
        child = sp.Popen(["unshare", "-n", "--", "sleep", "180"], stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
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
        ka, a_key = key()
        def side_a():
            run("ip", "link", "add", "wg-lab", "type", "wireguard")
            run("ip", "addr", "add", "100.64.0.1/24", "dev", "wg-lab")
            run("ip", "-6", "addr", "add", "fd00::1/64", "dev", "wg-lab", "nodad")
            run(wg, "set", "wg-lab", "private-key", "/dev/stdin", "listen-port", "51820", data=ka)
            run("ip", "link", "set", "wg-lab", "up")
        side_a()
        b("ip", "link", "add", "wg-lab", "type", "wireguard")
        # The other device also has addresses that were never signed for it.
        for address in ("100.64.0.2/24", "100.64.0.3/24", "100.64.0.9/24"):
            b("ip", "addr", "add", address, "dev", "wg-lab")
        b("ip", "-6", "addr", "add", "fd00::2/64", "dev", "wg-lab", "nodad")
        def side_b():
            private, public = key()
            b(wg, "set", "wg-lab", "peer", a_key, "remove")
            b(wg, "set", "wg-lab", "private-key", "/dev/stdin", "listen-port", "51820", data=private)
            b(wg, "set", "wg-lab", "peer", a_key, "allowed-ips", "100.64.0.1/32,fd00::1/128", "endpoint", "192.0.2.1:51820")
            return public
        b_key = side_b()
        b("ip", "link", "set", "wg-lab", "up")
        for side in (run, b):
            for family in ("-4", "-6"):
                require(not side("ip", family, "route", "show", "default").stdout, "unexpected default route")
        def reach(address):
            # A new key may need a second handshake, so a success gets some time.
            end = time.monotonic() + 8
            while time.monotonic() < end:
                if run("ping", "-I", "wg-lab", "-c", "1", "-W", "1", address, check=False).returncode == 0:
                    return True
            return False
        def silent(*args, side=run):
            return side("ping", "-c", "2", "-W", "1", *args, check=False).returncode != 0
        def kernel():
            return run(wg, "show", "wg-lab", "peers").stdout.decode("ascii").split()
        def allowed():
            return run(wg, "show", "wg-lab", "allowed-ips").stdout.decode("ascii").split()

        # A switch that makes every later change of the network fail.
        switch, wrapped = Path(tmp) / "fail", Path(tmp) / "wg"
        wrapped.write_text(f'#!/bin/sh\n[ "$1" = set ] && [ -e "{switch}" ] && exit 1\nexec "{wg}" "$@"\n')
        wrapped.chmod(0o700)
        owner, stranger = Signer(tmp), Signer(tmp, "stranger")
        setup = Peers(library)
        peers = []
        for name in ("b", "c"):
            vault = str(Path(tmp) / (name + ".sqlite"))
            setup.provision(vault, "lab", "a", name, "epoch-one", owner.public)
            peers.append({"peer": name, "vault": vault, "epoch": "epoch-one", "endpoint": "192.0.2.2:51820"})
        setup.close()
        config = Path(tmp) / "config.json"
        config.write_text(json.dumps({"wg": str(wrapped), "library": library, "interface": "wg-lab", "realm": "lab", "recipient": "a", "authority": owner.public, "peers": peers}))
        now = lambda: int(time.time())

        run(wg, "set", "wg-lab", "peer", b_key, "allowed-ips", "100.64.0.0/24,::/0", "endpoint", "192.0.2.2:51820")
        require(reach("100.64.0.2"), "leftover peer was not usable, so the next check proves nothing")
        helper = Helper(str(config))
        require(kernel() == [] and silent("-I", "wg-lab", "100.64.0.2"), "a leftover peer survived the start")
        print("PASS start removes leftover peers")

        t = now()
        first = owner.snapshot(b_key, [FOUR, SIX], 1, 1, t, t + 600)
        require(helper.ask(*first)["permitted"] == ["b"], "signed grant refused")
        require(reach("100.64.0.2") and reach("fd00::2"), "no traffic after a signed grant")
        require(allowed() == [b_key, "100.64.0.2/32", "fd00::2/128"], "kernel addresses are not the signed ones")
        print("PASS signed grant carries real IPv4 and IPv6 traffic with exactly the signed addresses")

        require(b("ping", "-I", "100.64.0.2", "-c", "2", "-W", "2", "100.64.0.1", check=False).returncode == 0, "signed source address refused")
        require(silent("-I", "100.64.0.9", "100.64.0.1", side=b) and silent("-I", "wg-lab", "100.64.0.3"), "an address that was not signed passed")
        print("PASS addresses that were not signed are refused in both directions")

        for message, signature, outcome in (("junk", "junk", "malformed"), (*stranger.snapshot(b_key, [FOUR], 50, 1, t, t + 600, action="revoke"), "unverified"),
                (first[0].replace("100.64.0.2/32", "100.64.0.3/32"), first[1], "unverified"), (*first, "replay")):
            answer = helper.ask(message, signature)
            require(answer["outcome"] == outcome and answer["permitted"] == ["b"], "foreign message was misread or ended the peer")
        helper.process.stdin.write(b"not json\n"); helper.process.stdin.flush()
        require(helper.answer()["outcome"] == "bad-request" and reach("100.64.0.2"), "bad request ended the peer")
        print("PASS foreign messages do not interrupt real traffic")

        _, c_key = key()
        answer = helper.ask(*owner.snapshot(c_key, [FOUR], 1, 1, t, t + 600, peer="c"), peer=1)
        require(answer["outcome"] == "already-taken" and kernel() == [b_key] and reach("100.64.0.2"), "a second peer took the address")
        print("PASS an address in use cannot be given to a second peer")

        run(wg, "set", "wg-lab", "peer", c_key, "allowed-ips", "100.64.0.7/32")
        until(lambda: kernel() == [b_key], 3, "a peer added by hand stayed")
        print("PASS a peer added by hand is removed")

        require(helper.grant(b_key, [OTHER], 2, 1, t, t + 600)["permitted"] == ["b"], "changed address refused")
        require(reach("100.64.0.3") and silent("-I", "wg-lab", "100.64.0.2") and allowed() == [b_key, "100.64.0.3/32"], "old address still works")
        print("PASS a newly signed address replaces the old one")

        require(helper.grant(b_key, [OTHER], 3, 1, t, t + 600, action="revoke")["permitted"] == [] and kernel() == [] and silent("-I", "wg-lab", "100.64.0.3"), "revocation did not end traffic")
        require(helper.ask(*first)["permitted"] == [] and kernel() == [], "a used grant returned")
        print("PASS revocation ends real traffic and a used grant stays used")

        old_key, b_key = b_key, side_b()
        require(helper.grant(b_key, [FOUR], 4, 2, t, t + 600)["permitted"] == ["b"] and reach("100.64.0.2") and kernel() == [b_key], "key rotation failed")
        require(helper.grant(old_key, [FOUR], 5, 3, t, t + 600)["outcome"] == "retired-key" and kernel() == [], "retired key returned")
        print("PASS key rotation works and the retired key stays out")

        t = now()
        end = t + 6
        require(helper.grant(b_key, [FOUR], 6, 2, t, end)["permitted"] == ["b"] and reach("100.64.0.2"), "short lease refused")
        require(time.time() < end, "laboratory too slow for the lease check")
        until(lambda: kernel() == [], end - time.time() + 3, "a lease did not end by itself")
        late = time.time() - end
        require(0 <= late < 2 and silent("-I", "wg-lab", "100.64.0.2"), "a lease ended early or late")
        print(f"PASS a lease ends by itself, {late:.1f} s after its time")

        t = now()
        require(helper.grant(b_key, [FOUR], 7, 2, t, t + 600)["permitted"] == ["b"] and reach("100.64.0.2"), "grant before the crash refused")
        os.kill(helper.worker, signal.SIGKILL)
        until(lambda: kernel() == [], 3, "peers survived a crash of the worker")
        require(helper.answer() == {"stopped": -9} and silent("-I", "wg-lab", "100.64.0.2"), "traffic after a crash")
        helper.end()
        print("PASS the guard removes peers when the worker crashes")

        helper = Helper(str(config))
        require(helper.grant(b_key, [FOUR], 8, 2, t, t + 600)["permitted"] == ["b"] and kernel() == [b_key], "grant after a restart refused")
        helper.process.kill()
        until(lambda: kernel() == [] and gone(helper.worker), 5, "peers survived a crash of the guard")
        helper.end()
        print("PASS the worker removes peers when the guard crashes")

        helper = Helper(str(config))
        last = owner.snapshot(b_key, [FOUR], 9, 2, t, t + 600)
        require(helper.ask(*last)["permitted"] == ["b"], "grant refused")
        os.kill(helper.process.pid, signal.SIGSTOP)
        os.kill(helper.worker, signal.SIGKILL)
        helper.process.kill()
        helper.end()
        require(kernel() == [b_key], "both crashed but the peer is gone, so the next check proves nothing")
        helper = Helper(str(config))
        require(kernel() == [], "a restart kept the peer of a crashed helper")
        require(helper.ask(*last)["outcome"] == "replay" and kernel() == [], "a used grant opened after the crash")
        print("PASS after a crash of both, the next start removes the peer and needs a fresh grant")

        require(helper.grant(b_key, [FOUR], 10, 2, t, t + 600)["permitted"] == ["b"] and kernel() == [b_key], "grant refused")
        helper.process.terminate()
        until(lambda: kernel() == [], 5, "a normal stop left a peer")
        require(helper.answer() == {"stopped": 0}, "helper did not stop cleanly")
        helper.end()
        print("PASS a normal stop removes every peer")

        helper = Helper(str(config))
        require(helper.grant(b_key, [FOUR], 11, 2, t, t + 600)["permitted"] == ["b"] and reach("100.64.0.2"), "grant refused")
        switch.touch()
        answer = helper.grant(b_key, [FOUR], 12, 2, t, t + 600, action="revoke")
        require(answer["broken"] and answer["permitted"] == [], "failed change of the network was not noticed")
        require(run("ip", "link", "show", "wg-lab", check=False).returncode != 0, "interface survived although its peer could not be removed")
        require(helper.grant(b_key, [FOUR], 13, 2, t, t + 600)["permitted"] == [], "grant accepted after a network failure")
        switch.unlink()
        helper.process.terminate(); helper.answer(); helper.end()
        helper = None
        print("PASS if a peer cannot be removed, the interface goes and nothing opens again")
    finally:
        if helper is not None and helper.process.poll() is None:
            helper.process.terminate()
            try:
                helper.process.wait(timeout=5)
            except sp.TimeoutExpired:
                helper.process.kill(); helper.process.wait(timeout=5)
        if child is not None:
            child.kill(); child.wait(timeout=5)
print("PASS laboratory closed")
