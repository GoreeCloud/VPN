#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Fixed synthetic fixture, not a production privileged helper or IPC endpoint."""
import ctypes as c
import os
from pathlib import Path
import subprocess as sp
import sys
import time

def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)

def run(*args, data=None, allow_failure=False):
    # Never include command arguments, key material, or subprocess stderr in errors.
    result = sp.run(args, input=data, stdout=sp.PIPE, stderr=sp.PIPE, timeout=8)
    if not allow_failure:
        require(result.returncode == 0, "isolated laboratory command failed")
    return result

class Gate:
    def __init__(self, lib):
        self.lib = lib
        self.handle = c.c_void_p()
        H, I, B, P = c.c_void_p, c.c_int64, c.c_bool, c.POINTER
        self.bind("new", [P(H), H])
        self.bind("apply", [H, I, I, I, I, I, B, B, P(B), H])
        self.bind("tick", [H, I, P(B), H])
        self.bind("failed", [H, I, H])
        self.bind("revision", [H, P(I), H])
        self.bind("generation", [H, P(I), H])
        self.bind("faulted", [H, P(B), H])
        self.bind("free", [H], None)
        require(self.new(c.byref(self.handle), None) == 0 and self.handle.value, "gate init failed")

    def bind(self, name, args, result=c.c_int):
        f = getattr(self.lib, "peer_gate_gate_" + name)
        f.argtypes, f.restype = args, result
        setattr(self, name, f)

    def decision(self, name, *args):
        result = c.c_bool(False)
        status = getattr(self, name)(self.handle, *args, c.byref(result), None)
        require(status == 0, "Codi ABI error: fail closed")
        return result.value

    def close(self):
        self.free(self.handle)
        self.handle = c.c_void_p()

def main():
    require(len(sys.argv) == 3, "internal laboratory invocation only")
    require(os.getuid() == 0 and os.environ.get("VPN_PARENT_UID") not in ("", "0", None),
            "requires non-root caller inside mapped user namespace")
    own = os.readlink("/proc/self/ns/net")
    require(own != os.environ.get("VPN_PARENT_NS"), "refusing parent namespace")
    require(os.readlink("/proc/self/ns/user") != os.environ.get("VPN_PARENT_USERNS"),
            "refusing parent user namespace")
    wg = str(Path(sys.argv[1]).resolve(strict=True))
    lib = c.CDLL(str(Path(sys.argv[2]).resolve(strict=True)))
    lib.peer_gate_blocks.argtypes = []
    lib.peer_gate_blocks.restype = c.c_int64
    baseline = lib.peer_gate_blocks()
    gate = Gate(lib)
    child = None
    try:
        child = sp.Popen(["unshare", "-n", "--", "sleep", "90"],
                          stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
        for _ in range(50):
            require(child.poll() is None, "child namespace exited")
            other = os.readlink(f"/proc/{child.pid}/ns/net")
            if other != own:
                break
            time.sleep(.1)
        require(other not in (own, os.environ["VPN_PARENT_NS"]), "namespace separation failed")
        def b(*args, **kwargs):
            return run("nsenter", "-t", str(child.pid), "-n", "--", *args, **kwargs)
        run("ip", "link", "set", "lo", "up")
        b("ip", "link", "set", "lo", "up")
        run("ip", "link", "add", "lab-a", "type", "veth", "peer", "name", "lab-b")
        run("ip", "link", "set", "lab-b", "netns", str(child.pid))
        for cmd, iface, addr in ((run, "lab-a", "192.0.2.1/30"), (b, "lab-b", "192.0.2.2/30")):
            cmd("ip", "addr", "add", addr, "dev", iface)
            cmd("ip", "link", "set", iface, "up")
            for family in ("-4", "-6"):
                require(not cmd("ip", family, "route", "show", "default").stdout, "unexpected default route")
        for cmd, addr in ((run, "198.51.100.1/30"), (b, "198.51.100.2/30")):
            cmd("ip", "link", "add", "wg-lab", "type", "wireguard")
            cmd("ip", "addr", "add", addr, "dev", "wg-lab")
        def make_key():
            private = run(wg, "genkey").stdout
            public = run(wg, "pubkey", data=private).stdout.decode("ascii").strip()
            return private, public
        ka, a = make_key()
        kb, key = make_key()
        run(wg, "set", "wg-lab", "private-key", "/dev/stdin", "listen-port", "51820", data=ka)
        b(wg, "set", "wg-lab", "private-key", "/dev/stdin", "listen-port", "51820", data=kb)
        del ka, kb
        b(wg, "set", "wg-lab", "peer", a, "allowed-ips", "198.51.100.1/32",
          "endpoint", "192.0.2.1:51820")
        run("ip", "link", "set", "wg-lab", "up")
        b("ip", "link", "set", "wg-lab", "up")
        current = None
        def reconcile(allowed, desired_key):
            nonlocal current
            # Remove old authorization before a new key is admitted.
            if current is not None and (not allowed or current != desired_key):
                run(wg, "set", "wg-lab", "peer", current, "remove")
                current = None
            if allowed and current is None:
                run(wg, "set", "wg-lab", "peer", desired_key, "allowed-ips",
                    "198.51.100.2/32", "endpoint", "192.0.2.2:51820")
                current = desired_key
            observed = run(wg, "show", "wg-lab", "peers").stdout.decode("ascii").split()
            require(observed == ([desired_key] if allowed else []), "kernel peer reconciliation mismatch")
        def ping(expected):
            r = run("ping", "-I", "wg-lab", "-c", "3" if expected else "1", "-W", "2", "198.51.100.2", allow_failure=True)
            require((r.returncode == 0) == expected, "packet result disagreed with gate")
        def apply(rev, gen, now, verified, authorized, expected, desired_key, expires=100):
            try:
                ok = gate.decision("apply", rev, gen, 10, expires, now, verified, authorized)
                require(ok == expected, "Codi gate decision mismatch")
                reconcile(ok, desired_key)
                ping(expected)
            except BaseException:
                # On uncertainty, tear down this disposable interface; never retry a grant.
                run("ip", "link", "del", "wg-lab", allow_failure=True)
                gate.failed(gate.handle, now, None)
                raise
        apply(1, 1, 10, True, True, True, key)
        print("PASS Codi grant reaches real kernel and permits traffic")
        apply(2, 1, 11, True, False, False, key)
        apply(1, 1, 12, True, True, False, key)
        print("PASS revocation and replay deny real traffic")
        apply(3, 1, 13, True, True, True, key)
        print("PASS fresh authorization restores traffic")
        # Replace peer B private key; old kernel peer on A is removed first.
        reconcile(False, key)
        kc, next_key = make_key()
        b(wg, "set", "wg-lab", "peer", a, "remove")
        b(wg, "set", "wg-lab", "private-key", "/dev/stdin", data=kc)
        del kc
        b(wg, "set", "wg-lab", "peer", a, "allowed-ips", "198.51.100.1/32",
          "endpoint", "192.0.2.1:51820")
        apply(4, 2, 14, True, True, True, next_key)
        print("PASS key generation rotation replaces peer and restores traffic")
        apply(5, 1, 15, True, True, False, key)
        print("PASS old key generation cannot reopen real traffic")
        apply(6, 2, 16, True, True, True, next_key)
        reconcile(gate.decision("tick", 100), next_key)
        ping(False)
        print("PASS explicit lease tick expires kernel authorization")
        apply(7, 2, 101, True, True, True, next_key, expires=200)
        require(gate.failed(gate.handle, 102, None) == 0, "fault update failed")
        reconcile(False, next_key)
        ping(False)
        apply(8, 2, 103, True, True, False, next_key, expires=200)
        print("PASS actuator fault latch prevents fresh grant")
        run("ip", "link", "del", "wg-lab")
        b("ip", "link", "del", "wg-lab")
        run("ip", "link", "del", "lab-a")
        print("PASS isolated kernel cleanup")
    finally:
        if child is not None:
            child.terminate()
            try:
                child.wait(timeout=3)
            except sp.TimeoutExpired:
                child.kill()
                child.wait(timeout=3)
        gate.close()
    require(lib.peer_gate_blocks() == baseline, "Codi memory allocation count differs")
    print("PASS Codi handle released with allocation count restored")

if __name__ == "__main__":
    main()
