#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Laboratory network helper. It sets what Codi wants and nothing else.

Not a product: it runs only inside the disposable namespaces of admission_lab.py,
reads requests from its parent through a pipe and has no local interface.

Two processes: a guard and a worker. The worker removes every peer when it starts
and when it stops. If the worker dies, the guard removes them. If the guard dies,
the worker stops. If both die at once, the next start removes what is left.
"""
import ctypes
import ipaddress
import json
import os
import select
import signal
import subprocess as sp
import sys
import time
from admission import CodiError, Peers, require

def command(*args, check=True):
    result = sp.run(args, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE, timeout=5)
    # Arguments and output can name keys, so they stay out of every message.
    require(not check or result.returncode == 0, "network command failed")
    return result

class Network:
    def __init__(self, wg, name, endpoints):
        self.wg, self.name, self.endpoints = wg, name, endpoints
    def current(self):
        peers = {}
        for row in command(self.wg, "show", self.name, "allowed-ips").stdout.decode("ascii").splitlines():
            key, addresses = row.split("\t")
            peers[key] = frozenset(() if addresses == "(none)" else map(ipaddress.ip_network, addresses.split()))
        return peers
    def set(self, wanted):
        """wanted: key -> (peer name, text of addresses). Old peers go first."""
        goal = {k: frozenset(map(ipaddress.ip_network, a.split(","))) for k, (_, a) in wanted.items()}
        now = self.current()
        for key in now:
            if now[key] != goal.get(key):
                command(self.wg, "set", self.name, "peer", key, "remove")
        for key in goal:
            if now.get(key) != goal[key]:
                name, addresses = wanted[key]
                command(self.wg, "set", self.name, "peer", key, "allowed-ips", addresses, "endpoint", self.endpoints[name])
        require(self.current() == goal, "network does not match what was asked")
    def shut(self):
        """Removes every peer. If that is not certain, removes the interface."""
        try:
            self.set({})
        except Exception:
            command("ip", "link", "del", self.name, check=False)

def worker(config):
    ctypes.CDLL(None).prctl(1, signal.SIGTERM)  # stop when the guard dies
    require(os.getppid() == int(os.environ["GUARD"]), "guard is gone")
    def stop(*_):
        raise SystemExit(0)
    signal.signal(signal.SIGTERM, stop)
    network = Network(config["wg"], config["interface"], {p["peer"]: p["endpoint"] for p in config["peers"]})
    peers = Peers(config["library"])
    broken = False
    try:
        network.set({})
        for p in config["peers"]:
            peers.add(p["vault"], config["realm"], config["recipient"], p["peer"], p["epoch"], config["authority"])
        def settle():
            nonlocal broken
            peers.tick(int(time.time()))
            if broken:
                return
            rows = [r.split(" ") for r in peers.wanted().splitlines()]
            try:
                network.set({key: (name, addresses) for name, key, addresses in rows})
            except Exception:
                broken = True
                peers.failed(int(time.time()))
                network.shut()
        print(json.dumps({"ready": True, "worker": os.getpid()}), flush=True)
        waiting = b""
        while True:
            # Wake when the next lease ends, and at least every second: the clock
            # may have changed, or somebody may have added a peer by hand.
            end = peers.next_end()
            pause = max(0.0, min(1.0, end - time.time())) if end else 1.0
            ready, _, _ = select.select([0], [], [], pause)
            settle()
            if not ready:
                continue
            data = os.read(0, 65536)
            if not data:
                return
            waiting += data
            require(len(waiting) <= 65536, "request too long")
            while b"\n" in waiting:
                line, waiting = waiting.split(b"\n", 1)
                try:
                    r = json.loads(line)
                    action = peers.recover if r.get("recover") else peers.receive
                    action(int(r["peer"]), str(r["message"]), str(r["signature"]), int(time.time()))
                    outcome = peers.outcome(int(r["peer"]))
                except (ValueError, KeyError, TypeError, AttributeError, CodiError):
                    outcome = "bad-request"
                settle()
                print(json.dumps({"outcome": outcome, "permitted": [row.split(" ")[0] for row in peers.wanted().splitlines()], "broken": broken}), flush=True)
    finally:
        network.shut()
        peers.close()

def guard(config):
    network = Network(config["wg"], config["interface"], {})
    child = sp.Popen([sys.executable, *sys.argv, "worker"], env={**os.environ, "GUARD": str(os.getpid())})
    signal.signal(signal.SIGTERM, lambda *_: child.terminate())
    try:
        child.wait()
    finally:
        network.shut()
    print(json.dumps({"stopped": child.returncode}), flush=True)

if __name__ == "__main__":
    require(os.readlink("/proc/self/ns/net") != os.environ["VPN_PARENT_NS"], "refusing the network of the host")
    require(os.readlink("/proc/self/ns/user") != os.environ["VPN_PARENT_USERNS"], "refusing the users of the host")
    with open(sys.argv[1], encoding="utf-8") as f:
        settings = json.load(f)
    (worker if sys.argv[-1] == "worker" else guard)(settings)
