#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""How fast is WireGuard when gcvpn-helper has set it up? Inside disposable namespaces only.

Three ways between the same two namespaces take turns, so whatever else the
computer does falls on all of them: the bare connection, WireGuard set up with
`wg`, and WireGuard set up by the helper. Python sends and receives, so the bare
connection shows what this program can do at most. Nothing here passes or fails.
Usage: speed.py WG HELPER [rounds] [seconds]
"""
import json
import os
from pathlib import Path
import signal
import socket
import statistics
import subprocess as sp
import sys
import tempfile
import time
from admission import Signer, require

NAME, PLAIN = "gcvpn-lab", "wg-plain"

# The other side does what it is told, one line after another.
def other():
    for line in sys.stdin:
        r = json.loads(line)
        if r["do"] == "receive":
            with socket.create_server((r["at"], 9000)) as l:
                print("ready", flush=True)
                c, _ = l.accept()
                with c:
                    print(json.dumps(take(c)), flush=True)
        elif r["do"] == "send":
            with socket.create_connection((r["to"], 9000), timeout=10) as c:
                give(c, r["seconds"])
        elif r["do"] == "echo":
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.bind((r["at"], 9001)); s.settimeout(r["seconds"])
                print("ready", flush=True)
                try:
                    while True:
                        data, who = s.recvfrom(2048)
                        if data == b"end":
                            break
                        s.sendto(data, who)
                except TimeoutError:
                    pass
def take(c):
    room = bytearray(1 << 20); total = 0; start = None
    while n := c.recv_into(room):
        start = start or time.monotonic(); total += n
    return total * 8 / (time.monotonic() - start) / 1e9
def give(c, seconds):
    data = bytes(1 << 20); end = time.monotonic() + seconds
    while time.monotonic() < end:
        c.sendall(data)
if sys.argv[1:] == ["other"]:
    other(); sys.exit()

def run(*args, data=None, check=True):
    result = sp.run(args, input=data, stdout=sp.PIPE, stderr=sp.PIPE, timeout=15)
    require(not check or result.returncode == 0, "laboratory command failed")
    return result
require(os.getuid() == 0 and os.environ.get("VPN_PARENT_UID") not in ("", "0", None), "requires a normal user inside a user namespace")
own = os.readlink("/proc/self/ns/net")
require(own != os.environ["VPN_PARENT_NS"] and os.readlink("/proc/self/ns/user") != os.environ["VPN_PARENT_USERNS"], "refusing the host's namespaces")
wg, program = (str(Path(p).resolve(strict=True)) for p in sys.argv[1:3])
ROUNDS, SECONDS = (int(sys.argv[3]) if len(sys.argv) > 3 else 9), (float(sys.argv[4]) if len(sys.argv) > 4 else 2)
def key():
    private = run(wg, "genkey").stdout
    return private, run(wg, "pubkey", data=private).stdout.decode("ascii").strip()
def middle(l, unit, digits=2):
    l = sorted(l); return f"{statistics.median(l):.{digits}f} {unit} ({l[0]:.{digits}f} to {l[-1]:.{digits}f})"

child = helper = far = None
with tempfile.TemporaryDirectory(prefix="gcvpn-speed-") as tmp:
    tmp = Path(tmp); tmp.chmod(0o700)
    try:
        child = sp.Popen(["unshare", "-n", "--", "sleep", "900"], stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
        while os.readlink(f"/proc/{child.pid}/ns/net") == own:
            time.sleep(.01)
        inside = ["nsenter", "-t", str(child.pid), "-n", "--"]
        def b(*args, **more):
            return run(*inside, *args, **more)
        run("ip", "link", "set", "lo", "up"); b("ip", "link", "set", "lo", "up")
        run("ip", "link", "add", "lab-a", "type", "veth", "peer", "name", "lab-b"); run("ip", "link", "set", "lab-b", "netns", str(child.pid))
        for side, name, address in ((run, "lab-a", "192.0.2.1/30"), (b, "lab-b", "192.0.2.2/30")):
            side("ip", "addr", "add", address, "dev", name); side("ip", "link", "set", name, "up")
        # Plain WireGuard, set up with `wg`.
        (pa, ka), (pb, kb) = key(), key()
        for side, private, peer, mine, theirs, place in ((run, pa, kb, "10.98.0.1/24", "10.98.0.2/32", "192.0.2.2:51821"), (b, pb, ka, "10.98.0.2/24", "10.98.0.1/32", "192.0.2.1:51821")):
            side("ip", "link", "add", PLAIN, "type", "wireguard"); side("ip", "addr", "add", mine, "dev", PLAIN)
            side(wg, "set", PLAIN, "private-key", "/dev/stdin", "listen-port", "51821", "peer", peer, "allowed-ips", theirs, "endpoint", place, data=private); side("ip", "link", "set", PLAIN, "up")
        # The same through the helper.
        owner = Signer(tmp); place = tmp / "helper.sock"; config = tmp / "settings.json"
        names = ["b"] + [f"p{i}" for i in range(63)]
        config.write_text(json.dumps({"interface": NAME, "port": 51820, "addresses": ["100.64.0.1/16"], "socket": str(place), "users": [], "state": str(tmp / "state"), "realm": "lab", "device": "a", "authority": owner.public,
            "peers": [{"name": n, "epoch": "epoch-one", "endpoint": "192.0.2.2:51820"} for n in names]})); config.chmod(0o600)
        run(program, "provision", str(config))
        helper = sp.Popen([program, "run", str(config)], stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.DEVNULL)
        require(helper.stdout.readline() == b"ready\n", "the helper did not start")
        def ask(what, **more):
            with socket.socket(socket.AF_UNIX) as s:
                s.settimeout(10); s.connect(str(place)); s.sendall(json.dumps({"do": what, **more}).encode() + b"\n"); out = b""
                while piece := s.recv(65536):
                    out += piece
                return json.loads(out)
        def send(signed, peer="b"):
            answer = ask("receive", peer=peer, message=signed[0], signature=signed[1]); require(answer.get("outcome") in ("grant", "revoked"), f"refused: {answer}")
        private, public = key(); b("ip", "link", "add", "wg-lab", "type", "wireguard"); b("ip", "addr", "add", "100.64.0.2/16", "dev", "wg-lab")
        b(wg, "set", "wg-lab", "private-key", "/dev/stdin", "listen-port", "51820", "peer", ask("status")["public_key"], "allowed-ips", "100.64.0.1/32", "endpoint", "192.0.2.1:51820", data=private); b("ip", "link", "set", "wg-lab", "up")
        t = int(time.time()); send(owner.snapshot(public, ["100.64.0.2/32"], 1, 1, t, t + 3600))

        far = sp.Popen([*inside, sys.executable, "-u", __file__, "other"], stdin=sp.PIPE, stdout=sp.PIPE, text=True)
        def tell(**r):
            far.stdin.write(json.dumps(r) + "\n"); far.stdin.flush()
        def there():
            tell(do="receive", at=theirs); require(far.stdout.readline() == "ready\n", "the other side is gone")
            with socket.create_connection((theirs, 9000), timeout=10) as c:
                give(c, SECONDS)
            return json.loads(far.stdout.readline())
        def back():
            with socket.create_server((mine, 9000)) as l:
                l.settimeout(10); tell(do="send", to=mine, seconds=SECONDS); c, _ = l.accept()
                with c:
                    return take(c)
        def turns():
            tell(do="echo", at=theirs, seconds=10); require(far.stdout.readline() == "ready\n", "the other side is gone"); out = []
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(5); s.connect((theirs, 9001))
                for _ in range(1000):
                    start = time.perf_counter(); s.send(b"x" * 64); s.recv(2048); out.append((time.perf_counter() - start) * 1e6)
                s.send(b"end")
            return statistics.median(out)
        ways = {"bare connection": ("192.0.2.1", "192.0.2.2"), "plain WireGuard": ("10.98.0.1", "10.98.0.2"), "the helper": ("100.64.0.1", "100.64.0.2")}
        found = {w: ([], [], []) for w in ways}; load = os.getloadavg()[0]
        for n in range(ROUNDS + 1):
            order = list(ways); order = order[n % 3:] + order[:n % 3]
            for w in order:
                mine, theirs = ways[w]; got = there(), back(), turns()
                if n:  # The first round only warms up.
                    for l, x in zip(found[w], got):
                        l.append(x)
        print(f"{ROUNDS} rounds of {SECONDS:g} s for each way and direction. Load before {load:.1f}, after {os.getloadavg()[0]:.1f}, {os.cpu_count()} processors.")
        for w, (to, fro, turn) in found.items():
            print(f"{w}: there {middle(to, 'Gbit/s')}, back {middle(fro, 'Gbit/s')}, one turn {middle(turn, 'us', 0)}")
        for i, what in enumerate(("there", "back", "one turn")):
            # Neighbors in time are compared, so slow moments count for both.
            print(f"the helper next to plain WireGuard, {what}: {middle([h / p * 100 for h, p in zip(found['the helper'][i], found['plain WireGuard'][i])], '%', 0)}")

        # What the helper itself costs.
        times = []
        for _ in range(300):
            start = time.perf_counter(); ask("status"); times.append((time.perf_counter() - start) * 1e3)
        print(f"asking for the status: {middle(times, 'ms')}")
        signed = [(owner.snapshot(public, ["100.64.0.2/32"], 2 * i + 2, 1, t, t + 3600, action="revoke"), owner.snapshot(public, ["100.64.0.2/32"], 2 * i + 3, 1, t, t + 3600)) for i in range(20)]; decided, first = [], []
        mine, theirs = ways["the helper"]; tell(do="echo", at=theirs, seconds=60); far.stdout.readline()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((theirs, 9001))
            for end, begin in signed:
                send(end); s.settimeout(.2)
                try:  # Late answers of the round before must not count for this one.
                    while True:
                        s.recv(99)
                except OSError:
                    pass
                start = time.perf_counter(); send(begin); decided.append((time.perf_counter() - start) * 1e3); s.settimeout(.05)
                while True:
                    try:
                        s.send(b"x"); s.recv(99); break
                    except OSError:
                        require(time.perf_counter() - start < 30, "no traffic after a grant")
                first.append((time.perf_counter() - start) * 1e3)
            s.send(b"end")
        print(f"a signed permission is decided and set: {middle(decided, 'ms', 1)}"); print(f"until the first answer comes through: {middle(first, 'ms', 1)}")
        def cost(seconds):
            read = lambda: sum(map(int, Path(f"/proc/{helper.pid}/stat").read_text().rsplit(")", 1)[1].split()[11:13])) / os.sysconf("SC_CLK_TCK")
            before = read(); time.sleep(seconds); used = (read() - before) / seconds * 100
            return used, int(next(l for l in Path(f"/proc/{helper.pid}/status").read_text().splitlines() if l.startswith("VmRSS")).split()[1]) / 1024
        print("at rest with one peer: %.2f %% of one processor, %.1f MiB of memory" % cost(20))
        for i, n in enumerate(names[1:]):
            send(owner.snapshot(key()[1], [f"100.64.1.{i + 1}/32"], 1, 1, t, t + 3600, peer=n), peer=n)
        print("at rest with 64 peers: %.2f %% of one processor, %.1f MiB of memory" % cost(20))
    finally:
        for p in (far, helper, child):
            if p and p.poll() is None:
                p.kill(); p.wait()
