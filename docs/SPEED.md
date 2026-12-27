# Speed

| Document control | Value |
|---|---|
| Internal document revision | rev.1 |
| External document version | 0.1.0 (planning edition) |
| Last edited | 2026-12-27T05:33:01+00:00 |
| Status | First measurement; no promise |
| Authority | GoreeCloud founder |
| Location | `GoreeCloud/VPN/docs/SPEED.md` |

Linux itself encrypts and moves the data. The [helper](HELPER.md) only sets up WireGuard and looks at it twice a second, so the speed should be that of WireGuard. This page checks that.

## How it is measured
[scripts/measure-speed.sh](../scripts/measure-speed.sh) makes two networks on one computer, and three ways between them: the bare connection, WireGuard set up with `wg`, and WireGuard set up by the helper. They take turns, so other work of the computer falls on all of them. In each round it sends as much as it can for one or two seconds in each direction, over one TCP connection, and then passes a small packet there and back 1,000 times. The first round does not count. The numbers are the middle of all rounds, with the lowest and the highest behind it.

Both ends are on one computer, so it does the work of two. Two computers with a cable between them reach more, until the cable is the limit. Over the internet, the line is almost always slower than all of this.

## Results
**GitHub's machine,** December 27, 2026: AMD EPYC 7763, 4 processors, nothing else to do. Five rounds of one second, source `fb1acea`, [the run](https://github.com/GoreeCloud/VPN/actions/runs/52061672207).

| Way | There | Back | A small packet, there and back |
|---|---|---|---|
| Bare connection | 50.3 Gbit/s (49.2 to 50.7) | 52.0 Gbit/s (51.5 to 52.6) | 32 us |
| Plain WireGuard | 1.52 Gbit/s (1.51 to 1.53) | 1.58 Gbit/s (1.57 to 1.58) | 111 us (110 to 117) |
| WireGuard by the helper | 1.56 Gbit/s (1.56 to 1.58) | 1.57 Gbit/s (1.57 to 1.58) | 113 us (112 to 115) |
| The helper next to plain WireGuard | 102 % (102 to 104) | 100 % (99 to 100) | 101 % (96 to 103) |

What the helper itself costs there:

| | |
|---|---|
| A signed permission is checked, kept and set | 2.8 ms (2.2 to 5.0) |
| From the permission to the first answer of the other device | 3.3 ms (2.8 to 5.6) |
| Asking for the status | 0.25 ms |
| At rest with one peer | 0.05 % of one processor, 13.4 MiB of memory |
| At rest with 64 peers | 0.25 % of one processor, 13.9 MiB of memory |

**The home server** was busy with other work during a first try, and the numbers of all WireGuard ways jumped between 0.04 and 1.9 Gbit/s. They are not used. A measurement in a quiet hour is still open.

## What it means
The helper costs no speed that can be seen. The differences are as small as those between two rounds of the same way. Taking a permission away or giving it works in a few milliseconds, and at rest the helper needs almost nothing.

## Limits
One computer, one connection at a time, and no real network with delay and loss. Sending from a phone is another matter, and so is its battery. No relay exists yet.
