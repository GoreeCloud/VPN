# VPN foundation evidence
| Document control | Value |
|---|---|
| Internal document revision | rev.3 |
| External document version | 0.1.0 (planning edition) |
| Last edited | 2026-12-26T14:02:31+00:00 |
| Status | Development evidence; no release or deployment |
| Authority | GoreeCloud founder |
| Location | GoreeCloud/VPN/docs/FOUNDATION.md |

## Reproduce
Build [Codi](https://github.com/GoreeCloud/codi/tree/1f050263a2e5f610f72a16bbd9b139dda830c873) at the exact commit with Rust 1.99.1: cargo +1.99.1 build --release --locked --offline. From VPN checkout run the resulting compiler with test core/policy_test.codi. CI independently builds the pinned compiler. Run scripts/probe-netns.sh as a nonroot Linux user with unprivileged user/network namespaces, iproute2 and kernel WireGuard available. It checks namespace identity and creates/deletes an interface only within the disposable namespace; no host configuration, keys, packets or peers. The probe fails on unavailable capabilities. No tunnel test yet.

## Trust boundary
The pure evaluator returns stable decision reason strings. Only exact matches across realm, subject, device, resource, protocol and port can allow. Expired leases, untrusted context, malformed policy, stale policy and explicit deny fail closed. A future authenticated verifier must supply identity, approval, posture, revocation, current policy and trusted clock; never accept these flags from remote callers. No packet enforcement, signatures, replay protection, clock rollback or authentic Identity integration is claimed. Bounds (1024 rules, 64-byte IDs, one-hour lease) are development decisions, not final service limits. Deny overrides matching valid grants. Nine local cases passed. Do not use as a standalone security boundary.

## Preliminary upstream review
These commits are research references only, not imported dependencies or completed source/security audits.
| Repository | Observed commit | License finding |
|---|---|---|
| NetBird | [5aa4de7](https://github.com/netbirdio/netbird/tree/5aa4de77655d4901cb08bd182e85abf5b0902276) | Root BSD-3-Clause with AGPLv3 management/signal/relay/combined exceptions; proxy also has its own AGPLv3 license. Audit each file and component. |
| Tailscale | [b3c6c81](https://github.com/tailscale/tailscale/tree/b3c6c81757947c70eb17104a2c5403dfbf3580a5) | Root text BSD-3-Clause; exact-ref API reports NOASSERTION, so text and individual file scopes control. |
| Headscale | [69349bd](https://github.com/juanfont/headscale/tree/69349bdcd3f301592a8c364491109876859ac257) | Root BSD-3-Clause per API |
| wireguard-go | [b3bc704](https://github.com/WireGuard/wireguard-go/tree/b3bc704ef0ee21a36298601a9e1e5ff90377ac52) | Root MIT per API |
| Pion ICE | [675f33e](https://github.com/pion/ice/tree/675f33e78785ce81b54ea13c587c23d76fdb17ba) | Root MIT per API |

Codi 0.0.32 stage-0 compiler builds with the pinned Rust toolchain; default Rust 1.85 failed on Vec::pop_if. Codi std.net documents TCP/TLS but no UDP; private local sockets and calling C from Codi are planned. Codi-first remains mandatory; no interim Go implementation selected. Track actual owner gaps; assess upstream architecture, dependencies and exact code before importing. Kernel interface probe passed; WireGuard userspace configuration utility was not available locally. No real encrypted peer test or MIPS qualification yet.

## Encrypted-peer laboratory (development evidence)
The previous interface-only probe is superseded for peer testing by [probe-wireguard-peers.sh](../scripts/probe-wireguard-peers.sh). Run as nonroot, with a locally qualified wg executable (WG=/absolute/path/to/wg), iproute2, iputils-ping, util-linux, Python 3 and user/network namespaces enabled. No automatic download, sudo or system installation. In the local test the Ubuntu noble amd64 wireguard-tools package version 1.0.20210914-1ubuntu4 was downloaded and extracted into a separate workspace; its SHA-256 19790a3203a12791bfaf622ea000780a7558de858766100d52f802079d44c400 matched the local APT package index. wg reported v1.0.20210914; Linux kernel 7.0.0-44-generic. The package copyright identifies GPL-2 tools and separately licensed files. Only used as external test tooling; no package binary or code redistributed or linked into this repository.

Two disposable network namespaces with distinct namespace identities, a veth underlay using RFC 5737 documentation IPv4 addresses, and independent kernel WireGuard interfaces form a closed lab. No default IPv4/IPv6 route, no external peer, host configuration or production connection. Ephemeral keys are generated with wg in a private temporary directory and removed on normal exit and handled signals; no secret key or payload capture is saved or printed. The synthetic UDP echo and bounded in-memory capture are confined to the veth. The child has a finite lifetime. This uses real WireGuard, not a mock, but it is not a product daemon or authenticated enrollment system.

Latest completed strengthened run: 11 checks passed, exit 0. Underlay reachability; no peer denial; wrong peer key denial; bidirectional IPv4 and IPv6; denied unauthorized inner source plus positive control; synthetic UDP echo with WireGuard type-4 data observed in both directions and no plaintext marker in matching underlay frames; nonzero handshake and transfer counters on each peer; peer removal denies traffic; reauthorization restores traffic; isolated interface teardown. No claim of independent cryptographic audit. The underlay payload check is a bounded regression, not proof of absence of every possible leak.

Limits: single machine and direct veth only; no NAT traversal, relay, endpoint roaming, latency/throughput qualification, controller, Codi native platform bridge, signed policies, OS integration, actual production identity or real resource-level packet enforcement. No release or deployment. VPN-001 and VPN-002 remain open. The original statement about wg being unavailable refers to the prior checkpoint; no host installation was made.

## Codi-controlled peer lifecycle laboratory
New original Codi module core/peer_lifecycle.codi and exported native library core/peer_gate.codi. The state machine starts closed and accepts only higher verified revisions, nondecreasing positive key generations and valid bounded leases; revocation, stale revisions and invalid snapshots close it. Rollback of the supplied clock or an actuator-failure notification latches a fault until a separately controlled reset (not implemented). Explicit ticks enforce expiry. Invalid newer verified snapshots consume their revision; unverified data cannot advance it. No persistent state, signature verification, generation-to-public-key binding, trusted wall/monotonic clock or autonomous timer yet. The native library is allowed nothing outside its own memory according to Codi permissions. No production security boundary: authenticated snapshot verification and actual peer/key mapping must precede calls. The earlier resource policy evaluator is separate; this is peer admission, not port-level packet enforcement.

Reproduce with pinned Codi 1f050263a2e5f610f72a16bbd9b139dda830c873 and Rust 1.99.1 as above:
- codi test core/peer_lifecycle_test.codi
- codi build core/peer_gate.codi --library --check-memory -o /path/to/disposable/build
- PYTHONDONTWRITEBYTECODE=1 python3 tests/peer_gate_abi.py /path/to/disposable/build/libpeer_gate.so
- WG=/path/to/qualified/wg scripts/probe-codi-peer-gate.sh /path/to/disposable/build/libpeer_gate.so

Local results: eight new Codi tests, nine prior policy tests and 100 native ABI lifecycle iterations with allocation count restored. The real kernel adapter uses a fixed synthetic fixture, ctypes, prequalified external wg and iproute2; no shell interpolation of keys or arbitrary remote commands. The shell entrypoint requires nonroot and creates disposable user/network namespaces; both peers have no default routes. Keys are generated by wg and passed by stdin, not logged or written to disk; process memory zeroization is not claimed. The actuator removes an old peer before allowing the new one and reads back the peer list; mismatch tears down the fixture interface and latches failure. Normal and exceptional exits tear down the disposable namespaces; no production service or host routes touched.

Nine final integrated checks passed: Codi-driven admission; revocation/replay rejection; fresh authorization; key rotation; old generation denial; explicit expiry tick; simulated actuator fault latch; isolated teardown; Codi allocation balance. The first run failed at rotation because peer reestablishment did not complete; changed the fixture to reset remote peer state and use a bounded three-packet positive probe, then reran successfully. This does not prove the root cause, general key rotation timing, fault recovery, persistent key custody, protection against host compromise or continuous expiry. All time and verifier values in the fixture are synthetic. No new cryptographic algorithms, bundled wg binary, production daemon, public endpoint, live identity or MIPS integration.
