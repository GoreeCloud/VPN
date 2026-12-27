# VPN foundation evidence
| Document control | Value |
|---|---|
| Internal document revision | rev.7 |
| External document version | 0.1.0 (planning edition) |
| Last edited | 2026-12-27T04:55:05+00:00 |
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

## The helper on real WireGuard
[core/helper.codi](../core/helper.codi) is the product helper. See [its page](HELPER.md) for what it does. It needs Codi `74332cfc3d01bae3f748bd42d01ae9306521d1a0`, the first with `std.wireguard` and private sockets, and CI uses exactly that compiler from here on.

Reproduce:
- codi test core/helper_config_test.codi
- codi build core/helper.codi --check-memory -o /path/to/gcvpn-helper
- WG=/path/to/qualified/wg scripts/probe-helper.sh /path/to/gcvpn-helper

The laboratory plays the authority, the app, the service manager and the other device. All 21 checks passed on Linux 7.0.0-44-generic with wireguard-tools 1.0.20210914: unsafe settings and files refused without any change; leftovers of an earlier run removed; only the public key shown; IPv4 and IPv6 traffic with exactly the signed addresses; other addresses refused in both directions; foreign messages, eleven kinds of bad requests and a request that is too long without effect on traffic; sixty requests at the same time; a second helper that does not start; an address in use refused for a second peer; a peer added by hand removed; a changed address; revocation; key rotation; a lease that ends by itself while twelve silent callers hold every place; a crash followed by `close`, and one followed by a restart; a normal stop; an interface that is removed, and one that is replaced; two peers that change at the same moment, twelve times; a change that does not arrive in the network; and the private key in nothing that the helper ever wrote. Eleven helpers were broken on purpose, and the laboratory refused each of them.

It replaces the Python laboratory helper and its 16 checks, which the next section describes for the record.

Limits: one machine, two namespaces and one real peer. One user, because the laboratory has only one; the kernel's check of other users is tested in Codi itself. The service file was only checked by systemd's analysis. The clock was not changed. No NAT, relay, enrollment, performance or power-loss test.

## Admission: from signed text to real traffic (laboratory helper replaced)
core/peer_admission.codi joins the signature check, the vault and the peer lifecycle. It replaces core/peer_gate.codi and its tests, which the next section describes for the record. The library gets text and the time and answers with the list of permitted peers, each with its key and addresses. Codi reports that it can read and write files and nothing else.

Reproduce:
- codi test core/peer_admission_test.codi
- codi build core/peer_admission.codi --library --check-memory -o /path/to/disposable/build
- PYTHONDONTWRITEBYTECODE=1 python3 tests/admission_abi.py /path/to/disposable/build/libpeer_admission.so
- The fourth step, scripts/probe-peer-admission.sh, is replaced by scripts/probe-helper.sh above.

The first three run in CI. The last one needs unprivileged user namespaces and kernel WireGuard, and was run locally on Linux 7.0.0-44-generic with wireguard-tools 1.0.20210914. All 16 checks passed: leftover peers removed at the start; IPv4 and IPv6 traffic with exactly the signed addresses; other addresses refused in both directions; foreign messages without effect on traffic; an address in use refused for a second peer; a peer added by hand removed; a changed address; revocation; key rotation; a lease that ends by itself; crashes of the helper, of its guard and of both; a normal stop; and a network change that fails. Three copies of the helper were broken on purpose, one without its timer, one without its guard and one without the cleanup at the start. The laboratory refused each of them.

Limits: one machine, two namespaces and one real peer. The endpoint of a peer comes from the setup and is not signed. The laboratory helper is not a product and has no local interface. No NAT, relay, enrollment, performance or power-loss test.

## Codi-controlled peer lifecycle laboratory (replaced)
New original Codi module core/peer_lifecycle.codi and exported native library core/peer_gate.codi. The state machine starts closed and accepts only higher verified revisions, nondecreasing positive key generations and valid bounded leases; revocation, stale revisions and invalid snapshots close it. Rollback of the supplied clock or an actuator-failure notification latches a fault until a separately controlled reset (not implemented). Explicit ticks enforce expiry. Invalid newer verified snapshots consume their revision; unverified data cannot advance it. No persistent state, signature verification, generation-to-public-key binding, trusted wall/monotonic clock or autonomous timer yet. The native library is allowed nothing outside its own memory according to Codi permissions. No production security boundary: authenticated snapshot verification and actual peer/key mapping must precede calls. The earlier resource policy evaluator is separate; this is peer admission, not port-level packet enforcement.

Reproduce with pinned Codi 1f050263a2e5f610f72a16bbd9b139dda830c873 and Rust 1.99.1 as above:
- codi test core/peer_lifecycle_test.codi
- codi build core/peer_gate.codi --library --check-memory -o /path/to/disposable/build
- PYTHONDONTWRITEBYTECODE=1 python3 tests/peer_gate_abi.py /path/to/disposable/build/libpeer_gate.so
- WG=/path/to/qualified/wg scripts/probe-codi-peer-gate.sh /path/to/disposable/build/libpeer_gate.so

Local results: eight new Codi tests, nine prior policy tests and 100 native ABI lifecycle iterations with allocation count restored. The real kernel adapter uses a fixed synthetic fixture, ctypes, prequalified external wg and iproute2; no shell interpolation of keys or arbitrary remote commands. The shell entrypoint requires nonroot and creates disposable user/network namespaces; both peers have no default routes. Keys are generated by wg and passed by stdin, not logged or written to disk; process memory zeroization is not claimed. The actuator removes an old peer before allowing the new one and reads back the peer list; mismatch tears down the fixture interface and latches failure. Normal and exceptional exits tear down the disposable namespaces; no production service or host routes touched.

Nine final integrated checks passed: Codi-driven admission; revocation/replay rejection; fresh authorization; key rotation; old generation denial; explicit expiry tick; simulated actuator fault latch; isolated teardown; Codi allocation balance. The first run failed at rotation because peer reestablishment did not complete; changed the fixture to reset remote peer state and use a bounded three-packet positive probe, then reran successfully. This does not prove the root cause, general key rotation timing, fault recovery, persistent key custody, protection against host compromise or continuous expiry. All time and verifier values in the fixture are synthetic. No new cryptographic algorithms, bundled wg binary, production daemon, public endpoint, live identity or MIPS integration.

## Signed addresses, clock handling and recovery
This section replaces the parts of the next one that describe the first signed format, the stored clock and the number of tests.

Format 2 starts with gcvpn-peer-snapshot-v2 and adds one line after the WireGuard key: one to four peer addresses, joined by commas, in ascending byte order. An IPv4 address is written without leading zeros and ends in /32. It lies in 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or 100.64.0.0/10 and does not end in 0 or 255. An IPv6 address is written as eight groups of four lowercase hexadecimal digits, lies in fd00::/8 and ends in /128. Nothing else is signed or accepted.

The vault stores the current time only when it returns grant or revoked. Clock rollback below that time still latches a durable fault. A recovery message starts with gcvpn-clock-recovery-v1, followed by the scope, a new revision, the issue time and the expiry, at most one hour apart. The vault accepts it only from the pinned authority, only while a fault is latched, and only once. It sets the stored time to the current time and keeps the peer closed until a fresh grant.

Ten signature test groups and 17 process checks passed locally with the compiler named above. The clock case that locked out the first version is one of them. Limits: a clock that was ahead within an accepted lease can still latch a fault when it is corrected, and then needs the recovery message. Custody and rotation of the signing key are not designed yet. The signed addresses are not applied to a kernel interface yet.

## Signed snapshot and persistent revision vault laboratory

The original Codi modules core/signed_snapshot.codi and core/revision_vault.codi use the pinned Codi standard library for Ed25519 verification (system OpenSSL), canonical base64, hashing and SQLite. No custom cryptography. The signed byte string starts with the fixed domain gcvpn-peer-snapshot-v1 followed by newline-separated realm, recipient, peer, enrollment epoch, canonical WireGuard public key, decimal revision, generation, issue time, expiry and grant/revoke action with a final newline. Identifiers are bounded lowercase ASCII/digit/hyphen/underscore. Revisions and generations positive; time nonnegative, lease at most 3600 seconds; the peer key is canonical 32-byte base64 and not all zero. This validates encoding, not proof of possession or all X25519 low-order points; actual kernel and enrollment qualification are required. Locally pinned Ed25519 authority and expected scope are never selected from received snapshots. The verifier signs no production data and does not trust a supplied verified flag.

Explicit provisioning pins scope and authority fingerprint in a SQLite singleton row and creates a generation/key-history table. Consumption of a valid signature and correctly scoped snapshot is transactional: reject stale revisions; consume newer authenticated revisions even when time or generation checks deny them; enforce exclusive expiry, future issue rejection, nondecreasing generation, same-generation key binding and no reuse of retired keys at higher generation. A backward supplied clock latches durable fault. The vault does not persist an active grant: callers must start closed, obtain a fresh grant, and only admit the exact verified key after successful commit. Missing store refuses without recreating; corrupt or unprovisioned files error; symlink path rejected. Provision only inside a trusted private directory by a single authorized owner; this does not eliminate path TOCTOU under adversarial local file replacement. No automatic reset, no rollback-resistant hardware anchor, no recovery after arbitrary database restore or deletion, no generation proof of possession, clock source, autonomous timer, authority rotation, resource-level enforcement, integration with actual kernel actuator, production storage or MIPS claim. A compromised signer or local storage can invalidate these guarantees. Persistent state is a local development exception pending storage and recovery qualification; never sync it through Open Sync. An authenticated stale or invalid grant must never open the interface; production caller must also enforce denial and tear down on uncertain results.

Reproduce with Codi 1f050263a2e5f610f72a16bbd9b139dda830c873 and Rust 1.99.1:
- codi test core/signed_snapshot_test.codi
- codi build core/vault_fixture.codi -o /path/to/disposable/vault-fixture
- python3 tests/revision_vault_process.py /path/to/disposable/vault-fixture

Five new Codi unit test groups passed (valid and wrong signer, wrong purpose and short signatures, every signed field mutation, valid signature with wrong scope, malformed canonical input and wrong algorithm). The final 13 process-level checks passed twice: missing-store refusal without creation; explicit provisioning and duplicate refusal; replay after restart; signed revision tampering; generation-to-key binding, rotation and retired-key denial; persistent revocation; expired snapshot; durable clock fault; concurrent duplicate yields one grant and one replay; alternate pinned authority rejection; genuinely signed snapshot against corrupt, symlinked and unprovisioned files. The fixture generates only temporary synthetic Ed25519 signing keys through OpenSSL CLI in a private temporary folder, signs canonical bytes outside Codi, and runs a fresh Codi executable per decision. Synthetic WireGuard keys are encoding test fixtures only. No key/payload printed or published. Does not claim an independent cryptographic implementation, durability under power loss, hostile filesystem rollback, or real traffic enforcement. Nine prior policy and eight lifecycle tests passed in the same session. Local compiler visibility error on direct DER access fixed by hashing canonical public PEM; fixture argument permission error fixed with explicit env permission. Hosted CI now includes the five signature groups and thirteen process checks.
