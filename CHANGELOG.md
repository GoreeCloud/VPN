# Changelog

| Document control | Value |
|---|---|
| Internal document revision | rev.6 |
| External document version | 0.1.0 (planning edition) |
| Last edited | 2026-12-26T17:02:26+00:00 |
| Status | Development foundation; no live VPN verified |
| Authority | GoreeCloud founder |
| Location | `GoreeCloud/VPN/CHANGELOG.md` |

## Signed addresses and safe clock handling — 2026-12-26
Closes findings F1 and F2 of the threat model. The signed snapshot has a second format that includes the exact private addresses of the peer; signatures of the first format are refused. The stored time moves only when a snapshot is accepted, so a wrong clock can no longer lock a peer out through a refused one. A latched clock fault can be cleared once by a separate message signed by the authority, which grants nothing by itself. Ten signature test groups and 17 process checks passed. A vault of the earlier development format keeps working; its signer must use the new format. No release.

## Signed authorization and revision vault — 2026-12-26
Ed25519 canonical peer snapshots, persistent revision and retired-key checks, durable clock fault and explicit provisioning. Five new Codi test groups and 13 process checks passed twice for final fixture. No production verifier/actuator integration or release.

## Codi-controlled peer lifecycle — 2026-12-26
Native Codi gate, eight lifecycle tests, 100 ABI iterations and nine real isolated integration checks. Explicit expiry, revision and key generation checks, fail-closed fault latch. No deployed daemon or production identity.

## Encrypted peer laboratory — 2026-12-26
Eleven real kernel WireGuard lab checks passed for IPv4/IPv6, wrong/missing/removed peer denial, unauthorized source denial, synthetic UDP echo, bounded underlay inspection and teardown. No live VPN client or release.

## Development foundation — 2026-12-26
Offline Codi policy evaluator; nine local tests; isolated WireGuard interface lifecycle probe; pinned compiler CI and preliminary upstream license review. No VPN tunnel or release.

## Planning baseline — 2026-12-26
Initial documentation for native self-hosted VPN, platform priorities, architecture and engineering requirements. No runtime, tested platform support, product version or release.
