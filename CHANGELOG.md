# Changelog

| Document control | Value |
|---|---|
| Internal document revision | rev.10 |
| External document version | 0.1.0 (planning edition) |
| Last edited | 2026-12-27T06:24:53+00:00 |
| Status | Development foundation; no live VPN verified |
| Authority | GoreeCloud founder |
| Location | `GoreeCloud/VPN/CHANGELOG.md` |

## Where the owner's key lives, and speed on a laptop — 2026-12-27
The [plan for the signing key](docs/SIGNING-KEY.md) starts with a password manager for the owner's key, and says why the spare must be somewhere else. [Speed](docs/SPEED.md) has a second computer now, with the same result: 103 and 97 % of plain WireGuard. Documents only.

## First measurement of speed, and a plan for the signing key — 2026-12-27
WireGuard that the helper has set up is as fast as plain WireGuard: 100 and 102 % in the two directions on GitHub's machine, about 1.6 Gbit/s with both ends on one computer. A signed permission works after about 3 milliseconds, and at rest the helper needs less than 1 % of one processor, also with 64 peers. See [Speed](docs/SPEED.md). The new page on [keeping and replacing the signing key](docs/SIGNING-KEY.md) is a plan: a list of devices that the owner signs offline, renewals of one hour by a second key that can add nobody, and a spare that replaces a stolen or lost owner's key. Nothing of it is built yet. Security problems are reported to GoreeCloud Support from now on. No release.

## The helper in Codi — 2026-12-26
`gcvpn-helper` is the first product program: one small Codi program with rights over WireGuard and nothing else on the network. It answers named local users over a private socket, takes only text that the authority signed, ends leases with its own timer, makes and keeps the private key of the device, and closes every peer when in doubt. It replaces the Python laboratory helper and passes the same checks and more: 21 checks on real WireGuard, which now also run in CI, and eight unit test groups for its settings. Eleven helpers that were broken on purpose were each caught. The laboratory found one mistake before this change was opened: when the network was taken away, the helper closed everything but did not end. The broken helpers found two gaps in the laboratory, which are closed. Needs Codi with `std.wireguard` and private sockets, so the pinned compiler moves to `74332cf`. A systemd service file is included and was never started. No installation, no deployment, no release.

## From signed text to a permitted peer — 2026-12-26
Closes findings F3, F4 and F5 of the threat model. The new Codi admission library takes the signed text itself and is the only way to a permitted peer; the earlier native gate, which accepted a verified flag from its caller, is removed. An address or key that another permitted peer holds is refused. Foreign and used messages no longer end a running permission. A laboratory helper sets exactly the signed addresses, ends leases with its own timer, removes peers that were added by hand, and removes every peer at start, stop and after a crash. Five unit test groups, 11 library checks and 16 checks on real WireGuard passed; three deliberately broken helpers were each caught. No release.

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
