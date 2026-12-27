# Implemented features

| Document control | Value |
|---|---|
| Internal document revision | rev.4 |
| External document version | 0.1.0 (planning edition) |
| Last edited | 2026-12-27T05:33:01+00:00 |
| Status | Development foundation; no live VPN verified |
| Authority | GoreeCloud founder |
| Location | `GoreeCloud/VPN/docs/IMPLEMENTED FEATURES.md` |

No VPN can be installed or used yet. The repository has these development parts:

| Part | What it does | Evidence | Limits |
|---|---|---|---|
| [Policy evaluator](../core/policy.codi) | Decides from exact rules whether a request is allowed. Everything else is refused | Nine tests, run in [CI](../.github/workflows/policy.yml) | Trusts the caller for identity and time. Filters no packets |
| [Signed permissions](../core/signed_snapshot.codi) and [vault](../core/revision_vault.codi) | Accept a peer only with a fresh message signed by the pinned authority, with its key, addresses and time | 12 unit test groups and 17 process checks, run in CI | Custody and rotation of the signing key are not designed |
| [Admission](../core/peer_admission.codi) | Turns signed text into the exact list of permitted peers | Five unit test groups and 11 library checks, run in CI | The caller supplies the clock |
| [Helper](HELPER.md) | Applies that list to real WireGuard, for named local users only. Ends leases by timer, keeps the key of the device, and closes when in doubt | Eight unit test groups and 21 checks on real WireGuard, run in CI | Never installed. Linux only. One machine and one real peer in the tests |
| [Speed measurement](SPEED.md) | Compares the helper's WireGuard with plain WireGuard and with the bare connection | Run by hand on the home server and in CI | A measurement, not a promise. One computer |
| [Encrypted peer laboratory](../scripts/probe-wireguard-peers.sh) | Shows that WireGuard peers work and that others are refused | 11 checks, local run | A test, not a product |
| [Interface probe](../scripts/probe-netns.sh) | Creates and removes a WireGuard interface in a throwaway Linux namespace | Local run, see [foundation evidence](FOUNDATION.md) | No keys, peers or traffic |

No platform is supported. See also [Features](FEATURES.md).
