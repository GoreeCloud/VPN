# Implemented features

| Document control | Value |
|---|---|
| Internal document revision | rev.1 |
| External document version | 0.1.0 (planning edition) |
| Last edited | 2026-12-26T16:32:23+00:00 |
| Status | Development foundation; no live VPN verified |
| Authority | GoreeCloud founder |
| Location | `GoreeCloud/VPN/docs/IMPLEMENTED FEATURES.md` |

No VPN can be installed or used yet. On `main` there are two development parts:

| Part | What it does | Evidence | Limits |
|---|---|---|---|
| [Policy evaluator](../core/policy.codi) | Decides from exact rules whether a request is allowed. Everything else is refused | Nine tests, run in [CI](../.github/workflows/policy.yml) | Trusts the caller for identity and time. Filters no packets |
| [Interface probe](../scripts/probe-netns.sh) | Creates and removes a WireGuard interface in a throwaway Linux namespace | Local run, see [foundation evidence](FOUNDATION.md) | No keys, peers or traffic |

Encrypted peer tests, the peer lifecycle and signed snapshots are in open pull requests and are not implemented features of `main`. No platform is supported. See also [Features](FEATURES.md).
