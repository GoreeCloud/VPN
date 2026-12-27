# Security policy

| Document control | Value |
|---|---|
| Internal document revision | rev.2 |
| External document version | 0.1.0 (planning edition) |
| Last edited | 2026-12-27T05:33:01+00:00 |
| Status | Planning; no runtime implementation verified |
| Authority | GoreeCloud founder |
| Location | `GoreeCloud/VPN/SECURITY.md` |

## Report a problem
Tell [GoreeCloud Support](https://github.com/GoreeCloud/support/security/advisories/new) about a security problem in GoreeCloud VPN. Say that it is about GoreeCloud VPN, and which version or commit. The report stays private. The form needs a GitHub account. Please don't write about it in public before it is repaired, and leave out passwords and keys.

Trouble with somebody's own VPN server or account goes to the person who runs it.

## State
Development only: there are no releases to install. For protected software, authorization is deny-by-default with explicitly invited users/devices, MFA, scoped roles, locally generated keys, signed policy, replay protection, rate limits, minimal telemetry and bounded offline authorization. Relays do not possess peer private keys. Revocation requires reachable enforcement or lease expiry. Require signed artifacts, SBOM/provenance, fuzzing, security/privacy and recovery tests before promotion. Never embed another operator's infrastructure or credentials. Security assertions require evidence.
