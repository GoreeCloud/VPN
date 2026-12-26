# Security policy

| Document control | Value |
|---|---|
| Internal document revision | rev.1 |
| External document version | 0.1.0 (planning edition) |
| Last edited | 2026-12-26T13:39:22+00:00 |
| Status | Planning; no runtime implementation verified |
| Authority | GoreeCloud founder |
| Location | `GoreeCloud/VPN/SECURITY.md` |

Planning-only repository; no supported executable releases. Report security concerns through GitHub private vulnerability reporting when enabled; do not post credentials or exploit-sensitive data publicly. For protected software, authorization is deny-by-default with explicitly invited users/devices, MFA, scoped roles, locally generated keys, signed policy, replay protection, rate limits, minimal telemetry and bounded offline authorization. Relays do not possess peer private keys. Revocation requires reachable enforcement or lease expiry. Require signed artifacts, SBOM/provenance, fuzzing, security/privacy and recovery tests before promotion. Never embed another operator's infrastructure or credentials. Security assertions require evidence.
