# Objectives

| Document control | Value |
|---|---|
| Internal document revision | rev.1 |
| External document version | 0.1.0 (planning edition) |
| Last edited | 2026-12-26T13:39:22+00:00 |
| Status | Planning; no runtime implementation verified |
| Authority | GoreeCloud founder |
| Location | `GoreeCloud/VPN/docs/OBJECTIVES.md` |

Combine strengths of [NetBird](https://github.com/netbirdio/netbird), [Tailscale](https://github.com/tailscale/tailscale), [Headscale](https://github.com/juanfont/headscale) and [Twingate](https://www.twingate.com/) in an independent platform; do not copy proprietary source. Audit exact upstream revisions, license boundaries, vulnerabilities, dependencies and issues before reuse. Research reconnection, DNS readiness and platform differences, overlapping routes, selective acceptance and resource isolation; reproduce before claiming defects. Measure direct/relayed throughput, CPU, RAM, battery, latency and recovery on comparable hardware. Proposed initial targets: ≥90% raw WireGuard throughput, <1s warm authorized connection, <3s viable mobile path recovery, <60 MB small-network Linux idle daemon, <2s reachable revocation, 1,000 simulated enrolled devices; not benchmark results. Never weaken security for performance.
Operator sovereignty, privacy, native accessible UI, deterministic authorization, signed builds, fail-closed expiry, tested restore and migration, no mandatory cloud. Public distribution is not access authorization.
