# Features

| Document control | Value |
|---|---|
| Internal document revision | rev.4 |
| External document version | 0.1.0 (planning edition) |
| Last edited | 2026-12-26T14:09:59+00:00 |
| Status | Development foundation; no live VPN verified |
| Authority | GoreeCloud founder |
| Location | `GoreeCloud/VPN/docs/FEATURES.md` |

## Implemented
Development-only: offline exact-match access-policy evaluator in [core/policy.codi](../core/policy.codi) with nine passing local test cases. Disposable Linux WireGuard interface creation/deletion probe passed. No live VPN functionality is verified. The earlier interface fixture alone does not establish a tunnel. On the development branch, real isolated WireGuard peer tests and a Codi-driven peer lifecycle laboratory have passed. The latter controls experimental peer admission/removal, key generation progression and explicit expiry; it does not authenticate users, verify signed snapshots, automatically enforce expiry, or enforce resource-level policies.
Development branch: signed peer snapshots and transactional persistent revision vault independently exercised in a disposable local process fixture. Replay across normal restarts, generation/public-key binding and retired-key denial verified. No protection against hostile database restoration; continuous expiry and real kernel integration not yet qualified.

## Planned
Mesh VPN, local keys, direct/relay path, NAT/CGNAT, IPv4/IPv6, private names, multiple isolated networks, temporary enrollment, split/full tunnel, subnet/site routing, exit nodes, route approval and failover, overlapping network aliases, DNS split horizon and leak prevention, resource-specific connectors, identity/device/posture/port/time policy, short-lived authorization, SSH/resource access, admin audit, quarantine, scoped CLI/TUI/API/SDK/stateless MCP, import/export, monitoring and recovery.
Signature capabilities: PathSense (eligible path selection); TrustGraph (explainable policies); Continuity Engine (bounded offline leases); Network Sandbox (policy simulation); Network Realms (isolation); AddressBridge (overlap); Containment Mode (scoped isolation); Privacy Trace (path and visibility); Policy Timeline; SafeApply; Trust Lease; Resource Passport; Relay Guardian; Network Time Machine; Connection Doctor; Quiet Network; Network Blueprint; Migration Studio; Network Observatory; Guardian Profiles; optional Network Intelligence with no autonomous access grants. All need real acceptance evidence.
GC UI, Mesh, Identity, Open Sync, Wardveil, GoreeShield integrations require separate qualification; optional AI and non-AI paths. Searchable settings, support, bug reports, version/build/license, accessibility, local optional achievements and opt-in analytics only.
