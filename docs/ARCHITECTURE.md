# Architecture

| Document control | Value |
|---|---|
| Internal document revision | rev.1 |
| External document version | 0.1.0 (planning edition) |
| Last edited | 2026-12-26T13:39:22+00:00 |
| Status | Planning; no runtime implementation verified |
| Authority | GoreeCloud founder |
| Location | `GoreeCloud/VPN/docs/ARCHITECTURE.md` |

Proposed controller coordinates enrollment, policies, IPAM and signed configuration; ordinary packets travel directly between authorized WireGuard endpoints. Qualified NAT traversal and ciphertext-only relays provide fallback. Resource connectors terminate VPN encryption, so use application TLS to the resource where possible. Exit nodes are trusted egress points, not anonymity. Separate controller, signaling, data, DNS, resource, relay, security and observability planes. Policy enforced at peers/connectors; authenticated local IPC and minimal privileged helper.
Codi-first core, audited standards-based WireGuard and platform APIs; qualified interim implementation only when necessary; no custom cryptography. Evaluate SQLite/PostgreSQL, versioned REST/OpenAPI and gRPC/protobuf, OIDC/PKCE, ICE/STUN/TURN, audited relay transport, explicit MTU/congestion and IPv6 tests. User/admin separate identities, permissions and artifacts. Independent configuration, no embedded backend. Platform priorities in README. No tested implementation or protocol compatibility yet.
