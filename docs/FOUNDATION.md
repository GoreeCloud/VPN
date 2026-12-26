# VPN foundation evidence
| Document control | Value |
|---|---|
| Internal document revision | rev.1 |
| External document version | 0.1.0 (planning edition) |
| Last edited | 2026-12-26T13:49:40+00:00 |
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
