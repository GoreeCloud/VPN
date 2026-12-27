# Planned features

| Document control | Value |
|---|---|
| Internal document revision | rev.4 |
| External document version | 0.1.0 (planning edition) |
| Last edited | 2026-12-27T04:55:05+00:00 |
| Status | Planning; nothing below is implemented |
| Authority | GoreeCloud founder |
| Location | `GoreeCloud/VPN/docs/PLANNED FEATURES.md` |

The full list is in [Features](FEATURES.md) under Planned. This page gives the order, what each group waits for and when it counts as done.

| Priority | Group | Waits for | Done when |
|---|---|---|---|
| 1 | Custody and rotation of the signing key | None | The owner can replace a lost or stolen signing key without anybody else getting in |
| 2 | Installing the [helper](HELPER.md) as a service, and a first measurement of speed | The helper, which is built and tested | It starts with the computer, survives a crash and a restart there, and the speed is known next to plain WireGuard |
| 3 | Invited enrollment, controller, signaling, relay | Priority 2 | Two devices connect behind NAT, and an uninvited one is refused |
| 4 | Access per resource, routes, private DNS, exit node | Priority 3 | Traffic without permission is refused over IPv4 and IPv6, with no leaks |
| 5 | Android app | Priority 4 | Real-phone tests of sleep, network change and battery |
| 6 | Linux, then Windows apps and administration | Priority 5 | Install, upgrade and removal tested |
| 7 | iPhone and iPad, then macOS | Priority 6 | Tested on real devices |
| 8 | Signature features and optional AI | Priority 4 | Everything still works without AI, and AI never grants access |
