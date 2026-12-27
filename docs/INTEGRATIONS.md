# Integrations

| Document control | Value |
|---|---|
| Internal document revision | rev.2 |
| External document version | 0.1.0 (planning edition) |
| Last edited | 2026-12-27T05:33:01+00:00 |
| Status | Planned; no integration is connected or qualified |
| Authority | GoreeCloud founder |
| Location | `GoreeCloud/VPN/docs/INTEGRATIONS.md` |

| System | Planned use | Boundary |
|---|---|---|
| GoreeCloud UI | Look, components and accessibility of the apps | Design only |
| Identity | Sign-in for invited people | Signing in never grants a resource by itself |
| Mesh | Discovery and assistant tools | Does not carry packets or decide policy |
| Open Sync | App preferences | Never keys, enrollment secrets or privileged routes |
| Wardveil | Device state and vulnerability evidence | Containment needs approval |
| GoreeShield | Privacy, DNS and leak policy | Android allows one active VPN per user profile |
| WireGuard in the Linux kernel | Encryption | Used in the laboratory only |
| Codi | Language and tests | Pinned to an exact commit in CI. It has WireGuard, private sockets and UDP. Calling C is missing, and not needed on Linux |

Every integration is optional for basic connectivity until it is qualified. No secrets belong in this file.
