# <img src="docs/icon.svg" alt="" width="48" height="48"> GoreeCloud VPN

| Document control | Value |
|---|---|
| Internal document revision | rev.6 |
| External document version | 0.1.0 (planning edition) |
| Last edited | 2026-12-27T05:33:01+00:00 |
| Status | Development foundation; no live VPN verified |
| Authority | GoreeCloud founder |
| Location | `GoreeCloud/VPN/README.md` |

**Private by design. Connected by choice.**

GoreeCloud VPN is a planned native, self-hosted, open-source private networking platform combining encrypted peer-to-peer mesh connectivity, zero-trust resource access, subnet and site-to-site routing, private DNS, exit nodes and independently hosted coordination/relays. No mandatory SaaS, tracking or paywalls. The development foundation contains a Codi policy evaluator, signed peer permissions with protection against reuse, and laboratory tests that apply them to real WireGuard in throwaway Linux namespaces. The first program is the [helper](docs/HELPER.md), the only part with rights over the network. No app, release, deployment or live network support is available yet. See [foundation evidence](docs/FOUNDATION.md).

## Component plan
| Component | Planned source | Target |
|---|---|---|
| GoreeCloud VPN | apps/user/ | Android, Linux, Windows, iOS/iPadOS, macOS, TV |
| GoreeCloud VPN Admin | apps/admin/ | Native desktop and separately scoped web admin |
| Controller | cmd/controller/ | Linux/headless |
| Connector | cmd/connector/ | Linux/edge |
| Relay | cmd/relay/ | Linux/headless |
| Exit node | cmd/exit/ | Linux/edge |
| CLI and daemon | cmd/gcvpn/, cmd/gcvpnd/ | Native/headless |

Priority: self-hosted infrastructure, Android, Linux, Windows, iOS/iPadOS, macOS, TV, routers/embedded and smartwatch companion. All platforms are targets, not tested support. No build or deploy entry point exists yet. Codi-first core subject to qualification; WireGuard and audited upstream libraries; no custom cryptography. Native platform UI and permission APIs. Separate user/admin authorization and artifacts.

Every operator must independently host and configure required infrastructure. No default public backend or access to any other operator's infrastructure. Deny-by-default enrollment and authorization; no public signup by default.

[Roadmap](docs/ROADMAP.md) · [Features](docs/FEATURES.md) · [Objectives](docs/OBJECTIVES.md) · [Architecture](docs/ARCHITECTURE.md) · [Security](SECURITY.md) · [Threat model](docs/THREAT-MODEL.md) · [Signing key](docs/SIGNING-KEY.md) · [Speed](docs/SPEED.md) · [Implemented](docs/IMPLEMENTED%20FEATURES.md) · [Planned](docs/PLANNED%20FEATURES.md) · [Integrations](docs/INTEGRATIONS.md) · [License](LICENSE)

Original repository work is licensed under AGPL-3.0-only; upstream code, if admitted, retains its applicable license and notices.
