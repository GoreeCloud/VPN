# Threat model

| Document control | Value |
|---|---|
| Internal document revision | rev.2 |
| External document version | 0.1.0 (planning edition) |
| Last edited | 2026-12-26T17:02:26+00:00 |
| Status | First formal edition; design analysis, not an audit or a security claim |
| Authority | GoreeCloud founder |
| Location | `GoreeCloud/VPN/docs/THREAT-MODEL.md` |

This document says what GoreeCloud VPN must protect, from whom, and how far each protection has come. It covers the source on `main` and the open pull requests [#3](https://github.com/GoreeCloud/VPN/pull/3), [#4](https://github.com/GoreeCloud/VPN/pull/4) and [#5](https://github.com/GoreeCloud/VPN/pull/5). There is no product to attack yet: nothing here is released or deployed.

## What is protected
1. Traffic between a person's own devices: content first, then who talks to whom.
2. Private keys of devices, and the signing key that authorizes peers.
3. The decision of who may reach what, including taking that permission away.
4. Availability: a person must be able to get back in after a fault without weakening the rules.

## Who may attack
| Actor | Assumed ability |
|---|---|
| Network attacker | Reads, drops, delays, repeats and changes packets on any network in between |
| Relay or signaling operator | Sees all relayed ciphertext and connection details; may refuse or delay service |
| Stolen or infected device | Has that device's key and everything stored on it |
| Compromised controller | Can send any unsigned instruction and withhold any signed one |
| Invited person | Has a valid account and tries to reach more than was granted |
| Local program without privileges | Can call local interfaces and race on files that it may write |

Out of scope: an attacker who already controls the operating system kernel of a device, and breaks in WireGuard's own cryptography. We do not design our own.

## Trust boundaries
1. Signing authority to device. Only a signed snapshot crosses. The device pins the public key itself.
2. Controller, relay and signaling to device. Treated as hostile for authorization.
3. Unprivileged app to privileged network helper. Authenticated local calls with fixed operations.
4. Decision code to kernel. The result is read back, and doubt closes the interface.
5. Device to protected resource. A connector ends the VPN encryption, so the resource keeps its own TLS and sign-in.

## Threats and state
States: **Lab** means tested in the isolated laboratory of an open pull request. **Designed** means written down only. **Open** means there is no answer yet.

| ID | Threat | Answer | State |
|---|---|---|---|
| T1 | Reading or changing traffic in between | WireGuard | Lab, PR #3 |
| T2 | Unknown, wrong or removed peer connects | Kernel peer list, closed by default | Lab, PR #3 |
| T3 | Forged authorization | Ed25519 signature, fixed purpose, pinned authority | Lab, PR #5 |
| T4 | Old authorization repeated | Revision only moves forward and survives a restart | Lab, PR #5 |
| T5 | Retired key returns, or a key is swapped | Key bound to its generation, with history | Lab, PR #5 |
| T6 | Permission outlives its time | Lease of at most one hour | Lab for the decision, PR #4. No timer enforces it by itself |
| T7 | Clock set back or far ahead | The stored time moves only inside a signed lease. Going back latches a fault that only the signing authority can clear | Lab, PR #5. See F1 |
| T8 | Permitted peer takes another device's address | The exact private addresses are signed | Lab for the signature, PR #5. Nothing yet stops the authority from signing one address for two peers, and no kernel code uses the signed list. See F2 |
| T9 | Stored state deleted or restored from an old copy | Missing state refuses. An old copy is not detected | Open |
| T10 | Private key read from disk or memory | Operating system key storage, key made on the device | Designed |
| T11 | Enrollment by someone who was not invited | Invitation, short-lived code, proof of key possession, approval | Designed |
| T12 | Controller compromise grants access | Signing key kept apart from the controller | Designed. No custody or rotation plan |
| T13 | Controller withholds a revocation | Short leases that end closed | Designed |
| T14 | Relay learns or misuses traffic | Ciphertext only, scoped credentials, quotas | Designed |
| T15 | Route injection or overlap | Signed, approved routes | Designed |
| T16 | DNS or IPv6 leaks around the tunnel | Leak tests on every platform | Designed |
| T17 | Reaching other ports or devices after joining | Rules per resource and port | Decision code on `main`. No packet is filtered by it |
| T18 | Privileged helper abused by a local program | Authenticated local calls, fixed operations | Designed. Codi has no local sockets yet |
| T19 | Malicious update or dependency | Pinned compiler in CI. Signed builds, SBOM and provenance later | Partly on `main` |
| T20 | Hostile input crashes a parser | Size limits. Fuzzing later | Partly, PR #5 |

## Findings from this review
**F1. One wrong clock reading can lock a peer out for good. Fixed in PR #5.** The first version of the vault stored the current time after checking the signature, even when the snapshot is then refused as a repeat. If the clock is wrong and far ahead, an old genuine snapshot is enough to store that future time. When the clock is corrected, the vault reports `clock-rollback` and stays `faulted`. Reproduced on December 26, 2026 with the existing fixture and temporary test keys: grant, repeat with the clock ahead, corrected clock refused, next revision refused. It fails closed, so it is an availability fault and not a way in. The fix: only an accepted snapshot moves the stored time. Its signed lease of at most one hour contains that time, which bounds a jump. A refused snapshot, repeats included, changes nothing. A latched fault is cleared by a separate message that the pinned authority signs, with its own purpose text, a new revision and a time window. It works once and grants nothing. Tests cover the original case, a new snapshot with a wrong clock, and forged, changed, reused and mistimed recovery messages.

**F2. The signature does not cover the peer's addresses. Fixed in PR #5.** The first signed text held the scope, the WireGuard key, revision, generation, times and action. It held no permitted inner addresses, routes or endpoint. WireGuard uses the permitted addresses to decide which peer owns which address, so whoever supplies them unsigned can give a permitted peer the address of another device. Found by reading the code. No product code sets addresses from outside yet. The fix: format 2 signs one to four single addresses, sorted, each with one possible spelling, from private ranges only. A whole network or a default route is refused even when it is signed, and so is a signature of format 1. Networks need their own signed approval later (T15). Still open: the helper must set exactly this list in the kernel and refuse an address that another peer already holds.

**F3. The verified flag is a promise by the caller.** The gate in PR #4 accepts `verified` and `authorized` as plain values, and the vault in PR #5 is not connected to it. Joining them must leave no path that reaches the gate without the vault.

**F4. Nothing ends a lease by itself.** Expiry happens only when the caller asks. A stopped or crashed caller leaves the kernel peer in place. The helper needs its own timer, and must remove peers when it starts and stops.

## Rules for the next work
- F1 and F2 are fixed in PR #5. F3 and F4 are closed with the privileged helper.
- Every row marked Lab keeps its refusal tests. A row moves forward only with evidence at an exact revision.
- This model is reviewed again when a boundary, a signed format or a dependency changes.
