# Threat model

| Document control | Value |
|---|---|
| Internal document revision | rev.5 |
| External document version | 0.1.0 (planning edition) |
| Last edited | 2026-12-27T05:33:01+00:00 |
| Status | First formal edition; design analysis, not an audit or a security claim |
| Authority | GoreeCloud founder |
| Location | `GoreeCloud/VPN/docs/THREAT-MODEL.md` |

This document says what GoreeCloud VPN must protect, from whom, and how far each protection has come. It covers the source on `main` with the [helper](HELPER.md). There is no product to attack yet: nothing here is released or deployed.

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
States: **Lab** means tested in an isolated laboratory, on real WireGuard where that is needed. **Designed** means written down only. **Open** means there is no answer yet.

| ID | Threat | Answer | State |
|---|---|---|---|
| T1 | Reading or changing traffic in between | WireGuard | Lab, PR #3 |
| T2 | Unknown, wrong or removed peer connects | Kernel peer list, closed by default | Lab, PR #3 |
| T3 | Forged authorization | Ed25519 signature, fixed purpose, pinned authority | Lab, PR #5 |
| T4 | Old authorization repeated | Revision only moves forward and survives a restart | Lab, PR #5 |
| T5 | Retired key returns, or a key is swapped | Key bound to its generation, with history | Lab, PR #5 |
| T6 | Permission outlives its time | Lease of at most one hour, ended by the timer of the helper | Lab, in the helper. See F4 |
| T7 | Clock set back or far ahead | The stored time moves only inside a signed lease. Going back latches a fault that only the signing authority can clear | Lab, PR #5. See F1 |
| T8 | Permitted peer takes another device's address | The exact private addresses are signed | Lab. The helper sets exactly the signed addresses, and an address in use is refused for a second peer. See F2 |
| T9 | Stored state deleted or restored from an old copy | Missing state refuses, and is not made again without a new enrollment. An old copy is not detected | Partly, lab |
| T10 | Private key read from disk or memory | The helper makes the key on the device and shows only the public one. The file is for root only. Key storage of the operating system later | Partly, lab |
| T11 | Enrollment by someone who was not invited | Invitation, short-lived code, proof of key possession, approval | Designed |
| T12 | Controller compromise grants access | Two signatures: a list that the owner signs offline, and renewals that can add nobody. See [the plan](SIGNING-KEY.md) | Designed |
| T13 | Controller withholds a revocation | Short leases that end closed, and a list that ends by itself. See [the plan](SIGNING-KEY.md) | Leases: lab. List: designed |
| T14 | Relay learns or misuses traffic | Ciphertext only, scoped credentials, quotas | Designed |
| T15 | Route injection or overlap | Signed, approved routes | Designed |
| T16 | DNS or IPv6 leaks around the tunnel | Leak tests on every platform | Designed |
| T17 | Reaching other ports or devices after joining | Rules per resource and port | Decision code on `main`. No packet is filtered by it |
| T18 | Privileged helper abused by a local program | It takes only signed text and sets only what Codi wants. The kernel says which user calls, and only named ones are answered. Limits on size and time | Lab. A named user can still ask for the status and hand over messages |
| T19 | Malicious update or dependency | Pinned compiler in CI. Signed builds, SBOM and provenance later | Partly on `main` |
| T20 | Hostile input crashes a parser | Size limits, and one written form that is compared byte by byte. Fuzzing later | Partly, lab |
| T21 | Foreign messages interrupt a permitted connection | They change nothing | Lab. See F5 |

## Findings from this review
**F1. One wrong clock reading can lock a peer out for good. Fixed in PR #5.** The first version of the vault stored the current time after checking the signature, even when the snapshot is then refused as a repeat. If the clock is wrong and far ahead, an old genuine snapshot is enough to store that future time. When the clock is corrected, the vault reports `clock-rollback` and stays `faulted`. Reproduced on December 26, 2026 with the existing fixture and temporary test keys: grant, repeat with the clock ahead, corrected clock refused, next revision refused. It fails closed, so it is an availability fault and not a way in. The fix: only an accepted snapshot moves the stored time. Its signed lease of at most one hour contains that time, which bounds a jump. A refused snapshot, repeats included, changes nothing. A latched fault is cleared by a separate message that the pinned authority signs, with its own purpose text, a new revision and a time window. It works once and grants nothing. Tests cover the original case, a new snapshot with a wrong clock, and forged, changed, reused and mistimed recovery messages.

**F2. The signature does not cover the peer's addresses. Fixed in PR #5.** The first signed text held the scope, the WireGuard key, revision, generation, times and action. It held no permitted inner addresses, routes or endpoint. WireGuard uses the permitted addresses to decide which peer owns which address, so whoever supplies them unsigned can give a permitted peer the address of another device. Found by reading the code. No product code sets addresses from outside yet. The fix: format 2 signs one to four single addresses, sorted, each with one possible spelling, from private ranges only. A whole network or a default route is refused even when it is signed, and so is a signature of format 1. Networks need their own signed approval later (T15). The admission library refuses an address that another permitted peer holds, and the laboratory helper sets exactly the signed list and reads it back.

**F3. The verified flag is a promise by the caller. Fixed.** The gate in PR #4 accepted `verified` and `authorized` as plain values and was not connected to the vault. It is removed. The admission library takes the signed text, checks it, uses the vault and only then changes the state of a peer. A caller can pass text and the time, and nothing else.

**F4. Nothing ends a lease by itself. Fixed in the helper.** Expiry happened only when the caller asked, and a crashed caller left the kernel peer in place. The helper now wakes when the first lease ends, and at least twice a second. If it crashes, the peers stay until `gcvpn-helper close` runs or the helper starts again, and both remove them. The [service file](../packaging/systemd/gcvpn-helper.service) does both at once. That file has not been run yet, so this part stays open until it is. If a peer cannot be removed, the whole interface is.

**F5. Anybody who can send text can end a connection. Fixed.** The first gate closed a peer after every message that it could not verify, and after a repeated one. Text from an attacker would have been enough to interrupt a permitted connection. Such messages now change nothing: they do not end a lease and do not lengthen it. A message that is really from the authority but not valid still closes the peer. Found while joining the parts, before any use.

## Rules for the next work
- The helper stays small. Whatever needs the network, such as finding other devices, belongs into a program without rights.
- The lease uses the clock of the device. A clock that is set forward ends a lease early, and one that is set back closes every peer. A clock that is wrong from the start is limited only by the signed times.
- Every row marked Lab keeps its refusal tests. A row moves forward only with evidence at an exact revision.
- This model is reviewed again when a boundary, a signed format or a dependency changes.
