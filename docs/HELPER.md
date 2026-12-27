# The helper

| Document control | Value |
|---|---|
| Internal document revision | rev.1 |
| External document version | 0.1.0 (planning edition) |
| Last edited | 2026-12-27T04:32:56+00:00 |
| Status | Development; tested in throwaway namespaces, never installed |
| Authority | GoreeCloud founder |
| Location | `GoreeCloud/VPN/docs/HELPER.md` |

`gcvpn-helper` is the one small program with rights over the network. Everything else of GoreeCloud VPN runs without them. It is written in Codi, in [core/helper.codi](../core/helper.codi).

## What it does
- It sets up one WireGuard interface, and permits exactly the peers that the signing authority has permitted.
- It takes signed text, and nobody's decision. An app can hand over such text and ask how things are, and nothing else.
- It ends a lease on time by itself, and removes a peer that somebody added by hand.
- It makes the private key of this device and keeps it. Only the public key leaves it.

## What it cannot do
Codi checks this when it builds the program, and `codi permissions core/helper.codi` shows it: no connections over a network, neither out nor in, and no other programs. It can change network settings, read and write files, answer programs on this computer, and read the time.

## Commands
| Command | What it does |
|---|---|
| `gcvpn-helper check SETTINGS` | Reads the settings and changes nothing |
| `gcvpn-helper provision SETTINGS` | Makes what is missing: the key of this device, and a vault for each peer |
| `gcvpn-helper run SETTINGS` | Serves until it is asked to stop |
| `gcvpn-helper close SETTINGS` | Removes every peer. For the service manager, after a crash |

## Settings
A JSON file that only its owner can change. Every setting has to be there, and a name that is not known is an error.

| Setting | Meaning |
|---|---|
| `interface` | A name that starts with `gcvpn`, so no other interface can be meant by mistake |
| `port` | The UDP port of WireGuard |
| `addresses` | One to four addresses of this device, with a length such as `/24`. Only private ranges, and no network larger than `/16` or `/48` |
| `socket` | Where programs on this computer reach the helper. No other user may be able to change the folder |
| `users` | The numbers of the users who may ask, besides its own user and root |
| `state` | A folder that only its owner can open, for the key and the vaults |
| `realm`, `device` | The names of the network and of this device, as the authority signs them |
| `authority` | The public Ed25519 key of the authority, in PEM form |
| `peers` | A list of `name`, `epoch` and `endpoint`. The endpoint is an address and a port, or empty if that peer calls first |

The epoch belongs to one enrollment. A new epoch gets a new vault. If a vault is lost, `provision` refuses to make it again, because it knew which permissions were already used.

## How an app talks to it
One line of JSON over the socket, and one line back. Then the connection ends.

- `{"do":"status"}`
- `{"do":"receive","peer":"server","message":"…","signature":"…"}` hands over a signed permission or its end.
- `{"do":"recover","peer":"server","message":"…","signature":"…"}` hands over the authority's message that clears a clock fault.

The answer has `public_key`, `port` and `peers`, and `outcome` after a message. Each peer has `name`, `permitted`, `until`, the last `outcome`, and while it is permitted `handshake`, `received` and `sent`. If something is wrong, the answer is only `{"error":"bad-request"}`, `"unknown-peer"` or `"closed"`.

## When something goes wrong
- **Doubt closes.** If the network can't be set or read back, every peer is removed and the helper ends. If a peer can't be removed, the interface is.
- **After a crash,** a peer would stay until somebody removes it. So the [service file](../packaging/systemd/gcvpn-helper.service) runs `close` after every end, and starts the helper again.
- **A restart starts closed.** A permission that was used stays used, so each peer needs a fresh one.
- **A normal stop leaves the interface without peers.** Traffic for the VPN then goes nowhere, and not around it.

## Limits
- Linux only. Nothing installs it, and the service file has only been checked by systemd's own analysis, never started.
- The private key is a file that only root can read. Protection by the computer's security chip comes later. Copies of it can stay in the memory of the helper.
- The endpoint of a peer comes from the settings and is not signed. A wrong one can keep a peer from connecting, but not let anybody in.
- It permits devices, not single ports or services. See T17 in the [threat model](THREAT-MODEL.md).
- Adding a peer needs new settings and a restart. Enrollment comes with the controller.
