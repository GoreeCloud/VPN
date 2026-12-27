# Keeping and replacing the signing key

| Document control | Value |
|---|---|
| Internal document revision | rev.2 |
| External document version | 0.1.0 (planning edition) |
| Last edited | 2026-12-27T06:24:53+00:00 |
| Status | Plan; nothing on this page is built yet |
| Authority | GoreeCloud founder |
| Location | `GoreeCloud/VPN/docs/SIGNING-KEY.md` |

## The problem
Today one key signs every permission, and each device trusts exactly that key. A permission lasts one hour at most, so the key has to be at work all day, on a computer that is reachable. Whoever takes that computer can let in a device of their own. If the key is lost, every device has to be set up again.

## The answer: two signatures
**The list of the owner** says which devices belong to the network, with their WireGuard key and addresses, and which of them may talk to each other. The owner's key signs it. That key is offline, and is only needed when a device comes, goes or gets a new key.

**The renewal** says that a connection on the list may go on for another hour at most. A small program with a renewing key of its own signs it, all day. The list names that key.

A device lets a peer in only if both fit: the newest list that it knows has this peer with exactly this key and these addresses, and a fresh renewal is there. So the renewing key can end a connection by saying nothing, and can never add a device or change an address.

**A spare key** stands above the owner's key. It signs only one thing: which key is the owner's from now on, and which one is the new spare. The owner's key can't do that. So a thief with the owner's key can't lock the owner out.

## What a theft or a loss means
| What happens | What a thief can do | What the owner does |
|---|---|---|
| Renewing key stolen | Keep a connection going that is still on the list | Sign a new list that names another renewing key |
| Controller broken into | The same at most, or stop everything | The same. Devices that were removed from the list stay out as soon as the new list arrives |
| Owner's key stolen | Sign a list with a device of their own | Name a new owner's key with the spare, and sign a new list. From then on nothing that the old key signed counts, whatever its number |
| Owner's key lost | Nothing | The same |
| Spare lost | Nothing | Name a new spare. This needs the old one, so there should be a second copy of it in another place |
| Spare stolen | Everything: name an owner's key of their own | If it was not used yet, name a new spare with the other copy at once. If it was, set up each device again |
| Owner's key and spare both lost | Nothing | Set up each device again, at the device itself. There is no way around this, and there must not be one |
| A new list is held back | Keep a removed device connected, but only together with the renewing key | A list ends by itself after 90 days. The app reminds the owner a month before |

## Rules
- Each kind of message starts with its own purpose text, has one written form that is compared byte by byte, and is signed with Ed25519. No cryptography of our own.
- A list and a change of keys each have a number that only goes up. A device remembers the highest one, as the vault does for permissions today. The numbers of lists start again with each owner's key, so a thief can't use them up. The numbers of key changes may only go up by one, for the same reason. A device that missed some gets all of them, in order.
- A new list takes effect at once. A peer that is no longer on it, or has another key or address, is closed before anything else happens.
- The three keys are never on the same computer. The controller has none of them.
- The program that signs for the owner has no network. It shows in plain words what will change, before it asks for the key.
- The helper does the checking, because it is the part that nobody else can go around.

## Where the owner's key lives
| Way | Good | Bad |
|---|---|---|
| A password manager that locks everything on the owner's device, on a server of the owner's own | Costs nothing. Backed up, and there on every device of the owner | Whoever can open that account has the key |
| A file on the owner's computer, locked with a passphrase (Argon2id and AES-256-GCM, which Codi has) | Costs nothing. Works everywhere | Whoever controls that computer while it is open can use it |
| A hardware key that signs with Ed25519 | Can't be copied. Needs a touch | Has to be bought, and there should be two |
| The security chip of the owner's phone | Always at hand, opened with a fingerprint | Comes with the Android app. Not every chip has Ed25519, so it needs a second kind of signature |

The plan starts with the first way, and keeps the format open for the others.

- The program for the owner asks for the key without showing it, keeps it in memory only while it signs, and never writes it down.
- The owner opens the password manager in its app, not on its web page. A server that was broken into can change a web page, and then it could read along.
- **The spare is never in the same password manager.** Otherwise one theft takes both, and one lost password loses both. It is made on the same day, written to two other places, and tried once before the first device joins.
- When the owner changes to another password manager, the key moves after a test: sign something with the new entry, then delete the old one.

## Order of work
1. The list and its number: format, checks, storage in the helper. A peer that is not on the list stays out, also with a good renewal.
2. The renewing key comes from the list, no longer from the settings.
3. The spare, and the change of keys.
4. The program for the owner: make the keys, show a change, sign it, try the spare.
5. The program that renews. It belongs to the controller, VPN-003.

## Done when
Each of these is tested on real WireGuard and refused:
- a peer that is not on the list, or has another key or address there, with a perfectly signed renewal
- a list that is older, changed, ended, for another network, or signed by the renewing key, the spare or a stranger
- a change of keys that is signed by the owner's key
- a renewal by the key of the list before
- everything from the old owner's key after the spare has named a new one, also after a restart and with the highest number there is

And each of these works: a stolen renewing key is replaced, a lost owner's key is replaced, and both without touching the devices one by one.
