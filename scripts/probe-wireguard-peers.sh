#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Non-root disposable laboratory; no host interfaces, routes or services changed.
set -eu
[ "$(id -u)" != 0 ] || { echo 'Run as non-root' >&2; exit 1; }
WG=$(command -v "${WG:-wg}")
WG=$(realpath "$WG")
[ -x "$WG" ]
export WG
export VPN_PARENT_NS=$(readlink /proc/self/ns/net)
exec unshare -Urn -- sh -s <<'LAB'
set -eu
umask 077
[ "$(readlink /proc/self/ns/net)" != "$VPN_PARENT_NS" ]
tmp=$(mktemp -d)
child=
app=
cleanup() {
  if [ -n "$app" ]; then kill "$app" 2>/dev/null || :; wait "$app" 2>/dev/null || :; fi
  if [ -n "$child" ]; then kill "$child" 2>/dev/null || :; wait "$child" 2>/dev/null || :; fi
  rm -f "$tmp/a" "$tmp/b" "$tmp/wrong" "$tmp/ready"
  rmdir "$tmp"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
unshare -n -- sleep 90 &
child=$!
parent_ns=$(readlink /proc/self/ns/net)
for i in $(seq 1 50); do
  child_ns=$(readlink "/proc/$child/ns/net") || exit 1
  [ "$child_ns" = "$parent_ns" ] || break
  sleep .1
done
[ "$child_ns" != "$parent_ns" ] && [ "$child_ns" != "$VPN_PARENT_NS" ]
b() { nsenter -t "$child" -n -- "$@"; }
ip link set lo up
b ip link set lo up
ip link add lab-a type veth peer name lab-b
ip link set lab-b netns "$child"
ip addr add 192.0.2.1/30 dev lab-a
b ip addr add 192.0.2.2/30 dev lab-b
ip link set lab-a up
b ip link set lab-b up
# No external or default routes. Only synthetic underlay.
[ -z "$(ip route show default)" ] && [ -z "$(b ip route show default)" ]
[ -z "$(ip -6 route show default)" ] && [ -z "$(b ip -6 route show default)" ]
ping -I lab-a -c 1 -W 1 192.0.2.2 >/dev/null
echo 'PASS underlay reachability'
ip link add wg-lab type wireguard
b ip link add wg-lab type wireguard
"$WG" genkey > "$tmp/a"
"$WG" genkey > "$tmp/b"
"$WG" genkey > "$tmp/wrong"
a_pub=$("$WG" pubkey < "$tmp/a")
b_pub=$("$WG" pubkey < "$tmp/b")
wrong_pub=$("$WG" pubkey < "$tmp/wrong")
"$WG" set wg-lab private-key "$tmp/a" listen-port 51820
b "$WG" set wg-lab private-key "$tmp/b" listen-port 51820
ip addr add 198.51.100.1/30 dev wg-lab
b ip addr add 198.51.100.2/30 dev wg-lab
ip link set wg-lab up
b ip link set wg-lab up
if ping -I wg-lab -c 1 -W 1 198.51.100.2 >/dev/null 2>&1; then echo 'FAIL no-peer traffic allowed'; exit 1; fi
echo 'PASS no peer denies traffic'
"$WG" set wg-lab peer "$wrong_pub" allowed-ips 198.51.100.2/32 endpoint 192.0.2.2:51820
b "$WG" set wg-lab peer "$a_pub" allowed-ips 198.51.100.1/32 endpoint 192.0.2.1:51820
if ping -I wg-lab -c 2 -W 1 198.51.100.2 >/dev/null 2>&1; then echo 'FAIL wrong peer key allowed'; exit 1; fi
echo 'PASS wrong peer key denies traffic'
"$WG" set wg-lab peer "$wrong_pub" remove
"$WG" set wg-lab peer "$b_pub" allowed-ips 198.51.100.2/32 endpoint 192.0.2.2:51820
ping -I wg-lab -c 3 -W 2 198.51.100.2 >/dev/null
b ping -I wg-lab -c 3 -W 2 198.51.100.1 >/dev/null
echo 'PASS encrypted bidirectional IPv4 peer traffic'
# Add only test-local IPv6 addresses and explicit per-peer IPv6 selectors.
ip -6 addr add 2001:db8:1::1/64 dev wg-lab nodad
b ip -6 addr add 2001:db8:1::2/64 dev wg-lab nodad
"$WG" set wg-lab peer "$b_pub" allowed-ips 198.51.100.2/32,2001:db8:1::2/128
b "$WG" set wg-lab peer "$a_pub" allowed-ips 198.51.100.1/32,2001:db8:1::1/128
ping -6 -I wg-lab -c 2 -W 2 2001:db8:1::2 >/dev/null
b ping -6 -I wg-lab -c 2 -W 2 2001:db8:1::1 >/dev/null
echo 'PASS encrypted bidirectional IPv6 peer traffic'
# B receives a valid authenticated peer but must reject an inner source
# outside that peer's AllowedIPs. No external destination is reachable.
ip addr add 198.51.100.9/32 dev wg-lab
if ping -I 198.51.100.9 -c 2 -W 1 198.51.100.2 >/dev/null 2>&1; then echo 'FAIL unexpected inner source allowed'; exit 1; fi
ip addr del 198.51.100.9/32 dev wg-lab
ping -I wg-lab -c 1 -W 2 198.51.100.2 >/dev/null
echo 'PASS unauthorized inner source denied'
# Application UDP echo over the overlay, and bounded capture on A's underlay.
b python3 - "$tmp/ready" <<'PYAPP' &
import pathlib, socket, sys
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.bind(("198.51.100.2", 38001))
    s.settimeout(10)
    pathlib.Path(sys.argv[1]).touch()
    msg, peer = s.recvfrom(4096)
    s.sendto(msg, peer)
PYAPP
app=$!
for i in $(seq 1 50); do [ -e "$tmp/ready" ] && break; sleep .1; done
[ -e "$tmp/ready" ]
python3 - <<'PYCAPTURE'
import socket, struct, time
marker = b"GCVPN-LAB-SYNTHETIC-UDP-ONLY-" + bytes(range(1, 64))
with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as cap, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
    cap.bind(("lab-a", 0))
    udp.bind(("198.51.100.1", 0))
    udp.settimeout(3)
    udp.sendto(marker, ("198.51.100.2", 38001))
    data, sender = udp.recvfrom(4096)
    assert data == marker and sender == ("198.51.100.2", 38001)
    cap.settimeout(.1)
    deadline = time.monotonic() + 1
    directions = set()
    while time.monotonic() < deadline:
        try:
            f = cap.recv(65535)
        except TimeoutError:
            continue
        if len(f) < 42 or f[12:14] != b"\x08\x00" or f[23] != 17:
            continue
        ihl = (f[14] & 15) * 4
        off = 14 + ihl
        if len(f) < off + 8:
            continue
        src, dst = struct.unpack("!HH", f[off:off+4])
        if 51820 not in (src, dst):
            continue
        assert marker not in f, "plaintext marker appeared on underlay"
        # WireGuard data messages have little-endian message type 4.
        if f[off+8:off+12] == b"\x04\x00\x00\x00":
            directions.add((socket.inet_ntoa(f[26:30]), socket.inet_ntoa(f[30:34])))
    assert {("192.0.2.1", "192.0.2.2"), ("192.0.2.2", "192.0.2.1")} <= directions, "missing encrypted data in either direction"
    print("PASS application UDP echo and encrypted underlay marker check")
PYCAPTURE
wait "$app"
app=
"$WG" show wg-lab latest-handshakes | awk 'NF==2 && $2>0 {n++} END {exit n!=1}'
b "$WG" show wg-lab latest-handshakes | awk 'NF==2 && $2>0 {n++} END {exit n!=1}'
"$WG" show wg-lab transfer | awk 'NF==3 && $2>0 && $3>0 {n++} END {exit n!=1}'
b "$WG" show wg-lab transfer | awk 'NF==3 && $2>0 && $3>0 {n++} END {exit n!=1}'
echo 'PASS handshake and bidirectional encrypted transfer counters'
"$WG" set wg-lab peer "$b_pub" remove
if ping -I wg-lab -c 2 -W 1 198.51.100.2 >/dev/null 2>&1; then echo 'FAIL removed peer allowed'; exit 1; fi
echo 'PASS removed peer denies traffic'
"$WG" set wg-lab peer "$b_pub" allowed-ips 198.51.100.2/32 endpoint 192.0.2.2:51820
ping -I wg-lab -c 2 -W 2 198.51.100.2 >/dev/null
echo 'PASS peer reauthorization restores traffic'
ip link del wg-lab
b ip link del wg-lab
ip link del lab-a
echo 'PASS isolated interface teardown'
LAB
