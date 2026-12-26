#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Disposable user/network namespace only. Never change the host network.
set -eu
[ "$(id -u)" != 0 ] || { echo 'Run as an unprivileged user'; exit 1; }
export VPN_LAB_PARENT_NETNS=$(readlink /proc/self/ns/net)
unshare -Urn -- sh -ec '
  [ "$(readlink /proc/self/ns/net)" != "$VPN_LAB_PARENT_NETNS" ]
  ip link set lo up
  ip link add dev vpnlab0 type wireguard
  ip -details link show dev vpnlab0
  ip link del dev vpnlab0
  echo "isolated WireGuard interface lifecycle passed"
'
