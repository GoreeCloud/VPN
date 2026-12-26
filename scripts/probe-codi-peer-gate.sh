#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
set -eu
[ "$(id -u)" != 0 ] || { echo 'Run as nonroot' >&2; exit 1; }
[ "$#" = 1 ] || { echo 'Usage: probe-codi-peer-gate.sh /path/to/libpeer_gate.so' >&2; exit 1; }
WG=$(realpath "$(command -v "${WG:-wg}")")
LIB=$(realpath "$1")
[ -x "$WG" ] && [ -f "$LIB" ]
export VPN_PARENT_UID=$(id -u)
export VPN_PARENT_NS=$(readlink /proc/self/ns/net)
export VPN_PARENT_USERNS=$(readlink /proc/self/ns/user)
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
exec unshare -Urn -- python3 -I "$ROOT/tests/peer_gate_lab.py" "$WG" "$LIB"
