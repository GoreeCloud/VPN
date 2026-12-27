#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Speed of the helper's WireGuard. Normal user, disposable namespaces only.
set -eu
[ "$(id -u)" != 0 ] || { echo 'Run as a normal user' >&2; exit 1; }
[ "$#" -ge 1 ] || { echo 'Usage: measure-speed.sh /path/to/gcvpn-helper [rounds] [seconds]' >&2; exit 1; }
WG=$(realpath "$(command -v "${WG:-wg}")")
HELPER=$(realpath "$1")
shift
[ -x "$WG" ] && [ -x "$HELPER" ]
export VPN_PARENT_UID=$(id -u)
export VPN_PARENT_NS=$(readlink /proc/self/ns/net)
export VPN_PARENT_USERNS=$(readlink /proc/self/ns/user)
export PYTHONDONTWRITEBYTECODE=1
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
exec unshare -Urn -- python3 "$ROOT/tests/speed.py" "$WG" "$HELPER" "$@"
