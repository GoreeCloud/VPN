#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# The helper on real WireGuard. Normal user, disposable namespaces only.
set -eu
[ "$(id -u)" != 0 ] || { echo 'Run as a normal user' >&2; exit 1; }
[ "$#" = 1 ] || { echo 'Usage: probe-helper.sh /path/to/gcvpn-helper' >&2; exit 1; }
WG=$(realpath "$(command -v "${WG:-wg}")")
HELPER=$(realpath "$1")
[ -x "$WG" ] && [ -x "$HELPER" ]
export VPN_PARENT_UID=$(id -u)
export VPN_PARENT_NS=$(readlink /proc/self/ns/net)
export VPN_PARENT_USERNS=$(readlink /proc/self/ns/user)
export PYTHONDONTWRITEBYTECODE=1
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
exec unshare -Urn -- python3 "$ROOT/tests/helper_lab.py" "$WG" "$HELPER"
