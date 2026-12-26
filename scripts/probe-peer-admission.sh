#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Signed grants on real WireGuard. Normal user, disposable namespaces only.
set -eu
[ "$(id -u)" != 0 ] || { echo 'Run as a normal user' >&2; exit 1; }
[ "$#" = 1 ] || { echo 'Usage: probe-peer-admission.sh /path/to/libpeer_admission.so' >&2; exit 1; }
WG=$(realpath "$(command -v "${WG:-wg}")")
LIB=$(realpath "$1")
[ -x "$WG" ] && [ -f "$LIB" ]
export VPN_PARENT_UID=$(id -u)
export VPN_PARENT_NS=$(readlink /proc/self/ns/net)
export VPN_PARENT_USERNS=$(readlink /proc/self/ns/user)
export PYTHONDONTWRITEBYTECODE=1
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
exec unshare -Urn -- python3 "$ROOT/tests/admission_lab.py" "$WG" "$LIB"
