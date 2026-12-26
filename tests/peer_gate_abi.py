# SPDX-License-Identifier: AGPL-3.0-only
"""Unprivileged native ABI smoke test; no network or secret access."""
import ctypes as c
import sys
from peer_gate_lab import Gate, require
lib = c.CDLL(sys.argv[1])
lib.peer_gate_blocks.argtypes = []
lib.peer_gate_blocks.restype = c.c_int64
baseline = lib.peer_gate_blocks()
for _ in range(100):
    gate = Gate(lib)
    try:
        require(gate.decision("apply", 1, 1, 10, 100, 10, True, True), "grant failed")
        require(not gate.decision("apply", 2, 1, 10, 100, 11, True, False), "revocation failed")
        require(not gate.decision("apply", 1, 1, 10, 100, 12, True, True), "replay allowed")
        require(gate.decision("apply", 3, 2, 10, 100, 13, True, True), "rotation failed")
        require(not gate.decision("tick", 100), "expiry failed")
        require(gate.failed(gate.handle, 101, None) == 0, "fault update failed")
        require(not gate.decision("apply", 4, 2, 10, 200, 102, True, True), "fault reopened")
    finally:
        gate.close()
require(lib.peer_gate_blocks() == baseline, "allocation count differs")
print("PASS 100 native ABI lifecycle iterations and allocation balance")
