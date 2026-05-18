#!/usr/bin/env python3
"""
PUF-Based P2P Authentication -- LOCAL SERVER
IP: 192.168.1.128   Port: 9000
Handles enrollment/update phase only. Server is not involved in P2P auth.

Based on: Zheng et al., "PUF-Based Mutual Authentication and Key Exchange
Protocol for Peer-to-Peer IoT Applications", IEEE TDSC 2023.

CPU/Energy profiling:
  - Every cryptographic operation is timed with PerfTimer.
  - A PhaseProfiler prints a table at the end of each enrollment.
  - Wall time  = elapsed real time (includes Python overhead).
  - CPU  time  = time.process_time() -- pure CPU cycles, no I/O wait.
  - Energy     = CPU_time * DEVICE_TDP_W  (millijoules estimate).
  Set DEVICE_TDP_W below to match the laptop/server hardware.
"""

import socket
import threading
import hashlib
import json
import secrets
import puf_utils as pu
from puf_utils import (
    PerfTimer, PhaseProfiler,
    ecc_gen, H, ccm_enc, ccm_dec,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Override TDP for this device (laptop/server -- higher than RPi)
pu.DEVICE_TDP_W = 15.0   # Watts -- typical laptop CPU

# ---- CONFIG ------------------------------------------------------------------
SERVER_HOST   = "0.0.0.0"
SERVER_PORT   = 9000
RESPONSE_BITS = 32   # 256-bit PUF responses

# ---- SIMULATED PUF -----------------------------------------------------------

def simulate_puf_response(device_id, challenge):
    """HMAC-SHA256 stand-in for a hardware PUF."""
    import hmac
    device_secret = hashlib.sha256(
        ("DEVICE_SECRET_" + device_id).encode()
    ).digest()
    return hmac.new(device_secret, challenge, hashlib.sha256).digest()

# ---- ENROLLMENT DB -----------------------------------------------------------
enrollment_db = {}


def enroll_pair(id_a, id_b):
    """
    Enrollment and Update Phase (paper Fig. 3).
    Every crypto step is timed individually; a summary table is printed.
    """
    print("\n[SERVER] Enrolling pair: {} <-> {}".format(id_a, id_b))
    prof = PhaseProfiler("SERVER Enrollment ({} <-> {})".format(id_a, id_b))

    # 1. Select random challenges
    with prof.measure("Random challenges"):
        Ca = secrets.token_bytes(RESPONSE_BITS)
        Cb = secrets.token_bytes(RESPONSE_BITS)

    # 2. Retrieve PUF responses
    with prof.measure("PUF(Ca) -- NodeA"):
        Ra = simulate_puf_response(id_a, Ca)

    with prof.measure("PUF(Cb) -- NodeB"):
        Rb = simulate_puf_response(id_b, Cb)

    # 3. ECC helper data
    with prof.measure("ECC.gen(Ra)"):
        ha = ecc_gen(Ra)

    with prof.measure("ECC.gen(Rb)"):
        hb = ecc_gen(Rb)

    # 4. Intermediary secrets
    with prof.measure("H(Ra, IDB) -> P1a"):
        P1a = H(Ra, id_b.encode())

    with prof.measure("H(Rb, IDA) -> P1b"):
        P1b = H(Rb, id_a.encode())

    with prof.measure("H(P1a) -> P2a"):
        P2a = H(P1a)

    with prof.measure("H(P1b) -> P2b"):
        P2b = H(P1b)

    # 5. OTP masks
    with prof.measure("XOR masks O1, O2"):
        O1 = bytes(a ^ b for a, b in zip(P1a, P1b))   # for B
        O2 = bytes(a ^ b for a, b in zip(P2a, P2b))   # for A

    # 6. Freshness nonces
    with prof.measure("Nonces m, n"):
        m = secrets.token_bytes(16)
        n = secrets.token_bytes(16)

    # 7. Encrypt mask for A: CCM.enc(H(Ra), O2 || m)
    with prof.measure("CCM.enc mask -> Xa"):
        key_a  = H(Ra)[:16]
        Xa = ccm_enc(key_a, O2 + m, m)

    # 8. Encrypt mask for B: CCM.enc(H(Rb), O1 || n)
    with prof.measure("CCM.enc mask -> Xb"):
        key_b  = H(Rb)[:16]
        Xb = ccm_enc(key_b, O1 + n, n)

    # Print performance table
    totals = prof.report()
    print("[SERVER] Enrollment CPU={:.3f}s  Energy={:.4f}J".format(
        totals["cpu_ms"], totals["energy_mj"]))

    record = {
        "Ca": Ca.hex(), "Cb": Cb.hex(),
        "ha": ha.hex(), "hb": hb.hex(),
        "O1": O1.hex(), "O2": O2.hex(),
        "m":  m.hex(),  "n":  n.hex(),
        "Xa": Xa.hex(), "Xb": Xb.hex(),
        "Ra": Ra.hex(), "Rb": Rb.hex(),  # server-side only
    }
    enrollment_db[(id_a, id_b)] = record
    return record


def handle_device(conn, addr):
    print("[SERVER] Connection from {}".format(addr))
    try:
        raw = conn.recv(65536)
        msg = json.loads(raw.decode())
        action = msg.get("action")

        if action == "enroll_request":
            id_self   = msg["id_self"]
            id_target = msg["id_target"]

            # Canonical key is always (NodeA, NodeB) regardless of who asks first.
            # This guarantees both devices share the exact same enrollment record —
            # the root cause of the Xb decryption failure was each device
            # triggering a fresh enroll_pair() with different random challenges.
            if id_self == "NodeA":
                canon_key = (id_self, id_target)    # (NodeA, NodeB)
            else:
                canon_key = (id_target, id_self)    # (NodeA, NodeB)

            if canon_key not in enrollment_db:
                # First device to connect — compute and cache the record
                print("[SERVER] No cached record for {}. Computing now...".format(canon_key))
                with PerfTimer("Total enroll_pair()") as t:
                    record = enroll_pair(canon_key[0], canon_key[1])
                print("[SERVER] enroll_pair() -- {}".format(t.short()))
            else:
                # Second device to connect — serve from cache (same Ra, Rb, masks)
                record = enrollment_db[canon_key]
                print("[SERVER] Reusing cached enrollment record for {}".format(canon_key))

            if id_self == "NodeA":
                response = {
                    "status":    "ok",
                    "role":      "A",
                    "id_self":   id_self,
                    "id_target": id_target,
                    "Ca": record["Ca"],
                    "Cb": record["Cb"],
                    "ha": record["ha"],
                    "O2": record["O2"],
                    "Xa": record["Xa"],
                    "m":  record["m"],
                }
            else:
                response = {
                    "status":    "ok",
                    "role":      "B",
                    "id_self":   id_self,
                    "id_target": id_target,
                    "Ca": record["Ca"],
                    "Cb": record["Cb"],
                    "hb": record["hb"],
                    "O1": record["O1"],
                    "Xb": record["Xb"],
                    "n":  record["n"],
                }

            conn.sendall(json.dumps(response).encode())
            print("[SERVER] Sent enrollment data to {}".format(id_self))

        elif action == "get_enrollment":
            id_self   = msg["id_self"]
            id_target = msg["id_target"]
            key = (id_self, id_target) if (id_self, id_target) in enrollment_db \
                  else (id_target, id_self)
            if key in enrollment_db:
                conn.sendall(json.dumps(
                    {"status": "ok", "record": enrollment_db[key]}
                ).encode())
            else:
                conn.sendall(json.dumps({"status": "not_found"}).encode())

        else:
            conn.sendall(json.dumps({"status": "unknown_action"}).encode())

    except Exception as e:
        print("[SERVER] Error: {}".format(e))
    finally:
        conn.close()


def main():
    print("=" * 60)
    print("  PUF-Based P2P Auth -- LOCAL SERVER")
    print("  Listening on {}:{}".format(SERVER_HOST, SERVER_PORT))
    print("  Device TDP : {} W (energy estimate)".format(pu.DEVICE_TDP_W))
    print("=" * 60)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((SERVER_HOST, SERVER_PORT))
    srv.listen(10)
    print("[SERVER] Ready. Waiting for enrollment requests...\n")

    while True:
        conn, addr = srv.accept()
        threading.Thread(
            target=handle_device, args=(conn, addr), daemon=True
        ).start()


if __name__ == "__main__":
    main()