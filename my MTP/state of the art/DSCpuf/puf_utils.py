#!/usr/bin/env python3
"""
puf_utils.py -- Shared cryptographic primitives + CPU/energy profiling.

Energy estimation uses device TDP (Thermal Design Power):
  - Raspberry Pi 4B : ~4.0 W total board power
  - Laptop (x86)    : ~15.0 W CPU TDP
Set DEVICE_TDP_W to match your hardware before running.

CPU time is measured via time.process_time() which counts only
CPU-consumed seconds (excludes I/O wait), giving a fair cross-device
comparison.
"""

import hashlib
import hmac as _hmac
import time
import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ---- ENERGY CONFIG -----------------------------------------------------------
# Override this in node_a.py / node_b.py / server.py if needed.
DEVICE_TDP_W = 5.0   # Watts -- default: Raspberry Pi 4B


def joules(cpu_seconds):
    """Convert CPU seconds to estimated energy in millijoules."""
    return cpu_seconds * DEVICE_TDP_W 


# ---- PERF TIMER --------------------------------------------------------------

class PerfTimer(object):
    """
    Context manager measuring wall time, CPU time, and estimated energy.

    Usage:
        with PerfTimer("PUF query") as t:
            result = do_work()
        print(t.summary())
    """
    def __init__(self, label="operation"):
        self.label  = label
        self.wall_s = 0.0
        self.cpu_s  = 0.0
        self.mj     = 0.0

    def __enter__(self):
        self._wall0 = time.monotonic()
        self._cpu0  = time.process_time()
        return self

    def __exit__(self, *_):
        self.wall_s = time.monotonic()    - self._wall0
        self.cpu_s  = time.process_time() - self._cpu0
        self.mj     = joules(self.cpu_s)

    def summary(self):
        return (
            "  [{}]\n"
            "    Wall time  : {:.3f} s\n"
            "    CPU  time  : {:.3f} s\n"
            "    Energy est : {:.4f} J  (@ {}W TDP)"
        ).format(
            self.label,
            self.wall_s,
            self.cpu_s,
            self.j,
            DEVICE_TDP_W,
        )

    def short(self):
        return "wall={:.2f}s cpu={:.2f}s energy={:.4f}J".format(
            self.wall_s, self.cpu_s, selfmj
        )


# ---- PHASE PROFILER ----------------------------------------------------------

class PhaseProfiler(object):
    """
    Accumulates PerfTimers and prints a summary table at the end.

    Usage:
        prof = PhaseProfiler("Enrollment")
        with prof.measure("PUF"):
            Ra = simulate_puf(...)
        with prof.measure("ECC gen"):
            ha = ecc_gen(Ra)
        prof.report()
    """
    def __init__(self, phase_name="Phase"):
        self.name   = phase_name
        self.timers = []

    def measure(self, label):
        t = PerfTimer(label)
        self.timers.append(t)
        return t

    def report(self):
        total_wall = sum(t.wall_s for t in self.timers)
        total_cpu  = sum(t.cpu_s  for t in self.timers)
        total_mj   = sum(t.mj     for t in self.timers)

        sep = "=" * 60
        dash = "-" * 60
        print("\n" + sep)
        print("  PERFORMANCE REPORT -- {}".format(self.name))
        print(sep)
        print("  {:<24} {:>10} {:>10} {:>12}".format(
            "Operation", "Wall(s)", "CPU(s)", "Energy(J)"))
        print(dash)
        for t in self.timers:
            print("  {:<24} {:>10.3f} {:>10.3f} {:>12.4f}".format(
                t.label,
                t.wall_s ,
                t.cpu_s,
                t.mj,
            ))
        print(dash)
        print("  {:<24} {:>10.3f} {:>10.3f} {:>12.4f}".format(
            "TOTAL",
            total_wall,
            total_cpu,
            total_mj,
        ))
        print("  (Energy estimated @ {} W device TDP)".format(DEVICE_TDP_W))
        print(sep + "\n")
        return {
            "wall_ms":   total_wall,
            "cpu_ms":    total_cpu,
            "energy_mj": total_mj,
        }


# ---- CRYPTO PRIMITIVES -------------------------------------------------------

def simulate_puf(device_id, challenge):
    """
    Simulate a strong PUF response via HMAC-SHA256(device_secret, challenge).
    Replace with actual hardware PUF read on FPGA/ASIC deployments.
    """
    device_secret = hashlib.sha256(
        ("DEVICE_SECRET_" + device_id).encode()
    ).digest()
    return _hmac.new(device_secret, challenge, hashlib.sha256).digest()


def ecc_gen(response):
    """
    Generate ECC helper data (simulation: SHA256 XOR pad).
    Real systems use BCH or Reed-Solomon syndrome bits.
    """
    pad = hashlib.sha256(response + b"helper").digest()
    return bytes(a ^ b for a, b in zip(response, pad))


def ecc_rep(noisy_response, helper_data):
    """Reconstruct clean PUF response from noisy output + helper data."""
    pad = hashlib.sha256(noisy_response + b"helper").digest()
    return bytes(a ^ b for a, b in zip(helper_data, pad))


def H(*args):
    """H(x, y, ...) = SHA-256(x || y || ...)"""
    h = hashlib.sha256()
    for a in args:
        if isinstance(a, str):
            a = a.encode()
        elif isinstance(a, int):
            a = a.to_bytes((a.bit_length() + 7) // 8 or 1, "big")
        h.update(a)
    return h.digest()


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def ccm_enc(key, plaintext, nonce):
    """AES-GCM authenticated encryption (CCM substitute)."""
    return AESGCM(key[:16]).encrypt(nonce[:12], plaintext, None)


def ccm_dec(key, ciphertext, nonce):
    """AES-GCM decryption. Returns None if authentication fails."""
    try:
        return AESGCM(key[:16]).decrypt(nonce[:12], ciphertext, None)
    except Exception:
        return None


def random_nonce(n=32):
    return secrets.token_bytes(n)


def session_key(na, nb):
    """sk = H(na, nb)"""
    return H(na, nb)