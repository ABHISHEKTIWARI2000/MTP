import hashlib, time

POWER_WATTS = 5

def H(*args):
    return int(hashlib.sha256("".join(map(str, args)).encode()).hexdigest(), 16)

def monitor(label, r0, c0):
    r = time.perf_counter() - r0
    c = time.process_time() - c0
    print(f"\n--- {label} ---")
    print(f"Real Time: {r:.6f}s | CPU Time: {c:.6f}s | Energy: {r*POWER_WATTS:.6f}J")

def simulate_puf(seed):
    return hashlib.sha256(b"RPi3B_PUF_Silicon" + seed.to_bytes(16, "big")).digest()

def recover_keys(s_id, ex, ey):
    r = simulate_puf(s_id)
    kx = int.from_bytes(r[:16], "big")
    ky = int.from_bytes(r[16:], "big")
    return ex ^ kx, ey ^ ky
