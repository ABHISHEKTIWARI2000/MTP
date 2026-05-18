import time
import hashlib
import hmac

# ========== Copy your exact APUF implementation here ==========
APUF_MASTER = b"apuf_master_key_32b_long_!!!"   # use your actual master key

def APUF(challenge: bytes) -> bytes:
    """64-bit challenge -> 64-bit deterministic response."""
    if len(challenge) != 8:
        raise ValueError("Challenge must be 64 bits (8 bytes)")
    h = hmac.new(APUF_MASTER, challenge, hashlib.sha256).digest()
    return h[:8]   # 64-bit response
# ================================================================

def measure_apuf_time(iterations=10000):
    # Fixed challenge (can be any 8-byte value)
    challenge = b'\xaa\xbb\xcc\xdd\xee\xff\x00\x11'

    # Warm-up: run APUF a few times to ensure code is loaded
    for _ in range(100):
        _ = APUF(challenge)

    # Measure
    start = time.perf_counter_ns()
    for _ in range(iterations):
        _ = APUF(challenge)
    end = time.perf_counter_ns()

    total_ns = end - start
    avg_ns = total_ns / iterations
    avg_ms = avg_ns / 1_000_000
    print(f"Total time for {iterations} APUF calls: {total_ns / 1_000_000:.3f} ms")
    print(f"Average APUF time: {avg_ns:.2f} ns = {avg_ms:.6f} ms")
    return avg_ms

if __name__ == "__main__":
    T_apuf = measure_apuf_time()
    print(f"\nUse T_apuf = {T_apuf:.6f} ms for your theoretical table.")