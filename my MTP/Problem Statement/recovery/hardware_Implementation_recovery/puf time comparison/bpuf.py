import time
import hashlib
import hmac

# ========== Copy your exact BAPUF implementation here ==========
APUF1_MASTER = b"apuf1_master_key_32b_long_!!"
APUF2_MASTER = b"apuf2_master_key_32b_long_!!"

def BAPUF(challenge: bytes, sel: int) -> bytes:
    """64-bit challenge, sel=0 or 1 -> 64-bit response."""
    if len(challenge) != 8:
        raise ValueError("Challenge must be 8 bytes")
    master = APUF1_MASTER if (sel & 1) == 0 else APUF2_MASTER
    h = hmac.new(master, challenge, hashlib.sha256).digest()
    return h[:8]   # 64-bit response
# ================================================================

def measure_bpuf_time(iterations=10000):
    # Prepare a fixed challenge and SEL
    challenge = b'\xaa\xbb\xcc\xdd\xee\xff\x00\x11'
    sel = 0

    # Warm-up
    for _ in range(100):
        _ = BAPUF(challenge, sel)

    # Measure
    start = time.perf_counter_ns()
    for _ in range(iterations):
        _ = BAPUF(challenge, sel)
    end = time.perf_counter_ns()

    total_ns = end - start
    avg_ns = total_ns / iterations
    avg_ms = avg_ns / 1_000_000
    print(f"Total time for {iterations} BAPUF calls: {total_ns / 1_000_000:.3f} ms")
    print(f"Average BAPUF time: {avg_ns:.2f} ns = {avg_ms:.6f} ms")
    return avg_ms

if __name__ == "__main__":
    T_bpuf = measure_bpuf_time()
    print(f"\nUse T_bpuf = {T_bpuf:.6f} ms for your theoretical table.")