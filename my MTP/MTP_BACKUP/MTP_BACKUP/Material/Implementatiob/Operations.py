import time
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes
from Crypto.Util.number import getPrime, inverse

def measure_operation(operation_fn, iterations):
    total_time = 0
    for _ in range(iterations):
        start = time.perf_counter()
        operation_fn()
        end = time.perf_counter()
        total_time += (end - start)
    return (total_time / iterations) * 1000  # Average per execution in ms

# Benchmark parameters
ITERATIONS = 100
WARMUP_RUNS = 10  # Added for stable measurements

# Operations with warmup
def warmup():
    for _ in range(WARMUP_RUNS):
        random_number_generation()
        sha256_hash()
        xor_operation()
        modular_exponentiation()

# Operations
def random_number_generation():
    get_random_bytes(32)

def sha256_hash():
    data = b"test data" * 100
    SHA256.new(data).digest()

def xor_operation():
    a = bytes([0x01, 0x02, 0x03, 0x04])
    b = bytes([0x05, 0x06, 0x07, 0x08])
    bytes(x ^ y for x, y in zip(a, b))

def modular_exponentiation():
    base = 1234567
    exponent = 7654321
    modulus = 2**256 - 189
    pow(base, exponent, modulus)

# Run warmup first
warmup()

# Measure with explicit iterations parameter
results = {
    "Random Generation": measure_operation(random_number_generation, ITERATIONS),
    "SHA-256 Hashing": measure_operation(sha256_hash, ITERATIONS),
    "XOR Operation": measure_operation(xor_operation, ITERATIONS),
    "Modular Exponentiation": measure_operation(modular_exponentiation, ITERATIONS)
}

# Formatted output
print(f"Benchmark Results ({ITERATIONS} iterations average):")
for operation, duration in results.items():
    print(f"• {operation.ljust(22)}: {duration:.4f} ms")
