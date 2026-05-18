import hashlib
import time
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from Crypto.Cipher import AES

# --- CONFIGURATION ---
# Average active power consumption in Watts (Estimate for RPi 4)
# For accurate readings, use a hardware sensor (e.g., INA219).
RPI_AVG_POWER_WATTS = 5.0 

class PerformanceMonitor:
    def __init__(self, task_name="Task"):
        self.task_name = task_name
        self.start_wall = 0
        self.start_cpu = 0
        self.end_wall = 0
        self.end_cpu = 0

    def start(self):
        self.start_wall = time.perf_counter() # High precision wall clock
        self.start_cpu = time.process_time()  # CPU time (excludes sleep/IO)

    def stop(self):
        self.end_wall = time.perf_counter()
        self.end_cpu = time.process_time()
        self.print_stats()

    def print_stats(self):
        wall_time_ms = (self.end_wall - self.start_wall) * 1000
        cpu_time_ms = (self.end_cpu - self.start_cpu) * 1000
        
        # Energy (Joules) = Power (Watts) * Time (Seconds)
        # Using Wall time for energy because the device is powered on during IO/Sleep too
        energy_mj = (wall_time_ms / 1000.0) * RPI_AVG_POWER_WATTS * 1000

        print(f"--- [{self.task_name}] Metrics ---")
        print(f"   > Wall Time  : {wall_time_ms:.4f} ms")
        print(f"   > CPU Time   : {cpu_time_ms:.4f} ms")
        print(f"   > Energy Est.: {energy_mj:.4f} mJ (assuming {RPI_AVG_POWER_WATTS}W constant)")
        print("--------------------------------")

# --- EXISTING CRYPTO FUNCTIONS ---
def generate_ecc_keys():
    priv_key = ec.generate_private_key(ec.SECP256R1())
    pub_key = priv_key.public_key()
    return priv_key, pub_key

def encrypt_data(key, plaintext, ad):
    cipher = AES.new(key, AES.MODE_GCM)
    cipher.update(ad.encode())
    ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode())
    return ciphertext, tag, cipher.nonce