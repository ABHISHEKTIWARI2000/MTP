import socket
import pickle
import hashlib
import time
import psutil
import os
from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend

DEVICE_ID = "DeviceA"
SECRET = "secret_key_A"          # For PUF simulation (must match gateway's secret)

# -------------------------------------------------------------------
# PUF simulation (replace with actual PUF reading on Raspberry Pi)
# -------------------------------------------------------------------
def puf_eval(challenge: str) -> bytes:
    return hashlib.sha256(SECRET.encode() + challenge.encode()).digest()

# -------------------------------------------------------------------
# Fuzzy extractor stub (no noise – replace with real ECC if needed)
# -------------------------------------------------------------------
def fuzzy_rep(noisy_response: bytes, helper: bytes) -> bytes:
    return noisy_response

# -------------------------------------------------------------------
# Cryptographic helpers
# -------------------------------------------------------------------
def H(data) -> bytes:
    """SHA-256 hash, accepts bytes or str."""
    if isinstance(data, str):
        data = data.encode()
    elif isinstance(data, int):
        data = str(data).encode()
    return SHA256.new(data).digest()

# ECC parameters (NIST P-256)
curve = ec.SECP256R1()

def generate_ephemeral_key():
    return ec.generate_private_key(curve, default_backend())

def public_key_bytes(pub_key) -> bytes:
    return pub_key.public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint
    )

def public_key_from_bytes(data: bytes):
    return ec.EllipticCurvePublicKey.from_encoded_point(curve, data)

# -------------------------------------------------------------------
# Device A authentication class
# -------------------------------------------------------------------
class DeviceA:
    def __init__(self):
        self.mask = None   # (other_id, own_challenge, own_helper, omega)

    def load_mask(self, other_id: str, own_challenge: str, own_helper: bytes, omega: bytes):
        """Load the authentication mask obtained during enrollment."""
        self.mask = (other_id, own_challenge, own_helper, omega)

    def authenticate_with(self, target_host: str, target_port: int):
        """Initiate mutual authentication with Device B."""
        PHASE_NAME = "Authentication (Device A)"
        process = psutil.Process(os.getpid())
        phase_start = time.time()
        cpu_start = process.cpu_times()
        mem_start = process.memory_info().rss / (1024 ** 2)

        if self.mask is None:
            print("[A] No mask loaded. Please enroll first.")
            return

        other_id, own_challenge, own_helper, omega = self.mask

        # 1. Generate nonce T_a and send to B
        T_a = get_random_bytes(16)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect((target_host, target_port))
        sock.send(pickle.dumps((DEVICE_ID, T_a)))
        print(f"[A] Sent T_a = {T_a.hex()}")

        # 2. Receive Q_a from B
        data = sock.recv(4096)
        if not data:
            print("[A] No response from B")
            sock.close()
            return
        Q_a = pickle.loads(data)          # (nonce, ciphertext, tag)

        # 3. Recover own PUF response and compute P_ia
        r_noisy = puf_eval(own_challenge)
        r = fuzzy_rep(r_noisy, own_helper)
        P_ia = H(r + other_id.encode())   # key to decrypt Q_a

        # 4. Decrypt Q_a
        nonce, ciphertext, tag = Q_a
        cipher = AES.new(P_ia, AES.MODE_CCM, nonce=nonce)
        try:
            plain = cipher.decrypt_and_verify(ciphertext, tag)
            M, T_a_received = pickle.loads(plain)   # M = n_a·P (bytes)
        except Exception as e:
            print(f"[A] Decryption failed: {e}")
            sock.close()
            return

        if T_a_received != T_a:
            print("[A] T_a mismatch! Authentication failed.")
            sock.close()
            return

        print("[A] Device B authenticated (first step).")

        # 5. Compute P_2a and recover P_2b from omega
        P_2a = H(P_ia)                     # P_2a = H(P_ia)
        # omega is Ω_2 = P_2a ⊕ P_2b  (from enrollment)
        P_2b = bytes(a ^ b for a, b in zip(omega, P_2a))

        # 6. Generate own ephemeral DH key pair
        priv_b = generate_ephemeral_key()
        pub_b = priv_b.public_key()
        pub_b_bytes = public_key_bytes(pub_b)

        # 7. Generate nonce T_b and send Q_b
        T_b = get_random_bytes(16)
        plain = pickle.dumps((pub_b_bytes, T_b))
        cipher = AES.new(P_2b, AES.MODE_CCM)
        ciphertext, tag = cipher.encrypt_and_digest(plain)
        Q_b = (cipher.nonce, ciphertext, tag)
        sock.send(pickle.dumps(Q_b))
        print(f"[A] Sent Q_b")

        # 8. Compute session key
        pub_a = public_key_from_bytes(M)   # B's public key
        shared_secret = priv_b.exchange(ec.ECDH(), pub_a)
        sk = H(shared_secret)
        print(f"[A] Session key established: {sk.hex()}")

        sock.close()

        # --- Measurement end ---
        phase_end = time.time()
        cpu_end = process.cpu_times()
        mem_end = process.memory_info().rss / (1024 ** 2)

        wall_time = phase_end - phase_start
        cpu_user = cpu_end.user - cpu_start.user
        cpu_sys = cpu_end.system - cpu_start.system
        cpu_total = cpu_user + cpu_sys
        cpu_usage = (cpu_total / wall_time) * 100 if wall_time > 0 else 0
        mem_diff = mem_end - mem_start
        energy = 5 * wall_time * (cpu_usage / 100)

        print(f"\n=== {PHASE_NAME} ===")
        print(f"Time: {wall_time:.6f}s | CPU: {cpu_usage:.2f}% | MemΔ: {mem_diff:.3f} MB | Energy≈ {energy:.6f} J\n")
        # -----------------------

        return sk

# -------------------------------------------------------------------
# Example usage (mask must be loaded from enrollment)
# -------------------------------------------------------------------
if __name__ == "__main__":
    # In practice, the mask would be read from a file after enrollment.
    # Here we use placeholder values – replace with actual data.
    device = DeviceA()
    # device.load_mask("DeviceB", "challenge_A_for_B", b"helper_A", b"omega_A")
    # device.authenticate_with("192.168.1.138", 8000)

    # For testing with localhost:
    # (Ensure Device B is running and the masks are consistent)
    # device.load_mask("DeviceB", "challenge_A", b"helper_A", b"omega_A")
    # device.authenticate_with("127.0.0.1", 8000)
