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

DEVICE_ID = "DeviceB"
SECRET = "secret_key_B"          # For PUF simulation

# -------------------------------------------------------------------
# PUF simulation
# -------------------------------------------------------------------
def puf_eval(challenge: str) -> bytes:
    return hashlib.sha256(SECRET.encode() + challenge.encode()).digest()

# -------------------------------------------------------------------
# Fuzzy extractor stub
# -------------------------------------------------------------------
def fuzzy_rep(noisy_response: bytes, helper: bytes) -> bytes:
    return noisy_response

# -------------------------------------------------------------------
# Cryptographic helpers
# -------------------------------------------------------------------
def H(data) -> bytes:
    if isinstance(data, str):
        data = data.encode()
    elif isinstance(data, int):
        data = str(data).encode()
    return SHA256.new(data).digest()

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
# Device B authentication class
# -------------------------------------------------------------------
class DeviceB:
    def __init__(self):
        self.mask = None   # (other_id, own_challenge, own_helper, omega)

    def load_mask(self, other_id: str, own_challenge: str, own_helper: bytes, omega: bytes):
        self.mask = (other_id, own_challenge, own_helper, omega)

    def start_authentication_server(self, host: str, port: int):
        """Listen for one incoming authentication request from A."""
        PHASE_NAME = "Authentication (Device B)"
        process = psutil.Process(os.getpid())
        phase_start = time.time()
        cpu_start = process.cpu_times()
        mem_start = process.memory_info().rss / (1024 ** 2)

        if self.mask is None:
            print("[B] No mask loaded.")
            return

        other_id, own_challenge, own_helper, omega = self.mask

        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind((host, port))
        server.listen(1)
        print(f"[B] Listening on {host}:{port}")

        conn, addr = server.accept()
        print(f"[B] Connection from {addr}")

        # 1. Receive (ID_A, T_a) from A
        data = conn.recv(4096)
        if not data:
            print("[B] No data received")
            conn.close()
            server.close()
            return
        id_a, T_a = pickle.loads(data)
        if id_a != other_id:
            print(f"[B] Unexpected ID: {id_a}")
            conn.close()
            server.close()
            return
        print(f"[B] Received T_a = {T_a.hex()}")

        # 2. Recover own PUF response and compute P_ib
        r_noisy = puf_eval(own_challenge)
        r = fuzzy_rep(r_noisy, own_helper)
        P_ib = H(r + other_id.encode())      # P_ib = H(R_b, ID_A)

        # 3. Compute P_ia using omega (Ω_1 = P_ia ⊕ P_ib)
        P_ia = bytes(a ^ b for a, b in zip(omega, P_ib))

        # 4. Generate ephemeral DH key pair for B (n_a)
        priv_a = generate_ephemeral_key()
        pub_a = priv_a.public_key()
        pub_a_bytes = public_key_bytes(pub_a)

        # 5. Generate own nonce T_b
        T_b = get_random_bytes(16)

        # 6. Encrypt (pub_a_bytes, T_a) with P_ia and send Q_a
        plain = pickle.dumps((pub_a_bytes, T_a))
        cipher = AES.new(P_ia, AES.MODE_CCM)
        ciphertext, tag = cipher.encrypt_and_digest(plain)
        Q_a = (cipher.nonce, ciphertext, tag)
        conn.send(pickle.dumps(Q_a))
        print(f"[B] Sent Q_a")

        # 7. Receive Q_b from A
        data = conn.recv(4096)
        if not data:
            print("[B] No response from A")
            conn.close()
            server.close()
            return
        Q_b = pickle.loads(data)

        # 8. Compute P_2b and decrypt Q_b
        P_2b = H(P_ib)
        nonce, ciphertext, tag = Q_b
        cipher = AES.new(P_2b, AES.MODE_CCM, nonce=nonce)
        try:
            plain = cipher.decrypt_and_verify(ciphertext, tag)
            pub_b_bytes, T_b_received = pickle.loads(plain)
        except Exception as e:
            print(f"[B] Decryption of Q_b failed: {e}")
            conn.close()
            server.close()
            return

        if T_b_received != T_b:
            print("[B] T_b mismatch! Authentication failed.")
            conn.close()
            server.close()
            return

        print("[B] Device A authenticated.")

        # 9. Compute session key
        pub_b = public_key_from_bytes(pub_b_bytes)
        shared_secret = priv_a.exchange(ec.ECDH(), pub_b)
        sk = H(shared_secret)
        print(f"[B] Session key established: {sk.hex()}")

        conn.close()
        server.close()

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
# Example usage
# -------------------------------------------------------------------
if __name__ == "__main__":
    device = DeviceB()
    # device.load_mask("DeviceA", "challenge_B_for_A", b"helper_B", b"omega_B")
    # device.start_authentication_server("0.0.0.0", 8000)
