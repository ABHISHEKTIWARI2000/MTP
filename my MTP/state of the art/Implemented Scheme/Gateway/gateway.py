import socket
import pickle
import hashlib
from Crypto.Cipher import AES

KGW_AS = "sharedGWKey"  # Shared key with AS

# ---------------------------
# Crypto Helpers
# ---------------------------

def derive_key_from_bytes(key_bytes: str) -> bytes:
    return hashlib.sha256(key_bytes.encode()).digest()

def aes_gcm_decrypt(key: bytes, enc: tuple) -> dict:
    """Decrypt AES-GCM encrypted message"""
    nonce, ciphertext, tag = enc
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return pickle.loads(cipher.decrypt_and_verify(ciphertext, tag))

# ---------------------------
# TCP Helpers (robust)
# ---------------------------

def recv_encrypted_tcp(conn, key_bytes):
    """
    Receive an AES-GCM encrypted pickle object over TCP.
    Handles fragmented TCP messages.
    """
    buffer = b""
    while True:
        try:
            chunk = conn.recv(4096)
            if not chunk:
                raise ConnectionError("Socket closed before full message received")
            buffer += chunk
            # Try to unpickle
            enc = pickle.loads(buffer)
            # Successfully unpickled
            return aes_gcm_decrypt(derive_key_from_bytes(key_bytes), enc)
        except EOFError:
            # Incomplete data, keep reading
            continue

# ---------------------------
# Gateway Server
# ---------------------------

def start_gateway():
    PHASE_NAME = "Session Key Reception (Gateway)"
    import psutil, time, os, csv

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("0.0.0.0", 7000))
    server.listen(1)
    print("[GW] Listening on 7000 for AS")

    conn, addr = server.accept()
    process = psutil.Process(os.getpid())
    phase_start = time.time()
    cpu_start = process.cpu_times()
    mem_start = process.memory_info().rss / (1024 ** 2)
    print(f"[GW] Connected by {addr}")

    while True:
        try:
            data = recv_encrypted_tcp(conn, KGW_AS)
            if not data:
                break
            print(f"[GW] Received session info: {data}")

            # Extract the actual session key if sent
            if "KGW_D" in data:
                KGW_D = data["KGW_D"]
                print(f"[GW] Received session key KGW_D: {KGW_D}")

            # Optional: verify auth_tokenD if needed
            elif "auth_tokenD" in data and "ts2" in data:
                print(f"[GW] Received auth_tokenD for verification (optional)")

        except (ConnectionError, EOFError):
            # Connection closed gracefully
            break
        except Exception as e:
            print(f"[GW] Error receiving: {e}")
            break

    conn.close()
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
    server.close()

if __name__ == "__main__":
    start_gateway()
