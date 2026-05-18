import socket
import pickle
import hashlib
import threading
import time
import psutil
import os
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

KGW_AS = "sharedGWKey"  # Shared key with AS

# ---------------------------
# Diffie-Hellman parameters (RFC 3526, 2048-bit MODP group)
# ---------------------------
p = 0xFFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF
g = 2

# ---------------------------
# Crypto Helpers
# ---------------------------
def derive_key_from_bytes(b):
    if isinstance(b, str):
        try:
            b = bytes.fromhex(b)
        except ValueError:
            b = b.encode()
    return hashlib.sha256(b).digest()

def aes_gcm_decrypt(key: bytes, enc: tuple) -> dict:
    """Decrypt AES-GCM encrypted message"""
    nonce, ciphertext, tag = enc
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return pickle.loads(cipher.decrypt_and_verify(ciphertext, tag))

def H(x):
    if isinstance(x, str):
        x = x.encode()
    return hashlib.sha256(x).hexdigest()

# ---------------------------
# TCP Helpers (robust)
# ---------------------------
def recv_encrypted_tcp(conn, key_bytes):
    buffer = b""
    while True:
        try:
            chunk = conn.recv(4096)
            if not chunk:
                raise ConnectionError("Socket closed before full message received")
            buffer += chunk
            enc = pickle.loads(buffer)
            return aes_gcm_decrypt(derive_key_from_bytes(key_bytes), enc)
        except EOFError:
            continue

# ---------------------------
# AS Listener (receives session keys)
# ---------------------------
# def as_listener(node_keys):
#     server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
#     server.bind(("0.0.0.0", 7000))
#     server.listen(5)
#     print("[GW] AS listener started on port 7000")
#     while True:
#         conn, addr = server.accept()
#         print(f"[GW] AS connected from {addr}")
#         try:
#             data = recv_encrypted_tcp(conn, KGW_AS)
#             if data:
#                 # Expecting at least {"IDD": ..., "KGW_D": ...}
#                 if "IDD" in data and "KGW_D" in data:
#                     node_id = data["IDD"]
#                     key = data["KGW_D"]
#                     node_keys[node_id] = key
#                     print(f"[GW] Stored key for {node_id}: {key}")
#                 else:
#                     print("[GW] Received AS message without IDD/KGW_D")
#         except Exception as e:
#             print(f"[GW] AS handler error: {e}")
#         finally:
#             conn.close()

def as_listener(node_keys):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("0.0.0.0", 7000))
    server.listen(5)
    print("[GW] AS listener started on port 7000")

    while True:
        conn, addr = server.accept()
        print(f"[GW] AS connected from {addr}")

        try:
            while True:
                try:
                    data = recv_encrypted_tcp(conn, KGW_AS)
                except ConnectionError:
                    print("[GW] AS connection closed")
                    break
                except EOFError:
                    break

                if not data:
                    break

                # Expecting {"IDD": ..., "KGW_D": ...}
                if "IDD" in data and "KGW_D" in data:
                    node_id = data["IDD"]
                    key = data["KGW_D"]

                    node_keys[node_id] = key

                    print(f"[GW] Stored key for {node_id}")
                    print(f"[GW] Session key: {key}")

                else:
                    print("[GW] Received unexpected AS message:", data)

        except Exception as e:
            print(f"[GW] AS handler error: {e}")

        finally:
            conn.close()
            print("[GW] AS connection closed\n")

# ---------------------------
# Node Key Update Handler
# ---------------------------
def handle_node_key_update(conn, node_keys):
    PHASE_NAME = "Key Update (Gateway)"
    process = psutil.Process(os.getpid())
    phase_start = time.time()
    cpu_start = process.cpu_times()
    mem_start = process.memory_info().rss / (1024 ** 2)

    try:
        # Receive (node_id, encrypted_blob)
        data = pickle.loads(conn.recv(4096))
        if not isinstance(data, tuple) or len(data) != 2:
            print("[GW] Invalid message format")
            return
        node_id, encrypted_blob = data

        if node_id not in node_keys:
            print(f"[GW] Unknown node {node_id}")
            return

        current_key_str = node_keys[node_id]
        key_bytes = derive_key_from_bytes(current_key_str)

        # Decrypt blob to get B and t3
        nonce, ciphertext, tag = encrypted_blob
        cipher = AES.new(key_bytes, AES.MODE_GCM, nonce=nonce)
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
        msg = pickle.loads(plaintext)
        B = msg['B']
        t3 = msg['t3']

        # Timestamp check
        if abs(int(time.time()) - int(t3)) > 10:
            print("[GW] Timestamp expired")
            return

        # Generate own private exponent and compute A
        a = int.from_bytes(get_random_bytes(32), 'big') % p
        A = pow(g, a, p)
        t4 = str(int(time.time()))

        # Prepare response
        resp = {'A': A, 't4': t4}
        resp_pickle = pickle.dumps(resp)
        cipher = AES.new(key_bytes, AES.MODE_GCM)
        ciphertext, tag = cipher.encrypt_and_digest(resp_pickle)
        encrypted_resp = (cipher.nonce, ciphertext, tag)
        conn.send(pickle.dumps(encrypted_resp))

        # Compute new shared key
        shared = pow(B, a, p)
        new_key_str = H(str(shared))
        node_keys[node_id] = new_key_str
        print(f"[GW] Key updated for {node_id}: new key {new_key_str}")

    except Exception as e:
        print(f"[GW] Error in key update: {e}")

    finally:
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
        conn.close()

# ---------------------------
# Node Listener (accepts key update connections)
# ---------------------------
def node_listener(node_keys):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("0.0.0.0", 8000))
    server.listen(5)
    print("[GW] Node key update listener started on port 8000")
    while True:
        conn, addr = server.accept()
        print(f"[GW] Node connection from {addr}")
        handle_node_key_update(conn, node_keys)
        conn.close()

# ---------------------------
# Main Gateway Starter
# ---------------------------
def start_gateway():
    node_keys = {}  # dictionary: node_id -> current_key

    # Start AS listener thread
    as_thread = threading.Thread(target=as_listener, args=(node_keys,), daemon=True)
    as_thread.start()

    # Start node listener (runs in main thread, or could also be a thread)
    node_listener(node_keys)

if __name__ == "__main__":
    start_gateway()