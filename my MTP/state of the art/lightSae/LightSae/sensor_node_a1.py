import socket, json, struct, time, psutil, os
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from hashlib import sha256

# ============================================================
# PERFORMANCE MONITORING
# ============================================================
process = psutil.Process(os.getpid())
start_time = time.time()
cpu_times_start = process.cpu_times()
# ============================================================

Ki = sha256(b"gateway-nodeA-shared-key").digest()

GATEWAY_IP = "192.168.1.128"  # PC IP (Gateway)
NODEB_IP   = "192.168.1.113"  # Node B IP
GW_PORT = 9000
B_PORT  = 9001

def f_encrypt(key, plaintext, aad=b""):
    iv = get_random_bytes(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
    cipher.update(aad)
    ct, tag = cipher.encrypt_and_digest(plaintext)
    return iv + tag + ct

def recv_all(sock, n):
    data = b''
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("socket closed")
        data += chunk
    return data

if __name__ == "__main__":
    IDB = "NodeB"

    # ---- Connect to Gateway ----
    gw = socket.socket()
    gw.connect((GATEWAY_IP, GW_PORT))
    print("[Node A] Connected to Gateway.")
    t_gw_conn = time.time()

    # ---- Send request to Gateway ----
    req = json.dumps({"IDB": IDB}).encode()
    gw.sendall(struct.pack("!I", len(req)))
    gw.sendall(req)
    print("[Node A] Sent request to Gateway.")
    t_req_sent = time.time()

    # ---- Receive fKi(α) from Gateway ----
    enc_len = struct.unpack("!I", recv_all(gw, 4))[0]
    enc_alpha = recv_all(gw, enc_len)
    print("[Node A] Received fKi(α) from Gateway.")
    t_alpha_recv = time.time()

    # ---- Connect to Node B ----
    b = socket.socket()
    b.connect((NODEB_IP, B_PORT))
    print("[Node A] Connected to Node B.")
    t_b_conn = time.time()

    # ---- Forward α to Node B ----
    b.sendall(struct.pack("!I", len(enc_alpha)))
    b.sendall(enc_alpha)
    print("[Node A] Forwarded fKi(α) to Node B.")
    t_alpha_sent = time.time()

    # ---- Receive fKi(β, IDB, PubKey) from Node B ----
    blob_len = struct.unpack("!I", recv_all(b, 4))[0]
    blob = recv_all(b, blob_len)
    print("[Node A] Received fKi(β, IDB, PubKey) from Node B.")
    t_beta_recv = time.time()

    # ---- Forward to Gateway ----
    gw.sendall(struct.pack("!I", len(blob)))
    gw.sendall(blob)
    print("[Node A] Forwarded fKi(β, IDB, PubKey) to Gateway.")
    t_beta_sent = time.time()

    gw.close()
    b.close()
    t_done = time.time()
    print("[Node A] Done.")

    # ============================================================
    # PERFORMANCE CALCULATIONS
    # ============================================================
    end_time = time.time()
    cpu_times_end = process.cpu_times()

    user_time = cpu_times_end.user - cpu_times_start.user
    system_time = cpu_times_end.system - cpu_times_start.system
    total_cpu_time = user_time + system_time
    wall_time = end_time - start_time
    cpu_usage_percent = (total_cpu_time / wall_time) * 100 if wall_time > 0 else 0
    mem_usage = process.memory_info().rss / (1024 * 1024)

    # ============================================================
    # PRINT METRICS
    # ============================================================
    print("\n=== SESSION KEY PHASE METRICS (Node A) ===")
    print(f"Connect → Gateway     : {t_gw_conn - start_time:.6f} s")
    print(f"Send request          : {t_req_sent - t_gw_conn:.6f} s")
    print(f"Recv fKi(α)           : {t_alpha_recv - t_req_sent:.6f} s")
    print(f"Connect → NodeB       : {t_b_conn - t_alpha_recv:.6f} s")
    print(f"Send fKi(α) to NodeB  : {t_alpha_sent - t_b_conn:.6f} s")
    print(f"Recv fKi(β,IDB,PubKey): {t_beta_recv - t_alpha_sent:.6f} s")
    print(f"Send to Gateway       : {t_beta_sent - t_beta_recv:.6f} s")
    print(f"-------------------------------------------")
    print(f"Total time            : {wall_time:.6f} s")
    print(f"CPU Usage (accurate)  : {cpu_usage_percent:.2f}%")
    print(f"Memory Usage          : {mem_usage:.2f} MB")
    print("===========================================\n")
import socket, json, struct, random, time, psutil, os
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.PublicKey import RSA
from hashlib import sha256

# ============================================================
# PERFORMANCE MONITORING — start tracking
# ============================================================
process = psutil.Process(os.getpid())
start_time = time.time()
cpu_times_start = process.cpu_times()
# ============================================================

HOST = "0.0.0.0"
PORT = 9001
IDB = "NodeB"

p = 0xF7E75FDC469067FFDC4E847C51F452DF
g = 2
Ki = sha256(b"gateway-nodeA-shared-key").digest()

def f_encrypt(key, plaintext, aad=b""):
    iv = get_random_bytes(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
    cipher.update(aad)
    ct, tag = cipher.encrypt_and_digest(plaintext)
    return iv + tag + ct

def f_decrypt(key, blob, aad=b""):
    iv, tag, ct = blob[:12], blob[12:28], blob[28:]
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
    cipher.update(aad)
    return cipher.decrypt_and_verify(ct, tag)

def recv_all(sock, n):
    data = b''
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("socket closed")
        data += chunk
    return data

if __name__ == "__main__":
    # ---- Generate β and RSA keypair ----
    t_start_comp = time.time()
    b = random.randrange(2, p - 2)
    beta = pow(g, b, p)
    print(f"[Node B] β = {beta}")

    key = RSA.generate(1024)
    pubkey_pem = key.publickey().export_key().decode()
    t_keygen = time.time()

    # ---- Listen for Node A ----
    s = socket.socket()
    s.bind((HOST, PORT))
    s.listen(1)
    print("[Node B] Listening on port", PORT)

    conn, addr = s.accept()
    print("[Node B] Connected with Node A:", addr)
    t_conn = time.time()

    # ---- Receive encrypted α ----
    enc_len = struct.unpack("!I", recv_all(conn, 4))[0]
    enc_alpha = recv_all(conn, enc_len)
    print("[Node B] Received encrypted α.")
    t_alpha_recv = time.time()

    # ---- Decrypt α ----
    alpha = int(f_decrypt(Ki, enc_alpha, aad=IDB.encode()).decode())
    print(f"[Node B] Decrypted α = {alpha}")
    t_alpha_dec = time.time()

    # ---- Compute session key ----
    shared = pow(alpha, b, p)
    Ksession = sha256(str(shared).encode()).digest()
    print("[Node B] ✅ Derived session key =", Ksession.hex()[:32])
    t_session = time.time()

    # ---- Encrypt and send β,IDB,PubKey ----
    payload = json.dumps({
        "beta": str(beta),
        "IDB": IDB,
        "PubKey": pubkey_pem
    }).encode()
    enc_payload = f_encrypt(Ki, payload, aad=IDB.encode())

    conn.sendall(struct.pack("!I", len(enc_payload)))
    conn.sendall(enc_payload)
    print("[Node B] Sent fKi(β, IDB, PubKey) to A.")
    conn.close()
    s.close()
    t_done = time.time()

    # ============================================================
    # PERFORMANCE CALCULATIONS
    # ============================================================
    end_time = time.time()
    cpu_times_end = process.cpu_times()

    user_time = cpu_times_end.user - cpu_times_start.user
    system_time = cpu_times_end.system - cpu_times_start.system
    total_cpu_time = user_time + system_time
    wall_time = end_time - start_time
    cpu_usage_percent = (total_cpu_time / wall_time) * 100 if wall_time > 0 else 0
    mem_usage = process.memory_info().rss / (1024 * 1024)

    # ============================================================
    # PRINT METRICS
    # ============================================================
    print("\n=== SESSION KEY PHASE METRICS (Node B) ===")
    print(f"β & RSA keygen       : {t_keygen - t_start_comp:.6f} s")
    print(f"Wait/Accept conn     : {t_conn - t_keygen:.6f} s")
    print(f"Recv enc α           : {t_alpha_recv - t_conn:.6f} s")
    print(f"Decrypt α            : {t_alpha_dec - t_alpha_recv:.6f} s")
    print(f"Session key derive   : {t_session - t_alpha_dec:.6f} s")
    print(f"Send enc payload     : {t_done - t_session:.6f} s")
    print(f"-------------------------------------------")
    print(f"Total time           : {wall_time:.6f} s")
    print(f"CPU Usage (accurate) : {cpu_usage_percent:.2f}%")
    print(f"Memory Usage         : {mem_usage:.2f} MB")
    print("===========================================\n")
