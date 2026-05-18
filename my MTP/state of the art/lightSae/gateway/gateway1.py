import socket, json, struct, random, time, psutil, os
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from hashlib import sha256

# ============================================================
# PERFORMANCE MONITORING — start tracking
# ============================================================
process = psutil.Process(os.getpid())
start_time = time.time()
cpu_times_start = process.cpu_times()
# ============================================================

HOST = '0.0.0.0'
PORT = 9000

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
    # ---- Generate α ----
    a = random.randrange(2, p - 2)
    alpha = pow(g, a, p)
    print(f"[Gateway] α = {alpha}")
    t_alpha = time.time()

    # ---- Start server ----
    s = socket.socket()
    s.bind((HOST, PORT))
    s.listen(1)
    print("[Gateway] Listening on port", PORT)

    conn, addr = s.accept()
    print("[Gateway] Connected to Sensor Node A:", addr)
    t_conn = time.time()

    # ---- Receive IDB ----
    msg_len = struct.unpack("!I", recv_all(conn, 4))[0]
    msg = json.loads(recv_all(conn, msg_len).decode())
    IDB = msg["IDB"]
    print("[Gateway] Request to create session key with:", IDB)
    t_req_recv = time.time()

    # ---- Encrypt & send α ----
    enc_alpha = f_encrypt(Ki, str(alpha).encode(), aad=IDB.encode())
    conn.sendall(struct.pack("!I", len(enc_alpha)))
    conn.sendall(enc_alpha)
    print("[Gateway] Sent fKi(α) to Node A")
    t_alpha_sent = time.time()

    # ---- Receive β, IDB, PubKey ----
    blob_len = struct.unpack("!I", recv_all(conn, 4))[0]
    blob = recv_all(conn, blob_len)
    plain = f_decrypt(Ki, blob, aad=IDB.encode()).decode()
    data = json.loads(plain)
    beta = int(data["beta"])
    print("[Gateway] Received β =", beta)
    t_beta_recv = time.time()

    # ---- Derive session key ----
    shared = pow(beta, a, p)
    Ksession = sha256(str(shared).encode()).digest()
    print("[Gateway] ✅ Derived session key =", Ksession.hex()[:32])
    print("[Gateway] Secure session established.")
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
    energy_used = 5 * wall_time * (cpu_usage_percent / 100)

    # ============================================================
    # PRINT METRICS
    # ============================================================
    print("\n=== SESSION KEY PHASE METRICS (Gateway) ===")
    print(f"Generate α           : {t_alpha - start_time:.6f} s")
    print(f"Wait / Accept conn   : {t_conn - t_alpha:.6f} s")
    print(f"Receive request      : {t_req_recv - t_conn:.6f} s")
    print(f"Send fKi(α)          : {t_alpha_sent - t_req_recv:.6f} s")
    print(f"Receive β,PubKey     : {t_beta_recv - t_alpha_sent:.6f} s")
    print(f"Derive session key   : {t_done - t_beta_recv:.6f} s")
    print(f"-------------------------------------------")
    print(f"Total time           : {wall_time:.6f} s")
    print(f"CPU Usage (accurate) : {cpu_usage_percent:.4f}%")
    print(f"Memory Usage         : {mem_usage:.2f} MB")
    print(f"Energy Usage         : {energy_used:.6f} J")
    print("===========================================\n")
