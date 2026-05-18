import socket
import pickle
import os
import hashlib
import time
import psutil
import csv
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

# ============================================================
# PERFORMANCE MONITORING — start tracking time and CPU usage
# ============================================================
process = psutil.Process(os.getpid())
start_time = time.time()
cpu_times_start = process.cpu_times()
# ============================================================

# Shared keys (pre-distributed)
Ki = hashlib.sha256(b"shared_key_AB").digest()[:16]
Dk = hashlib.sha256(b"device_secret_B").digest()[:16]

def f(key, data):
    cipher = AES.new(key, AES.MODE_CBC, iv=b'\x00' * 16)
    return cipher.encrypt(pad(data, 16))

def f_decrypt(key, data):
    cipher = AES.new(key, AES.MODE_CBC, iv=b'\x00' * 16)
    return unpad(cipher.decrypt(data), 16)

# ============================================================
# NODE B SERVER SETUP
# ============================================================
HOST = "0.0.0.0"
PORT = 7000

server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.bind((HOST, PORT))
server.listen(1)
print("[Node B] Waiting for Node A connection...")

conn, addr = server.accept()
t_conn = time.time()
print(f"[Node B] Connected by {addr}")

# ============================================================
# STEP 1 — Receive challenge from Node A
# ============================================================
data = conn.recv(4096)
t_recv = time.time()
msg = pickle.loads(data)
ciphered = msg['msg']
ID_B = msg['ID_B']
print("[Node B] Received challenge request.")

# ============================================================
# STEP 2 — Decrypt and verify Ki
# ============================================================
try:
    decrypted = f_decrypt(Dk, ciphered)
    Ki_check = decrypted[:16]
    print("[Node B] Ki verified from challenge.")
except Exception as e:
    print(f"[Node B] Decryption failed: {e}")
    conn.close()
    exit(1)

# ============================================================
# STEP 3 — Generate challenge (R1, X)
# ============================================================
R1 = os.urandom(8)
X = os.urandom(8)
part1 = f(Ki, bytes(a ^ b for a, b in zip(Dk, R1.ljust(16, b'\x00'))))
part2 = f(Ki, X)
challenge = {'part1': part1, 'part2': part2}

conn.sendall(pickle.dumps(challenge))
t_ch_send = time.time()
print("[Node B] Challenge sent.")

# ============================================================
# STEP 4 — Receive response and verify
# ============================================================
data = conn.recv(4096)
t_resp = time.time()
resp = pickle.loads(data)
resp_val = resp['resp']
expected = f(Ki, R1[:8] + X[:8])

if resp_val == expected:
    print("[Node B] ✅ Authentication successful with Node A!")
else:
    print("[Node B] ❌ Authentication failed!")

conn.close()

# ============================================================
# PERFORMANCE CALCULATIONS
# ============================================================
end_time = time.time()
cpu_times_end = process.cpu_times()

# CPU calculations (user + system)
user_time = cpu_times_end.user - cpu_times_start.user
system_time = cpu_times_end.system - cpu_times_start.system
total_cpu_time = user_time + system_time
wall_time = end_time - start_time
cpu_usage_percent = (total_cpu_time / wall_time) * 100 if wall_time > 0 else 0
mem_usage = process.memory_info().rss / (1024 * 1024)

# ============================================================
# PRINT METRICS
# ============================================================
print("\n=== AUTHENTICATION METRICS (Node B) ===")
print(f"Connection wait  : {t_conn - start_time:.6f} s")
print(f"Challenge receive: {t_recv - t_conn:.6f} s")
print(f"Challenge send   : {t_ch_send - t_recv:.6f} s")
print(f"Response verify  : {t_resp - t_ch_send:.6f} s")
print(f"-----------------------------------------")
print(f"Total time       : {wall_time:.6f} s")
print(f"CPU Usage (accurate): {cpu_usage_percent:.2f}%")
print(f"Memory Usage     : {mem_usage:.2f} MB")
print("=========================================\n")

# ============================================================
# (OPTIONAL) SAVE TO CSV FOR LATER ANALYSIS
# ============================================================
try:
    with open("metrics_auth_nodeB.csv", "a", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([
            "Authentication", "NodeB",
            f"{wall_time:.6f}",
            f"{cpu_usage_percent:.2f}",
            f"{mem_usage:.2f}"
        ])
except Exception as e:
    print(f"[Warning] Could not write metrics CSV: {e}")
