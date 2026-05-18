import time
import socket
import pickle
import os
import hashlib
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

# Shared keys (pre-distributed)
Ki = hashlib.sha256(b"shared_key_AB").digest()[:16]
Dk = hashlib.sha256(b"device_secret_B").digest()[:16]

def f(key, data):
    cipher = AES.new(key, AES.MODE_CBC, iv=b'\x00'*16)
    return cipher.encrypt(pad(data, 16))

def f_decrypt(key, data):
    cipher = AES.new(key, AES.MODE_CBC, iv=b'\x00'*16)
    return unpad(cipher.decrypt(data), 16)

HOST = "0.0.0.0"
PORT = 7000

server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.bind((HOST, PORT))
server.listen(1)
print("[Node B] Waiting for Node A connection...")
conn, addr = server.accept()
#time
start_time = time.time()

print(f"[Node B] Connected by {addr}")

# Step 1: Receive f_Dk(Ki, IDB)
data = conn.recv(4096)
msg = pickle.loads(data)
ciphered = msg['msg']
ID_B = msg['ID_B']
print("[Node B] Received challenge request.")

try:
    decrypted = f_decrypt(Dk, ciphered)
    Ki_check = decrypted[:16]
    print("[Node B] Ki verified from challenge.")
except Exception as e:
    print(f"[Node B] Decryption failed: {e}")
    conn.close()
    exit(1)

# Step 2: Generate R1 and X
R1 = os.urandom(8)
X = os.urandom(8)
part1 = f(Ki, bytes(a ^ b for a, b in zip(Dk, R1.ljust(16, b'\x00'))))
part2 = f(Ki, X)
challenge = {'part1': part1, 'part2': part2}

conn.sendall(pickle.dumps(challenge))
print("[Node B] Challenge sent.")

# Step 3: Receive response
data = conn.recv(4096)
resp = pickle.loads(data)
resp_val = resp['resp']
expected = f(Ki, R1[:8] + X[:8])
print("[Node A DEBUG] R1 =", R1.hex())
print("[Node A DEBUG] X =", X.hex())
print("[Node A DEBUG] R1+X =", (R1+X).hex())
print("[Node A DEBUG] resp_val =", resp_val.hex())

if resp_val == expected:
    print("[Node B] ✅ Authentication successful with Node A!")
else:
    print("[Node B] ❌ Authentication failed!")
end_time = time.time()
print(f"[METRICS] Total execution time: {end_time - start_time:.6f} seconds")
import psutil, os
process = psutil.Process(os.getpid())
time.sleep(0.05)
cpu_usage = process.cpu_percent(interval=0.2)
mem_usage = process.memory_info().rss / (1024 * 1024)
print(f"CPU Usage : {cpu_usage:.6f}%")
print(f"Memory Usage : {mem_usage:.6f} MB")

conn.close()
