import time
import socket
import pickle
import os
import hashlib
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

# Shared keys
Ki = hashlib.sha256(b"shared_key_AB").digest()[:16]
Dk = hashlib.sha256(b"device_secret_B").digest()[:16]
ID_B = b"NodeB"



def f(key, data):
    cipher = AES.new(key, AES.MODE_CBC, iv=b'\x00'*16)
    return cipher.encrypt(pad(data, 16))

def f_decrypt(key, data):
    cipher = AES.new(key, AES.MODE_CBC, iv=b'\x00'*16)
    return unpad(cipher.decrypt(data), 16)

# Node B IP
HOST = "192.168.1.113"   # <-- Change to your Node B IP
PORT = 7000


client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
client.connect((HOST, PORT))
print("[Node A] Connected to Node B.")
#Time
start_time = time.time()

# Step 1: Send f_Dk(Ki, IDB)
ciphered = f(Dk, Ki + ID_B)
client.sendall(pickle.dumps({'msg': ciphered, 'ID_B': ID_B}))
print("[Node A] Sent initial challenge request.")



# Step 2: Receive Challenge
data = client.recv(4096)
challenge = pickle.loads(data)
part1 = challenge['part1']
part2 = challenge['part2']

# Decrypt
try:
    decrypted_part2 = f_decrypt(Ki, part2)
    X = decrypted_part2[:8]
except Exception as e:
    print(f"[Node A] Decryption error: {e}")
    client.close()
    exit(1)

decrypted_part1 = f_decrypt(Ki, part1)
R1 = bytes(a ^ b for a, b in zip(Dk, decrypted_part1[:len(Dk)]))

# Step 3: Send Challenge Response
resp_val = f(Ki, R1[:8] + X[:8])
print("[Node A DEBUG] R1 =", R1.hex())
print("[Node A DEBUG] X =", X.hex())
print("[Node A DEBUG] R1+X =", (R1+X).hex())
print("[Node A DEBUG] resp_val =", resp_val.hex())
client.sendall(pickle.dumps({'resp': resp_val}))
print("[Node A] Sent challenge response.")

end_time = time.time()
print(f"[METRICS] Total execution time: {end_time - start_time:.6f} seconds")
import psutil, os

process = psutil.Process(os.getpid())
time.sleep(0.05)
cpu_usage = process.cpu_percent(interval=0.2)
mem_usage = process.memory_info().rss / (1024 * 1024)

print(f"CPU Usage : {cpu_usage:.6f}%")
print(f"Memory Usage : {mem_usage:.6f} MB")
client.close()
