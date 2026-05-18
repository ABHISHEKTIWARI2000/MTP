import socket
import pickle
import time
from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes
from crypto_utils import H, xor_strings, generate_random, PUF
import psutil, time, os, csv

SERVER_IP = "192.168.1.137"   # updated server IP
UDP_PORT = 5000
TCP_PORT = 6000
IDD = "Node_D"
yD = "secretY"

cD = None
mD = None

# ---------------------------
# Crypto Helpers
# ---------------------------
def derive_key_from_bytes(b):
    if isinstance(b, str):
        # if it's a hex string, convert properly
        try:
            b = bytes.fromhex(b)
        except ValueError:
            b = b.encode()  # fallback to utf-8
    return SHA256.new(b).digest()

def aes_gcm_encrypt(key, plaintext):
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return (cipher.nonce, ciphertext, tag)

def aes_gcm_decrypt(key, enc):
    nonce, ciphertext, tag = enc
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag)

def send_encrypted_tcp(conn, key_bytes, obj):
    enc = aes_gcm_encrypt(derive_key_from_bytes(key_bytes), pickle.dumps(obj))
    conn.send(pickle.dumps(enc))

def recv_encrypted_tcp(conn, key_bytes):
    enc = pickle.loads(conn.recv(4096))
    data = aes_gcm_decrypt(derive_key_from_bytes(key_bytes), enc)
    return pickle.loads(data)

# ---------------------------
# Registration Phase (UDP)
# ---------------------------
def registration_phase_udp():
    PHASE_NAME = "Registration Phase"
    import psutil, time, os, csv
    process = psutil.Process(os.getpid())
    phase_start = time.time()
    cpu_start = process.cpu_times()
    mem_start = process.memory_info().rss / (1024 ** 2)

    global cD, mD
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.sendto(pickle.dumps({"type": "register", "IDD": IDD}), (SERVER_IP, UDP_PORT))

    data, addr = sock.recvfrom(4096)
    resp_data = pickle.loads(data)
    cD, mD = resp_data["cD"], resp_data["mD"]
    print("[Meter] Received cD and mD securely.")

    RD = PUF(cD, IDD)
    cASD = generate_random()

    temp_key = "temp_shared_key"
    reg_resp = {"yD": yD, "RD": RD, "cASD": cASD}
    enc = aes_gcm_encrypt(derive_key_from_bytes(temp_key), pickle.dumps(reg_resp))
    sock.sendto(pickle.dumps(enc), addr)
    print("[Meter] Sent registration response (encrypted under temp_key).")

    phase_end = time.time()
    cpu_end = process.cpu_times()
    mem_end = process.memory_info().rss / (1024 ** 2)

    wall_time = phase_end - phase_start
    cpu_user = cpu_end.user - cpu_start.user
    cpu_sys = cpu_end.system - cpu_start.system
    cpu_total = cpu_user + cpu_sys
    cpu_usage = (cpu_total / wall_time) * 100 if wall_time > 0 else 0
    mem_diff = mem_end - mem_start
    
    
    

    print(f"\n=== {PHASE_NAME} (Node) ===")
    print(f"Time: {wall_time:.6f}s | CPU: {cpu_usage:.2f}% | MemΔ: {mem_diff:.3f} MB | Energy≈ {energy:.6f} J\n")


    sock.close()

# ---------------------------
# Authentication Phase (TCP)
# ---------------------------
def H(x):
    if isinstance(x, str):
        x = x.encode()       # encode str to bytes
    elif isinstance(x, bytes):
        pass
    else:
        x = str(x).encode()
    from Crypto.Hash import SHA256
    return SHA256.new(x).hexdigest()

def authentication_phase(sock):
    PHASE_NAME = "Authentication Phase"
    
    process = psutil.Process(os.getpid())
    phase_start = time.time()
    cpu_start = process.cpu_times()
    mem_start = process.memory_info().rss / (1024 ** 2)
    ts1 = str(int(time.time()))
    yD_H = H(yD)
    RD = PUF(cD, IDD)
    yASDH = xor_strings(yD_H, H(RD.encode() + mD.encode() + IDD.encode() + ts1.encode()))
    print("[Meter Debug] RD =", RD)
    print("[Meter Debug] mD =", mD)
    print("[Meter Debug] ts1 =", ts1)
    print("[Meter Debug] H(RD+mD+IDD+ts1) =", H(RD.encode() + mD.encode() + IDD.encode() + ts1.encode()))
    print("[Meter Debug] yASDH =", yASDH)
    print("[Meter Debug] yD_H =", yD_H)

    send_encrypted_tcp(sock, mD, {"yASDH": yASDH, "ts1": ts1, "IDD": IDD})
    result = recv_encrypted_tcp(sock, mD)
    print("[Meter] Authentication result:", result)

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

    print(f"\n=== {PHASE_NAME} (Node) ===")
    print(f"Time: {wall_time:.6f}s | CPU: {cpu_usage:.2f}% | MemΔ: {mem_diff:.3f} MB | Energy≈ {energy:.6f} J\n")

    return result["status"] == "authenticated"
    
# ---------------------------
# Key Exchange Phase (TCP)
# ---------------------------
def key_exchange_phase(sock):
    global mD
    PHASE_NAME = "Key Exchange Phase"
    process = psutil.Process(os.getpid())
    phase_start = time.time()
    cpu_start = process.cpu_times()
    mem_start = process.memory_info().rss / (1024 ** 2)

    data = recv_encrypted_tcp(sock, mD)
    auth_tokenD, ts2, m_new = data["auth_tokenD"], data["ts2"], data["m_new"]

    now = int(time.time())
    if abs(now - int(ts2)) > 10:
        print("[Meter] Timestamp check failed.")
        return

    RD = PUF(cD, IDD)
    yD_H = H(yD)
    update_hash = H(yD_H + RD + mD + data["IDAS"] + data["IDD"] + ts2)
    mD_new = xor_strings(m_new, update_hash)

    KGW_D = H(RD + mD_new)
    mD = mD_new

    print(f"[Meter] Key exchange complete. Session key = {KGW_D}")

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

    print(f"\n=== {PHASE_NAME} (Node) ===")
    print(f"Time: {wall_time:.6f}s | CPU: {cpu_usage:.2f}% | MemΔ: {mem_diff:.3f} MB | Energy≈ {energy:.6f} J\n")

# ---------------------------
# Main
# ---------------------------
def main():
    registration_phase_udp()

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((SERVER_IP, TCP_PORT))

    if authentication_phase(sock):
        key_exchange_phase(sock)
    
    sock.close()

if __name__ == "__main__":
    main()
