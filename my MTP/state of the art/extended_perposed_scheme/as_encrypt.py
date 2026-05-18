import socket
import pickle
import threading
import time
from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes
from crypto_utils import H, xor_strings, generate_random, PUF
import psutil, time, os, csv

HOST = "0.0.0.0"
UDP_PORT = 5000   # registration
TCP_PORT = 6000   # authentication + key exchange
DEVICE_ID = "Node_D"
IDAS = "AS01"
KGW_AS = "sharedGWKey"

db = {}

# ---------------------------
# Crypto Helpers
# ---------------------------
def derive_key_from_bytes(b):
    if isinstance(b, str):
        try:
            b = bytes.fromhex(b)
        except ValueError:
            b = b.encode()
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

#--------------------------
#gateway connect
#--------------------------

def connect_to_gateway():
    gw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    gw_sock.connect(("192.168.1.128", 7000))  # GW listens on 7000
    print("[AS] Connected to Gateway")
    return gw_sock
# ---------------------------
# Registration Phase (UDP)
# ---------------------------
def registration_phase_udp():
    PHASE_NAME = "Registration Phase (AS)"
    process = psutil.Process(os.getpid())
    phase_start = time.time()
    cpu_start = process.cpu_times()
    mem_start = process.memory_info().rss / (1024 ** 2)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((HOST, UDP_PORT))
    print(f"[Server] UDP Registration server running on {UDP_PORT}")

    # wait for register request
    data, addr = sock.recvfrom(4096)
    reg_msg = pickle.loads(data)
    IDD = reg_msg["IDD"]
    print(f"[Server] Registration request from {IDD}")

    cD = generate_random()
    mD = generate_random()
    sock.sendto(pickle.dumps({"cD": cD, "mD": mD}), addr)

    # Receive encrypted registration response
    enc_resp, _ = sock.recvfrom(4096)
    temp_key = "temp_shared_key"
    resp_data = aes_gcm_decrypt(
        derive_key_from_bytes(temp_key),
        pickle.loads(enc_resp)
    )
    resp = pickle.loads(resp_data)

    yD, RD, cASD = resp["yD"], resp["RD"], resp["cASD"]

    yD_H = H(yD)
    RASD = PUF(cASD, "AS")
    phi = xor_strings(RASD, RD)
    Tacc = H("ACC") + yD_H

    db[IDD] = {"Tacc": Tacc, "phi": phi, "cASD": cASD, "mD": mD}
    print(f"[Server] Registered {IDD} successfully (via UDP).")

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

def authentication_phase(conn, IDD):
    data = recv_encrypted_tcp(conn, db[IDD]["mD"])
    yASDH, ts1 = data["yASDH"], data["ts1"]

    record = db[IDD]

    now = int(time.time())
    if abs(now - int(ts1)) > 10:
        send_encrypted_tcp(conn, record["mD"], {"status": "fail", "reason": "stale timestamp"})
        print("[Server] Authentication failed (Step 7).")
        return None

    RASD = PUF(record["cASD"], "AS")
    RDp = xor_strings(record["phi"], RASD)
    yD_H = H("secretY")

    calc = xor_strings(yASDH, H(RDp.encode() + record["mD"].encode() + IDD.encode() + ts1.encode()))

    Tacc_new = record["Tacc"] + yD_H
    print("[Server Debug] RDp =", RDp)
    print("[Server Debug] mD =", record["mD"])
    print("[Server Debug] ts1 =", ts1)
    print("[Server Debug] H(RDp+mD+IDD+ts1) =", H(RDp.encode() + record["mD"].encode() + IDD.encode() + ts1.encode()))
    print("[Server Debug] yASDH =", yASDH)
    print("[Server Debug] calc =", calc)
    print("[Server Debug] yD_H =", yD_H)

    if calc == yD_H:
        send_encrypted_tcp(conn, record["mD"], {"status": "authenticated"})
        print("[Server] Authentication successful (Step 11).")
        return RDp
    else:
        send_encrypted_tcp(conn, record["mD"], {"status": "fail", "reason": "TAcc mismatch"})
        print("[Server] Authentication failed (Step 11).")
        return None

# ---------------------------
# Key Exchange Phase (TCP)
# ---------------------------
def key_exchange_phase(conn, IDD, RDp,gw_sock):
    print("[Server] Starting key exchange...")
    n1 = generate_random()
    m_new = H(n1)
    ts2 = str(int(time.time()))

    record = db[IDD]
    yD_H = H("secretY")

    update_hash = H(yD_H + RDp + record["mD"] + IDAS + IDD + ts2)
    mD_new = xor_strings(m_new, update_hash)
    KGW_D = H(RDp + mD_new)

    # Send key exchange using OLD mD
    auth_tokenD = xor_strings(H("sharedGWKey"), H(IDD + IDAS + KGW_D + ts2))
    send_encrypted_tcp(conn, record["mD"], {
        "IDD": IDD,
        "IDAS": IDAS,
        "auth_tokenD": auth_tokenD,
        "ts2": ts2,
        "m_new": m_new
    })

    # Step 7: Send minimal info to GW (over TCP socket)
    send_encrypted_tcp(gw_sock, KGW_AS, {
        "IDD": IDD,
        "IDAS": IDAS,
        "auth_tokenD": auth_tokenD,
	"ts2": ts2,
        "KGW_D": KGW_D 
    })

    # Now update mD after sending
    db[IDD]["mD"] = mD_new
    print(f"[Server] Sent key exchange. Session key = {KGW_D}")

# ---------------------------
# TCP Server Thread
# ---------------------------
def tcp_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((HOST, TCP_PORT))
    s.listen(1)
    print(f"[Server] TCP listening on {TCP_PORT} for authentication/key exchange")

    while not db:   # wait until registration is done
        time.sleep(0.1)

    conn, addr = s.accept()
    print(f"[Server] Connection from {addr}")
    PHASE_NAME = "Authentication + Key Exchange Phase (AS)"
    process = psutil.Process(os.getpid())
    phase_start = time.time()
    cpu_start = process.cpu_times()
    mem_start = process.memory_info().rss / (1024 ** 2)

    if db:
        IDD = list(db.keys())[0]   # take first registered device
    else:        
        print("[Server] No devices registered!")
        conn.close()
        return
    gw_sock = connect_to_gateway()  # connect to gateway once

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("0.0.0.0", 7000))
    server.listen(5)
    print("[AS] Listening on 7000 for meters")

    RDp = authentication_phase(conn, DEVICE_ID)
    if RDp:
        print("[AS] Authentication OK – running immediate key exchange with Gateway...")

        # Run key exchange phase right away
        key_exchange_phase(conn, DEVICE_ID, RDp, gw_sock)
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
    conn.close()

    s.close()

# ---------------------------
# Main
# ---------------------------
def main():
    # Start TCP server in a separate thread
    tcp_thread = threading.Thread(target=tcp_server, daemon=True)
    tcp_thread.start()

    # Run UDP registration in main thread
    registration_phase_udp()

    # Keep waiting for TCP thread to finish
    tcp_thread.join()

if __name__ == "__main__":
    main()
