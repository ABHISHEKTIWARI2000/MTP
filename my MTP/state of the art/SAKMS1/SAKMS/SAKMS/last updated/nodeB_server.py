# nodeB_server.py
import socket
import pickle
import hashlib
import hmac
import secrets
import time
import psutil
from tinyec import registry, ec

curve = registry.get_curve('brainpoolP256r1')

# Prime psutil process CPU measurement
psutil.Process().cpu_percent(interval=None)
time.sleep(0.1) # Give it a moment to establish a baseline

# B's key pair (per run)
d_B = secrets.randbelow(curve.field.n - 1) or 1
Q_B = d_B * curve.g
Cert_B = "CERT_NODE_B"

def now():
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())

def metrics():
    p = psutil.Process()
    return {
        "timestamp": now(),
        "cpu_percent_system": psutil.cpu_percent(interval=0.1),
        "mem_percent_system": psutil.virtual_memory().percent,
        "cpu_percent_process": p.cpu_percent(interval=None),
        "mem_percent_process": p.memory_percent()
    }

def H(x: bytes):
    return hashlib.sha256(x).digest()

def compute_MIC(key, message):
    return hmac.new(key, message, hashlib.sha256).hexdigest()

HOST = "0.0.0.0"
PORT = 6000

server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.bind((HOST, PORT))
server.listen(1)

print(f"[Node B] {now()} Listening on {HOST}:{PORT} | Metrics: {metrics()}")

try:
    conn, addr = server.accept()
    print(f"[Node B] {now()} Connected by {addr} | Metrics: {metrics()}")

    data = conn.recv(8192)
    req = pickle.loads(data)
    R_A_xy = req['R_A']
    P_A_xy = req['P_A']
    Cert_A = req['Cert_A']
    T = req['T']
    MIC_A = req['MIC_A']
    Nonce_A = req['Nonce_A']

    R_A = ec.Point(curve, R_A_xy[0], R_A_xy[1])
    P_A = ec.Point(curve, P_A_xy[0], P_A_xy[1]) # This is Node A's Static Public Key

    print(f"[Node B] {now()} Received connection request from Node A | Metrics: {metrics()}")
    
    Cert_A_str = Cert_A

    # Compute Q_A (simulation of certificate to public key)
    Qa_scalar = (H(Cert_A_str.encode())[0]) % curve.field.n
    Q_A = Qa_scalar * curve.g

    # Verify MIC_A
    key_for_mic_a = H(Cert_A_str.encode())
    msg_str_a = f"{R_A.x}|{R_A.y}|{Cert_A_str}|{Nonce_A}"
    msg_bytes_a = msg_str_a.encode()
    mic_check = compute_MIC(key_for_mic_a, msg_bytes_a)
    
    if mic_check != MIC_A:
        print(f"[Node B] {now()} MIC_A verification failed. | Metrics: {metrics()}")
        print(f"   Expected: {mic_check}")
        print(f"   Got:      {MIC_A}")
        conn.close()
        raise SystemExit("MIC_A failed")
    print(f"[Node B] {now()} MIC_A verified successfully. | Metrics: {metrics()}")

    # --- THIS IS THE FIX ---
    # Compute shared session key using Node A's STATIC key (P_A)
    # shared_point = d_B * R_A  <-- OLD (WRONG) LINE
    shared_point = d_B * P_A  # <-- NEW (CORRECT) LINE
    # --- END OF FIX ---
    
    K_AB = hashlib.sha256(f"{shared_point.x}|{shared_point.y}".encode()).digest()

    # Generate Nonce_B and R_B and MIC_B
    Nonce_B = secrets.randbelow(1_000_000) or 1
    R_B = d_B * curve.g # This is Node B's ephemeral public key
    msgB = f"{R_B.x}|{R_B.y}|{Cert_B}|{Nonce_B}".encode()
    MIC_B = compute_MIC(K_AB, msgB)

    resp = {
        'R_B': (R_B.x, R_B.y),
        'P_B': (Q_B.x, Q_B.y),
        'Cert_B': Cert_B,
        'Nonce_B': Nonce_B,
        'MIC_B': MIC_B
    }

    conn.sendall(pickle.dumps(resp))
    print(f"[Node B] {now()} Sent connection response to Node A | Metrics: {metrics()}")
    print(f"[Node B] {now()} Derived session key K_AB (hex): {K_AB.hex()} | Metrics: {metrics()}")

    conn.close()
except Exception as e:
    print(f"[Node B] {now()} Exception: {e} | Metrics: {metrics()}")
finally:
    server.close()
    print(f"[Node B] {now()} Server closed | Metrics: {metrics()}")