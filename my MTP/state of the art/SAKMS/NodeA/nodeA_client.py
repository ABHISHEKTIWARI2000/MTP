# nodeA_client.py
import socket
import pickle
import hashlib
import hmac
import secrets
import time
import psutil
from tinyec import registry, ec

curve = registry.get_curve('brainpoolP256r1')

# A's key pair (per run)
d_A = secrets.randbelow(curve.field.n - 1) or 1
Q_A = d_A * curve.g
Cert_A = "CERT_NODE_A"

def now():
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())

def metrics():
    p = psutil.Process()
    return {
        "timestamp": now(),
        "cpu_percent_system": psutil.cpu_percent(interval=0.1),
        "mem_percent_system": psutil.virtual_memory().percent,
        "cpu_percent_process": p.cpu_percent(interval=0.0),
        "mem_percent_process": p.memory_percent()
    }

def H(x: bytes):
    return hashlib.sha256(x).digest()

def compute_MIC(key, message):
    return hmac.new(key, message, hashlib.sha256).hexdigest()

# Edit this to Node B IP before running
HOST = "192.168.1.137"  # <-- Node B IP (apex)
PORT = 6000

client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
print(f"[Node A] {now()} Connecting to Node B {HOST}:{PORT} | Metrics: {metrics()}")
client.connect((HOST, PORT))
print(f"[Node A] {now()} Connected to Node B | Metrics: {metrics()}")

# Generate ephemeral r_A, R_A, Nonce_A
r_A = secrets.randbelow(curve.field.n - 1) or 1
R_A = r_A * curve.g
Nonce_A = secrets.randbelow(1_000_000) or 1
T = "TOKEN_A"

msgA = f"{R_A.x}{R_A.y}{Cert_A}{Nonce_A}".encode()
MIC_A = compute_MIC(H(Cert_A.encode()), msgA)

req = {
    'R_A': (R_A.x, R_A.y),
    'P_A': (Q_A.x, Q_A.y),
    'Cert_A': Cert_A,
    'T': T,
    'MIC_A': MIC_A,
    'Nonce_A': Nonce_A
}

client.sendall(pickle.dumps(req))
print(f"[Node A] {now()} Connection request sent to Node B | Metrics: {metrics()}")

data = client.recv(8192)
resp = pickle.loads(data)
R_B_xy = resp['R_B']
Cert_B = resp['Cert_B']
Nonce_B = resp['Nonce_B']
MIC_B = resp['MIC_B']

R_B = ec.Point(curve, R_B_xy[0], R_B_xy[1])

# Compute shared key
shared_point = d_A * R_B
K_AB = hashlib.sha256(f"{shared_point.x}{shared_point.y}".encode()).digest()

# Verify MIC_B
msgB = f"{R_B.x}{R_B.y}{Cert_B}{Nonce_B}".encode()
mic_checkB = compute_MIC(K_AB, msgB)
if mic_checkB == MIC_B:
    print(f"[Node A] {now()} MIC_B verified successfully. Connection established! | Metrics: {metrics()}")
else:
    print(f"[Node A] {now()} MIC_B verification failed. | Metrics: {metrics()}")

# optional: print K_AB hex for debug (not recommended in prod)
print(f"[Node A] {now()} Derived session key K_AB (hex): {K_AB.hex()} | Metrics: {metrics()}")

client.close()
print(f"[Node A] {now()} Authentication finished | Metrics: {metrics()}")
