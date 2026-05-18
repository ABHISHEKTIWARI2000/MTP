# node_client.py
import socket
import pickle
import hashlib
import secrets
import time
import psutil
from tinyec import registry, ec

curve = registry.get_curve('brainpoolP256r1')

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

def H(data: bytes):
    return int(hashlib.sha256(data).hexdigest(), 16)

# Node A key generation (per run)
r_A = secrets.randbelow(curve.field.n - 1) or 1
R_A = r_A * curve.g
EUI_A = "NODE-A-01"
ID_A = hashlib.sha256(f"{r_A}{EUI_A}".encode()).hexdigest()
H_val = hashlib.sha256(f"{R_A.x}{R_A.y}{ID_A}".encode()).hexdigest()

# Edit this to CA IP before running
HOST = "192.168.1.128"  # <-- Replace with your PC (CA) IP
PORT = 5000

client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
print(f"[Node A] {now()} Connecting to CA {HOST}:{PORT} | Metrics: {metrics()}")
client.connect((HOST, PORT))
print(f"[Node A] {now()} Connected to CA | Metrics: {metrics()}")

# Send Certificate Request (send coordinates tuple)
req = {
    'R_A': (R_A.x, R_A.y),
    'ID_A': ID_A,
    'H_val': H_val
}
client.sendall(pickle.dumps(req))
print(f"[Node A] {now()} Certificate request sent for ID {ID_A} | Metrics: {metrics()}")

data = client.recv(8192)
resp = pickle.loads(data)

P_A_xy = resp['P_A']
Cert_A = resp['Cert_A']
W = resp['W']
proof = resp['Proof']

P_A = ec.Point(curve, P_A_xy[0], P_A_xy[1])

d_A = (H(Cert_A.encode()) * r_A + W) % curve.field.n
Q_A = d_A * curve.g

calc_proof = hashlib.sha256(f"{P_A.x}{P_A.y}{Cert_A}{W}".encode()).hexdigest()

if calc_proof == proof:
    print(f"[Node A] {now()} Certificate verified successfully! | Metrics: {metrics()}")
    # Optionally, persist certificate and private scalar d_A to file
    with open("nodeA_cert_and_key.txt", "w") as f:
        f.write(f"Cert_A:{Cert_A}\n")
        f.write(f"d_A:{d_A}\n")
else:
    print(f"[Node A] {now()} Verification failed! | Metrics: {metrics()}")

client.close()
print(f"[Node A] {now()} Enrolment finished | Metrics: {metrics()}")
