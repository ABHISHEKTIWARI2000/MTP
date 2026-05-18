# nodeA_AUTHENTICATE.py (Final Version)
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

# Load credentials from file
print("[Node A] AUTHENTICATION: Loading credentials from nodeA_cert_and_key.txt...")
try:
    creds = {}
    with open("nodeA_cert_and_key.txt", "r") as f:
        for line in f:
            key, val = line.strip().split(':', 1)
            creds[key] = val
    
    Cert_A = creds['Cert_A']
    d_A = int(creds['d_A']) # d_A is a number, so cast it
    Q_A = d_A * curve.g
    print(f"[Node A] AUTHENTICATION: Credentials loaded successfully for Cert_A: {Cert_A[:10]}...")
except Exception as e:
    print(f"[Node A] AUTHENTICATION: FAILED to load credentials: {e}")
    print("!!! Please run nodeA_REGISTER.py first to get a certificate from the CA !!!")
    exit()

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

def ensure_bytes(x):
    if isinstance(x, bytes):
        return x
    if isinstance(x, str):
        return x.encode()
    return str(x).encode()

def H(x):
    xb = ensure_bytes(x)
    return hashlib.sha256(xb).digest()

def compute_MIC(key, message):
    keyb = ensure_bytes(key)
    msgb = ensure_bytes(message)
    return hmac.new(keyb, msgb, hashlib.sha256).hexdigest()

# Replace this with RPi 2's IP
HOST = "192.168.1.137" # <-- UPDATED: Your RPi 2 (Node B) IP
PORT = 6000

client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
print(f"[Node A] {now()} AUTHENTICATION: Connecting to Node B {HOST}:{PORT} | Metrics: {metrics()}")
client.connect((HOST, PORT))
print(f"[Node A] {now()} AUTHENTICATION: Connected to Node B | Metrics: {metrics()}")

# Generate ephemeral keys and nonce
r_A = secrets.randbelow(curve.field.n - 1) or 1
R_A = r_A * curve.g
Nonce_A = secrets.randbelow(1_000_000) or 1
T = "TOKEN_A"

# Deterministic serialization
msgA = f"{R_A.x}|{R_A.y}|{Cert_A}|{Nonce_A}"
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
print(f"[Node A] {now()} AUTHENTICATION: Connection request sent to Node B | Metrics: {metrics()}")

data = client.recv(8192)
if not data:
    raise RuntimeError("No response from Node B (possibly MIC_A failed there)")
resp = pickle.loads(data)

R_B_xy = resp['R_B']
Cert_B = resp['Cert_B']
Nonce_B = resp['Nonce_B']
MIC_B = resp['MIC_B']

R_B = ec.Point(curve, R_B_xy[0], R_B_xy[1])

# Compute shared session key
shared_point = d_A * R_B
K_AB = hashlib.sha256(ensure_bytes(f"{shared_point.x}|{shared_point.y}")).digest()

# Verify MIC_B
msgB = f"{R_B.x}|{R_B.y}|{Cert_B}|{Nonce_B}"
mic_checkB = compute_MIC(K_AB, msgB)
if mic_checkB == MIC_B:
    print(f"[Node A] {now()} AUTHENTICATION: MIC_B verified successfully. Connection established! | Metrics: {metrics()}")
else:
    print(f"[Node A] {now()} AUTHENTICATION: MIC_B verification failed. | Metrics: {metrics()}")
    print(f"   Expected: {mic_checkB}")
    print(f"   Got:      {MIC_B}")

print(f"[Node A] {now()} AUTHENTICATION: Derived session key K_AB (hex): {K_AB.hex()} | Metrics: {metrics()}")

client.close()
print(f"[Node A] {now()} AUTHENTICATION: Authentication finished | Metrics: {metrics()}")