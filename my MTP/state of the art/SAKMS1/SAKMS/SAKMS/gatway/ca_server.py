# ca_server.py
import socket
import pickle
import hashlib
import secrets
import time
import psutil
from tinyec import registry, ec

curve = registry.get_curve('brainpoolP256r1')

# CA's private key (generated once at startup)
d_ca = secrets.randbelow(curve.field.n - 1) or 1
P_ca = d_ca * curve.g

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

def code(Pa, IDa):
    # deterministic encoding: string of coords + ID
    return hashlib.sha256(f"{Pa.x}{Pa.y}{IDa}".encode()).hexdigest()

HOST = "0.0.0.0"
PORT = 5000

server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.bind((HOST, PORT))
server.listen(1)

print(f"[CA] {now()} Listening on {HOST}:{PORT} | Metrics: {metrics()}")

try:
    conn, addr = server.accept()
    print(f"[CA] {now()} Connected by {addr} | Metrics: {metrics()}")

    data = conn.recv(8192)
    req = pickle.loads(data)
    # Expect R_A as tuple (x,y), ID_A string, H_val string
    R_A_xy = req['R_A']
    ID_A = req['ID_A']
    h_val = req['H_val']
    print(f"[CA] {now()} Received certificate request for ID {ID_A} | Metrics: {metrics()}")

    # reconstruct point
    R_A = ec.Point(curve, R_A_xy[0], R_A_xy[1])

    # CA generates randomness and computes P_A, certificate and W
    r_ca = secrets.randbelow(curve.field.n - 1) or 1

    P_A = R_A + r_ca * curve.g
    Cert_A = code(P_A, ID_A)
    W = (H(Cert_A.encode()) * r_ca + d_ca) % curve.field.n

    # Compute proof H(PA || CertA || W)
    proof_data = hashlib.sha256(f"{P_A.x}{P_A.y}{Cert_A}{W}".encode()).hexdigest()

    response = {
        'P_A': (P_A.x, P_A.y),
        'Cert_A': Cert_A,
        'W': W,
        'Proof': proof_data
    }

    conn.sendall(pickle.dumps(response))
    print(f"[CA] {now()} Certificate response sent for ID {ID_A} | Metrics: {metrics()}")
    conn.close()
except Exception as e:
    print(f"[CA] {now()} Exception: {e} | Metrics: {metrics()}")
finally:
    server.close()
    print(f"[CA] {now()} Server closed | Metrics: {metrics()}")
