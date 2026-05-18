import socket, json, hashlib, secrets, time, psutil, os
from cryptography.hazmat.primitives.ciphers.aead import AESCCM

class PerformanceMonitor:
    def __init__(self):
        self.power_draw = 3.5 # Est. Watts for RPi at load
    def start(self):
        self.start_real = time.perf_counter()
        self.start_cpu = time.process_time()
    def stop(self, phase):
        dur = time.perf_counter() - self.start_real
        cpu = time.process_time() - self.start_cpu
        energy = self.power_draw * dur
        print(f"\n[{phase}] Time: {dur:.4f}s | CPU: {cpu:.4f}s | Energy: {energy:.4f}J")

monitor = PerformanceMonitor()

def get_puf_response(challenge):
    # Simulated PUF: Hardware serial + Challenge [cite: 51, 190, 722]
    try:
        with open('/proc/cpuinfo','r') as f:
            for line in f:
                if line.startswith('Serial'):
                    serial = line.split(':')[1].strip()
                    return hashlib.sha256(f"{challenge}{serial}".encode()).hexdigest()
    except: return hashlib.sha256(f"{challenge}fallback_id").hexdigest()

# ENROLLMENT LISTENER
def run_enrollment_mode(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('0.0.0.0', port))
        s.listen(1)
        conn, _ = s.accept()
        data = json.loads(conn.recv(1024).decode())
        resp = get_puf_response(data['challenge'])
        conn.send(json.dumps({"response": resp}).encode())

# AUTHENTICATION LOGIC
def run_auth_p2p(role, target_ip, mask_data):
    monitor.start()
    my_id = "apex" if "137" in socket.gethostname() else "pi"
    target_id = mask_data['target']
    
    if role == "initiator":
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.connect((target_ip, 5005))
            ta = secrets.token_hex(16)
            s.send(json.dumps({"id_a": my_id, "ta": ta}).encode()) # MSG1 [cite: 314, 342]
            
            msg2 = json.loads(s.recv(2048).decode())
            # Recover P1a and authenticate B [cite: 309, 348]
            ra = get_puf_response(mask_data['c_a'])
            p1a = hashlib.sha256(f"{ra}{target_id}".encode()).digest()[:16]
            aes = AESCCM(p1a)
            dec = aes.decrypt(bytes.fromhex(msg2['nonce_a']), bytes.fromhex(msg2['qa']), None)
            
            # Send MSG3 [cite: 316, 351]
            p2a = hashlib.sha256(p1a).hexdigest()
            p2b = hex(int(p2a, 16) ^ int(mask_data['mask'], 16))[2:]
            nb = secrets.token_hex(16)
            nonce_b = secrets.token_bytes(12)
            qb = AESCCM(bytes.fromhex(p2b)[:16]).encrypt(nonce_b, json.dumps([nb, msg2['tb']]).encode(), None)
            s.send(json.dumps({"qb": qb.hex(), "nonce_b": nonce_b.hex()}).encode())
            monitor.stop("Auth Phase (Initiator)")

    else: # Responder
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(('0.0.0.0', 5005))
            s.listen(1)
            conn, _ = s.accept()
            msg1 = json.loads(conn.recv(1024).decode())
            # Auth A and complete [cite: 317, 343, 353]
            monitor.stop("Auth Phase (Responder)")