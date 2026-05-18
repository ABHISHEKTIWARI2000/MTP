import socket, json, hashlib, secrets, time
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization

class PerfMonitor:
    def __init__(self, power=3.5):
        self.power = power
    def start(self):
        self.t0 = time.perf_counter()
        self.c0 = time.process_time()
    def stop(self, label):
        t = time.perf_counter() - self.t0
        c = time.process_time() - self.c0
        print(f"\n--- {label} ---")
        print(f"Real Time: {t:.6f}s | CPU Time: {c:.6f}s | Energy: {t*self.power:.6f}J")

monitor = PerfMonitor()

def get_puf(challenge):
    with open("/proc/cpuinfo") as f:
        for line in f:
            if line.startswith("Serial"):
                sn = line.split(":")[1].strip().lower().lstrip("0")
                return hashlib.sha256((challenge + sn).encode()).digest()
    return hashlib.sha256((challenge + "fallback").encode()).digest()

def enrollment_listener(port=5001):
    print("[*] Waiting for Gateway Enrollment...")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("0.0.0.0", port))
        s.listen(1)
        conn, _ = s.accept()
        with conn:
            data = json.loads(conn.recv(1024).decode())
            monitor.start()  # ⬅ START MEASUREMENT
            resp = hashlib.sha256(get_puf(data["challenge"])).hexdigest()
            conn.send(json.dumps({"response": resp}).encode())
            monitor.stop("Enrollment Phase (APEX)")  # ⬅ STOP MEASUREMENT

    print("[+] Enrollment Done")

def authentication_p2p(target_ip, challenge):
    port = 5005

    priv_key = ec.generate_private_key(ec.SECP256R1())
    pub_key = priv_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((target_ip, port))
        monitor.start()

        s.send(json.dumps({"id": "apex", "pub": pub_key}).encode())
        msg2 = json.loads(s.recv(4096).decode())
        responder_pub = serialization.load_pem_public_key(msg2["pub"].encode())

        shared_secret = priv_key.exchange(ec.ECDH(), responder_pub)
        session_key = hashlib.sha256(shared_secret).digest()
        aes = AESCCM(session_key[:16])

        # PUF identity proof
        puf_proof = hashlib.sha256(get_puf(challenge)).hexdigest()
        nonce = secrets.token_bytes(12)
        ciphertext = aes.encrypt(nonce, json.dumps({"msg":"auth_apex","puf":puf_proof}).encode(), None)

        s.send(json.dumps({"nonce": nonce.hex(), "proof": ciphertext.hex()}).encode())

        monitor.stop("PUF+ECC Auth (Initiator)")
        print("[+] Session Key:", session_key.hex())
