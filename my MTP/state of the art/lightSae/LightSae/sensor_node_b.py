import time
import socket, json, struct, random
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.PublicKey import RSA
from hashlib import sha256

HOST = "0.0.0.0"
PORT = 9001
IDB = "NodeB"

p = 0xF7E75FDC469067FFDC4E847C51F452DF
g = 2
Ki = sha256(b"gateway-nodeA-shared-key").digest()

def f_encrypt(key, plaintext, aad=b""):
    iv = get_random_bytes(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
    cipher.update(aad)
    ct, tag = cipher.encrypt_and_digest(plaintext)
    return iv + tag + ct

def f_decrypt(key, blob, aad=b""):
    iv, tag, ct = blob[:12], blob[12:28], blob[28:]
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
    cipher.update(aad)
    return cipher.decrypt_and_verify(ct, tag)

def recv_all(sock, n):
    data = b''
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("socket closed")
        data += chunk
    return data

if __name__ == "__main__":
    b = random.randrange(2, p - 2)
    beta = pow(g, b, p)
    print(f"[Node B] β = {beta}")

    key = RSA.generate(1024)
    pubkey_pem = key.publickey().export_key().decode()

    s = socket.socket()
    s.bind((HOST, PORT))
    s.listen(1)
    print("[Node B] Listening on port", PORT)

    conn, addr = s.accept()

    print("[Node B] Connected with Node A:", addr)
    start_time = time.time()

    enc_len = struct.unpack("!I", recv_all(conn, 4))[0]
    enc_alpha = recv_all(conn, enc_len)
    alpha = int(f_decrypt(Ki, enc_alpha, aad=IDB.encode()).decode())
    print("[Node B] Received α =", alpha)

    shared = pow(alpha, b, p)
    Ksession = sha256(str(shared).encode()).digest()
    print("[Node B] ✅ Derived session key =", Ksession.hex()[:32])

    payload = json.dumps({
        "beta": str(beta),
        "IDB": IDB,
        "PubKey": pubkey_pem
    }).encode()
    enc_payload = f_encrypt(Ki, payload, aad=IDB.encode())

    conn.sendall(struct.pack("!I", len(enc_payload)))
    conn.sendall(enc_payload)
    print("[Node B] Sent fKi(β, IDB, PubKey) to A.")
    end_time = time.time()
    print(f"[METRICS] Total execution time: {end_time - start_time:.6f} seconds")

    conn.close()
