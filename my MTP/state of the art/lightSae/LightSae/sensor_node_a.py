import time
import socket, json, struct
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from hashlib import sha256

Ki = sha256(b"gateway-nodeA-shared-key").digest()

GATEWAY_IP = "192.168.1.128"  # PC IP
NODEB_IP   = "192.168.1.113"  # Node B IP
GW_PORT = 9000
B_PORT  = 9001

def f_encrypt(key, plaintext, aad=b""):
    iv = get_random_bytes(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
    cipher.update(aad)
    ct, tag = cipher.encrypt_and_digest(plaintext)
    return iv + tag + ct

def recv_all(sock, n):
    data = b''
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("socket closed")
        data += chunk
    return data

if __name__ == "__main__":
    IDB = "NodeB"
    gw = socket.socket()
    gw.connect((GATEWAY_IP, GW_PORT))
    print("[Node A] Connected to Gateway.")
    start_time = time.time()

    req = json.dumps({"IDB": IDB}).encode()
    gw.sendall(struct.pack("!I", len(req)))
    gw.sendall(req)

    enc_len = struct.unpack("!I", recv_all(gw, 4))[0]
    enc_alpha = recv_all(gw, enc_len)

    b = socket.socket()
    b.connect((NODEB_IP, B_PORT))
    b.sendall(struct.pack("!I", len(enc_alpha)))
    b.sendall(enc_alpha)
    print("[Node A] Forwarded fKi(α) to Node B.")

    blob_len = struct.unpack("!I", recv_all(b, 4))[0]
    blob = recv_all(b, blob_len)
    gw.sendall(struct.pack("!I", len(blob)))
    gw.sendall(blob)
    print("[Node A] Forwarded fKi(β, IDB, PubKey) to Gateway.")

    gw.close()
    b.close()
    print("[Node A] Done.")
    end_time = time.time()
    print(f"[METRICS] Total execution time: {end_time - start_time:.6f} seconds")

