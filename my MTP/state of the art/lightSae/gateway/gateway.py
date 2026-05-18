import socket, json, struct, random
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from hashlib import sha256

HOST = '0.0.0.0'
PORT = 9000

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
    a = random.randrange(2, p - 2)
    alpha = pow(g, a, p)
    print(f"[Gateway] α = {alpha}")

    s = socket.socket()
    s.bind((HOST, PORT))
    s.listen(1)
    print("[Gateway] Listening on port", PORT)

    conn, addr = s.accept()
    print("Connected to Sensor Node A:", addr)

    msg_len = struct.unpack("!I", recv_all(conn, 4))[0]
    msg = json.loads(recv_all(conn, msg_len).decode())
    IDB = msg["IDB"]
    print("[Gateway] Request to create session key with:", IDB)

    enc_alpha = f_encrypt(Ki, str(alpha).encode(), aad=IDB.encode())
    conn.sendall(struct.pack("!I", len(enc_alpha)))
    conn.sendall(enc_alpha)
    print("[Gateway] Sent fKi(α) to Node A")

    blob_len = struct.unpack("!I", recv_all(conn, 4))[0]
    blob = recv_all(conn, blob_len)
    plain = f_decrypt(Ki, blob, aad=IDB.encode()).decode()
    data = json.loads(plain)
    beta = int(data["beta"])
    print("[Gateway] Received β =", beta)

    shared = pow(beta, a, p)
    Ksession = sha256(str(shared).encode()).digest()
    print("[Gateway] ✅ Derived session key =", Ksession.hex()[:32])
    print("[Gateway] Secure session established.")
    conn.close()
