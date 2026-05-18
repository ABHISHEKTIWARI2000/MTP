import socket
import pickle
import time
import struct
from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from crypto_utils import H, xor_strings, generate_random, bapuf
import psutil, os

SERVER_IP = "192.168.1.113"      # AS IP
REG_PORT = 6000                  # plain registration
SECURE_PORT = 6001               # encrypted auth + key exchange
IDD = "Node_D"
yD = "secretY"

cD = None
mD = None
SEL = None

# ---------------------------
# Framing helpers
# ---------------------------
def send_framed(conn, data):
    conn.sendall(struct.pack("!I", len(data)) + data)

def recv_framed(conn):
    raw_len = b""
    while len(raw_len) < 4:
        chunk = conn.recv(4 - len(raw_len))
        if not chunk:
            raise ConnectionError("Connection closed")
        raw_len += chunk
    length = struct.unpack("!I", raw_len)[0]
    data = b""
    while len(data) < length:
        chunk = conn.recv(length - len(data))
        if not chunk:
            raise ConnectionError("Connection closed")
        data += chunk
    return data

# ---------------------------
# Crypto helpers
# ---------------------------
def derive_key_from_bytes(b):
    if isinstance(b, str):
        try:
            b = bytes.fromhex(b)
        except ValueError:
            b = b.encode()
    return SHA256.new(b).digest()

def aes_gcm_encrypt(key, plaintext):
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return (cipher.nonce, ciphertext, tag)

def aes_gcm_decrypt(key, enc):
    nonce, ciphertext, tag = enc
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag)

def send_encrypted(conn, key_bytes, obj):
    key = derive_key_from_bytes(key_bytes)
    enc = aes_gcm_encrypt(key, pickle.dumps(obj))
    send_framed(conn, pickle.dumps(enc))

def recv_encrypted(conn, key_bytes):
    key = derive_key_from_bytes(key_bytes)
    enc = pickle.loads(recv_framed(conn))
    data = aes_gcm_decrypt(key, enc)
    return pickle.loads(data)

# ---------------------------
# Registration Phase (plain TCP)
# ---------------------------
def registration_phase():
    global cD, mD, SEL
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((SERVER_IP, REG_PORT))
    print("[Meter] Connected to AS for registration")

    # Send registration request
    send_framed(sock, pickle.dumps({"type": "register", "IDD": IDD}))

    # Receive cD, mD, SEL
    data = pickle.loads(recv_framed(sock))
    cD, mD, SEL = data["cD"], data["mD"], data["SEL"]
    print(f"[Meter] Received cD={cD}, mD={mD}, SEL={SEL}")

    # Compute RD
    RD = bapuf(cD, SEL, for_as=False)
    cASD = generate_random()

    temp_key = "temp_shared_key"
    reg_resp = {"yD": yD, "RD": RD, "cASD": cASD}
    enc = aes_gcm_encrypt(derive_key_from_bytes(temp_key), pickle.dumps(reg_resp))
    send_framed(sock, pickle.dumps(enc))
    print("[Meter] Sent registration response (encrypted).")
    sock.close()

# ---------------------------
# Authentication Phase (encrypted TCP)
# ---------------------------
def authentication_phase(sock):
    global cD, mD, SEL
    ts1 = str(int(time.time()))
    yD_H = H(yD)
    RD = bapuf(cD, SEL, for_as=False)
    yASDH = xor_strings(yD_H, H(RD.encode() + mD.encode() + IDD.encode() + ts1.encode()))

    send_encrypted(sock, mD, {"type": "auth", "yASDH": yASDH, "ts1": ts1, "IDD": IDD})
    result = recv_encrypted(sock, mD)
    print("[Meter] Authentication result:", result)
    return result["status"] == "authenticated"

# ---------------------------
# Key Exchange Phase (encrypted TCP)
# ---------------------------
def key_exchange_phase(sock):
    global mD, cD, SEL
    data = recv_encrypted(sock, mD)
    auth_tokenD, ts2, m_new = data["auth_tokenD"], data["ts2"], data["m_new"]

    now = int(time.time())
    if abs(now - int(ts2)) > 10:
        print("[Meter] Timestamp check failed.")
        return

    RD = bapuf(cD, SEL, for_as=False)
    yD_H = H(yD)
    update_hash = H(yD_H + RD + mD + data["IDAS"] + data["IDD"] + ts2)
    mD_new = xor_strings(m_new, update_hash)

    KGW_D = H(RD + mD_new)
    mD = mD_new
    print(f"[Meter] Key exchange complete. Session key = {KGW_D}")

# ---------------------------
# Main
# ---------------------------
def main():
    registration_phase()

    # Secure connection for auth + key exchange
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((SERVER_IP, SECURE_PORT))
    print("[Meter] Connected to AS for authentication/key exchange")

    if authentication_phase(sock):
        key_exchange_phase(sock)
    sock.close()

if __name__ == "__main__":
    main()