import socket
import pickle
import time
from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes
from crypto_utils import H, xor_strings, generate_random, PUF

SERVER_IP = "192.168.1.137"   # updated server IP
UDP_PORT = 5000
TCP_PORT = 6000
IDD = "Node_D"
yD = "secretY"

cD = None
mD = None

# ---------------------------
# Crypto Helpers
# ---------------------------
def derive_key_from_bytes(b):
    if isinstance(b, str):
        # if it's a hex string, convert properly
        try:
            b = bytes.fromhex(b)
        except ValueError:
            b = b.encode()  # fallback to utf-8
    return SHA256.new(b).digest()

def aes_gcm_encrypt(key, plaintext):
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return (cipher.nonce, ciphertext, tag)

def aes_gcm_decrypt(key, enc):
    nonce, ciphertext, tag = enc
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag)

def send_encrypted_tcp(sock, key_bytes, obj):
    enc = aes_gcm_encrypt(derive_key_from_bytes(key_bytes), pickle.dumps(obj))
    sock.send(pickle.dumps(enc))

def recv_encrypted_tcp(sock, key_bytes):
    enc = pickle.loads(sock.recv(4096))
    data = aes_gcm_decrypt(derive_key_from_bytes(key_bytes), enc)
    return pickle.loads(data)

# ---------------------------
# Registration Phase (UDP)
# ---------------------------
def registration_phase_udp():
    global cD, mD
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.sendto(pickle.dumps({"type": "register", "IDD": IDD}), (SERVER_IP, UDP_PORT))

    data, addr = sock.recvfrom(4096)
    resp_data = pickle.loads(data)
    cD, mD = resp_data["cD"], resp_data["mD"]
    print("[Meter] Received cD and mD securely.")

    RD = PUF(cD, IDD)
    cASD = generate_random()

    temp_key = "temp_shared_key"
    reg_resp = {"yD": yD, "RD": RD, "cASD": cASD}
    enc = aes_gcm_encrypt(derive_key_from_bytes(temp_key), pickle.dumps(reg_resp))
    sock.sendto(pickle.dumps(enc), addr)
    print("[Meter] Sent registration response (encrypted under temp_key).")

    sock.close()

# ---------------------------
# Authentication Phase (TCP)
# ---------------------------
def H(x):
    if isinstance(x, str):
        x = x.encode()       # encode str to bytes
    elif isinstance(x, bytes):
        pass
    else:
        x = str(x).encode()
    from Crypto.Hash import SHA256
    return SHA256.new(x).hexdigest()

def authentication_phase(sock):
    ts1 = str(int(time.time()))
    yD_H = H(yD)
    RD = PUF(cD, IDD)
    yASDH = xor_strings(yD_H, H(RD.encode() + mD.encode() + IDD.encode() + ts1.encode()))
    print("[Meter Debug] RD =", RD)
    print("[Meter Debug] mD =", mD)
    print("[Meter Debug] ts1 =", ts1)
    print("[Meter Debug] H(RD+mD+IDD+ts1) =", H(RD.encode() + mD.encode() + IDD.encode() + ts1.encode()))
    print("[Meter Debug] yASDH =", yASDH)
    print("[Meter Debug] yD_H =", yD_H)

    send_encrypted_tcp(sock, mD, {"yASDH": yASDH, "ts1": ts1, "IDD": IDD})
    result = recv_encrypted_tcp(sock, mD)
    print("[Meter] Authentication result:", result)
    return result["status"] == "authenticated"

# ---------------------------
# Key Exchange Phase (TCP)
# ---------------------------
def key_exchange_phase(sock):
    global mD
    data = recv_encrypted_tcp(sock, mD)
    auth_tokenD, ts2, m_new = data["auth_tokenD"], data["ts2"], data["m_new"]

    now = int(time.time())
    if abs(now - int(ts2)) > 10:
        print("[Meter] Timestamp check failed.")
        return

    RD = PUF(cD, IDD)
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
    registration_phase_udp()

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((SERVER_IP, TCP_PORT))

    if authentication_phase(sock):
        key_exchange_phase(sock)

    sock.close()

if __name__ == "__main__":
    main()
