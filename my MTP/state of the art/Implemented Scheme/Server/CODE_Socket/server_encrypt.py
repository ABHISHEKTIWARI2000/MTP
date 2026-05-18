# server_secure_no_dtls.py
import socket
import pickle
import time
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Hash import SHA256

from crypto_utils import H, xor_strings, generate_random, PUF

HOST = "0.0.0.0"
DTLS_PORT = 5000   # now plain UDP but we will bootstrap temp key using PSK
TCP_PORT = 6000
DEVICE_ID = "Node_D"
IDAS = "AS01"
PSK = b"secret123"   # pre-shared key (kept on both sides)

db = {}

# ---------- helper crypto ----------
def derive_key_from_bytes(b: bytes, nbytes=16) -> bytes:
    h = SHA256.new(b).digest()
    return h[:nbytes]

def aes_gcm_encrypt(key: bytes, plaintext: bytes):
    nonce = get_random_bytes(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ct, tag = cipher.encrypt_and_digest(plaintext)
    return {"nonce": nonce, "ct": ct, "tag": tag}

def aes_gcm_decrypt(key: bytes, blob: dict):
    cipher = AES.new(key, AES.MODE_GCM, nonce=blob["nonce"])
    return cipher.decrypt_and_verify(blob["ct"], blob["tag"])

# ---------- Registration over UDP (no DTLS) ----------
def registration_phase_udp():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((HOST, DTLS_PORT))
    print(f"[Server] UDP Registration server running on {DTLS_PORT}")

    # wait for register request
    data, addr = sock.recvfrom(4096)
    try:
        req = pickle.loads(data)
    except Exception as e:
        print("[Server] Bad request:", e)
        sock.close()
        return

    if req.get("type") != "register" or "IDD" not in req:
        print("[Server] Invalid registration request from", addr)
        sock.close()
        return

    IDD = req["IDD"]
    print(f"[Server] Registration request from {IDD} @ {addr}")

    # Step A: generate temp_key and send it encrypted with PSK-derived key
    temp_key = get_random_bytes(16)  # ephemeral symmetric key for this registration session
    psk_key = derive_key_from_bytes(PSK)
    enc_temp = aes_gcm_encrypt(psk_key, temp_key)
    sock.sendto(pickle.dumps({"type":"temp_key", "payload": enc_temp}), addr)

    # Step B: prepare cD, mD and send encrypted under temp_key
    cD = generate_random()
    mD = generate_random()
    enc_payload = aes_gcm_encrypt(temp_key, pickle.dumps({"cD": cD, "mD": mD}))
    sock.sendto(pickle.dumps({"type":"reg_payload", "payload": enc_payload}), addr)

    # wait for client registration response encrypted under temp_key
    data, addr2 = sock.recvfrom(4096)
    resp = pickle.loads(data)
    if resp.get("type") != "reg_response":
        print("[Server] Unexpected message during registration")
        sock.close()
        return

    enc_response = resp["payload"]
    try:
        plain = aes_gcm_decrypt(temp_key, enc_response)
    except Exception as e:
        print("[Server] Failed to decrypt registration response:", e)
        sock.close()
        return

    reg_msg = pickle.loads(plain)
    IDD = reg_msg["IDD"]
    yD, RD, cASD = reg_msg["yD"], reg_msg["RD"], reg_msg["cASD"]
    print(f"[Server] Received registration response from {IDD}")

    # Store registration info (same as original)
    yD_H = H(yD)
    RASD = PUF(cASD, "AS")
    phi = xor_strings(RASD, RD)
    Tacc = H("ACC") + yD_H

    # store mD so later TCP can use mD-derived key
    db[IDD] = {"Tacc": Tacc, "phi": phi, "cASD": cASD, "mD": mD}
    print(f"[Server] Registered {IDD} successfully (UDP + temp_key).")

    sock.close()

# ---------- TCP helper: encrypt using key derived from stored mD ----------
def send_encrypted_tcp(conn, key_bytes, obj):
    enc = aes_gcm_encrypt(derive_key_from_bytes(key_bytes), pickle.dumps(obj))
    conn.send(pickle.dumps(enc))

def recv_encrypted_tcp(conn, key_bytes):
    enc = pickle.loads(conn.recv(4096))
    plain = aes_gcm_decrypt(derive_key_from_bytes(key_bytes), enc)
    return pickle.loads(plain)

# ---------- Authentication Phase over TCP ----------
def authentication_phase(conn, IDD):
    # receive encrypted auth request (encrypted with mD-derived key)
    record = db.get(IDD)
    if not record:
        conn.send(pickle.dumps({"status": "fail", "reason":"unknown device"}))
        return None

    # decrypt using mD (server stored)
    try:
        data = recv_encrypted_tcp(conn, record["mD"])
    except Exception as e:
        print("[Server] Failed to decrypt auth message:", e)
        conn.send(pickle.dumps({"status":"fail", "reason":"decryption error"}))
        return None

    yASDH, ts1 = data["yASDH"], data["ts1"]

    # Step 7: Freshness check
    now = int(time.time())
    if abs(now - int(ts1)) > 10:
        send_encrypted_tcp(conn, record["mD"], {"status": "fail", "reason": "stale timestamp"})
        print("[Server] Authentication failed (stale timestamp).")
        return None

    RASD = PUF(record["cASD"], "AS")
    RDp = xor_strings(record["phi"], RASD)
    yD_H = H("secretY")

    calc = xor_strings(yASDH, H(RDp + record["mD"] + IDD + ts1))

    # Step 11: Update TAcc
    Tacc_new = record["Tacc"] + yD_H
    if calc == yD_H:
        send_encrypted_tcp(conn, record["mD"], {"status": "authenticated"})
        print("[Server] Authentication successful.")
        # optionally update stored Tacc
        db[IDD]["Tacc"] = Tacc_new
        return RDp
    else:
        send_encrypted_tcp(conn, record["mD"], {"status": "fail", "reason": "TAcc mismatch"})
        print("[Server] Authentication failed (TAcc mismatch).")
        return None

# ---------- Key Exchange over TCP (encrypted with mD-derived key) ----------
def key_exchange_phase(conn, IDD, RDp):
    print("[Server] Starting key exchange...")
    n1 = generate_random()
    m_new = H(n1)
    ts2 = str(int(time.time()))

    record = db[IDD]
    yD_H = H("secretY")

    update_hash = H(yD_H + RDp + record["mD"] + IDAS + IDD + ts2)
    mD_new = xor_strings(m_new, update_hash)
    KGW_D = H(RDp + mD_new)

    db[IDD]["mD"] = mD_new  # update stored mD

    auth_tokenD = xor_strings(H("sharedGWKey"), H(IDD + IDAS + KGW_D + ts2))

    payload = {
        "IDD": IDD,
        "IDAS": IDAS,
        "auth_tokenD": auth_tokenD,
        "ts2": ts2,
        "m_new": m_new
    }

    # send encrypted under mD_new (server updated mD so both should use old mD? we keep using old mD for this message)
    send_encrypted_tcp(conn, record["mD"], payload)
    print(f"[Server] Sent key exchange. Session key = {KGW_D}")

# ---------- main ----------
def main():
    # --- Start TCP listener first ---
    tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp_sock.bind((HOST, TCP_PORT))
    tcp_sock.listen(1)
    print(f"[Server] TCP Authentication server listening on {TCP_PORT}")

    # --- Run UDP registration ---
    registration_phase_udp()  # waits for device registration

    # --- Accept TCP connection after UDP is done ---
    conn, addr = tcp_sock.accept()
    print(f"[Server] TCP connection established with {addr}")

    RDp = authentication_phase(conn, DEVICE_ID)
    if RDp:
        key_exchange_phase(conn, DEVICE_ID, RDp)

    conn.close()
    tcp_sock.close()

if __name__ == "__main__":
    main()
