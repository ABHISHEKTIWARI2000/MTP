import socket
import pickle
import time
import random
import struct
from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from crypto_utils import H, xor_strings, generate_random, bapuf
import psutil, os
import threading

HOST = "0.0.0.0"
REG_PORT = 6000
SECURE_PORT = 6001
IDAS = "AS01"
KGW_AS = "sharedGWKey"

db = {}   # device database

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
# Gateway connection
# ---------------------------
def connect_to_gateway():
    gw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    gw_sock.connect(("192.168.1.129", 7000))
    print("[AS] Connected to Gateway")
    return gw_sock

# ---------------------------
# Registration server (port 6000)
# ---------------------------
def registration_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, REG_PORT))
    server.listen(5)
    print(f"[AS] Registration server listening on port {REG_PORT}")

    while True:
        conn, addr = server.accept()
        print(f"[AS] Registration connection from {addr}")
        try:
            # Receive registration request
            data = pickle.loads(recv_framed(conn))
            if data.get("type") != "register":
                conn.close()
                continue
            IDD = data["IDD"]
            print(f"[AS] Registering {IDD}")

            # Generate cD, mD, SEL
            cD = generate_random()
            mD = generate_random()
            SEL = random.randint(0, 1)
            send_framed(conn, pickle.dumps({"cD": cD, "mD": mD, "SEL": SEL}))

            # Receive encrypted response
            enc_resp = pickle.loads(recv_framed(conn))
            temp_key = "temp_shared_key"
            resp_data = aes_gcm_decrypt(derive_key_from_bytes(temp_key), enc_resp)
            resp = pickle.loads(resp_data)

            yD, RD, cASD = resp["yD"], resp["RD"], resp["cASD"]
            yD_H = H(yD)
            RASD = bapuf(cASD, SEL, for_as=True)
            phi = xor_strings(RASD, RD)
            Tacc = H("ACC") + yD_H

            db[IDD] = {
                "Tacc": Tacc,
                "phi": phi,
                "cASD": cASD,
                "mD": mD,
                "SEL": SEL,
                "yD_H": yD_H
            }
            print(f"[AS] Registered {IDD} with SEL={SEL}")
        except Exception as e:
            print(f"[AS] Registration error: {e}")
        finally:
            conn.close()

# ---------------------------
# Authentication + Key Exchange server (port 6001)
# ---------------------------
def secure_server(gw_sock):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, SECURE_PORT))
    server.listen(5)
    print(f"[AS] Secure server listening on port {SECURE_PORT}")

    while True:
        conn, addr = server.accept()
        print(f"[AS] Secure connection from {addr}")
        if not db:
            conn.close()
            continue

        # Assume first registered device (for demo)
        IDD = list(db.keys())[0]
        record = db[IDD]

        # Authentication phase
        try:
            data = recv_encrypted(conn, record["mD"])
            if data.get("type") != "auth":
                conn.close()
                continue
            yASDH, ts1 = data["yASDH"], data["ts1"]

            now = int(time.time())
            if abs(now - int(ts1)) > 10:
                send_encrypted(conn, record["mD"], {"status": "fail", "reason": "stale timestamp"})
                conn.close()
                continue

            # Recovery loop
            MAX_ATTEMPTS = 3
            RDp = None
            for attempt in range(1, MAX_ATTEMPTS + 1):
                RASD = bapuf(record["cASD"], record["SEL"], for_as=True)
                RDp = xor_strings(record["phi"], RASD)
                calc = xor_strings(yASDH, H(RDp.encode() + record["mD"].encode() + IDD.encode() + ts1.encode()))
                if calc == record["yD_H"]:
                    send_encrypted(conn, record["mD"], {"status": "authenticated"})
                    print("[AS] Authentication successful.")
                    break
            else:
                send_encrypted(conn, record["mD"], {"status": "fail", "reason": "recovery failed"})
                conn.close()
                continue

            # Key exchange phase
            n1 = generate_random()
            m_new = H(n1)
            ts2 = str(int(time.time()))
            yD_H = record["yD_H"]
            update_hash = H(yD_H + RDp + record["mD"] + IDAS + IDD + ts2)
            mD_new = xor_strings(m_new, update_hash)
            KGW_D = H(RDp + mD_new)

            auth_tokenD = xor_strings(H("sharedGWKey"), H(IDD + IDAS + KGW_D + ts2))
            send_encrypted(conn, record["mD"], {
                "IDD": IDD,
                "IDAS": IDAS,
                "auth_tokenD": auth_tokenD,
                "ts2": ts2,
                "m_new": m_new
            })

            # Send session key to Gateway
            send_encrypted(gw_sock, KGW_AS, {
                "IDD": IDD,
                "IDAS": IDAS,
                "auth_tokenD": auth_tokenD,
                "ts2": ts2,
                "KGW_D": KGW_D
            })

            # Update mD in database
            db[IDD]["mD"] = mD_new
            print(f"[AS] Key exchange completed. Session key = {KGW_D}")

        except Exception as e:
            print(f"[AS] Secure session error: {e}")
        finally:
            conn.close()

# ---------------------------
# Main
# ---------------------------
def main():
    # Start registration server in a thread
    reg_thread = threading.Thread(target=registration_server, daemon=True)
    reg_thread.start()

    # Connect to gateway once
    gw_sock = connect_to_gateway()

    # Run secure server (blocking)
    secure_server(gw_sock)

if __name__ == "__main__":
    main()