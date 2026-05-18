import socket
import pickle
import hashlib
import struct
from Crypto.Cipher import AES

KGW_AS = "sharedGWKey"

def derive_key_from_bytes(key_bytes: str) -> bytes:
    return hashlib.sha256(key_bytes.encode()).digest()

def aes_gcm_decrypt(key: bytes, enc: tuple) -> dict:
    nonce, ciphertext, tag = enc
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return pickle.loads(cipher.decrypt_and_verify(ciphertext, tag))

def recv_framed(conn):
    raw_len = b""
    while len(raw_len) < 4:
        chunk = conn.recv(4 - len(raw_len))
        if not chunk:
            raise ConnectionError("Socket closed")
        raw_len += chunk
    length = struct.unpack("!I", raw_len)[0]
    data = b""
    while len(data) < length:
        chunk = conn.recv(length - len(data))
        if not chunk:
            raise ConnectionError("Socket closed")
        data += chunk
    return data

def recv_encrypted_tcp(conn, key_bytes):
    enc = pickle.loads(recv_framed(conn))
    return aes_gcm_decrypt(derive_key_from_bytes(key_bytes), enc)

def start_gateway():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("0.0.0.0", 7000))
    server.listen(1)
    print("[GW] Listening on 7000 for AS")

    conn, addr = server.accept()
    print(f"[GW] Connected by {addr}")

    while True:
        try:
            data = recv_encrypted_tcp(conn, KGW_AS)
            if not data:
                break
            print(f"[GW] Received session info: {data}")
            if "KGW_D" in data:
                print(f"[GW] Received session key KGW_D: {data['KGW_D']}")
        except (ConnectionError, EOFError):
            break
        except Exception as e:
            print(f"[GW] Error: {e}")
            break

    conn.close()
    server.close()

if __name__ == "__main__":
    start_gateway()