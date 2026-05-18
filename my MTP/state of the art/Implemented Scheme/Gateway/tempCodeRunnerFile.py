import socket
import pickle
import time
import hashlib
import os
from Crypto.Cipher import AES

KGW_AS = "sharedGWKey"   # shared with AS

def derive_key_from_bytes(key_bytes: str) -> bytes:
    return hashlib.sha256(key_bytes.encode()).digest()

def aes_gcm_encrypt(key: bytes, data: dict) -> bytes:
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(pickle.dumps(data))
    return pickle.dumps((cipher.nonce, ciphertext, tag))

def aes_gcm_decrypt(key: bytes, enc: bytes) -> dict:
    nonce, ciphertext, tag = pickle.loads(enc)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return pickle.loads(cipher.decrypt_and_verify(ciphertext, tag))

def send_encrypted_tcp(sock, key_hex: str, data: dict):
    key = derive_key_from_bytes(key_hex)
    enc = aes_gcm_encrypt(key, data)
    sock.sendall(pickle.dumps(enc))

def recv_encrypted_tcp(sock, key_hex: str) -> dict:
    key = derive_key_from_bytes(key_hex)
    enc = pickle.loads(sock.recv(4096))
    return aes_gcm_decrypt(key, enc)

def generate_random(n: int = 16) -> str:
    return os.urandom(n).hex()
def start_gateway():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("0.0.0.0", 7000))
    server.listen(1)
    print("[GW] Listening on 7000 for AS")

    conn, addr = server.accept()
    print(f"[GW] Connected by {addr}")

    while True:
        data = recv_encrypted_tcp(conn, KGW_AS)
        if not data:
            break
        print(f"[GW] Received session info: {data}")


if __name__ == "__main__":
    start_gateway()
