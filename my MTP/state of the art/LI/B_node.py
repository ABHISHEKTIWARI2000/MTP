import socket, os, time, hashlib
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
from protocol_utils import *

CURVE = ec.SECP256R1()

def run_node_b():
    listener = socket.socket()
    listener.bind(("0.0.0.0", 6000))
    listener.listen(1)
    print("🟢 Node B waiting...")

    conn, _ = listener.accept()
    r0, c0 = time.perf_counter(), time.process_time()

    nodeA, a, X_A_hex, Y_A_hex = conn.recv(4096).decode().split("|")
    a = int(a)

    b = int.from_bytes(os.urandom(16), "big")
    B_priv = ec.derive_private_key(b, CURVE)
    X_B_hex = B_priv.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint
    ).hex()

    kB = int.from_bytes(os.urandom(16), "big")
    T_B_priv = ec.derive_private_key(kB, CURVE)
    T_B_hex = T_B_priv.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint
    ).hex()

    vB = 1  # simplified pass flag
    conn.send(f"{b}|{X_B_hex}|{Y_A_hex}|{T_B_hex}|{vB}".encode())

    T_A_hex, vA = conn.recv(4096).decode().split("|")
    T_A_pub = ec.EllipticCurvePublicKey.from_encoded_point(CURVE, bytes.fromhex(T_A_hex))

    shared = T_B_priv.exchange(ec.ECDH(), T_A_pub)
    sk = hashlib.sha256(shared).digest()

    print("🔑 Session key established at Node B")
    monitor("Authentication Phase", r0, c0)
    conn.close()

if __name__ == "__main__":
    run_node_b()
