import socket, os, time, hashlib
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
from protocol_utils import *

CURVE = ec.SECP256R1()
GATEWAY_IP = "192.168.X.X"   # 🔴 CHANGE
NODE_B_IP  = "192.168.X.X"   # 🔴 CHANGE

def enroll(node_id):
    r0, c0 = time.perf_counter(), time.process_time()

    x_priv = ec.generate_private_key(CURVE)
    x = x_priv.private_numbers().private_value
    X_hex = x_priv.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint
    ).hex()

    s = socket.socket()
    s.connect((GATEWAY_IP, 5000))
    s.send(f"{node_id}|{X_hex}".encode())
    y_id, Y_hex = s.recv(4096).decode().split("|")
    y_id = int(y_id)
    s.close()

    s_id = int.from_bytes(os.urandom(16), "big")
    r = simulate_puf(s_id)
    kx = int.from_bytes(r[:16], "big")
    ky = int.from_bytes(r[16:], "big")

    ex = x ^ kx
    ey = y_id ^ ky

    monitor("Enrollment Phase", r0, c0)
    return (s_id, ex, ey, X_hex, Y_hex)

def authenticate(node_id, s_id, ex, ey, X_hex, Y_hex):
    r0, c0 = time.perf_counter(), time.process_time()

    x, y = recover_keys(s_id, ex, ey)

    a = int.from_bytes(os.urandom(16), "big")
    A_priv = ec.derive_private_key(a, CURVE)
    X_A_hex = A_priv.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint
    ).hex()

    sock = socket.socket()
    sock.connect((NODE_B_IP, 6000))
    sock.send(f"{node_id}|{a}|{X_A_hex}|{Y_hex}".encode())

    b, X_B_hex, Y_B_hex, T_B_hex, v_B = sock.recv(4096).decode().split("|")

    kA = int.from_bytes(os.urandom(16), "big")
    T_A_priv = ec.derive_private_key(kA, CURVE)
    T_A_hex = T_A_priv.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint
    ).hex()

    vA = 1
    sock.send(f"{T_A_hex}|{vA}".encode())

    shared = T_A_priv.exchange(
        ec.ECDH(),
        ec.EllipticCurvePublicKey.from_encoded_point(CURVE, bytes.fromhex(T_B_hex))
    )

    sk = hashlib.sha256(shared).digest()
    print("🔑 Session key established at Node A")

    monitor("Authentication Phase", r0, c0)
    sock.close()

if __name__ == "__main__":
    data = enroll("NodeA")
    authenticate("NodeA", *data)
