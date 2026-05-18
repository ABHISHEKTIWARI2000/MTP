# gateway_server.py
import socket
import hashlib
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization

CURVE = ec.SECP256R1()
CURVE_ORDER = int("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)

K_S_PRIV = ec.generate_private_key(CURVE)
K_S = K_S_PRIV.private_numbers().private_value

def H0(*args):
    return int(hashlib.sha256("".join(args).encode()).hexdigest(), 16)

def gateway_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("0.0.0.0", 5000))
    server.listen(5)
    print("📡 Gateway READY on port 5000")

    while True:
        conn, addr = server.accept()
        print(f"\n🔵 Connection from {addr}")

        try:
            raw = conn.recv(4096).decode().strip()
            print("📥 Received:", raw)

            parts = raw.split("|")
            if len(parts) != 2:
                raise ValueError("Invalid enrollment message format")

            node_id, X_hex = parts

            # Generate server ephemeral key
            n_priv = ec.generate_private_key(CURVE)
            n = n_priv.private_numbers().private_value
            Y_pub = n_priv.public_key()

            Y_hex = Y_pub.public_bytes(
                serialization.Encoding.X962,
                serialization.PublicFormat.UncompressedPoint
            ).hex()

            h0 = H0(node_id, X_hex, Y_hex)
            y_id = (K_S + n * h0) % CURVE_ORDER

            response = f"{y_id}|{Y_hex}"
            print("📤 Sending:", response[:60], "...")

            conn.sendall(response.encode())
            print(f"✅ Enrollment success for {node_id}")
            return

        except Exception as e:
            print("❌ GATEWAY ERROR:", e)

        finally:
            conn.close()

if __name__ == "__main__":
    gateway_server()
