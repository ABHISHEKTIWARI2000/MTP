from dtls import do_patch
do_patch()

import socket
import ssl
import pickle
import time
from crypto_utils import H, xor_strings, generate_random, PUF

SERVER_IP = "192.168.0.113"
DTLS_PORT = 5000
TCP_PORT = 6000
IDD = "meter01"
yD = "secretY"

cD = None
mD = None

# ---------------------------
# Registration Phase over DTLS
# ---------------------------
def registration_phase_dtls():
    global cD, mD
    context = ssl.SSLContext(ssl.PROTOCOL_DTLS_CLIENT)
    context.load_verify_locations("server-cert.pem")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dtls_sock = context.wrap_socket(sock, server_hostname="server")

    # Send secure registration
    dtls_sock.sendto(pickle.dumps({"type": "register", "IDD": IDD}), (SERVER_IP, DTLS_PORT))

    resp, _ = dtls_sock.recvfrom(4096)
    resp_data = pickle.loads(resp)
    cD, mD = resp_data["cD"], resp_data["mD"]
    print("[Meter] Securely received cD and mD")

    RD = PUF(cD, IDD)
    cASD = generate_random()
    dtls_sock.sendto(pickle.dumps({"yD": yD, "RD": RD, "cASD": cASD}), (SERVER_IP, DTLS_PORT))
    print("[Meter] Sent registration response over DTLS")

# ---------------------------
# Authentication Phase over TCP
# ---------------------------
def authentication_phase(sock):
    ts1 = str(int(time.time()))
    yD_H = H(yD)
    RD = PUF(cD, IDD)
    yASDH = xor_strings(yD_H, H(RD + mD + IDD + ts1))

    sock.send(pickle.dumps({"IDD": IDD, "yASDH": yASDH, "ts1": ts1}))
    result = pickle.loads(sock.recv(4096))
    print("[Meter] Authentication result:", result)
    return result["status"] == "authenticated"

# ---------------------------
# Key Exchange Phase over TCP
# ---------------------------
def key_exchange_phase(sock):
    global mD
    data = pickle.loads(sock.recv(4096))
    auth_tokenD, ts2, m_new = data["auth_tokenD"], data["ts2"], data["m_new"]

    # Step 9: Check freshness
    now = int(time.time())
    if abs(now - int(ts2)) > 10:
        print("[Meter] Timestamp check failed.")
        return

    # Step 10: Update session random
    RD = PUF(cD, IDD)
    yD_H = H(yD)
    update_hash = H(yD_H + RD + mD + data["IDAS"] + data["IDD"] + ts2)
    mD_new = xor_strings(m_new, update_hash)

    # Step 11: Compute session key
    KGW_D = H(RD + mD_new)
    mD = mD_new

    print(f"[Meter] Key exchange complete. Session key = {KGW_D}")

def main():
    # Step 1: Secure Registration over DTLS
    registration_phase_dtls()

    # Step 2: Authentication + Key Exchange over TCP
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((SERVER_IP, TCP_PORT))

    if authentication_phase(sock):
        key_exchange_phase(sock)

    sock.close()

if __name__ == "__main__":
    main()
