from dtls import do_patch
do_patch()

import socket
import ssl
import pickle
import time
from crypto_utils import H, xor_strings, generate_random, PUF

HOST = "0.0.0.0"
DTLS_PORT = 5000   # secure registration
TCP_PORT = 6000    # authentication + key exchange
DEVICE_ID = "meter01"
IDAS = "AS01"
KGW_AS = "sharedGWKey"

db = {}

# ---------------------------
# Registration Phase over DTLS
# ---------------------------
def registration_phase_dtls():
    context = ssl.SSLContext(ssl.PROTOCOL_DTLS_SERVER)
    context.load_cert_chain(certfile="server-cert.pem", keyfile="server-key.pem")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((HOST, DTLS_PORT))
    dtls_sock = context.wrap_socket(sock, server_side=True)

    print(f"[Server] DTLS Registration server running on {DTLS_PORT}")

    data, addr = dtls_sock.recvfrom(4096)
    reg_msg = pickle.loads(data)
    IDD = reg_msg["IDD"]
    print(f"[Server] Secure registration request from {IDD}")

    cD = generate_random()
    mD = generate_random()
    dtls_sock.sendto(pickle.dumps({"cD": cD, "mD": mD}), addr)

    resp, _ = dtls_sock.recvfrom(4096)
    resp_data = pickle.loads(resp)
    yD, RD, cASD = resp_data["yD"], resp_data["RD"], resp_data["cASD"]

    # Store registration info
    yD_H = H(yD)
    RASD = PUF(cASD, "AS")
    phi = xor_strings(RASD, RD)
    Tacc = H("ACC") + yD_H

    db[IDD] = {"Tacc": Tacc, "phi": phi, "cASD": cASD, "mD": mD}
    print(f"[Server] Registered {IDD} successfully (via DTLS).")

# ---------------------------
# Authentication Phase over TCP
# ---------------------------
def authentication_phase(conn, IDD):
    data = pickle.loads(conn.recv(4096))
    yASDH, ts1 = data["yASDH"], data["ts1"]

    record = db[IDD]

    # Step 7: Check freshness
    now = int(time.time())
    if abs(now - int(ts1)) > 10:
        conn.send(pickle.dumps({"status": "fail", "reason": "stale timestamp"}))
        print("[Server] Authentication failed (Step 7).")
        return None

    # Compute RD’
    RASD = PUF(record["cASD"], "AS")
    RDp = xor_strings(record["phi"], RASD)
    yD_H = H("secretY")

    calc = xor_strings(yASDH, H(RDp + record["mD"] + IDD + ts1))

    # Step 11: Update TAcc
    Tacc_new = record["Tacc"] + yD_H
    if calc == yD_H:
        conn.send(pickle.dumps({"status": "authenticated"}))
        print("[Server] Authentication successful (Step 11).")
        return RDp
    else:
        conn.send(pickle.dumps({"status": "fail", "reason": "TAcc mismatch"}))
        print("[Server] Authentication failed (Step 11).")
        return None

# ---------------------------
# Key Exchange Phase over TCP
# ---------------------------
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

    db[IDD]["mD"] = mD_new

    auth_tokenD = xor_strings(H(KGW_AS), H(IDD + IDAS + KGW_D + ts2))

    conn.send(pickle.dumps({
        "IDD": IDD,
        "IDAS": IDAS,
        "auth_tokenD": auth_tokenD,
        "ts2": ts2,
        "m_new": m_new
    }))
    print(f"[Server] Sent key exchange. Session key = {KGW_D}")

def main():
    # Step 1: Registration over DTLS
    registration_phase_dtls()

    # Step 2: Authentication + Key Exchange over TCP
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind((HOST, TCP_PORT))
    s.listen(1)
    print(f"[Server] TCP listening on {TCP_PORT} for authentication/key exchange")

    conn, addr = s.accept()
    print(f"[Server] Connection from {addr}")

    RDp = authentication_phase(conn, DEVICE_ID)
    if RDp:
        key_exchange_phase(conn, DEVICE_ID, RDp)

    conn.close()
    s.close()

if __name__ == "__main__":
    main()
