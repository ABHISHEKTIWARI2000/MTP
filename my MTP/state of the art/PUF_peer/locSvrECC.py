import socket, json, secrets, hashlib, time

def get_puf_response(ip, port, challenge):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((ip, port))
        s.send(json.dumps({"challenge": challenge}).encode())
        return json.loads(s.recv(2048).decode())["response"]

def run_enrollment(ip_apex, ip_pi):
    print("=== Enrollment Phase ===")
    start = time.perf_counter()

    challenge = secrets.token_hex(16)

    r_apex = get_puf_response(ip_apex, 5001, challenge)
    r_pi   = get_puf_response(ip_pi, 5002, challenge)

    print(f"Enrollment Time: {time.perf_counter()-start:.4f}s")

    print("\nUse this SAME challenge on both devices:")
    print(f'challenge = "{challenge}"')

    print("\nGateway Stored (for records)")
    print("Apex:", hashlib.sha256(r_apex.encode()).hexdigest())
    print("Pi  :", hashlib.sha256(r_pi.encode()).hexdigest())

if __name__ == "__main__":
    run_enrollment("192.168.1.137", "192.168.1.113")
