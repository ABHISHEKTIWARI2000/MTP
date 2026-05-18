import socket, json, hashlib, secrets, time

def run_gateway(ip_apex, ip_pi):
    print("Executing Enrollment Phase...")
    start_real = time.perf_counter()

    def get_resp(ip, port, chal):
        with socket.socket() as s:
            s.settimeout(10)
            s.connect((ip, port))
            s.send(json.dumps({"challenge": chal}).encode())
            return json.loads(s.recv(1024).decode())['response']

    c_a, c_b = secrets.token_hex(32), secrets.token_hex(32)

    r_a = get_resp(ip_apex, 5001, c_a)
    r_b = get_resp(ip_pi, 5002, c_b)

    p1a = hashlib.sha256(f"{r_a}pi".encode()).hexdigest()
    p1b = hashlib.sha256(f"{r_b}apex".encode()).hexdigest()
    phi1 = hex(int(p1a, 16) ^ int(p1b, 16))

    p2a = hashlib.sha256(p1a.encode()).hexdigest()
    p2b = hashlib.sha256(p1b.encode()).hexdigest()
    phi2 = hex(int(p2a, 16) ^ int(p2b, 16))

    print(f"\n--- Enrollment Performance ---")
    print(f"Real Time: {time.perf_counter() - start_real:.6f}s")

    print("\nCOPY THIS TO apex:")
    print(f'mask_data_apex = {{"target": "pi", "c_a": "{c_a}", "c_b": "{c_b}", "mask": "{phi2}"}}')

    print("\nCOPY THIS TO pi:")
    print(f'mask_data_pi = {{"target": "apex", "c_a": "{c_a}", "c_b": "{c_b}", "mask": "{phi1}"}}')

if __name__ == "__main__":
    run_gateway('192.168.1.137', '192.168.1.113')
