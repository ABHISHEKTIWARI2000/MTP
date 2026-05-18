# ca_server.py
import socket
import pickle
import hashlib
import secrets
import time
import psutil
import csv
import os
from tinyec import registry, ec

# --- POWER CONFIGURATION ---
DEVICE_POWER_WATTS = 28.0 # Acer Laptop (Intel Core Ultra 7 155H Base Power)
# ---------------------------

curve = registry.get_curve('brainpoolP256r1')
METRICS_FILE = 'ca_metrics.csv'
METRIC_HEADERS = ['timestamp', 'cpu_percent_system', 'mem_percent_system', 'cpu_percent_process', 'mem_mb_process']
all_metrics = [] 
time_logs = [] 

p = psutil.Process() 
p.cpu_percent(interval=None) 
time.sleep(0.1) 

cpu_count = psutil.cpu_count() 

d_ca = secrets.randbelow(curve.field.n - 1) or 1
P_ca = d_ca * curve.g

def now():
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())

def metrics():
    return {
        "timestamp": now(),
        "cpu_percent_system": psutil.cpu_percent(interval=None), 
        "mem_percent_system": psutil.virtual_memory().percent,
        "cpu_percent_process": p.cpu_percent(interval=None), 
        "mem_mb_process": p.memory_info().rss / (1024 * 1024) 
    }

def print_summary(time_logs, metrics_list, core_count):
    title = "=== CA (Gateway) METRICS ==="
    print(f"\n{title}")
    print("=" * len(title))
    
    total_op_time = 0
    if not time_logs:
        print("  No operations timed.")
    else:
        for label, duration in time_logs:
            print(f"  {label:<28} : {duration:>11.6f} s")
            total_op_time += duration
    
    print("  " + "-" * 42) 
    print(f"  {'Total operations time':<28} : {total_op_time:>11.6f} s")

    # --- ENERGY CALCULATION ---
    total_energy = total_op_time * DEVICE_POWER_WATTS
    print(f"  {'Estimated Energy':<28} : {total_energy:>11.4f} J")
    print("  " + "-" * 42)

    peak_cpu_p = 0.0
    peak_mem_mb = 0.0
    if metrics_list:
        for m in metrics_list[1:]: 
            if m.get('cpu_percent_process', 0) > peak_cpu_p:
                peak_cpu_p = m.get('cpu_percent_process', 0)
            if m.get('mem_mb_process', 0) > peak_mem_mb:
                peak_mem_mb = m.get('mem_mb_process', 0)

    normalized_cpu_p = peak_cpu_p / core_count

    print(f"  {'Peak CPU Usage (Accurate)':<28} : {peak_cpu_p:>10.2f} %")
    print(f"  {'Peak CPU Usage (Normalized)':<28} : {normalized_cpu_p:>10.2f} %")
    print(f"  {'Peak Memory (process)':<28} : {peak_mem_mb:>10.2f} MB")
    
    print("=" * len(title) + "\n")

def log_metrics_to_csv(metric_data):
    all_metrics.append(metric_data)
    file_exists = os.path.isfile(METRICS_FILE)
    with open(METRICS_FILE, 'a', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=METRIC_HEADERS)
        if not file_exists:
            writer.writeheader()
        writer.writerow(metric_data)

def H(data: bytes):
    return int(hashlib.sha256(data).hexdigest(), 16)

def code(Pa, IDa):
    return hashlib.sha256(f"{Pa.x}{Pa.y}{IDa}".encode()).hexdigest()

HOST = "0.0.0.0"
PORT = 5000

if os.path.exists(METRICS_FILE):
    os.remove(METRICS_FILE) 
with open(METRICS_FILE, 'w', newline='') as f:
    writer = csv.DictWriter(f, fieldnames=METRIC_HEADERS)
    writer.writeheader()

server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.bind((HOST, PORT))
server.listen(1)

log_metrics_to_csv(metrics()) 
print(f"[CA] {now()} Listening on {HOST}:{PORT}")

try:
    t_start_wait = time.perf_counter()
    conn, addr = server.accept()
    t_end_wait = time.perf_counter()
    time_logs.append(('Wait / Accept conn', t_end_wait - t_start_wait))
    
    log_metrics_to_csv(metrics())
    print(f"[CA] {now()} Connected by {addr}")

    t_start_recv = time.perf_counter()
    data = conn.recv(8192)
    req = pickle.loads(data)
    t_end_recv = time.perf_counter()
    time_logs.append(('Receive request', t_end_recv - t_start_recv))
    
    R_A_xy = req['R_A']
    ID_A = req['ID_A']
    h_val = req['H_val']
    log_metrics_to_csv(metrics())
    print(f"[CA] {now()} Received certificate request for ID {ID_A}")

    t_start_crypto = time.perf_counter()
    R_A = ec.Point(curve, R_A_xy[0], R_A_xy[1])
    r_ca = secrets.randbelow(curve.field.n - 1) or 1
    P_A = R_A + r_ca * curve.g
    Cert_A = code(P_A, ID_A)
    W = (H(Cert_A.encode()) * r_ca + d_ca) % curve.field.n
    proof_data = hashlib.sha256(f"{P_A.x}{P_A.y}{Cert_A}{W}".encode()).hexdigest()
    t_end_crypto = time.perf_counter()
    time_logs.append(('Generate Certificate', t_end_crypto - t_start_crypto))
    log_metrics_to_csv(metrics()) 

    response = {
        'P_A': (P_A.x, P_A.y),
        'Cert_A': Cert_A,
        'W': W,
        'Proof': proof_data
    }

    t_start_send = time.perf_counter()
    conn.sendall(pickle.dumps(response))
    t_end_send = time.perf_counter()
    time_logs.append(('Send response', t_end_send - t_start_send))
    
    print(f"[CA] {now()} Certificate response sent for ID {ID_A}")
    conn.close()
except Exception as e:
    print(f"[CA] {now()} Exception: {e}")
finally:
    server.close()
    log_metrics_to_csv(metrics())
    print_summary(time_logs, all_metrics, cpu_count) 
    print(f"[CA] {now()} Server closed")