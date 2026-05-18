import time, socket, pickle
from shared_utils import *

X_KEY = hashlib.sha256(b"user_secret_credentials").digest()

def run_user_auth(mec_ip, port):
    print("User: Starting Authentication...")
    
    # --- MEASUREMENT START: Algorithm 1 (M1 Creation) ---
    monitor_alg1 = PerformanceMonitor("User: Algo 1 (M1 Gen)")
    monitor_alg1.start()

    # 1. Generate Ephemeral Keys (Computationally expensive)
    t1 = int(time.time())
    user_priv, user_pub = generate_ecc_keys()
    
    # 2. Simulate Key computations
    # (Simulating operations from paper: SKi = RKi * PKSi)
    # Using a dummy public key operation for realistic CPU load
    temp_shared = user_priv.exchange(ec.ECDH(), user_pub) 
    
    # 3. Encryption
    ad3 = "auth_session_info"
    c3, at3, nonce3 = encrypt_data(X_KEY, "Challenge_R1", ad3)
    
    # Serialization
    user_pub_bytes = user_pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    m1 = {
        'T1': t1,
        'C3': c3,
        'AT3': at3,
        'nonce': nonce3,
        'PK_i': user_pub_bytes
    }
    
    monitor_alg1.stop() 
    # --- MEASUREMENT END ---

    # 4. Network Transmission (Excluded from Algo Computation Time)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.connect((mec_ip, port))
            s.sendall(pickle.dumps(m1))
            print(f"M1 sent.")
            
            data = s.recv(4096)
            m2 = pickle.loads(data)
            
            # --- MEASUREMENT START: Algorithm 4 (Session Key Gen) ---
            monitor_alg4 = PerformanceMonitor("User: Algo 4 (Session Key)")
            monitor_alg4.start()
            
            # Verify Timestamp
            if abs(int(time.time()) - m2['T2']) > 5:
                print("Error: Message M2 expired.")
            else:
                # Simulate Session Key Derivation (Hashing)
                # SK = H(R1 || R2 || ... )
                sk_input = str(m2['T2']) + str(m2['AD4'])
                sk_u = hashlib.sha256(sk_input.encode()).hexdigest()
                
            monitor_alg4.stop()
            # --- MEASUREMENT END ---
            
            print(f"Authentication Complete. Session Key: {sk_u[:10]}...")
            
        except Exception as e:
            print(f"Connection Failed: {e}")

# Needed for key serialization
from cryptography.hazmat.primitives import serialization

run_user_auth('192.168.1.12', 5000)