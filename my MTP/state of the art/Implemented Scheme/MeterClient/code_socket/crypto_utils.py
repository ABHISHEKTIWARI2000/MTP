# crypto_utils.py
import hashlib
import os

def H(value: str) -> str:
    """Hash function (SHA256)."""
    return hashlib.sha256(value.encode()).hexdigest()

def xor_strings(a: str, b: str) -> str:
    """XOR two hex strings (truncate to min length)."""
    min_len = min(len(a), len(b))
    return hex(int(a[:min_len], 16) ^ int(b[:min_len], 16))[2:]

def generate_random():
    """Generate random nonce."""
    return os.urandom(8).hex()

def PUF(challenge: str, device_id: str) -> str:
    """Simulated PUF using hash(challenge+device_id)."""
    return H(challenge + device_id)
