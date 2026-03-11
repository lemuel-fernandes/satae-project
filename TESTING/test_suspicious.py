# test_suspicious.py - SAFE test file for malware detection demo
# This file contains suspicious-looking patterns but is completely harmless

import socket
import os
import subprocess
import base64
import hashlib

def fake_backdoor():
    """This function looks suspicious but does nothing harmful"""
    # These are just string patterns that look suspicious
    suspicious_strings = [
        "backdoor", "keylogger", "password", "steal",
        "remote_access", "cryptocurrency", "bitcoin",
        "encrypt", "ransom", "payload", "shellcode"
    ]
    
    # Fake network code (doesn't actually connect)
    fake_ip = "192.168.1.100"
    fake_port = 4444
    print(f"[DEMO] Would connect to {fake_ip}:{fake_port}")
    
    # Fake system commands (commented out for safety)
    # os.system("echo This is just a demo")
    # subprocess.call(["echo", "Safe demo command"])
    
    return "Demo completed safely"

def fake_encryption():
    """Simulates encryption patterns without actual harm"""
    test_data = "This is just test data for demo purposes"
    
    # Create some hashes (harmless)
    md5_hash = hashlib.md5(test_data.encode()).hexdigest()
    sha256_hash = hashlib.sha256(test_data.encode()).hexdigest()
    
    # Base64 encoding (looks suspicious but harmless)
    encoded = base64.b64encode(test_data.encode()).decode()
    
    print(f"MD5: {md5_hash}")
    print(f"SHA256: {sha256_hash}")
    print(f"Encoded: {encoded}")
    
    return "Fake encryption demo completed"

def fake_network_scan():
    """Pretends to scan network but does nothing"""
    fake_targets = ["192.168.1.1", "10.0.0.1", "127.0.0.1"]
    
    for target in fake_targets:
        print(f"[DEMO] Pretending to scan {target}")
        # Real code would actually scan, this just prints
    
    return "Network scan simulation completed"

def main():
    """Main function - completely safe demonstration"""
    print("=== SAFE MALWARE DETECTION TEST FILE ===")
    print("This file contains suspicious patterns but is harmless")
    print("Use this to test your malware detection system")
    
    # Call suspicious-looking functions (all safe)
    fake_backdoor()
    fake_encryption()
    fake_network_scan()
    
    print("=== TEST COMPLETED SAFELY ===")

if __name__ == "__main__":
    main()

# Additional suspicious-looking strings for pattern matching
SUSPICIOUS_KEYWORDS = [
    "CreateRemoteThread", "VirtualAlloc", "WriteProcessMemory",
    "SetWindowsHookEx", "GetProcAddress", "LoadLibrary",
    "botnet", "rootkit", "trojan", "virus", "malware"
]

# This file is designed to trigger malware detection patterns
# while being completely safe to run and analyze