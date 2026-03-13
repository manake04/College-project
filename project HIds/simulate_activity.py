import os
import time
import requests
import socket
import threading

def test_fim():
    print("\n[TEST] Testing File Integrity Monitor...")
    target_dir = r"C:\Program Files\HIDSTest"
    
    # 1. Create Directory (might need Admin)
    if not os.path.exists(target_dir):
        try:
            os.makedirs(target_dir)
            print(f"Created dir: {target_dir}")
        except PermissionError:
            print("Access Denied: Run as Administrator to test C:\\Program Files modification.")
            return

    # 2. Create File
    file_path = os.path.join(target_dir, "malicious_script.exe")
    with open(file_path, "w") as f:
        f.write("simulation")
    print(f"Created file: {file_path}")
    time.sleep(1)
    
    # 3. Modify File
    with open(file_path, "a") as f:
        f.write(" modifications")
    print(f"Modified file: {file_path}")
    time.sleep(1)
    
    # 4. Delete File
    os.remove(file_path)
    print(f"Deleted file: {file_path}")
    
    try:
        os.rmdir(target_dir)
    except:
        pass

def test_network():
    print("\n[TEST] Testing Network Monitor...")
    # Generate some unusual traffic patterns (rapid connections)
    # Note: Real NIDS detection depends on the ML model's specific sensitivity.
    # We will just generate traffic that "psutil" will definitely see.
    
    print("Generating HTTP traffic...")
    try:
        # Standard web request
        requests.get("http://www.google.com", timeout=2)
        print("Visited google.com")
        
        # Simulate a connection on a weird port (if possible/listening)
        # Often we can't just connect to nothing, but we can try binding a listener
        
        def start_listener():
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(('0.0.0.0', 9999))
            s.listen(1)
            conn, addr = s.accept()
            conn.close()
            
        t = threading.Thread(target=start_listener, daemon=True)
        t.start()
        time.sleep(1)
        
        # Connect to our own weird port
        try:
            s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s2.connect(('127.0.0.1', 9999))
            s2.send(b"test payload")
            s2.close()
            print("Generated traffic on port 9999 (Local)")
        except:
            pass
            
    except Exception as e:
        print(e)

if __name__ == "__main__":
    print("=== HIDS SIMULATION TOOL ===")
    print("Ensure HIDS.py is running in another window!")
    time.sleep(2)
    
    test_fim()
    test_network()
    
    print("\nDone. Check the HIDS output window for alerts.")
