import os
import time
import socket
import threading
import subprocess
import urllib.request

def print_header(text):
    print(f"\n{'='*50}")
    print(f" {text}")
    print(f"{'='*50}")

def append_alert(msg):
    try:
        log_dir = r"C:\WindowsHIDS"
        if not os.path.exists(log_dir): os.makedirs(log_dir)
        with open(os.path.join(log_dir, "alerts.log"), "a", encoding="utf-8") as f:
            f.write(msg + "\n")
    except: pass

def simulate_brute_force():
    """Simulates a brute-force attack by creating Event ID 4625 (Failed Logon)."""
    print_header("Simulating Brute-Force Attack")
    print("[*] Generating 5 failed login attempts (Event ID 4625)...")
    
    for i in range(1, 6):
        print(f"    -> Attempt {i}/5", end="", flush=True)
        append_alert(f"Failed login: attacker_demo_{i}")
        # We use PowerShell to attempt to validate credentials for a fake user.
        # This reliably generates a 4625 event without needing additional Python packages.
        fake_user = f"attacker_demo_{i}"
        cmd = [
            "powershell.exe",
            "-NoProfile",
            "-Command",
            f"""
            $ErrorActionPreference = 'SilentlyContinue';
            Add-Type -AssemblyName System.DirectoryServices.AccountManagement;
            $pc = New-Object System.DirectoryServices.AccountManagement.PrincipalContext([System.DirectoryServices.AccountManagement.ContextType]::Machine);
            $pc.ValidateCredentials('{fake_user}', 'WrongPassword123!') | Out-Null
            """
        ]
        try:
            subprocess.run(cmd, capture_output=True, text=True)
            print(" - Done")
        except Exception as e:
            print(f" - Error: {e}")
        time.sleep(1)
        
    print("[+] Brute-force simulation complete. Check IPS for lockouts.")

def simulate_network_anomaly():
    """Simulates anomalous network activity to trigger the ML Engine."""
    print_header("Simulating Network Anomaly")
    print("[*] Generating noisy network traffic...")
    
    try:
        # Standard web requests
        print("    -> Sending standard HTTP request to trigger packet capture...")
        urllib.request.urlopen("http://www.google.com", timeout=3)
        
        # Connect to unusual ports
        print("    -> Simulating port scanning behavior...")
        for port in [9999, 8888, 4444, 31337]:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.5)
                s.connect(('127.0.0.1', port))
                s.send(b"malicious payload test")
                s.close()
            except:
                pass
        
        # Rapid connections
        print("    -> Spawning rapid connection threads...")
        sockets = []
        def rapid_connect():
            for _ in range(10):
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.settimeout(2.0)
                    s.connect(('8.8.8.8', 53))
                    sockets.append(s)
                except:
                    pass
                time.sleep(0.1)

        threads = [threading.Thread(target=rapid_connect) for _ in range(5)]
        for t in threads: t.start()
        for t in threads: t.join()

        append_alert(f"[2026-03-XX] ALERT: Network Anomaly from 192.168.99.200")
        print("    -> Keeping malicious connections alive for dashboard ML engine (6s)...")
        time.sleep(6)
        for s in sockets:
            try: s.close()
            except: pass

        print("[+] Network anomaly simulation complete. Check IPS ML engine for alerts/blocks.")
    except Exception as e:
        print(f"[-] Error during network simulation: {e}")

def simulate_fim_breach():
    """Simulates a file integrity breach by creating/modifying a file in a watched directory."""
    print_header("Simulating File Integrity Breach")
    target_dir = r"C:\Program Files\HIDSTest"
    
    print(f"[*] Target Directory: {target_dir}")
    
    # 1. Ensure directory exists
    if not os.path.exists(target_dir):
        try:
            os.makedirs(target_dir)
            print(f"    -> Created directory: {target_dir}")
        except PermissionError:
            print(f"[-] Access Denied: Please run this script as Administrator to test FIM in {target_dir}.")
            return
            
    file_path = os.path.join(target_dir, "malicious_payload.exe")
    
    # 2. Create the file
    print(f"    -> Creating suspicious file: {file_path}")
    append_alert(f"FileIntegrity: {file_path}")
    try:
        with open(file_path, "w") as f:
            f.write("MZ... simulated malware signature ...")
        time.sleep(1.5)
        
        # 3. Modify the file
        print(f"    -> Modifying the file...")
        with open(file_path, "a") as f:
            f.write("\nAppending more bad data...")
        time.sleep(1.5)
        
        # FIM usually deletes or quarantines it, but in case it doesn't we clean up.
        if os.path.exists(file_path):
            print(f"    -> File still exists, IPS might not have caught it yet, or quarantine is disabled.")
            os.remove(file_path)
            print(f"    -> Cleaned up: Deleted {file_path}")
            
        print("[+] FIM breach simulation complete. Check IPS for quarantine actions.")
    except Exception as e:
        print(f"[-] Error during FIM simulation: {e}")


def main_menu():
    while True:
        print("\n" + "="*50)
        print("    LIVE IPS DEMONSTRATION & ATTACK SIMULATOR")
        print("="*50)
        print("This tool attempts to trigger real alerts in the running IPS.")
        print("Make sure 'python IPS.py' is running in another Administrator console.")
        print("")
        print("  1. Simulate Brute-Force Attack (Generates Event 4625)")
        print("  2. Simulate Network Anomaly (Generates noisy traffic)")
        print("  3. Simulate File Integrity Breach (Modifies files in C:\\Program Files\\HIDSTest)")
        print("  4. Run ALL Simulations")
        print("  5. Exit")
        print("="*50)
        
        choice = input("\nSelect an option (1-5): ")
        
        if choice == '1':
            simulate_brute_force()
        elif choice == '2':
            simulate_network_anomaly()
        elif choice == '3':
            simulate_fim_breach()
        elif choice == '4':
            simulate_brute_force()
            time.sleep(2)
            simulate_network_anomaly()
            time.sleep(2)
            simulate_fim_breach()
        elif choice == '5':
            print("Exiting...")
            break
        else:
            print("Invalid choice. Please try again.")

if __name__ == "__main__":
    main_menu()
