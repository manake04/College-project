import os, time, subprocess
from PIL import ImageGrab
from pathlib import Path

def run_tests():
    # Ensure log file exists
    log_dir = Path("C:/WindowsHIDS")
    log_dir.mkdir(parents=True, exist_ok=True)
    alerts_file = log_dir / "alerts.log"
    if not alerts_file.exists():
        alerts_file.touch()
        
    print("Starting IDS Dashboard...")
    # Start the Dashboard
    proc = subprocess.Popen(["python", "IDS_Dashboard.py"])
    
    # Wait for GUI to load fully
    time.sleep(5)
    
    print("Simulating Brute Force Attack...")
    # Simulate a brute-force attack which requires 3 failed logins
    with open(alerts_file, "a") as f:
        f.write("Failed login: hacker_man\\n")
        f.write("Failed login: hacker_man\\n")
        f.write("Failed login: hacker_man\\n")
        
    print("Simulating Network Anomaly...")
    # Simulate a Network Anomaly
    with open(alerts_file, "a") as f:
        f.write("Network Anomaly 185.15.20.10\\n")
        
    # Wait for the program to process the logs, emit signals, and show toasts
    time.sleep(3)
    
    print("Taking screenshot...")
    screenshot = ImageGrab.grab()
    screenshot.save("dashboard_test_screenshot.png")
    
    print("Terminating Dashboard...")
    proc.terminate()
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()
        
    print("Test complete. Screenshot saved as dashboard_test_screenshot.png.")

if __name__ == "__main__":
    run_tests()
