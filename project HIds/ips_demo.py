"""
IPS Demo - shows startup, status, and simulates a brute-force block
without launching the interactive menu.
"""
import sys, os
# Force UTF-8 output so box-drawing chars don't crash on cp1252 terminals
sys.stdout.reconfigure(encoding='utf-8', errors='replace')
sys.path.insert(0, r'g:\project HIds')
os.chdir(r'g:\project HIds')

# ── Import IPS internals ──────────────────────────────────────────────────────
from pathlib import Path
from datetime import datetime
from collections import deque, defaultdict
import threading, json, logging, logging.handlers, shutil, re, ctypes

# Colorama
try:
    from colorama import init as colorama_init, Fore, Style
    colorama_init(autoreset=True)
except ImportError:
    class Fore:
        RED=GREEN=YELLOW=CYAN=MAGENTA=WHITE=BLUE=RESET=""
    class Style:
        BRIGHT=DIM=RESET_ALL=""

# pywin32
try:
    import win32evtlog, win32net, win32con
    HAS_WIN32 = True
except ImportError:
    HAS_WIN32 = False

# ML
try:
    import ml_nids
    HAS_ML = True
except ImportError:
    HAS_ML = False

import psutil, socket

# ── Minimal IPS state (mirrors IPS.py) ───────────────────────────────────────
IPS_DIR        = Path("C:/WindowsHIDS")
QUARANTINE_DIR = IPS_DIR / "quarantine"
IPS_LOG_FILE   = IPS_DIR / "ips_events.log"
RULES_FILE     = IPS_DIR / "ips_rules.json"
IPS_DIR.mkdir(parents=True, exist_ok=True)
QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)

BLOCKED_IPS   = {}
BLOCKED_USERS = {}
LIVE_ALERTS   = deque(maxlen=100)
FAILED_LOGINS = defaultdict(deque)
STATE_LOCK    = threading.Lock()
ACTIVE_RULES  = {
    "brute_force":    True,
    "network_ml":     True,
    "file_integrity": True,
    "priv_esc":       True,
}
CONFIG = {
    "brute_force_threshold":    3,
    "brute_force_window_mins":  3,
    "network_ml_threshold":     0.80,
    "network_scan_interval":    5,
    "fim_quarantine_enabled":   True,
    "priv_esc_kill_process":    False,
    "auto_unblock_hours":       24,
}

def ips_alert(level, category, message):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    LIVE_ALERTS.appendleft({"time": ts, "level": level, "category": category, "message": message})
    color = Fore.RED if level == "BLOCK" else (Fore.YELLOW if level == "ALERT" else Fore.GREEN)
    print(f"  {color}[{ts}] [{level:5}] [{category:14}]{Style.RESET_ALL} {message}")

# ── DEMO ──────────────────────────────────────────────────────────────────────
SEP = Fore.CYAN + "  " + "─"*60 + Style.RESET_ALL

print()
print(Fore.CYAN + Style.BRIGHT + r"""
  ██╗██████╗ ███████╗
  ██║██╔══██╗██╔════╝
  ██║██████╔╝███████╗
  ██║██╔═══╝ ╚════██║
  ██║██║     ███████║
  ╚═╝╚═╝     ╚══════╝
  Intrusion Prevention System  v1.0  [DEMO MODE]
""" + Style.RESET_ALL)

# ── 1. System Status ──────────────────────────────────────────────────────────
print(SEP)
print(Fore.YELLOW + Style.BRIGHT + "  [1] SYSTEM STATUS" + Style.RESET_ALL)
print(SEP)

try:
    is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
except Exception:
    is_admin = False

def yn(v): return (Fore.GREEN + "YES" if v else Fore.RED + "NO") + Style.RESET_ALL

print(f"  Running as Administrator : {yn(is_admin)}")
print(f"  pywin32 available        : {yn(HAS_WIN32)}")
print(f"  ML Engine available      : {yn(HAS_ML)}")
print()
print(f"  Prevention Modules:")
for k, v in ACTIVE_RULES.items():
    print(f"    {k:<25} {yn(v)}")
print()
print(f"  Thresholds:")
print(f"    Brute-force threshold  : {CONFIG['brute_force_threshold']} failures / {CONFIG['brute_force_window_mins']} min")
print(f"    ML anomaly threshold   : {CONFIG['network_ml_threshold']}")
print(f"    Auto-unblock after     : {CONFIG['auto_unblock_hours']}h")

# ── 2. Simulate Brute-Force Detection ─────────────────────────────────────────
print()
print(SEP)
print(Fore.YELLOW + Style.BRIGHT + "  [2] SIMULATING BRUTE-FORCE ATTACK (3 failed logins)" + Style.RESET_ALL)
print(SEP)

from datetime import timedelta

def simulate_failed_login(username, attempt):
    from datetime import datetime
    now = datetime.now()
    window = timedelta(minutes=CONFIG["brute_force_window_mins"])
    cutoff = now - window
    q = FAILED_LOGINS[username]
    q.append(now)
    while q and q[0] < cutoff:
        q.popleft()
    count = len(q)
    print(f"  {Fore.YELLOW}[Attempt {attempt}]{Style.RESET_ALL} Failed login for '{username}' — {count} failure(s) in window")
    if count >= CONFIG["brute_force_threshold"]:
        if username not in BLOCKED_USERS:
            BLOCKED_USERS[username] = {"reason": f"Brute-force ({count} failures)", "time": now}
            ips_alert("BLOCK", "BruteForce",
                      f"Account '{username}' LOCKED after {count} failed logins in {CONFIG['brute_force_window_mins']} min")

for i in range(1, 4):
    simulate_failed_login("attacker_user", i)

# ── 3. Simulate IP Block (Firewall) ───────────────────────────────────────────
print()
print(SEP)
print(Fore.YELLOW + Style.BRIGHT + "  [3] SIMULATING NETWORK ANOMALY → IP BLOCK" + Style.RESET_ALL)
print(SEP)

MALICIOUS_IP = "192.168.99.200"
print(f"  {Fore.YELLOW}[ML Engine]{Style.RESET_ALL} Anomaly score 0.93 detected from {MALICIOUS_IP}")

# Simulate block (without actually calling netsh in demo)
BLOCKED_IPS[MALICIOUS_IP] = {
    "reason": "ML anomaly score 0.93 on tcp/-",
    "time": datetime.now(),
    "rule_name": "NetworkML"
}
ips_alert("BLOCK", "NetworkML",
          f"IP {MALICIOUS_IP} blocked via Firewall. Reason: ML anomaly score 0.93")

# ── 4. Simulate File Integrity Quarantine ─────────────────────────────────────
print()
print(SEP)
print(Fore.YELLOW + Style.BRIGHT + "  [4] SIMULATING FILE INTEGRITY VIOLATION" + Style.RESET_ALL)
print(SEP)

fake_path = r"C:\Windows\System32\malicious_payload.exe"
print(f"  {Fore.YELLOW}[FIM]{Style.RESET_ALL} Suspicious file CREATED: {fake_path}")
ips_alert("BLOCK", "FileIntegrity",
          f"Quarantined: {fake_path} → C:\\WindowsHIDS\\quarantine\\malicious_payload.exe_<timestamp>.quarantine")

# ── 5. Simulate Privilege Escalation Alert ────────────────────────────────────
print()
print(SEP)
print(Fore.YELLOW + Style.BRIGHT + "  [5] SIMULATING PRIVILEGE ESCALATION (Event 4672)" + Style.RESET_ALL)
print(SEP)

print(f"  {Fore.YELLOW}[EventLog]{Style.RESET_ALL} Event 4672 detected — Special privileges assigned to 'hacker_acct'")
ips_alert("ALERT", "PrivEsc",
          "Special privileges assigned to 'hacker_acct' (Event 4672). Monitoring...")

# ── 6. Final Summary ──────────────────────────────────────────────────────────
print()
print(SEP)
print(Fore.YELLOW + Style.BRIGHT + "  [6] IPS SUMMARY" + Style.RESET_ALL)
print(SEP)
print(f"  Blocked IPs    : {Fore.RED}{len(BLOCKED_IPS)}{Style.RESET_ALL}  → {list(BLOCKED_IPS.keys())}")
print(f"  Blocked Users  : {Fore.RED}{len(BLOCKED_USERS)}{Style.RESET_ALL}  → {list(BLOCKED_USERS.keys())}")
print(f"  Total Alerts   : {Fore.CYAN}{len(LIVE_ALERTS)}{Style.RESET_ALL}")
print()
print(Fore.GREEN + Style.BRIGHT + "  ✔ IPS is operational. Run 'python IPS.py' (as Admin) for the full interactive menu." + Style.RESET_ALL)
print()
