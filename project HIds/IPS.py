
"""
=============================================================================
  INTRUSION PREVENTION SYSTEM (IPS) - Windows
  Companion to HIDS.py
  
  Prevents intrusions discovered by the HIDS:
    1. Brute-Force Login Attacks  -> Lock account / block source IP
    2. Network Anomalies (ML)     -> Block IP via Windows Firewall
    3. File Integrity Violations  -> Quarantine suspicious files
    4. Privilege Escalation       -> Kill process / alert
  
  Requirements:
    pip install pywin32 psutil watchdog pandas scikit-learn colorama
  
  Run as Administrator for full prevention capabilities.
=============================================================================
"""

import sys
import os
import time
import socket
import logging
import logging.handlers
import threading
import subprocess
import ctypes
import re
import json
import shutil
from datetime import datetime, timedelta
from collections import deque, defaultdict
from pathlib import Path

# ── Third-party ──────────────────────────────────────────────────────────────
import psutil
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

try:
    import win32evtlog
    import win32api
    import win32con
    import win32net
    import win32security
    HAS_WIN32 = True
except ImportError:
    HAS_WIN32 = False
    print("[WARN] pywin32 not fully available. Some prevention features disabled.")

try:
    from colorama import init as colorama_init, Fore, Back, Style
    colorama_init(autoreset=True)
    HAS_COLOR = True
except ImportError:
    HAS_COLOR = False
    class Fore:
        RED = GREEN = YELLOW = CYAN = MAGENTA = WHITE = BLUE = RESET = ""
    class Back:
        RED = GREEN = YELLOW = CYAN = MAGENTA = WHITE = BLUE = RESET = ""
    class Style:
        BRIGHT = DIM = RESET_ALL = ""

# ── ML Engine (optional) ──────────────────────────────────────────────────────
try:
    import ml_nids
    HAS_ML = True
except ImportError:
    HAS_ML = False

# =============================================================================
# Configuration
# =============================================================================

IPS_DIR          = Path("C:/WindowsHIDS")
QUARANTINE_DIR   = IPS_DIR / "quarantine"
IPS_LOG_FILE     = IPS_DIR / "ips_events.log"
RULES_FILE       = IPS_DIR / "ips_rules.json"

# Prevention thresholds (configurable via menu)
CONFIG = {
    "brute_force_threshold":    3,       # failed logins before block
    "brute_force_window_mins":  3,       # sliding window (minutes)
    "network_ml_threshold":     0.80,    # ML probability to block IP
    "network_scan_interval":    5,       # seconds between network scans
    "fim_quarantine_enabled":   True,    # quarantine suspicious files
    "priv_esc_kill_process":    False,   # kill process on priv-esc (risky!)
    "auto_unblock_hours":       24,      # auto-unblock IPs after N hours (0=never)
}

# Runtime state
BLOCKED_IPS      = {}   # ip -> {"reason": str, "time": datetime, "rule_name": str}
BLOCKED_USERS    = {}   # username -> {"reason": str, "time": datetime}
ACTIVE_RULES     = {
    "brute_force":   True,
    "network_ml":    True,
    "file_integrity":True,
    "priv_esc":      True,
}
LIVE_ALERTS      = deque(maxlen=100)   # ring buffer of recent alerts
FAILED_LOGINS    = defaultdict(deque)  # user -> deque of timestamps
NIDS_ENGINE      = None
STATE_LOCK       = threading.Lock()
RUNNING          = True

# =============================================================================
# Logging
# =============================================================================

def setup_logging():
    IPS_DIR.mkdir(parents=True, exist_ok=True)
    QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger("IPS")
    logger.setLevel(logging.INFO)
    handler = logging.handlers.RotatingFileHandler(
        IPS_LOG_FILE, maxBytes=10*1024*1024, backupCount=3, encoding="utf-8"
    )
    handler.setFormatter(logging.Formatter(
        "[%(asctime)s] %(levelname)s | %(message)s", datefmt="%Y-%m-%d %H:%M:%S"
    ))
    logger.addHandler(handler)

    # Also mirror to console (non-blocking)
    ch = logging.StreamHandler(sys.stdout)
    ch.setLevel(logging.WARNING)
    ch.setFormatter(logging.Formatter("[IPS] %(message)s"))
    logger.addHandler(ch)
    return logger

IPS_LOG = setup_logging()

# =============================================================================
# Persistence (rules / blocked lists)
# =============================================================================

def save_state():
    """Persist blocked IPs/users and config to disk."""
    try:
        data = {
            "config": CONFIG,
            "blocked_ips": {
                ip: {"reason": v["reason"], "time": v["time"].isoformat(), "rule": v.get("rule_name", "")}
                for ip, v in BLOCKED_IPS.items()
            },
            "blocked_users": {
                u: {"reason": v["reason"], "time": v["time"].isoformat()}
                for u, v in BLOCKED_USERS.items()
            },
            "active_rules": ACTIVE_RULES,
        }
        with open(RULES_FILE, "w") as f:
            json.dump(data, f, indent=2)
    except Exception as e:
        IPS_LOG.error(f"save_state failed: {e}")

def load_state():
    """Load persisted state on startup."""
    global CONFIG, ACTIVE_RULES
    if not RULES_FILE.exists():
        return
    try:
        with open(RULES_FILE) as f:
            data = json.load(f)
        CONFIG.update(data.get("config", {}))
        ACTIVE_RULES.update(data.get("active_rules", {}))

        for ip, v in data.get("blocked_ips", {}).items():
            BLOCKED_IPS[ip] = {
                "reason": v["reason"],
                "time": datetime.fromisoformat(v["time"]),
                "rule_name": v.get("rule", ""),
            }
        for u, v in data.get("blocked_users", {}).items():
            BLOCKED_USERS[u] = {
                "reason": v["reason"],
                "time": datetime.fromisoformat(v["time"]),
            }
        print(f"[IPS] Loaded state: {len(BLOCKED_IPS)} blocked IPs, {len(BLOCKED_USERS)} blocked users.")
    except Exception as e:
        IPS_LOG.error(f"load_state failed: {e}")

# =============================================================================
# Alert helper
# =============================================================================

def ips_alert(level: str, category: str, message: str):
    """Unified alert: log + live feed."""
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    entry = {"time": ts, "level": level, "category": category, "message": message}
    with STATE_LOCK:
        LIVE_ALERTS.appendleft(entry)

    if level == "BLOCK":
        IPS_LOG.warning(f"[{category}] BLOCKED | {message}")
    elif level == "ALERT":
        IPS_LOG.warning(f"[{category}] ALERT   | {message}")
    else:
        IPS_LOG.info(f"[{category}] INFO    | {message}")

# =============================================================================
# Prevention Module 1 – Brute-Force Login Prevention
# =============================================================================

def lock_windows_account(username: str) -> bool:
    """Disable a local Windows account."""
    if not HAS_WIN32:
        return False
    try:
        info = win32net.NetUserGetInfo(None, username, 1)
        info["flags"] |= win32con.UF_ACCOUNTDISABLE
        win32net.NetUserSetInfo(None, username, 1, info)
        return True
    except Exception as e:
        IPS_LOG.error(f"lock_windows_account({username}): {e}")
        return False

def unlock_windows_account(username: str) -> bool:
    """Re-enable a local Windows account."""
    if not HAS_WIN32:
        return False
    try:
        info = win32net.NetUserGetInfo(None, username, 1)
        info["flags"] &= ~win32con.UF_ACCOUNTDISABLE
        win32net.NetUserSetInfo(None, username, 1, info)
        return True
    except Exception as e:
        IPS_LOG.error(f"unlock_windows_account({username}): {e}")
        return False

def handle_failed_login(username: str, source_ip: str = ""):
    """Called when HIDS detects a failed login. Blocks after threshold."""
    if not ACTIVE_RULES.get("brute_force"):
        return

    now = datetime.now()
    window = timedelta(minutes=CONFIG["brute_force_window_mins"])
    cutoff = now - window

    with STATE_LOCK:
        q = FAILED_LOGINS[username]
        q.append(now)
        # Prune old entries
        while q and q[0] < cutoff:
            q.popleft()
        count = len(q)

    if count >= CONFIG["brute_force_threshold"]:
        with STATE_LOCK:
            if username not in BLOCKED_USERS:
                BLOCKED_USERS[username] = {"reason": f"Brute-force ({count} failures)", "time": now}
                locked = lock_windows_account(username)
                msg = (f"Brute-force detected on '{username}' ({count} failures in "
                       f"{CONFIG['brute_force_window_mins']} min). "
                       f"Account {'LOCKED' if locked else 'flagged (lock failed)'}.")
                ips_alert("BLOCK", "BruteForce", msg)
                save_state()

        if source_ip and source_ip not in BLOCKED_IPS:
            block_ip(source_ip, reason=f"Brute-force source for '{username}'", rule_name="BruteForce")

# =============================================================================
# Prevention Module 2 – Network Anomaly Prevention (Firewall)
# =============================================================================

FW_RULE_PREFIX = "IPS_BLOCK_"

def block_ip(ip: str, reason: str = "", rule_name: str = "NetworkML") -> bool:
    """Add a Windows Firewall inbound block rule for the given IP."""
    if not ip or ip in ("0.0.0.0", "127.0.0.1", "::1"):
        return False

    with STATE_LOCK:
        if ip in BLOCKED_IPS:
            return False  # already blocked
        BLOCKED_IPS[ip] = {"reason": reason, "time": datetime.now(), "rule_name": rule_name}

    rule_name_fw = f"{FW_RULE_PREFIX}{ip.replace('.', '_').replace(':', '_')}"
    cmd_in  = ["netsh", "advfirewall", "firewall", "add", "rule",
               f"name={rule_name_fw}_IN",
               "dir=in", "action=block", f"remoteip={ip}", "enable=yes"]
    cmd_out = ["netsh", "advfirewall", "firewall", "add", "rule",
               f"name={rule_name_fw}_OUT",
               "dir=out", "action=block", f"remoteip={ip}", "enable=yes"]
    try:
        subprocess.run(cmd_in,  capture_output=True, check=True)
        subprocess.run(cmd_out, capture_output=True, check=True)
        ips_alert("BLOCK", rule_name, f"IP {ip} blocked via Firewall. Reason: {reason}")
        save_state()
        return True
    except subprocess.CalledProcessError as e:
        IPS_LOG.error(f"block_ip({ip}) firewall error: {e.stderr.decode(errors='ignore')}")
        ips_alert("ALERT", rule_name, f"Failed to block IP {ip} via Firewall (run as Admin?)")
        return False

def unblock_ip(ip: str) -> bool:
    """Remove Windows Firewall block rules for the given IP."""
    rule_name_fw = f"{FW_RULE_PREFIX}{ip.replace('.', '_').replace(':', '_')}"
    ok = True
    for suffix in ("_IN", "_OUT"):
        cmd = ["netsh", "advfirewall", "firewall", "delete", "rule",
               f"name={rule_name_fw}{suffix}"]
        try:
            subprocess.run(cmd, capture_output=True, check=True)
        except subprocess.CalledProcessError:
            ok = False

    with STATE_LOCK:
        BLOCKED_IPS.pop(ip, None)

    if ok:
        ips_alert("INFO", "Firewall", f"IP {ip} unblocked.")
    else:
        ips_alert("ALERT", "Firewall", f"Could not fully remove firewall rules for {ip}.")
    save_state()
    return ok

def network_monitor_loop():
    """Continuously scan connections and block anomalous IPs via ML."""
    if not HAS_ML or not NIDS_ENGINE:
        return

    print("[IPS] Network Monitor started (ML-based).")
    while RUNNING:
        try:
            connections = psutil.net_connections(kind="inet")
            for conn in connections:
                if not ACTIVE_RULES.get("network_ml"):
                    break

                proto   = "tcp" if conn.type == socket.SOCK_STREAM else "udp"
                state   = conn.status or "INT"
                lport   = conn.laddr.port if conn.laddr else 0
                rip     = conn.raddr.ip   if conn.raddr else ""

                try:
                    service = socket.getservbyport(lport, proto)
                except Exception:
                    service = "-"

                features = {
                    "proto": proto, "state": state, "service": service,
                    "dur": 0.1, "spkts": 10, "dpkts": 10,
                    "sbytes": 1000, "dbytes": 1000, "rate": 10000,
                }
                score = NIDS_ENGINE.predict(features)

                if score > CONFIG["network_ml_threshold"] and rip:
                    with STATE_LOCK:
                        already = rip in BLOCKED_IPS
                    if not already:
                        block_ip(rip,
                                 reason=f"ML anomaly score {score:.2f} on {proto}/{service}",
                                 rule_name="NetworkML")

            time.sleep(CONFIG["network_scan_interval"])
        except Exception as e:
            IPS_LOG.error(f"network_monitor_loop: {e}")
            time.sleep(5)

# =============================================================================
# Prevention Module 3 – File Integrity Prevention
# =============================================================================

SUSPICIOUS_EXTENSIONS = {".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".scr"}
PROTECTED_DIRS = [
    r"C:\Windows\System32",
    r"C:\Windows\SysWOW64",
    r"C:\Program Files",
]

def quarantine_file(path: str):
    """Move a suspicious file to the quarantine directory."""
    if not CONFIG.get("fim_quarantine_enabled"):
        return
    try:
        src = Path(path)
        if not src.exists():
            return
        dst = QUARANTINE_DIR / f"{src.name}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.quarantine"
        shutil.move(str(src), str(dst))
        ips_alert("BLOCK", "FileIntegrity", f"Quarantined: {path} -> {dst}")
    except Exception as e:
        ips_alert("ALERT", "FileIntegrity", f"Quarantine failed for {path}: {e}")

class IPSFileEventHandler(FileSystemEventHandler):
    """Watchdog handler that quarantines suspicious new/modified files."""

    def _check(self, path: str, action: str):
        if not ACTIVE_RULES.get("file_integrity"):
            return
        p = Path(path)
        if p.suffix.lower() in SUSPICIOUS_EXTENSIONS:
            ips_alert("ALERT", "FileIntegrity",
                      f"{action}: {path} (suspicious extension {p.suffix})")
            if action in ("CREATED", "MODIFIED"):
                quarantine_file(path)

    def on_created(self, event):
        if not event.is_directory:
            self._check(event.src_path, "CREATED")

    def on_modified(self, event):
        if not event.is_directory:
            self._check(event.src_path, "MODIFIED")

    def on_moved(self, event):
        if not event.is_directory:
            self._check(event.dest_path, "MOVED")

def start_fim_prevention():
    observer = Observer()
    handler  = IPSFileEventHandler()
    started  = False
    for d in PROTECTED_DIRS:
        if os.path.isdir(d):
            try:
                observer.schedule(handler, d, recursive=True)
                started = True
            except Exception as e:
                IPS_LOG.error(f"FIM watch failed for {d}: {e}")
    if started:
        observer.start()
        print("[IPS] File Integrity Prevention started.")
    return observer if started else None

# =============================================================================
# Prevention Module 4 – Privilege Escalation Prevention
# =============================================================================

def parse_event_xml_field(xml_str: str, field_name: str) -> str:
    pattern = re.compile(rf"<Data Name='{field_name}'>([^<]*)</Data>")
    m = pattern.search(xml_str)
    if m:
        return m.group(1)
    if field_name == "EventID":
        m = re.search(r"<EventID>(\d+)</EventID>", xml_str)
        if m:
            return m.group(1)
    return ""

def handle_priv_esc_event(event_action, _ctx, event_handle):
    """Callback for Windows Security event subscription (4672 = special privileges)."""
    if not HAS_WIN32:
        return 0
    if event_action != win32evtlog.EvtSubscribeActionDeliver:
        return 0
    if not ACTIVE_RULES.get("priv_esc"):
        return 0

    try:
        xml = win32evtlog.EvtRender(None, event_handle, win32evtlog.EvtRenderEventXml)
    except Exception:
        return 0

    event_id = parse_event_xml_field(xml, "EventID")

    # 4625 = Failed Login
    if event_id == "4625":
        user = parse_event_xml_field(xml, "TargetUserName")
        handle_failed_login(user)

    # 4672 = Special Privileges Assigned (potential priv-esc)
    elif event_id == "4672":
        user = parse_event_xml_field(xml, "SubjectUserName")
        if user and user not in ("SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE"):
            ips_alert("ALERT", "PrivEsc",
                      f"Special privileges assigned to '{user}' (Event 4672).")
            if CONFIG.get("priv_esc_kill_process"):
                # Find and kill processes owned by this user (aggressive)
                _kill_user_processes(user)

    return 0

def _kill_user_processes(username: str):
    """Kill all processes belonging to a user (use with caution)."""
    killed = []
    for proc in psutil.process_iter(["pid", "name", "username"]):
        try:
            if proc.info["username"] and username.lower() in proc.info["username"].lower():
                proc.kill()
                killed.append(f"{proc.info['name']}({proc.info['pid']})")
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    if killed:
        ips_alert("BLOCK", "PrivEsc", f"Killed processes for '{username}': {', '.join(killed)}")

def start_event_prevention():
    """Subscribe to Windows Security events for real-time prevention."""
    if not HAS_WIN32:
        print("[IPS] pywin32 not available – event-based prevention disabled.")
        return None
    try:
        sub = win32evtlog.EvtSubscribe(
            "Security",
            win32evtlog.EvtSubscribeToFutureEvents | win32evtlog.EvtSubscribeTolerateQueryErrors,
            Query="*[System[EventID=4625 or EventID=4672]]",
            Callback=handle_priv_esc_event,
        )
        print("[IPS] Event-based prevention started (4625/4672).")
        return sub
    except Exception as e:
        print(f"[IPS] EvtSubscribe failed: {e}  (Run as Administrator?)")
        return None

# =============================================================================
# Auto-unblock daemon
# =============================================================================

def auto_unblock_loop():
    """Periodically unblock IPs/users whose block has expired."""
    while RUNNING:
        time.sleep(60)
        if CONFIG["auto_unblock_hours"] <= 0:
            continue
        now = datetime.now()
        threshold = timedelta(hours=CONFIG["auto_unblock_hours"])

        with STATE_LOCK:
            expired_ips   = [ip for ip, v in BLOCKED_IPS.items()   if now - v["time"] > threshold]
            expired_users = [u  for u,  v in BLOCKED_USERS.items() if now - v["time"] > threshold]

        for ip in expired_ips:
            unblock_ip(ip)
            ips_alert("INFO", "AutoUnblock", f"IP {ip} auto-unblocked after {CONFIG['auto_unblock_hours']}h.")

        for user in expired_users:
            unlock_windows_account(user)
            with STATE_LOCK:
                BLOCKED_USERS.pop(user, None)
            ips_alert("INFO", "AutoUnblock", f"User '{user}' auto-unblocked.")
            save_state()

# =============================================================================
# HIDS Log Watcher (reads HIDS alerts.log for integration)
# =============================================================================

def hids_log_watcher():
    """
    Tail the HIDS alerts.log and trigger IPS responses.
    This allows IPS to work alongside a running HIDS.py instance.
    """
    hids_log = IPS_DIR / "alerts.log"
    if not hids_log.exists():
        return

    print(f"[IPS] Watching HIDS log: {hids_log}")
    with open(hids_log, "r", encoding="utf-8", errors="ignore") as f:
        f.seek(0, 2)  # Seek to end
        while RUNNING:
            line = f.readline()
            if not line:
                time.sleep(1)
                continue
            line = line.strip()

            # Parse HIDS alert lines
            if "Failed login:" in line:
                m = re.search(r"Failed login: (.+)", line)
                if m:
                    handle_failed_login(m.group(1).strip())

            elif "Network Anomaly" in line:
                # Extract IP if present
                m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
                if m:
                    block_ip(m.group(1), reason="HIDS Network Anomaly", rule_name="NetworkML")

            elif "Admin priv logon:" in line:
                m = re.search(r"Admin priv logon: (.+)", line)
                if m:
                    user = m.group(1).strip()
                    ips_alert("ALERT", "PrivEsc", f"HIDS reported admin priv logon: {user}")

# =============================================================================
# Menu UI
# =============================================================================

def clr():
    os.system("cls" if os.name == "nt" else "clear")

def banner():
    print(Fore.CYAN + Style.BRIGHT + r"""
  ██╗██████╗ ███████╗
  ██║██╔══██╗██╔════╝
  ██║██████╔╝███████╗
  ██║██╔═══╝ ╚════██║
  ██║██║     ███████║
  ╚═╝╚═╝     ╚══════╝
  Intrusion Prevention System  v1.0
  ─────────────────────────────────────────────────────────
""" + Style.RESET_ALL)

def color_status(enabled: bool) -> str:
    if enabled:
        return Fore.GREEN + "ENABLED " + Style.RESET_ALL
    return Fore.RED + "DISABLED" + Style.RESET_ALL

def print_header(title: str):
    print(Fore.CYAN + Style.BRIGHT + f"\n{'─'*60}")
    print(f"  {title}")
    print(f"{'─'*60}" + Style.RESET_ALL)

def menu_main():
    global RUNNING
    while RUNNING:
        clr()
        banner()
        print(Fore.YELLOW + "  MAIN MENU" + Style.RESET_ALL)
        print()
        print(f"  [1] Live Alert Feed")
        print(f"  [2] Blocked IPs          ({Fore.RED}{len(BLOCKED_IPS)}{Style.RESET_ALL} blocked)")
        print(f"  [3] Blocked Users        ({Fore.RED}{len(BLOCKED_USERS)}{Style.RESET_ALL} blocked)")
        print(f"  [4] Prevention Rules")
        print(f"  [5] Manual Block / Unblock")
        print(f"  [6] Configure Thresholds")
        print(f"  [7] View IPS Log")
        print(f"  [8] System Status")
        print(f"  [0] Exit IPS")
        print()
        choice = input(Fore.WHITE + "  Select > " + Style.RESET_ALL).strip()

        if   choice == "1": menu_live_alerts()
        elif choice == "2": menu_blocked_ips()
        elif choice == "3": menu_blocked_users()
        elif choice == "4": menu_rules()
        elif choice == "5": menu_manual_block()
        elif choice == "6": menu_configure()
        elif choice == "7": menu_view_log()
        elif choice == "8": menu_status()
        elif choice == "0":
            print(Fore.YELLOW + "\n  Saving state and exiting IPS..." + Style.RESET_ALL)
            save_state()
            RUNNING = False
            break

# ── Sub-menus ─────────────────────────────────────────────────────────────────

def menu_live_alerts():
    clr()
    print_header("LIVE ALERT FEED  (last 20 events)")
    with STATE_LOCK:
        alerts = list(LIVE_ALERTS)[:20]

    if not alerts:
        print(Fore.YELLOW + "  No alerts yet." + Style.RESET_ALL)
    else:
        for a in alerts:
            lvl = a["level"]
            if lvl == "BLOCK":
                color = Fore.RED
            elif lvl == "ALERT":
                color = Fore.YELLOW
            else:
                color = Fore.GREEN
            print(f"  {color}[{a['time']}] [{a['level']:5}] [{a['category']:14}]{Style.RESET_ALL} {a['message']}")

    print()
    input(Fore.WHITE + "  Press Enter to return..." + Style.RESET_ALL)

def menu_blocked_ips():
    while True:
        clr()
        print_header("BLOCKED IPs")
        with STATE_LOCK:
            ips = dict(BLOCKED_IPS)

        if not ips:
            print(Fore.GREEN + "  No IPs currently blocked." + Style.RESET_ALL)
        else:
            print(f"  {'#':<4} {'IP Address':<20} {'Rule':<14} {'Blocked At':<22} Reason")
            print("  " + "─"*80)
            for i, (ip, v) in enumerate(ips.items(), 1):
                ts = v["time"].strftime("%Y-%m-%d %H:%M:%S")
                print(f"  {i:<4} {Fore.RED}{ip:<20}{Style.RESET_ALL} {v.get('rule_name',''):<14} {ts:<22} {v['reason']}")

        print()
        print("  [U] Unblock an IP    [A] Unblock All    [B] Back")
        choice = input(Fore.WHITE + "  Select > " + Style.RESET_ALL).strip().upper()

        if choice == "U":
            ip = input("  Enter IP to unblock: ").strip()
            if ip in BLOCKED_IPS:
                unblock_ip(ip)
                print(Fore.GREEN + f"  {ip} unblocked." + Style.RESET_ALL)
            else:
                print(Fore.YELLOW + "  IP not found in block list." + Style.RESET_ALL)
            time.sleep(1)

        elif choice == "A":
            confirm = input(Fore.YELLOW + "  Unblock ALL IPs? (yes/no): " + Style.RESET_ALL).strip().lower()
            if confirm == "yes":
                with STATE_LOCK:
                    all_ips = list(BLOCKED_IPS.keys())
                for ip in all_ips:
                    unblock_ip(ip)
                print(Fore.GREEN + f"  Unblocked {len(all_ips)} IPs." + Style.RESET_ALL)
                time.sleep(1)

        elif choice == "B":
            break

def menu_blocked_users():
    while True:
        clr()
        print_header("BLOCKED USERS")
        with STATE_LOCK:
            users = dict(BLOCKED_USERS)

        if not users:
            print(Fore.GREEN + "  No users currently blocked." + Style.RESET_ALL)
        else:
            print(f"  {'#':<4} {'Username':<25} {'Blocked At':<22} Reason")
            print("  " + "─"*70)
            for i, (u, v) in enumerate(users.items(), 1):
                ts = v["time"].strftime("%Y-%m-%d %H:%M:%S")
                print(f"  {i:<4} {Fore.RED}{u:<25}{Style.RESET_ALL} {ts:<22} {v['reason']}")

        print()
        print("  [U] Unblock a user    [B] Back")
        choice = input(Fore.WHITE + "  Select > " + Style.RESET_ALL).strip().upper()

        if choice == "U":
            user = input("  Enter username to unblock: ").strip()
            if user in BLOCKED_USERS:
                unlock_windows_account(user)
                with STATE_LOCK:
                    BLOCKED_USERS.pop(user, None)
                save_state()
                print(Fore.GREEN + f"  '{user}' unblocked." + Style.RESET_ALL)
            else:
                print(Fore.YELLOW + "  User not found in block list." + Style.RESET_ALL)
            time.sleep(1)

        elif choice == "B":
            break

def menu_rules():
    while True:
        clr()
        print_header("PREVENTION RULES")
        rules_info = {
            "brute_force":    ("Brute-Force Login Prevention",  "Blocks accounts/IPs after repeated failed logins"),
            "network_ml":     ("Network ML Anomaly Prevention",  "Blocks IPs flagged by ML model (>threshold)"),
            "file_integrity": ("File Integrity Prevention",      "Quarantines suspicious files in protected dirs"),
            "priv_esc":       ("Privilege Escalation Prevention", "Alerts on Event 4672 (special privileges)"),
        }
        keys = list(rules_info.keys())
        for i, k in enumerate(keys, 1):
            name, desc = rules_info[k]
            status = color_status(ACTIVE_RULES.get(k, False))
            print(f"  [{i}] {status}  {name}")
            print(f"       {Fore.WHITE}{desc}{Style.RESET_ALL}")
            print()

        print("  [T] Toggle a rule    [B] Back")
        choice = input(Fore.WHITE + "  Select > " + Style.RESET_ALL).strip().upper()

        if choice == "T":
            idx = input("  Enter rule number to toggle: ").strip()
            try:
                idx = int(idx) - 1
                key = keys[idx]
                ACTIVE_RULES[key] = not ACTIVE_RULES[key]
                save_state()
                state_str = "ENABLED" if ACTIVE_RULES[key] else "DISABLED"
                print(Fore.CYAN + f"  Rule '{key}' is now {state_str}." + Style.RESET_ALL)
                time.sleep(1)
            except (ValueError, IndexError):
                print(Fore.RED + "  Invalid selection." + Style.RESET_ALL)
                time.sleep(1)

        elif choice == "B":
            break

def menu_manual_block():
    clr()
    print_header("MANUAL BLOCK / UNBLOCK")
    print("  [1] Block an IP address")
    print("  [2] Unblock an IP address")
    print("  [3] Block a user account")
    print("  [4] Unblock a user account")
    print("  [B] Back")
    choice = input(Fore.WHITE + "  Select > " + Style.RESET_ALL).strip().upper()

    if choice == "1":
        ip = input("  IP to block: ").strip()
        reason = input("  Reason (optional): ").strip() or "Manual block"
        if block_ip(ip, reason=reason, rule_name="Manual"):
            print(Fore.GREEN + f"  {ip} blocked." + Style.RESET_ALL)
        else:
            print(Fore.YELLOW + f"  Could not block {ip} (already blocked or error)." + Style.RESET_ALL)
        time.sleep(1)

    elif choice == "2":
        ip = input("  IP to unblock: ").strip()
        unblock_ip(ip)
        print(Fore.GREEN + f"  {ip} unblocked." + Style.RESET_ALL)
        time.sleep(1)

    elif choice == "3":
        user = input("  Username to block: ").strip()
        reason = input("  Reason (optional): ").strip() or "Manual block"
        locked = lock_windows_account(user)
        with STATE_LOCK:
            BLOCKED_USERS[user] = {"reason": reason, "time": datetime.now()}
        save_state()
        print(Fore.GREEN + f"  '{user}' blocked. Account locked: {locked}" + Style.RESET_ALL)
        time.sleep(1)

    elif choice == "4":
        user = input("  Username to unblock: ").strip()
        unlock_windows_account(user)
        with STATE_LOCK:
            BLOCKED_USERS.pop(user, None)
        save_state()
        print(Fore.GREEN + f"  '{user}' unblocked." + Style.RESET_ALL)
        time.sleep(1)

def menu_configure():
    while True:
        clr()
        print_header("CONFIGURE THRESHOLDS")
        cfg_items = [
            ("brute_force_threshold",   "Failed logins before block",         "int"),
            ("brute_force_window_mins", "Brute-force detection window (mins)", "int"),
            ("network_ml_threshold",    "ML anomaly score threshold (0-1)",    "float"),
            ("network_scan_interval",   "Network scan interval (seconds)",     "int"),
            ("fim_quarantine_enabled",  "Quarantine suspicious files",         "bool"),
            ("priv_esc_kill_process",   "Kill process on priv-esc (RISKY)",    "bool"),
            ("auto_unblock_hours",      "Auto-unblock after N hours (0=never)","int"),
        ]
        keys = [k for k, _, _ in cfg_items]
        for i, (k, label, typ) in enumerate(cfg_items, 1):
            val = CONFIG.get(k)
            if typ == "bool":
                val_str = (Fore.GREEN + "YES" if val else Fore.RED + "NO") + Style.RESET_ALL
            else:
                val_str = Fore.CYAN + str(val) + Style.RESET_ALL
            print(f"  [{i}] {label:<42} Current: {val_str}")

        print()
        print("  [E] Edit a setting    [B] Back")
        choice = input(Fore.WHITE + "  Select > " + Style.RESET_ALL).strip().upper()

        if choice == "E":
            idx = input("  Enter setting number: ").strip()
            try:
                idx = int(idx) - 1
                k, label, typ = cfg_items[idx]
                new_val = input(f"  New value for '{label}': ").strip()
                if typ == "int":
                    CONFIG[k] = int(new_val)
                elif typ == "float":
                    CONFIG[k] = float(new_val)
                elif typ == "bool":
                    CONFIG[k] = new_val.lower() in ("yes", "true", "1", "y")
                save_state()
                print(Fore.GREEN + f"  '{k}' updated to {CONFIG[k]}." + Style.RESET_ALL)
                time.sleep(1)
            except (ValueError, IndexError) as e:
                print(Fore.RED + f"  Invalid input: {e}" + Style.RESET_ALL)
                time.sleep(1)

        elif choice == "B":
            break

def menu_view_log():
    clr()
    print_header(f"IPS LOG  ({IPS_LOG_FILE})")
    try:
        with open(IPS_LOG_FILE, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
        last = lines[-50:] if len(lines) > 50 else lines
        for line in last:
            line = line.rstrip()
            if "BLOCKED" in line or "BLOCK" in line:
                print(Fore.RED + "  " + line + Style.RESET_ALL)
            elif "ALERT" in line:
                print(Fore.YELLOW + "  " + line + Style.RESET_ALL)
            else:
                print("  " + line)
    except FileNotFoundError:
        print(Fore.YELLOW + "  Log file not found yet." + Style.RESET_ALL)
    print()
    input(Fore.WHITE + "  Press Enter to return..." + Style.RESET_ALL)

def menu_status():
    clr()
    print_header("SYSTEM STATUS")

    # Admin check
    try:
        is_admin = ctypes.windll.shell32.IsUserAnAdmin()
    except Exception:
        is_admin = False

    admin_str = (Fore.GREEN + "YES (Full prevention active)" if is_admin
                 else Fore.RED + "NO  (Some features may fail)") + Style.RESET_ALL

    print(f"  Running as Administrator : {admin_str}")
    print(f"  ML Engine available      : {color_status(HAS_ML and NIDS_ENGINE is not None)}")
    print(f"  pywin32 available        : {color_status(HAS_WIN32)}")
    print()
    print(f"  Prevention Modules:")
    for k, v in ACTIVE_RULES.items():
        print(f"    {k:<25} {color_status(v)}")
    print()
    print(f"  Blocked IPs              : {Fore.RED}{len(BLOCKED_IPS)}{Style.RESET_ALL}")
    print(f"  Blocked Users            : {Fore.RED}{len(BLOCKED_USERS)}{Style.RESET_ALL}")
    print(f"  Alerts in buffer         : {len(LIVE_ALERTS)}")
    print(f"  Log file                 : {IPS_LOG_FILE}")
    print(f"  Quarantine dir           : {QUARANTINE_DIR}")
    print()
    print(f"  Thresholds:")
    print(f"    Brute-force threshold  : {CONFIG['brute_force_threshold']} failures / {CONFIG['brute_force_window_mins']} min")
    print(f"    ML anomaly threshold   : {CONFIG['network_ml_threshold']}")
    print(f"    Auto-unblock after     : {CONFIG['auto_unblock_hours']}h (0=never)")
    print()
    input(Fore.WHITE + "  Press Enter to return..." + Style.RESET_ALL)

# =============================================================================
# Main
# =============================================================================

def main():
    global NIDS_ENGINE, RUNNING

    # Require admin
    try:
        is_admin = ctypes.windll.shell32.IsUserAnAdmin()
    except Exception:
        is_admin = False

    clr()
    banner()

    if not is_admin:
        print(Fore.YELLOW + Style.BRIGHT +
              "  [!] WARNING: Not running as Administrator.\n"
              "      Firewall rules and account locking will NOT work.\n"
              "      Restart with 'Run as Administrator' for full protection.\n"
              + Style.RESET_ALL)
        input("  Press Enter to continue in limited mode...")

    # Load persisted state
    load_state()

    # Re-apply firewall rules for already-blocked IPs (in case of reboot)
    if BLOCKED_IPS:
        print(f"[IPS] Re-applying {len(BLOCKED_IPS)} firewall block rules...")
        for ip, v in list(BLOCKED_IPS.items()):
            # Remove from dict temporarily so block_ip() won't skip it
            BLOCKED_IPS.pop(ip)
            block_ip(ip, reason=v["reason"], rule_name=v.get("rule_name", "Restored"))

    # ML Engine
    if HAS_ML:
        print("[IPS] Loading ML NIDS engine...")
        NIDS_ENGINE = ml_nids.NIDSEngine()
        if not NIDS_ENGINE.load_model():
            print("[IPS] No model found. Training... (this may take a minute)")
            NIDS_ENGINE.train()

    # Start background threads
    threads = []

    # Network monitor
    if HAS_ML and NIDS_ENGINE:
        t = threading.Thread(target=network_monitor_loop, daemon=True, name="NetworkMonitor")
        t.start()
        threads.append(t)

    # HIDS log watcher
    t = threading.Thread(target=hids_log_watcher, daemon=True, name="HIDSLogWatcher")
    t.start()
    threads.append(t)

    # Auto-unblock daemon
    t = threading.Thread(target=auto_unblock_loop, daemon=True, name="AutoUnblock")
    t.start()
    threads.append(t)

    # File Integrity Prevention
    fim_observer = start_fim_prevention()

    # Windows Event subscription (brute-force + priv-esc)
    evt_sub = start_event_prevention()

    ips_alert("INFO", "System", "IPS started successfully.")
    print(Fore.GREEN + Style.BRIGHT + "\n  [IPS] All prevention modules active. Launching menu...\n" + Style.RESET_ALL)
    time.sleep(1)

    # Launch interactive menu (blocks until user exits)
    try:
        menu_main()
    except KeyboardInterrupt:
        print(Fore.YELLOW + "\n  Interrupted. Saving state..." + Style.RESET_ALL)
        RUNNING = False
        save_state()

    # Cleanup
    RUNNING = False
    if fim_observer:
        fim_observer.stop()
        fim_observer.join()
    print(Fore.CYAN + "  IPS stopped. Goodbye." + Style.RESET_ALL)

if __name__ == "__main__":
    main()
