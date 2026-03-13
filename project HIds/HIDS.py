import sys
import os
import time
import socket
import logging
import logging.handlers
import threading
import ctypes
import re
from datetime import datetime, timedelta
from collections import deque
from pathlib import Path

# Third-party dependencies
# pip install pywin32 watchdog winsdk psutil pandas scikit-learn
import win32evtlog
import win32api
import win32con
import win32event
import psutil
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# ML Engine
try:
    import ml_nids
    HAS_ML = True
except ImportError:
    HAS_ML = False
    print("Warning: ml_nids.py not found or dependencies missing.")

# Try importing winsdk for notifications
try:
    from winsdk.windows.ui.notifications import ToastNotificationManager, ToastNotification, ToastTemplateType
    from winsdk.windows.data.xml.dom import XmlDocument
    HAS_WINSDK = True
except ImportError:
    HAS_WINSDK = False
    print("Warning: 'winsdk' not installed. Toast notifications will be disabled.")

# -------------------------------------------------------------------------
# Configuration & Globals
# -------------------------------------------------------------------------

LOG_DIR = Path("C:/WindowsHIDS")
QUIET_PERIOD_SECONDS = 0
LAUNCH_TIME = datetime.now()

DEBUG_FILTERING = False
FAILED_LOGIN_TIMES = deque()
ALERT_LOCK = threading.Lock()
NIDS_ENGINE = None

# App User Model ID for Toast Notifications
APP_ID = "MyCompany.MyProduct.MyHIDSApp"

# -------------------------------------------------------------------------
# Helpers
# -------------------------------------------------------------------------

def setup_logging():
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    
    # Event Logger
    event_logger = logging.getLogger("HIDS_Events")
    event_logger.setLevel(logging.INFO)
    # 10 MB rotation
    event_handler = logging.handlers.RotatingFileHandler(
        LOG_DIR / "hids_events.log", maxBytes=10*1024*1024, backupCount=1, encoding='utf-8'
    )
    event_handler.setFormatter(logging.Formatter('[%(asctime)s] %(message)s', datefmt='%Y-%m-%d %H:%M:%S'))
    event_logger.addHandler(event_handler)

    # Alert Logger
    alert_logger = logging.getLogger("HIDS_Alerts")
    alert_logger.setLevel(logging.INFO)
    alert_handler = logging.handlers.RotatingFileHandler(
        LOG_DIR / "alerts.log", maxBytes=10*1024*1024, backupCount=1, encoding='utf-8'
    )
    alert_handler.setFormatter(logging.Formatter('[%(asctime)s] ALERT: %(message)s', datefmt='%Y-%m-%d %H:%M:%S'))
    alert_logger.addHandler(alert_handler)

    return event_logger, alert_logger

EVENT_LOGGER, ALERT_LOGGER = setup_logging()

def cleanup_old_logs():
    """Cleanup log files older than 1 day to save disk space."""
    try:
        now = datetime.now()
        threshold = timedelta(hours=24)
        
        if not LOG_DIR.exists():
            return

        for entry in LOG_DIR.iterdir():
            if entry.is_file() and (entry.suffix == '.log' or entry.suffix == '.old'):
                stat = entry.stat()
                mtime = datetime.fromtimestamp(stat.st_mtime)
                if now - mtime > threshold:
                    try:
                        entry.unlink()
                        if DEBUG_FILTERING:
                            print(f"Deleted old log: {entry}")
                    except Exception as e:
                        if DEBUG_FILTERING:
                            print(f"Failed to delete {entry}: {e}")
    except Exception as e:
        print(f"[CleanupOldLogs] Exception: {e}")

def show_toast_notification(msg):
    if not HAS_WINSDK:
        return
    
    # Quiet period
    if (datetime.now() - LAUNCH_TIME).total_seconds() < QUIET_PERIOD_SECONDS:
        return

    try:
        notifier = ToastNotificationManager.create_toast_notifier(APP_ID)
        toast_xml = ToastNotificationManager.get_template_content(ToastTemplateType.TOAST_TEXT01)
        text_nodes = toast_xml.get_elements_by_tag_name("text")
        if text_nodes.length > 0:
            text_nodes.item(0).append_child(toast_xml.create_text_node(msg))
        
        toast = ToastNotification(toast_xml)
        notifier.show(toast)
    except Exception as e:
        print(f"Toast notification failed: {e}")

def send_alert(msg):
    with ALERT_LOCK:
        ALERT_LOGGER.info(msg)
        show_toast_notification(msg)

def set_app_id():
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_ID)
    except Exception as e:
        print(f"Failed to set AppUserModelID: {e}")

# -------------------------------------------------------------------------
# File Integrity Monitoring (Watchdog)
# -------------------------------------------------------------------------

class HIDSFileEventHandler(FileSystemEventHandler):
    def on_any_event(self, event):
        if event.is_directory:
            return
            
        action = "UNKNOWN"
        if event.event_type == 'created':
            action = "ADDED"
        elif event.event_type == 'deleted':
            action = "REMOVED"
        elif event.event_type == 'modified':
            action = "MODIFIED"
        elif event.event_type == 'moved':
            action = "RENAMED"

        path_str = event.src_path
        if hasattr(event, 'dest_path'):
            path_str += f" -> {event.dest_path}"

        log_msg = f"FileChange {path_str} {action}"
        print(f"[File Change] {log_msg}")
        EVENT_LOGGER.info(log_msg)

        # Check hours for alerting (6 AM to 8 PM is allowed event time, outside is alert)
        ### now = datetime.now()
        ### if now.hour < 6 or now.hour > 20:
          ###   send_alert(f"File change outside hours: {path_str}") 

def start_fim():
    paths_to_monitor = [
        r"C:\Windows\System32",
        r"C:\Windows\SysWOW64",
        r"C:\Program Files"
    ]
    
    observer = Observer()
    handler = HIDSFileEventHandler()
    
    started_any = False
    for p in paths_to_monitor:
        if os.path.isdir(p):
            try:
                observer.schedule(handler, p, recursive=False) # Non-recursive to match C++ MonitorDirectory simple watch
                # If C++ loops with ReadDirectoryChangesW, it is usually non-recursive unless bWatchSubtree is true.
                # The C++ code user provided does not explicitly set bWatchSubtree to TRUE? 
                # Wait, "ReadDirectoryChangesW(..., TRUE, ...)" -> the BOOL bWatchSubtree is TRUE in the user code.
                # So we should set recursive=True.
                observer.schedule(handler, p, recursive=True)
                started_any = True
            except Exception as e:
                print(f"Failed to watch {p}: {e}")
    
    if started_any:
        observer.start()
        return observer
    return None

# -------------------------------------------------------------------------
# Network Monitoring (NIDS)
# -------------------------------------------------------------------------

def get_service_name(port, proto):
    try:
        return socket.getservbyport(port, proto)
    except:
        return "-"

def start_network_monitor():
    """
    Monitors active connections and sends them to ML engine for scoring.
    """
    if not HAS_ML or not NIDS_ENGINE:
        return

    print("Starting Network Monitor...")
    
    # We will track flows roughly. 
    # Since psutil gives a snapshot, we just snapshot every 5 seconds and score the *active* connections.
    while True:
        try:
            connections = psutil.net_connections(kind='inet')
            for conn in connections:
                # Extract features for UNSW-NB15
                # columns: 'proto', 'state', 'service', 'dur', 'spkts', 'dpkts', 'sbytes', 'dbytes', 'rate'
                
                # Proto
                proto = 'tcp' if conn.type == socket.SOCK_STREAM else 'udp'
                
                # State
                state = conn.status # e.g. 'ESTABLISHED', 'LISTEN'
                if not state: state = "INT" # default if empty
                
                # Service
                lport = conn.laddr.port if conn.laddr else 0
                service = get_service_name(lport, proto)
                
                # Estimated/Mocked values for flow stats (since we don't have packet capture)
                # In a real NIDS, we would count these.
                dur = 0.1 
                spkts = 10
                dpkts = 10
                sbytes = 1000
                dbytes = 1000
                rate = 10000
                
                flow_features = {
                    'proto': proto,
                    'state': state,
                    'service': service,
                    'dur': dur,
                    'spkts': spkts,
                    'dpkts': dpkts,
                    'sbytes': sbytes,
                    'dbytes': dbytes,
                    'rate': rate
                }
                
                # Predict
                score = NIDS_ENGINE.predict(flow_features)
                
                # Probability Threshold (e.g., > 0.8 is Attack)
                if score > 0.8:
                    msg = f"Network Anomaly detected! [{proto}/{service}] {state} Score: {score:.2f}"
                    print(msg)
                    # Limit alert spam
                    send_alert(msg)
                    
            time.sleep(5) # Scan interval
            
        except Exception as e:
            print(f"Network monitor error: {e}")
            time.sleep(5)

# -------------------------------------------------------------------------
# Event Log Monitoring
# -------------------------------------------------------------------------

def is_noise_user(user):
    if not user: return True
    noise_users = {
        "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON"
    }
    if user in noise_users: return True
    if "$" in user: return True # Machine accounts
    if "DWM-" in user or "UMFD-" in user: return True
    if "defaultuser" in user or "WDAGUtilityAccount" in user: return True
    return False

def is_system_domain(domain):
    return domain in {"NT AUTHORITY", "SERVICE", "Window Manager"}

def is_noise_logon_type(logon_type):
    # Keep 2 (Interactive), 7 (Unlock), 11 (CachedInteractive)
    return logon_type not in {'2', '7', '11'}

def parse_event_xml_field(xml_str, field_name):
    # Simple regex extraction to avoid full XML parsing overhead for every field if possible,
    # but safe enough for standard Event XML.
    # Pattern: <Data Name='TargetUserName'>Value</Data>
    pattern = re.compile(rf"<Data Name='{field_name}'>([^<]*)</Data>")
    match = pattern.search(xml_str)
    if match:
        return match.group(1)
    
    # Fallback/Special cases like EventID often not in Data
    if field_name == "EventID":
        match = re.search(r"<EventID>(\d+)</EventID>", xml_str)
        if match: return match.group(1)
            
    return ""

# Global bookmark handle
BOOKMARK_HANDLE = None

def save_bookmark():
    global BOOKMARK_HANDLE
    if not BOOKMARK_HANDLE:
        return

    try:
        # Render the bookmark to XML
        xml = win32evtlog.EvtRender(None, BOOKMARK_HANDLE, win32evtlog.EvtRenderBookmark)
        if xml:
            with open(LOG_DIR / "bookmark.xml", 'w', encoding='utf-8') as f:
                f.write(xml)
    except Exception as e:
        print(f"Failed to save bookmark: {e}")

def process_event(event_action, event_context, event_handle):
    global BOOKMARK_HANDLE
    if event_action != win32evtlog.EvtSubscribeActionDeliver:
        return 0
    
    # Update global bookmark with this event
    if BOOKMARK_HANDLE:
        win32evtlog.EvtUpdateBookmark(BOOKMARK_HANDLE, event_handle)
    
    # Save bookmark periodically or just keep in memory until exit? 
    # For robust "not reading old logs", we should save it occasionally. 
    # But for now, we'll save on exit or key events. 
    # Let's save on every alert to be safe.

    try:
        xml_content = win32evtlog.EvtRender(None, event_handle, win32evtlog.EvtRenderEventXml)
    except Exception as e:
        print(f"Error rendering event: {e}")
        return 0

    if not xml_content:
        return 0

    # Extract Data
    event_id = parse_event_xml_field(xml_content, "EventID")
    target_user = parse_event_xml_field(xml_content, "TargetUserName")
    logon_type = parse_event_xml_field(xml_content, "LogonType")
    target_domain = parse_event_xml_field(xml_content, "TargetDomainName")
             
    # LOGIC CHANGE: Check EventID *BEFORE* Noise Filter to catch failed logins
    is_failed_login = (event_id == "4625")

    if not is_failed_login:
        if is_noise_user(target_user) or is_noise_logon_type(logon_type) or is_system_domain(target_domain):
            return 0

    print(f"\n=== SECURITY EVENT ===")
    print(f"EventID: {event_id} | User: {target_user} | LType: {logon_type}")
    
    activity_msg = ""
    
    if is_failed_login: # Failed Login
        now = datetime.now()
        FAILED_LOGIN_TIMES.append(now)
        
        # Cleanup old failures (> 3 mins)
        cutoff = now - timedelta(minutes=3)
        while FAILED_LOGIN_TIMES and FAILED_LOGIN_TIMES[0] < cutoff:
            FAILED_LOGIN_TIMES.popleft()
            
        if len(FAILED_LOGIN_TIMES) >= 1: # Alert on 1st failure
            send_alert(f"Failed login: {target_user}")
            FAILED_LOGIN_TIMES.clear()
            
        activity_msg = "Activity: FAILED LOGIN"
        print(activity_msg)
        save_bookmark() # Save progress

    elif event_id == "4624": # Successful Login
        if logon_type == "2": 
            activity_msg = "Activity: PASSWORD LOGIN"
        elif logon_type == "7": 
            activity_msg = "Activity: SCREEN UNLOCK"
        elif logon_type == "11": 
            activity_msg = "Activity: PIN LOGIN"
        if activity_msg:
            print(activity_msg)

    elif event_id == "4672": # Special Privileges
        activity_msg = "Activity: ADMIN PRIVILEGES ASSIGNED"
        print(activity_msg)
        send_alert(f"Admin priv logon: {target_user}")
        save_bookmark()

    print(f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("================================")
    
    EVENT_LOGGER.info(f"EventID={event_id} User={target_user} LType={logon_type} {activity_msg}")
    
    return 0

def start_event_monitoring():
    global BOOKMARK_HANDLE
    bookmark_path = LOG_DIR / "bookmark.xml"
    
    if bookmark_path.exists():
        try:
            with open(bookmark_path, 'r', encoding='utf-8') as f:
                xml = f.read()
                if xml:
                    BOOKMARK_HANDLE = win32evtlog.EvtCreateBookmark(xml)
                    print("Resuming from bookmark.")
        except Exception as e:
            print(f"Failed to load bookmark: {e}")
            try:
                os.remove(bookmark_path)
                print("Corrupted bookmark deleted.")
            except:
                pass

    # If no bookmark, create a new one to track from "now" onwards
    if not BOOKMARK_HANDLE:
        BOOKMARK_HANDLE = win32evtlog.EvtCreateBookmark(None)

    flags = win32evtlog.EvtSubscribeTolerateQueryErrors
    
    # Decide if we are using bookmark or future
    use_bookmark = False
    if bookmark_path.exists() and BOOKMARK_HANDLE:
        flags |= win32evtlog.EvtSubscribeStartAfterBookmark
        use_bookmark = True
    else:
        flags |= win32evtlog.EvtSubscribeToFutureEvents

    channel = "Security"
    # XPath Query
    query = "*[System[EventID=4624 or EventID=4625 or EventID=4672]]"

    try:
        # Note: EvtSubscribe holds the GIL or blocks? In pywin32, the method returns a handle,
        # but the callbacks happen on a thread. We need to keep the script alive.
        subscription = win32evtlog.EvtSubscribe(
            channel,
            flags,
            Query=query,
            Callback=process_event,
            Bookmark=(BOOKMARK_HANDLE if use_bookmark else None)
        )
        return subscription
    except Exception as e:
        print(f"EvtSubscribe from bookmark failed: {e}")
        if use_bookmark:
            print("Retrying without bookmark...")
            try:
                # Retry without bookmark
                subscription = win32evtlog.EvtSubscribe(
                    channel,
                    win32evtlog.EvtSubscribeToFutureEvents | win32evtlog.EvtSubscribeTolerateQueryErrors,
                    Query=query,
                    Callback=process_event,
                    Bookmark=None
                )
                # If success, invalidate old handle
                BOOKMARK_HANDLE = None
                return subscription
            except Exception as e2:
                 print(f"EvtSubscribe retry failed: {e2}")
        
        print("Ensure you are running as Administrator.")
        return None

# -------------------------------------------------------------------------
# Main
# -------------------------------------------------------------------------

def main():
    global NIDS_ENGINE
    set_app_id()
    
    # 1. Logging Setup (Done globally)
    
    # 2. Cleanup Old logs (On Startup)
    cleanup_old_logs()
    
    # ML Initialization
    if HAS_ML:
        print("Initializing ML Engine...")
        NIDS_ENGINE = ml_nids.NIDSEngine()
        # Check if model exists, if not train
        if not NIDS_ENGINE.load_model():
            print("First run detected. Training model on UNSW-NB15 (this may take a minute)...")
            NIDS_ENGINE.train()
    
    # 3. Start Cleanup Thread
    def cleanup_loop():
        while True:
            time.sleep(3600) # 1 hour
            cleanup_old_logs()
    
    cleanup_thread = threading.Thread(target=cleanup_loop, daemon=True)
    cleanup_thread.start()
    
    # 4. Start Event Monitoring
    evt_sub = start_event_monitoring()
    if not evt_sub:
        print("Failed to start event monitoring. Exiting.")
        return

    # 5. Start File Integrity Monitoring
    fim_observer = start_fim()
    
    # 6. Start Network Monitoring
    network_thread = threading.Thread(target=start_network_monitor, daemon=True)
    network_thread.start()
    
    print("=== WINDOWS HIDS RUNNING (PYTHON) ===")
    print("Monitoring logons, file integrity, network traffic, and alerts")
    send_alert("HIDS Service Started") 
    print("Press Ctrl+C to exit")
    
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("Stopping...")
        save_bookmark() # Save bookmark on exit
        if fim_observer:
            fim_observer.stop()
            fim_observer.join()
        pass

if __name__ == "__main__":
    main()
