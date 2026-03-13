"""
=============================================================================
  HOST-BASED INTRUSION DETECTION SYSTEM — Dashboard V2 (PyQt6)
  Next-generation cybersecurity command center
  Dual Theme: Dark (Deep Space) / Light (Mission Control)
  
  pip install PyQt6 pyqtgraph psutil pywin32 pandas scikit-learn
=============================================================================
"""

import sys, os, time, socket, logging, logging.handlers
import threading, subprocess, ctypes, re, json, shutil, math, random
from datetime import datetime, timedelta
from collections import deque, defaultdict
from pathlib import Path

from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QPushButton, QStackedWidget, QScrollArea, QFrame,
    QPlainTextEdit, QLineEdit, QCheckBox, QMessageBox, QSizePolicy,
    QGridLayout, QSpacerItem, QGraphicsDropShadowEffect, QGraphicsOpacityEffect
)
from PyQt6.QtCore import (
    Qt, QTimer, QPropertyAnimation, QEasingCurve, pyqtSignal,
    QSize, QRectF, QPointF, QPoint, QParallelAnimationGroup, pyqtProperty, QObject
)
from PyQt6.QtGui import (
    QFont, QColor, QPainter, QPen, QBrush, QLinearGradient,
    QRadialGradient, QPainterPath, QFontDatabase, QIcon, QPalette, QPixmap
)

import pyqtgraph as pg
import psutil

try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
    HAS_WATCHDOG = True
except ImportError:
    HAS_WATCHDOG = False
    # Stub so definitions don't fail
    class FileSystemEventHandler: pass
    class Observer:
        def schedule(self, *a, **kw): pass
        def start(self): pass
        def stop(self): pass

try:
    import win32evtlog, win32net, win32con
    HAS_WIN32 = True
except ImportError:
    HAS_WIN32 = False

try:
    import ml_nids
    HAS_ML = True
except ImportError:
    HAS_ML = False

try:
    import win10toast
    TOASTER = win10toast.ToastNotifier()
    HAS_WIN_TOAST = True
except ImportError:
    HAS_WIN_TOAST = False


# =============================================================================
# DUAL THEME SYSTEM
# =============================================================================
DARK_THEME = {
    "name": "dark",
    "bg1": "#030710", "bg2": "#081828", "bg3": "#0D2137",
    "panel": "#0A1E34", "surface": "#071626",
    "accent": "#1E90FF", "accent2": "#00BFFF", "accent_dk": "#1565C0",
    "gold": "#E6B85C",
    "red": "#FF3B3B", "orange": "#FFA500", "green": "#2ECC71",
    "text": "#EAF6FF", "text2": "#A7C7E7", "muted": "#6F9BC4",
    "border": "#162E4A",
    "sidebar": "#04091A", "sidebar_hv": "#0D2240",
    "log_bg": "#06101E", "log_bg_inner": "#040C18", "graph_bg": "#06101E",
    "topbar_bg": "#04091A", "topbar_border": "#162E4A",
    "card_shadow": (0,0,0,100), "card_hover_shadow_color": "#00BFFF",
    "star_color": (200,220,255), "star_alpha_range": (0.12,0.35),
    "orbit_ring_alpha": 25, "status_dot_color": "#2ECC71",
    "alert_info_bg": "#0A1E34", "alert_warn_bg": "#1A1400", "alert_crit_bg": "#1A0808",
}

LIGHT_THEME = {
    "name": "light",
    "bg1": "#F5F7FA", "bg2": "#EBF0F5", "bg3": "#DFE5EC",
    "panel": "#FFFFFF", "surface": "#FFFFFF",
    "accent": "#FF8C42", "accent2": "#FFA94D", "accent_dk": "#E07030",
    "gold": "#F59E0B",
    "red": "#DC2626", "orange": "#F59E0B", "green": "#16A34A",
    "text": "#1F2937", "text2": "#6B7280", "muted": "#9CA3AF",
    "border": "#E0E3E8",
    "sidebar": "#F0F2F5", "sidebar_hv": "#FFF7ED",
    "log_bg": "#F6F8FA", "log_bg_inner": "#F0F2F5", "graph_bg": "#FFFFFF",
    "topbar_bg": "#FFFFFF", "topbar_border": "#FF8C42",
    "card_shadow": (0,0,0,22), "card_hover_shadow_color": "#FF8C42",
    "star_color": (180,180,200), "star_alpha_range": (0.03,0.07),
    "orbit_ring_alpha": 12, "status_dot_color": "#FF8C42",
    "alert_info_bg": "#F0F7FF", "alert_warn_bg": "#FFFBF0", "alert_crit_bg": "#FFF5F5",
}

# Active theme — mutable global dict
T = dict(DARK_THEME)

def is_dark(): return T["name"] == "dark"


# =============================================================================
# Shared IPS State (identical backend)
# =============================================================================
IPS_DIR        = Path("C:/WindowsHIDS")
QUARANTINE_DIR = IPS_DIR / "quarantine"
IPS_LOG_FILE   = IPS_DIR / "ips_events.log"
RULES_FILE     = IPS_DIR / "ips_rules.json"
CONFIG = {
    "brute_force_threshold": 3, "brute_force_window_mins": 3,
    "network_ml_threshold": 0.80, "network_scan_interval": 5,
    "fim_quarantine_enabled": True, "priv_esc_kill_process": False,
    "auto_unblock_hours": 24,
}
BLOCKED_IPS   = {}
BLOCKED_USERS = {}
LIVE_ALERTS   = deque(maxlen=200)
FAILED_LOGINS = defaultdict(deque)
ACTIVE_RULES  = {"brute_force": True, "network_ml": True, "file_integrity": True, "priv_esc": True}
STATE_LOCK  = threading.Lock()
RUNNING     = True
NIDS_ENGINE = None
ANOMALY_HISTORY = deque(maxlen=120)
ANOMALY_TIMES   = deque(maxlen=120)

# =============================================================================
# Alert Signal Bridge — thread-safe backend → UI notification
# =============================================================================
class AlertSignalBridge(QObject):
    """Singleton QObject that lives on the main thread.
    Backend threads call alert_emitted.emit() via QTimer.singleShot to be
    thread-safe, or we use the signal directly since Qt queued connections
    handle cross-thread signals automatically."""
    alert_emitted = pyqtSignal(str, str, str)  # level, category, message

ALERT_BRIDGE = None  # set after QApplication is created


def setup_logging():
    IPS_DIR.mkdir(parents=True, exist_ok=True)
    QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("IDS")
    logger.setLevel(logging.INFO)
    h = logging.handlers.RotatingFileHandler(IPS_LOG_FILE, maxBytes=10*1024*1024, backupCount=3, encoding="utf-8")
    h.setFormatter(logging.Formatter("[%(asctime)s] %(levelname)s | %(message)s", datefmt="%Y-%m-%d %H:%M:%S"))
    logger.addHandler(h)
    return logger
IPS_LOG = setup_logging()

def ips_alert(level, category, message):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with STATE_LOCK:
        LIVE_ALERTS.appendleft({"time": ts, "level": level, "category": category, "message": message})
    if level == "BLOCK": IPS_LOG.warning(f"[{category}] BLOCKED | {message}")
    elif level == "ALERT": IPS_LOG.warning(f"[{category}] ALERT   | {message}")
    else: IPS_LOG.info(f"[{category}] INFO    | {message}")
    # Emit signal for toast notifications (thread-safe via queued connection)
    if ALERT_BRIDGE is not None:
        try: ALERT_BRIDGE.alert_emitted.emit(level, category, message)
        except RuntimeError: pass  # bridge deleted during shutdown

def save_state():
    try:
        data = {"config": CONFIG,
            "blocked_ips": {ip: {"reason": v["reason"], "time": v["time"].isoformat(), "rule": v.get("rule_name","")} for ip, v in BLOCKED_IPS.items()},
            "blocked_users": {u: {"reason": v["reason"], "time": v["time"].isoformat()} for u, v in BLOCKED_USERS.items()},
            "active_rules": ACTIVE_RULES}
        with open(RULES_FILE, "w") as f: json.dump(data, f, indent=2)
    except Exception as e: IPS_LOG.error(f"save_state: {e}")

def load_state():
    global CONFIG, ACTIVE_RULES
    if not RULES_FILE.exists(): return
    try:
        with open(RULES_FILE) as f: data = json.load(f)
        CONFIG.update(data.get("config", {}))
        ACTIVE_RULES.update(data.get("active_rules", {}))
        for ip, v in data.get("blocked_ips", {}).items():
            BLOCKED_IPS[ip] = {"reason": v["reason"], "time": datetime.fromisoformat(v["time"]), "rule_name": v.get("rule","")}
        for u, v in data.get("blocked_users", {}).items():
            BLOCKED_USERS[u] = {"reason": v["reason"], "time": datetime.fromisoformat(v["time"])}
    except Exception as e: IPS_LOG.error(f"load_state: {e}")

def lock_windows_account(username):
    if not HAS_WIN32: return False
    try:
        info = win32net.NetUserGetInfo(None, username, 1)
        info["flags"] |= win32con.UF_ACCOUNTDISABLE
        win32net.NetUserSetInfo(None, username, 1, info); return True
    except Exception as e: IPS_LOG.error(f"lock_account({username}): {e}"); return False

def unlock_windows_account(username):
    if not HAS_WIN32: return False
    try:
        info = win32net.NetUserGetInfo(None, username, 1)
        info["flags"] &= ~win32con.UF_ACCOUNTDISABLE
        win32net.NetUserSetInfo(None, username, 1, info); return True
    except Exception as e: IPS_LOG.error(f"unlock_account({username}): {e}"); return False

FW_RULE_PREFIX = "IPS_BLOCK_"
def block_ip(ip, reason="", rule_name="NetworkML"):
    if not ip or ip in ("0.0.0.0","127.0.0.1","::1"): return False
    with STATE_LOCK:
        if ip in BLOCKED_IPS: return False
        BLOCKED_IPS[ip] = {"reason": reason, "time": datetime.now(), "rule_name": rule_name}
    rule_fw = f"{FW_RULE_PREFIX}{ip.replace('.','_').replace(':','_')}"
    for d in ("in","out"):
        try: subprocess.run(["netsh","advfirewall","firewall","add","rule",f"name={rule_fw}_{d.upper()}",f"dir={d}","action=block",f"remoteip={ip}","enable=yes"], capture_output=True, check=True)
        except: pass
    ips_alert("BLOCK", rule_name, f"IP {ip} blocked. Reason: {reason}"); save_state(); return True

def unblock_ip(ip):
    rule_fw = f"{FW_RULE_PREFIX}{ip.replace('.','_').replace(':','_')}"
    for s in ("_IN","_OUT"):
        try: subprocess.run(["netsh","advfirewall","firewall","delete","rule",f"name={rule_fw}{s}"], capture_output=True, check=True)
        except: pass
    with STATE_LOCK: BLOCKED_IPS.pop(ip, None)
    ips_alert("INFO", "Firewall", f"IP {ip} unblocked."); save_state()

def handle_failed_login(username, source_ip=""):
    if not ACTIVE_RULES.get("brute_force"): return
    now = datetime.now()
    cutoff = now - timedelta(minutes=CONFIG["brute_force_window_mins"])
    with STATE_LOCK:
        q = FAILED_LOGINS[username]; q.append(now)
        while q and q[0] < cutoff: q.popleft()
        count = len(q)
    if count >= CONFIG["brute_force_threshold"]:
        with STATE_LOCK:
            if username not in BLOCKED_USERS:
                BLOCKED_USERS[username] = {"reason": f"Brute-force ({count} failures)", "time": now}
                locked = lock_windows_account(username)
                ips_alert("BLOCK", "BruteForce", f"Account '{username}' {'LOCKED' if locked else 'flagged'} after {count} failures.")
                save_state()
        if source_ip and source_ip not in BLOCKED_IPS:
            block_ip(source_ip, reason=f"Brute-force source for '{username}'", rule_name="BruteForce")

def parse_event_xml_field(xml_str, field_name):
    m = re.search(rf"<Data Name='{field_name}'>([^<]*)</Data>", xml_str)
    if m: return m.group(1)
    if field_name == "EventID":
        m = re.search(r"<EventID>(\d+)</EventID>", xml_str)
        if m: return m.group(1)
    return ""

def handle_priv_esc_event(event_action, _ctx, event_handle):
    if not HAS_WIN32: return 0
    if event_action != win32evtlog.EvtSubscribeActionDeliver: return 0
    try: xml = win32evtlog.EvtRender(None, event_handle, win32evtlog.EvtRenderEventXml)
    except: return 0
    eid = parse_event_xml_field(xml, "EventID")
    if eid == "4625": handle_failed_login(parse_event_xml_field(xml, "TargetUserName"))
    elif eid == "4672":
        user = parse_event_xml_field(xml, "SubjectUserName")
        if user and user not in ("SYSTEM","LOCAL SERVICE","NETWORK SERVICE"):
            ips_alert("ALERT", "PrivEsc", f"Special privileges assigned to '{user}' (Event 4672).")
    return 0

def start_event_prevention():
    if not HAS_WIN32: return None
    try:
        return win32evtlog.EvtSubscribe("Security",
            win32evtlog.EvtSubscribeToFutureEvents | win32evtlog.EvtSubscribeTolerateQueryErrors,
            Query="*[System[EventID=4625 or EventID=4672]]", Callback=handle_priv_esc_event)
    except Exception as e: IPS_LOG.error(f"EvtSubscribe: {e}"); return None

# =============================================================================
# File Integrity Module (watchdog-based)
# =============================================================================
SUSPICIOUS_EXTENSIONS = {".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".scr"}
PROTECTED_DIRS = [r"C:\Windows\System32", r"C:\Windows\SysWOW64", r"C:\Program Files"]

def quarantine_file(path):
    if not CONFIG.get("fim_quarantine_enabled"): return
    try:
        src = Path(path)
        if not src.exists(): return
        dst = QUARANTINE_DIR / f"{src.name}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.quarantine"
        shutil.move(str(src), str(dst))
        ips_alert("BLOCK", "FileIntegrity", f"Quarantined: {path} -> {dst}")
    except Exception as e:
        ips_alert("ALERT", "FileIntegrity", f"Quarantine failed for {path}: {e}")

class IPSFileEventHandler(FileSystemEventHandler):
    def _check(self, path, action):
        if not ACTIVE_RULES.get("file_integrity"): return
        p = Path(path)
        if p.suffix.lower() in SUSPICIOUS_EXTENSIONS:
            ips_alert("ALERT", "FileIntegrity", f"{action}: {path} (suspicious extension {p.suffix})")
            if action in ("CREATED", "MODIFIED"): quarantine_file(path)
    def on_created(self, event):
        if not event.is_directory: self._check(event.src_path, "CREATED")
    def on_modified(self, event):
        if not event.is_directory: self._check(event.src_path, "MODIFIED")
    def on_moved(self, event):
        if not event.is_directory: self._check(event.dest_path, "MOVED")

def start_fim_prevention():
    if not HAS_WATCHDOG: return None
    observer = Observer(); handler = IPSFileEventHandler(); started = False
    for d in PROTECTED_DIRS:
        if os.path.isdir(d):
            try: observer.schedule(handler, d, recursive=True); started = True
            except Exception as e: IPS_LOG.error(f"FIM watch failed for {d}: {e}")
    if started: observer.start(); ips_alert("INFO", "FileIntegrity", "File Integrity Monitor started.")
    return observer if started else None

def _kill_user_processes(username):
    killed = []
    for proc in psutil.process_iter(["pid", "name", "username"]):
        try:
            if proc.info["username"] and username.lower() in proc.info["username"].lower():
                proc.kill(); killed.append(f"{proc.info['name']}({proc.info['pid']})")
        except (psutil.NoSuchProcess, psutil.AccessDenied): pass
    if killed: ips_alert("BLOCK", "PrivEsc", f"Killed processes for '{username}': {', '.join(killed)}")


def network_monitor_loop():
    if not HAS_ML or not NIDS_ENGINE: return
    while RUNNING:
        try:
            mx = 0.0
            for conn in psutil.net_connections(kind="inet"):
                if not ACTIVE_RULES.get("network_ml"): break
                proto = "tcp" if conn.type == socket.SOCK_STREAM else "udp"
                state = conn.status or "INT"
                lport = conn.laddr.port if conn.laddr else 0
                rip = conn.raddr.ip if conn.raddr else ""
                try: service = socket.getservbyport(lport, proto)
                except: service = "-"
                score = NIDS_ENGINE.predict({"proto":proto,"state":state,"service":service,"dur":0.1,"spkts":10,"dpkts":10,"sbytes":1000,"dbytes":1000,"rate":10000})
                mx = max(mx, score)
                if score > CONFIG["network_ml_threshold"] and rip:
                    with STATE_LOCK:
                        if rip not in BLOCKED_IPS: block_ip(rip, reason=f"ML score {score:.2f} on {proto}/{service}", rule_name="NetworkML")
            with STATE_LOCK: ANOMALY_HISTORY.append(mx); ANOMALY_TIMES.append(datetime.now())
            time.sleep(CONFIG["network_scan_interval"])
        except Exception as e: IPS_LOG.error(f"network_monitor: {e}"); time.sleep(5)

def hids_log_watcher():
    hids_log = IPS_DIR / "alerts.log"
    if not hids_log.exists(): return
    with open(hids_log, "r", encoding="utf-8", errors="ignore") as f:
        f.seek(0, 2)
        while RUNNING:
            line = f.readline()
            if not line: time.sleep(1); continue
            line = line.strip()
            if "Failed login:" in line:
                m = re.search(r"Failed login: (.+)", line)
                if m: handle_failed_login(m.group(1).strip())
            elif "Network Anomaly" in line:
                m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
                if m: block_ip(m.group(1), reason="HIDS Network Anomaly", rule_name="NetworkML")
            elif "Admin priv logon:" in line:
                m = re.search(r"Admin priv logon: (.+)", line)
                if m: ips_alert("ALERT", "PrivEsc", f"HIDS: admin priv logon: {m.group(1).strip()}")
            elif "FileIntegrity:" in line:
                m = re.search(r"FileIntegrity: (.+)", line)
                if m: ips_alert("BLOCK", "FileIntegrity", f"Suspicious Activity: {m.group(1).strip()}")

def auto_unblock_loop():
    while RUNNING:
        time.sleep(60)
        if CONFIG["auto_unblock_hours"] <= 0: continue
        now = datetime.now(); threshold = timedelta(hours=CONFIG["auto_unblock_hours"])
        with STATE_LOCK:
            eip = [ip for ip, v in BLOCKED_IPS.items() if now - v["time"] > threshold]
            eus = [u for u, v in BLOCKED_USERS.items() if now - v["time"] > threshold]
        for ip in eip: unblock_ip(ip)
        for u in eus:
            unlock_windows_account(u)
            with STATE_LOCK: BLOCKED_USERS.pop(u, None)
            save_state()


# ╔═══════════════════════════════════════════════════════════════════════════╗
#    UI WIDGETS — All theme-aware via T dict
# ╚═══════════════════════════════════════════════════════════════════════════╝

class StarfieldWidget(QWidget):
    """Animated background with stars + drifting constellation lines"""
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        self.stars = []; self._drift_t = 0.0
        self._init_stars()
        self.timer = QTimer(self); self.timer.timeout.connect(self._tick); self.timer.start(50)

    def _init_stars(self):
        self.stars = []
        n = 120 if is_dark() else 60
        lo, hi = T["star_alpha_range"]
        for _ in range(n):
            self.stars.append({'x': random.random(), 'y': random.random(),
                'r': random.uniform(0.3, 1.2 if is_dark() else 1.0),
                'a': random.uniform(lo, hi), 'da': random.uniform(-0.003, 0.003),
                'lo': lo, 'hi': hi,
                'dx': random.uniform(-0.00008, 0.00008),
                'dy': random.uniform(-0.00008, 0.00008)})
        self.orbits = [(random.random(), random.random(), random.uniform(20,60)) for _ in range(3)]
        # Pre-compute constellation edges (nearby stars)
        self._edges = []
        if is_dark():
            for i in range(min(len(self.stars), 30)):
                for j in range(i+1, min(len(self.stars), 30)):
                    dx = self.stars[i]['x'] - self.stars[j]['x']
                    dy = self.stars[i]['y'] - self.stars[j]['y']
                    if dx*dx + dy*dy < 0.012:
                        self._edges.append((i,j))

    def _tick(self):
        self._drift_t += 0.015
        for s in self.stars:
            s['a'] += s['da']
            if s['a'] > s['hi'] or s['a'] < s['lo']: s['da'] = -s['da']
            s['x'] = (s['x'] + s['dx']) % 1.0
            s['y'] = (s['y'] + s['dy']) % 1.0
        self.update()

    def paintEvent(self, event):
        p = QPainter(self); p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        cr, cg, cb = T["star_color"]
        for s in self.stars:
            c = QColor(cr, cg, cb); c.setAlphaF(max(0.0, min(1.0, s['a'])))
            p.setPen(Qt.PenStyle.NoPen); p.setBrush(QBrush(c))
            p.drawEllipse(QPointF(s['x']*w, s['y']*h), s['r'], s['r'])
        oa = T["orbit_ring_alpha"]
        for ox, oy, r in self.orbits:
            pen = QPen(QColor(cr, cg, cb, oa)); pen.setWidthF(0.5)
            p.setPen(pen); p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawEllipse(QPointF(ox*w, oy*h), r, r)
        # Constellation lines — drift with stars, ultra-subtle breathing
        if self._edges:
            line_alpha = 7 + int(3 * math.sin(self._drift_t * 0.5))
            pen = QPen(QColor(cr, cg, cb, max(4, line_alpha))); pen.setWidthF(0.4); p.setPen(pen)
            for i, j in self._edges:
                s1, s2 = self.stars[i], self.stars[j]
                p.drawLine(QPointF(s1['x']*w, s1['y']*h), QPointF(s2['x']*w, s2['y']*h))
        p.end()

    def apply_theme(self):
        self._init_stars()


class OrbitGauge(QWidget):
    """Circular gauge with orbiting ring — theme-aware"""
    def __init__(self, label="", value=0, max_val=100, parent=None):
        super().__init__(parent)
        self.label = label; self.value = value; self.max_val = max_val
        self._angle = random.uniform(0, 360)
        self._orbit_angles = [random.uniform(0,360) for _ in range(4)]
        self._dot_angle = random.uniform(0,360)
        self.setFixedSize(140, 160)
        self.timer = QTimer(self); self.timer.timeout.connect(self._rotate); self.timer.start(40)

    def _rotate(self):
        self._angle = (self._angle + 0.3) % 360
        for i in range(4): self._orbit_angles[i] = (self._orbit_angles[i] + 0.4 + i*0.1) % 360
        self._dot_angle = (self._dot_angle + 0.6) % 360
        self.update()

    def set_value(self, val): self.value = min(val, self.max_val); self.update()

    def paintEvent(self, event):
        p = QPainter(self); p.setRenderHint(QPainter.RenderHint.Antialiasing)
        cx, cy, r_outer = 70, 65, 48
        accent = QColor(T["accent"]); accent2 = QColor(T["accent2"])
        border_c = QColor(T["border"]); text_c = QColor(T["text"]); text2_c = QColor(T["text2"])
        # Outer orbit ring segments
        for i, oa in enumerate(self._orbit_angles):
            c = QColor(accent2); c.setAlpha(30 + i*8)
            pen = QPen(c); pen.setWidthF(1.2); pen.setCapStyle(Qt.PenCapStyle.RoundCap)
            p.setPen(pen); p.drawArc(cx-r_outer, cy-r_outer, 2*r_outer, 2*r_outer, int(oa*16), int(30*16))
        # Orbiting dot
        da = math.radians(self._dot_angle)
        dx = cx + (r_outer+4)*math.cos(da); dy = cy - (r_outer+4)*math.sin(da)
        glow = QColor(accent2); glow.setAlpha(100)
        p.setPen(Qt.PenStyle.NoPen); p.setBrush(QBrush(glow))
        p.drawEllipse(QPointF(dx, dy), 3, 3)
        p.setBrush(QBrush(accent2)); p.drawEllipse(QPointF(dx, dy), 1.5, 1.5)
        # Track
        r_in = 40
        pen_t = QPen(border_c); pen_t.setWidth(5); pen_t.setCapStyle(Qt.PenCapStyle.RoundCap)
        p.setPen(pen_t); p.drawArc(cx-r_in, cy-r_in, 2*r_in, 2*r_in, 225*16, -270*16)
        # Value arc
        ratio = self.value / self.max_val if self.max_val else 0
        span = int(-270 * 16 * ratio)
        pen_v = QPen(accent); pen_v.setWidth(5); pen_v.setCapStyle(Qt.PenCapStyle.RoundCap)
        p.setPen(pen_v)
        if span: p.drawArc(cx-r_in, cy-r_in, 2*r_in, 2*r_in, 225*16, span)
        # Value text
        p.setPen(text_c); p.setFont(QFont("Segoe UI",16,QFont.Weight.Bold))
        p.drawText(QRectF(cx-r_in, cy-14, 2*r_in, 28), Qt.AlignmentFlag.AlignCenter, f"{int(self.value)}%")
        # Label
        p.setPen(text2_c); p.setFont(QFont("Segoe UI",7,QFont.Weight.Bold))
        p.drawText(QRectF(0, 130, 140, 18), Qt.AlignmentFlag.AlignCenter, self.label)
        p.end()


class SystemCoreWidget(QWidget):
    """Security Reactor — pulsing core synced to system load, data-reactive glow"""
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedSize(220, 220)
        self._angle = 0.0; self._threat_level = 0.0; self._status_text = "MONITORING"
        self._pulse_phase = 0.0; self._cpu = 0.0; self._alert_count = 0
        self.timer = QTimer(self); self.timer.timeout.connect(self._tick); self.timer.start(30)
        self._cpu_timer = QTimer(self); self._cpu_timer.timeout.connect(self._sample_cpu); self._cpu_timer.start(2000)

    def set_threat_level(self, level): self._threat_level = max(0.0, min(1.0, level))

    def _sample_cpu(self):
        try: self._cpu = psutil.cpu_percent(interval=0) / 100.0
        except: self._cpu = 0.0
        with STATE_LOCK: self._alert_count = len(LIVE_ALERTS)

    def _tick(self):
        self._angle = (self._angle + 0.4) % 360
        # Pulse speed synced to CPU load (faster when CPU is busy)
        self._pulse_phase += 0.04 + self._cpu * 0.06
        self.update()

    def paintEvent(self, event):
        p = QPainter(self); p.setRenderHint(QPainter.RenderHint.Antialiasing)
        cx, cy = 110, 110
        tl = self._threat_level
        if tl > 0.7: base_color = QColor(T["red"]); self._status_text = "THREAT DETECTED"
        elif tl > 0.4: base_color = QColor(T["orange"]); self._status_text = "ELEVATED"
        else: base_color = QColor(T["accent"]); self._status_text = "MONITORING"

        # Glow intensity driven by alert count (subtle)
        glow_i = min(1.0, self._alert_count / 30.0)  # 0..1 as alerts→30
        pulse_v = math.sin(self._pulse_phase)  # -1..1

        # Outer glow ring (data-reactive)
        outer_alpha = int(25 + glow_i * 40 + pulse_v * 8)
        gc = QColor(base_color); gc.setAlpha(max(10, min(80, outer_alpha)))
        p.setPen(Qt.PenStyle.NoPen); p.setBrush(Qt.BrushStyle.NoBrush)
        glow_r = 94 + pulse_v * 1.5
        glow_pen = QPen(gc); glow_pen.setWidthF(3); p.setPen(glow_pen)
        p.drawEllipse(QPointF(cx, cy), glow_r, glow_r)

        # Outer ring (static structure)
        pen = QPen(QColor(T["border"])); pen.setWidthF(1.5)
        p.setPen(pen); p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawEllipse(QPointF(cx, cy), 90, 90)

        # Rotating segmented arcs (3 layers, different speeds)
        for layer in range(3):
            seg_r = 86 - layer * 9
            num_segs = 5 - layer
            speed = (1 + layer * 0.35) * (1 if layer % 2 == 0 else -1)  # alternate direction
            for i in range(num_segs):
                deg = self._angle * speed + i * (360 / num_segs) + layer * 25
                arc_alpha = int(50 + layer * 20 + glow_i * 30 + pulse_v * 10)
                c = QColor(base_color); c.setAlpha(max(30, min(150, arc_alpha)))
                ap = QPen(c); ap.setWidthF(2.8 - layer * 0.6); ap.setCapStyle(Qt.PenCapStyle.RoundCap)
                p.setPen(ap)
                arc_span = 28 - layer * 4
                p.drawArc(cx-seg_r, cy-seg_r, 2*seg_r, 2*seg_r, int(deg*16), int(arc_span*16))

        # Inner ring — pulse radius
        ir = 50 + pulse_v * 2.0  # ±2px CPU-synced pulse
        pen2 = QPen(QColor(T["border"])); pen2.setWidthF(1.2)
        p.setPen(pen2); p.drawEllipse(QPointF(cx, cy), ir, ir)

        # Inner fill gradient — glow-reactive
        ig = QRadialGradient(QPointF(cx, cy), ir - 1)
        fill_alpha = int(18 + glow_i * 20 + pulse_v * 5)
        fc = QColor(base_color); fc.setAlpha(max(8, min(50, fill_alpha)))
        bg = QColor(T["panel"]); bg.setAlpha(210)
        ig.setColorAt(0, fc); ig.setColorAt(1, bg)
        p.setPen(Qt.PenStyle.NoPen); p.setBrush(QBrush(ig))
        p.drawEllipse(QPointF(cx, cy), ir - 1, ir - 1)

        # Text — anomaly score prominent
        p.setPen(QColor(T["text2"])); p.setFont(QFont("Consolas", 18, QFont.Weight.Bold))
        score_text = f"{tl:.2f}" if tl > 0 else "0.00"
        p.drawText(QRectF(cx-40, cy-22, 80, 24), Qt.AlignmentFlag.AlignCenter, score_text)
        p.setPen(base_color); p.setFont(QFont("Segoe UI", 7, QFont.Weight.Bold))
        p.drawText(QRectF(cx-40, cy+4, 80, 14), Qt.AlignmentFlag.AlignCenter, self._status_text)
        p.setPen(QColor(T["muted"])); p.setFont(QFont("Segoe UI", 6))
        p.drawText(QRectF(cx-40, cy+18, 80, 12), Qt.AlignmentFlag.AlignCenter, "ANOMALY SCORE")
        p.end()


class GlassPanel(QFrame):
    """Card panel — depth shadow, hover lift + glow, clickable"""
    clicked = pyqtSignal()

    def __init__(self, parent=None, hover_glow=False):
        super().__init__(parent)
        self._hover_glow = hover_glow
        self._shadow = QGraphicsDropShadowEffect(self)
        self.setGraphicsEffect(self._shadow)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        # Smooth hover animation for elevation
        self._hover_anim = QPropertyAnimation(self, b"geometry", self)
        self._hover_anim.setDuration(150)
        self._hover_anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._base_geo = None
        self.apply_theme()

    def apply_theme(self):
        self._base = f"GlassPanel {{ background-color:{T['panel']};border:1px solid {T['border']};border-radius:10px; }}"
        self._hover = f"GlassPanel {{ background-color:{T['panel']};border:1px solid {T['accent']};border-radius:10px; }}"
        self.setStyleSheet(self._base)
        r,g,b,a = T["card_shadow"]
        self._shadow.setColor(QColor(r,g,b,a)); self._shadow.setBlurRadius(15); self._shadow.setOffset(0,3)

    def enterEvent(self, event):
        if self._hover_glow:
            self.setStyleSheet(self._hover)
            self._shadow.setColor(QColor(T["card_hover_shadow_color"]))
            self._shadow.setBlurRadius(24); self._shadow.setOffset(0,6)  # lift

    def leaveEvent(self, event):
        self.setStyleSheet(self._base)
        r,g,b,a = T["card_shadow"]
        self._shadow.setColor(QColor(r,g,b,a)); self._shadow.setBlurRadius(15); self._shadow.setOffset(0,3)

    def mousePressEvent(self, event):
        super().mousePressEvent(event)
        self.clicked.emit()


class GlowButton(QPushButton):
    """Themed action button"""
    def __init__(self, text, parent=None):
        super().__init__(text, parent)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFont(QFont("Segoe UI",9,QFont.Weight.Bold))
        self.setFixedHeight(34)
        self.apply_theme()

    def apply_theme(self):
        self.setStyleSheet(f"""
            QPushButton{{background:{T['accent']};color:{'white' if is_dark() else 'white'};border:none;border-radius:8px;padding:0 18px;}}
            QPushButton:hover{{background:{T['accent_dk']};}}
            QPushButton:pressed{{background:{T['accent_dk']};padding-top:2px;}}
        """)


class SidebarButton(QPushButton):
    def __init__(self, icon, text, parent=None):
        super().__init__(f"  {icon}   {text}", parent)
        self.setCheckable(True); self.setFixedHeight(46)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFont(QFont("Segoe UI", 10))
        self._active = False; self._update_style(False)

    def _update_style(self, active):
        self._active = active
        if active:
            self.setStyleSheet(f"""QPushButton{{
                background-color:{T['sidebar_hv']};color:{T['accent']};
                border:none;border-left:3px solid {T['accent']};border-radius:0;
                text-align:left;padding-left:14px;font-weight:bold;
            }}""")
        else:
            self.setStyleSheet(f"""QPushButton{{
                background-color:transparent;color:{T['text2']};
                border:none;border-left:3px solid transparent;border-radius:0;
                text-align:left;padding-left:14px;
            }}QPushButton:hover{{background-color:{T['sidebar_hv']};color:{T['text']};}}""")

    def setChecked(self, checked):
        super().setChecked(checked); self._update_style(checked)

    def apply_theme(self): self._update_style(self._active)


class Sidebar(QWidget):
    page_changed = pyqtSignal(int)
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedWidth(210)
        self.setStyleSheet(f"background-color:{T['sidebar']};border-right:1px solid {T['border']};")
        layout = QVBoxLayout(self); layout.setContentsMargins(0,16,0,16); layout.setSpacing(2)
        logo_f = QWidget(); logo_f.setStyleSheet("border:none;")
        ll = QVBoxLayout(logo_f); ll.setContentsMargins(18,8,18,16)
        
        logo_h = QHBoxLayout(); logo_h.setContentsMargins(0,0,0,0); logo_h.setSpacing(10)
        self.logo_img = QLabel()
        self.logo_img.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.logo_img.setStyleSheet("background: transparent; border: none;")
        self._update_logo()
        
        logo_h.addWidget(self.logo_img)
        logo_h.addStretch()
        
        ll.addLayout(logo_h)
        
        self.sub = QLabel("Cyber Command Center"); self.sub.setFont(QFont("Segoe UI",7))
        self.sub.setStyleSheet(f"color:{T['muted']};border:none;"); ll.addWidget(self.sub)
        layout.addWidget(logo_f)
        sep = QFrame(); sep.setFixedHeight(1); sep.setStyleSheet(f"background:{T['border']};border:none;")
        layout.addWidget(sep); layout.addSpacing(8)
        items = [("◱","Dashboard"),("▤","Live Logs"),("∿","Threat Analysis"),
                 ("⯔","Alerts"),("⛁","System Monitor"),("⚙","Settings")]
        self.buttons = []
        for i,(ic,tx) in enumerate(items):
            b = SidebarButton(ic,tx); b.clicked.connect(lambda _,idx=i: self._on_click(idx))
            layout.addWidget(b); self.buttons.append(b)
        layout.addStretch()
        self.ver = QLabel("v2.0  ·  SENTINEL"); self.ver.setFont(QFont("Segoe UI",7))
        self.ver.setStyleSheet(f"color:{T['muted']};border:none;"); self.ver.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.ver)
        # Sliding indicator bar
        self._indicator = QFrame(self)
        self._indicator.setFixedSize(3, 36)
        self._indicator.setStyleSheet(f"background:{T['accent']};border-radius:1px;")
        self._indicator.raise_()
        self._ind_anim = QPropertyAnimation(self._indicator, b"pos", self)
        self._ind_anim.setDuration(200)
        self._ind_anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._sep = sep; self._logo_f = logo_f
        self._on_click(0)

    def _on_click(self, idx):
        for i,b in enumerate(self.buttons): b.setChecked(i==idx)
        # Animate indicator to target button position
        if idx < len(self.buttons):
            btn = self.buttons[idx]
            target_y = btn.y() + (btn.height() - 36) // 2
            if self._ind_anim.state() == QPropertyAnimation.State.Running:
                self._ind_anim.stop()
            self._ind_anim.setStartValue(self._indicator.pos())
            self._ind_anim.setEndValue(QPoint(0, target_y))
            self._ind_anim.start()
        self.page_changed.emit(idx)

    def _update_logo(self):
        pixmap = QPixmap("logo_light.png" if not is_dark() else "logo_dark.png")
        if not pixmap.isNull():
            self.logo_img.clear()
            self.logo_img.setPixmap(pixmap.scaled(150, 150, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation))
        else:
            self.logo_img.setText("⬣")
            self.logo_img.setFont(QFont("Segoe UI", 18, QFont.Weight.Bold))
            self.logo_img.setStyleSheet(f"color:{T['accent']};border:none; background: transparent;")

    def apply_theme(self):
        self.setStyleSheet(f"background-color:{T['sidebar']};border-right:1px solid {T['border']};")
        self._update_logo()
        self.sub.setStyleSheet(f"color:{T['muted']};border:none;")
        self._sep.setStyleSheet(f"background:{T['border']};border:none;")
        self.ver.setStyleSheet(f"color:{T['muted']};border:none;")
        self._indicator.setStyleSheet(f"background:{T['accent']};border-radius:1px;")
        for b in self.buttons: b.apply_theme()


class FadingStackedWidget(QStackedWidget):
    def __init__(self, parent=None): super().__init__(parent)
    def setCurrentIndex(self, index):
        if index == self.currentIndex(): return
        nw = self.widget(index)
        if nw:
            eff = QGraphicsOpacityEffect(nw); nw.setGraphicsEffect(eff)
            anim = QPropertyAnimation(eff, b"opacity", self)
            anim.setDuration(250); anim.setStartValue(0.0); anim.setEndValue(1.0)
            anim.setEasingCurve(QEasingCurve.Type.InOutQuad)
            anim.finished.connect(lambda: nw.setGraphicsEffect(None))
            super().setCurrentIndex(index)
            anim.start(QPropertyAnimation.DeletionPolicy.DeleteWhenStopped)
        else: super().setCurrentIndex(index)


# ═══════════════════════════════════════════════════════════════════════════
#                           PAGES
# ═══════════════════════════════════════════════════════════════════════════

class DashboardPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setStyleSheet("background:transparent;")
        layout = QVBoxLayout(self); layout.setContentsMargins(24,12,24,12); layout.setSpacing(12)
        top = QHBoxLayout(); top.setSpacing(16)
        self.core = SystemCoreWidget()
        top.addWidget(self.core, alignment=Qt.AlignmentFlag.AlignCenter)
        cg = QGridLayout(); cg.setSpacing(10)
        # page_index mapping: 0=Dashboard,1=Logs,2=Threat,3=Alerts,4=SysMon,5=Settings
        self.c_ips = self._stat_card("BLOCKED IPs","0","red","⬣", nav_page=3)
        self.c_usr = self._stat_card("BLOCKED USERS","0","orange","⛑", nav_page=3)
        self.c_alt = self._stat_card("TOTAL ALERTS","0","accent","⚠", nav_page=3)
        self.c_rul = self._stat_card("ACTIVE RULES","4","green","⚡", nav_page=5)
        self.c_ml  = self._stat_card("ML ENGINE","ON" if HAS_ML else "OFF","green" if HAS_ML else "red","⟡", nav_page=2)
        for i,(f,_) in enumerate([self.c_ips,self.c_usr,self.c_alt,self.c_rul,self.c_ml]):
            cg.addWidget(f, i//3, i%3)
        top.addLayout(cg,1); layout.addLayout(top)
        h = QLabel("⬣  LIVE ALERT FEED"); h.setFont(QFont("Segoe UI",9,QFont.Weight.Bold))
        h.setStyleSheet(f"color:{T['text2']};"); layout.addWidget(h); self._feed_h = h
        self.feed = QPlainTextEdit(); self.feed.setReadOnly(True)
        self.feed.setFont(QFont("Consolas",9)); self._apply_feed_style()
        layout.addWidget(self.feed, 1)
        self._cards = [self.c_ips,self.c_usr,self.c_alt,self.c_rul,self.c_ml]
        self._card_colors = ["red","orange","accent","green","green" if HAS_ML else "red"]

    def _apply_feed_style(self):
        self.feed.setStyleSheet(f"""QPlainTextEdit{{
            background:{T['log_bg']};color:{T['text2']};
            border:1px solid {T['border']};border-left:3px solid {T['accent']};
            border-radius:8px;padding:8px;
        }}""")

    def _stat_card(self, label, value, color_key, icon, nav_page=0):
        f = GlassPanel(hover_glow=True); f.setMinimumHeight(80); f.setMinimumWidth(140)
        f._nav_page = nav_page
        vl = QVBoxLayout(f); vl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        vl.setSpacing(1); vl.setContentsMargins(8,8,8,8)
        ic = QLabel(icon); ic.setFont(QFont("Segoe UI",14))
        ic.setStyleSheet(f"color:{T[color_key]};border:none;"); ic.setAlignment(Qt.AlignmentFlag.AlignCenter); vl.addWidget(ic)
        v = QLabel(value); v.setFont(QFont("Segoe UI",22,QFont.Weight.Bold))
        v.setStyleSheet(f"color:{T[color_key]};border:none;"); v.setAlignment(Qt.AlignmentFlag.AlignCenter); vl.addWidget(v)
        lb = QLabel(label); lb.setFont(QFont("Segoe UI",7,QFont.Weight.Bold))
        lb.setStyleSheet(f"color:{T['muted']};border:none;"); lb.setAlignment(Qt.AlignmentFlag.AlignCenter); vl.addWidget(lb)
        f._ic = ic; f._val = v; f._lbl = lb; f._ck = color_key
        f.clicked.connect(lambda pg=nav_page: self._navigate(pg))
        return (f,v)

    def _navigate(self, page_idx):
        """Navigate to a page via the main window's sidebar"""
        w = self.window()
        if hasattr(w, 'sidebar'):
            w.sidebar._on_click(page_idx)

    def refresh(self):
        with STATE_LOCK:
            ni,nu,na = len(BLOCKED_IPS),len(BLOCKED_USERS),len(LIVE_ALERTS)
            nr = sum(1 for v in ACTIVE_RULES.values() if v)
            alerts = list(LIVE_ALERTS)[:60]
            threat = list(ANOMALY_HISTORY)[-1] if ANOMALY_HISTORY else 0.0
        self.c_ips[1].setText(str(ni)); self.c_usr[1].setText(str(nu))
        self.c_alt[1].setText(str(na)); self.c_rul[1].setText(str(nr))
        self.core.set_threat_level(threat)
        t = ""
        for a in alerts: t += f'[{a["time"]}] [{a["level"]}] [{a["category"]}] {a["message"]}\n'
        self.feed.setPlainText(t)

    def apply_theme(self):
        self._feed_h.setStyleSheet(f"color:{T['text2']};")
        self._apply_feed_style()
        for (f,v),ck in zip(self._cards, self._card_colors):
            f.apply_theme()
            f._ic.setStyleSheet(f"color:{T[ck]};border:none;")
            f._val.setStyleSheet(f"color:{T[ck]};border:none;")
            f._lbl.setStyleSheet(f"color:{T['muted']};border:none;")


class LiveLogsPage(QWidget):
    """Shows BOTH in-memory LIVE_ALERTS and the on-disk log file combined."""
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setStyleSheet("background:transparent;")
        self._last_alert_count = 0
        layout = QVBoxLayout(self); layout.setContentsMargins(24,12,24,12); layout.setSpacing(10)
        tb = QHBoxLayout()
        self._h = QLabel("📋  LIVE LOG STREAM"); self._h.setFont(QFont("Segoe UI",11,QFont.Weight.Bold))
        self._h.setStyleSheet(f"color:{T['text']};"); tb.addWidget(self._h); tb.addStretch()
        # Count label
        self.count_lbl = QLabel("0 events"); self.count_lbl.setFont(QFont("Consolas",9))
        self.count_lbl.setStyleSheet(f"color:{T['muted']};border:none;"); tb.addWidget(self.count_lbl)
        tb.addSpacing(12)
        self.btn_r = GlowButton("↻ Refresh"); self.btn_c = GlowButton("✕ Clear")
        self.btn_r.clicked.connect(self._load_log)
        self.btn_c.clicked.connect(self._clear_log)
        tb.addWidget(self.btn_r); tb.addWidget(self.btn_c); layout.addLayout(tb)
        self.log = QPlainTextEdit(); self.log.setReadOnly(True)
        self.log.setFont(QFont("Consolas",9)); self._apply_log_style()
        layout.addWidget(self.log, 1)
        self._blink_on = True
        self._blink_timer = QTimer(self); self._blink_timer.timeout.connect(self._blink_cursor); self._blink_timer.start(530)
        self._load_log()

    def _apply_log_style(self, glow=False):
        bc = T['accent'] if glow else T['border']
        self.log.setStyleSheet(f"""QPlainTextEdit{{
            background:{T['log_bg_inner']};color:{T['text2']};
            border:1px solid {bc};border-left:3px solid {T['accent']};
            border-radius:8px;padding:10px;
        }}""")

    def _blink_cursor(self):
        self._blink_on = not self._blink_on
        self._apply_log_style(self._blink_on)

    def _load_log(self):
        """Combine in-memory alerts with log file — keyword highlighted."""
        lines = []
        # 1) In-memory alerts (most recent)
        with STATE_LOCK:
            alerts = list(LIVE_ALERTS)
            self._last_alert_count = len(alerts)
        for a in reversed(alerts):
            tag = a['level'].ljust(5)
            lines.append(f"[{a['time']}] {tag} | [{a['category']}] {a['message']}")
        # 2) Append log file entries
        try:
            with open(IPS_LOG_FILE, "r", encoding="utf-8", errors="ignore") as f:
                file_lines = f.readlines()
            for fl in file_lines[-200:]:
                fl = fl.strip()
                if fl and fl not in '\n':
                    lines.append(fl)
        except FileNotFoundError:
            pass
        # Deduplicate
        seen = set(); unique = []
        for l in lines:
            key = l[-60:] if len(l) > 60 else l
            if key not in seen: seen.add(key); unique.append(l)
        # Keyword highlighting
        highlighted = []
        kw_colors = {
            'BLOCKED': T['red'], 'BLOCK': T['red'], 'Access denied': T['red'],
            'Quarantine': T['orange'], 'Quarantined': T['orange'],
            'Suspicious': T['orange'], 'suspicious': T['orange'],
            'ALERT': T['orange'], 'THREAT': T['red'],
            'INFO': T['green'], 'started': T['green'],
        }
        for line in unique[-400:]:
            hl = line
            for kw, color in kw_colors.items():
                if kw in hl:
                    hl = hl.replace(kw, f'\033[{color}]{kw}\033[0m')  # mark
            highlighted.append(hl)
        self.log.setPlainText("\n".join(highlighted) if highlighted else "Awaiting log data...\n")
        self.count_lbl.setText(f"{len(alerts)} events")
        sb = self.log.verticalScrollBar(); sb.setValue(sb.maximum())

    def _clear_log(self):
        if QMessageBox.question(self,"Clear","Clear the IPS log?") == QMessageBox.StandardButton.Yes:
            try:
                open(IPS_LOG_FILE,"w").close()
                with STATE_LOCK: LIVE_ALERTS.clear()
                self._load_log()
            except Exception as e: QMessageBox.critical(self,"Error",str(e))

    def refresh(self):
        # Only re-render if new alerts arrived (performance)
        with STATE_LOCK: n = len(LIVE_ALERTS)
        if n != self._last_alert_count:
            self._load_log()

    def apply_theme(self):
        self._h.setStyleSheet(f"color:{T['text']};")
        self.count_lbl.setStyleSheet(f"color:{T['muted']};border:none;")
        self._apply_log_style()
        self.btn_r.apply_theme(); self.btn_c.apply_theme()


class ThreatAnalysisPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setStyleSheet("background:transparent;")
        layout = QVBoxLayout(self); layout.setContentsMargins(24,12,24,12); layout.setSpacing(10)
        self._h = QLabel("📈  ANOMALY SCORE — REAL-TIME"); self._h.setFont(QFont("Segoe UI",11,QFont.Weight.Bold))
        self._h.setStyleSheet(f"color:{T['text']};"); layout.addWidget(self._h)
        pg.setConfigOptions(antialias=True)
        self.plot_widget = pg.PlotWidget()
        self._apply_graph_style()
        self.plot_widget.showGrid(x=True, y=True, alpha=0.08)
        self.plot_widget.setLabel("left","Score",color=T['text2'],**{"font-size":"9pt"})
        self.plot_widget.setLabel("bottom","Samples",color=T['text2'],**{"font-size":"9pt"})
        self.plot_widget.setYRange(0,1.0)
        self.curve = self.plot_widget.plot(pen=pg.mkPen(color=T['accent'],width=2))
        self.zero_curve = self.plot_widget.plot(pen=pg.mkPen(color=(0,0,0,0)))
        self.fill = None
        self.threshold = pg.InfiniteLine(pos=CONFIG["network_ml_threshold"], angle=0,
            pen=pg.mkPen(color=T['red'], width=1, style=Qt.PenStyle.DashLine))
        self.plot_widget.addItem(self.threshold)
        layout.addWidget(self.plot_widget, 1)
        info = GlassPanel()
        il = QHBoxLayout(info); il.setContentsMargins(16,8,16,8)
        self.lbl_peak = QLabel("Peak: 0.00"); self.lbl_avg = QLabel("Avg: 0.00"); self.lbl_n = QLabel("Samples: 0")
        self.lbl_status = QLabel("● NORMAL"); self.lbl_status.setStyleSheet(f"color:{T['green']};border:none;")
        for l in [self.lbl_peak,self.lbl_avg,self.lbl_n]:
            l.setFont(QFont("Consolas",10)); l.setStyleSheet(f"color:{T['text2']};border:none;"); il.addWidget(l)
        self.lbl_status.setFont(QFont("Segoe UI",10,QFont.Weight.Bold)); il.addStretch(); il.addWidget(self.lbl_status)
        layout.addWidget(info); self._info = info
        if not HAS_ML:
            self._dt = QTimer(self); self._dt.timeout.connect(self._demo); self._dt.start(2000)

    def _apply_graph_style(self):
        self.plot_widget.setBackground(T['graph_bg'])
        self.plot_widget.setStyleSheet(f"border:1px solid {T['border']};border-radius:8px;")
        for ax in ["left","bottom"]:
            self.plot_widget.getAxis(ax).setPen(pg.mkPen(color=T['border']))
            self.plot_widget.getAxis(ax).setTextPen(pg.mkPen(color=T['text2']))

    def _demo(self):
        s = random.uniform(0.05,0.4)
        if random.random() < 0.08: s = random.uniform(0.7,0.95)
        with STATE_LOCK: ANOMALY_HISTORY.append(s); ANOMALY_TIMES.append(datetime.now())

    def refresh(self):
        with STATE_LOCK: data = list(ANOMALY_HISTORY)
        if data:
            self.curve.setData(data); self.zero_curve.setData([0]*len(data))
            fill_color = QColor(T['accent']); fill_color.setAlpha(25)
            if self.fill is None:
                self.fill = pg.FillBetweenItem(self.zero_curve, self.curve, brush=pg.mkBrush(fill_color))
                self.plot_widget.addItem(self.fill)
            else:
                self.fill.setCurves(self.zero_curve, self.curve)
                self.fill.setBrush(pg.mkBrush(fill_color))
            pk = max(data)
            self.lbl_peak.setText(f"Peak: {pk:.2f}"); self.lbl_avg.setText(f"Avg: {sum(data)/len(data):.2f}")
            self.lbl_n.setText(f"Samples: {len(data)}")
            if pk > CONFIG["network_ml_threshold"]:
                self.lbl_status.setText("● THREAT"); self.lbl_status.setStyleSheet(f"color:{T['red']};border:none;")
            elif pk > 0.5:
                self.lbl_status.setText("● ELEVATED"); self.lbl_status.setStyleSheet(f"color:{T['orange']};border:none;")
            else:
                self.lbl_status.setText("● NORMAL"); self.lbl_status.setStyleSheet(f"color:{T['green']};border:none;")
        self.threshold.setValue(CONFIG["network_ml_threshold"])

    def apply_theme(self):
        self._h.setStyleSheet(f"color:{T['text']};")
        self._apply_graph_style()
        self.curve.setPen(pg.mkPen(color=T['accent'], width=2))
        self.threshold.setPen(pg.mkPen(color=T['red'], width=1, style=Qt.PenStyle.DashLine))
        for l in [self.lbl_peak,self.lbl_avg,self.lbl_n]:
            l.setStyleSheet(f"color:{T['text2']};border:none;")
        self._info.apply_theme()
        self.fill = None  # will be recreated on next refresh


class AlertsPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setStyleSheet("background:transparent;")
        layout = QVBoxLayout(self); layout.setContentsMargins(24,12,24,12); layout.setSpacing(10)
        self._h = QLabel("🔔  SECURITY ALERTS"); self._h.setFont(QFont("Segoe UI",11,QFont.Weight.Bold))
        self._h.setStyleSheet(f"color:{T['text']};"); layout.addWidget(self._h)
        scroll = QScrollArea(); scroll.setWidgetResizable(True)
        scroll.setStyleSheet(f"""QScrollArea{{background:transparent;border:none;}}
            QScrollBar:vertical{{background:{T['bg2']};width:8px;border-radius:4px;}}
            QScrollBar::handle:vertical{{background:{T['border']};border-radius:4px;min-height:30px;}}""")
        self.cards_w = QWidget(); self.cards_w.setStyleSheet("background:transparent;")
        self.cards_l = QVBoxLayout(self.cards_w); self.cards_l.setContentsMargins(0,0,0,0); self.cards_l.setSpacing(6)
        self.cards_l.addStretch(); scroll.setWidget(self.cards_w); layout.addWidget(scroll,1)
        self._scroll = scroll

    def _card(self, a):
        lvl = a["level"]
        # Tiered styling based on severity
        if lvl == "BLOCK":
            border_c = T["red"]; bg_c = T["alert_crit_bg"]; icon = "🔴"; left_w = 4
        elif lvl == "ALERT":
            border_c = T["orange"]; bg_c = T["alert_warn_bg"]; icon = "🟠"; left_w = 3
        else:
            border_c = T["accent"]; bg_c = T["alert_info_bg"]; icon = "🟢"; left_w = 2
        card = QFrame()
        card.setStyleSheet(f"""QFrame{{
            background:{bg_c};border:1px solid {T['border']};
            border-left:{left_w}px solid {border_c};border-radius:10px;
        }}""")
        if lvl == "BLOCK":
            sh = QGraphicsDropShadowEffect(card); sh.setColor(QColor(T["red"]))
            sh.setBlurRadius(18); sh.setOffset(0,0); card.setGraphicsEffect(sh)
        cl = QHBoxLayout(card); cl.setContentsMargins(12,8,12,8); cl.setSpacing(10)
        # Blinking indicator dot
        dot = QLabel("●"); dot.setFont(QFont("Segoe UI",6)); dot.setFixedWidth(12)
        dot.setStyleSheet(f"color:{border_c};border:none;"); cl.addWidget(dot)
        # Slow blink animation for the dot
        dot_anim = QPropertyAnimation(dot, b"windowOpacity", card)
        dot_anim.setDuration(1800); dot_anim.setLoopCount(-1)
        dot_anim.setKeyValueAt(0, 1.0); dot_anim.setKeyValueAt(0.5, 0.2); dot_anim.setKeyValueAt(1, 1.0)
        # Use style-based blinking since windowOpacity doesn't work on child widgets
        blink_timer = QTimer(card); blink_timer.setInterval(900)
        dot._visible = True
        def _blink():
            dot._visible = not dot._visible
            dot.setStyleSheet(f"color:{border_c if dot._visible else 'transparent'};border:none;")
        blink_timer.timeout.connect(_blink)
        if lvl in ("BLOCK", "ALERT"): blink_timer.start()
        ic = QLabel(icon); ic.setFont(QFont("Segoe UI",12)); ic.setFixedWidth(26)
        ic.setStyleSheet("border:none;"); cl.addWidget(ic)
        info = QVBoxLayout(); info.setSpacing(1)
        msg = QLabel(f"[{a['category']}]  {a['message']}"); msg.setFont(QFont("Segoe UI",9))
        msg.setStyleSheet(f"color:{T['text']};border:none;"); msg.setWordWrap(True)
        ts = QLabel(a["time"]); ts.setFont(QFont("Consolas",7)); ts.setStyleSheet(f"color:{T['muted']};border:none;")
        info.addWidget(msg); info.addWidget(ts); cl.addLayout(info,1)
        badge = QLabel(lvl); badge.setFont(QFont("Segoe UI",7,QFont.Weight.Bold))
        badge.setAlignment(Qt.AlignmentFlag.AlignCenter); badge.setFixedSize(55,22)
        badge.setStyleSheet(f"background:{border_c};color:white;border-radius:4px;border:none;"); cl.addWidget(badge)
        return card

    def refresh(self):
        while self.cards_l.count() > 1:
            item = self.cards_l.takeAt(0)
            if item.widget(): item.widget().deleteLater()
        with STATE_LOCK: alerts = list(LIVE_ALERTS)[:50]
        for a in alerts: self.cards_l.insertWidget(self.cards_l.count()-1, self._card(a))

    def apply_theme(self):
        self._h.setStyleSheet(f"color:{T['text']};")
        self._scroll.setStyleSheet(f"""QScrollArea{{background:transparent;border:none;}}
            QScrollBar:vertical{{background:{T['bg2']};width:8px;border-radius:4px;}}
            QScrollBar::handle:vertical{{background:{T['border']};border-radius:4px;min-height:30px;}}""")


class SystemMonitorPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setStyleSheet("background:transparent;")
        layout = QVBoxLayout(self); layout.setContentsMargins(24,12,24,12); layout.setSpacing(14)
        self._h = QLabel("💻  SYSTEM MONITOR"); self._h.setFont(QFont("Segoe UI",11,QFont.Weight.Bold))
        self._h.setStyleSheet(f"color:{T['text']};"); layout.addWidget(self._h)
        self.gauge_panel = GlassPanel()
        gl = QHBoxLayout(self.gauge_panel); gl.setSpacing(16); gl.setContentsMargins(16,10,16,10)
        self.cpu_g = OrbitGauge("CPU USAGE"); self.mem_g = OrbitGauge("MEMORY")
        self.net_g = OrbitGauge("NETWORK"); self.disk_g = OrbitGauge("DISK")
        for g in [self.cpu_g,self.mem_g,self.net_g,self.disk_g]:
            gl.addWidget(g, alignment=Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.gauge_panel)
        self.det_panel = GlassPanel()
        dl = QGridLayout(self.det_panel); dl.setContentsMargins(20,14,20,14); dl.setSpacing(8)
        self.dets = {}; self._det_nls = {}
        for i,(n,v) in enumerate([("CPU Cores","—"),("CPU Freq","—"),("Total RAM","—"),
                ("Used RAM","—"),("Net Sent","—"),("Net Recv","—"),("Processes","—"),("Boot Time","—"),("Events","—")]):
            r,c = divmod(i,3)
            nl = QLabel(n); nl.setFont(QFont("Segoe UI",8,QFont.Weight.Bold)); nl.setStyleSheet(f"color:{T['muted']};border:none;")
            vl = QLabel(v); vl.setFont(QFont("Consolas",10)); vl.setStyleSheet(f"color:{T['text']};border:none;")
            self.dets[n] = vl; self._det_nls[n] = nl
            s = QVBoxLayout(); s.setSpacing(1); s.addWidget(nl); s.addWidget(vl); dl.addLayout(s,r,c)
        layout.addWidget(self.det_panel); layout.addStretch()

    def refresh(self):
        c = psutil.cpu_percent(interval=0); m = psutil.virtual_memory()
        n = psutil.net_io_counters(); d = psutil.disk_usage("/")
        self.cpu_g.set_value(c); self.mem_g.set_value(m.percent); self.disk_g.set_value(d.percent)
        self.net_g.set_value(min(100, (n.bytes_sent+n.bytes_recv)/(1024*1024*100)))
        def fb(b):
            for u in ["B","KB","MB","GB","TB"]:
                if b < 1024: return f"{b:.1f} {u}"
                b /= 1024
            return f"{b:.1f} PB"
        self.dets["CPU Cores"].setText(str(psutil.cpu_count()))
        try: f = psutil.cpu_freq(); self.dets["CPU Freq"].setText(f"{f.current:.0f} MHz" if f else "—")
        except: self.dets["CPU Freq"].setText("—")
        self.dets["Total RAM"].setText(fb(m.total)); self.dets["Used RAM"].setText(fb(m.used))
        self.dets["Net Sent"].setText(fb(n.bytes_sent)); self.dets["Net Recv"].setText(fb(n.bytes_recv))
        self.dets["Processes"].setText(str(len(psutil.pids())))
        with STATE_LOCK: self.dets["Events"].setText(str(len(LIVE_ALERTS)))

    def apply_theme(self):
        self._h.setStyleSheet(f"color:{T['text']};")
        self.gauge_panel.apply_theme(); self.det_panel.apply_theme()
        for n,nl in self._det_nls.items(): nl.setStyleSheet(f"color:{T['muted']};border:none;")
        for n,vl in self.dets.items(): vl.setStyleSheet(f"color:{T['text']};border:none;")


class SettingsPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setStyleSheet("background:transparent;")
        layout = QVBoxLayout(self); layout.setContentsMargins(24,12,24,12); layout.setSpacing(10)
        self._h = QLabel("⚙️  SETTINGS"); self._h.setFont(QFont("Segoe UI",11,QFont.Weight.Bold))
        self._h.setStyleSheet(f"color:{T['text']};"); layout.addWidget(self._h)
        scroll = QScrollArea(); scroll.setWidgetResizable(True)
        scroll.setStyleSheet("QScrollArea{background:transparent;border:none;}")
        ct = QWidget(); ct.setStyleSheet("background:transparent;")
        cl = QVBoxLayout(ct); cl.setSpacing(8)
        cl.addWidget(self._sec("PREVENTION RULES"))
        rules = {"brute_force":("⚡ Brute-Force","Locks accounts after failures.","red"),
                 "network_ml":("🌐 Network ML","Blocks high-anomaly IPs.","accent"),
                 "file_integrity":("📁 File Integrity","Quarantines suspicious files.","orange"),
                 "priv_esc":("🛡️ Privilege Escalation","Alerts on Event 4672.","green")}
        self.rule_cards = {}
        for k,(t,d,co) in rules.items():
            card = GlassPanel()
            card.setStyleSheet(f"GlassPanel{{background:{T['panel']};border:1px solid {T['border']};border-left:4px solid {T[co]};border-radius:10px;}}")
            rl = QHBoxLayout(card); rl.setContentsMargins(14,8,14,8)
            il = QVBoxLayout()
            tl = QLabel(t); tl.setFont(QFont("Segoe UI",10,QFont.Weight.Bold)); tl.setStyleSheet(f"color:{T['text']};border:none;")
            dl = QLabel(d); dl.setFont(QFont("Segoe UI",8)); dl.setStyleSheet(f"color:{T['muted']};border:none;")
            il.addWidget(tl); il.addWidget(dl); rl.addLayout(il,1)
            cb = QCheckBox(); cb.setChecked(ACTIVE_RULES.get(k,True))
            cb.setStyleSheet(f"""QCheckBox::indicator{{width:20px;height:20px;}}
                QCheckBox::indicator:checked{{background:{T['accent']};border:2px solid {T['accent_dk']};border-radius:4px;}}
                QCheckBox::indicator:unchecked{{background:{T['bg2']};border:2px solid {T['border']};border-radius:4px;}}""")
            cb.stateChanged.connect(lambda s,key=k: self._rule(key,s))
            rl.addWidget(cb); self.rule_cards[k] = (card,tl,dl,cb,co); cl.addWidget(card)
        cl.addWidget(self._sec("THRESHOLDS"))
        cfgs = [("brute_force_threshold","Failed logins before block","int"),
                ("brute_force_window_mins","Window (mins)","int"),
                ("network_ml_threshold","ML threshold (0–1)","float"),
                ("network_scan_interval","Scan interval (sec)","int"),
                ("auto_unblock_hours","Auto-unblock hours (0=off)","int")]
        self.cfg_inputs = {}; self.cfg_cards = []
        for k,lb,tp in cfgs:
            card = GlassPanel()
            rl = QHBoxLayout(card); rl.setContentsMargins(14,6,14,6)
            l = QLabel(lb); l.setFont(QFont("Segoe UI",9)); l.setStyleSheet(f"color:{T['text']};border:none;"); rl.addWidget(l,1)
            inp = QLineEdit(str(CONFIG.get(k,""))); inp.setFont(QFont("Consolas",10)); inp.setFixedWidth(90)
            inp.setStyleSheet(f"""QLineEdit{{background:{T['bg2']};color:{T['text']};border:1px solid {T['border']};
                border-radius:4px;padding:4px 8px;}}QLineEdit:focus{{border-color:{T['accent']};}}""")
            rl.addWidget(inp); self.cfg_inputs[k] = (inp,tp,l,card); self.cfg_cards.append(card); cl.addWidget(card)
        self.save_btn = GlowButton("💾  Save Configuration"); self.save_btn.setFixedHeight(38)
        self.save_btn.clicked.connect(self._save); cl.addWidget(self.save_btn); cl.addStretch()
        scroll.setWidget(ct); layout.addWidget(scroll,1)
        self._secs = []

    def _sec(self, t):
        l = QLabel(t); l.setFont(QFont("Segoe UI",9,QFont.Weight.Bold)); l.setStyleSheet(f"color:{T['text2']};")
        self._secs = getattr(self,'_secs',[]); self._secs.append(l); return l

    def _rule(self, k, s): ACTIVE_RULES[k] = bool(s); save_state()

    def _save(self):
        for k,(inp,tp,l,c) in self.cfg_inputs.items():
            try:
                if tp=="int": CONFIG[k] = int(inp.text())
                elif tp=="float": CONFIG[k] = float(inp.text())
            except ValueError: QMessageBox.warning(self,"Invalid",f"Bad value for '{k}'"); return
        save_state(); QMessageBox.information(self,"Saved","Configuration saved.")

    def apply_theme(self):
        self._h.setStyleSheet(f"color:{T['text']};")
        for s in self._secs: s.setStyleSheet(f"color:{T['text2']};")
        for k,(card,tl,dl,cb,co) in self.rule_cards.items():
            card.setStyleSheet(f"GlassPanel{{background:{T['panel']};border:1px solid {T['border']};border-left:4px solid {T[co]};border-radius:10px;}}")
            tl.setStyleSheet(f"color:{T['text']};border:none;"); dl.setStyleSheet(f"color:{T['muted']};border:none;")
            cb.setStyleSheet(f"""QCheckBox::indicator{{width:20px;height:20px;}}
                QCheckBox::indicator:checked{{background:{T['accent']};border:2px solid {T['accent_dk']};border-radius:4px;}}
                QCheckBox::indicator:unchecked{{background:{T['bg2']};border:2px solid {T['border']};border-radius:4px;}}""")
        for k,(inp,tp,l,card) in self.cfg_inputs.items():
            card.apply_theme()
            l.setStyleSheet(f"color:{T['text']};border:none;")
            inp.setStyleSheet(f"""QLineEdit{{background:{T['bg2']};color:{T['text']};border:1px solid {T['border']};
                border-radius:4px;padding:4px 8px;}}QLineEdit:focus{{border-color:{T['accent']};}}""")
        self.save_btn.apply_theme()


# ═══════════════════════════════════════════════════════════════════════════
#                         MAIN WINDOW
# ═══════════════════════════════════════════════════════════════════════════
class IDSMainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("SENTINEL — Intrusion Detection System")
        self.setMinimumSize(1200, 750); self.resize(1440, 870)
        self._toast_queue = []  # pending toasts
        self._apply_bg()
        cw = QWidget(); self.setCentralWidget(cw)
        root = QVBoxLayout(cw); root.setContentsMargins(0,0,0,0); root.setSpacing(0)
        # ── Top Bar ──
        self.topbar = QFrame(); self.topbar.setFixedHeight(52)
        self._apply_topbar_style()
        tb = QHBoxLayout(self.topbar); tb.setContentsMargins(18,0,18,0)
        self.title_lbl = QLabel("🛡️  SENTINEL — Intrusion Detection System")
        self.title_lbl.setFont(QFont("Segoe UI",12,QFont.Weight.Bold))
        self.title_lbl.setStyleSheet(f"color:{T['text']};border:none;")
        tb.addWidget(self.title_lbl); tb.addStretch()
        # Theme toggle button
        self.theme_btn = QPushButton("🌙 Dark" if is_dark() else "☀️ Light")
        self.theme_btn.setFont(QFont("Segoe UI",9,QFont.Weight.Bold))
        self.theme_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.theme_btn.setFixedSize(90, 30)
        self._apply_theme_btn_style()
        self.theme_btn.clicked.connect(self._toggle_theme)
        tb.addWidget(self.theme_btn)
        tb.addSpacing(12)
        self.status_dot = QLabel("●"); self.status_dot.setFont(QFont("Segoe UI",11))
        self.status_dot.setStyleSheet(f"color:{T['status_dot_color']};border:none;"); tb.addWidget(self.status_dot)
        self.status_lbl = QLabel("LIVE"); self.status_lbl.setFont(QFont("Segoe UI",9,QFont.Weight.Bold))
        self.status_lbl.setStyleSheet(f"color:{T['status_dot_color']};border:none;margin-right:18px;"); tb.addWidget(self.status_lbl)
        self.admin_lbl = QLabel(""); self.admin_lbl.setFont(QFont("Segoe UI",8,QFont.Weight.Bold))
        self.admin_lbl.setStyleSheet(f"color:{T['gold']};border:none;margin-right:14px;"); tb.addWidget(self.admin_lbl)
        self.clock_lbl = QLabel(""); self.clock_lbl.setFont(QFont("Consolas",10))
        self.clock_lbl.setStyleSheet(f"color:{T['muted']};border:none;"); tb.addWidget(self.clock_lbl)
        root.addWidget(self.topbar)
        # ── Status Pulse Line (thin animated gradient under topbar) ──
        self.pulse_line = QFrame()
        self.pulse_line.setFixedHeight(2)
        self._pulse_phase = 0.0
        self._apply_pulse_line()
        root.addWidget(self.pulse_line)
        # ── Body ──
        body = QHBoxLayout(); body.setContentsMargins(0,0,0,0); body.setSpacing(0)
        self.sidebar = Sidebar(); body.addWidget(self.sidebar)
        cw2 = QWidget(); cw2.setStyleSheet("background:transparent;")
        cwl = QVBoxLayout(cw2); cwl.setContentsMargins(0,0,0,0)
        self.starfield = StarfieldWidget(cw2)
        self.stack = FadingStackedWidget(cw2); self.stack.setStyleSheet("background:transparent;")
        cwl.addWidget(self.stack)
        self.pg_dash = DashboardPage(); self.pg_logs = LiveLogsPage()
        self.pg_threat = ThreatAnalysisPage(); self.pg_alerts = AlertsPage()
        self.pg_monitor = SystemMonitorPage(); self.pg_settings = SettingsPage()
        for pg_w in [self.pg_dash,self.pg_logs,self.pg_threat,self.pg_alerts,self.pg_monitor,self.pg_settings]:
            self.stack.addWidget(pg_w)
        body.addWidget(cw2,1); root.addLayout(body,1)
        self.sidebar.page_changed.connect(self.stack.setCurrentIndex)
        # Timers
        self.refresh_timer = QTimer(self); self.refresh_timer.timeout.connect(self._refresh); self.refresh_timer.start(1500)
        self.clock_timer = QTimer(self); self.clock_timer.timeout.connect(self._clock); self.clock_timer.start(1000)
        self._dot_on = True
        self.dot_timer = QTimer(self); self.dot_timer.timeout.connect(self._blink); self.dot_timer.start(1200)
        self._clock(); self._admin()
        # Connect alert bridge for toast notifications
        if ALERT_BRIDGE:
            ALERT_BRIDGE.alert_emitted.connect(self._show_toast, Qt.ConnectionType.QueuedConnection)

    def _apply_bg(self):
        self.setStyleSheet(f"QMainWindow{{background:qlineargradient(x1:0,y1:0,x2:0,y2:1,stop:0 {T['bg1']},stop:0.5 {T['bg2']},stop:1 {T['bg3']});}}")

    def _apply_topbar_style(self):
        self.topbar.setStyleSheet(f"QFrame{{background:{T['topbar_bg']};border-bottom:2px solid {T['topbar_border']};}}")

    def _apply_pulse_line(self, intensity=0.0):
        """Animated gradient line under topbar, intensity 0..1 drives brightness."""
        a = QColor(T['accent']); a2 = QColor(T['accent2'])
        base_alpha = int(30 + intensity * 120)
        shift = int(abs(math.sin(self._pulse_phase)) * 50)  # subtle scroll
        a.setAlpha(min(255, base_alpha + shift))
        a2.setAlpha(min(255, int(base_alpha * 0.6)))
        self.pulse_line.setStyleSheet(
            f"QFrame{{background:qlineargradient(x1:0,y1:0,x2:1,y2:0,"
            f"stop:0 transparent, stop:0.3 {a.name(QColor.NameFormat.HexArgb)},"
            f"stop:0.6 {a2.name(QColor.NameFormat.HexArgb)},"
            f"stop:1 transparent);border:none;}}")
    def _apply_theme_btn_style(self):
        if is_dark():
            self.theme_btn.setStyleSheet(f"""QPushButton{{background:{T['bg3']};color:{T['text']};
                border:1px solid {T['border']};border-radius:6px;}}
                QPushButton:hover{{background:{T['accent']};color:white;}}""")
        else:
            self.theme_btn.setStyleSheet(f"""QPushButton{{background:{T['bg3']};color:{T['text']};
                border:1px solid {T['border']};border-radius:6px;}}
                QPushButton:hover{{background:{T['accent']};color:white;}}""")

    def _toggle_theme(self):
        global T
        if is_dark():
            T.update(LIGHT_THEME)
        else:
            T.update(DARK_THEME)
        self.theme_btn.setText("🌙 Dark" if is_dark() else "☀️ Light")
        # Apply globally
        self._apply_bg()
        self._apply_topbar_style()
        self._apply_theme_btn_style()
        self.title_lbl.setStyleSheet(f"color:{T['text']};border:none;")
        self.status_dot.setStyleSheet(f"color:{T['status_dot_color']};border:none;")
        self.status_lbl.setStyleSheet(f"color:{T['status_dot_color']};border:none;margin-right:18px;")
        self.clock_lbl.setStyleSheet(f"color:{T['muted']};border:none;")
        self._admin()
        # Palette
        app = QApplication.instance()
        pal = QPalette()
        pal.setColor(QPalette.ColorRole.Window, QColor(T['bg1']))
        pal.setColor(QPalette.ColorRole.WindowText, QColor(T['text']))
        pal.setColor(QPalette.ColorRole.Base, QColor(T['surface']))
        pal.setColor(QPalette.ColorRole.Text, QColor(T['text']))
        pal.setColor(QPalette.ColorRole.Button, QColor(T['bg3']))
        pal.setColor(QPalette.ColorRole.ButtonText, QColor(T['text']))
        pal.setColor(QPalette.ColorRole.Highlight, QColor(T['accent']))
        app.setPalette(pal)
        # Cascade to children
        self.sidebar.apply_theme()
        self.starfield.apply_theme()
        self.pg_dash.apply_theme()
        self.pg_logs.apply_theme()
        self.pg_threat.apply_theme()
        self.pg_alerts.apply_theme()
        self.pg_monitor.apply_theme()
        self.pg_settings.apply_theme()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if hasattr(self, 'starfield'): self.starfield.setGeometry(self.stack.geometry())

    def _clock(self): self.clock_lbl.setText(datetime.now().strftime("%Y-%m-%d  %H:%M:%S"))

    def _admin(self):
        try: adm = bool(ctypes.windll.shell32.IsUserAnAdmin())
        except: adm = False
        if adm:
            self.admin_lbl.setText("◆ ADMINISTRATOR")
            self.admin_lbl.setStyleSheet(f"color:{T['green']};border:none;margin-right:14px;")
        else:
            self.admin_lbl.setText("⚠ LIMITED")
            self.admin_lbl.setStyleSheet(f"color:{T['gold']};border:none;margin-right:14px;")

    def _blink(self):
        self._dot_on = not self._dot_on
        self.status_dot.setStyleSheet(f"color:{T['status_dot_color'] if self._dot_on else T['bg1']};border:none;")

    def _refresh(self):
        idx = self.stack.currentIndex()
        pages = [self.pg_dash, self.pg_logs, self.pg_threat, self.pg_alerts, self.pg_monitor]
        if idx < len(pages): pages[idx].refresh()
        # ── Smart State Feedback ──
        with STATE_LOCK: n_alerts = len(LIVE_ALERTS)
        # Pulse line intensity
        self._pulse_phase += 0.08
        intensity = min(1.0, n_alerts / 20.0)  # 0..1
        self._apply_pulse_line(intensity)
        # Status dot glow based on alert count
        if n_alerts > 10:
            glow_color = T['orange'] if n_alerts < 25 else T['red']
            alpha_str = 'FF' if self._dot_on else '40'
            self.status_dot.setStyleSheet(f"color:{glow_color}{alpha_str};border:none;")
        else:
            if self._dot_on:
                self.status_dot.setStyleSheet(f"color:{T['status_dot_color']};border:none;")

    # ── Toast Notification System ──
    def _show_toast(self, level, category, message):
        """Show a sliding toast notification for a new alert."""
        
        # Trigger Windows OS notification as well
        if HAS_WIN_TOAST:
            icon_path = "logo_transparent.png" if "logo_transparent.png" else None
            # Run in separate thread to avoid freezing GUI
            threading.Thread(target=TOASTER.show_toast, args=(f"SENTINEL: {level} [{category}]", message), kwargs={"duration": 5, "icon_path": icon_path, "threaded": True}, daemon=True).start()
            
        toast = ToastWidget(level, category, message, self)
        # Stack toasts vertically from top-right
        y_offset = 60
        for existing in self._toast_queue:
            if existing.isVisible(): y_offset += existing.height() + 8
        toast.move(self.width() - toast.width() - 20, y_offset)
        toast.show()
        self._toast_queue.append(toast)
        toast.closed.connect(lambda t=toast: self._remove_toast(t))
        # Slide in
        anim = QPropertyAnimation(toast, b"pos", self)
        anim.setDuration(300)
        anim.setStartValue(QPointF(self.width() + 10, y_offset))
        anim.setEndValue(QPointF(self.width() - toast.width() - 20, y_offset))
        anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        anim.start(QPropertyAnimation.DeletionPolicy.DeleteWhenStopped)

    def _remove_toast(self, toast):
        if toast in self._toast_queue: self._toast_queue.remove(toast)
        toast.deleteLater()

    def closeEvent(self, event):
        global RUNNING
        r = QMessageBox.question(self, "Exit", "Stop the IDS and exit?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if r == QMessageBox.StandardButton.Yes: RUNNING = False; save_state(); event.accept()
        else: event.ignore()


# =============================================================================
# Main
# =============================================================================
# =============================================================================
# Toast Notification Widget
# =============================================================================
class ToastWidget(QFrame):
    """Animated popup notification for security events."""
    closed = pyqtSignal()

    def __init__(self, level, category, message, parent=None):
        super().__init__(parent)
        self.setFixedSize(380, 80)
        self.setWindowFlags(Qt.WindowType.FramelessWindowHint)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, False)
        # Colors based on severity
        if level == "BLOCK":
            border_c = T['red']; icon = "🔴"; bg_accent = T['red']
        elif level == "ALERT":
            border_c = T['orange']; icon = "🟠"; bg_accent = T['orange']
        else:
            border_c = T['green']; icon = "🟢"; bg_accent = T['green']
        self.setStyleSheet(f"""
            ToastWidget {{
                background: {T['panel']};
                border: 1px solid {border_c};
                border-left: 4px solid {border_c};
                border-radius: 10px;
            }}
        """)
        shadow = QGraphicsDropShadowEffect(self)
        shadow.setColor(QColor(bg_accent)); shadow.setBlurRadius(20); shadow.setOffset(0,2)
        self.setGraphicsEffect(shadow)
        layout = QHBoxLayout(self); layout.setContentsMargins(12,6,12,6); layout.setSpacing(10)
        ic = QLabel(icon); ic.setFont(QFont("Segoe UI",16)); ic.setFixedWidth(28)
        ic.setStyleSheet("border:none;"); layout.addWidget(ic)
        info = QVBoxLayout(); info.setSpacing(1)
        cat_l = QLabel(f"[{category}]  {level}"); cat_l.setFont(QFont("Segoe UI",8,QFont.Weight.Bold))
        cat_l.setStyleSheet(f"color:{border_c};border:none;"); info.addWidget(cat_l)
        msg_l = QLabel(message[:80]); msg_l.setFont(QFont("Segoe UI",8))
        msg_l.setStyleSheet(f"color:{T['text']};border:none;"); msg_l.setWordWrap(True)
        info.addWidget(msg_l); layout.addLayout(info, 1)
        close_btn = QPushButton("✕"); close_btn.setFixedSize(22,22)
        close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        close_btn.setStyleSheet(f"""QPushButton{{background:transparent;color:{T['muted']};
            border:none;font-size:12px;border-radius:11px;}}
            QPushButton:hover{{background:{T['bg3']};color:{T['text']};}}""")
        close_btn.clicked.connect(self._dismiss); layout.addWidget(close_btn)
        # Auto-dismiss after 5s
        QTimer.singleShot(5000, self._dismiss)

    def _dismiss(self):
        if not self.isVisible(): return
        anim = QPropertyAnimation(self, b"windowOpacity", self)
        anim.setDuration(300); anim.setStartValue(1.0); anim.setEndValue(0.0)
        anim.finished.connect(lambda: (self.hide(), self.closed.emit()))
        anim.start(QPropertyAnimation.DeletionPolicy.DeleteWhenStopped)


def main():
    global NIDS_ENGINE, RUNNING, ALERT_BRIDGE
    load_state()
    if BLOCKED_IPS:
        for ip, v in list(BLOCKED_IPS.items()):
            BLOCKED_IPS.pop(ip); block_ip(ip, reason=v["reason"], rule_name=v.get("rule_name","Restored"))
    if HAS_ML:
        NIDS_ENGINE = ml_nids.NIDSEngine()
        if not NIDS_ENGINE.load_model(): threading.Thread(target=NIDS_ENGINE.train, daemon=True).start()
    threading.Thread(target=network_monitor_loop, daemon=True, name="NetMonitor").start()
    threading.Thread(target=hids_log_watcher, daemon=True, name="HIDSWatcher").start()
    threading.Thread(target=auto_unblock_loop, daemon=True, name="AutoUnblock").start()
    start_event_prevention()
    # Start File Integrity Monitor
    fim_observer = start_fim_prevention()
    # Create QApplication FIRST so Qt event loop exists for signals
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    pal = QPalette()
    pal.setColor(QPalette.ColorRole.Window, QColor(T['bg1']))
    pal.setColor(QPalette.ColorRole.WindowText, QColor(T['text']))
    pal.setColor(QPalette.ColorRole.Base, QColor(T['surface']))
    pal.setColor(QPalette.ColorRole.Text, QColor(T['text']))
    pal.setColor(QPalette.ColorRole.Button, QColor(T['bg3']))
    pal.setColor(QPalette.ColorRole.ButtonText, QColor(T['text']))
    pal.setColor(QPalette.ColorRole.Highlight, QColor(T['accent']))
    app.setPalette(pal)
    # Create alert bridge BEFORE window so ips_alert() can emit signals
    ALERT_BRIDGE = AlertSignalBridge()
    w = IDSMainWindow(); w.show()
    # NOW fire the startup alert — window exists, bridge connected, toast will show
    ips_alert("INFO", "System", "SENTINEL Dashboard V2 started.")
    code = app.exec(); RUNNING = False; save_state(); sys.exit(code)

if __name__ == "__main__":
    main()
