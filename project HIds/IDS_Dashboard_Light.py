"""
=============================================================================
  HIDS Dashboard — Light Theme (PyQt6)
  Enterprise-grade, NASA mission-control style
  pip install PyQt6 pyqtgraph psutil pywin32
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
    QSize, QRectF, QPointF, QParallelAnimationGroup, pyqtProperty, QObject
)
from PyQt6.QtGui import (
    QFont, QColor, QPainter, QPen, QBrush, QLinearGradient,
    QRadialGradient, QPainterPath, QIcon, QPalette
)
import pyqtgraph as pg
import psutil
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

# === COLOR SYSTEM — Light Enterprise ===
C_BG1       = "#F8FAFC"
C_BG2       = "#EEF2F7"
C_WHITE     = "#FFFFFF"
C_PANEL     = "#FFFFFF"
C_SIDEBAR   = "#F3F4F6"
C_SIDEBAR_HV= "#FFF7ED"
C_ACCENT    = "#FF8C42"
C_ACCENT_HV = "#FFA94D"
C_ACCENT_DK = "#E07030"
C_TEXT      = "#1F2937"
C_TEXT2     = "#6B7280"
C_MUTED     = "#9CA3AF"
C_BORDER    = "#E5E7EB"
C_GREEN     = "#16A34A"
C_ORANGE    = "#F59E0B"
C_RED       = "#DC2626"
C_LOG_BG    = "#F9FAFB"
C_GRAPH_BG  = "#FFFFFF"

# === IPS State (identical backend) ===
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

def setup_logging():
    IPS_DIR.mkdir(parents=True, exist_ok=True)
    QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("IDS_Light")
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


# ═══════════════════════════════════════════════════════════════════════════
#                    UI COMPONENTS — Light Theme
# ═══════════════════════════════════════════════════════════════════════════

class SubtleSpaceWidget(QWidget):
    """Very faint cosmic dust overlay at ~6% opacity"""
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        self.dots = [{'x': random.random(), 'y': random.random(),
                      'r': random.uniform(0.3, 1.0), 'a': random.uniform(0.03, 0.07),
                      'ts': random.uniform(0.003, 0.008), 'td': random.choice([-1,1]),
                      'd': random.uniform(0.00002, 0.00006)}
                     for _ in range(60)]
        self.orbits = [(random.uniform(0.3,0.7), random.uniform(0.3,0.7),
                        random.uniform(80,200)) for _ in range(3)]
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._tick)
        self.timer.start(60)

    def _tick(self):
        for d in self.dots:
            d['x'] += d['d']
            if d['x'] > 1.02: d['x'] = -0.02
            d['a'] += d['ts'] * d['td']
            if d['a'] > 0.08: d['td'] = -1
            elif d['a'] < 0.02: d['td'] = 1
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        for d in self.dots:
            c = QColor(180, 180, 200)
            c.setAlphaF(max(0.0, min(1.0, d['a'])))
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QBrush(c))
            p.drawEllipse(QPointF(d['x']*w, d['y']*h), d['r'], d['r'])
        for ox, oy, r in self.orbits:
            pen = QPen(QColor(200, 200, 210, 12))
            pen.setWidthF(0.5)
            p.setPen(pen)
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawEllipse(QPointF(ox*w, oy*h), r, r)
        p.end()


class CleanGauge(QWidget):
    """Clean circular gauge with thin orange arc + slow rotating accent"""
    def __init__(self, label="", value=0, max_val=100, parent=None):
        super().__init__(parent)
        self.label = label; self.value = value; self.max_val = max_val
        self._angle = random.uniform(0, 360)
        self.setFixedSize(130, 150)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._rot)
        self.timer.start(45)

    def _rot(self):
        self._angle = (self._angle + 0.2) % 360
        self.update()

    def set_value(self, v): self.value = min(v, self.max_val); self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        cx, cy, r = 65, 60, 42
        # Track
        pen_t = QPen(QColor(C_BORDER)); pen_t.setWidth(4); pen_t.setCapStyle(Qt.PenCapStyle.RoundCap)
        p.setPen(pen_t); p.drawArc(cx-r, cy-r, 2*r, 2*r, 225*16, -270*16)
        # Value arc
        ratio = self.value / self.max_val if self.max_val else 0
        span = int(-270 * 16 * ratio)
        pen_v = QPen(QColor(C_ACCENT)); pen_v.setWidth(4); pen_v.setCapStyle(Qt.PenCapStyle.RoundCap)
        p.setPen(pen_v)
        if span: p.drawArc(cx-r, cy-r, 2*r, 2*r, 225*16, span)
        # Rotating accent dot
        a = math.radians(self._angle)
        dx = cx + (r+6) * math.cos(a); dy = cy - (r+6) * math.sin(a)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QBrush(QColor(C_ACCENT)))
        p.drawEllipse(QPointF(dx, dy), 2, 2)
        # Value
        p.setPen(QColor(C_TEXT)); p.setFont(QFont("Segoe UI", 14, QFont.Weight.Bold))
        p.drawText(QRectF(cx-r, cy-14, 2*r, 28), Qt.AlignmentFlag.AlignCenter, f"{int(self.value)}%")
        # Label
        p.setPen(QColor(C_TEXT2)); p.setFont(QFont("Segoe UI", 7, QFont.Weight.Bold))
        p.drawText(QRectF(0, 115, 130, 18), Qt.AlignmentFlag.AlignCenter, self.label)
        p.end()


class SystemRingWidget(QWidget):
    """Clean circular status ring — mission control style"""
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedSize(200, 200)
        self._angle = 0; self._threat = 0.0
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._tick)
        self.timer.start(40)

    def set_threat_level(self, t): self._threat = max(0.0, min(1.0, t))

    def _tick(self):
        self._angle = (self._angle + 0.4) % 360
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        cx, cy = 100, 100
        color = QColor(C_RED) if self._threat > 0.7 else (QColor(C_ORANGE) if self._threat > 0.4 else QColor(C_ACCENT))
        status = "THREAT DETECTED" if self._threat > 0.7 else ("ELEVATED" if self._threat > 0.4 else "MONITORING")
        # Outer ring
        pen = QPen(QColor(C_BORDER)); pen.setWidthF(2)
        p.setPen(pen); p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawEllipse(QPointF(cx, cy), 80, 80)
        # Rotating arc segments
        for i in range(3):
            a = self._angle + i * 120
            c = QColor(color); c.setAlpha(80 + i*20)
            ap = QPen(c); ap.setWidthF(2.5); ap.setCapStyle(Qt.PenCapStyle.RoundCap)
            p.setPen(ap); p.drawArc(cx-75, cy-75, 150, 150, int(a*16), int(40*16))
        # Inner ring
        pen2 = QPen(QColor(C_BORDER)); pen2.setWidthF(1)
        p.setPen(pen2); p.drawEllipse(QPointF(cx, cy), 50, 50)
        # Inner fill
        ig = QRadialGradient(QPointF(cx, cy), 49)
        fc = QColor(color); fc.setAlpha(15)
        ig.setColorAt(0, fc); ig.setColorAt(1, QColor(C_WHITE))
        p.setPen(Qt.PenStyle.NoPen); p.setBrush(QBrush(ig))
        p.drawEllipse(QPointF(cx, cy), 49, 49)
        # Text
        p.setPen(QColor(C_TEXT2)); p.setFont(QFont("Segoe UI", 7, QFont.Weight.Bold))
        p.drawText(QRectF(cx-40, cy-14, 80, 14), Qt.AlignmentFlag.AlignCenter, "SYSTEM")
        p.setPen(color); p.setFont(QFont("Segoe UI", 7, QFont.Weight.Bold))
        p.drawText(QRectF(cx-40, cy+2, 80, 14), Qt.AlignmentFlag.AlignCenter, status)
        p.end()


class LightCard(QFrame):
    """White card with soft shadow + hover orange glow"""
    def __init__(self, parent=None):
        super().__init__(parent)
        self._base = f"QFrame{{background:{C_WHITE};border:1px solid {C_BORDER};border-radius:14px;}}"
        self._hover = f"QFrame{{background:{C_WHITE};border:1px solid {C_ACCENT};border-radius:14px;}}"
        self.setStyleSheet(self._base)
        sh = QGraphicsDropShadowEffect(self)
        sh.setColor(QColor(0,0,0,18)); sh.setBlurRadius(12); sh.setOffset(0,2)
        self.setGraphicsEffect(sh)

    def enterEvent(self, e):
        self.setStyleSheet(self._hover)
        sh = QGraphicsDropShadowEffect(self)
        sh.setColor(QColor(C_ACCENT)); sh.setBlurRadius(18); sh.setOffset(0,2)
        self.setGraphicsEffect(sh)

    def leaveEvent(self, e):
        self.setStyleSheet(self._base)
        sh = QGraphicsDropShadowEffect(self)
        sh.setColor(QColor(0,0,0,18)); sh.setBlurRadius(12); sh.setOffset(0,2)
        self.setGraphicsEffect(sh)


class OrangeButton(QPushButton):
    def __init__(self, text, parent=None):
        super().__init__(text, parent)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFont(QFont("Segoe UI", 9, QFont.Weight.Bold))
        self.setFixedHeight(34)
        self.setStyleSheet(f"""
            QPushButton{{background:{C_ACCENT};color:white;border:none;border-radius:8px;padding:0 18px;}}
            QPushButton:hover{{background:{C_ACCENT_DK};}}
            QPushButton:pressed{{background:#C05820;padding-top:2px;}}
        """)


class FadingStack(QStackedWidget):
    def setCurrentIndex(self, idx):
        if idx == self.currentIndex(): return
        nw = self.widget(idx)
        if nw:
            eff = QGraphicsOpacityEffect(nw); nw.setGraphicsEffect(eff)
            anim = QPropertyAnimation(eff, b"opacity", self)
            anim.setDuration(200); anim.setStartValue(0.0); anim.setEndValue(1.0)
            anim.setEasingCurve(QEasingCurve.Type.InOutQuad)
            super().setCurrentIndex(idx)
            anim.start(QPropertyAnimation.DeletionPolicy.DeleteWhenStopped)
        else: super().setCurrentIndex(idx)


class SidebarBtn(QPushButton):
    def __init__(self, icon, text, parent=None):
        super().__init__(f"  {icon}   {text}", parent)
        self.setCheckable(True); self.setFixedHeight(44)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFont(QFont("Segoe UI", 10)); self._set(False)

    def _set(self, active):
        if active:
            self.setStyleSheet(f"""QPushButton{{background:{C_SIDEBAR_HV};color:{C_ACCENT};
                border:none;border-left:3px solid {C_ACCENT};border-radius:0;text-align:left;padding-left:14px;font-weight:bold;}}""")
        else:
            self.setStyleSheet(f"""QPushButton{{background:transparent;color:{C_TEXT2};
                border:none;border-left:3px solid transparent;border-radius:0;text-align:left;padding-left:14px;}}
                QPushButton:hover{{background:{C_SIDEBAR_HV};color:{C_TEXT};}}""")

    def setChecked(self, c): super().setChecked(c); self._set(c)


class LightSidebar(QWidget):
    page_changed = pyqtSignal(int)
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedWidth(210)
        self.setStyleSheet(f"background:{C_SIDEBAR};border-right:1px solid {C_BORDER};")
        ly = QVBoxLayout(self); ly.setContentsMargins(0,16,0,16); ly.setSpacing(2)
        lf = QWidget(); lf.setStyleSheet("border:none;")
        ll = QVBoxLayout(lf); ll.setContentsMargins(18,8,18,16)
        lg = QLabel("🛡️  HIDS"); lg.setFont(QFont("Segoe UI",15,QFont.Weight.Bold))
        lg.setStyleSheet(f"color:{C_ACCENT};border:none;"); ll.addWidget(lg)
        sb = QLabel("Security Dashboard"); sb.setFont(QFont("Segoe UI",7))
        sb.setStyleSheet(f"color:{C_MUTED};border:none;"); ll.addWidget(sb)
        ly.addWidget(lf)
        sep = QFrame(); sep.setFixedHeight(1); sep.setStyleSheet(f"background:{C_BORDER};border:none;")
        ly.addWidget(sep); ly.addSpacing(8)
        items = [("📊","Dashboard"),("📋","Live Logs"),("📈","Threat Analysis"),
                 ("🔔","Alerts"),("💻","System Monitor"),("⚙️","Settings")]
        self.buttons = []
        for i,(ic,tx) in enumerate(items):
            b = SidebarBtn(ic,tx); b.clicked.connect(lambda _,idx=i: self._click(idx))
            ly.addWidget(b); self.buttons.append(b)
        ly.addStretch()
        v = QLabel("v2.0  ·  Light Theme"); v.setFont(QFont("Segoe UI",7))
        v.setStyleSheet(f"color:{C_MUTED};border:none;"); v.setAlignment(Qt.AlignmentFlag.AlignCenter)
        ly.addWidget(v); self._click(0)

    def _click(self, idx):
        for i,b in enumerate(self.buttons): b.setChecked(i==idx)
        self.page_changed.emit(idx)


# ═══════════════════════════════════════════════════════════════════════════
#                           PAGES
# ═══════════════════════════════════════════════════════════════════════════

class DashboardPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setStyleSheet("background:transparent;")
        ly = QVBoxLayout(self); ly.setContentsMargins(24,12,24,12); ly.setSpacing(12)
        top = QHBoxLayout(); top.setSpacing(16)
        self.core = SystemRingWidget()
        top.addWidget(self.core, alignment=Qt.AlignmentFlag.AlignCenter)
        cg = QGridLayout(); cg.setSpacing(10)
        self.c_ips = self._card("BLOCKED IPs","0",C_RED,"⬡")
        self.c_usr = self._card("BLOCKED USERS","0",C_ORANGE,"◉")
        self.c_alt = self._card("TOTAL ALERTS","0",C_ACCENT,"⚠")
        self.c_rul = self._card("ACTIVE RULES","4",C_GREEN,"◆")
        self.c_ml  = self._card("ML ENGINE","ON" if HAS_ML else "OFF",C_GREEN if HAS_ML else C_RED,"★")
        for i,(f,_) in enumerate([self.c_ips,self.c_usr,self.c_alt,self.c_rul,self.c_ml]):
            cg.addWidget(f, i//3, i%3)
        top.addLayout(cg,1); ly.addLayout(top)
        h = QLabel("⬣  LIVE ALERT FEED"); h.setFont(QFont("Segoe UI",9,QFont.Weight.Bold))
        h.setStyleSheet(f"color:{C_TEXT2};"); ly.addWidget(h)
        self.feed = QPlainTextEdit(); self.feed.setReadOnly(True)
        self.feed.setFont(QFont("Consolas",9))
        self.feed.setStyleSheet(f"QPlainTextEdit{{background:{C_LOG_BG};color:{C_TEXT2};border:1px solid {C_BORDER};border-left:3px solid {C_ACCENT};border-radius:8px;padding:8px;}}")
        ly.addWidget(self.feed,1)

    def _card(self, label, val, color, icon):
        f = LightCard(); f.setMinimumHeight(80); f.setMinimumWidth(140)
        vl = QVBoxLayout(f); vl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        vl.setSpacing(1); vl.setContentsMargins(8,8,8,8)
        ic = QLabel(icon); ic.setFont(QFont("Segoe UI",13))
        ic.setStyleSheet(f"color:{color};border:none;"); ic.setAlignment(Qt.AlignmentFlag.AlignCenter); vl.addWidget(ic)
        v = QLabel(val); v.setFont(QFont("Segoe UI",20,QFont.Weight.Bold))
        v.setStyleSheet(f"color:{color};border:none;"); v.setAlignment(Qt.AlignmentFlag.AlignCenter); vl.addWidget(v)
        lb = QLabel(label); lb.setFont(QFont("Segoe UI",7,QFont.Weight.Bold))
        lb.setStyleSheet(f"color:{C_MUTED};border:none;"); lb.setAlignment(Qt.AlignmentFlag.AlignCenter); vl.addWidget(lb)
        return (f,v)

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


class LiveLogsPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setStyleSheet("background:transparent;")
        ly = QVBoxLayout(self); ly.setContentsMargins(24,12,24,12); ly.setSpacing(10)
        tb = QHBoxLayout()
        h = QLabel("📋  LIVE LOG STREAM"); h.setFont(QFont("Segoe UI",11,QFont.Weight.Bold))
        h.setStyleSheet(f"color:{C_TEXT};"); tb.addWidget(h); tb.addStretch()
        self.br = OrangeButton("↻ Refresh"); self.bc = OrangeButton("✕ Clear")
        self.bc.setStyleSheet(f"QPushButton{{background:{C_RED};color:white;border:none;border-radius:8px;padding:0 18px;}}QPushButton:hover{{background:#B91C1C;}}")
        self.br.clicked.connect(self._load); self.bc.clicked.connect(self._clear)
        tb.addWidget(self.br); tb.addWidget(self.bc); ly.addLayout(tb)
        self.log = QPlainTextEdit(); self.log.setReadOnly(True)
        self.log.setFont(QFont("Consolas",9))
        self.log.setStyleSheet(f"QPlainTextEdit{{background:{C_LOG_BG};color:{C_TEXT2};border:1px solid {C_BORDER};border-left:3px solid {C_ACCENT};border-radius:8px;padding:10px;}}")
        ly.addWidget(self.log,1); self._load()

    def _load(self):
        self.log.clear()
        try:
            with open(IPS_LOG_FILE,"r",encoding="utf-8",errors="ignore") as f: lines=f.readlines()
            self.log.setPlainText("".join(lines[-300:]))
            sb=self.log.verticalScrollBar(); sb.setValue(sb.maximum())
        except FileNotFoundError: self.log.setPlainText("Awaiting log data...\n")

    def _clear(self):
        if QMessageBox.question(self,"Clear","Clear the IPS log?")==QMessageBox.StandardButton.Yes:
            try: open(IPS_LOG_FILE,"w").close(); self._load()
            except Exception as e: QMessageBox.critical(self,"Error",str(e))

    def refresh(self): self._load()


class ThreatAnalysisPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setStyleSheet("background:transparent;")
        ly = QVBoxLayout(self); ly.setContentsMargins(24,12,24,12); ly.setSpacing(10)
        h = QLabel("📈  ANOMALY SCORE — REAL-TIME"); h.setFont(QFont("Segoe UI",11,QFont.Weight.Bold))
        h.setStyleSheet(f"color:{C_TEXT};"); ly.addWidget(h)
        pg.setConfigOptions(antialias=True)
        self.pw = pg.PlotWidget()
        self.pw.setBackground(C_GRAPH_BG)
        self.pw.setStyleSheet(f"border:1px solid {C_BORDER};border-radius:8px;")
        self.pw.showGrid(x=True,y=True,alpha=0.08)
        self.pw.setLabel("left","Score",color=C_TEXT2,**{"font-size":"9pt"})
        self.pw.setLabel("bottom","Samples",color=C_TEXT2,**{"font-size":"9pt"})
        self.pw.setYRange(0,1.0)
        for ax in ["left","bottom"]:
            self.pw.getAxis(ax).setPen(pg.mkPen(color=C_BORDER))
            self.pw.getAxis(ax).setTextPen(pg.mkPen(color=C_TEXT2))
        self.curve = self.pw.plot(pen=pg.mkPen(color=C_ACCENT,width=2))
        self.zero_curve = self.pw.plot(pen=pg.mkPen(color=(0,0,0,0)))
        self.fill = None
        self.thr = pg.InfiniteLine(pos=CONFIG["network_ml_threshold"],angle=0,
            pen=pg.mkPen(color=C_RED,width=1,style=Qt.PenStyle.DashLine))
        self.pw.addItem(self.thr); ly.addWidget(self.pw,1)
        info = LightCard()
        il = QHBoxLayout(info); il.setContentsMargins(16,8,16,8)
        self.lp = QLabel("Peak: 0.00"); self.la = QLabel("Avg: 0.00"); self.ln = QLabel("Samples: 0")
        self.ls = QLabel("● NORMAL"); self.ls.setStyleSheet(f"color:{C_GREEN};border:none;")
        for l in [self.lp,self.la,self.ln]:
            l.setFont(QFont("Consolas",10)); l.setStyleSheet(f"color:{C_TEXT2};border:none;"); il.addWidget(l)
        self.ls.setFont(QFont("Segoe UI",10,QFont.Weight.Bold)); il.addStretch(); il.addWidget(self.ls)
        ly.addWidget(info)
        if not HAS_ML:
            self._dt = QTimer(self); self._dt.timeout.connect(self._demo); self._dt.start(2000)

    def _demo(self):
        s = random.uniform(0.05,0.4)
        if random.random() < 0.08: s = random.uniform(0.7,0.95)
        with STATE_LOCK: ANOMALY_HISTORY.append(s); ANOMALY_TIMES.append(datetime.now())

    def refresh(self):
        with STATE_LOCK: data = list(ANOMALY_HISTORY)
        if data:
            self.curve.setData(data); self.zero_curve.setData([0]*len(data))
            fc = QColor(C_ACCENT); fc.setAlpha(30)
            if self.fill is None:
                self.fill = pg.FillBetweenItem(self.zero_curve,self.curve,brush=pg.mkBrush(fc))
                self.pw.addItem(self.fill)
            else: self.fill.setCurves(self.zero_curve,self.curve); self.fill.setBrush(pg.mkBrush(fc))
            pk = max(data)
            self.lp.setText(f"Peak: {pk:.2f}"); self.la.setText(f"Avg: {sum(data)/len(data):.2f}")
            self.ln.setText(f"Samples: {len(data)}")
            if pk > CONFIG["network_ml_threshold"]:
                self.ls.setText("● THREAT"); self.ls.setStyleSheet(f"color:{C_RED};border:none;")
            elif pk > 0.5:
                self.ls.setText("● ELEVATED"); self.ls.setStyleSheet(f"color:{C_ORANGE};border:none;")
            else:
                self.ls.setText("● NORMAL"); self.ls.setStyleSheet(f"color:{C_GREEN};border:none;")
        self.thr.setValue(CONFIG["network_ml_threshold"])


class AlertsPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setStyleSheet("background:transparent;")
        ly = QVBoxLayout(self); ly.setContentsMargins(24,12,24,12); ly.setSpacing(10)
        h = QLabel("🔔  SECURITY ALERTS"); h.setFont(QFont("Segoe UI",11,QFont.Weight.Bold))
        h.setStyleSheet(f"color:{C_TEXT};"); ly.addWidget(h)
        sc = QScrollArea(); sc.setWidgetResizable(True)
        sc.setStyleSheet(f"QScrollArea{{background:transparent;border:none;}}QScrollBar:vertical{{background:{C_BG2};width:8px;border-radius:4px;}}QScrollBar::handle:vertical{{background:{C_BORDER};border-radius:4px;min-height:30px;}}")
        self.cw = QWidget(); self.cw.setStyleSheet("background:transparent;")
        self.cl = QVBoxLayout(self.cw); self.cl.setContentsMargins(0,0,0,0); self.cl.setSpacing(6)
        self.cl.addStretch(); sc.setWidget(self.cw); ly.addWidget(sc,1)

    def _card(self, a):
        lvl = a["level"]
        bc = C_RED if lvl=="BLOCK" else (C_ORANGE if lvl=="ALERT" else C_GREEN)
        icon = "🔴" if lvl=="BLOCK" else ("🟠" if lvl=="ALERT" else "🟢")
        card = QFrame()
        card.setStyleSheet(f"QFrame{{background:{C_WHITE};border:1px solid {bc};border-radius:10px;}}")
        if lvl == "BLOCK":
            sh = QGraphicsDropShadowEffect(card); sh.setColor(QColor(C_RED)); sh.setBlurRadius(10); sh.setOffset(0,0)
            card.setGraphicsEffect(sh)
        cl = QHBoxLayout(card); cl.setContentsMargins(12,6,12,6); cl.setSpacing(10)
        ic = QLabel(icon); ic.setFont(QFont("Segoe UI",12)); ic.setFixedWidth(26); ic.setStyleSheet("border:none;"); cl.addWidget(ic)
        info = QVBoxLayout(); info.setSpacing(1)
        msg = QLabel(f"[{a['category']}]  {a['message']}"); msg.setFont(QFont("Segoe UI",9))
        msg.setStyleSheet(f"color:{C_TEXT};border:none;"); msg.setWordWrap(True)
        ts = QLabel(a["time"]); ts.setFont(QFont("Consolas",7)); ts.setStyleSheet(f"color:{C_MUTED};border:none;")
        info.addWidget(msg); info.addWidget(ts); cl.addLayout(info,1)
        badge = QLabel(lvl); badge.setFont(QFont("Segoe UI",7,QFont.Weight.Bold))
        badge.setAlignment(Qt.AlignmentFlag.AlignCenter); badge.setFixedSize(55,22)
        badge.setStyleSheet(f"background:{bc};color:white;border-radius:4px;border:none;"); cl.addWidget(badge)
        return card

    def refresh(self):
        while self.cl.count() > 1:
            item = self.cl.takeAt(0)
            if item.widget(): item.widget().deleteLater()
        with STATE_LOCK: alerts = list(LIVE_ALERTS)[:50]
        for a in alerts: self.cl.insertWidget(self.cl.count()-1, self._card(a))


class SystemMonitorPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setStyleSheet("background:transparent;")
        ly = QVBoxLayout(self); ly.setContentsMargins(24,12,24,12); ly.setSpacing(14)
        h = QLabel("💻  SYSTEM MONITOR"); h.setFont(QFont("Segoe UI",11,QFont.Weight.Bold))
        h.setStyleSheet(f"color:{C_TEXT};"); ly.addWidget(h)
        gp = LightCard()
        gl = QHBoxLayout(gp); gl.setSpacing(16); gl.setContentsMargins(16,10,16,10)
        self.cpu = CleanGauge("CPU USAGE"); self.mem = CleanGauge("MEMORY")
        self.net = CleanGauge("NETWORK"); self.disk = CleanGauge("DISK")
        for g in [self.cpu,self.mem,self.net,self.disk]:
            gl.addWidget(g, alignment=Qt.AlignmentFlag.AlignCenter)
        ly.addWidget(gp)
        det = LightCard()
        dl = QGridLayout(det); dl.setContentsMargins(20,14,20,14); dl.setSpacing(8)
        self.dets = {}
        for i,(n,v) in enumerate([("CPU Cores","—"),("CPU Freq","—"),("Total RAM","—"),
                ("Used RAM","—"),("Net Sent","—"),("Net Recv","—"),("Processes","—"),("Boot Time","—"),("Events","—")]):
            r,c = divmod(i,3)
            nl = QLabel(n); nl.setFont(QFont("Segoe UI",8,QFont.Weight.Bold)); nl.setStyleSheet(f"color:{C_MUTED};border:none;")
            vl = QLabel(v); vl.setFont(QFont("Consolas",10)); vl.setStyleSheet(f"color:{C_TEXT};border:none;")
            self.dets[n] = vl
            s = QVBoxLayout(); s.setSpacing(1); s.addWidget(nl); s.addWidget(vl); dl.addLayout(s,r,c)
        ly.addWidget(det); ly.addStretch()

    def refresh(self):
        c = psutil.cpu_percent(interval=0); m = psutil.virtual_memory()
        n = psutil.net_io_counters(); d = psutil.disk_usage("/")
        self.cpu.set_value(c); self.mem.set_value(m.percent); self.disk.set_value(d.percent)
        self.net.set_value(min(100,(n.bytes_sent+n.bytes_recv)/(1024*1024*100)))
        def fb(b):
            for u in ["B","KB","MB","GB","TB"]:
                if b < 1024: return f"{b:.1f} {u}"
                b /= 1024
            return f"{b:.1f} PB"
        self.dets["CPU Cores"].setText(str(psutil.cpu_count()))
        try:
            f = psutil.cpu_freq(); self.dets["CPU Freq"].setText(f"{f.current:.0f} MHz" if f else "—")
        except: self.dets["CPU Freq"].setText("—")
        self.dets["Total RAM"].setText(fb(m.total)); self.dets["Used RAM"].setText(fb(m.used))
        self.dets["Net Sent"].setText(fb(n.bytes_sent)); self.dets["Net Recv"].setText(fb(n.bytes_recv))
        self.dets["Processes"].setText(str(len(psutil.pids())))
        with STATE_LOCK: self.dets["Events"].setText(str(len(LIVE_ALERTS)))


class SettingsPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setStyleSheet("background:transparent;")
        ly = QVBoxLayout(self); ly.setContentsMargins(24,12,24,12); ly.setSpacing(10)
        h = QLabel("⚙️  SETTINGS"); h.setFont(QFont("Segoe UI",11,QFont.Weight.Bold))
        h.setStyleSheet(f"color:{C_TEXT};"); ly.addWidget(h)
        sc = QScrollArea(); sc.setWidgetResizable(True); sc.setStyleSheet("QScrollArea{background:transparent;border:none;}")
        ct = QWidget(); ct.setStyleSheet("background:transparent;")
        cl = QVBoxLayout(ct); cl.setSpacing(8)
        cl.addWidget(self._sec("PREVENTION RULES"))
        rules = {"brute_force":("⚡ Brute-Force","Locks accounts after failures.",C_RED),
                 "network_ml":("🌐 Network ML","Blocks high-anomaly IPs.",C_ACCENT),
                 "file_integrity":("📁 File Integrity","Quarantines suspicious files.",C_ORANGE),
                 "priv_esc":("🛡️ Privilege Escalation","Alerts on Event 4672.",C_GREEN)}
        self.rc = {}
        for k,(t,d,co) in rules.items():
            card = LightCard()
            card.setStyleSheet(f"QFrame{{background:{C_WHITE};border:1px solid {C_BORDER};border-left:4px solid {co};border-radius:10px;}}")
            rl = QHBoxLayout(card); rl.setContentsMargins(14,8,14,8)
            il = QVBoxLayout()
            tl = QLabel(t); tl.setFont(QFont("Segoe UI",10,QFont.Weight.Bold)); tl.setStyleSheet(f"color:{C_TEXT};border:none;")
            dl = QLabel(d); dl.setFont(QFont("Segoe UI",8)); dl.setStyleSheet(f"color:{C_MUTED};border:none;")
            il.addWidget(tl); il.addWidget(dl); rl.addLayout(il,1)
            cb = QCheckBox(); cb.setChecked(ACTIVE_RULES.get(k,True))
            cb.setStyleSheet(f"QCheckBox::indicator{{width:20px;height:20px;}}QCheckBox::indicator:checked{{background:{C_ACCENT};border:2px solid {C_ACCENT_DK};border-radius:4px;}}QCheckBox::indicator:unchecked{{background:{C_BG2};border:2px solid {C_BORDER};border-radius:4px;}}")
            cb.stateChanged.connect(lambda s,key=k: self._rule(key,s))
            rl.addWidget(cb); self.rc[k] = cb; cl.addWidget(card)
        cl.addWidget(self._sec("THRESHOLDS"))
        cfgs = [("brute_force_threshold","Failed logins before block","int"),
                ("brute_force_window_mins","Window (mins)","int"),
                ("network_ml_threshold","ML threshold (0–1)","float"),
                ("network_scan_interval","Scan interval (sec)","int"),
                ("auto_unblock_hours","Auto-unblock hours (0=off)","int")]
        self.ci = {}
        for k,lb,tp in cfgs:
            card = LightCard()
            rl = QHBoxLayout(card); rl.setContentsMargins(14,6,14,6)
            l = QLabel(lb); l.setFont(QFont("Segoe UI",9)); l.setStyleSheet(f"color:{C_TEXT};border:none;"); rl.addWidget(l,1)
            inp = QLineEdit(str(CONFIG.get(k,""))); inp.setFont(QFont("Consolas",10)); inp.setFixedWidth(90)
            inp.setStyleSheet(f"QLineEdit{{background:{C_BG2};color:{C_TEXT};border:1px solid {C_BORDER};border-radius:4px;padding:4px 8px;}}QLineEdit:focus{{border-color:{C_ACCENT};}}")
            rl.addWidget(inp); self.ci[k] = (inp,tp); cl.addWidget(card)
        sv = OrangeButton("💾  Save Configuration"); sv.setFixedHeight(38)
        sv.clicked.connect(self._save); cl.addWidget(sv); cl.addStretch()
        sc.setWidget(ct); ly.addWidget(sc,1)

    def _sec(self, t):
        l = QLabel(t); l.setFont(QFont("Segoe UI",9,QFont.Weight.Bold)); l.setStyleSheet(f"color:{C_TEXT2};"); return l

    def _rule(self, k, s): ACTIVE_RULES[k] = bool(s); save_state()

    def _save(self):
        for k,(inp,tp) in self.ci.items():
            try:
                if tp=="int": CONFIG[k] = int(inp.text())
                elif tp=="float": CONFIG[k] = float(inp.text())
            except ValueError: QMessageBox.warning(self,"Invalid",f"Bad value for '{k}'"); return
        save_state(); QMessageBox.information(self,"Saved","Configuration saved.")


# ═══════════════════════════════════════════════════════════════════════════
#                         MAIN WINDOW
# ═══════════════════════════════════════════════════════════════════════════
class LightMainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Host-Based Intrusion Detection System")
        self.setMinimumSize(1200,750); self.resize(1440,870)
        self.setStyleSheet(f"QMainWindow{{background:qlineargradient(x1:0,y1:0,x2:0,y2:1,stop:0 {C_BG1},stop:1 {C_BG2});}}")
        cw = QWidget(); self.setCentralWidget(cw)
        root = QVBoxLayout(cw); root.setContentsMargins(0,0,0,0); root.setSpacing(0)
        # Top bar
        topbar = QFrame(); topbar.setFixedHeight(52)
        topbar.setStyleSheet(f"QFrame{{background:{C_WHITE};border-bottom:2px solid {C_ACCENT};}}")
        tb = QHBoxLayout(topbar); tb.setContentsMargins(18,0,18,0)
        title = QLabel("🛡️  Host-Based Intrusion Detection System")
        title.setFont(QFont("Segoe UI",12,QFont.Weight.Bold)); title.setStyleSheet(f"color:{C_TEXT};border:none;")
        tb.addWidget(title); tb.addStretch()
        self.dot = QLabel("●"); self.dot.setFont(QFont("Segoe UI",11))
        self.dot.setStyleSheet(f"color:{C_ACCENT};border:none;"); tb.addWidget(self.dot)
        self.slbl = QLabel("LIVE"); self.slbl.setFont(QFont("Segoe UI",9,QFont.Weight.Bold))
        self.slbl.setStyleSheet(f"color:{C_ACCENT};border:none;margin-right:18px;"); tb.addWidget(self.slbl)
        self.albl = QLabel(""); self.albl.setFont(QFont("Segoe UI",8,QFont.Weight.Bold))
        self.albl.setStyleSheet(f"color:{C_TEXT2};border:none;margin-right:14px;"); tb.addWidget(self.albl)
        self.clk = QLabel(""); self.clk.setFont(QFont("Consolas",10))
        self.clk.setStyleSheet(f"color:{C_MUTED};border:none;"); tb.addWidget(self.clk)
        root.addWidget(topbar)
        # Body
        body = QHBoxLayout(); body.setContentsMargins(0,0,0,0); body.setSpacing(0)
        self.sidebar = LightSidebar(); body.addWidget(self.sidebar)
        content = QWidget(); content.setStyleSheet("background:transparent;")
        cl = QVBoxLayout(content); cl.setContentsMargins(0,0,0,0)
        self.space = SubtleSpaceWidget(content)
        self.stack = FadingStack(content); self.stack.setStyleSheet("background:transparent;")
        cl.addWidget(self.stack)
        self.p0 = DashboardPage(); self.p1 = LiveLogsPage()
        self.p2 = ThreatAnalysisPage(); self.p3 = AlertsPage()
        self.p4 = SystemMonitorPage(); self.p5 = SettingsPage()
        for p in [self.p0,self.p1,self.p2,self.p3,self.p4,self.p5]: self.stack.addWidget(p)
        body.addWidget(content,1); root.addLayout(body,1)
        self.sidebar.page_changed.connect(self.stack.setCurrentIndex)
        # Timers
        self.rt = QTimer(self); self.rt.timeout.connect(self._refresh); self.rt.start(1500)
        self.ct = QTimer(self); self.ct.timeout.connect(self._clock); self.ct.start(1000)
        self._don = True
        self.dt = QTimer(self); self.dt.timeout.connect(self._blink); self.dt.start(1200)
        self._clock(); self._admin()

    def resizeEvent(self, e):
        super().resizeEvent(e)
        if hasattr(self,'space'): self.space.setGeometry(self.stack.geometry())

    def _clock(self): self.clk.setText(datetime.now().strftime("%Y-%m-%d  %H:%M:%S"))

    def _admin(self):
        try: adm = bool(ctypes.windll.shell32.IsUserAnAdmin())
        except: adm = False
        self.albl.setText("◆ ADMINISTRATOR" if adm else "⚠ LIMITED")
        self.albl.setStyleSheet(f"color:{C_GREEN if adm else C_ORANGE};border:none;margin-right:14px;")

    def _blink(self):
        self._don = not self._don
        self.dot.setStyleSheet(f"color:{C_ACCENT if self._don else C_BG1};border:none;")

    def _refresh(self):
        idx = self.stack.currentIndex()
        pages = [self.p0,self.p1,self.p2,self.p3,self.p4]
        if idx < len(pages): pages[idx].refresh()

    def closeEvent(self, e):
        global RUNNING
        r = QMessageBox.question(self,"Exit","Stop the IDS and exit?",
            QMessageBox.StandardButton.Yes|QMessageBox.StandardButton.No)
        if r == QMessageBox.StandardButton.Yes: RUNNING=False; save_state(); e.accept()
        else: e.ignore()


def main():
    global NIDS_ENGINE, RUNNING
    load_state()
    if BLOCKED_IPS:
        for ip,v in list(BLOCKED_IPS.items()):
            BLOCKED_IPS.pop(ip); block_ip(ip,reason=v["reason"],rule_name=v.get("rule_name","Restored"))
    if HAS_ML:
        NIDS_ENGINE = ml_nids.NIDSEngine()
        if not NIDS_ENGINE.load_model(): threading.Thread(target=NIDS_ENGINE.train,daemon=True).start()
    threading.Thread(target=network_monitor_loop,daemon=True,name="NetMon").start()
    threading.Thread(target=hids_log_watcher,daemon=True,name="HIDSWatch").start()
    threading.Thread(target=auto_unblock_loop,daemon=True,name="AutoUnblock").start()
    start_event_prevention()
    ips_alert("INFO","System","IDS Dashboard Light started.")
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    pal = QPalette()
    pal.setColor(QPalette.ColorRole.Window, QColor(C_BG1))
    pal.setColor(QPalette.ColorRole.WindowText, QColor(C_TEXT))
    pal.setColor(QPalette.ColorRole.Base, QColor(C_WHITE))
    pal.setColor(QPalette.ColorRole.Text, QColor(C_TEXT))
    pal.setColor(QPalette.ColorRole.Button, QColor(C_BG2))
    pal.setColor(QPalette.ColorRole.ButtonText, QColor(C_TEXT))
    pal.setColor(QPalette.ColorRole.Highlight, QColor(C_ACCENT))
    app.setPalette(pal)
    w = LightMainWindow(); w.show()
    code = app.exec(); RUNNING=False; save_state(); sys.exit(code)

if __name__ == "__main__":
    main()
