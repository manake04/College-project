"""
=============================================================================
  INTRUSION PREVENTION SYSTEM — GUI (IPS_GUI.py)
  Dark-themed tkinter interface for the Windows IPS
  
  Tabs:
    1. Dashboard   – live stats + alert feed
    2. Blocked IPs – table with unblock actions
    3. Blocked Users – table with unblock actions
    4. Rules       – toggle prevention modules
    5. Configure   – edit thresholds
    6. Log Viewer  – tail ips_events.log
  
  Run as Administrator for full prevention capabilities.
  pip install pywin32 psutil watchdog pandas scikit-learn colorama
=============================================================================
"""

import sys, os, time, socket, logging, logging.handlers
import threading, subprocess, ctypes, re, json, shutil
from datetime import datetime, timedelta
from collections import deque, defaultdict
from pathlib import Path
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext

# ── Optional deps ─────────────────────────────────────────────────────────────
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

# =============================================================================
# Shared State  (same logic as IPS.py)
# =============================================================================

IPS_DIR        = Path("C:/WindowsHIDS")
QUARANTINE_DIR = IPS_DIR / "quarantine"
IPS_LOG_FILE   = IPS_DIR / "ips_events.log"
RULES_FILE     = IPS_DIR / "ips_rules.json"

CONFIG = {
    "brute_force_threshold":    3,
    "brute_force_window_mins":  3,
    "network_ml_threshold":     0.80,
    "network_scan_interval":    5,
    "fim_quarantine_enabled":   True,
    "priv_esc_kill_process":    False,
    "auto_unblock_hours":       24,
}

BLOCKED_IPS   = {}
BLOCKED_USERS = {}
LIVE_ALERTS   = deque(maxlen=200)
FAILED_LOGINS = defaultdict(deque)
ACTIVE_RULES  = {
    "brute_force":    True,
    "network_ml":     True,
    "file_integrity": True,
    "priv_esc":       True,
}

STATE_LOCK  = threading.Lock()
RUNNING     = True
NIDS_ENGINE = None

# =============================================================================
# Logging
# =============================================================================

def setup_logging():
    IPS_DIR.mkdir(parents=True, exist_ok=True)
    QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("IPS_GUI")
    logger.setLevel(logging.INFO)
    h = logging.handlers.RotatingFileHandler(
        IPS_LOG_FILE, maxBytes=10*1024*1024, backupCount=3, encoding="utf-8"
    )
    h.setFormatter(logging.Formatter("[%(asctime)s] %(levelname)s | %(message)s",
                                     datefmt="%Y-%m-%d %H:%M:%S"))
    logger.addHandler(h)
    return logger

IPS_LOG = setup_logging()

# =============================================================================
# Core prevention functions  (identical to IPS.py)
# =============================================================================

def ips_alert(level, category, message):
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

def save_state():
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
        IPS_LOG.error(f"save_state: {e}")

def load_state():
    global CONFIG, ACTIVE_RULES
    if not RULES_FILE.exists():
        return
    try:
        with open(RULES_FILE) as f:
            data = json.load(f)
        CONFIG.update(data.get("config", {}))
        ACTIVE_RULES.update(data.get("active_rules", {}))
        for ip, v in data.get("blocked_ips", {}).items():
            BLOCKED_IPS[ip] = {"reason": v["reason"], "time": datetime.fromisoformat(v["time"]), "rule_name": v.get("rule", "")}
        for u, v in data.get("blocked_users", {}).items():
            BLOCKED_USERS[u] = {"reason": v["reason"], "time": datetime.fromisoformat(v["time"])}
    except Exception as e:
        IPS_LOG.error(f"load_state: {e}")

def lock_windows_account(username):
    if not HAS_WIN32: return False
    try:
        info = win32net.NetUserGetInfo(None, username, 1)
        info["flags"] |= win32con.UF_ACCOUNTDISABLE
        win32net.NetUserSetInfo(None, username, 1, info)
        return True
    except Exception as e:
        IPS_LOG.error(f"lock_account({username}): {e}")
        return False

def unlock_windows_account(username):
    if not HAS_WIN32: return False
    try:
        info = win32net.NetUserGetInfo(None, username, 1)
        info["flags"] &= ~win32con.UF_ACCOUNTDISABLE
        win32net.NetUserSetInfo(None, username, 1, info)
        return True
    except Exception as e:
        IPS_LOG.error(f"unlock_account({username}): {e}")
        return False

FW_RULE_PREFIX = "IPS_BLOCK_"

def block_ip(ip, reason="", rule_name="NetworkML"):
    if not ip or ip in ("0.0.0.0", "127.0.0.1", "::1"):
        return False
    with STATE_LOCK:
        if ip in BLOCKED_IPS:
            return False
        BLOCKED_IPS[ip] = {"reason": reason, "time": datetime.now(), "rule_name": rule_name}
    rule_fw = f"{FW_RULE_PREFIX}{ip.replace('.','_').replace(':','_')}"
    for direction in ("in", "out"):
        cmd = ["netsh", "advfirewall", "firewall", "add", "rule",
               f"name={rule_fw}_{direction.upper()}",
               f"dir={direction}", "action=block", f"remoteip={ip}", "enable=yes"]
        try:
            subprocess.run(cmd, capture_output=True, check=True)
        except subprocess.CalledProcessError as e:
            IPS_LOG.error(f"block_ip firewall error: {e.stderr.decode(errors='ignore')}")
    ips_alert("BLOCK", rule_name, f"IP {ip} blocked. Reason: {reason}")
    save_state()
    return True

def unblock_ip(ip):
    rule_fw = f"{FW_RULE_PREFIX}{ip.replace('.','_').replace(':','_')}"
    for suffix in ("_IN", "_OUT"):
        cmd = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_fw}{suffix}"]
        try:
            subprocess.run(cmd, capture_output=True, check=True)
        except Exception:
            pass
    with STATE_LOCK:
        BLOCKED_IPS.pop(ip, None)
    ips_alert("INFO", "Firewall", f"IP {ip} unblocked.")
    save_state()

def handle_failed_login(username, source_ip=""):
    if not ACTIVE_RULES.get("brute_force"):
        return
    now = datetime.now()
    cutoff = now - timedelta(minutes=CONFIG["brute_force_window_mins"])
    with STATE_LOCK:
        q = FAILED_LOGINS[username]
        q.append(now)
        while q and q[0] < cutoff:
            q.popleft()
        count = len(q)
    if count >= CONFIG["brute_force_threshold"]:
        with STATE_LOCK:
            if username not in BLOCKED_USERS:
                BLOCKED_USERS[username] = {"reason": f"Brute-force ({count} failures)", "time": now}
                locked = lock_windows_account(username)
                ips_alert("BLOCK", "BruteForce",
                          f"Account '{username}' {'LOCKED' if locked else 'flagged'} after {count} failures.")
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
    try:
        xml = win32evtlog.EvtRender(None, event_handle, win32evtlog.EvtRenderEventXml)
    except Exception:
        return 0
    event_id = parse_event_xml_field(xml, "EventID")
    if event_id == "4625":
        handle_failed_login(parse_event_xml_field(xml, "TargetUserName"))
    elif event_id == "4672":
        user = parse_event_xml_field(xml, "SubjectUserName")
        if user and user not in ("SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE"):
            ips_alert("ALERT", "PrivEsc", f"Special privileges assigned to '{user}' (Event 4672).")
    return 0

def start_event_prevention():
    if not HAS_WIN32: return None
    try:
        return win32evtlog.EvtSubscribe(
            "Security",
            win32evtlog.EvtSubscribeToFutureEvents | win32evtlog.EvtSubscribeTolerateQueryErrors,
            Query="*[System[EventID=4625 or EventID=4672]]",
            Callback=handle_priv_esc_event,
        )
    except Exception as e:
        IPS_LOG.error(f"EvtSubscribe: {e}")
        return None

def network_monitor_loop():
    if not HAS_ML or not NIDS_ENGINE: return
    while RUNNING:
        try:
            for conn in psutil.net_connections(kind="inet"):
                if not ACTIVE_RULES.get("network_ml"): break
                proto = "tcp" if conn.type == socket.SOCK_STREAM else "udp"
                state = conn.status or "INT"
                lport = conn.laddr.port if conn.laddr else 0
                rip   = conn.raddr.ip   if conn.raddr else ""
                try: service = socket.getservbyport(lport, proto)
                except: service = "-"
                score = NIDS_ENGINE.predict({
                    "proto": proto, "state": state, "service": service,
                    "dur": 0.1, "spkts": 10, "dpkts": 10,
                    "sbytes": 1000, "dbytes": 1000, "rate": 10000,
                })
                if score > CONFIG["network_ml_threshold"] and rip:
                    with STATE_LOCK:
                        already = rip in BLOCKED_IPS
                    if not already:
                        block_ip(rip, reason=f"ML score {score:.2f} on {proto}/{service}", rule_name="NetworkML")
            time.sleep(CONFIG["network_scan_interval"])
        except Exception as e:
            IPS_LOG.error(f"network_monitor: {e}")
            time.sleep(5)

def hids_log_watcher():
    hids_log = IPS_DIR / "alerts.log"
    if not hids_log.exists(): return
    with open(hids_log, "r", encoding="utf-8", errors="ignore") as f:
        f.seek(0, 2)
        while RUNNING:
            line = f.readline()
            if not line:
                time.sleep(1)
                continue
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

def auto_unblock_loop():
    while RUNNING:
        time.sleep(60)
        if CONFIG["auto_unblock_hours"] <= 0: continue
        now = datetime.now()
        threshold = timedelta(hours=CONFIG["auto_unblock_hours"])
        with STATE_LOCK:
            expired_ips   = [ip for ip, v in BLOCKED_IPS.items()   if now - v["time"] > threshold]
            expired_users = [u  for u,  v in BLOCKED_USERS.items() if now - v["time"] > threshold]
        for ip in expired_ips:
            unblock_ip(ip)
        for user in expired_users:
            unlock_windows_account(user)
            with STATE_LOCK: BLOCKED_USERS.pop(user, None)
            save_state()

# =============================================================================
# Space / Nebula Theme Palette
# =============================================================================

BG        = "#05070f"   # deep space black
BG2       = "#0b0f1e"   # dark nebula
BG3       = "#111827"   # card surface
BG4       = "#1a2235"   # elevated surface
ACCENT    = "#7dd3fc"   # cosmic cyan
ACCENT2   = "#a78bfa"   # nebula purple
GREEN     = "#34d399"   # aurora green
RED       = "#f87171"   # red dwarf
YELLOW    = "#fbbf24"   # solar yellow
ORANGE    = "#fb923c"   # stellar orange
FG        = "#e2e8f0"   # starlight white
FG_DIM    = "#64748b"   # dim star
BORDER    = "#1e3a5f"   # nebula border
BORDER2   = "#2d1b69"   # purple border
GLOW_BLUE = "#0ea5e9"   # glow accent
FONT_MONO  = ("Consolas", 10)
FONT_UI    = ("Segoe UI", 10)
FONT_H1    = ("Segoe UI", 14, "bold")
FONT_H2    = ("Segoe UI", 11, "bold")
FONT_TITLE = ("Segoe UI", 16, "bold")
FONT_SMALL = ("Segoe UI", 8)

# =============================================================================
# GUI Application
# =============================================================================

class IPSApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("SENTINEL · Intrusion Prevention System  v1.0")
        self.geometry("1150x740")
        self.minsize(900, 600)
        self.configure(bg=BG)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        # Try to set icon (ignore if unavailable)
        try:
            self.iconbitmap(default="")
        except Exception:
            pass

        self._build_ui()
        self._start_refresh()

    # ── UI Construction ───────────────────────────────────────────────────────

    def _build_ui(self):
        # ── Animated starfield header ──
        header = tk.Frame(self, bg=BG2, height=70)
        header.pack(fill="x", side="top")
        header.pack_propagate(False)

        # Canvas for starfield animation
        self._star_canvas = tk.Canvas(header, bg=BG2, highlightthickness=0, height=70)
        self._star_canvas.pack(fill="both", expand=True)

        # Stars
        import random
        self._stars = []
        for _ in range(80):
            x = random.randint(0, 1100)
            y = random.randint(0, 70)
            r = random.choice([1, 1, 1, 2])
            brightness = random.choice(["#ffffff", "#aad4f5", "#c8b8ff", "#7dd3fc"])
            star = self._star_canvas.create_oval(x-r, y-r, x+r, y+r, fill=brightness, outline="")
            self._stars.append((star, random.uniform(0.3, 1.5)))
        self._star_alpha = 0
        self._twinkle_stars()

        # Title overlay on canvas
        self._star_canvas.create_text(
            22, 35, anchor="w",
            text="✦  SENTINEL  ·  Intrusion Prevention System",
            font=("Segoe UI", 15, "bold"), fill=ACCENT
        )
        # Subtitle
        self._star_canvas.create_text(
            22, 55, anchor="w",
            text="Space-Grade Network Defense",
            font=("Segoe UI", 8), fill=ACCENT2
        )

        self._admin_lbl = tk.Label(header, text="", font=FONT_UI, bg=BG2)
        self._admin_lbl.place(relx=1.0, rely=0.3, anchor="e", x=-18)

        self._clock_lbl = tk.Label(header, text="", font=FONT_MONO, bg=BG2, fg=FG_DIM)
        self._clock_lbl.place(relx=1.0, rely=0.7, anchor="e", x=-18)

        # Thin glowing separator line
        sep = tk.Frame(self, bg=BORDER, height=1)
        sep.pack(fill="x")
        sep2 = tk.Frame(self, bg=ACCENT2, height=1)
        sep2.pack(fill="x")

        # ── Notebook (tabs) ──
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("TNotebook",
                        background=BG, borderwidth=0, tabmargins=[0, 0, 0, 0])
        style.configure("TNotebook.Tab",
                        background=BG3, foreground=FG_DIM,
                        padding=[16, 8], font=("Segoe UI", 9, "bold"),
                        borderwidth=0)
        style.map("TNotebook.Tab",
                  background=[("selected", BG2)],
                  foreground=[("selected", ACCENT)],
                  expand=[("selected", [0, 0, 0, 0])])
        style.configure("Treeview",
                        background=BG3, foreground=FG,
                        fieldbackground=BG3, rowheight=26, font=FONT_MONO)
        style.configure("Treeview.Heading",
                        background=BG4, foreground=ACCENT2,
                        font=("Segoe UI", 9, "bold"), relief="flat")
        style.map("Treeview",
                  background=[("selected", "#1e3a5f")],
                  foreground=[("selected", ACCENT)])
        style.configure("TScrollbar",
                        background=BG3, troughcolor=BG2,
                        arrowcolor=FG_DIM, borderwidth=0)

        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=0, pady=0)

        self._tab_dashboard  = self._make_tab(nb, "  ◈ Dashboard  ")
        self._tab_ips        = self._make_tab(nb, "  ⬡ Blocked IPs  ")
        self._tab_users      = self._make_tab(nb, "  ◉ Blocked Users  ")
        self._tab_rules      = self._make_tab(nb, "  ◆ Rules  ")
        self._tab_config     = self._make_tab(nb, "  ◇ Configure  ")
        self._tab_log        = self._make_tab(nb, "  ≡ Log  ")

        self._build_dashboard(self._tab_dashboard)
        self._build_blocked_ips(self._tab_ips)
        self._build_blocked_users(self._tab_users)
        self._build_rules(self._tab_rules)
        self._build_config(self._tab_config)
        self._build_log(self._tab_log)

    def _twinkle_stars(self):
        """Animate star twinkling by toggling opacity via color."""
        import random
        for star, speed in self._stars:
            if random.random() < 0.08:
                col = random.choice(["#ffffff", "#aad4f5", "#c8b8ff", "#7dd3fc", BG2])
                self._star_canvas.itemconfig(star, fill=col)
        self.after(120, self._twinkle_stars)

    def _make_tab(self, nb, label):
        frame = tk.Frame(nb, bg=BG)
        nb.add(frame, text=label)
        return frame

    # ── Dashboard Tab ─────────────────────────────────────────────────────────

    def _build_dashboard(self, parent):
        # Section label
        tk.Label(parent, text="✦  SYSTEM STATUS", font=("Segoe UI", 8, "bold"),
                 bg=BG, fg=ACCENT2).pack(anchor="w", padx=20, pady=(14, 2))

        # Stat cards row
        cards_frame = tk.Frame(parent, bg=BG)
        cards_frame.pack(fill="x", padx=16, pady=(0, 10))

        self._stat_blocked_ips   = self._stat_card(cards_frame, "BLOCKED IPs",   "0", RED,    "⬡")
        self._stat_blocked_users = self._stat_card(cards_frame, "BLOCKED USERS",  "0", ORANGE, "◉")
        self._stat_alerts        = self._stat_card(cards_frame, "TOTAL ALERTS",   "0", YELLOW, "⚠")
        self._stat_rules_on      = self._stat_card(cards_frame, "ACTIVE RULES",   "4", GREEN,  "◆")
        self._stat_ml            = self._stat_card(cards_frame, "ML ENGINE",
                                                   "YES" if HAS_ML else "NO",
                                                   GREEN if HAS_ML else RED, "★")

        # Alert feed
        tk.Label(parent, text="✦  LIVE ALERT FEED", font=("Segoe UI", 8, "bold"),
                 bg=BG, fg=ACCENT2).pack(anchor="w", padx=20, pady=(4, 2))

        feed_outer = tk.Frame(parent, bg=BORDER, bd=0)
        feed_outer.pack(fill="both", expand=True, padx=16, pady=(0, 14))
        feed_frame = tk.Frame(feed_outer, bg=BG3, bd=0)
        feed_frame.pack(fill="both", expand=True, padx=1, pady=1)

        cols = ("Time", "Level", "Category", "Message")
        self._alert_tree = ttk.Treeview(feed_frame, columns=cols, show="headings",
                                        selectmode="browse")
        for col, w in zip(cols, (155, 65, 120, 600)):
            self._alert_tree.heading(col, text=col)
            self._alert_tree.column(col, width=w, minwidth=50, anchor="w")

        self._alert_tree.tag_configure("BLOCK", foreground=RED)
        self._alert_tree.tag_configure("ALERT", foreground=YELLOW)
        self._alert_tree.tag_configure("INFO",  foreground=GREEN)

        vsb = ttk.Scrollbar(feed_frame, orient="vertical",   command=self._alert_tree.yview)
        hsb = ttk.Scrollbar(feed_frame, orient="horizontal", command=self._alert_tree.xview)
        self._alert_tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)

        self._alert_tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")
        feed_frame.rowconfigure(0, weight=1)
        feed_frame.columnconfigure(0, weight=1)

    def _stat_card(self, parent, label, value, color, icon="◆"):
        # Outer glow border frame
        outer = tk.Frame(parent, bg=color, bd=0)
        outer.pack(side="left", expand=True, fill="both", padx=5, pady=4)
        card = tk.Frame(outer, bg=BG3, bd=0)
        card.pack(fill="both", expand=True, padx=1, pady=1)

        # Icon
        tk.Label(card, text=icon, font=("Segoe UI", 14), bg=BG3, fg=color).pack(pady=(10, 0))
        # Value
        val_lbl = tk.Label(card, text=value, font=("Segoe UI", 22, "bold"),
                           bg=BG3, fg=color)
        val_lbl.pack(pady=(0, 2))
        # Label
        tk.Label(card, text=label, font=("Segoe UI", 7, "bold"), bg=BG3, fg=FG_DIM).pack(pady=(0, 10))
        return val_lbl

    # ── Blocked IPs Tab ───────────────────────────────────────────────────────

    def _build_blocked_ips(self, parent):
        # Toolbar
        tb = tk.Frame(parent, bg=BG2, height=50)
        tb.pack(fill="x")
        tb.pack_propagate(False)

        tk.Label(tb, text="⬡", font=("Segoe UI", 14), bg=BG2, fg=RED).pack(side="left", padx=(14, 4), pady=10)
        tk.Label(tb, text="BLOCKED IP ADDRESSES", font=("Segoe UI", 10, "bold"), bg=BG2, fg=FG).pack(side="left")

        self._btn(tb, "+ Block IP",    self._manual_block_ip,  GREEN).pack(side="right", padx=6, pady=8)
        self._btn(tb, "− Unblock All", self._unblock_all_ips,  RED).pack(side="right", padx=4, pady=8)

        # Separator
        tk.Frame(parent, bg=BORDER, height=1).pack(fill="x")

        # Manual block row
        mf = tk.Frame(parent, bg=BG3)
        mf.pack(fill="x", padx=0, pady=0)
        tk.Frame(mf, bg=BG3, width=14).pack(side="left")
        tk.Label(mf, text="IP ADDRESS", bg=BG3, fg=FG_DIM, font=("Segoe UI", 7, "bold")).pack(side="left", padx=(0, 4), pady=10)
        self._ip_entry = tk.Entry(mf, bg=BG4, fg=ACCENT, insertbackground=ACCENT,
                                  relief="flat", font=FONT_MONO, width=20,
                                  highlightbackground=BORDER, highlightthickness=1)
        self._ip_entry.pack(side="left", padx=4, ipady=5)
        tk.Label(mf, text="REASON", bg=BG3, fg=FG_DIM, font=("Segoe UI", 7, "bold")).pack(side="left", padx=(10, 4))
        self._ip_reason = tk.Entry(mf, bg=BG4, fg=ACCENT, insertbackground=ACCENT,
                                   relief="flat", font=FONT_MONO, width=30,
                                   highlightbackground=BORDER, highlightthickness=1)
        self._ip_reason.pack(side="left", padx=4, ipady=5)
        self._btn(mf, "BLOCK", lambda: self._do_block_ip(), ACCENT).pack(side="left", padx=10)

        # Table
        cols = ("IP Address", "Rule", "Blocked At", "Reason")
        self._ip_tree = self._make_tree(parent, cols, (160, 100, 170, 400))
        self._ip_tree.bind("<Double-1>", self._unblock_ip_selected)
        tk.Label(parent, text="▸  Double-click a row to unblock that IP",
                 bg=BG, fg=FG_DIM, font=("Segoe UI", 8)).pack(pady=2)

    # ── Blocked Users Tab ─────────────────────────────────────────────────────

    def _build_blocked_users(self, parent):
        tb = tk.Frame(parent, bg=BG2, height=50)
        tb.pack(fill="x")
        tb.pack_propagate(False)
        tk.Label(tb, text="◉", font=("Segoe UI", 14), bg=BG2, fg=ORANGE).pack(side="left", padx=(14, 4), pady=10)
        tk.Label(tb, text="BLOCKED USER ACCOUNTS", font=("Segoe UI", 10, "bold"), bg=BG2, fg=FG).pack(side="left")
        self._btn(tb, "+ Block User",  self._manual_block_user,  GREEN).pack(side="right", padx=6, pady=8)
        self._btn(tb, "− Unblock All", self._unblock_all_users,  RED).pack(side="right", padx=4, pady=8)

        tk.Frame(parent, bg=BORDER, height=1).pack(fill="x")

        mf = tk.Frame(parent, bg=BG3)
        mf.pack(fill="x", padx=0, pady=0)
        tk.Frame(mf, bg=BG3, width=14).pack(side="left")
        tk.Label(mf, text="USERNAME", bg=BG3, fg=FG_DIM, font=("Segoe UI", 7, "bold")).pack(side="left", padx=(0, 4), pady=10)
        self._user_entry = tk.Entry(mf, bg=BG4, fg=ACCENT, insertbackground=ACCENT,
                                    relief="flat", font=FONT_MONO, width=20,
                                    highlightbackground=BORDER, highlightthickness=1)
        self._user_entry.pack(side="left", padx=4, ipady=5)
        tk.Label(mf, text="REASON", bg=BG3, fg=FG_DIM, font=("Segoe UI", 7, "bold")).pack(side="left", padx=(10, 4))
        self._user_reason = tk.Entry(mf, bg=BG4, fg=ACCENT, insertbackground=ACCENT,
                                     relief="flat", font=FONT_MONO, width=30,
                                     highlightbackground=BORDER, highlightthickness=1)
        self._user_reason.pack(side="left", padx=4, ipady=5)
        self._btn(mf, "BLOCK", lambda: self._do_block_user(), ACCENT).pack(side="left", padx=10)

        cols = ("Username", "Blocked At", "Reason")
        self._user_tree = self._make_tree(parent, cols, (180, 170, 500))
        self._user_tree.bind("<Double-1>", self._unblock_user_selected)
        tk.Label(parent, text="▸  Double-click a row to unblock that user",
                 bg=BG, fg=FG_DIM, font=("Segoe UI", 8)).pack(pady=2)

    # ── Rules Tab ─────────────────────────────────────────────────────────────

    def _build_rules(self, parent):
        # Header
        hdr = tk.Frame(parent, bg=BG2, height=60)
        hdr.pack(fill="x")
        hdr.pack_propagate(False)
        tk.Label(hdr, text="◆", font=("Segoe UI", 14), bg=BG2, fg=ACCENT2).pack(side="left", padx=(18, 6), pady=14)
        tk.Label(hdr, text="PREVENTION RULES", font=("Segoe UI", 11, "bold"), bg=BG2, fg=FG).pack(side="left")
        tk.Frame(parent, bg=BORDER, height=1).pack(fill="x")

        tk.Label(parent, text="Toggle each module on or off. Changes take effect immediately.",
                 bg=BG, fg=FG_DIM, font=FONT_UI).pack(pady=(12, 4))

        rules_info = {
            "brute_force":    ("⚡  Brute-Force Login Prevention",
                               "Locks accounts and blocks source IPs after repeated failed logins.",
                               RED),
            "network_ml":     ("⬡  Network ML Anomaly Prevention",
                               "Blocks remote IPs whose ML anomaly score exceeds the threshold.",
                               ACCENT),
            "file_integrity": ("◈  File Integrity Prevention",
                               "Quarantines suspicious executables created in protected directories.",
                               YELLOW),
            "priv_esc":       ("★  Privilege Escalation Prevention",
                               "Alerts on Windows Event 4672 (special privileges assigned).",
                               ACCENT2),
        }

        self._rule_vars = {}
        container = tk.Frame(parent, bg=BG)
        container.pack(fill="both", expand=True, padx=30, pady=10)

        for key, (title, desc, accent_col) in rules_info.items():
            # Outer glow border
            outer = tk.Frame(container, bg=BORDER, bd=0)
            outer.pack(fill="x", pady=6)
            card = tk.Frame(outer, bg=BG3, bd=0)
            card.pack(fill="both", expand=True, padx=1, pady=1)

            var = tk.BooleanVar(value=ACTIVE_RULES.get(key, True))
            self._rule_vars[key] = var

            # Left accent bar
            bar = tk.Frame(card, bg=accent_col, width=4)
            bar.pack(side="left", fill="y")

            left = tk.Frame(card, bg=BG3)
            left.pack(side="left", fill="both", expand=True, padx=16, pady=12)
            tk.Label(left, text=title, font=FONT_H2, bg=BG3, fg=FG).pack(anchor="w")
            tk.Label(left, text=desc,  font=FONT_UI,  bg=BG3, fg=FG_DIM).pack(anchor="w")

            right = tk.Frame(card, bg=BG3)
            right.pack(side="right", padx=20, pady=12)

            # Status label
            status_lbl = tk.Label(right, font=("Segoe UI", 9, "bold"), bg=BG3, width=10)
            status_lbl.pack()

            # Toggle checkbutton
            cb = tk.Checkbutton(right, variable=var, bg=BG3,
                                 activebackground=BG3, selectcolor=BG4,
                                 command=lambda k=key, v=var: self._toggle_rule(k, v))
            cb.pack()

            var.trace_add("write", lambda *a, lbl=status_lbl, v=var, c=accent_col:
                          lbl.config(text="◆ ENABLED" if v.get() else "□ DISABLED",
                                     fg=c if v.get() else FG_DIM))
            status_lbl.config(text="◆ ENABLED" if var.get() else "□ DISABLED",
                               fg=accent_col if var.get() else FG_DIM)

    def _toggle_rule(self, key, var):
        ACTIVE_RULES[key] = var.get()
        save_state()

    # ── Configure Tab ─────────────────────────────────────────────────────────

    def _build_config(self, parent):
        hdr = tk.Frame(parent, bg=BG2, height=60)
        hdr.pack(fill="x")
        hdr.pack_propagate(False)
        tk.Label(hdr, text="◇", font=("Segoe UI", 14), bg=BG2, fg=ACCENT2).pack(side="left", padx=(18, 6), pady=14)
        tk.Label(hdr, text="THRESHOLD CONFIGURATION", font=("Segoe UI", 11, "bold"), bg=BG2, fg=FG).pack(side="left")
        tk.Frame(parent, bg=BORDER, height=1).pack(fill="x")

        tk.Label(parent, text="Edit detection parameters. Click Save to apply.",
                 bg=BG, fg=FG_DIM, font=FONT_UI).pack(pady=(10, 4))

        container = tk.Frame(parent, bg=BG)
        container.pack(fill="both", expand=True, padx=50, pady=10)

        cfg_items = [
            ("brute_force_threshold",   "Failed logins before block",          "int"),
            ("brute_force_window_mins", "Brute-force detection window (mins)",  "int"),
            ("network_ml_threshold",    "ML anomaly score threshold (0.0–1.0)", "float"),
            ("network_scan_interval",   "Network scan interval (seconds)",      "int"),
            ("fim_quarantine_enabled",  "Quarantine suspicious files",          "bool"),
            ("priv_esc_kill_process",   "Kill process on priv-esc (RISKY!)",    "bool"),
            ("auto_unblock_hours",      "Auto-unblock after N hours (0=never)", "int"),
        ]

        self._cfg_vars = {}
        for i, (key, label, typ) in enumerate(cfg_items):
            outer = tk.Frame(container, bg=BORDER, bd=0)
            outer.pack(fill="x", pady=3)
            row = tk.Frame(outer, bg=BG3, bd=0)
            row.pack(fill="both", expand=True, padx=1, pady=1)

            tk.Label(row, text=label, font=FONT_UI, bg=BG3, fg=FG,
                     width=38, anchor="w").pack(side="left", padx=14, ipady=7)

            if typ == "bool":
                var = tk.BooleanVar(value=CONFIG.get(key, False))
                cb = tk.Checkbutton(row, variable=var, bg=BG3,
                                    activebackground=BG3, selectcolor=BG4)
                cb.pack(side="left")
                val_lbl = tk.Label(row, font=("Segoe UI", 9, "bold"), bg=BG3)
                val_lbl.pack(side="left", padx=6)
                var.trace_add("write", lambda *a, lbl=val_lbl, v=var:
                              lbl.config(text="YES" if v.get() else "NO",
                                         fg=GREEN if v.get() else RED))
                val_lbl.config(text="YES" if var.get() else "NO",
                               fg=GREEN if var.get() else RED)
            else:
                var = tk.StringVar(value=str(CONFIG.get(key, "")))
                entry = tk.Entry(row, textvariable=var, bg=BG4, fg=ACCENT,
                                 insertbackground=FG, relief="flat",
                                 font=FONT_MONO, width=12,
                                 highlightbackground=BORDER, highlightthickness=1)
                entry.pack(side="left", ipady=4)

            self._cfg_vars[key] = (var, typ)

        self._btn(container, "◆  Save Configuration", self._save_config, ACCENT,
                  padx=20, pady=8).pack(pady=16)

    def _save_config(self):
        for key, (var, typ) in self._cfg_vars.items():
            try:
                if typ == "int":
                    CONFIG[key] = int(var.get())
                elif typ == "float":
                    CONFIG[key] = float(var.get())
                elif typ == "bool":
                    CONFIG[key] = bool(var.get())
            except ValueError:
                messagebox.showerror("Invalid Value", f"Invalid value for '{key}'")
                return
        save_state()
        messagebox.showinfo("Saved", "Configuration saved successfully.")

    # ── Log Tab ───────────────────────────────────────────────────────────────

    def _build_log(self, parent):
        tb = tk.Frame(parent, bg=BG2, height=50)
        tb.pack(fill="x")
        tb.pack_propagate(False)
        tk.Label(tb, text="≡", font=("Segoe UI", 14), bg=BG2, fg=ACCENT2).pack(side="left", padx=(14, 6), pady=12)
        tk.Label(tb, text=f"IPS EVENT LOG  —  {IPS_LOG_FILE}",
                 font=("Segoe UI", 9, "bold"), bg=BG2, fg=FG).pack(side="left")
        self._btn(tb, "↻ Refresh",   self._refresh_log, ACCENT).pack(side="right", padx=8, pady=8)
        self._btn(tb, "✕ Clear Log",  self._clear_log,   RED).pack(side="right", padx=4, pady=8)
        tk.Frame(parent, bg=BORDER, height=1).pack(fill="x")

        self._log_text = scrolledtext.ScrolledText(
            parent, bg=BG3, fg=FG, font=FONT_MONO,
            insertbackground=FG, relief="flat", state="disabled",
            selectbackground=BG4, selectforeground=ACCENT
        )
        self._log_text.pack(fill="both", expand=True, padx=8, pady=8)
        self._log_text.tag_config("block",  foreground=RED)
        self._log_text.tag_config("alert",  foreground=YELLOW)
        self._log_text.tag_config("info",   foreground=GREEN)
        self._log_text.tag_config("normal", foreground=FG)
        self._refresh_log()

    def _refresh_log(self):
        self._log_text.config(state="normal")
        self._log_text.delete("1.0", "end")
        try:
            with open(IPS_LOG_FILE, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
            for line in lines[-200:]:
                line = line.rstrip()
                if "BLOCKED" in line or "BLOCK" in line:
                    tag = "block"
                elif "ALERT" in line:
                    tag = "alert"
                elif "INFO" in line:
                    tag = "info"
                else:
                    tag = "normal"
                self._log_text.insert("end", line + "\n", tag)
        except FileNotFoundError:
            self._log_text.insert("end", "Log file not created yet.\n", "info")
        self._log_text.config(state="disabled")
        self._log_text.see("end")

    def _clear_log(self):
        if messagebox.askyesno("Clear Log", "Clear the IPS event log file?"):
            try:
                open(IPS_LOG_FILE, "w").close()
                self._refresh_log()
            except Exception as e:
                messagebox.showerror("Error", str(e))

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _make_tree(self, parent, cols, widths):
        frame = tk.Frame(parent, bg=BG)
        frame.pack(fill="both", expand=True, padx=12, pady=6)
        tree = ttk.Treeview(frame, columns=cols, show="headings", selectmode="browse")
        for col, w in zip(cols, widths):
            tree.heading(col, text=col)
            tree.column(col, width=w, minwidth=50, anchor="w")
        vsb = ttk.Scrollbar(frame, orient="vertical",   command=tree.yview)
        hsb = ttk.Scrollbar(frame, orient="horizontal", command=tree.xview)
        tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        return tree

    def _btn(self, parent, text, cmd, color=ACCENT, **pack_kw):
        b = tk.Button(parent, text=text, command=cmd,
                      bg=BG4, fg=color, activebackground=BG3, activeforeground=FG,
                      relief="flat", font=("Segoe UI", 9, "bold"),
                      cursor="hand2", bd=0, padx=12, pady=5,
                      highlightbackground=color, highlightthickness=1)
        # Hover effects
        b.bind("<Enter>", lambda e, btn=b, c=color: btn.config(bg=c, fg=BG))
        b.bind("<Leave>", lambda e, btn=b, c=color: btn.config(bg=BG4, fg=c))
        return b

    # ── Actions ───────────────────────────────────────────────────────────────

    def _manual_block_ip(self):
        ip = self._ip_entry.get().strip()
        reason = self._ip_reason.get().strip() or "Manual block"
        if not ip:
            messagebox.showwarning("Input Required", "Enter an IP address.")
            return
        if block_ip(ip, reason=reason, rule_name="Manual"):
            messagebox.showinfo("Blocked", f"IP {ip} has been blocked.")
        else:
            messagebox.showwarning("Already Blocked", f"IP {ip} is already blocked or invalid.")
        self._ip_entry.delete(0, "end")
        self._ip_reason.delete(0, "end")

    def _do_block_ip(self):
        self._manual_block_ip()

    def _unblock_ip_selected(self, event):
        item = self._ip_tree.focus()
        if not item: return
        vals = self._ip_tree.item(item, "values")
        if not vals: return
        ip = vals[0]
        if messagebox.askyesno("Unblock IP", f"Unblock {ip}?"):
            unblock_ip(ip)

    def _unblock_all_ips(self):
        if not BLOCKED_IPS:
            messagebox.showinfo("Nothing to do", "No IPs are currently blocked.")
            return
        if messagebox.askyesno("Unblock All", f"Unblock all {len(BLOCKED_IPS)} IPs?"):
            for ip in list(BLOCKED_IPS.keys()):
                unblock_ip(ip)

    def _manual_block_user(self):
        user = self._user_entry.get().strip()
        reason = self._user_reason.get().strip() or "Manual block"
        if not user:
            messagebox.showwarning("Input Required", "Enter a username.")
            return
        locked = lock_windows_account(user)
        with STATE_LOCK:
            BLOCKED_USERS[user] = {"reason": reason, "time": datetime.now()}
        save_state()
        ips_alert("BLOCK", "Manual", f"User '{user}' blocked. Account locked: {locked}")
        messagebox.showinfo("Blocked", f"'{user}' blocked. Account locked: {locked}")
        self._user_entry.delete(0, "end")
        self._user_reason.delete(0, "end")

    def _do_block_user(self):
        self._manual_block_user()

    def _unblock_user_selected(self, event):
        item = self._user_tree.focus()
        if not item: return
        vals = self._user_tree.item(item, "values")
        if not vals: return
        user = vals[0]
        if messagebox.askyesno("Unblock User", f"Unblock '{user}'?"):
            unlock_windows_account(user)
            with STATE_LOCK:
                BLOCKED_USERS.pop(user, None)
            save_state()
            ips_alert("INFO", "Manual", f"User '{user}' unblocked.")

    def _unblock_all_users(self):
        if not BLOCKED_USERS:
            messagebox.showinfo("Nothing to do", "No users are currently blocked.")
            return
        if messagebox.askyesno("Unblock All", f"Unblock all {len(BLOCKED_USERS)} users?"):
            for user in list(BLOCKED_USERS.keys()):
                unlock_windows_account(user)
            with STATE_LOCK:
                BLOCKED_USERS.clear()
            save_state()

    # ── Refresh loop ──────────────────────────────────────────────────────────

    def _start_refresh(self):
        self._refresh()

    def _refresh(self):
        if not RUNNING:
            return
        try:
            self._update_clock()
            self._update_admin_badge()
            self._update_stats()
            self._update_alert_feed()
            self._update_ip_table()
            self._update_user_table()
        except Exception as e:
            IPS_LOG.error(f"GUI refresh error: {e}")
        self.after(1500, self._refresh)   # refresh every 1.5 s

    def _update_clock(self):
        self._clock_lbl.config(text=datetime.now().strftime("%Y-%m-%d  %H:%M:%S"))

    def _update_admin_badge(self):
        try:
            is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            is_admin = False
        if is_admin:
            self._admin_lbl.config(text="◆ ADMINISTRATOR", fg=GREEN)
        else:
            self._admin_lbl.config(text="⚠ LIMITED PRIVILEGES", fg=YELLOW)

    def _update_stats(self):
        with STATE_LOCK:
            n_ips   = len(BLOCKED_IPS)
            n_users = len(BLOCKED_USERS)
            n_alerts = len(LIVE_ALERTS)
            n_rules  = sum(1 for v in ACTIVE_RULES.values() if v)
        self._stat_blocked_ips.config(text=str(n_ips))
        self._stat_blocked_users.config(text=str(n_users))
        self._stat_alerts.config(text=str(n_alerts))
        self._stat_rules_on.config(text=str(n_rules))

    def _update_alert_feed(self):
        with STATE_LOCK:
            alerts = list(LIVE_ALERTS)[:100]
        existing = set(self._alert_tree.get_children())
        # Only insert new rows (prepend)
        current_ids = {self._alert_tree.item(i, "values")[0] + self._alert_tree.item(i, "values")[3]
                       for i in self._alert_tree.get_children()}
        for a in reversed(alerts):
            key = a["time"] + a["message"]
            if key not in current_ids:
                tag = a["level"]
                self._alert_tree.insert("", 0, values=(a["time"], a["level"], a["category"], a["message"]),
                                        tags=(tag,))
        # Trim to 100 rows
        children = self._alert_tree.get_children()
        if len(children) > 100:
            for item in children[100:]:
                self._alert_tree.delete(item)

    def _update_ip_table(self):
        self._ip_tree.delete(*self._ip_tree.get_children())
        with STATE_LOCK:
            ips = dict(BLOCKED_IPS)
        for ip, v in ips.items():
            ts = v["time"].strftime("%Y-%m-%d %H:%M:%S")
            self._ip_tree.insert("", "end", values=(ip, v.get("rule_name", ""), ts, v["reason"]))

    def _update_user_table(self):
        self._user_tree.delete(*self._user_tree.get_children())
        with STATE_LOCK:
            users = dict(BLOCKED_USERS)
        for u, v in users.items():
            ts = v["time"].strftime("%Y-%m-%d %H:%M:%S")
            self._user_tree.insert("", "end", values=(u, ts, v["reason"]))

    # ── Close ─────────────────────────────────────────────────────────────────

    def _on_close(self):
        global RUNNING
        if messagebox.askyesno("Exit IPS", "Stop the IPS and exit?"):
            RUNNING = False
            save_state()
            self.destroy()

# =============================================================================
# Main
# =============================================================================

def main():
    global NIDS_ENGINE, RUNNING

    # Load persisted state
    load_state()

    # Re-apply firewall rules
    if BLOCKED_IPS:
        for ip, v in list(BLOCKED_IPS.items()):
            BLOCKED_IPS.pop(ip)
            block_ip(ip, reason=v["reason"], rule_name=v.get("rule_name", "Restored"))

    # ML Engine
    if HAS_ML:
        NIDS_ENGINE = ml_nids.NIDSEngine()
        if not NIDS_ENGINE.load_model():
            threading.Thread(target=NIDS_ENGINE.train, daemon=True).start()

    # Background threads
    threading.Thread(target=network_monitor_loop, daemon=True, name="NetMonitor").start()
    threading.Thread(target=hids_log_watcher,     daemon=True, name="HIDSWatcher").start()
    threading.Thread(target=auto_unblock_loop,    daemon=True, name="AutoUnblock").start()

    # Windows event subscription
    evt_sub = start_event_prevention()

    ips_alert("INFO", "System", "IPS GUI started.")

    # Launch GUI (blocks until window closed)
    app = IPSApp()
    app.mainloop()

    RUNNING = False
    save_state()

if __name__ == "__main__":
    main()
