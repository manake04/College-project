# SENTINEL — Technical Architecture & Implementation Guide

SENTINEL is a next-generation Host-Based Intrusion Detection and Prevention System (HIDS/IPS) combining real-time system monitoring, machine learning-driven network anomaly detection, and a high-end PyQt6 modular dashboard.

---

## 🏗️ 1. Backend Architecture (The "Brains")

The backend is built as a multi-threaded Python engine designed for high performance and system-level intervention.

### Core Modules
*   **`IDS_Dashboard.py` (Backend Threads)**: The main entry point that spins up the monitoring infrastructure.
*   **`IPS.py`**: Contains the logic for the Intrusion Prevention System, including blocking mechanisms and quarantine procedures.
*   **`ml_nids.py`**: A Scikit-Learn based machine learning engine for detecting network anomalies.

### Prevention Engines
1.  **Brute-Force Protection**: 
    - Monitors Windows Event Log (Category 4625).
    - Uses a `FAILED_LOGINS` counter.
    - Automatically blocks IPs and locks accounts after thresholds are reached.
2.  **ML-NIDS (Network Anomaly Detection)**:
    - Captures packet metadata (size, protocol, frequency).
    - Runs a `RandomForest` or `IsolationForest` model to score traffic.
    - If the "Anomaly Score" exceeds the set threshold (e.g., 0.85), the source IP is blacklisted.
3.  **FIM (File Integrity Monitoring)**:
    - Uses `watchdog` to monitor `System32`, `SysWOW64`, and `Program Files`.
    - Detects unauthorized creation/modification of executable files (`.exe`, `.dll`, `.ps1`, `.bat`).
    - Automatically moves suspicious files to `C:\WindowsHIDS\Quarantine`.
4.  **Privilege Escalation Monitor**:
    - Watches for Event 4672 (Sensitive Privilege Use).
    - Can trigger `_kill_user_processes()` to immediately terminate an attacker's session.

---

## 🎨 2. Frontend Architecture (The "Dashboard")

The UI is built with **PyQt6** and **Vanilla CSS**, following a "Reactive Glassmorphism" design language.

### Design Elements
- **Security Reactor**: A custom `SystemCoreWidget` that pulses based on CPU load and glows brighter as security alerts increase.
- **Glassmorphism**: Panels use semi-transparent backgrounds (`#0A1E34` with alpha) and soft deep shadows.
- **Motion System**: Sidebar use sliding indicators, cards use elevation lift (offset shift), and pages fade-in/out during transitions.

### Page Breakdown
- **Dashboard**: Real-time "Security Reactor" and quick-stat cards with navigation.
- **Live Logs**: A terminal-style feed that merges disk logs and in-memory alerts, featuring keyword highlighting.
- **Threat Analysis**: Visualizes the ML Anomaly Score using `pyqtgraph`.
- **Alerts**: Tiered security cards (INFO, ALERT, BLOCK) with status-dependent visuals and blinking indicator dots.
- **System Monitor**: Direct access to system health (CPU, RAM, Net).

---

## 🔗 3. Integration & Threading

The most critical part of SENTINEL is the **Alert Signal Bridge**, which connects the low-level backend threads to the UI thread safely.

### Signal Flow
1.  **Detection**: A backend thread (e.g., `NetMonitor`) detects a threat.
2.  **Alert Generation**: It calls `ips_alert(level, category, message)`.
3.  **Bridge Emission**: `ips_alert` emits a signal via `ALERT_BRIDGE.alert_emitted`.
4.  **UI Update**: 
    - A **Toast Notification** slides into view.
    - The **Live Log** feed auto-updates.
    - The **Security Reactor** glow intensity increases.
    - **Global Counters** on the dashboard increment.

---

## 🛠️ 4. Data Persistence & State

SENTINEL maintains state in `C:\WindowsHIDS\ips_state.json`:
- **BLOCKED_IPS**: Persistent blacklist across restarts.
- **FAILED_LOGINS**: Temporary history for brute-force tracking.
- **ACTIVE_RULES**: User-defined settings for the prevention engine.
- **CONFIG**: Adjustable thresholds (e.g., block time, ML threshold).

---

## 🚀 5. How to Run

1.  **Requirements**: `pip install PyQt6 pyqtgraph psutil pywin32 watchdog scikit-learn`
2.  **Permissions**: Run as **Administrator** (required for Windows Event Log access and Firewall manipulation).
3.  **Execution**: `python IDS_Dashboard.py`

*Note: On first run, the ML engine will automatically train on local traffic patterns to build its anomaly baseline.*
