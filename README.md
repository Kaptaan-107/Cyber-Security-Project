<div align="center">

# 🛡️ NetGuard

### Network Security Analysis System

**A desktop security monitoring system that captures live network traffic, detects suspicious activity, and helps you understand and protect your network — all from one dashboard.**

![Python](https://img.shields.io/badge/Python-3.x-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Tkinter](https://img.shields.io/badge/GUI-Tkinter-38bdf8?style=for-the-badge)
![Scapy](https://img.shields.io/badge/Packet%20Capture-Scapy-fb7185?style=for-the-badge)
![SQLite](https://img.shields.io/badge/Database-SQLite-003B57?style=for-the-badge&logo=sqlite&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Windows-0078D6?style=for-the-badge&logo=windows&logoColor=white)

*Cyber Security Semester Project — Riphah International University (CY3-1)*

</div>

---

## 📖 About the Project

**NetGuard** is a network security analysis system built in Python. It captures live packets from your network interface, analyses them in real time, and raises alerts when it sees behaviour that looks suspicious — such as unusually high traffic from a single source or a possible port scan.

Beyond monitoring, NetGuard brings together the core areas of cyber security in one application: **firewall management, malware analysis, web security checks, cryptography, risk assessment and reporting**, presented through a clean dark-themed desktop dashboard with live charts.

> ⚠️ NetGuard's alerts are indicators of suspicious behaviour, not proof of an attack. Always investigate before acting.

---

## ✨ Key Features

| Feature | Description |
|---|---|
| 📡 **Live Packet Capture** | Captures real network traffic using Scapy and stores it for analysis. |
| 🔍 **Packet Analysis** | Breaks down captured packets by protocol, source and destination. |
| 🚨 **Anomaly Detection** | Detects high packet rates, heavy traffic from a single IP, and possible TCP SYN port scanning. |
| 🧱 **Firewall Manager** | Manages Windows Defender Firewall rules (NetGuard-prefixed rules only — it never disables the firewall). |
| 🦠 **Malware Analysis** | Analyses files and indicators for signs of malicious behaviour. |
| 🌐 **Network Attack Analysis** | Studies common network attack patterns and how they appear in traffic. |
| 🕸️ **Web Security** | Checks web-related security issues such as unsafe input handling. |
| 🔐 **Crypto Manager** | Secure encryption using AES-GCM, with safe key handling. |
| 📊 **Risk Assessment** | Scores the overall security risk of the network from collected data. |
| 📏 **Security Rules** | Applies rule-based checks on top of the risk assessment. |
| 📝 **Report Generator** | Exports findings and traffic summaries into reports (CSV). |
| 🗄️ **Database** | All packets, alerts and activity are saved in a local SQLite database. |

---

## 🗂️ Project Structure

```
Cyber-Security-Project/
│
├── main.py                  # Main application — NetGuard dashboard (Tkinter GUI)
├── packet_capture.py        # Live packet capture (Scapy)
├── packet_analyzer.py       # Packet breakdown and protocol analysis
├── anomaly_detector.py      # Anomaly & port-scan detection engine
├── firewall_manager.py      # Windows Defender Firewall management
├── malware_analysis.py      # Malware analysis module
├── network_attacks.py       # Network attack pattern analysis
├── web_security.py          # Web security checks
├── crypto_manager.py        # AES-GCM encryption utilities
├── risk_assessment.py       # Security risk scoring
├── security_rules.py        # Rule-based security checks
├── report_generator.py      # Report and CSV export
├── database.py              # SQLite database layer
├── standalone_monitor.py    # Lightweight standalone traffic monitor
└── network_traffic.db       # Local SQLite database (packets & alerts)
```

---

## 🛠️ Tech Stack

- **Language:** Python 3
- **GUI:** Tkinter (dark theme) + Matplotlib charts
- **Packet Capture & Analysis:** Scapy
- **Cryptography:** `cryptography` library (AES-GCM)
- **Database:** SQLite
- **Platform:** Windows (required for the Firewall Manager)

---

## 🚀 Getting Started

### 1. Clone the repository

```bash
git clone https://github.com/Kaptaan-107/Cyber-Security-Project.git
cd Cyber-Security-Project
```

### 2. Install the dependencies

```bash
pip install scapy matplotlib cryptography
```

> Tkinter and SQLite come built into Python, so no extra install is needed for them.

### 3. Run NetGuard

```bash
python main.py
```

> 💡 **Tip:** For live packet capture and firewall management, run the application **as Administrator** on Windows. Without admin rights, capture may not see all traffic and firewall rules cannot be changed.

### Standalone monitor

For a lightweight console-only traffic monitor:

```bash
python standalone_monitor.py
```

---

## 🎓 Academic Note

This project was developed as a **Cyber Security semester project** at **Riphah International University** (Class CY3-1), to apply concepts of network security, traffic monitoring, intrusion detection, cryptography and firewall management in a practical, working system.

Please use NetGuard only on networks you own or have permission to monitor.

---

## 👥 Team

| Name | Role |
|---|---|
| **Muhammad Awais** | Team Member |
| **Syed Qalbi Hussain** | Team Member |
| **Abdul Wahab Khan** | Team Member |

---

<div align="center">

**NetGuard — See your network. Understand your traffic. Stay secure.** 🛡️

*Built with Python by the NetGuard team.*

</div>
