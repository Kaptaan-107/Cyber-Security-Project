
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from collections import Counter, deque
from datetime import datetime
import threading
import queue
import time
import os
import ipaddress
import traceback
import csv
import re

import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg

# NetGuard project modules
from database import (
    initialize_database,
    save_packet,
    save_alert,
    get_all_packets,
    get_all_alerts
)

from anomaly_detector import AnomalyDetector
from packet_capture import PacketCapture
from packet_analyzer import PacketAnalyzer
from risk_assessment import RiskAssessment
from malware_analysis import MalwareAnalysis
from network_attacks import NetworkAttackAnalysis
from web_security import WebSecurity
from crypto_manager import CryptoManager
from firewall_manager import FirewallManager
from report_generator import ReportGenerator
from security_rules import SecurityRules


# ============================================================
# CONFIGURATION
# ============================================================

APP_TITLE = "NetGuard | Network Security Analysis System"

COLORS = {
    "background": "#0b1220",
    "sidebar": "#0e192b",
    "panel": "#111c2e",
    "panel_alt": "#16243a",
    "border": "#26364f",
    "text": "#e5edf7",
    "muted": "#9aabc2",
    "accent": "#38bdf8",
    "green": "#34d399",
    "red": "#fb7185",
    "yellow": "#fbbf24",
    "input": "#0f1a2b",
    "white": "#ffffff"
}

MAX_PACKET_ROWS = 500
MAX_ALERT_ROWS = 300
MAX_STORED_PACKETS = 5000


# ============================================================
# GENERAL HELPERS
# ============================================================

def format_bytes(value):
    """Convert bytes into a readable size."""
    try:
        value = float(value)
    except (TypeError, ValueError):
        return str(value)

    if value < 1024:
        return f"{value:.0f} B"
    if value < 1024 ** 2:
        return f"{value / 1024:.2f} KB"
    if value < 1024 ** 3:
        return f"{value / (1024 ** 2):.2f} MB"

    return f"{value / (1024 ** 3):.2f} GB"


def display_value(value):
    """Convert Python objects into readable UI text."""
    if isinstance(value, dict):
        return "\n".join(
            f"{key}: {display_value(item)}"
            for key, item in value.items()
        )

    if isinstance(value, (list, tuple, set)):
        return "\n".join(
            f"• {display_value(item)}"
            for item in value
        )

    return str(value)


def get_object_summary(obj):
    """Safely retrieve a module summary when available."""
    try:
        method = getattr(obj, "get_summary", None)
        if callable(method):
            return method()
    except Exception as error:
        return f"Could not load summary: {error}"

    return "No summary is available for this module."


# ============================================================
# MAIN APPLICATION
# ============================================================

class NetGuardApp:

    def __init__(self, root):

        self.root = root
        self.root.title(APP_TITLE)
        self.root.geometry("1500x920")
        self.root.minsize(1150, 720)
        self.root.configure(bg=COLORS["background"])

        self.closing = False

        # Database
        self.database_available = False

        try:
            initialize_database()
            self.database_available = True
        except Exception as error:
            print("Database initialization error:", error)

        # Initialize project modules
        self.anomaly_detector = AnomalyDetector()
        self.packet_analyzer = PacketAnalyzer()
        self.risk_assessment = RiskAssessment()
        self.malware_analysis = MalwareAnalysis()
        self.network_attacks = NetworkAttackAnalysis()
        self.web_security = WebSecurity()
        self.crypto_manager = CryptoManager()
        self.firewall_manager = FirewallManager()
        self.report_generator = ReportGenerator()
        self.security_rules = SecurityRules()

        # Packet capture
        self.capture = PacketCapture()
        self.capture_queue = self._get_capture_queue()
        self.capture_running = False
        self.capture_error = None

        # Packet data
        self.total_packets = 0
        self.total_bytes = 0
        self.protocol_counts = Counter()
        self.source_counts = Counter()
        self.packet_records = deque(maxlen=MAX_STORED_PACKETS)
        self.packet_buffer = deque(maxlen=MAX_PACKET_ROWS)
        self.packet_objects = {}
        self.packet_counter = 0

        # Alerts
        self.alert_counter = 0
        self.last_alert_time = {}

        # Graph data
        self.graph_tcp = deque(maxlen=30)
        self.graph_udp = deque(maxlen=30)
        self.graph_icmp = deque(maxlen=30)
        self.graph_other = deque(maxlen=30)

        # Session data
        self.session_start = None

        # IMPORTANT:
        # Initialize this BEFORE create_interface().
        # The analysis pages register their text widgets during
        # interface creation.
        self.analysis_texts = {}

        # Styling and interface
        self.configure_styles()
        self.create_interface()

        # Initial content
        self.refresh_firewall()
        self.load_analysis_pages()
        self.refresh_database_views()

        # Background queue polling
        self.root.after(200, self.process_packet_queue)
        self.root.after(1000, self.update_graph)

        self.root.protocol("WM_DELETE_WINDOW", self.close_application)

    # --------------------------------------------------------
    # CAPTURE QUEUE
    # --------------------------------------------------------

    def _get_capture_queue(self):
        """Get the queue created by PacketCapture."""
        try:
            method = getattr(self.capture, "get_packet_queue", None)

            if callable(method):
                result = method()
                if result is not None:
                    return result

            result = getattr(self.capture, "packet_queue", None)

            if result is not None:
                return result

        except Exception as error:
            print("Capture queue error:", error)

        return queue.Queue()

    # ========================================================
    # STYLING
    # ========================================================

    def configure_styles(self):

        style = ttk.Style()
        style.theme_use("clam")

        style.configure(
            ".",
            background=COLORS["background"],
            foreground=COLORS["text"],
            font=("Segoe UI", 10)
        )

        style.configure(
            "TNotebook",
            background=COLORS["background"],
            borderwidth=0
        )

        style.configure(
            "TNotebook.Tab",
            background=COLORS["panel_alt"],
            foreground=COLORS["text"],
            padding=(14, 9),
            font=("Segoe UI", 9, "bold")
        )

        style.map(
            "TNotebook.Tab",
            background=[("selected", COLORS["accent"])],
            foreground=[("selected", "#07111f")]
        )

        style.configure(
            "Treeview",
            background=COLORS["panel"],
            foreground=COLORS["text"],
            fieldbackground=COLORS["panel"],
            rowheight=27,
            borderwidth=0,
            font=("Segoe UI", 9)
        )

        style.configure(
            "Treeview.Heading",
            background=COLORS["panel_alt"],
            foreground=COLORS["accent"],
            font=("Segoe UI", 9, "bold"),
            padding=7
        )

        style.map(
            "Treeview",
            background=[("selected", "#164e63")],
            foreground=[("selected", COLORS["white"])]
        )

        style.configure(
            "TCombobox",
            fieldbackground=COLORS["input"],
            background=COLORS["panel_alt"],
            foreground=COLORS["text"]
        )

        style.configure(
            "TScrollbar",
            background=COLORS["panel_alt"],
            troughcolor=COLORS["background"]
        )

    # ========================================================
    # REUSABLE UI HELPERS
    # ========================================================

    def make_button(
        self,
        parent,
        text,
        command,
        color=None,
        text_color=None
    ):

        return tk.Button(
            parent,
            text=text,
            command=command,
            bg=color or COLORS["accent"],
            fg=text_color or "#07111f",
            activebackground=COLORS["green"],
            activeforeground="#07111f",
            relief="flat",
            cursor="hand2",
            font=("Segoe UI", 9, "bold"),
            padx=13,
            pady=8
        )

    def make_label(
        self,
        parent,
        text,
        size=10,
        color=None,
        bold=False
    ):

        return tk.Label(
            parent,
            text=text,
            bg=COLORS["background"],
            fg=color or COLORS["text"],
            font=(
                "Segoe UI",
                size,
                "bold" if bold else "normal"
            ),
            anchor="w"
        )

    def create_text_area(self, parent, height=20):

        frame = tk.Frame(parent, bg=COLORS["panel"])
        frame.pack(fill="both", expand=True, padx=10, pady=10)

        text = tk.Text(
            frame,
            height=height,
            bg=COLORS["input"],
            fg=COLORS["text"],
            insertbackground=COLORS["white"],
            selectbackground="#164e63",
            relief="flat",
            wrap="word",
            font=("Consolas", 9),
            padx=10,
            pady=10
        )

        scrollbar = ttk.Scrollbar(
            frame,
            orient="vertical",
            command=text.yview
        )

        text.configure(yscrollcommand=scrollbar.set)

        text.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        return text

    def set_text(self, widget, content):

        widget.config(state="normal")
        widget.delete("1.0", "end")
        widget.insert("end", display_value(content))
        widget.config(state="normal")

    def create_page_heading(self, parent, title, subtitle):

        frame = tk.Frame(parent, bg=COLORS["background"])
        frame.pack(fill="x", padx=15, pady=(15, 8))

        tk.Label(
            frame,
            text=title,
            bg=COLORS["background"],
            fg=COLORS["accent"],
            font=("Segoe UI", 17, "bold")
        ).pack(anchor="w")

        tk.Label(
            frame,
            text=subtitle,
            bg=COLORS["background"],
            fg=COLORS["muted"],
            font=("Segoe UI", 9)
        ).pack(anchor="w", pady=(4, 0))

        return frame

    # ========================================================
    # MAIN INTERFACE
    # ========================================================

    def create_interface(self):

        # Header
        header = tk.Frame(
            self.root,
            bg=COLORS["panel"],
            height=78
        )
        header.pack(fill="x")
        header.pack_propagate(False)

        tk.Label(
            header,
            text="NETGUARD",
            bg=COLORS["panel"],
            fg=COLORS["accent"],
            font=("Segoe UI", 23, "bold")
        ).pack(side="left", padx=24)

        tk.Label(
            header,
            text="Network Traffic Analysis • Anomaly Detection • Firewall Management",
            bg=COLORS["panel"],
            fg=COLORS["muted"],
            font=("Segoe UI", 9)
        ).pack(side="left", padx=5)

        self.status_label = tk.Label(
            header,
            text="● STOPPED",
            bg=COLORS["panel"],
            fg=COLORS["red"],
            font=("Segoe UI", 10, "bold")
        )
        self.status_label.pack(side="right", padx=25)

        # Toolbar
        toolbar = tk.Frame(
            self.root,
            bg=COLORS["background"]
        )
        toolbar.pack(fill="x", padx=12, pady=10)

        self.start_button = self.make_button(
            toolbar,
            "▶ Start Capture",
            self.start_capture,
            COLORS["green"]
        )
        self.start_button.pack(side="left", padx=4)

        self.stop_button = self.make_button(
            toolbar,
            "■ Stop Capture",
            self.stop_capture,
            COLORS["red"]
        )
        self.stop_button.pack(side="left", padx=4)
        self.stop_button.config(state="disabled")

        self.make_button(
            toolbar,
            "Export Live CSV",
            self.export_live_csv,
            COLORS["panel_alt"],
            COLORS["text"]
        ).pack(side="left", padx=4)

        self.make_button(
            toolbar,
            "Database Records",
            self.open_database_viewer,
            COLORS["panel_alt"],
            COLORS["text"]
        ).pack(side="left", padx=4)

        self.make_button(
            toolbar,
            "Generate HTML Report",
            self.generate_html_report,
            COLORS["panel_alt"],
            COLORS["text"]
        ).pack(side="left", padx=4)

        # Main notebook
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(
            fill="both",
            expand=True,
            padx=12,
            pady=(0, 12)
        )

        self.pages = {}

        page_definitions = [
            ("Dashboard", self.create_dashboard),
            ("Packet Analyzer", self.create_packet_analyzer),
            ("Threat Alerts", self.create_alerts_page),
            ("Risk Assessment", self.create_risk_page),
            ("Malware Analysis", self.create_malware_page),
            ("Network Attacks", self.create_network_attacks_page),
            ("Web Security", self.create_web_security_page),
            ("Cryptography", self.create_crypto_page),
            ("Firewall Manager", self.create_firewall_page),
            ("Security Rules", self.create_security_rules_page),
            ("Reports", self.create_reports_page),
            ("About / Team", self.create_about_page)
        ]

        for page_name, creator in page_definitions:

            page = tk.Frame(
                self.notebook,
                bg=COLORS["background"]
            )

            self.pages[page_name] = page
            self.notebook.add(page, text=page_name)

            creator(page)

    # ========================================================
    # DASHBOARD
    # ========================================================

    def create_dashboard(self, parent):

        self.create_page_heading(
            parent,
            "Network Security Dashboard",
            "Live overview of captured network traffic and protocol activity."
        )

        cards = tk.Frame(parent, bg=COLORS["background"])
        cards.pack(fill="x", padx=10, pady=10)

        self.stat_labels = {}

        card_definitions = [
            ("Total Packets", "packets", COLORS["accent"]),
            ("Total Data", "bytes", COLORS["green"]),
            ("TCP", "tcp", COLORS["yellow"]),
            ("UDP", "udp", COLORS["accent"]),
            ("Alerts", "alerts", COLORS["red"])
        ]

        for title, key, color in card_definitions:

            card = tk.Frame(
                cards,
                bg=COLORS["panel"],
                highlightbackground=COLORS["border"],
                highlightthickness=1
            )

            card.pack(
                side="left",
                fill="both",
                expand=True,
                padx=5
            )

            tk.Label(
                card,
                text=title,
                bg=COLORS["panel"],
                fg=COLORS["muted"],
                font=("Segoe UI", 9)
            ).pack(pady=(12, 3))

            value = tk.Label(
                card,
                text="0",
                bg=COLORS["panel"],
                fg=color,
                font=("Segoe UI", 20, "bold")
            )

            value.pack(pady=(0, 12))
            self.stat_labels[key] = value

        # Graph
        graph_frame = tk.Frame(
            parent,
            bg=COLORS["panel"]
        )
        graph_frame.pack(
            fill="both",
            expand=True,
            padx=12,
            pady=8
        )

        tk.Label(
            graph_frame,
            text="Live Protocol Activity",
            bg=COLORS["panel"],
            fg=COLORS["accent"],
            font=("Segoe UI", 12, "bold")
        ).pack(anchor="w", padx=12, pady=8)

        self.figure, self.axis = plt.subplots(figsize=(9, 3))
        self.figure.patch.set_facecolor(COLORS["panel"])
        self.axis.set_facecolor(COLORS["panel"])

        self.canvas = FigureCanvasTkAgg(
            self.figure,
            master=graph_frame
        )

        self.canvas.get_tk_widget().pack(
            fill="both",
            expand=True,
            padx=10,
            pady=5
        )

        # Recent packets
        recent_frame = tk.Frame(
            parent,
            bg=COLORS["panel"]
        )
        recent_frame.pack(
            fill="both",
            expand=True,
            padx=12,
            pady=8
        )

        tk.Label(
            recent_frame,
            text="Recent Packets",
            bg=COLORS["panel"],
            fg=COLORS["accent"],
            font=("Segoe UI", 11, "bold")
        ).pack(anchor="w", padx=12, pady=8)

        columns = (
            "time",
            "source",
            "destination",
            "protocol",
            "size"
        )

        self.dashboard_tree = ttk.Treeview(
            recent_frame,
            columns=columns,
            show="headings",
            height=6
        )

        headings = {
            "time": "Time",
            "source": "Source IP",
            "destination": "Destination IP",
            "protocol": "Protocol",
            "size": "Length"
        }

        for column in columns:
            self.dashboard_tree.heading(
                column,
                text=headings[column]
            )
            self.dashboard_tree.column(column, width=180)

        self.dashboard_tree.pack(
            fill="both",
            expand=True,
            padx=10,
            pady=5
        )

    # ========================================================
    # PACKET ANALYZER
    # ========================================================

    def create_packet_analyzer(self, parent):

        self.create_page_heading(
            parent,
            "Packet Analyzer",
            "Inspect captured packets, protocol fields, and raw packet bytes."
        )

        filter_frame = tk.Frame(
            parent,
            bg=COLORS["panel"]
        )
        filter_frame.pack(fill="x", padx=12, pady=8)

        tk.Label(
            filter_frame,
            text="Display Filter:",
            bg=COLORS["panel"],
            fg=COLORS["text"]
        ).pack(side="left", padx=8)

        self.filter_var = tk.StringVar()

        tk.Entry(
            filter_frame,
            textvariable=self.filter_var,
            bg=COLORS["input"],
            fg=COLORS["text"],
            insertbackground="white",
            relief="flat",
            width=38
        ).pack(side="left", padx=6, pady=10)

        self.make_button(
            filter_frame,
            "Apply Filter",
            self.apply_filter
        ).pack(side="left", padx=4)

        self.make_button(
            filter_frame,
            "Clear",
            self.clear_filter,
            COLORS["panel_alt"],
            COLORS["text"]
        ).pack(side="left", padx=4)

        tk.Label(
            filter_frame,
            text="Examples: tcp, udp, arp, ip.src == 192.168.1.1",
            bg=COLORS["panel"],
            fg=COLORS["muted"],
            font=("Segoe UI", 8)
        ).pack(side="left", padx=10)

        split = tk.PanedWindow(
            parent,
            orient="vertical",
            bg=COLORS["background"],
            sashwidth=6
        )
        split.pack(fill="both", expand=True, padx=10, pady=8)

        top = tk.Frame(split, bg=COLORS["panel"])
        bottom = tk.Frame(split, bg=COLORS["panel"])

        split.add(top, minsize=180)
        split.add(bottom, minsize=230)

        tk.Label(
            top,
            text="Captured Packets",
            bg=COLORS["panel"],
            fg=COLORS["accent"],
            font=("Segoe UI", 11, "bold")
        ).pack(anchor="w", padx=10, pady=6)

        columns = (
            "id",
            "time",
            "source",
            "destination",
            "protocol",
            "size",
            "source_port",
            "destination_port"
        )

        self.analyzer_tree = ttk.Treeview(
            top,
            columns=columns,
            show="headings"
        )

        headings = {
            "id": "No.",
            "time": "Time",
            "source": "Source",
            "destination": "Destination",
            "protocol": "Protocol",
            "size": "Length",
            "source_port": "Source Port",
            "destination_port": "Destination Port"
        }

        widths = {
            "id": 55,
            "time": 90,
            "source": 150,
            "destination": 150,
            "protocol": 90,
            "size": 75,
            "source_port": 95,
            "destination_port": 110
        }

        for column in columns:
            self.analyzer_tree.heading(
                column,
                text=headings[column]
            )
            self.analyzer_tree.column(
                column,
                width=widths[column],
                minwidth=55
            )

        self.analyzer_tree.pack(
            fill="both",
            expand=True,
            padx=8,
            pady=5
        )

        self.analyzer_tree.bind(
            "<<TreeviewSelect>>",
            self.show_packet_details
        )

        details_split = tk.PanedWindow(
            bottom,
            orient="horizontal",
            bg=COLORS["background"],
            sashwidth=5
        )
        details_split.pack(fill="both", expand=True, padx=5, pady=5)

        fields_frame = tk.Frame(details_split, bg=COLORS["panel"])
        raw_frame = tk.Frame(details_split, bg=COLORS["panel"])

        details_split.add(fields_frame, minsize=300)
        details_split.add(raw_frame, minsize=300)

        tk.Label(
            fields_frame,
            text="Packet Analysis",
            bg=COLORS["panel"],
            fg=COLORS["accent"],
            font=("Segoe UI", 10, "bold")
        ).pack(anchor="w", padx=8, pady=5)

        self.details_text = self.create_text_area(fields_frame)

        tk.Label(
            raw_frame,
            text="Raw Packet Data (Hex / ASCII)",
            bg=COLORS["panel"],
            fg=COLORS["accent"],
            font=("Segoe UI", 10, "bold")
        ).pack(anchor="w", padx=8, pady=5)

        self.raw_text = self.create_text_area(raw_frame)

    # ========================================================
    # ALERTS
    # ========================================================

    def create_alerts_page(self, parent):

        self.create_page_heading(
            parent,
            "Threat Alerts",
            "Anomaly detection results generated from observed packet patterns."
        )

        tk.Label(
            parent,
            text="Note: An alert is a security indicator, not proof of a successful attack.",
            bg=COLORS["background"],
            fg=COLORS["yellow"],
            font=("Segoe UI", 9)
        ).pack(anchor="w", padx=18, pady=5)

        columns = ("time", "message")

        self.alert_tree = ttk.Treeview(
            parent,
            columns=columns,
            show="headings"
        )

        self.alert_tree.heading("time", text="Time")
        self.alert_tree.heading("message", text="Alert Description")

        self.alert_tree.column("time", width=190)
        self.alert_tree.column("message", width=1000)

        self.alert_tree.pack(
            fill="both",
            expand=True,
            padx=15,
            pady=12
        )

    # ========================================================
    # GENERAL ANALYSIS PAGES
    # ========================================================

    def create_analysis_page(
        self,
        parent,
        title,
        subtitle,
        content_key
    ):

        self.create_page_heading(parent, title, subtitle)

        toolbar = tk.Frame(parent, bg=COLORS["background"])
        toolbar.pack(fill="x", padx=12, pady=5)

        self.make_button(
            toolbar,
            "Refresh Information",
            lambda: self.refresh_analysis_page(content_key),
        ).pack(side="left", padx=4)

        text = self.create_text_area(parent)
        self.analysis_texts[content_key] = text

    def create_risk_page(self, parent):
        self.create_analysis_page(
            parent,
            "Risk Assessment",
            "Assets, threats, vulnerabilities, CIA impact, and risk analysis.",
            "risk"
        )

    def create_malware_page(self, parent):
        self.create_analysis_page(
            parent,
            "Malware Analysis",
            "Educational analysis of malware types, attack stages, impacts, and safeguards.",
            "malware"
        )

    def create_network_attacks_page(self, parent):
        self.create_analysis_page(
            parent,
            "Network Attack Analysis",
            "Common network attacks, detection indicators, and security safeguards.",
            "network"
        )

    def create_security_rules_page(self, parent):
        self.create_analysis_page(
            parent,
            "Security Rules",
            "Recommended network and information security practices.",
            "rules"
        )

    # ========================================================
    # WEB SECURITY
    # ========================================================

    def create_web_security_page(self, parent):

        self.create_page_heading(
            parent,
            "Web Application Security",
            "Review common web attacks and run safe local security demonstrations."
        )

        controls = tk.Frame(parent, bg=COLORS["panel"])
        controls.pack(fill="x", padx=12, pady=8)

        tk.Label(
            controls,
            text="Test input:",
            bg=COLORS["panel"],
            fg=COLORS["text"]
        ).pack(anchor="w", padx=10, pady=(8, 3))

        self.web_input = tk.StringVar(
            value="<script>alert('test')</script>"
        )

        tk.Entry(
            controls,
            textvariable=self.web_input,
            bg=COLORS["input"],
            fg=COLORS["text"],
            insertbackground="white",
            relief="flat"
        ).pack(fill="x", padx=10, pady=5)

        buttons = tk.Frame(controls, bg=COLORS["panel"])
        buttons.pack(fill="x", padx=8, pady=8)

        self.make_button(
            buttons,
            "Run XSS Encoding Demo",
            self.run_xss_demo
        ).pack(side="left", padx=3)

        self.make_button(
            buttons,
            "Run SQL Injection Prevention Demo",
            self.run_sql_demo
        ).pack(side="left", padx=3)

        self.make_button(
            buttons,
            "Test CSRF Token",
            self.run_csrf_demo
        ).pack(side="left", padx=3)

        self.web_text = self.create_text_area(parent)

    # ========================================================
    # CRYPTOGRAPHY
    # ========================================================

    def create_crypto_page(self, parent):

        self.create_page_heading(
            parent,
            "Cryptography and Data Integrity",
            "SHA-256 hashing, AES-GCM encryption, and tampering detection demonstrations."
        )

        frame = tk.Frame(parent, bg=COLORS["panel"])
        frame.pack(fill="x", padx=12, pady=10)

        tk.Label(
            frame,
            text="Text to protect:",
            bg=COLORS["panel"],
            fg=COLORS["text"]
        ).pack(anchor="w", padx=10, pady=(10, 4))

        self.crypto_input = tk.StringVar(
            value="NetGuard Cybersecurity Project"
        )

        tk.Entry(
            frame,
            textvariable=self.crypto_input,
            bg=COLORS["input"],
            fg=COLORS["text"],
            insertbackground="white",
            relief="flat"
        ).pack(fill="x", padx=10, pady=5)

        buttons = tk.Frame(frame, bg=COLORS["panel"])
        buttons.pack(fill="x", padx=8, pady=8)

        self.make_button(
            buttons,
            "Calculate SHA-256",
            self.run_hash_demo
        ).pack(side="left", padx=3)

        self.make_button(
            buttons,
            "AES-GCM Encrypt / Decrypt",
            self.run_aes_demo
        ).pack(side="left", padx=3)

        self.make_button(
            buttons,
            "Tampering Detection Test",
            self.run_tampering_demo
        ).pack(side="left", padx=3)

        self.crypto_text = self.create_text_area(parent)

    # ========================================================
    # FIREWALL MANAGER
    # ========================================================

    def create_firewall_page(self, parent):

        self.create_page_heading(
            parent,
            "Windows Defender Firewall Manager",
            "Manage NetGuard-created firewall rules. All changes require manual confirmation."
        )

        form = tk.Frame(parent, bg=COLORS["panel"])
        form.pack(fill="x", padx=12, pady=10)

        tk.Label(
            form,
            text="IP Address:",
            bg=COLORS["panel"],
            fg=COLORS["text"]
        ).grid(row=0, column=0, padx=10, pady=14)

        self.firewall_ip = tk.StringVar()

        tk.Entry(
            form,
            textvariable=self.firewall_ip,
            bg=COLORS["input"],
            fg=COLORS["text"],
            insertbackground="white",
            relief="flat",
            width=28
        ).grid(row=0, column=1, padx=5, pady=14)

        self.make_button(
            form,
            "Block IP Address",
            self.block_firewall_ip,
            COLORS["red"]
        ).grid(row=0, column=2, padx=10, pady=10)

        self.make_button(
            form,
            "Refresh Rules",
            self.refresh_firewall
        ).grid(row=0, column=3, padx=5, pady=10)

        self.firewall_status = tk.Label(
            parent,
            text="Firewall status: Checking...",
            bg=COLORS["background"],
            fg=COLORS["yellow"],
            font=("Segoe UI", 9)
        )
        self.firewall_status.pack(anchor="w", padx=18, pady=5)

        rules_frame = tk.Frame(parent, bg=COLORS["panel"])
        rules_frame.pack(
            fill="both",
            expand=True,
            padx=12,
            pady=10
        )

        tk.Label(
            rules_frame,
            text="NetGuard-Managed Rules",
            bg=COLORS["panel"],
            fg=COLORS["accent"],
            font=("Segoe UI", 11, "bold")
        ).pack(anchor="w", padx=10, pady=8)

        self.firewall_tree = ttk.Treeview(
            rules_frame,
            columns=("name", "details"),
            show="headings"
        )

        self.firewall_tree.heading("name", text="Rule Name")
        self.firewall_tree.heading("details", text="Details")

        self.firewall_tree.column("name", width=400)
        self.firewall_tree.column("details", width=500)

        self.firewall_tree.pack(
            fill="both",
            expand=True,
            padx=8,
            pady=5
        )

        self.make_button(
            rules_frame,
            "Remove Selected NetGuard Rule",
            self.remove_firewall_rule,
            COLORS["red"]
        ).pack(anchor="w", padx=10, pady=10)

        tk.Label(
            parent,
            text="NetGuard does not disable Windows Firewall or remove rules belonging to other applications.",
            bg=COLORS["background"],
            fg=COLORS["muted"],
            font=("Segoe UI", 8)
        ).pack(anchor="w", padx=18, pady=5)

    # ========================================================
    # REPORTS
    # ========================================================

    def create_reports_page(self, parent):

        self.create_page_heading(
            parent,
            "Reports and Data Export",
            "Generate traffic exports and HTML security reports."
        )

        frame = tk.Frame(parent, bg=COLORS["panel"])
        frame.pack(fill="x", padx=12, pady=12)

        self.make_button(
            frame,
            "Export Captured Packets to CSV",
            self.export_live_csv
        ).pack(anchor="w", padx=12, pady=8)

        self.make_button(
            frame,
            "Generate Packet CSV Report",
            self.export_packet_report
        ).pack(anchor="w", padx=12, pady=8)

        self.make_button(
            frame,
            "Generate Alert CSV Report",
            self.export_alert_report
        ).pack(anchor="w", padx=12, pady=8)

        self.make_button(
            frame,
            "Generate HTML Security Report",
            self.generate_html_report
        ).pack(anchor="w", padx=12, pady=8)

        self.report_text = self.create_text_area(parent, height=12)

        self.set_text(
            self.report_text,
            "Reports generated by NetGuard will be saved by the report module.\n"
            "Use the buttons above to create a report."
        )

    # ========================================================
    # ABOUT / TEAM
    # ========================================================

    def create_about_page(self, parent):

        self.create_page_heading(
            parent,
            "About NetGuard",
            "Network Traffic Analysis, Anomaly Detection and Firewall Management System."
        )

        content = tk.Frame(parent, bg=COLORS["panel"])
        content.pack(fill="both", expand=True, padx=15, pady=12)

        about_text = """
NETGUARD
Network Traffic Analysis, Anomaly Detection and Firewall Management System

PROJECT PURPOSE
NetGuard is an educational cybersecurity application designed to monitor
network traffic, inspect packets, identify selected anomalous patterns,
analyze common security threats, and demonstrate defensive controls.

CORE TECHNOLOGIES
• Python
• Tkinter desktop graphical interface
• Scapy packet capture and inspection
• Matplotlib traffic visualization
• SQLite database
• Windows Defender Firewall integration
• SHA-256 hashing
• AES-256-GCM authenticated encryption

PROJECT TEAM

1. Sayed Qalb e Hussain
   Registration No: 74227

2. Muhammad Awais
   Registration No: 74304

3. Abdul Wahab
   Registration No: 74781

IMPORTANT SECURITY NOTES
• Only monitor networks you are authorized to inspect.
• Alerts are indicators and do not prove malicious activity.
• Malware analysis is educational; this application does not execute malware.
• Web security demonstrations are local and controlled.
• Firewall changes require explicit confirmation and administrator privileges.
• Cryptographic demonstration keys are temporary and are not a production
  key-management solution.

NetGuard is an academic project and is not a replacement for a commercial
firewall, enterprise intrusion detection system, or professional security audit.
"""

        text = tk.Text(
            content,
            bg=COLORS["input"],
            fg=COLORS["text"],
            font=("Consolas", 10),
            relief="flat",
            wrap="word",
            padx=18,
            pady=18
        )

        text.pack(fill="both", expand=True, padx=10, pady=10)
        text.insert("1.0", about_text)
        text.config(state="disabled")

    # ========================================================
    # INITIAL ANALYSIS PAGE DATA
    # ========================================================

    def load_analysis_pages(self):

        # Do not reset self.analysis_texts here.
        # The widgets were registered during create_interface().
        for key in ("risk", "malware", "network", "rules"):
            self.refresh_analysis_page(key)

    def refresh_analysis_page(self, key):

        widget = self.analysis_texts.get(key)

        if widget is None:
            return

        try:

            if key == "risk":
                content = self.get_risk_information()

            elif key == "malware":
                content = self.get_malware_information()

            elif key == "network":
                content = self.get_network_attack_information()

            elif key == "rules":
                content = self.security_rules.get_all_rules()

            else:
                content = "No information available."

            self.set_text(widget, content)

        except Exception as error:
            self.set_text(
                widget,
                f"Could not load information:\n{error}"
            )

    def get_risk_information(self):

        parts = [
            "NETGUARD RISK ASSESSMENT",
            "=" * 55,
            display_value(get_object_summary(self.risk_assessment))
        ]

        for attribute in (
            "assets",
            "threats",
            "vulnerabilities",
            "security_rules",
            "cia_analysis"
        ):

            if hasattr(self.risk_assessment, attribute):
                parts.append(
                    f"\n{attribute.upper()}\n"
                    + display_value(
                        getattr(self.risk_assessment, attribute)
                    )
                )

        return "\n".join(parts)

    def get_malware_information(self):

        parts = [
            "MALWARE ANALYSIS",
            "=" * 55,
            display_value(get_object_summary(self.malware_analysis))
        ]

        try:
            malware = self.malware_analysis.get_all_malware()
            parts.append("\nMALWARE TYPES\n")
            parts.append(display_value(malware))

        except Exception as error:
            parts.append(
                f"\nCould not retrieve malware types: {error}"
            )

        return "\n".join(parts)

    def get_network_attack_information(self):

        parts = [
            "NETWORK ATTACK ANALYSIS",
            "=" * 55,
            display_value(get_object_summary(self.network_attacks))
        ]

        try:
            attacks = self.network_attacks.get_all_attacks()
            parts.append("\nNETWORK ATTACKS\n")
            parts.append(display_value(attacks))

        except Exception as error:
            parts.append(
                f"\nCould not retrieve attacks: {error}"
            )

        return "\n".join(parts)

    # ========================================================
    # WEB SECURITY DEMONSTRATIONS
    # ========================================================

    def run_xss_demo(self):

        try:
            result = self.web_security.xss_output_encoding_demo(
                self.web_input.get()
            )

            self.set_text(
                self.web_text,
                "XSS OUTPUT ENCODING DEMONSTRATION\n"
                + "=" * 45
                + "\n\nInput:\n"
                + self.web_input.get()
                + "\n\nEncoded output:\n"
                + display_value(result)
                + "\n\nThis demonstrates output encoding. "
                  "It does not execute the supplied input."
            )

        except Exception as error:
            messagebox.showerror("XSS Demo Error", str(error))

    def run_sql_demo(self):

        try:
            result = self.web_security.sql_injection_prevention_demo(
                self.web_input.get()
            )

            self.set_text(
                self.web_text,
                "SQL INJECTION PREVENTION DEMONSTRATION\n"
                + "=" * 45
                + "\n\n"
                + display_value(result)
                + "\n\nThe demonstration uses parameterized query handling."
            )

        except Exception as error:
            messagebox.showerror("SQL Demo Error", str(error))

    def run_csrf_demo(self):

        try:
            token = self.web_security.generate_csrf_token()

            valid_result = self.web_security.validate_csrf_token(
                token,
                token
            )

            invalid_result = self.web_security.validate_csrf_token(
                "invalid-token",
                token
            )

            self.set_text(
                self.web_text,
                "CSRF TOKEN VALIDATION DEMONSTRATION\n"
                + "=" * 45
                + f"\nGenerated token: {token}"
                + f"\nValid token accepted: {valid_result}"
                + f"\nInvalid token accepted: {invalid_result}"
            )

        except Exception as error:
            messagebox.showerror("CSRF Demo Error", str(error))

    # ========================================================
    # CRYPTOGRAPHY DEMONSTRATIONS
    # ========================================================

    def run_hash_demo(self):

        try:
            data = self.crypto_input.get()
            result = self.crypto_manager.calculate_sha256(data)

            self.set_text(
                self.crypto_text,
                "SHA-256 HASH DEMONSTRATION\n"
                + "=" * 45
                + f"\nInput: {data}"
                + f"\n\nSHA-256:\n{result}"
                + "\n\nSHA-256 is a one-way cryptographic hash function."
            )

        except Exception as error:
            messagebox.showerror("Hash Error", str(error))

    def run_aes_demo(self):

        try:
            plaintext = self.crypto_input.get()
            key = self.crypto_manager.generate_key()

            encrypted = self.crypto_manager.encrypt_data(
                plaintext,
                key
            )

            decrypted = self.crypto_manager.decrypt_data(
                encrypted["ciphertext"],
                encrypted["nonce"],
                key
            )

            self.set_text(
                self.crypto_text,
                "AES-GCM ENCRYPTION DEMONSTRATION\n"
                + "=" * 45
                + f"\nOriginal text:\n{plaintext}"
                + f"\n\nEncrypted data:\n"
                + display_value(encrypted)
                + f"\n\nDecrypted text:\n{display_value(decrypted)}"
                + "\n\nThe encryption key exists only for this demonstration. "
                  "It is not saved or managed as a production key."
            )

        except Exception as error:
            messagebox.showerror("Encryption Error", str(error))

    def run_tampering_demo(self):

        try:
            result = self.crypto_manager.demonstrate_tampering_detection()

            self.set_text(
                self.crypto_text,
                "DATA TAMPERING DETECTION TEST\n"
                + "=" * 45
                + "\n"
                + display_value(result)
                + "\n\nThe test demonstrates integrity verification "
                  "and authenticated encryption behavior."
            )

        except Exception as error:
            messagebox.showerror("Tampering Test Error", str(error))

    # ========================================================
    # PACKET CAPTURE
    # ========================================================

    def start_capture(self):

        if self.capture_running:
            return

        try:
            self.capture_error = None

            # Reset detector state for a fresh session.
            try:
                self.anomaly_detector.reset()
            except Exception:
                pass

            self.capture.start_capture()

            self.capture_running = True
            self.session_start = time.time()

            self.start_button.config(state="disabled")
            self.stop_button.config(state="normal")

            self.status_label.config(
                text="● CAPTURING",
                fg=COLORS["green"]
            )

        except Exception as error:

            self.capture_running = False

            messagebox.showerror(
                "Capture Error",
                f"Could not start packet capture:\n\n{error}\n\n"
                "On Windows, packet capture may require administrator "
                "privileges and a working Npcap installation."
            )

    def stop_capture(self):

        if not self.capture_running:
            return

        try:
            self.capture.stop_capture()

        except Exception as error:
            print("Capture stop error:", error)

        self.capture_running = False

        self.start_button.config(state="normal")
        self.stop_button.config(state="disabled")

        self.status_label.config(
            text="● STOPPED",
            fg=COLORS["red"]
        )

    # ========================================================
    # PACKET QUEUE PROCESSING
    # ========================================================

    def process_packet_queue(self):

        if self.closing:
            return

        try:
            processed = 0
            maximum_per_cycle = 300

            while processed < maximum_per_cycle:

                try:
                    item = self.capture_queue.get_nowait()
                except queue.Empty:
                    break

                processed += 1

                # PacketCapture stores (info, packet).
                if isinstance(item, tuple) and len(item) == 2:
                    info, packet = item
                    self.handle_packet(info, packet)
                else:
                    print("Unexpected capture queue item:", item)

        except Exception as error:
            print("Packet queue processing error:", error)

        if not self.closing:
            self.root.after(200, self.process_packet_queue)

    # ========================================================
    # PACKET HANDLING
    # ========================================================

    def handle_packet(self, info, packet):

        try:
            self.total_packets += 1
            self.total_bytes += int(info.get("size", 0))

            protocol = str(
                info.get("protocol", "OTHER")
            ).upper()

            self.protocol_counts[protocol] += 1
            self.source_counts[
                str(info.get("source", ""))
            ] += 1

            self.packet_counter += 1
            packet_id = self.packet_counter

            info = dict(info)

            self.packet_records.append(info)
            self.packet_buffer.append((packet_id, info, packet))
            self.packet_objects[packet_id] = packet

            # Keep packet object storage limited.
            while len(self.packet_objects) > MAX_PACKET_ROWS:
                oldest_id = min(self.packet_objects)
                self.packet_objects.pop(oldest_id, None)

            if self.database_available:
                try:
                    save_packet(info)
                except Exception as error:
                    print("Database packet error:", error)

            # Dashboard
            self.dashboard_tree.insert(
                "",
                0,
                values=(
                    info.get("time", ""),
                    info.get("source", ""),
                    info.get("destination", ""),
                    protocol,
                    info.get("size", 0)
                )
            )

            rows = self.dashboard_tree.get_children()

            if len(rows) > MAX_PACKET_ROWS:
                self.dashboard_tree.delete(rows[-1])

            # Packet analyzer
            expression = self.filter_var.get().strip()

            if (
                not expression
                or self.packet_matches_filter(info, expression)
            ):
                self.insert_analyzer_row(packet_id, info)

            self.update_statistics()
            self.check_anomalies(info)

        except Exception as error:
            print("Packet handling error:", error)

    def update_statistics(self):

        self.stat_labels["packets"].config(
            text=f"{self.total_packets:,}"
        )

        self.stat_labels["bytes"].config(
            text=format_bytes(self.total_bytes)
        )

        self.stat_labels["tcp"].config(
            text=str(self.protocol_counts["TCP"])
        )

        self.stat_labels["udp"].config(
            text=str(self.protocol_counts["UDP"])
        )

        self.stat_labels["alerts"].config(
            text=str(self.alert_counter)
        )

    # ========================================================
    # PACKET FILTERING
    # ========================================================

    def packet_matches_filter(self, info, expression):

        expression = expression.strip().lower()

        if not expression:
            return True

        protocol = str(
            info.get("protocol", "")
        ).lower()

        if expression in (
            "tcp", "udp", "icmp", "icmpv6", "arp", "ipv6"
        ):
            return protocol == expression

        if expression == "ip":
            return protocol not in ("arp", "other")

        match = re.fullmatch(
            r"(ip\.src|ip\.dst|tcp\.srcport|tcp\.dstport|"
            r"tcp\.port|udp\.srcport|udp\.dstport|udp\.port)"
            r"\s*==\s*(.+)",
            expression
        )

        if not match:
            raise ValueError(
                "Unsupported filter. Examples:\n"
                "tcp\n"
                "udp\n"
                "arp\n"
                "ip.src == 192.168.1.1\n"
                "ip.dst == 8.8.8.8\n"
                "tcp.dstport == 443\n"
                "udp.port == 53"
            )

        field, value = match.groups()
        value = value.strip()

        if field == "ip.src":
            return str(
                info.get("source", "")
            ).lower() == value

        if field == "ip.dst":
            return str(
                info.get("destination", "")
            ).lower() == value

        if field.startswith("tcp.") and protocol != "tcp":
            return False

        if field.startswith("udp.") and protocol != "udp":
            return False

        source_port = str(info.get("source_port", ""))
        destination_port = str(info.get("destination_port", ""))

        if field.endswith("srcport"):
            return source_port == value

        if field.endswith("dstport"):
            return destination_port == value

        if field in ("tcp.port", "udp.port"):
            return (
                source_port == value
                or destination_port == value
            )

        return False

    def insert_analyzer_row(self, packet_id, info):

        iid = str(packet_id)

        if self.analyzer_tree.exists(iid):
            return

        self.analyzer_tree.insert(
            "",
            "end",
            iid=iid,
            values=(
                packet_id,
                info.get("time", ""),
                info.get("source", ""),
                info.get("destination", ""),
                info.get("protocol", ""),
                info.get("size", ""),
                info.get("source_port", ""),
                info.get("destination_port", "")
            )
        )

    def apply_filter(self):

        expression = self.filter_var.get().strip()

        try:
            if expression:
                # Validate syntax before filtering.
                self.packet_matches_filter(
                    {
                        "source": "",
                        "destination": "",
                        "protocol": "",
                        "source_port": "",
                        "destination_port": ""
                    },
                    expression
                )

        except ValueError as error:
            messagebox.showwarning("Invalid Filter", str(error))
            return

        self.analyzer_tree.delete(
            *self.analyzer_tree.get_children()
        )

        for packet_id, info, packet in self.packet_buffer:

            try:
                if self.packet_matches_filter(info, expression):
                    self.insert_analyzer_row(packet_id, info)

            except ValueError:
                return

    def clear_filter(self):

        self.filter_var.set("")
        self.apply_filter()

    # ========================================================
    # PACKET DETAILS
    # ========================================================

    def show_packet_details(self, event=None):

        selection = self.analyzer_tree.selection()

        if not selection:
            return

        try:
            packet_id = int(selection[0])
        except (ValueError, TypeError):
            return

        packet = self.packet_objects.get(packet_id)

        if packet is None:
            return

        try:
            result = self.packet_analyzer.analyze(packet)

            self.set_text(
                self.details_text,
                "PACKET ANALYZER RESULT\n"
                + "=" * 45
                + "\n"
                + display_value(result)
            )

        except Exception as error:

            # Fallback: show Scapy layer fields.
            details = []

            try:
                for layer_class in packet.layers():

                    layer = packet.getlayer(layer_class)

                    if layer is None:
                        continue

                    details.append(
                        f"\n========== {layer_class.__name__} =========="
                    )

                    for field, value in layer.fields.items():
                        details.append(f"{field}: {value}")

            except Exception as fallback_error:
                details.append(str(fallback_error))

            self.set_text(
                self.details_text,
                "Packet analyzer fallback view\n"
                f"Analyzer error: {error}\n\n"
                + "\n".join(details)
            )

        try:
            raw_data = bytes(packet)

            lines = [
                f"Packet Length: {len(raw_data)} bytes",
                ""
            ]

            for offset in range(0, len(raw_data), 16):

                chunk = raw_data[offset:offset + 16]

                hex_part = " ".join(
                    f"{byte:02X}" for byte in chunk
                )

                ascii_part = "".join(
                    chr(byte) if 32 <= byte <= 126 else "."
                    for byte in chunk
                )

                lines.append(
                    f"{offset:04X}  {hex_part:<48}  {ascii_part}"
                )

            self.set_text(self.raw_text, "\n".join(lines))

        except Exception as error:
            self.set_text(
                self.raw_text,
                f"Could not display raw data: {error}"
            )

    # ========================================================
    # ANOMALY DETECTION
    # ========================================================

    def check_anomalies(self, packet_info):

        try:
            alerts = self.anomaly_detector.check_packet(packet_info)

            for alert in alerts:
                self.raise_alert(alert)

        except Exception as error:
            print("Anomaly detection error:", error)

    def raise_alert(self, message):

        now = time.time()
        previous = self.last_alert_time.get(message, 0)

        if now - previous < 10:
            return

        self.last_alert_time[message] = now
        self.alert_counter += 1

        alert_time = datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        self.alert_tree.insert(
            "",
            0,
            values=(alert_time, message)
        )

        rows = self.alert_tree.get_children()

        if len(rows) > MAX_ALERT_ROWS:
            self.alert_tree.delete(rows[-1])

        if self.database_available:
            try:
                save_alert(message)
            except Exception as error:
                print("Alert database error:", error)

        if hasattr(self, "stat_labels"):
            self.stat_labels["alerts"].config(
                text=str(self.alert_counter)
            )

    # ========================================================
    # LIVE GRAPH
    # ========================================================

    def update_graph(self):

        if self.closing:
            return

        try:
            self.graph_tcp.append(
                self.protocol_counts["TCP"]
            )

            self.graph_udp.append(
                self.protocol_counts["UDP"]
            )

            self.graph_icmp.append(
                self.protocol_counts["ICMP"]
                + self.protocol_counts["ICMPv6"]
            )

            other_count = sum(
                count
                for protocol, count in self.protocol_counts.items()
                if protocol not in (
                    "TCP", "UDP", "ICMP", "ICMPv6"
                )
            )

            self.graph_other.append(other_count)

            self.axis.clear()
            self.axis.set_facecolor(COLORS["panel"])

            self.axis.plot(
                list(self.graph_tcp),
                label="TCP",
                color="#38bdf8",
                linewidth=2
            )

            self.axis.plot(
                list(self.graph_udp),
                label="UDP",
                color="#34d399",
                linewidth=2
            )

            self.axis.plot(
                list(self.graph_icmp),
                label="ICMP",
                color="#fb7185",
                linewidth=2
            )

            self.axis.plot(
                list(self.graph_other),
                label="Other / ARP",
                color="#fbbf24",
                linewidth=1.5
            )

            self.axis.set_xlabel(
                "Recent Updates",
                color=COLORS["text"]
            )

            self.axis.set_ylabel(
                "Cumulative Packets",
                color=COLORS["text"]
            )

            self.axis.tick_params(colors=COLORS["text"])
            self.axis.grid(alpha=0.2)

            self.axis.legend(
                facecolor=COLORS["panel"],
                labelcolor=COLORS["text"]
            )

            self.figure.tight_layout()
            self.canvas.draw_idle()

        except Exception as error:
            print("Graph update error:", error)

        if not self.closing:
            self.root.after(1000, self.update_graph)

    # ========================================================
    # FIREWALL MANAGEMENT
    # ========================================================

    def refresh_firewall(self):

        if not hasattr(self, "firewall_tree"):
            return

        self.firewall_tree.delete(
            *self.firewall_tree.get_children()
        )

        try:
            status = self.firewall_manager.get_firewall_status()
            rules = self.firewall_manager.list_netguard_rules()

            self.firewall_status.config(
                text=f"Windows Firewall Status: {display_value(status)}",
                fg=COLORS["green"]
            )

            if isinstance(rules, dict):
                rule_items = list(rules.items())
            else:
                rule_items = [
                    (str(index + 1), rule)
                    for index, rule in enumerate(rules or [])
                ]

            for name, details in rule_items:

                self.firewall_tree.insert(
                    "",
                    "end",
                    values=(str(name), display_value(details))
                )

        except Exception as error:

            self.firewall_status.config(
                text=f"Could not load firewall information: {error}",
                fg=COLORS["red"]
            )

    def block_firewall_ip(self):

        raw_ip = self.firewall_ip.get().strip()

        if not raw_ip:
            messagebox.showwarning(
                "Missing IP Address",
                "Enter an IP address first."
            )
            return

        try:
            ipaddress.ip_address(raw_ip)

        except ValueError:
            messagebox.showwarning(
                "Invalid IP Address",
                "Enter a valid IP address."
            )
            return

        confirmed = messagebox.askyesno(
            "Confirm Firewall Change",
            f"Create a NetGuard outbound blocking rule for:\n\n"
            f"{raw_ip}\n\n"
            "This changes Windows Defender Firewall settings.\n"
            "Continue?"
        )

        if not confirmed:
            return

        try:
            result = self.firewall_manager.block_ip(
                raw_ip,
                confirmed=True
            )

            self.refresh_firewall()

            messagebox.showinfo(
                "Firewall Result",
                display_value(result)
            )

        except Exception as error:
            messagebox.showerror(
                "Firewall Error",
                str(error)
            )

    def remove_firewall_rule(self):

        selection = self.firewall_tree.selection()

        if not selection:
            messagebox.showwarning(
                "Select Rule",
                "Select a NetGuard rule first."
            )
            return

        values = self.firewall_tree.item(
            selection[0],
            "values"
        )

        if not values:
            return

        rule_name = values[0]

        confirmed = messagebox.askyesno(
            "Confirm Rule Removal",
            f"Remove this NetGuard firewall rule?\n\n{rule_name}"
        )

        if not confirmed:
            return

        try:
            result = self.firewall_manager.remove_rule(
                rule_name,
                confirmed=True
            )

            self.refresh_firewall()

            messagebox.showinfo(
                "Firewall Result",
                display_value(result)
            )

        except Exception as error:
            messagebox.showerror(
                "Firewall Error",
                str(error)
            )

    # ========================================================
    # CSV AND HTML REPORTS
    # ========================================================

    def export_live_csv(self):

        if not self.packet_records:
            messagebox.showinfo(
                "Export",
                "No live packets are available to export yet."
            )
            return

        filename = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV Files", "*.csv")],
            initialfile="NetGuard_Live_Traffic.csv"
        )

        if not filename:
            return

        fields = [
            "timestamp",
            "time",
            "source",
            "destination",
            "protocol",
            "size",
            "source_port",
            "destination_port",
            "tcp_syn"
        ]

        try:
            with open(
                filename,
                "w",
                newline="",
                encoding="utf-8"
            ) as file:

                writer = csv.DictWriter(
                    file,
                    fieldnames=fields,
                    extrasaction="ignore"
                )

                writer.writeheader()
                writer.writerows(self.packet_records)

            messagebox.showinfo(
                "Export Successful",
                f"Live packet data exported:\n{filename}"
            )

        except Exception as error:
            messagebox.showerror("Export Error", str(error))

    def export_packet_report(self):

        try:
            result = self.report_generator.export_packets_csv()

            self.set_text(
                self.report_text,
                "PACKET CSV REPORT\n"
                + "=" * 40
                + "\n"
                + display_value(result)
            )

            messagebox.showinfo(
                "Report Generated",
                display_value(result)
            )

        except Exception as error:
            messagebox.showerror("Report Error", str(error))

    def export_alert_report(self):

        try:
            result = self.report_generator.export_alerts_csv()

            self.set_text(
                self.report_text,
                "ALERT CSV REPORT\n"
                + "=" * 40
                + "\n"
                + display_value(result)
            )

            messagebox.showinfo(
                "Report Generated",
                display_value(result)
            )

        except Exception as error:
            messagebox.showerror("Report Error", str(error))

    def generate_html_report(self):

        try:
            result = self.report_generator.generate_html_report()

            if hasattr(self, "report_text"):
                self.set_text(
                    self.report_text,
                    "HTML SECURITY REPORT\n"
                    + "=" * 40
                    + "\n"
                    + display_value(result)
                )

            messagebox.showinfo(
                "HTML Report Generated",
                display_value(result)
            )

        except Exception as error:
            messagebox.showerror("Report Error", str(error))

    # ========================================================
    # DATABASE VIEWER
    # ========================================================

    def open_database_viewer(self):

        if not self.database_available:
            messagebox.showerror(
                "Database Error",
                "The NetGuard database is not available."
            )
            return

        window = tk.Toplevel(self.root)
        window.title("NetGuard | Database Records")
        window.geometry("1100x650")
        window.configure(bg=COLORS["background"])

        notebook = ttk.Notebook(window)
        notebook.pack(fill="both", expand=True, padx=10, pady=10)

        packet_frame = tk.Frame(
            notebook,
            bg=COLORS["background"]
        )

        alert_frame = tk.Frame(
            notebook,
            bg=COLORS["background"]
        )

        notebook.add(packet_frame, text="Packet Records")
        notebook.add(alert_frame, text="Anomaly Alerts")

        packet_columns = (
            "id",
            "source",
            "destination",
            "protocol",
            "size",
            "time"
        )

        packet_tree = ttk.Treeview(
            packet_frame,
            columns=packet_columns,
            show="headings"
        )

        for column in packet_columns:
            packet_tree.heading(
                column,
                text=column.replace("_", " ").title()
            )
            packet_tree.column(column, width=150)

        packet_tree.pack(
            fill="both",
            expand=True,
            padx=5,
            pady=5
        )

        alert_columns = ("id", "message", "time")

        alert_tree = ttk.Treeview(
            alert_frame,
            columns=alert_columns,
            show="headings"
        )

        for column in alert_columns:
            alert_tree.heading(
                column,
                text=column.replace("_", " ").title()
            )
            alert_tree.column(column, width=250)

        alert_tree.pack(
            fill="both",
            expand=True,
            padx=5,
            pady=5
        )

        try:
            for record in get_all_packets():
                packet_tree.insert("", "end", values=record)

            for record in get_all_alerts():
                alert_tree.insert("", "end", values=record)

        except Exception as error:
            messagebox.showerror("Database Error", str(error))

    def refresh_database_views(self):
        """Reserved for database refresh actions."""
        return

    # ========================================================
    # APPLICATION CLOSE
    # ========================================================

    def close_application(self):

        if self.closing:
            return

        self.closing = True

        try:
            if self.capture_running:
                self.capture.stop_capture()

        except Exception as error:
            print("Capture shutdown error:", error)

        self.capture_running = False

        try:
            plt.close(self.figure)
        except Exception:
            pass

        self.root.destroy()


# ============================================================
# APPLICATION ENTRY POINT
# ============================================================

if __name__ == "__main__":

    root = tk.Tk()

    try:
        app = NetGuardApp(root)
        root.mainloop()

    except Exception as error:

        print("NetGuard startup error:")
        traceback.print_exc()

        try:
            messagebox.showerror(
                "NetGuard Startup Error",
                f"The application could not start:\n\n{error}\n\n"
                "Check that all project modules are in the same folder."
            )

        except Exception:
            pass
