import sys
import subprocess
import csv
import datetime
from PyQt5.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
                             QLabel, QLineEdit, QPushButton, QTableWidget, QTableWidgetItem,
                             QHeaderView, QFileDialog, QProgressBar, QTabWidget, QCheckBox,
                             QComboBox, QTextEdit, QGroupBox, QGridLayout)
from PyQt5.QtCore import QThread, pyqtSignal, Qt
from PyQt5.QtGui import QColor, QFont

class ScannerThread(QThread):
    result = pyqtSignal(str, str, str)
    log_msg = pyqtSignal(str)
    finished = pyqtSignal()
    progress = pyqtSignal(int)

    def __init__(self, target_ip, profile, use_frag, use_decoy, spoof_mac, timing):
        super().__init__()
        self.target_ip = target_ip
        self.profile = profile
        self.use_frag = use_frag
        self.use_decoy = use_decoy
        self.spoof_mac = spoof_mac
        self.timing = timing

    def run(self):
        try:
            self.progress.emit(5)
            self.log_msg.emit(f"Initializing operational sweep on target: {self.target_ip}")

            cmd = ["sudo", "nmap", f"-T{self.timing}", "--stats-every", "3s"]

            if self.profile == "Stealth Discovery (Recommended)":
                cmd.extend(["-sn", "-PR"])
            elif self.profile == "SYN Stealth Sweep":
                cmd.extend(["-sS", "-sn", "-PE", "-PS22,80,443"])
            elif self.profile == "Comprehensive Deep Scan":
                cmd.extend(["-sS", "-O", "-sV", "--max-retries", "1", "--host-timeout", "10m"])

            if self.use_frag and "-sn" not in cmd:
                cmd.append("-f")
                self.log_msg.emit("OpSec: Packet fragmentation engaged.")
            elif self.use_frag:
                self.log_msg.emit("OpSec Override: Fragmentation (-f) disabled to prevent conflict with Host Discovery (-sn).")

            if self.use_decoy:
                cmd.extend(["-D", "RND:3"])
                self.log_msg.emit("OpSec: Decoy routing engaged.")
            if self.spoof_mac:
                self.log_msg.emit("OpSec Warning: MAC Spoofing is active. Ensure promiscuous mode or expect zero host returns.")
                cmd.extend(["--spoof-mac", "0"])

            cmd.append(self.target_ip)

            self.log_msg.emit(f"Executing payload: {' '.join(cmd)}")
            self.progress.emit(10)

            process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)

            ip_address = ""
            mac_address = ""
            vendor = ""

            for line in process.stdout:
                clean_line = line.strip()

                if "Warning:" in clean_line or "Error:" in clean_line or "QUITTING!" in clean_line:
                    self.log_msg.emit(f"NMAP DIAGNOSTIC: {clean_line}")

                if "About" in clean_line and "% done" in clean_line:
                    try:
                        percent_str = clean_line.split("% done")[0].split()[-1]
                        val = int(float(percent_str))
                        mapped_progress = 10 + int((val / 100) * 85)
                        self.progress.emit(mapped_progress)
                    except Exception:
                        pass

                elif clean_line.startswith("Nmap scan report for"):
                    parts = clean_line.split()
                    ip_address = parts[-1].strip("()")

                elif clean_line.startswith("MAC Address:"):
                    mac_parts = clean_line.split(" ", 3)
                    if len(mac_parts) >= 3:
                        mac_address = mac_parts[2]
                        vendor = mac_parts[3].strip("()") if len(mac_parts) > 3 else "Unknown"

                    device_type = vendor
                    if "IP Video" in vendor or "Motorola" in vendor or mac_address.lower().startswith("b0:b3:53"):
                        device_type = "Halo 3C Sensor (SP) Target Identified"

                    self.result.emit(ip_address, mac_address, device_type)
                    ip_address = ""
                    mac_address = ""
                    vendor = ""

            process.wait()

            if process.returncode != 0:
                self.log_msg.emit(f"CRITICAL: Nmap exited with abnormal code {process.returncode}. Check parameters.")
            else:
                self.log_msg.emit("Sweep execution complete. Parsing telemetry.")

            self.progress.emit(100)

        except Exception as e:
            self.log_msg.emit(f"System Error: {str(e)}")

        self.finished.emit()

class SPLocator(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Halo 3C Advanced Reconnaissance & OpSec Framework v3.0")
        self.setGeometry(150, 150, 1200, 750)
        self.setStyleSheet("""
            QMainWindow {background-color: #11111b;}
            QLabel {color: #cdd6f4; font-size: 13px; font-weight: bold;}
            QLineEdit, QComboBox, QTextEdit {background-color: #1e1e2e; color: #a6e3a1; border: 1px solid #45475a; padding: 6px; font-size: 13px; border-radius: 3px;}
            QPushButton {background-color: #89b4fa; color: #11111b; font-weight: bold; border-radius: 3px; padding: 8px 16px; font-size: 13px;}
            QPushButton:hover {background-color: #b4befe;}
            QPushButton:disabled {background-color: #313244; color: #a6adc8;}
            QTableWidget {background-color: #1e1e2e; color: #cdd6f4; gridline-color: #313244; border: 1px solid #45475a; font-size: 13px;}
            QHeaderView::section {background-color: #313244; color: #cdd6f4; padding: 5px; border: 1px solid #1e1e2e; font-weight: bold;}
            QProgressBar {border: 1px solid #45475a; border-radius: 3px; text-align: center; color: #cdd6f4; background-color: #1e1e2e;}
            QProgressBar::chunk {background-color: #a6e3a1; width: 10px;}
            QTabWidget::pane {border: 1px solid #45475a; background-color: #1e1e2e;}
            QTabBar::tab {background-color: #181825; color: #a6adc8; padding: 8px 20px; border: 1px solid #45475a; border-bottom: none; border-top-left-radius: 4px; border-top-right-radius: 4px;}
            QTabBar::tab:selected {background-color: #1e1e2e; color: #89b4fa; font-weight: bold;}
            QGroupBox {color: #89b4fa; font-weight: bold; border: 1px solid #45475a; border-radius: 5px; margin-top: 10px;}
            QGroupBox::title {subcontrol-origin: margin; left: 10px; padding: 0 3px 0 3px;}
            QCheckBox {color: #cdd6f4; spacing: 5px;}
            QCheckBox::indicator {width: 16px; height: 16px; border: 1px solid #45475a; background: #313244;}
            QCheckBox::indicator:checked {background: #a6e3a1;}
        """)

        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        main_layout = QVBoxLayout(central_widget)

        self.tabs = QTabWidget()
        main_layout.addWidget(self.tabs)

        self.tab_recon = QWidget()
        self.tab_opsec = QWidget()
        self.tab_logs = QWidget()

        self.tabs.addTab(self.tab_recon, "Active Reconnaissance")
        self.tabs.addTab(self.tab_opsec, "Tactical OpSec Parameters")
        self.tabs.addTab(self.tab_logs, "Operations Log")

        self.setup_recon_tab()
        self.setup_opsec_tab()
        self.setup_logs_tab()

        self.progress_bar = QProgressBar()
        self.progress_bar.setValue(0)
        main_layout.addWidget(self.progress_bar)

        self.scanner_thread = None

    def setup_recon_tab(self):
        layout = QVBoxLayout(self.tab_recon)

        control_layout = QHBoxLayout()
        self.target_label = QLabel("Target CIDR / Host:")
        self.target_input = QLineEdit()
        self.target_input.setText("192.168.1.0/24")

        self.profile_combo = QComboBox()
        self.profile_combo.addItems(["Stealth Discovery (Recommended)", "SYN Stealth Sweep", "Comprehensive Deep Scan"])

        self.scan_button = QPushButton("Engage Sweep")
        self.scan_button.clicked.connect(self.start_scan)

        self.export_button = QPushButton("Export Telemetry")
        self.export_button.clicked.connect(self.export_csv)
        self.export_button.setEnabled(False)

        control_layout.addWidget(self.target_label)
        control_layout.addWidget(self.target_input)
        control_layout.addWidget(self.profile_combo)
        control_layout.addWidget(self.scan_button)
        control_layout.addWidget(self.export_button)
        layout.addLayout(control_layout)

        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels(["IPv4 Address", "Hardware MAC", "Device Signature / Intelligence"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        layout.addWidget(self.table)

    def setup_opsec_tab(self):
        layout = QVBoxLayout(self.tab_opsec)

        shield_group = QGroupBox("Signature Masking & Shielding")
        shield_layout = QGridLayout()

        self.chk_frag = QCheckBox("Packet Fragmentation (-f) [Evade Basic IDS]")
        self.chk_decoy = QCheckBox("Decoy Routing (-D RND:3) [Obfuscate Source]")
        self.chk_mac = QCheckBox("MAC Spoofing (--spoof-mac 0) [Anonymize Hardware]")

        shield_layout.addWidget(self.chk_frag, 0, 0)
        shield_layout.addWidget(self.chk_decoy, 1, 0)
        shield_layout.addWidget(self.chk_mac, 2, 0)
        shield_group.setLayout(shield_layout)

        timing_group = QGroupBox("Temporal Manipulation (T0-T5)")
        timing_layout = QVBoxLayout()

        self.combo_timing = QComboBox()
        self.combo_timing.addItems(["2 (Polite - Stealthy)", "1 (Sneaky)", "3 (Normal)", "4 (Aggressive)", "5 (Insane)"])
        timing_layout.addWidget(QLabel("Select Execution Velocity:"))
        timing_layout.addWidget(self.combo_timing)
        timing_group.setLayout(timing_layout)

        layout.addWidget(shield_group)
        layout.addWidget(timing_group)
        layout.addStretch()

    def setup_logs_tab(self):
        layout = QVBoxLayout(self.tab_logs)
        self.log_area = QTextEdit()
        self.log_area.setReadOnly(True)
        self.log_area.setFont(QFont("Monospace", 10))
        layout.addWidget(self.log_area)

    def log_event(self, message):
        timestamp = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]
        self.log_area.append(f"[{timestamp}] {message}")

    def start_scan(self):
        self.scan_button.setEnabled(False)
        self.export_button.setEnabled(False)
        self.scan_button.setText("Sweep Active...")
        self.table.setRowCount(0)
        self.progress_bar.setValue(0)
        self.log_area.clear()

        target = self.target_input.text()
        profile = self.profile_combo.currentText()
        use_frag = self.chk_frag.isChecked()
        use_decoy = self.chk_decoy.isChecked()
        spoof_mac = self.chk_mac.isChecked()
        timing = self.combo_timing.currentText().split(" ")[0]

        self.scanner_thread = ScannerThread(target, profile, use_frag, use_decoy, spoof_mac, timing)
        self.scanner_thread.result.connect(self.add_result)
        self.scanner_thread.log_msg.connect(self.log_event)
        self.scanner_thread.progress.connect(self.progress_bar.setValue)
        self.scanner_thread.finished.connect(self.scan_complete)
        self.scanner_thread.start()

    def add_result(self, ip, mac, device_type):
        row = self.table.rowCount()
        self.table.insertRow(row)

        ip_item = QTableWidgetItem(ip)
        mac_item = QTableWidgetItem(mac)
        type_item = QTableWidgetItem(device_type)

        if "Target Identified" in device_type:
            alert_color = QColor("#f38ba8")
            type_item.setForeground(alert_color)
            ip_item.setForeground(alert_color)
            mac_item.setForeground(alert_color)
            font = type_item.font()
            font.setBold(True)
            type_item.setFont(font)
            ip_item.setFont(font)
            mac_item.setFont(font)

        self.table.setItem(row, 0, ip_item)
        self.table.setItem(row, 1, mac_item)
        self.table.setItem(row, 2, type_item)
        self.log_event(f"Identified entity at {ip} [{mac}]")

    def scan_complete(self):
        self.scan_button.setEnabled(True)
        self.export_button.setEnabled(True)
        self.scan_button.setText("Engage Sweep")
        self.progress_bar.setValue(100)

    def export_csv(self):
        path, _ = QFileDialog.getSaveFileName(self, "Save Telemetry", "/home/tsann/Documents", "CSV Files (*.csv)")
        if path:
            with open(path, "w", newline="") as stream:
                writer = csv.writer(stream)
                writer.writerow(["IPv4 Address", "Hardware MAC", "Device Signature"])
                for row in range(self.table.rowCount()):
                    rowdata = []
                    for column in range(self.table.columnCount()):
                        item = self.table.item(row, column)
                        if item is not None:
                            rowdata.append(item.text())
                        else:
                            rowdata.append("")
                    writer.writerow(rowdata)
            self.log_event(f"Telemetry securely exported to {path}")

if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = SPLocator()
    window.show()
    sys.exit(app.exec_())
