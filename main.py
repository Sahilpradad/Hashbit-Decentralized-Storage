"""
Hashbit
"""
from __future__ import annotations
import json
import os
import sys
import requests
from pathlib import Path

# ── Web3 / Ethereum ────────────────────────────────────────────────────────────
from web3 import Web3
from eth_account import Account

# ── Cryptography ───────────────────────────────────────────────────────────────
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
import ecies

# ── PyQt5 ─────────────────────────────────────────────────────────────────────
from PyQt5.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QLineEdit, QTextEdit, QPushButton, QTableWidget, 
    QTableWidgetItem, QHeaderView, QTabWidget, QFileDialog
)
from PyQt5.QtCore import Qt
from PyQt5.QtGui import QFontDatabase

# ── THEME IMPORT ──
from designs.CreameTheme import STYLESHEET

# ══════════════════════════════════════════════════════════════════════════════
#  SMART CONTRACT ABI
# ══════════════════════════════════════════════════════════════════════════════
ABI = json.loads("""
[
  {"inputs":[],"stateMutability":"nonpayable","type":"constructor"},
  {"anonymous":false,"inputs":[{"indexed":true,"internalType":"uint256","name":"requestId","type":"uint256"},{"indexed":true,"internalType":"uint256","name":"projectId","type":"uint256"},{"indexed":true,"internalType":"address","name":"junior","type":"address"}],"name":"AccessGranted","type":"event"},
  {"anonymous":false,"inputs":[{"indexed":true,"internalType":"uint256","name":"requestId","type":"uint256"},{"indexed":true,"internalType":"uint256","name":"projectId","type":"uint256"},{"indexed":true,"internalType":"address","name":"junior","type":"address"}],"name":"AccessRequested","type":"event"},
  {"anonymous":false,"inputs":[{"indexed":true,"internalType":"uint256","name":"id","type":"uint256"},{"indexed":false,"internalType":"string","name":"name","type":"string"},{"indexed":false,"internalType":"uint256","name":"parentId","type":"uint256"},{"indexed":false,"internalType":"string","name":"ipfsCID","type":"string"}],"name":"ProjectRegistered","type":"event"},
  {"inputs":[{"internalType":"uint256","name":"_requestId","type":"uint256"},{"internalType":"bytes","name":"_newlyLockedKey","type":"bytes"}],"name":"approveAccess","outputs":[],"stateMutability":"nonpayable","type":"function"},
  {"inputs":[{"internalType":"uint256","name":"_requestId","type":"uint256"}],"name":"getApprovedKey","outputs":[{"internalType":"string","name":"","type":"string"},{"internalType":"bytes","name":"","type":"bytes"}],"stateMutability":"view","type":"function"},
  {"inputs":[{"internalType":"uint256","name":"_projectId","type":"uint256"}],"name":"getProjectSecretForModerator","outputs":[{"internalType":"bytes32","name":"","type":"bytes32"},{"internalType":"bytes","name":"","type":"bytes"}],"stateMutability":"view","type":"function"},
  {"inputs":[{"internalType":"string","name":"_name","type":"string"},{"internalType":"string","name":"_abstract","type":"string"},{"internalType":"bytes32","name":"_hashedCID","type":"bytes32"},{"internalType":"bytes","name":"_encryptedKey","type":"bytes"},{"internalType":"uint256","name":"_parentId","type":"uint256"},{"internalType":"string","name":"_teamNames","type":"string"},{"internalType":"address","name":"_mod","type":"address"},{"internalType":"string","name":"_rawCID","type":"string"}],"name":"registerProject","outputs":[{"internalType":"uint256","name":"","type":"uint256"}],"stateMutability":"nonpayable","type":"function"},
  {"inputs":[{"internalType":"uint256","name":"_projectId","type":"uint256"},{"internalType":"string","name":"_requesterDetails","type":"string"},{"internalType":"string","name":"_juniorPublicKey","type":"string"}],"name":"requestAccess","outputs":[{"internalType":"uint256","name":"","type":"uint256"}],"stateMutability":"nonpayable","type":"function"},
  {"inputs":[],"name":"projectCount","outputs":[{"internalType":"uint256","name":"","type":"uint256"}],"stateMutability":"view","type":"function"},
  {"inputs":[],"name":"requestCount","outputs":[{"internalType":"uint256","name":"","type":"uint256"}],"stateMutability":"view","type":"function"},
  {"inputs":[{"internalType":"uint256","name":"","type":"uint256"}],"name":"projects","outputs":[{"internalType":"uint256","name":"id","type":"uint256"},{"internalType":"string","name":"name","type":"string"},{"internalType":"string","name":"abstract_","type":"string"},{"internalType":"bytes32","name":"hashedCID","type":"bytes32"},{"internalType":"bytes","name":"encryptedKey","type":"bytes"},{"internalType":"uint256","name":"parentId","type":"uint256"},{"internalType":"string","name":"teamNames","type":"string"},{"internalType":"address","name":"moderator","type":"address"},{"internalType":"address","name":"senior","type":"address"},{"internalType":"string","name":"rawCID","type":"string"}],"stateMutability":"view","type":"function"},
  {"inputs":[{"internalType":"uint256","name":"","type":"uint256"}],"name":"requests","outputs":[{"internalType":"uint256","name":"requestId","type":"uint256"},{"internalType":"uint256","name":"projectId","type":"uint256"},{"internalType":"address","name":"juniorRequester","type":"address"},{"internalType":"string","name":"requesterDetails","type":"string"},{"internalType":"string","name":"juniorPublicKey","type":"string"},{"internalType":"bytes","name":"rewrappedKey","type":"bytes"},{"internalType":"bool","name":"isApproved","type":"bool"},{"internalType":"bool","name":"exists","type":"bool"}],"stateMutability":"view","type":"function"}
]
""")

# ══════════════════════════════════════════════════════════════════════════════
#  CRYPTO HELPERS
# ══════════════════════════════════════════════════════════════════════════════
def _validate_pubkey(pubkey_hex: str) -> str:
    norm = pubkey_hex.strip().removeprefix("0x").lower()
    if len(norm) != 130 or not norm.startswith("04"):
        raise ValueError("Invalid pubkey. Must be 130 hex chars starting with 04.")
    return norm

def _aes_encrypt(plaintext: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    aes_key = get_random_bytes(32)
    nonce = get_random_bytes(16)
    cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return aes_key, nonce, ciphertext, tag

def _pack_blob(nonce: bytes, ciphertext: bytes, tag: bytes) -> bytes:
    return len(nonce).to_bytes(2, "big") + nonce + len(tag).to_bytes(2, "big") + tag + ciphertext

def _unpack_blob(blob: bytes):
    offset = 0
    n_len = int.from_bytes(blob[offset:offset+2], "big"); offset += 2
    nonce = blob[offset:offset+n_len]; offset += n_len
    t_len = int.from_bytes(blob[offset:offset+2], "big"); offset += 2
    tag = blob[offset:offset+t_len]; offset += t_len
    ciphertext = blob[offset:]
    return nonce, tag, ciphertext

# ══════════════════════════════════════════════════════════════════════════════
#  MAIN WINDOW & GUI
# ══════════════════════════════════════════════════════════════════════════════
class HashbitApp(QMainWindow):

    def __init__(self):
        super().__init__()
        self.setWindowTitle("Hashbit")
        self.setMinimumSize(1300, 900)
        self.setStyleSheet(STYLESHEET)
        
        self.w3 = None
        self.contract = None
        self.selected_file = None
        
        self._build_ui()

    def _format_id(self, prefix: str, id_num: int) -> str:
        # Converts 1 to "PROJ-0001", 12 to "PROJ-0012", etc.
        return f"{prefix}-{id_num:04d}"

    def _build_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        
        # ── Header & Connection ──
        header_lay = QHBoxLayout()
        title = QLabel("⬡ HASHBIT: B.TECH PROJECT REPOSITORY")
        title.setObjectName("mainTitle")
        header_lay.addWidget(title)
        
        self.rpc_in = QLineEdit("http://127.0.0.1:7545")
        self.addr_in = QLineEdit()
        self.addr_in.setPlaceholderText("Deployed Contract Address (0x...)")
        
        self.btn_connect = QPushButton("CONNECT BLOCKCHAIN")
        self.btn_connect.setObjectName("btnAction")
        self.btn_connect.clicked.connect(self._connect_node)
        
        header_lay.addWidget(self.rpc_in)
        header_lay.addWidget(self.addr_in)
        header_lay.addWidget(self.btn_connect)
        root.addLayout(header_lay)

        # ── Main Tabs ──
        self.tabs = QTabWidget()
        
        self.tab_upload = QWidget()
        self._build_upload_tab()
        self.tabs.addTab(self.tab_upload, "1. Senior: Register Project")
        
        self.tab_junior = QWidget()
        self._build_junior_tab()
        self.tabs.addTab(self.tab_junior, "2. Junior: Browse & Request")
        
        self.tab_mod = QWidget()
        self._build_mod_tab()
        self.tabs.addTab(self.tab_mod, "3. Guide: Pending Approvals")
        
        root.addWidget(self.tabs)

        # ── System Logs ──
        self.log_box = QTextEdit()
        self.log_box.setObjectName("logBox")
        self.log_box.setReadOnly(True)
        self.log_box.setMaximumHeight(150)
        
        root.addWidget(QLabel("SYSTEM LOGS:"))
        root.addWidget(self.log_box)

    def _log(self, msg: str):
        self.log_box.append(f"> {msg}")
        self.log_box.verticalScrollBar().setValue(self.log_box.verticalScrollBar().maximum())

    def keyPressEvent(self, event):
        if event.key() == Qt.Key_F11:
            if self.isFullScreen():
                self.showNormal()
            else:
                self.showFullScreen()
        else:
            super().keyPressEvent(event)

    # ══════════════════════════════════════════════════════════════════════════
    #  UI BUILDERS FOR TABS
    # ══════════════════════════════════════════════════════════════════════════
    def _build_upload_tab(self):
        lay = QVBoxLayout(self.tab_upload)
        lay.setSpacing(12)

        def add_v_field(parent_layout, label_text, widget, tooltip_text=None):
            v_field_lay = QVBoxLayout()
            label = QLabel(label_text)
            label.setStyleSheet("font-weight: bold; margin-bottom: -3px;") 
            if tooltip_text:
                label.setToolTip(tooltip_text)
                widget.setToolTip(tooltip_text)
            v_field_lay.addWidget(label)
            v_field_lay.addWidget(widget)
            parent_layout.addLayout(v_field_lay)

        self.sen_priv = QLineEdit()
        self.sen_priv.setPlaceholderText("Your Wallet Private Key (0x...)")
        self.sen_priv.setEchoMode(QLineEdit.Password)
        add_v_field(lay, "SENIOR IDENTITY:", self.sen_priv)
        
        lay.addSpacing(10)
        
        self.up_name = QLineEdit()
        self.up_name.setPlaceholderText("Project Name")
        add_v_field(lay, "PROJECT NAME", self.up_name)

        self.up_abs = QTextEdit() 
        self.up_abs.setPlaceholderText("Enter abstract overview...")
        self.up_abs.setMaximumHeight(90)
        add_v_field(lay, "ABSTRACT DESCRIPTION", self.up_abs)

        self.up_parent = QLineEdit("0")
        add_v_field(lay, "PARENT PROJECT ID (0 FOR NEW)", self.up_parent)

        self.up_team = QLineEdit()
        self.up_team.setPlaceholderText("e.g. Mridul, Mriganka, Sahil")
        add_v_field(lay, "TEAM MEMBERS", self.up_team)

        self.up_mod = QLineEdit()
        self.up_mod.setPlaceholderText("0x...")
        add_v_field(lay, "GUIDE WALLET ADDRESS", self.up_mod)

        self.up_mod_pub = QLineEdit()
        self.up_mod_pub.setPlaceholderText("04...")
        add_v_field(lay, "GUIDE PUBLIC KEY", self.up_mod_pub)
        
        lay.addSpacing(10)

        # File Select Button
        btn_file = QPushButton("Select Project Payload (.zip)")
        btn_file.setObjectName("btnSecondary")
        btn_file.clicked.connect(self._select_file)
        
        self.lbl_file = QLabel("No file selected")
        self.lbl_file.setObjectName("fileLabel")
        
        file_lay = QHBoxLayout()
        file_lay.addWidget(btn_file)
        file_lay.addWidget(self.lbl_file)
        lay.addLayout(file_lay)

        # Main Upload Button
        btn_submit = QPushButton("ENCRYPT & UPLOAD")
        btn_submit.setObjectName("btnPrimary")
        btn_submit.setMinimumHeight(50)
        btn_submit.clicked.connect(self._exec_upload)
        lay.addWidget(btn_submit)

        lay.addStretch()

    def _build_junior_tab(self):
        lay = QVBoxLayout(self.tab_junior)
        
        id_lay = QHBoxLayout()
        self.jun_priv = QLineEdit(); self.jun_priv.setPlaceholderText("Your Private Key (0x...)"); self.jun_priv.setEchoMode(QLineEdit.Password)
        self.jun_pub = QLineEdit(); self.jun_pub.setPlaceholderText("Your Public Key (04...)")
        id_lay.addWidget(self.jun_priv); id_lay.addWidget(self.jun_pub)
        
        btn_refresh = QPushButton("Refresh Catalog")
        btn_refresh.setObjectName("btnSecondary")
        btn_refresh.clicked.connect(self._exec_fetch_projects)
        
        self.tbl_projects = QTableWidget(0, 4)
        self.tbl_projects.setHorizontalHeaderLabels(["Project ID", "Project Name", "Team Members", "Abstract / Description"])
        
        # 1. Set mode to Interactive so you can manually drag to resize them
        self.tbl_projects.horizontalHeader().setSectionResizeMode(0, QHeaderView.Interactive)
        self.tbl_projects.horizontalHeader().setSectionResizeMode(1, QHeaderView.Interactive)
        self.tbl_projects.horizontalHeader().setSectionResizeMode(2, QHeaderView.Interactive)
        
        # 2. Give them a wide initial pixel width so the headers don't get cut off
        self.tbl_projects.setColumnWidth(0, 160)
        self.tbl_projects.setColumnWidth(1, 160)
        self.tbl_projects.setColumnWidth(2, 200)
        
        # 3. Let the Abstract stretch to fill the remaining window space
        self.tbl_projects.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        req_lay = QHBoxLayout()
        self.req_id = QLineEdit(); self.req_id.setPlaceholderText("Project ID to Request")
        self.req_details = QLineEdit(); self.req_details.setPlaceholderText("Your Details (e.g. Name, Roll)")
        btn_req = QPushButton("Send Request to Guide")
        btn_req.setObjectName("btnAction")
        btn_req.clicked.connect(self._exec_request)
        req_lay.addWidget(self.req_id); req_lay.addWidget(self.req_details); req_lay.addWidget(btn_req)
        
        track_lay = QHBoxLayout()
        self.tbl_my_reqs = QTableWidget(0, 3)
        self.tbl_my_reqs.setHorizontalHeaderLabels(["My Request ID", "Requested Project ID", "Approval Status"])
        self.tbl_my_reqs.horizontalHeader().setSectionResizeMode(0, QHeaderView.Interactive)
        self.tbl_my_reqs.horizontalHeader().setSectionResizeMode(1, QHeaderView.Interactive)
        self.tbl_my_reqs.setColumnWidth(0, 180)
        self.tbl_my_reqs.setColumnWidth(1, 240)
        
        self.tbl_my_reqs.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        
        btn_track = QPushButton("Refresh My Status")
        btn_track.setObjectName("btnSecondary")
        btn_track.clicked.connect(self._exec_fetch_my_reqs)
        
        track_box = QVBoxLayout()
        track_box.addWidget(QLabel("\nMY REQUEST STATUS (Notifications):"))
        track_box.addWidget(btn_track)
        track_box.addWidget(self.tbl_my_reqs)
        
        ret_lay = QHBoxLayout()
        self.ret_req_id = QLineEdit(); self.ret_req_id.setPlaceholderText("Enter your Approved Request ID")
        btn_ret = QPushButton("Download & Decrypt")
        btn_ret.setObjectName("btnAction")
        btn_ret.clicked.connect(self._exec_download)
        ret_lay.addWidget(self.ret_req_id); ret_lay.addWidget(btn_ret)

        lay.addWidget(QLabel("JUNIOR IDENTITY:"))
        lay.addLayout(id_lay)
        lay.addWidget(QLabel("\nPROJECT CATALOG:"))
        lay.addWidget(btn_refresh)
        lay.addWidget(self.tbl_projects)
        lay.addWidget(QLabel("\nSTEP 1: REQUEST ACCESS:"))
        lay.addLayout(req_lay)
        lay.addLayout(track_box)
        lay.addWidget(QLabel("\nSTEP 2: RETRIEVE APPROVED PROJECT:"))
        lay.addLayout(ret_lay)

    def _build_mod_tab(self):
        lay = QVBoxLayout(self.tab_mod)
        
        self.mod_priv = QLineEdit(); self.mod_priv.setPlaceholderText("Guide Private Key (0x...)"); self.mod_priv.setEchoMode(QLineEdit.Password)
        
        btn_refresh = QPushButton("Fetch Pending Requests for Me")
        btn_refresh.setObjectName("btnSecondary")
        btn_refresh.clicked.connect(self._exec_fetch_requests)
        
        self.tbl_reqs = QTableWidget(0, 4)
        self.tbl_reqs.setHorizontalHeaderLabels(["Req ID", "Proj ID", "Junior Details", "Status"])
        self.tbl_reqs.horizontalHeader().setSectionResizeMode(0, QHeaderView.Interactive)
        self.tbl_reqs.horizontalHeader().setSectionResizeMode(1, QHeaderView.Interactive)
        self.tbl_reqs.horizontalHeader().setSectionResizeMode(3, QHeaderView.Interactive)
        self.tbl_reqs.setColumnWidth(0, 120)
        self.tbl_reqs.setColumnWidth(1, 120)
        self.tbl_reqs.setColumnWidth(3, 160)
        self.tbl_reqs.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)

        app_lay = QHBoxLayout()
        self.app_req_id = QLineEdit(); self.app_req_id.setPlaceholderText("Request ID to Approve")
        btn_app = QPushButton("Approve & Re-wrap Key")
        btn_app.setObjectName("btnAction")
        btn_app.clicked.connect(self._exec_approve)
        app_lay.addWidget(self.app_req_id); app_lay.addWidget(btn_app)

        lay.addWidget(QLabel("GUIDE IDENTITY (To Authorize):"))
        lay.addWidget(self.mod_priv)
        lay.addWidget(QLabel("\nPENDING QUEUE:"))
        lay.addWidget(btn_refresh)
        lay.addWidget(self.tbl_reqs)
        lay.addWidget(QLabel("\nAPPROVE REQUEST:"))
        lay.addLayout(app_lay)
        lay.addStretch()

    # ══════════════════════════════════════════════════════════════════════════
    #  CORE BLOCKCHAIN FUNCTIONS
    # ══════════════════════════════════════════════════════════════════════════
    def _connect_node(self):
        try:
            self.w3 = Web3(Web3.HTTPProvider(self.rpc_in.text()))
            if self.w3.is_connected():
                self.contract = self.w3.eth.contract(address=self.w3.to_checksum_address(self.addr_in.text()), abi=ABI)
                self._log(f"✅ Connected to Ganache. Contract loaded.")
            else:
                self._log("❌ Failed to connect to RPC.")
        except Exception as e:
            self._log(f"❌ Connection Error: {str(e)}")

    def _send_tx(self, func_call, priv_key_text):
        try:
            acct = Account.from_key(priv_key_text)
            tx = func_call.build_transaction({
                'from': acct.address,
                'nonce': self.w3.eth.get_transaction_count(acct.address),
                'gas': 3000000,
                'gasPrice': self.w3.to_wei('20', 'gwei')
            })
            signed = self.w3.eth.account.sign_transaction(tx, priv_key_text)
            tx_hash = self.w3.eth.send_raw_transaction(signed.raw_transaction)
            self.w3.eth.wait_for_transaction_receipt(tx_hash)
            return tx_hash.hex()
        except Exception as e:
            self._log(f"❌ TX Failed: {str(e)}")
            return None

    def _select_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select Project File", "", "All Files (*)")
        if path:
            self.selected_file = path
            self.lbl_file.setText(os.path.basename(path))

    def _exec_upload(self):
        if not self.contract or not self.selected_file: return
        self._log("⏳ Encrypting and uploading to IPFS...")
        
        content = Path(self.selected_file).read_bytes()
        aes_key, nonce, ciphertext, tag = _aes_encrypt(content)
        encrypted_blob = _pack_blob(nonce, ciphertext, tag)
        
        resp = requests.post("http://127.0.0.1:5001/api/v0/add", files={"file": encrypted_blob})
        cid = resp.json()["Hash"]
        hashed_cid = Web3.keccak(text=cid)
        
        guide_pub = _validate_pubkey(self.up_mod_pub.text())
        locked_master_key = ecies.encrypt(bytes.fromhex(guide_pub), aes_key)
        
        self._log("⛓️ Sending to Smart Contract...")
        tx = self._send_tx(self.contract.functions.registerProject(
            self.up_name.text(), self.up_abs.text(), hashed_cid, locked_master_key,
            int(self.up_parent.text()), self.up_team.text(),
            self.w3.to_checksum_address(self.up_mod.text()), cid
        ), self.sen_priv.text())
        if tx: self._log(f"✅ Success! TX: {tx}")

    def _exec_fetch_projects(self):
        if not self.contract: return
        try:
            self._log("⏳ Fetching catalog with Team Names and Abstracts...")
            count = self.contract.functions.projectCount().call()
            self.tbl_projects.setRowCount(count)
            
            for i in range(1, count + 1):
                p = self.contract.functions.projects(i).call()
                self.tbl_projects.setItem(i-1, 0, QTableWidgetItem(self._format_id("PROJ", p[0])))
                self.tbl_projects.setItem(i-1, 1, QTableWidgetItem(p[1]))
                self.tbl_projects.setItem(i-1, 2, QTableWidgetItem(p[6]))
                self.tbl_projects.setItem(i-1, 3, QTableWidgetItem(p[2]))
                
            self._log("✅ Catalog Refreshed.")
        except Exception as e:
            self._log(f"❌ Catalog Fetch Error: {str(e)}")

    def _exec_request(self):
        if not self.contract: return
        pub_key = _validate_pubkey(self.jun_pub.text())
        self._log("⏳ Sending Access Request...")
        tx = self._send_tx(self.contract.functions.requestAccess(
            int(self.req_id.text()), self.req_details.text(), pub_key
        ), self.jun_priv.text())
        if tx: 
            self._log(f"✅ Request Submitted! Click 'Refresh My Status' to track it.")
            self._exec_fetch_my_reqs()

    def _exec_fetch_my_reqs(self):
        if not self.contract: return
        try:
            jun_addr = Account.from_key(self.jun_priv.text()).address
            count = self.contract.functions.requestCount().call()
            
            my_reqs = []
            for i in range(1, count + 1):
                r = self.contract.functions.requests(i).call()
                if r[2] == jun_addr:
                    my_reqs.append(r)
                    
            self.tbl_my_reqs.setRowCount(len(my_reqs))
            for idx, r in enumerate(my_reqs):
                self.tbl_my_reqs.setItem(idx, 0, QTableWidgetItem(self._format_id("REQ", r[0])))
                self.tbl_my_reqs.setItem(idx, 1, QTableWidgetItem(self._format_id("PROJ", r[1])))
                status = "🟢 Approved" if r[6] else "⏳ Pending Review"
                self.tbl_my_reqs.setItem(idx, 2, QTableWidgetItem(status))
                
            self._log("✅ Notifications Updated.")
        except Exception as e:
            self._log(f"❌ Notification Error: {str(e)}")

    def _exec_fetch_requests(self):
        if not self.contract: return
        try:
            req_count = self.contract.functions.requestCount().call()
            self.tbl_reqs.setRowCount(req_count)
            for i in range(1, req_count + 1):
                req = self.contract.functions.requests(i).call()
                self.tbl_reqs.setItem(i-1, 0, QTableWidgetItem(self._format_id("REQ", req[0])))
                self.tbl_reqs.setItem(i-1, 1, QTableWidgetItem(self._format_id("PROJ", req[1])))
                self.tbl_reqs.setItem(i-1, 2, QTableWidgetItem(req[3]))
                self.tbl_reqs.setItem(i-1, 3, QTableWidgetItem("Approved" if req[6] else "Pending"))
            self._log("✅ Queue Refreshed.")
        except Exception as e:
            self._log(f"❌ Queue Fetch Error: {str(e)}")

    def _exec_approve(self):
        if not self.contract: return
        req_id = int(self.app_req_id.text())
        
        try:
            req_data = self.contract.functions.requests(req_id).call()
            proj_id = req_data[1]
            junior_pub = req_data[4]
            
            self._log("🔑 Executing Magic Re-Wrap...")
            _, original_locked = self.contract.functions.getProjectSecretForModerator(proj_id).call({'from': Account.from_key(self.mod_priv.text()).address})
            
            priv_hex = self.mod_priv.text().strip().removeprefix("0x")
            master_key = ecies.decrypt(bytes.fromhex(priv_hex), bytes(original_locked))
            newly_locked = ecies.encrypt(bytes.fromhex(junior_pub), master_key)
            
            tx = self._send_tx(self.contract.functions.approveAccess(req_id, newly_locked), self.mod_priv.text())
            if tx: self._log(f"✅ Junior Approved and Key Secured! TX: {tx}")
        except Exception as e:
            self._log(f"❌ Approval Error: {str(e)}")

    def _exec_download(self):
        if not self.contract: return
        req_id = int(self.ret_req_id.text())
        self._log("⏳ Fetching your approved keys...")
        
        try:
            cid, rewrapped_key = self.contract.functions.getApprovedKey(req_id).call({'from': Account.from_key(self.jun_priv.text()).address})
            priv_hex = self.jun_priv.text().strip().removeprefix("0x")
            aes_key = ecies.decrypt(bytes.fromhex(priv_hex), bytes(rewrapped_key))
            
            self._log("🌐 Downloading from IPFS...")
            resp = requests.post(f"http://127.0.0.1:5001/api/v0/cat?arg={cid}")
            blob = resp.content
            
            nonce, tag, ciphertext = _unpack_blob(blob)
            cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
            plaintext = cipher.decrypt_and_verify(ciphertext, tag)
            
            out_path = Path("DECRYPTED_HASHBIT_PROJECT.zip")
            out_path.write_bytes(plaintext)
            self._log(f"✅ SUCCESS! Project decrypted and saved to {out_path.resolve()}")
            
        except Exception as e:
            self._log(f"❌ Decryption Failed: {str(e)}")

# ══════════════════════════════════════════════════════════════════════════════
#  APP LAUNCHER & FONT LOADER
# ══════════════════════════════════════════════════════════════════════════════
if __name__ == "__main__":
    app = QApplication(sys.argv)
    
    # 1. Load the single custom font
    font_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fonts", "Basic-Regular.ttf")
    if os.path.exists(font_path):
        QFontDatabase.addApplicationFont(font_path)
    else:
        print(f"⚠️ Font not found at {font_path}")

    # 2. Start the App
    window = HashbitApp()
    window.show()
    sys.exit(app.exec_())