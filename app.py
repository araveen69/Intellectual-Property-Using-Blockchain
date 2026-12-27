import tkinter as tk
from tkinter import filedialog, messagebox, ttk
import requests
from Crypto.Hash import keccak
import os
import json
import sqlite3
import threading
import datetime
import hashlib
import csv

API_URL = "http://127.0.0.1:8000"
DB_PATH = os.path.join(os.path.expanduser("~"), ".blockchain_ip_history.db")


# =========================
# DATABASE
# =========================
def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS registrations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT,
            hash TEXT UNIQUE,
            tx TEXT,
            algorithm TEXT,
            timestamp TEXT,
            status TEXT
        )
    """)
    conn.commit()
    conn.close()


def save_registration(filename, hash_val, tx, algorithm, status="Registered"):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        c.execute(
            "INSERT OR REPLACE INTO registrations (filename, hash, tx, algorithm, timestamp, status) VALUES (?,?,?,?,?,?)",
            (filename, hash_val, tx, algorithm, ts, status)
        )
        conn.commit()
    except Exception:
        pass
    finally:
        conn.close()


def load_registrations(search=""):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    if search:
        c.execute(
            "SELECT filename, hash, tx, algorithm, timestamp, status FROM registrations WHERE filename LIKE ? OR hash LIKE ? ORDER BY id DESC",
            (f"%{search}%", f"%{search}%")
        )
    else:
        c.execute(
            "SELECT filename, hash, tx, algorithm, timestamp, status FROM registrations ORDER BY id DESC"
        )
    rows = c.fetchall()
    conn.close()
    return rows


def delete_registration(hash_val):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("DELETE FROM registrations WHERE hash=?", (hash_val,))
    conn.commit()
    conn.close()


# =========================
# HASH UTILS
# =========================
def compute_hash(data: bytes, algorithm: str) -> str:
    if algorithm == "Keccak-256":
        k = keccak.new(digest_bits=256)
        k.update(data)
        return k.hexdigest()
    elif algorithm == "SHA-256":
        return hashlib.sha256(data).hexdigest()
    elif algorithm == "SHA-3":
        return hashlib.sha3_256(data).hexdigest()
    return ""


# =========================
# MAIN APP
# =========================
class App:
    def __init__(self, root):
        self.root = root
        self.root.title("Blockchain IP Protection")
        self.root.geometry("980x660")
        self.root.configure(bg="#121212")

        init_db()
        self.build_ui()

    def build_ui(self):
        header = tk.Frame(self.root, bg="#1f1f1f", height=60)
        header.pack(fill="x")
        tk.Label(header, text="Blockchain IP Protection",
                 fg="white", bg="#1f1f1f",
                 font=("Segoe UI", 16, "bold")).pack(side="left", padx=20, pady=15)

        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TNotebook", background="#121212", borderwidth=0)
        style.configure("TNotebook.Tab", background="#1f1f1f", foreground="white",
                        padding=[14, 6], font=("Segoe UI", 10))
        style.map("TNotebook.Tab", background=[("selected", "#2d89ef")])
        style.configure("Treeview", background="#1f1f1f", foreground="white",
                        rowheight=26, fieldbackground="#1f1f1f", font=("Segoe UI", 9))
        style.configure("Treeview.Heading", background="#2a2a2a", foreground="white",
                        font=("Segoe UI", 9, "bold"))
        style.map("Treeview", background=[("selected", "#2d89ef")])

        notebook = ttk.Notebook(self.root)
        notebook.pack(expand=True, fill="both", padx=10, pady=10)

        self.register_page = RegisterPage(notebook, self)
        self.verify_page = VerifyPage(notebook, self)
        self.history_page = HistoryPage(notebook, self)
        self.batch_page = BatchPage(notebook, self)

        notebook.add(self.register_page, text="  Register  ")
        notebook.add(self.verify_page, text="  Verify  ")
        notebook.add(self.history_page, text="  History  ")
        notebook.add(self.batch_page, text="  Batch  ")

        self.status = tk.Label(self.root, text="Ready",
                               bg="#1f1f1f", fg="lightgreen",
                               anchor="w", font=("Segoe UI", 9))
        self.status.pack(fill="x", ipady=4)

    def set_status(self, msg, color="lightgreen"):
        self.status.config(text=msg, fg=color)


# =========================
# REGISTER PAGE
# =========================
class RegisterPage(tk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, bg="#121212")
        self.app = app
        self.file_content = None
        self.file_name = ""
        self.hash_value = ""
        self.build()
        self._setup_drag_drop()

    def build(self):
        tk.Label(self, text="Register File", font=("Segoe UI", 16),
                 bg="#121212", fg="white").pack(pady=(20, 5))

        # Drop zone
        self.drop_zone = tk.Label(
            self,
            text="Drag & drop a file here\nor click 'Select File'",
            font=("Segoe UI", 11),
            bg="#1a1a1a", fg="#888", relief="flat",
            width=60, height=5,
            cursor="hand2"
        )
        self.drop_zone.pack(pady=10, padx=30)
        self.drop_zone.bind("<Button-1>", lambda e: self.select_file())

        self.file_label = tk.Label(self, text="No file selected",
                                   fg="gray", bg="#121212", font=("Segoe UI", 9))
        self.file_label.pack()

        # Algorithm selector
        algo_frame = tk.Frame(self, bg="#121212")
        algo_frame.pack(pady=8)
        tk.Label(algo_frame, text="Hash Algorithm:", fg="white",
                 bg="#121212", font=("Segoe UI", 10)).pack(side="left", padx=5)
        self.algo_var = tk.StringVar(value="Keccak-256")
        algo_menu = ttk.Combobox(algo_frame, textvariable=self.algo_var,
                                 values=["Keccak-256", "SHA-256", "SHA-3"],
                                 state="readonly", width=14)
        algo_menu.pack(side="left")
        algo_menu.bind("<<ComboboxSelected>>", lambda e: self._rehash())

        # Hash display
        self.hash_label = tk.Label(self, text="Hash: —",
                                   wraplength=720, bg="#121212",
                                   fg="#aaa", font=("Consolas", 9))
        self.hash_label.pack(pady=8)

        # Buttons row
        btn_frame = tk.Frame(self, bg="#121212")
        btn_frame.pack(pady=6)
        tk.Button(btn_frame, text="Select File", command=self.select_file,
                  bg="#2d89ef", fg="white", width=14, relief="flat",
                  font=("Segoe UI", 10)).pack(side="left", padx=5)
        tk.Button(btn_frame, text="Copy Hash", command=self.copy_hash,
                  bg="#555", fg="white", width=12, relief="flat",
                  font=("Segoe UI", 10)).pack(side="left", padx=5)
        tk.Button(btn_frame, text="Register", command=self.register_ip,
                  bg="#28a745", fg="white", width=14, relief="flat",
                  font=("Segoe UI", 10, "bold")).pack(side="left", padx=5)

        # Progress bar
        self.progress = ttk.Progressbar(self, mode="indeterminate", length=400)
        self.progress.pack(pady=6)

    def _setup_drag_drop(self):
        try:
            self.drop_zone.drop_target_register("DND_Files")
            self.drop_zone.dnd_bind("<<Drop>>", self._on_drop)
        except Exception:
            pass

    def _on_drop(self, event):
        path = event.data.strip().strip("{}")
        self._load_file(path)

    def select_file(self):
        path = filedialog.askopenfilename()
        if path:
            self._load_file(path)

    def _load_file(self, path):
        try:
            with open(path, "rb") as f:
                self.file_content = f.read()
            self.file_name = os.path.basename(path)
            self.file_label.config(text=self.file_name, fg="lightblue")
            self.drop_zone.config(text=f"Loaded: {self.file_name}", fg="#5bc8af")
            self._rehash()
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def _rehash(self):
        if not self.file_content:
            return
        self.hash_value = compute_hash(self.file_content, self.algo_var.get())
        self.hash_label.config(text=f"Hash ({self.algo_var.get()}):\n{self.hash_value}", fg="white")

    def copy_hash(self):
        if not self.hash_value:
            messagebox.showerror("Error", "No hash available")
            return
        self.clipboard_clear()
        self.clipboard_append(self.hash_value)
        self.app.set_status("Hash copied to clipboard")

    def register_ip(self):
        if not self.file_content:
            messagebox.showerror("Error", "Select a file first")
            return

        self.progress.start(10)
        self.app.set_status("Registering...", "yellow")

        def do_register():
            try:
                res = requests.post(
                    f"{API_URL}/register",
                    files={"file": self.file_content},
                    timeout=5
                )
                self.progress.stop()
                if res.status_code == 200:
                    data = res.json()
                    tx = data.get("tx", "N/A")
                    save_registration(self.file_name, self.hash_value,
                                      tx, self.algo_var.get())
                    self.app.history_page.refresh()
                    self.app.set_status("Registered successfully ✓")
                    messagebox.showinfo("Success", f"TX: {tx}")
                else:
                    self.app.set_status("Server error", "red")
                    messagebox.showerror("Error", "Server error")
            except Exception as e:
                self.progress.stop()
                self.app.set_status("Offline ⚠", "orange")
                messagebox.showerror("Connection Error", str(e))

        threading.Thread(target=do_register, daemon=True).start()


# =========================
# VERIFY PAGE
# =========================

"""""
class VerifyPage(tk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, bg="#121212")
        self.app = app
        self.build()

    def build(self):
        tk.Label(self, text="Verify Ownership", font=("Segoe UI", 16),
                 bg="#121212", fg="white").pack(pady=20)

        # File-based verify
        file_frame = tk.Frame(self, bg="#1a1a1a", relief="flat")
        file_frame.pack(fill="x", padx=40, pady=6)
        tk.Label(file_frame, text="Verify by file:", fg="white",
                 bg="#1a1a1a", font=("Segoe UI", 10)).pack(anchor="w", padx=10, pady=(8, 2))
        self.file_verify_label = tk.Label(file_frame, text="No file selected",
                                          fg="gray", bg="#1a1a1a", font=("Segoe UI", 9))
        self.file_verify_label.pack(anchor="w", padx=10)

        algo_row = tk.Frame(file_frame, bg="#1a1a1a")
        algo_row.pack(anchor="w", padx=10, pady=4)
        tk.Label(algo_row, text="Algorithm:", fg="white", bg="#1a1a1a",
                 font=("Segoe UI", 9)).pack(side="left")
        self.verify_algo_var = tk.StringVar(value="Keccak-256")
        ttk.Combobox(algo_row, textvariable=self.verify_algo_var,
                     values=["Keccak-256", "SHA-256", "SHA-3"],
                     state="readonly", width=12).pack(side="left", padx=6)

        tk.Button(file_frame, text="Select & Verify File",
                  command=self.verify_by_file,
                  bg="#2d89ef", fg="white", relief="flat",
                  font=("Segoe UI", 10)).pack(anchor="w", padx=10, pady=(4, 10))

        # Divider
        tk.Label(self, text="— or enter hash manually —",
                 fg="#555", bg="#121212", font=("Segoe UI", 9)).pack(pady=8)

        # Hash input
        self.entry = tk.Entry(self, width=72, bg="#1f1f1f", fg="white",
                              insertbackground="white", font=("Consolas", 10),
                              relief="flat", bd=4)
        self.entry.pack(pady=4)

        tk.Button(self, text="Verify Hash", command=self.verify_hash,
                  bg="#2d89ef", fg="white", relief="flat",
                  font=("Segoe UI", 10)).pack(pady=8)

        # Result card
        self.result_frame = tk.Frame(self, bg="#1a2a1a", relief="flat")
        self.result_frame.pack(fill="x", padx=40, pady=10)
        self.result = tk.Label(self.result_frame, text="",
                               bg="#1a2a1a", fg="lightgreen",
                               font=("Segoe UI", 11), justify="left")
        self.result.pack(padx=16, pady=12)

    def verify_by_file(self):
        path = filedialog.askopenfilename()
        if not path:
            return
        try:
            with open(path, "rb") as f:
                data = f.read()
            algo = self.verify_algo_var.get()
            h = compute_hash(data, algo)
            self.file_verify_label.config(
                text=f"{os.path.basename(path)}  |  {algo}",
                fg="lightblue"
            )
            self.entry.delete(0, tk.END)
            self.entry.insert(0, h)
            self.verify_hash()
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def verify_hash(self):
        hash_value = self.entry.get().strip()
        if not hash_value:
            messagebox.showerror("Error", "Enter a hash")
            return
        self.app.set_status("Verifying...", "yellow")
        try:
            res = requests.get(f"{API_URL}/verify/{hash_value}", timeout=5)
            if res.status_code == 200:
                data = res.json()
                if "owner" in data:
                    self.result_frame.config(bg="#1a2a1a")
                    self.result.config(
                        bg="#1a2a1a", fg="lightgreen",
                        text=f"✓ Verified\n\nOwner:  {data['owner']}\nTime:   {data.get('timestamp', 'N/A')}\nHash:   {hash_value[:40]}..."
                    )
                    self.app.set_status("Ownership verified ✓")
                else:
                    self.result_frame.config(bg="#2a1a1a")
                    self.result.config(bg="#2a1a1a", fg="#ff6b6b",
                                       text="✗ Not found on blockchain")
                    self.app.set_status("Hash not registered", "orange")
            else:
                messagebox.showerror("Error", "Server error")
        except Exception as e:
            self.result.config(text="Offline ⚠")
            self.app.set_status("Offline", "orange")
"""

class VerifyPage(tk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, bg="#121212")
        self.app = app
        self.build()

    def build(self):
        tk.Label(self, text="Verify Ownership", font=("Segoe UI", 16),
                 bg="#121212", fg="white").pack(pady=20)

        file_frame = tk.Frame(self, bg="#1a1a1a", relief="flat")
        file_frame.pack(fill="x", padx=40, pady=6)
        tk.Label(file_frame, text="Verify by file:", fg="white",
                 bg="#1a1a1a", font=("Segoe UI", 10)).pack(anchor="w", padx=10, pady=(8, 2))
        self.file_verify_label = tk.Label(file_frame, text="No file selected",
                                          fg="gray", bg="#1a1a1a", font=("Segoe UI", 9))
        self.file_verify_label.pack(anchor="w", padx=10)

        algo_row = tk.Frame(file_frame, bg="#1a1a1a")
        algo_row.pack(anchor="w", padx=10, pady=4)
        tk.Label(algo_row, text="Algorithm:", fg="white", bg="#1a1a1a",
                 font=("Segoe UI", 9)).pack(side="left")
        self.verify_algo_var = tk.StringVar(value="Keccak-256")
        ttk.Combobox(algo_row, textvariable=self.verify_algo_var,
                     values=["Keccak-256", "SHA-256", "SHA-3"],
                     state="readonly", width=12).pack(side="left", padx=6)

        tk.Button(file_frame, text="Select & Verify File",
                  command=self.verify_by_file,
                  bg="#2d89ef", fg="white", relief="flat",
                  font=("Segoe UI", 10)).pack(anchor="w", padx=10, pady=(4, 10))

        tk.Label(self, text="— or enter hash manually —",
                 fg="#555", bg="#121212", font=("Segoe UI", 9)).pack(pady=8)

        self.entry = tk.Entry(self, width=72, bg="#1f1f1f", fg="white",
                              insertbackground="white", font=("Consolas", 10),
                              relief="flat", bd=4)
        self.entry.pack(pady=4)

        btn_row = tk.Frame(self, bg="#121212")
        btn_row.pack(pady=8)
        tk.Button(btn_row, text="Verify Hash", command=self.verify_hash,
                  bg="#2d89ef", fg="white", relief="flat",
                  font=("Segoe UI", 10)).pack(side="left", padx=6)

        # ── progress bar (was missing) ──────────────────────────────────────
        self.progress = ttk.Progressbar(self, mode="indeterminate", length=400)
        self.progress.pack(pady=4)

        self.result_frame = tk.Frame(self, bg="#1a1a1a", relief="flat")
        self.result_frame.pack(fill="x", padx=40, pady=10)
        self.result = tk.Label(self.result_frame, text="",
                               bg="#1a1a1a", fg="lightgreen",
                               font=("Segoe UI", 11), justify="left")
        self.result.pack(padx=16, pady=12)

    def verify_by_file(self):
        path = filedialog.askopenfilename()
        if not path:
            return
        try:
            with open(path, "rb") as f:
                data = f.read()
            algo = self.verify_algo_var.get()
            h = compute_hash(data, algo)
            self.file_verify_label.config(
                text=f"{os.path.basename(path)}  |  {algo}", fg="lightblue")
            self.entry.delete(0, tk.END)
            self.entry.insert(0, h)
            # ── don't call verify_hash() directly; let the thread handle it ─
            self.verify_hash()
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def verify_hash(self):
        hash_value = self.entry.get().strip()
        if not hash_value:
            messagebox.showerror("Error", "Enter a hash")
            return

        self.progress.start(10)
        self.app.set_status("Verifying...", "yellow")

        def _set_result(bg_frame, fg_text, text):
            """Helper that keeps frame + label colours in sync."""
            self.result_frame.config(bg=bg_frame)
            self.result.config(bg=bg_frame, fg=fg_text, text=text)

        def do_verify():
            try:
                res = requests.get(f"{API_URL}/verify/{hash_value}", timeout=5)
                self.progress.stop()
                if res.status_code == 200:
                    data = res.json()
                    if "owner" in data:
                        _set_result(
                            "#1a2a1a", "lightgreen",
                            f"✓ Verified\n\nOwner:  {data['owner']}\n"
                            f"Time:   {data.get('timestamp', 'N/A')}\n"
                            f"Hash:   {hash_value[:40]}..."
                        )
                        self.app.set_status("Ownership verified ✓")
                    else:
                        _set_result("#2a1a1a", "#ff6b6b",
                                    "✗ Not found on blockchain")
                        self.app.set_status("Hash not registered", "orange")
                else:
                    _set_result("#2a1a1a", "#ff6b6b", "✗ Server error")
                    self.app.set_status("Server error", "red")
            except Exception as e:
                self.progress.stop()
                _set_result("#1a1a1a", "orange", f"⚠ Offline\n{e}")
                self.app.set_status("Offline", "orange")

        threading.Thread(target=do_verify, daemon=True).start()

# =========================
# HISTORY PAGE
# =========================
class HistoryPage(tk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, bg="#121212")
        self.app = app
        self.build()

    def build(self):
        top = tk.Frame(self, bg="#121212")
        top.pack(fill="x", padx=10, pady=8)

        tk.Label(top, text="Registration History", font=("Segoe UI", 14),
                 bg="#121212", fg="white").pack(side="left")

        # Search
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *a: self.refresh())
        search_entry = tk.Entry(top, textvariable=self.search_var,
                                width=30, bg="#1f1f1f", fg="white",
                                insertbackground="white", relief="flat", bd=4)
        search_entry.pack(side="right", padx=5)
        tk.Label(top, text="Search:", fg="gray", bg="#121212").pack(side="right")

        # Treeview
        cols = ("Filename", "Hash", "Algorithm", "Timestamp", "Status")
        self.tree = ttk.Treeview(self, columns=cols, show="headings", height=16)

        widths = [180, 260, 100, 160, 100]
        for col, w in zip(cols, widths):
            self.tree.heading(col, text=col,
                              command=lambda c=col: self._sort(c))
            self.tree.column(col, width=w, anchor="w")

        scrollbar = ttk.Scrollbar(self, orient="vertical",
                                  command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        self.tree.pack(side="left", fill="both", expand=True, padx=(10, 0), pady=4)
        scrollbar.pack(side="left", fill="y", pady=4)

        # Context menu
        self.ctx_menu = tk.Menu(self, tearoff=0, bg="#1f1f1f", fg="white",
                                activebackground="#2d89ef")
        self.ctx_menu.add_command(label="Copy Hash", command=self._copy_selected_hash)
        self.ctx_menu.add_command(label="Re-verify", command=self._reverify_selected)
        self.ctx_menu.add_separator()
        self.ctx_menu.add_command(label="Delete Entry", command=self._delete_selected)
        self.tree.bind("<Button-3>", self._show_context_menu)

        # Bottom buttons
        btn_frame = tk.Frame(self, bg="#121212")
        btn_frame.pack(fill="x", padx=10, pady=6)
        tk.Button(btn_frame, text="Refresh", command=self.refresh,
                  bg="#555", fg="white", relief="flat").pack(side="left", padx=4)
        tk.Button(btn_frame, text="Export CSV", command=self.export_csv,
                  bg="#2d89ef", fg="white", relief="flat").pack(side="left", padx=4)
        tk.Button(btn_frame, text="Export JSON", command=self.export_json,
                  bg="#2d89ef", fg="white", relief="flat").pack(side="left", padx=4)
        tk.Button(btn_frame, text="Clear All", command=self.clear_all,
                  bg="#c0392b", fg="white", relief="flat").pack(side="right", padx=4)

        self.count_label = tk.Label(btn_frame, text="", fg="gray",
                                    bg="#121212", font=("Segoe UI", 9))
        self.count_label.pack(side="right", padx=10)

        self.refresh()

    def refresh(self):
        self.tree.delete(*self.tree.get_children())
        rows = load_registrations(self.search_var.get())
        for row in rows:
            filename, h, tx, algo, ts, status = row
            display_hash = h[:20] + "..." if len(h) > 20 else h
            tag = "ok" if status == "Registered" else "warn"
            self.tree.insert("", tk.END,
                             values=(filename, display_hash, algo, ts, status),
                             tags=(tag, h))
        self.tree.tag_configure("ok", foreground="lightgreen")
        self.tree.tag_configure("warn", foreground="orange")
        self.count_label.config(text=f"{len(rows)} records")

    def _sort(self, col):
        pass  # Could implement column sorting here

    def _get_selected_hash(self):
        sel = self.tree.selection()
        if not sel:
            return None
        tags = self.tree.item(sel[0], "tags")
        for t in tags:
            if t not in ("ok", "warn"):
                return t
        return None

    def _show_context_menu(self, event):
        iid = self.tree.identify_row(event.y)
        if iid:
            self.tree.selection_set(iid)
            self.ctx_menu.post(event.x_root, event.y_root)

    def _copy_selected_hash(self):
        h = self._get_selected_hash()
        if h:
            self.clipboard_clear()
            self.clipboard_append(h)
            self.app.set_status("Hash copied")

    def _reverify_selected(self):
        h = self._get_selected_hash()
        if h:
            self.app.verify_page.entry.delete(0, tk.END)
            self.app.verify_page.entry.insert(0, h)
            self.app.verify_page.verify_hash()

    def _delete_selected(self):
        h = self._get_selected_hash()
        if h and messagebox.askyesno("Delete", "Remove this entry from history?"):
            delete_registration(h)
            self.refresh()

    def export_csv(self):
        path = filedialog.asksaveasfilename(defaultextension=".csv",
                                            filetypes=[("CSV", "*.csv")])
        if not path:
            return
        rows = load_registrations()
        with open(path, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["Filename", "Hash", "TX", "Algorithm", "Timestamp", "Status"])
            for row in rows:
                w.writerow(row)
        self.app.set_status(f"Exported to {os.path.basename(path)}")

    def export_json(self):
        path = filedialog.asksaveasfilename(defaultextension=".json",
                                            filetypes=[("JSON", "*.json")])
        if not path:
            return
        rows = load_registrations()
        data = [
            {"filename": r[0], "hash": r[1], "tx": r[2],
             "algorithm": r[3], "timestamp": r[4], "status": r[5]}
            for r in rows
        ]
        with open(path, "w") as f:
            json.dump(data, f, indent=2)
        self.app.set_status(f"Exported to {os.path.basename(path)}")

    def clear_all(self):
        if messagebox.askyesno("Clear All", "Delete entire history?"):
            conn = sqlite3.connect(DB_PATH)
            conn.execute("DELETE FROM registrations")
            conn.commit()
            conn.close()
            self.refresh()


# =========================
# BATCH PAGE
# =========================
class BatchPage(tk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, bg="#121212")
        self.app = app
        self.files = []
        self.build()

    def build(self):
        tk.Label(self, text="Batch Register", font=("Segoe UI", 16),
                 bg="#121212", fg="white").pack(pady=15)

        top = tk.Frame(self, bg="#121212")
        top.pack(fill="x", padx=20, pady=4)

        tk.Button(top, text="Add Files", command=self.add_files,
                  bg="#2d89ef", fg="white", relief="flat",
                  font=("Segoe UI", 10)).pack(side="left", padx=4)
        tk.Button(top, text="Clear", command=self.clear_files,
                  bg="#555", fg="white", relief="flat").pack(side="left", padx=4)

        algo_row = tk.Frame(top, bg="#121212")
        algo_row.pack(side="right")
        tk.Label(algo_row, text="Algorithm:", fg="white",
                 bg="#121212", font=("Segoe UI", 9)).pack(side="left")
        self.batch_algo_var = tk.StringVar(value="Keccak-256")
        ttk.Combobox(algo_row, textvariable=self.batch_algo_var,
                     values=["Keccak-256", "SHA-256", "SHA-3"],
                     state="readonly", width=12).pack(side="left", padx=6)

        # File list with progress
        cols = ("File", "Hash", "Status")
        self.tree = ttk.Treeview(self, columns=cols, show="headings", height=14)
        self.tree.heading("File", text="File")
        self.tree.heading("Hash", text="Hash")
        self.tree.heading("Status", text="Status")
        self.tree.column("File", width=250)
        self.tree.column("Hash", width=320)
        self.tree.column("Status", width=120)
        self.tree.pack(fill="both", expand=True, padx=20, pady=8)

        self.batch_progress = ttk.Progressbar(self, length=500,
                                              mode="determinate")
        self.batch_progress.pack(pady=4)

        tk.Button(self, text="Hash All Files",
                  command=self.hash_all,
                  bg="#888", fg="white", relief="flat",
                  font=("Segoe UI", 10)).pack(pady=4)

        tk.Button(self, text="Register All",
                  command=self.register_all,
                  bg="#28a745", fg="white", width=18, relief="flat",
                  font=("Segoe UI", 10, "bold")).pack(pady=4)

    def add_files(self):
        paths = filedialog.askopenfilenames()
        for p in paths:
            if p not in [f["path"] for f in self.files]:
                self.files.append({"path": p, "hash": "", "status": "Pending"})
        self.refresh_tree()

    def clear_files(self):
        self.files.clear()
        self.refresh_tree()

    def refresh_tree(self):
        self.tree.delete(*self.tree.get_children())
        for f in self.files:
            name = os.path.basename(f["path"])
            h = f["hash"][:24] + "..." if len(f["hash"]) > 24 else (f["hash"] or "—")
            status_color = {
                "Pending": "gray", "Hashed": "lightblue",
                "Registered": "lightgreen", "Error": "red"
            }.get(f["status"], "white")
            iid = self.tree.insert("", tk.END,
                                   values=(name, h, f["status"]))
            self.tree.tag_configure(f["status"], foreground=status_color)
            self.tree.item(iid, tags=(f["status"],))

    def hash_all(self):
        algo = self.batch_algo_var.get()
        for f in self.files:
            try:
                with open(f["path"], "rb") as fp:
                    data = fp.read()
                f["hash"] = compute_hash(data, algo)
                f["status"] = "Hashed"
            except Exception:
                f["status"] = "Error"
        self.refresh_tree()
        self.app.set_status(f"Hashed {len(self.files)} files with {algo}")

    def register_all(self):
        to_register = [f for f in self.files if f["hash"]]
        if not to_register:
            messagebox.showerror("Error", "Hash files first")
            return

        self.batch_progress["maximum"] = len(to_register)
        self.batch_progress["value"] = 0
        self.app.set_status("Batch registering...", "yellow")

        def do_batch():
            for i, f in enumerate(to_register):
                try:
                    with open(f["path"], "rb") as fp:
                        data = fp.read()
                    res = requests.post(f"{API_URL}/register",
                                        files={"file": data}, timeout=5)
                    if res.status_code == 200:
                        tx = res.json().get("tx", "N/A")
                        f["status"] = "Registered"
                        save_registration(os.path.basename(f["path"]),
                                          f["hash"], tx,
                                          self.batch_algo_var.get())
                    else:
                        f["status"] = "Error"
                except Exception:
                    f["status"] = "Error"
                self.batch_progress["value"] = i + 1
                self.refresh_tree()

            self.app.history_page.refresh()
            self.app.set_status("Batch registration complete ✓")

        threading.Thread(target=do_batch, daemon=True).start()


# RUN
if __name__ == "__main__":
    root = tk.Tk()
    app = App(root)
    root.mainloop()
