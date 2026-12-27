import tkinter as tk
from tkinter import messagebox, ttk

from ui.batch import BatchPage
from ui.backend import BackendManager
from ui.common import API_URL, run_in_background
from ui.history import HistoryPage
from ui.register import RegisterPage
from ui.verify import VerifyPage


class App:
    def __init__(self, root):
        self.root = root
        self.root.title("Blockchain IP Protection")
        self.root.geometry("980x700")
        self.root.configure(bg="#121212")
        self.private_key = None
        self.public_key_pem = None
        self.backend = BackendManager(API_URL)
        self.build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self.close)
        self.set_status("Connecting to IP registry...", "yellow")
        run_in_background(
            self.root,
            self.backend.ensure_ready,
            lambda _: self.set_status("IP registry ready"),
            self._backend_failed,
        )

    def build_ui(self):
        header = tk.Frame(self.root, bg="#1f1f1f", height=60)
        header.pack(fill="x")
        tk.Label(
            header,
            text="Blockchain IP Protection",
            fg="white",
            bg="#1f1f1f",
            font=("Segoe UI", 16, "bold"),
        ).pack(side="left", padx=20, pady=15)

        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TNotebook", background="#121212", borderwidth=0)
        style.configure(
            "TNotebook.Tab",
            background="#1f1f1f",
            foreground="white",
            padding=[14, 6],
            font=("Segoe UI", 10),
        )
        style.map("TNotebook.Tab", background=[("selected", "#2d89ef")])
        style.configure(
            "Treeview",
            background="#1f1f1f",
            foreground="white",
            rowheight=26,
            fieldbackground="#1f1f1f",
            font=("Segoe UI", 9),
        )
        style.configure(
            "Treeview.Heading",
            background="#2a2a2a",
            foreground="white",
            font=("Segoe UI", 9, "bold"),
        )
        style.map("Treeview", background=[("selected", "#2d89ef")])

        notebook = ttk.Notebook(self.root)
        notebook.pack(expand=True, fill="both", padx=10, pady=10)
        self.register_page = RegisterPage(notebook, self)
        self.verify_page = VerifyPage(notebook, self)
        self.history_page = HistoryPage(notebook, self)
        self.batch_page = BatchPage(notebook, self)
        notebook.add(self.register_page, text="  Register  ")
        notebook.add(self.verify_page, text="  Verify / Transfer  ")
        notebook.add(self.history_page, text="  History  ")
        notebook.add(self.batch_page, text="  Batch  ")

        self.status = tk.Label(
            self.root,
            text="Ready",
            bg="#1f1f1f",
            fg="lightgreen",
            anchor="w",
            font=("Segoe UI", 9),
        )
        self.status.pack(fill="x", ipady=4)

    def set_status(self, message, color="lightgreen"):
        self.status.config(text=message, fg=color)

    def _backend_failed(self, error):
        self.set_status("IP registry unavailable", "red")
        messagebox.showerror(
            "IP registry unavailable",
            f"{error}\n\nThe server log, if it started, is at:\n"
            f"{self.backend._log_path}",
            parent=self.root,
        )

    def close(self):
        self.backend.stop()
        self.root.destroy()
