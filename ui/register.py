import os
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk

import requests

from crypto_utils import (
    generate_key_pair,
    load_private_key,
    public_key_pem_from_private,
    sha256_bytes,
    sign_payload,
)
from database import save_registration
from ui.common import API_URL, response_json, run_in_background


class RegisterPage(tk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, bg="#121212")
        self.app = app
        self.file_content = None
        self.file_path = ""
        self.build()

    def build(self):
        tk.Label(
            self,
            text="Register IP Asset",
            font=("Segoe UI", 16),
            bg="#121212",
            fg="white",
        ).pack(pady=(20, 8))
        self.file_label = tk.Label(
            self, text="No file selected", fg="gray", bg="#121212"
        )
        self.file_label.pack()
        tk.Button(
            self,
            text="Select File",
            command=self.select_file,
            bg="#2d89ef",
            fg="white",
            relief="flat",
        ).pack(pady=8)
        tk.Label(self, text="IP title", bg="#121212", fg="white").pack()
        self.title_entry = tk.Entry(self, width=60)
        self.title_entry.pack(pady=4)
        self.key_status = tk.Label(
            self, text="No ECDSA owner key loaded", bg="#121212", fg="orange"
        )
        self.key_status.pack(pady=6)
        key_row = tk.Frame(self, bg="#121212")
        key_row.pack(pady=4)
        tk.Button(
            key_row, text="Generate encrypted key", command=self.generate_key
        ).pack(side="left", padx=4)
        tk.Button(key_row, text="Load private key", command=self.load_key).pack(
            side="left", padx=4
        )
        self.hash_label = tk.Label(
            self, text="SHA-256: —", bg="#121212", fg="#aaa", wraplength=780
        )
        self.hash_label.pack(pady=10)
        tk.Button(
            self,
            text="Copy SHA-256",
            command=self.copy_hash,
            bg="#555",
            fg="white",
        ).pack(pady=4)
        self.progress = ttk.Progressbar(
            self, mode="indeterminate", length=400
        )
        self.progress.pack(pady=6)
        tk.Button(
            self,
            text="Register (sign with owner key)",
            command=self.register_ip,
            bg="#28a745",
            fg="white",
            relief="flat",
            font=("Segoe UI", 10, "bold"),
        ).pack(pady=8)

    def select_file(self):
        path = filedialog.askopenfilename()
        if not path:
            return
        try:
            self.file_content = Path(path).read_bytes()
        except OSError as exc:
            messagebox.showerror("File error", str(exc))
            return
        self.file_path = path
        self.file_label.config(text=os.path.basename(path), fg="lightblue")
        self.title_entry.delete(0, tk.END)
        self.title_entry.insert(0, Path(path).stem)
        self.hash_label.config(text=f"SHA-256: {sha256_bytes(self.file_content)}")

    def _set_key(self, private_pem, password):
        self.app.private_key = load_private_key(private_pem, password)
        self.app.public_key_pem = public_key_pem_from_private(
            self.app.private_key
        )
        self.key_status.config(
            text="ECDSA owner key loaded: "
            + self.app.public_key_pem.decode("utf-8").splitlines()[0],
            fg="lightgreen",
        )

    def copy_hash(self):
        if self.file_content is None:
            messagebox.showerror("Copy hash", "Select a file first.")
            return
        self.clipboard_clear()
        self.clipboard_append(sha256_bytes(self.file_content))
        self.app.set_status("SHA-256 copied to clipboard")

    def generate_key(self):
        password = simpledialog.askstring(
            "Protect private key",
            "Choose a passphrase for the encrypted private key:",
            show="*",
            parent=self,
        )
        if not password:
            return
        confirm = simpledialog.askstring(
            "Confirm passphrase",
            "Enter the passphrase again:",
            show="*",
            parent=self,
        )
        if password != confirm:
            messagebox.showerror("Key generation", "Passphrases did not match.")
            return
        private_pem, public_pem = generate_key_pair(password.encode("utf-8"))
        path = filedialog.asksaveasfilename(
            title="Save encrypted private key",
            defaultextension=".pem",
            filetypes=[("PEM key", "*.pem")],
        )
        if not path:
            return
        try:
            Path(path).write_bytes(private_pem)
            Path(path + ".pub.pem").write_bytes(public_pem)
            self._set_key(private_pem, password.encode("utf-8"))
        except OSError as exc:
            messagebox.showerror("Key generation", str(exc))
            return
        messagebox.showwarning(
            "Back up your key",
            "The encrypted private key was saved. Keep both the file and "
            "passphrase safe; losing either prevents future transfers.",
        )

    def load_key(self):
        path = filedialog.askopenfilename(
            title="Load ECDSA private key",
            filetypes=[("PEM key", "*.pem"), ("All files", "*.*")],
        )
        if not path:
            return
        password = simpledialog.askstring(
            "Private key passphrase",
            "Enter the private key passphrase (leave blank if unencrypted):",
            show="*",
            parent=self,
        )
        try:
            private_pem = Path(path).read_bytes()
            self._set_key(
                private_pem,
                password.encode("utf-8") if password else None,
            )
        except (OSError, TypeError, ValueError) as exc:
            messagebox.showerror("Key loading", str(exc))

    def register_ip(self):
        if self.file_content is None:
            messagebox.showerror("Register", "Select a file first.")
            return
        if self.app.private_key is None or self.app.public_key_pem is None:
            messagebox.showerror("Register", "Generate or load an ECDSA key first.")
            return
        title = self.title_entry.get().strip()
        if not title:
            messagebox.showerror("Register", "Enter an IP title.")
            return

        data = self.file_content
        filename = os.path.basename(self.file_path)
        sha256 = sha256_bytes(data)
        private_key = self.app.private_key
        owner = self.app.public_key_pem.decode("utf-8").strip()
        self.progress.start(10)
        self.app.set_status("Checking for similar registrations...", "yellow")

        def check_matches():
            self.app.backend.ensure_ready()
            response = requests.post(
                f"{API_URL}/similarity",
                files={"file": (filename, data)},
                timeout=20,
            )
            return response_json(response).get("matches", [])

        def finish(matches):
            if matches:
                preview = "\n".join(
                    f"- {item['title']} ({item['modality']} similarity "
                    f"{item['similarity']:.0%})"
                    for item in matches[:5]
                )
                if not messagebox.askyesno(
                    "Similar IP found",
                    f"Possible near-duplicate(s):\n{preview}\n\nRegister anyway?",
                ):
                    self.progress.stop()
                    self.app.set_status("Registration cancelled", "orange")
                    return
            self._submit_registration(
                data,
                filename,
                title,
                sha256,
                private_key,
                owner,
            )

        def failed(error):
            self.progress.stop()
            self.app.set_status("Registration failed", "red")
            messagebox.showerror("Registration error", str(error))

        run_in_background(self.app.root, check_matches, finish, failed)

    def _submit_registration(
        self, data, filename, title, sha256, private_key, owner
    ):
        def submit():
            self.app.backend.ensure_ready()
            challenge_response = requests.post(
                f"{API_URL}/challenge",
                json={"operation": "REGISTER", "sha256": sha256},
                timeout=15,
            )
            challenge = response_json(challenge_response)
            signed_payload = {
                "operation": "REGISTER",
                "sha256": sha256,
                "title": title,
                "owner_public_key": owner,
                "timestamp_utc": challenge["timestamp_utc"],
                "nonce": challenge["nonce"],
            }
            signature = sign_payload(private_key, signed_payload)
            response = requests.post(
                f"{API_URL}/register",
                data={
                    "title": title,
                    "owner_public_key": owner,
                    "timestamp_utc": challenge["timestamp_utc"],
                    "nonce": challenge["nonce"],
                    "signature_hex": signature,
                },
                files={"file": (filename, data)},
                timeout=30,
            )
            return response_json(response)

        def succeeded(result):
            self.progress.stop()
            save_registration(filename, sha256, result["tx"], "SHA-256")
            self.app.history_page.refresh()
            self.app.set_status("Registered successfully ✓")
            messagebox.showinfo(
                "Registration complete",
                f"SHA-256: {sha256}\nBlock: {result['block_index']}\n"
                f"Block hash: {result['tx']}",
            )

        def failed(error):
            self.progress.stop()
            self.app.set_status("Registration failed", "red")
            messagebox.showerror("Registration error", str(error))

        run_in_background(self.app.root, submit, succeeded, failed)
        self.app.set_status("Signing and registering...", "yellow")
