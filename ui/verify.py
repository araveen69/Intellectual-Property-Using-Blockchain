import secrets
import webbrowser
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import requests

from crypto_utils import sha256_bytes, sign_payload
from ui.common import API_URL, response_json, run_in_background


class VerifyPage(tk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, bg="#121212")
        self.app = app
        self.build()

    def build(self):
        tk.Label(
            self,
            text="Public Verification",
            font=("Segoe UI", 16),
            bg="#121212",
            fg="white",
        ).pack(pady=16)
        tk.Button(
            self,
            text="Verify file",
            command=self.verify_file,
            bg="#2d89ef",
            fg="white",
            relief="flat",
        ).pack(pady=5)
        self.entry = tk.Entry(
            self,
            width=72,
            bg="#1f1f1f",
            fg="white",
            insertbackground="white",
            font=("Consolas", 10),
        )
        self.entry.pack(pady=6)
        button_row = tk.Frame(self, bg="#121212")
        button_row.pack(pady=5)
        tk.Button(
            button_row,
            text="Verify SHA-256",
            command=self.verify_hash,
        ).pack(side="left", padx=4)
        tk.Button(
            button_row,
            text="Download certificate",
            command=self.download_certificate,
        ).pack(side="left", padx=4)
        tk.Button(
            button_row,
            text="Open public portal",
            command=lambda: webbrowser.open(f"{API_URL}/verify"),
        ).pack(side="left", padx=4)

        tk.Label(
            self,
            text="Transfer to owner public key (requires current owner's loaded private key):",
            bg="#121212",
            fg="white",
        ).pack(pady=(16, 4))
        self.destination_key = tk.Text(
            self,
            height=5,
            width=78,
            bg="#1f1f1f",
            fg="white",
            insertbackground="white",
        )
        self.destination_key.pack(pady=4)
        tk.Button(
            self,
            text="Sign and transfer ownership",
            command=self.transfer_ownership,
            bg="#8e44ad",
            fg="white",
            relief="flat",
        ).pack(pady=6)
        self.result = tk.Text(
            self,
            height=12,
            width=90,
            wrap="word",
            bg="#1a1a1a",
            fg="lightgreen",
            state="disabled",
        )
        self.result.pack(fill="both", expand=True, padx=30, pady=8)
        self.progress = ttk.Progressbar(
            self, mode="indeterminate", length=400
        )
        self.progress.pack(pady=4)

    def _show_result(self, text, color="lightgreen"):
        self.result.config(state="normal", fg=color)
        self.result.delete("1.0", tk.END)
        self.result.insert("1.0", text)
        self.result.config(state="disabled")

    def verify_file(self):
        path = filedialog.askopenfilename()
        if not path:
            return
        try:
            data = Path(path).read_bytes()
        except OSError as exc:
            messagebox.showerror("File error", str(exc))
            return
        self.entry.delete(0, tk.END)
        self.entry.insert(0, sha256_bytes(data))
        self.verify_hash()

    def verify_hash(self):
        sha256 = self.entry.get().strip().lower()
        if not sha256:
            messagebox.showerror("Verify", "Enter or select a file to verify.")
            return
        self.progress.start(10)
        self.app.set_status("Verifying...", "yellow")

        def work():
            self.app.backend.ensure_ready()
            response = requests.get(f"{API_URL}/verify/{sha256}", timeout=15)
            return response_json(response)

        def succeeded(data):
            self.progress.stop()
            if not data.get("found"):
                self._show_result("No registration found for this SHA-256.", "#ff8b8b")
                self.app.set_status("Hash not registered", "orange")
                return
            self._show_result(
                f"Verified registration\n"
                f"Title: {data['title']}\n"
                f"SHA-256: {data['sha256']}\n"
                f"Original timestamp: {data['original_timestamp']}\n"
                f"Current owner:\n{data['current_owner_public_key']}\n\n"
                "Ownership history:\n"
                + "\n".join(
                    f"{event['event_type']} | {event['timestamp_utc']} | "
                    f"block {event['block_index']}"
                    for event in data["ownership_history"]
                ),
            )
            self.app.set_status("Ownership verified ✓")

        self._run(work, succeeded)

    def download_certificate(self):
        sha256 = self.entry.get().strip().lower()
        if not sha256:
            messagebox.showerror("Certificate", "Enter a registered SHA-256 first.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".pdf",
            initialfile=f"{sha256}-certificate.pdf",
            filetypes=[("PDF", "*.pdf")],
        )
        if not path:
            return

        def work():
            self.app.backend.ensure_ready()
            response = requests.get(
                f"{API_URL}/assets/{sha256}/certificate", timeout=30
            )
            if not response.ok:
                try:
                    detail = response.json().get("detail", "Certificate request failed.")
                except ValueError:
                    detail = f"Server returned HTTP {response.status_code}."
                raise RuntimeError(detail)
            return response.content

        def succeeded(data):
            try:
                Path(path).write_bytes(data)
            except OSError as exc:
                messagebox.showerror("Certificate", str(exc))
                return
            messagebox.showinfo("Certificate", f"Saved PDF to:\n{path}")

        self._run(work, succeeded)

    def transfer_ownership(self):
        sha256 = self.entry.get().strip().lower()
        destination = self.destination_key.get("1.0", tk.END).strip()
        if not sha256 or not destination:
            messagebox.showerror(
                "Transfer", "Enter the asset SHA-256 and destination public key."
            )
            return
        if self.app.private_key is None or self.app.public_key_pem is None:
            messagebox.showerror(
                "Transfer",
                "Load the current owner's private key on the Register tab first.",
            )
            return
        private_key = self.app.private_key
        current_owner = self.app.public_key_pem.decode("utf-8").strip()

        def work():
            self.app.backend.ensure_ready()
            challenge_response = requests.post(
                f"{API_URL}/challenge",
                json={"operation": "TRANSFER", "sha256": sha256},
                timeout=15,
            )
            challenge = response_json(challenge_response)
            payload = {
                "operation": "TRANSFER",
                "sha256": sha256,
                "from_owner_public_key": current_owner,
                "to_owner_public_key": destination,
                "timestamp_utc": challenge["timestamp_utc"],
                "nonce": challenge["nonce"],
            }
            signature = sign_payload(private_key, payload)
            response = requests.post(
                f"{API_URL}/assets/{sha256}/transfers",
                json={
                    "to_owner_public_key": destination,
                    "timestamp_utc": challenge["timestamp_utc"],
                    "nonce": challenge["nonce"],
                    "signature_hex": signature,
                },
                timeout=20,
            )
            return response_json(response)

        def succeeded(data):
            messagebox.showinfo(
                "Transfer complete",
                f"Ownership transferred in block {data['block_index']}.\n"
                f"Block hash: {data['tx']}",
            )
            self.app.set_status("Ownership transferred ✓")
            self.verify_hash()

        self._run(work, succeeded)

    def _run(self, work, succeeded):
        self.progress.start(10)
        self.app.set_status("Contacting registry...", "yellow")

        def failed(error):
            self.progress.stop()
            self.app.set_status("Request failed", "red")
            self._show_result(str(error), "#ff8b8b")

        def finished(result):
            self.progress.stop()
            succeeded(result)

        run_in_background(self.app.root, work, finished, failed)
