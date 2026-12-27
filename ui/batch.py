import os
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import requests

from crypto_utils import sha256_bytes, sign_payload
from database import save_registration
from ui.common import API_URL, response_json, run_in_background


class BatchPage(tk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, bg="#121212")
        self.app = app
        self.files = []
        self.build()

    def build(self):
        tk.Label(
            self, text="Batch Register", font=("Segoe UI", 16),
            bg="#121212", fg="white"
        ).pack(pady=14)
        controls = tk.Frame(self, bg="#121212")
        controls.pack(fill="x", padx=20)
        tk.Button(controls, text="Add Files", command=self.add_files).pack(
            side="left", padx=4
        )
        tk.Button(controls, text="Clear", command=self.clear_files).pack(
            side="left", padx=4
        )
        columns = ("File", "SHA-256", "Status")
        self.tree = ttk.Treeview(self, columns=columns, show="headings", height=16)
        self.tree.heading("File", text="File")
        self.tree.heading("SHA-256", text="SHA-256")
        self.tree.heading("Status", text="Status")
        self.tree.column("File", width=250)
        self.tree.column("SHA-256", width=400)
        self.tree.column("Status", width=180)
        self.tree.pack(fill="both", expand=True, padx=20, pady=8)
        self.progress = ttk.Progressbar(self, length=500, mode="determinate")
        self.progress.pack(pady=4)
        tk.Button(
            self, text="Hash All Files", command=self.hash_all
        ).pack(pady=4)
        tk.Button(
            self,
            text="Sign and Register All",
            command=self.register_all,
            bg="#28a745",
            fg="white",
        ).pack(pady=5)

    def add_files(self):
        for path in filedialog.askopenfilenames():
            if path not in [item["path"] for item in self.files]:
                self.files.append({"path": path, "hash": "", "status": "Pending"})
        self.refresh_tree()

    def clear_files(self):
        self.files.clear()
        self.refresh_tree()

    def refresh_tree(self):
        self.tree.delete(*self.tree.get_children())
        for item in self.files:
            digest = item["hash"]
            displayed_hash = digest[:24] + "..." if len(digest) > 24 else (digest or "—")
            row = self.tree.insert(
                "",
                tk.END,
                values=(os.path.basename(item["path"]), displayed_hash, item["status"]),
            )
            self.tree.item(row, tags=(item["status"],))

    def hash_all(self):
        for item in self.files:
            try:
                item["hash"] = sha256_bytes(Path(item["path"]).read_bytes())
                item["status"] = "Hashed"
            except OSError as exc:
                item["status"] = f"Error: {exc}"
        self.refresh_tree()
        self.app.set_status(f"Hashed {len(self.files)} files with SHA-256")

    def register_all(self):
        if not self.files:
            messagebox.showerror("Batch registration", "Add files first.")
            return
        if self.app.private_key is None or self.app.public_key_pem is None:
            messagebox.showerror(
                "Batch registration",
                "Generate or load an ECDSA key on the Register tab first.",
            )
            return
        private_key = self.app.private_key
        try:
            batch = [
                {
                    "path": item["path"],
                    "filename": os.path.basename(item["path"]),
                    "data": Path(item["path"]).read_bytes(),
                }
                for item in self.files
            ]
        except OSError as exc:
            messagebox.showerror("Batch registration", str(exc))
            return
        self.progress["maximum"] = max(1, len(batch))
        self.progress["value"] = 0

        def check_all():
            self.app.backend.ensure_ready()
            candidates = []
            for item in batch:
                response = requests.post(
                    f"{API_URL}/similarity",
                    files={"file": (item["filename"], item["data"])},
                    timeout=30,
                )
                candidates.append(
                    (item, response_json(response).get("matches", []))
                )
            return candidates

        def review(candidates):
            similar = [
                f"{item['filename']}: {match['title']} "
                f"({match['modality']} {match['similarity']:.0%})"
                for item, matches in candidates
                for match in matches[:3]
            ]
            if similar and not messagebox.askyesno(
                "Near-duplicate warning",
                "Possible similar records:\n"
                + "\n".join(similar[:12])
                + "\n\nContinue registering the batch?",
            ):
                self.app.set_status("Batch registration cancelled", "orange")
                return
            self._submit_batch(batch, private_key)

        def failed(error):
            self.app.set_status("Batch preflight failed", "red")
            messagebox.showerror("Batch registration", str(error))

        self.app.set_status("Checking batch for near-duplicates...", "yellow")
        run_in_background(self.app.root, check_all, review, failed)

    def _submit_batch(self, batch, private_key):
        owner = self.app.public_key_pem.decode("utf-8").strip()
        self.app.set_status("Registering batch...", "yellow")

        def work():
            self.app.backend.ensure_ready()
            results = []
            for index, item in enumerate(batch, 1):
                sha256 = sha256_bytes(item["data"])
                try:
                    title = Path(item["path"]).stem
                    challenge_response = requests.post(
                        f"{API_URL}/challenge",
                        json={"operation": "REGISTER", "sha256": sha256},
                        timeout=15,
                    )
                    challenge = response_json(challenge_response)
                    payload = {
                        "operation": "REGISTER",
                        "sha256": sha256,
                        "title": title,
                        "owner_public_key": owner,
                        "timestamp_utc": challenge["timestamp_utc"],
                        "nonce": challenge["nonce"],
                    }
                    signature = sign_payload(private_key, payload)
                    response = requests.post(
                        f"{API_URL}/register",
                        data={
                            "title": title,
                            "owner_public_key": owner,
                            "timestamp_utc": challenge["timestamp_utc"],
                            "nonce": challenge["nonce"],
                            "signature_hex": signature,
                        },
                        files={"file": (item["filename"], item["data"])},
                        timeout=30,
                    )
                    results.append(
                        (item, sha256, response_json(response), None)
                    )
                except (
                    requests.RequestException,
                    RuntimeError,
                    ValueError,
                    TypeError,
                ) as exc:
                    results.append((item, sha256, None, str(exc)))
                self.app.root.after(
                    0,
                    lambda value=index: self._set_progress(value),
                )
            return results

        def succeeded(results):
            failures = []
            for item, sha256, result, error in results:
                for record in self.files:
                    if record["path"] == item["path"]:
                        record["hash"] = sha256
                        record["status"] = "Registered" if result else f"Error: {error}"
                        break
                if result:
                    save_registration(
                        item["filename"], sha256, result["tx"], "SHA-256"
                    )
                else:
                    failures.append(f"{item['filename']}: {error}")
            self.refresh_tree()
            self.app.history_page.refresh()
            success_count = len(results) - len(failures)
            self.app.set_status(
                f"Batch registered {success_count}/{len(results)} files"
            )
            if failures:
                messagebox.showerror(
                    "Batch registration",
                    "Some files could not be registered:\n" + "\n".join(failures),
                )

        def failed(error):
            self.app.set_status("Batch registration failed", "red")
            messagebox.showerror("Batch registration", str(error))

        run_in_background(self.app.root, work, succeeded, failed)

    def _set_progress(self, value):
        self.progress["value"] = value
