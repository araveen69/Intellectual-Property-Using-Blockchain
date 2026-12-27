import csv
import json
import os
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from database import (
    clear_registrations,
    delete_registration,
    load_registrations,
)


class HistoryPage(tk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, bg="#121212")
        self.app = app
        self.build()

    def build(self):
        top = tk.Frame(self, bg="#121212")
        top.pack(fill="x", padx=10, pady=8)
        tk.Label(
            top,
            text="Registration History",
            font=("Segoe UI", 14),
            bg="#121212",
            fg="white",
        ).pack(side="left")
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_: self.refresh())
        tk.Entry(top, textvariable=self.search_var, width=30).pack(
            side="right", padx=5
        )
        tk.Label(top, text="Search:", fg="gray", bg="#121212").pack(side="right")

        columns = ("Filename", "Hash", "Transaction", "Algorithm", "Timestamp", "Status")
        self.tree = ttk.Treeview(self, columns=columns, show="headings", height=16)
        widths = (150, 230, 210, 90, 150, 100)
        for column, width in zip(columns, widths):
            self.tree.heading(column, text=column)
            self.tree.column(column, width=width, anchor="w")
        scrollbar = ttk.Scrollbar(self, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        self.tree.pack(side="left", fill="both", expand=True, padx=(10, 0), pady=4)
        scrollbar.pack(side="left", fill="y", pady=4)
        self.tree.bind("<Button-3>", self._show_context_menu)
        self.ctx_menu = tk.Menu(self, tearoff=0)
        self.ctx_menu.add_command(label="Copy SHA-256", command=self._copy_hash)
        self.ctx_menu.add_command(label="Verify", command=self._verify_selected)
        self.ctx_menu.add_separator()
        self.ctx_menu.add_command(label="Delete legacy history row", command=self._delete)

        buttons = tk.Frame(self, bg="#121212")
        buttons.pack(fill="x", padx=10, pady=6)
        tk.Button(buttons, text="Refresh", command=self.refresh).pack(side="left", padx=4)
        tk.Button(buttons, text="Export CSV", command=self.export_csv).pack(
            side="left", padx=4
        )
        tk.Button(buttons, text="Export JSON", command=self.export_json).pack(
            side="left", padx=4
        )
        tk.Button(
            buttons,
            text="Clear legacy history",
            command=self.clear_all,
            bg="#c0392b",
            fg="white",
        ).pack(side="right", padx=4)
        self.count_label = tk.Label(buttons, text="", fg="gray", bg="#121212")
        self.count_label.pack(side="right", padx=10)
        self.refresh()

    def refresh(self):
        self.tree.delete(*self.tree.get_children())
        rows = load_registrations(self.search_var.get())
        for filename, digest, tx, algorithm, timestamp, status in rows:
            displayed_hash = digest[:24] + "..." if len(digest) > 24 else digest
            item = self.tree.insert(
                "",
                tk.END,
                values=(filename, displayed_hash, tx, algorithm, timestamp, status),
            )
            self.tree.item(item, tags=(digest,))
        self.count_label.config(text=f"{len(rows)} records")

    def _selected_hash(self):
        selected = self.tree.selection()
        if not selected:
            return None
        tags = self.tree.item(selected[0], "tags")
        return tags[0] if tags else None

    def _show_context_menu(self, event):
        item = self.tree.identify_row(event.y)
        if item:
            self.tree.selection_set(item)
            self.ctx_menu.post(event.x_root, event.y_root)

    def _copy_hash(self):
        digest = self._selected_hash()
        if digest:
            self.clipboard_clear()
            self.clipboard_append(digest)
            self.app.set_status("SHA-256 copied")

    def _verify_selected(self):
        digest = self._selected_hash()
        if digest:
            self.app.verify_page.entry.delete(0, tk.END)
            self.app.verify_page.entry.insert(0, digest)
            self.app.verify_page.verify_hash()

    def _delete(self):
        digest = self._selected_hash()
        if digest and messagebox.askyesno(
            "Delete", "Remove this local legacy-history row?"
        ):
            delete_registration(digest)
            self.refresh()

    def export_csv(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV", "*.csv")],
        )
        if not path:
            return
        rows = load_registrations()
        try:
            with open(path, "w", newline="", encoding="utf-8") as output:
                writer = csv.writer(output)
                writer.writerow(
                    ["Filename", "Hash", "Transaction", "Algorithm", "Timestamp", "Status"]
                )
                writer.writerows(rows)
        except OSError as exc:
            messagebox.showerror("Export error", str(exc))
            return
        self.app.set_status(f"Exported {os.path.basename(path)}")

    def export_json(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON", "*.json")],
        )
        if not path:
            return
        rows = load_registrations()
        data = [
            {
                "filename": row[0],
                "hash": row[1],
                "tx": row[2],
                "algorithm": row[3],
                "timestamp": row[4],
                "status": row[5],
            }
            for row in rows
        ]
        try:
            with open(path, "w", encoding="utf-8") as output:
                json.dump(data, output, indent=2)
        except OSError as exc:
            messagebox.showerror("Export error", str(exc))
            return
        self.app.set_status(f"Exported {os.path.basename(path)}")

    def clear_all(self):
        if messagebox.askyesno(
            "Clear history",
            "Delete all local legacy-history rows? This does not delete chain records.",
        ):
            clear_registrations()
            self.refresh()
