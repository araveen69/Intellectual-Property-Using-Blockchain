import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

import requests


PROJECT_DIR = Path(__file__).resolve().parent.parent


def project_python_executable(project_dir=PROJECT_DIR):
    if os.name == "nt":
        candidates = (
            project_dir / ".venv" / "Scripts" / "python.exe",
            project_dir / "venv" / "Scripts" / "python.exe",
        )
    else:
        candidates = (
            project_dir / ".venv" / "bin" / "python",
            project_dir / "venv" / "bin" / "python",
        )
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return Path(sys.executable)


class BackendManager:
    def __init__(self, api_url):
        self.api_url = api_url.rstrip("/")
        self._lock = threading.Lock()
        self._process = None
        self._log_path = Path.home() / ".ip_registry" / "server.log"

    def _probe(self):
        response = requests.get(f"{self.api_url}/health", timeout=1)
        response.raise_for_status()
        health = response.json()
        if health.get("status") != "ok" or not health.get("chain_valid"):
            raise RuntimeError(
                "The IP registry API is running, but its blockchain is unhealthy."
            )

    def _local_endpoint(self):
        parsed = urlsplit(self.api_url)
        if (
            parsed.scheme != "http"
            or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}
            or parsed.path not in {"", "/"}
            or parsed.query
            or parsed.fragment
        ):
            raise RuntimeError(
                f"The API at {self.api_url} is unreachable. "
                "Start the API server or check IP_REGISTRY_API_URL."
            )
        return parsed.hostname, parsed.port or 80

    def _start(self, host, port):
        self._log_path.parent.mkdir(parents=True, exist_ok=True)
        log_file = self._log_path.open("a", encoding="utf-8")
        python_executable = project_python_executable()
        try:
            log_file.write(
                f"\nStarting local IP registry with {python_executable}\n"
            )
            log_file.flush()
            self._process = subprocess.Popen(
                [
                    str(python_executable),
                    "-m",
                    "uvicorn",
                    "server:app",
                    "--host",
                    host,
                    "--port",
                    str(port),
                    "--log-level",
                    "info",
                ],
                cwd=PROJECT_DIR,
                stdin=subprocess.DEVNULL,
                stdout=log_file,
                stderr=subprocess.STDOUT,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                env=os.environ.copy(),
            )
        finally:
            log_file.close()

    def ensure_ready(self, timeout=20):
        try:
            self._probe()
            return
        except requests.RequestException:
            pass

        with self._lock:
            try:
                self._probe()
                return
            except requests.RequestException:
                pass

            host, port = self._local_endpoint()
            if self._process is None or self._process.poll() is not None:
                self._start(host, port)

            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                if self._process.poll() is not None:
                    raise RuntimeError(
                        "The local IP registry API stopped during startup. "
                        f"Review its log: {self._log_path}"
                    )
                try:
                    self._probe()
                    return
                except requests.RequestException:
                    time.sleep(0.25)

        raise RuntimeError(
            "The local IP registry API did not become ready. "
            f"Review its log: {self._log_path}"
        )

    def stop(self):
        with self._lock:
            process = self._process
            self._process = None
            if process is None or process.poll() is not None:
                return
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
