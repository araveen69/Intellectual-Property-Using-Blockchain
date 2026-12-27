import socket

import requests

from ui.backend import BackendManager, project_python_executable


def test_project_environment_is_preferred(tmp_path):
    project_venv = tmp_path / ".venv" / "Scripts"
    project_venv.mkdir(parents=True)
    interpreter = project_venv / "python.exe"
    interpreter.touch()

    assert project_python_executable(tmp_path) == interpreter


def test_manager_starts_unavailable_local_api(monkeypatch, tmp_path):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    monkeypatch.setenv("IP_REGISTRY_DB", str(tmp_path / "registry.sqlite3"))
    manager = BackendManager(f"http://127.0.0.1:{port}")
    try:
        manager.ensure_ready(timeout=15)
        response = requests.get(
            f"http://127.0.0.1:{port}/health",
            timeout=2,
        )
        assert response.status_code == 200
        assert response.json()["chain_valid"] is True
    finally:
        manager.stop()
