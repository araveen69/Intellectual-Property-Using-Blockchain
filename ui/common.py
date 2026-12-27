import os
import threading

import requests


API_URL = os.environ.get("IP_REGISTRY_API_URL", "http://127.0.0.1:8000")


def run_in_background(root, work, on_success, on_error):
    def run():
        try:
            result = work()
        except Exception as exc:
            root.after(0, lambda error=exc: on_error(error))
        else:
            root.after(0, lambda value=result: on_success(value))

    threading.Thread(target=run, daemon=True).start()


def response_json(response):
    try:
        data = response.json()
    except ValueError:
        data = {}
    if not response.ok:
        raise RuntimeError(data.get("detail", f"Server returned HTTP {response.status_code}."))
    return data
