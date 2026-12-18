"""Launch the HTML Web GUI (SentinelScope) and open it in the browser."""

import threading
import time
import webbrowser

import uvicorn


def _open_browser() -> None:
    time.sleep(1.0)
    webbrowser.open("http://127.0.0.1:8765")


if __name__ == "__main__":
    threading.Thread(target=_open_browser, daemon=True).start()
    uvicorn.run("vuln_detector.web_app:app", host="127.0.0.1", port=8765, log_level="info")
