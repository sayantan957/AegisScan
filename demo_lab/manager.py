"""In-process localhost server lifecycle manager for the Demo Lab."""

from __future__ import annotations

import threading
from werkzeug.serving import make_server

from demo_lab.secure_app import create_secure_app
from demo_lab.vulnerable_app import create_vulnerable_app


class _DemoServerInstance:
    """Thread-safe wrapper around a Werkzeug WSGI server bound to 127.0.0.1."""

    def __init__(self, name: str, port: int, app_factory) -> None:
        self.name = name
        self.host = "127.0.0.1"
        self.port = port
        self.app_factory = app_factory
        self._server = None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    @property
    def is_running(self) -> bool:
        return self._server is not None and self._thread is not None and self._thread.is_alive()

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}/"

    def start(self) -> None:
        with self._lock:
            if self.is_running:
                return
            wsgi_app = self.app_factory()
            self._server = make_server(self.host, self.port, wsgi_app, threaded=True)
            self._thread = threading.Thread(
                target=self._server.serve_forever,
                name=f"demo-{self.name}",
                daemon=True,
            )
            self._thread.start()

    def stop(self) -> None:
        with self._lock:
            if self._server is not None:
                self._server.shutdown()
                self._server.server_close()
                self._server = None
            if self._thread is not None:
                self._thread.join(timeout=2.0)
                self._thread = None


class DemoLabManager:
    """Manages local vulnerable (5001) and hardened (5002) demo apps."""

    def __init__(self, vulnerable_port: int = 5001, secure_port: int = 5002) -> None:
        self.vulnerable = _DemoServerInstance("vulnerable", vulnerable_port, create_vulnerable_app)
        self.secure = _DemoServerInstance("secure", secure_port, create_secure_app)

    def start_both(self) -> None:
        self.vulnerable.start()
        self.secure.start()

    def stop_both(self) -> None:
        self.vulnerable.stop()
        self.secure.stop()

    def status(self) -> dict[str, dict]:
        return {
            "vulnerable": {
                "running": self.vulnerable.is_running,
                "url": self.vulnerable.url,
                "port": self.vulnerable.port,
            },
            "secure": {
                "running": self.secure.is_running,
                "url": self.secure.url,
                "port": self.secure.port,
            },
        }
