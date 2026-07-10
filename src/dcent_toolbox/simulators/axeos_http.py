# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Loopback AxeOS HTTP server — serves an ESP/Bitaxe device's REST surface.

``MockAxeOSServer`` runs a stdlib :class:`http.server.ThreadingHTTPServer` on
127.0.0.1 (loopback → allowed by the conftest REL-40 guard) serving the AxeOS
endpoints the BitAxe backend + detector read (``/api/system/info`` and a couple
of aliases) from a :class:`DeviceProfile`. Synchronous + thread-backed so it
composes with both sync and async tests without touching the event loop.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional

from dcent_toolbox.simulators.profiles import DeviceProfile


class MockAxeOSServer:
    """Threaded loopback AxeOS server for one :class:`DeviceProfile`.

    Use as a (sync) context manager::

        with MockAxeOSServer(profile) as srv:
            body = httpx.get(f"{srv.base_url}/api/system/info").json()

    ``base_url`` is ``http://127.0.0.1:<ephemeral-port>``.
    """

    _INFO_PATHS = ("/api/system/info", "/api/system", "/api/info")

    def __init__(
        self, profile: DeviceProfile, host: str = "127.0.0.1", port: int = 0,
    ) -> None:
        self.profile = profile
        self.host = host
        # 0 → OS-assigned ephemeral port (test default). A fixed port lets
        # ``dcent simulate`` expose a known AxeOS address for a real client.
        self._bind_port = port
        self.port: Optional[int] = None
        self.paths_served: list = []
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> "MockAxeOSServer":
        profile = self.profile
        served = self.paths_served
        info_paths = self._INFO_PATHS

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, *args) -> None:  # silence stderr spam
                return

            def _send_json(self, obj, code: int = 200) -> None:
                body = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _send_html(self, html: str, code: int = 200) -> None:
                body = html.encode()
                self.send_response(code)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802 (stdlib naming)
                path = self.path.split("?", 1)[0]
                served.append(path)
                if path == "/":
                    # The real detector fingerprints BitAxe from the root page
                    # HTML containing "axeos"/"bitaxe" (detector.py) — not from
                    # /api/system/info. Serve a minimal page carrying that marker
                    # so a detector run classifies the simulated device.
                    self._send_html(
                        f"<!doctype html><title>AxeOS - {profile.model}</title>"
                        f"<body data-fw=\"AxeOS\">AxeOS {profile.model}</body>"
                    )
                elif path in info_paths:
                    self._send_json(profile.system_info())
                else:
                    self._send_json({"error": "not found", "path": path}, code=404)

            # AxeOS PATCH/POST for settings/restart — accept so write paths run.
            def do_PATCH(self) -> None:  # noqa: N802
                served.append(f"PATCH {self.path}")
                length = int(self.headers.get("Content-Length", 0) or 0)
                if length:
                    self.rfile.read(length)
                self._send_json({"success": True})

            def do_POST(self) -> None:  # noqa: N802
                served.append(f"POST {self.path}")
                length = int(self.headers.get("Content-Length", 0) or 0)
                if length:
                    self.rfile.read(length)
                self._send_json({"success": True})

        self._httpd = ThreadingHTTPServer((self.host, self._bind_port), _Handler)
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def __enter__(self) -> "MockAxeOSServer":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()
