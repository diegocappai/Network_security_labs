# HTTPS server for Task 3
# Runs two listeners in parallel:
#   - port 8443: standard TLS with cookie-based login (/login, /me)
#   - port 8444: mutual TLS (mTLS) verifying client certs against ca.crt (/whoami)

import http.cookies
import http.server
import json
import secrets
import ssl
import threading

HOST = "0.0.0.0"
TLS_PORT = 8443
MTLS_PORT = 8444

# Self-signed server cert (with DNS SAN = server.netsec.lab) and course CA for mTLS
CERT_FILE = "cert.pem"
KEY_FILE = "key.pem"
CA_FILE = "ca.crt"

# Active sessions mapped as token -> username, protected for concurrent requests
sessions: dict[str, str] = {}
sessions_lock = threading.Lock()


class TLSHandler(http.server.BaseHTTPRequestHandler):
    def _send_json(self, status: int, payload: dict, extra_headers: list[tuple[str, str]] | None = None) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"OK")
            return

        if self.path == "/me":
            # Parse the Cookie header and look up the session token
            raw_cookie = self.headers.get("Cookie", "")
            cookie = http.cookies.SimpleCookie()
            cookie.load(raw_cookie)

            token = cookie["session"].value if "session" in cookie else None
            with sessions_lock:
                user = sessions.get(token) if token else None

            if not user:
                self.send_response(401)
                self.end_headers()
                return

            self._send_json(200, {"user": user})
            return

        self.send_response(404)
        self.end_headers()

    def do_POST(self) -> None:
        if self.path != "/login":
            self.send_response(404)
            self.end_headers()
            return

        length = int(self.headers.get("Content-Length", 0))
        try:
            data = json.loads(self.rfile.read(length
