import http.cookies
import http.server
import json
import secrets
import ssl
import threading

HOST = "0.0.0.0"
TLS_PORT = 8443
MTLS_PORT = 8444

CERT_FILE = "cert.pem"
KEY_FILE = "key.pem"
CA_FILE = "ca.crt"

# Sessioni attive in memoria: token -> username
sessions: dict[str, str] = {}
sessions_lock = threading.Lock()


class TLSHandler(http.server.BaseHTTPRequestHandler):
    """Server HTTPS su porta 8443: root e autenticazione via cookie di sessione."""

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
            data = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self.send_response(400)
            self.end_headers()
            return

        user = data.get("user") if isinstance(data, dict) else None
        password = data.get("password") if isinstance(data, dict) else None

        if not isinstance(user, str) or password != "netsec":
            # Password errata: 401 senza impostare alcun cookie
            self.send_response(401)
            self.end_headers()
            return

        token = secrets.token_hex(24)
        with sessions_lock:
            sessions[token] = user

        set_cookie = f"session={token}; HttpOnly; Secure; Path=/"
        self._send_json(200, {"status": "logged_in"}, extra_headers=[("Set-Cookie", set_cookie)])


class MTLSHandler(http.server.BaseHTTPRequestHandler):
    """Server mTLS su porta 8444: estrae il Common Name dal certificato del client."""

    def do_GET(self) -> None:
        if self.path != "/whoami":
            self.send_response(404)
            self.end_headers()
            return

        # Il certificato è già stato verificato durante l'handshake TLS
        peer_cert = self.connection.getpeercert()
        cn = ""
        for rdn in peer_cert.get("subject", ()):
            for key, value in rdn:
                if key == "commonName":
                    cn = value
                    break

        body = cn.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def run_tls_server() -> None:
    httpd = http.server.ThreadingHTTPServer((HOST, TLS_PORT), TLSHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=CERT_FILE, keyfile=KEY_FILE)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    print(f"[*] Server HTTPS (TLS) in ascolto su {HOST}:{TLS_PORT}")
    httpd.serve_forever()


def run_mtls_server() -> None:
    httpd = http.server.ThreadingHTTPServer((HOST, MTLS_PORT), MTLSHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=CERT_FILE, keyfile=KEY_FILE)
    # Richiede un certificato client firmato dalla CA del corso
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=CA_FILE)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    print(f"[*] Server HTTPS (mTLS) in ascolto su {HOST}:{MTLS_PORT}")
    httpd.serve_forever()


if __name__ == "__main__":
    t_tls = threading.Thread(target=run_tls_server, daemon=True)
    t_mtls = threading.Thread(target=run_mtls_server, daemon=True)
    t_tls.start()
    t_mtls.start()

    try:
        t_tls.join()
        t_mtls.join()
    except KeyboardInterrupt:
        print("\n[*] Server HTTPS/mTLS terminati.")
