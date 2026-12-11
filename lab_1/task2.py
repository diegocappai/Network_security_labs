import http.server
import json
import threading
from urllib.parse import parse_qs, urlparse

HOST = "0.0.0.0"
PORT = 8080

# Archivio note in memoria protetto da lock per richieste concorrenti
notes: dict[int, str] = {}
next_note_id = 1
notes_lock = threading.Lock()


class MiniAPIHandler(http.server.BaseHTTPRequestHandler):
    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_empty(self, status: int) -> None:
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _parse_note_id(self, path: str) -> int | None:
        """Estrae l'ID numerico da /notes/<id>, oppure None se non valido."""
        prefix = "/notes/"
        if not path.startswith(prefix):
            return None
        raw_id = path[len(prefix):]
        return int(raw_id) if raw_id.isdigit() else None

    def _is_notes_endpoint(self, path: str) -> bool:
        return path == "/notes" or path.startswith("/notes/")

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"OK")
            return

        if path == "/echo":
            params = parse_qs(parsed.query, keep_blank_values=True)
            msg = params.get("msg", [""])[0]
            self._send_json(200, {"msg": msg})
            return

        if path == "/notes":
            self._send_empty(405)
            return

        if path.startswith("/notes/"):
            note_id = self._parse_note_id(path)
            if note_id is None:
                self._send_empty(404)
                return
            with notes_lock:
                text = notes.get(note_id)
            if text is None:
                self._send_empty(404)
                return
            self._send_json(200, {"id": note_id, "text": text})
            return

        self._send_empty(404)

    def do_POST(self) -> None:
        global next_note_id
        path = urlparse(self.path).path

        if path == "/notes":
            # Verifica che il Content-Type sia application/json (ignorando eventuali parametri come charset)
            content_type = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
            if content_type != "application/json":
                self._send_empty(415)
                return

            length = int(self.headers.get("Content-Length", 0))
            raw_body = self.rfile.read(length)
            try:
                data = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_empty(400)
                return

            if not isinstance(data, dict) or not isinstance(data.get("text"), str):
                self._send_empty(400)
                return

            with notes_lock:
                note_id = next_note_id
                next_note_id += 1
                notes[note_id] = data["text"]

            self._send_json(201, {"id": note_id})
            return

        if path.startswith("/notes/"):
            self._send_empty(405)
            return

        self._send_empty(404)

    def do_DELETE(self) -> None:
        path = urlparse(self.path).path

        if path == "/notes":
            self._send_empty(405)
            return

        if path.startswith("/notes/"):
            note_id = self._parse_note_id(path)
            if note_id is None:
                self._send_empty(404)
                return
            with notes_lock:
                removed = notes.pop(note_id, None)
            if removed is None:
                self._send_empty(404)
                return
            self._send_empty(204)
            return

        self._send_empty(404)

    def _handle_unsupported_method(self) -> None:
        path = urlparse(self.path).path
        if self._is_notes_endpoint(path):
            self._send_empty(405)
        else:
            self._send_empty(404)

    do_PUT = _handle_unsupported_method
    do_PATCH = _handle_unsupported_method


if __name__ == "__main__":
    server = http.server.ThreadingHTTPServer((HOST, PORT), MiniAPIHandler)
    print(f"[*] Server HTTP API in ascolto su {HOST}:{PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Server HTTP terminato.")
