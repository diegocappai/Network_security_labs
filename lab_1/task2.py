# HTTP/1.1 Mini API server for Task 2 (port 8080)
# Implements basic routing (/), JSON echo (/echo), and CRUD endpoints on /notes.

import http.server
import json
import threading
from urllib.parse import parse_qs, urlparse

HOST = "0.0.0.0"
PORT = 8080

# Shared in-memory storage for notes, guarded by a lock since ThreadingHTTPServer
# serves each incoming request in a separate thread.
notes: dict[int, str] = {}
next_note_id = 1
notes_lock = threading.Lock()


class MiniAPIHandler(http.server.BaseHTTPRequestHandler):
    def _send_json(self, status: int, payload: dict) -> None:
        # Always include Content-Length so persistent HTTP/1.1 clients know when the body ends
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
        prefix = "/notes/"
        if not path.startswith(prefix):
            return None
        raw_id = path[len(prefix):]
        # isdigit() makes sure we only accept positive integer IDs (rejects "-1", "abc", "1/")
        return int(raw_id) if raw_id.isdigit() else None

    def _is_notes_endpoint(self, path: str) -> bool:
        return path == "/notes" or path.startswith("/notes/")

    def do_GET(self) -> None:
        # Separate the path from any query parameters
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"OK")
            return

        if path == "/echo":
            # parse_qs automatically URL-decodes values; keep_blank_values handles "?msg="
            params = parse_qs(parsed.query, keep_blank_values=True)
            msg = params.get("msg", [""])[0]
            self._send_json(200, {"msg": msg})
            return

        if path == "/notes":
            # Listing all notes isn't supported, only POST is allowed on /notes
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
            # Check Content-Type strictly, but ignore extra parameters like "; charset=utf-8"
            content_type = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
            if content_type != "application/json":
                self._send_empty(415)
                return

            # Read the exact number of bytes specified by Content-Length
            length = int(self.headers.get("Content-Length", 0))
            raw_body = self.rfile.read(length)
            try:
                data = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_empty(400)
                return

            # Expect a JSON object containing a string "text" field
            if not isinstance(data, dict) or not isinstance(data.get("text"), str):
                self._send_empty(400)
                return

            # Allocate the ID and store the note atomically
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

            # 204 No Content on successful deletion
            self._send_empty(204)
            return

        self._send_empty(404)

    def _handle_unsupported_method(self) -> None:
        # Return 405 on valid /notes routes and 404 everywhere else
        path = urlparse(self.path).path
        if self._is_notes_endpoint(path):
            self._send_empty(405)
        else:
            self._send_empty(404)

    do_PUT = _handle_unsupported_method
    do_PATCH = _handle_unsupported_method


if __name__ == "__main__":
    # ThreadingHTTPServer handles multiple clients concurrently without blocking
    server = http.server.ThreadingHTTPServer((HOST, PORT), MiniAPIHandler)
    print(f"[*] HTTP API server listening on {HOST}:{PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Shutting down.")
