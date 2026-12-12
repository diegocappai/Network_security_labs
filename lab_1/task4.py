# Hybrid HTTPS (TCP) + HTTP/3 QUIC (UDP) server for Task 4 (port 4433)
# Serves HTTP/1.1 over TCP to advertise Alt-Svc, and HTTP/3 over UDP via aioquic.

import asyncio
import hashlib
import http.server
import ssl
import threading
from typing import Callable, Dict, Optional

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, H3Event, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import QuicEvent

HOST = "0.0.0.0"
PORT = 4433


# --- Classic HTTPS over TCP (HTTP/1.1) ---

class TCPHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            self.send_response(200)
            # Tell clients that HTTP/3 is available on the same port over UDP
            self.send_header("Alt-Svc", f'h3=":{PORT}"')
            self.end_headers()
            self.wfile.write(b"OK")

        elif self.path == "/proto":
            self.send_response(200)
            self.send_header("Alt-Svc", f'h3=":{PORT}"')
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            # Echo back the negotiated HTTP version (e.g. "HTTP/1.1")
            self.wfile.write(self.request_version.encode("utf-8"))

        else:
            self.send_response(404)
            self.end_headers()


def run_tcp_server():
    httpd = http.server.HTTPServer((HOST, PORT), TCPHandler)

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile="cert.pem", keyfile="key.pem")
    context.set_alpn_protocols(["http/1.1"])

    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    print(f"[*] HTTPS (TCP) server listening on {HOST}:{PORT}")
    httpd.serve_forever()


# --- HTTP/3 over UDP (QUIC) ---

class Http3RequestHandler:
    # Holds method, path, and buffered body for a single QUIC stream
    def __init__(self, stream_id: int, transmit: Callable[[], None]):
        self.stream_id = stream_id
        self.transmit = transmit
        self.method = ""
        self.path = ""
        self.body = bytearray()

    def handle_headers(self, event: HeadersReceived) -> None:
        # HTTP/3 uses pseudo-headers (:method, :path) instead of a request line
        for name, value in event.headers:
            if name == b":method":
                self.method = value.decode()
            elif name == b":path":
                self.path = value.decode()

    def handle_data(self, event: DataReceived) -> None:
        # Large payloads (e.g. 256 KB on POST /hash) arrive across multiple frames
        self.body.extend(event.data)

    def send_response(self, h3_conn: H3Connection) -> None:
        headers = []
        body = b""
        status = b"404"

        if self.method == "GET" and self.path == "/":
            status = b"200"
            body = b"OK"
            headers.append((b"alt-svc", f'h3=":{PORT}"'.encode()))

        elif self.method == "GET" and self.path == "/proto":
            status = b"200"
            body = b"HTTP/3"
            headers.append((b"alt-svc", f'h3=":{PORT}"'.encode()))

        elif self.method == "POST" and self.path == "/hash":
            status = b"200"
            digest = hashlib.sha256(self.body).hexdigest()
            body = digest.encode("utf-8")

        # :status must come first in HTTP/3 response headers
        headers.insert(0, (b":status", status))
        headers.append((b"content-length", str(len(body)).encode()))

        h3_conn.send_headers(stream_id=self.stream_id, headers=headers)
        h3_conn.send_data(stream_id=self.stream_id, data=body, end_stream=True)
        # Flush the queued QUIC packets out to the UDP socket
        self.transmit()


class Http3ServerProtocol(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._http: Optional[H3Connection] = None
        # Track active requests by stream_id so parallel streams on the same
        # QUIC connection don't overwrite or mix up each other's bodies
        self._requests: Dict[int, Http3RequestHandler] = {}

    def quic_event_received(self, event: QuicEvent) -> None:
        if self._http is None:
            self._http = H3Connection(self._quic)

        # Feed raw QUIC events into the H3 state machine and dispatch any decoded H3 events
        for h3_event in self._http.handle_event(event):
            self._handle_h3_event(h3_event)

    def _handle_h3_event(self, event: H3Event) -> None:
        if isinstance(event, HeadersReceived):
            req = Http3RequestHandler(stream_id=event.stream_id, transmit=self.transmit)
            req.handle_headers(event)
            self._requests[event.stream_id] = req

            # Requests with no body (like GET) end on the headers frame, so reply immediately
            if event.stream_ended:
                req.send_response(self._http)
                del self._requests[event.stream_id]

        elif isinstance(event, DataReceived):
            req = self._requests.get(event.stream_id)
            if req is not None:
                req.handle_data(event)
                # Only compute and send the response once the client closes its side of the stream
                if event.stream_ended:
                    req.send_response(self._http)
                    del self._requests[event.stream_id]


async def main():
    # Run the blocking TCP server in a daemon thread while asyncio drives QUIC/UDP
    tcp_thread = threading.Thread(target=run_tcp_server, daemon=True)
    tcp_thread.start()

    # Load the same self-signed cert (with DNS SAN = server.netsec.lab) and negotiate h3 via ALPN
    config = QuicConfiguration(alpn_protocols=H3_ALPN, is_client=False)
    config.load_cert_chain("cert.pem", "key.pem")

    print(f"[*] HTTP/3 QUIC (UDP) server listening on {HOST}:{PORT}")
    await serve(HOST, PORT, configuration=config, create_protocol=Http3ServerProtocol)

    # Keep the event loop alive until Ctrl+C
    await asyncio.Future()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n[*] Shutting down.")
