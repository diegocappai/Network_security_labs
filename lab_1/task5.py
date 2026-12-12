# Shared HTTP server for Task 5 (port 8090)
# Handles both traffic forwarded by the local Tor daemon (v3 onion service)
# and direct requests over the VPN interface so they share the same state.

import http.server

# Bind on all interfaces so Tor can forward via 127.0.0.1:8090 while the
# checker reaches the same process directly on <VPN_IP>:8090.
HOST = "0.0.0.0"
PORT = 8090

# Stores the latest proof-of-ownership token submitted to /claim over Tor
last_token = ""


class OnionHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            # Basic reachability check over the .onion address
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"Onion service active")

        elif self.path == "/claim":
            # Return the most recent token as plain text (queried on the VPN IP)
            body = last_token.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        global last_token

        if self.path == "/claim":
            # Read the plain-text token sent by the checker to the .onion endpoint
            content_length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_length)
            last_token = body.decode("utf-8")

            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"Token saved")

        else:
            self.send_response(404)
            self.end_headers()


if __name__ == "__main__":
    # Single-threaded HTTPServer is enough here since Tor and VPN checks run sequentially
    server = http.server.HTTPServer((HOST, PORT), OnionHandler)
    print(f"[*] Onion/VPN server listening on {HOST}:{PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Shutting down.")
