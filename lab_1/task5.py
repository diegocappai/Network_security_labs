import http.server

HOST = "0.0.0.0"
PORT = 8090

# Stato condiviso in memoria tra il traffico in arrivo dal servizio Onion
# (inoltrato da Tor) e le richieste dirette sull'IP della VPN.
last_token = ""


class OnionHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"Onion Service Attivo")

        elif self.path == "/claim":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(last_token.encode("utf-8"))

        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        global last_token

        if self.path == "/claim":
            content_length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_length)
            last_token = body.decode("utf-8")

            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"Token salvato")

        else:
            self.send_response(404)
            self.end_headers()


if __name__ == "__main__":
    server = http.server.HTTPServer((HOST, PORT), OnionHandler)
    print(f"[*] Server Onion/VPN in ascolto su {HOST}:{PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Server terminato.")
