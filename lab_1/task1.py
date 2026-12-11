import socket
import threading

HOST = "0.0.0.0"
PORT = 9001

# Store condiviso tra tutte le connessioni attive
kv_store: dict[str, str] = {}
store_lock = threading.Lock()


def process_command(line: str) -> str:
    """Interpreta una singola riga di comando e restituisce la risposta."""
    if line == "PING":
        return "PONG"

    if line.startswith("ECHO "):
        # Tutto ciò che segue il primo spazio, inclusi eventuali spazi interni
        return line[5:]

    if line.startswith("SET "):
        parts = line.split(" ", 2)
        # Servono chiave (senza spazi) e valore non vuoto
        if len(parts) < 3 or not parts[1] or not parts[2]:
            return "ERR"
        key, value = parts[1], parts[2]
        with store_lock:
            kv_store[key] = value
        return "OK"

    if line.startswith("GET "):
        parts = line.split(" ")
        if len(parts) != 2 or not parts[1]:
            return "ERR"
        key = parts[1]
        with store_lock:
            return kv_store.get(key, "NOT_FOUND")

    return "ERR"


def handle_client(conn: socket.socket, addr: tuple[str, int]) -> None:
    """Legge lo stream TCP accumulando nel buffer finché non incontra '\\n'."""
    buffer = b""
    try:
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                break
            buffer += chunk

            # Elabora tutti i comandi completi presenti nel buffer
            while b"\n" in buffer:
                raw_line, buffer = buffer.split(b"\n", 1)
                # Tolgo eventuale \r senza toccare gli spazi significativi
                line = raw_line.rstrip(b"\r").decode("ascii", errors="replace")
                response = process_command(line)
                conn.sendall((response + "\n").encode("ascii"))
    finally:
        conn.close()


def main() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((HOST, PORT))
        server.listen()
        print(f"[*] Server TCP in ascolto su {HOST}:{PORT}")

        try:
            while True:
                conn, addr = server.accept()
                t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
                t.start()
        except KeyboardInterrupt:
            print("\n[*] Server TCP terminato.")


if __name__ == "__main__":
    main()
