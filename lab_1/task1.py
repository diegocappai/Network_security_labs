import socket
import threading

HOST = "0.0.0.0"
PORT = 9001

# shared across all client threads
kv_store: dict[str, str] = {}
store_lock = threading.Lock()


def process_command(line: str) -> str:
    if line == "PING":
        return "PONG"

    if line.startswith("ECHO "):
        # keep everything after "ECHO ", including spaces
        return line[5:]

    if line.startswith("SET "):
        # split at most twice so spaces inside the value stay intact
        parts = line.split(" ", 2)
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
        with store_lock:
            return kv_store.get(parts[1], "NOT_FOUND")

    return "ERR"


def handle_client(conn: socket.socket, addr: tuple[str, int]) -> None:
    buffer = b""
    try:
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                break
            buffer += chunk

            # a single recv() can hold partial or multiple commands
            while b"\n" in buffer:
                raw_line, buffer = buffer.split(b"\n", 1)
                # only strip \r so we don't accidentally drop trailing spaces in values/echo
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
        print(f"[*] TCP server listening on {HOST}:{PORT}")

        try:
            while True:
                conn, addr = server.accept()
                t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
                t.start()
        except KeyboardInterrupt:
            print("\n[*] Shutting down.")


if __name__ == "__main__":
    main()
