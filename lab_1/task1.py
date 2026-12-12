# Line-based TCP server for Task 1 (port 9001)
# Supports PING, ECHO, and a shared in-memory SET/GET key-value store.

import socket
import threading

HOST = "0.0.0.0"
PORT = 9001

# In-memory store shared across all connected clients.
# Using a lock so concurrent SET/GET requests from different threads don't clash.
kv_store: dict[str, str] = {}
store_lock = threading.Lock()


def process_command(line: str) -> str:
    if line == "PING":
        return "PONG"

    if line.startswith("ECHO "):
        # Slice right after "ECHO " so we preserve any extra spaces in the text
        return line[5:]

    if line.startswith("SET "):
        # Limit split to 2 so values containing spaces aren't cut off.
        # Format must be "SET <key> <value>" with both key and value non-empty.
        parts = line.split(" ", 2)
        if len(parts) < 3 or not parts[1] or not parts[2]:
            return "ERR"
        key, value = parts[1], parts[2]
        with store_lock:
            kv_store[key] = value
        return "OK"

    if line.startswith("GET "):
        # Keys can't contain spaces, so a valid GET must have exactly two tokens
        parts = line.split(" ")
        if len(parts) != 2 or not parts[1]:
            return "ERR"
        with store_lock:
            return kv_store.get(parts[1], "NOT_FOUND")

    # Anything else is either malformed or an unknown command
    return "ERR"


def handle_client(conn: socket.socket, addr: tuple[str, int]) -> None:
    buffer = b""
    try:
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                # Client closed the connection cleanly
                break
            buffer += chunk

            # TCP is a byte stream, not message-based: one recv() might contain
            # half a command or several commands packed together.
            # Keep extracting full lines until no '\n' is left in the buffer.
            while b"\n" in buffer:
                raw_line, buffer = buffer.split(b"\n", 1)
                # Strip only '\r' (for CRLF clients) without touching trailing spaces,
                # which might be intentional in ECHO or SET values.
                line = raw_line.rstrip(b"\r").decode("ascii", errors="replace")
                response = process_command(line)
                conn.sendall((response + "\n").encode("ascii"))
    finally:
        conn.close()


def main() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        # Avoid "Address already in use" when restarting the server quickly
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((HOST, PORT))
        server.listen()
        print(f"[*] TCP server listening on {HOST}:{PORT}")

        try:
            while True:
                conn, addr = server.accept()
                # Handle each client in its own daemon thread so connections don't block each other
                t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
                t.start()
        except KeyboardInterrupt:
            print("\n[*] Shutting down.")


if __name__ == "__main__":
    main()
