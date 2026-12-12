"""
Solution for the "Smart Lock" BLE challenge - Network Security Lab.

Analysis summary from capture-7.pcap:
1. Extract ATT traffic with tshark:
   tshark -r capture-7.pcap -Y "btatt.value" -T fields \
     -e frame.number -e btle.access_address -e btatt.opcode -e btatt.handle -e btatt.value

2. BLE handles identified across the 7 captured sessions:
   - 0x0038 (Read Response): current command counter (2 bytes, little-endian).
   - 0x0031 (Write Request): CCCD write (0x0100) to enable notifications.
   - 0x0030 (Notification):  4-byte random challenge sent by the lock.
   - 0x0033 (Write Request): 11-byte encrypted command frame sent by the app.
   - 0x0035 (Notification):  11-byte encrypted status frame returned by the lock.

3. Frame layout and vulnerability:
   - Comparing paired command and status frames in the same session shows six
     identical middle bytes (bytes 1..6), exposing static 11-byte XOR encryption
     with no nonce or IV.
   - Plaintext frame structure (11 bytes):
       [0]     command opcode (0x01 = unlock, 0x02 = lock) or status (0x00 = OK)
       [1..2]  counter + 1 (uint16, little-endian)
       [3..6]  4-byte challenge (as received on handle 0x0030)
       [7..10] CRC-32 of the first 7 plaintext bytes (uint32, little-endian)
   - Because all fields of a successful status frame are known in plaintext,
     a known-plaintext attack (key = ciphertext XOR plaintext) recovers the
     full 11-byte static key (5f8fa92578f255e2aafe0c).
"""

import socket
import struct
import sys
import zlib

# TCP listener configuration (BLE-over-TCP bridge used by the live checker)
HOST = "0.0.0.0"
PORT = 9101
CMD_HANDLE = "0x0033"

# Decrypted command opcodes alternate between 0x01 (unlock) and 0x02 (lock)
UNLOCK_OPCODE = 0x01

# In the last captured session the lock reported counter 0x02e1 (737) and
# accepted 0x02e2 (738). Start at 739 and increment on each connection to
# satisfy the strictly increasing anti-replay counter check.
INITIAL_COUNTER = 739

# Sessions extracted from capture-7.pcap:
# (counter_read_0x0038, challenge_0x0030, command_frame_0x0033, status_frame_0x0035)
CAPTURED_SESSIONS = [
    ("db02", "ec1a31bf", "5e53abc962c3ea95804238", "5f53abc962c3ea218b359e"),
    ("dc02", "3b7e4eda", "5d52ab1e06bc8f9f5bd4a3", "5f52ab1e06bc8fb64a4b34"),
    ("dd02", "e693aa5a", "5e51abc3eb580fd3a406b6", "5f51abc3eb580f67af7110"),
    ("de02", "530e1c3b", "5d50ab7676ee6e10a0ff1b", "5f50ab7676ee6e39b1608c"),
    ("df02", "0d5d10e4", "5e6fab2825e2b1c467ca20", "5f6fab2825e2b1706cbd86"),
    ("e002", "cf4131c8", "5d6eabea39c39d65ab41ad", "5f6eabea39c39d4cbade3a"),
    ("e102", "8e51111b", "5e6dabab29e34eb2f8edaf", "5f6dabab29e34e06f39a09"),
]


def xor_bytes(a: bytes, b: bytes) -> bytes:
    """XOR two equal-length byte sequences."""
    return bytes(x ^ y for x, y in zip(a, b))


def recover_key() -> tuple[bytes, str]:
    """
    Recover the 11-byte XOR key via a known-plaintext attack on the first
    status frame (status == 0x00), then validate both the key and CRC-32
    endianness across all 7 captured sessions.
    """
    cnt_read_hex, chal_hex, _, status_hex = CAPTURED_SESSIONS[0]

    # Each frame uses the counter read from 0x0038 incremented by 1
    cnt_used = struct.unpack("<H", bytes.fromhex(cnt_read_hex))[0] + 1
    status_body = struct.pack("<BH", 0x00, cnt_used) + bytes.fromhex(chal_hex)
    crc_val = zlib.crc32(status_body) & 0xFFFFFFFF

    # Test both little-endian ('<I') and big-endian ('>I') CRC-32 encodings
    for crc_fmt in ("<I", ">I"):
        plaintext_status = status_body + struct.pack(crc_fmt, crc_val)
        candidate_key = xor_bytes(bytes.fromhex(status_hex), plaintext_status)

        # Verify that the candidate key produces valid CRCs on every captured frame
        all_valid = True
        for _, _, cmd_hex, st_hex in CAPTURED_SESSIONS:
            for frame_hex in (cmd_hex, st_hex):
                decrypted = xor_bytes(bytes.fromhex(frame_hex), candidate_key)
                expected_crc = zlib.crc32(decrypted[:7]) & 0xFFFFFFFF
                actual_crc = struct.unpack(crc_fmt, decrypted[7:])[0]
                if expected_crc != actual_crc:
                    all_valid = False
                    break
            if not all_valid:
                break

        if all_valid:
            return candidate_key, crc_fmt

    raise RuntimeError("Failed to derive a key matching all captured CRC-32 values.")


def build_command_frame(
    opcode: int, counter: int, challenge: bytes, key: bytes, crc_fmt: str
) -> bytes:
    """Build an 11-byte command frame (header + challenge + CRC-32) and XOR-encrypt it."""
    body = struct.pack("<BH", opcode, counter) + challenge
    crc = struct.pack(crc_fmt, zlib.crc32(body) & 0xFFFFFFFF)
    return xor_bytes(body + crc, key)


def run_server(key: bytes, crc_fmt: str) -> None:
    """
    Listen on TCP port 9101 for the live checker connections.
    For each connection:
    1. Read 'NOTIFY 0x<handle> <challenge_hex>' from the simulated lock.
    2. Build and encrypt an unlock frame with a strictly increasing counter.
    3. Send 'WRITE 0x0033 <frame_hex>' and decrypt the returned status frame.
    """
    counter = INITIAL_COUNTER

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((HOST, PORT))
        server.listen(5)
        # Short timeout so Ctrl+C cleanly interrupts accept() on Windows
        server.settimeout(1.0)

        print(
            f"[*] Listening on {HOST}:{PORT} "
            f"(opcode=0x{UNLOCK_OPCODE:02x}, starting counter={counter})"
        )

        try:
            while True:
                try:
                    conn, addr = server.accept()
                except socket.timeout:
                    continue

                with conn:
                    line = conn.recv(1024).decode().strip()
                    if not line:
                        continue
                    print(f"[<] {addr}: {line}")

                    # Expected format: NOTIFY 0x0030 <8 hex digits>
                    parts = line.split()
                    if len(parts) < 3:
                        print("[!] Unexpected message format, skipping connection.")
                        continue

                    challenge = bytes.fromhex(parts[2])
                    frame = build_command_frame(
                        UNLOCK_OPCODE, counter, challenge, key, crc_fmt
                    )
                    counter += 1  # Increment to bypass anti-replay protection

                    reply = f"WRITE {CMD_HANDLE} {frame.hex()}\n"
                    print(f"[>] {reply.strip()}")
                    conn.sendall(reply.encode())

                    # Read and decrypt the lock's status notification
                    resp = conn.recv(1024).decode().strip()
                    print(f"[<] Lock response: {resp}")
                    if resp and len(resp.split()) >= 3:
                        decrypted_status = xor_bytes(bytes.fromhex(resp.split()[2]), key)
                        print(
                            f"    Decrypted status: 0x{decrypted_status[0]:02x} "
                            f"(raw: {decrypted_status.hex()})"
                        )

        except KeyboardInterrupt:
            print("\n[*] Server stopped.")


def main() -> None:
    try:
        key, crc_fmt = recover_key()
    except RuntimeError as err:
        print(f"[!] Error: {err}")
        sys.exit(1)

    print(f"[+] Key verified across all 7 sessions: {key.hex()} (CRC format: {crc_fmt})")
    run_server(key, crc_fmt)


if __name__ == "__main__":
    main()
