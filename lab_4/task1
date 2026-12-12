import struct
from scapy.all import rdpcap, BTLE, L2CAP_Hdr, ATT_Hdr

# Connection parameters identified via Wireshark for sensor "ENV-MeetingRoom"
TARGET_AA = 0x2ab08576      # 32-bit BLE Access Address from CONNECT_IND
TARGET_HANDLE = 0x002d      # Value handle for the "Log Data" characteristic
ATT_NOTIFICATION_OPCODE = 0x1b

# Load the BLE link-layer packet capture
packets = rdpcap("capture-7.pcap")

# Map sequence numbers to log fragments (overwriting handles duplicates)
chunks = {}

for pkt in packets:
    # Filter packets belonging to the target BLE connection
    if pkt.haslayer(BTLE) and pkt[BTLE].access_addr == TARGET_AA:
        # Select ATT Handle Value Notifications (opcode 0x1b)
        if pkt.haslayer(ATT_Hdr) and pkt[ATT_Hdr].opcode == ATT_NOTIFICATION_OPCODE:
            payload = bytes(pkt[ATT_Hdr].payload)

            # Bound payload using L2CAP length (minus 1 byte for the ATT opcode)
            # to strip trailing BLE CRC or link-layer padding bytes
            if pkt.haslayer(L2CAP_Hdr):
                payload = payload[: pkt[L2CAP_Hdr].len - 1]

            # Ensure payload contains at least handle (2B) + sequence number (2B)
            if len(payload) < 4:
                continue

            # Unpack handle and sequence number as little-endian unsigned 16-bit ints
            handle, seq = struct.unpack("<HH", payload[:4])

            if handle == TARGET_HANDLE:
                chunks[seq] = payload[4:].decode("utf-8", errors="replace")

# Reassemble fragments in ascending sequence order and print the full log
log = "".join(chunks[k] for k in sorted(chunks))
print(log)
