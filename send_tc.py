import hmac
import hashlib
import socket
import struct
import time

TARGET_IP = '127.0.0.1'
TARGET_PORT = 9001
SHARED_KEY = b"FLATSAT_TEST_SEC_KEY_32"
SYNC_WORD = 0xEB90

def build_telecommand(apid: int, seq: int, opcode: int, arg: int) -> bytes:

    header_payload = struct.pack(">HHIBB", SYNC_WORD, apid, seq , opcode, arg)

    tag = hmac.new(SHARED_KEY, header_payload, hashlib.sha256).digest()
    return header_payload + tag

def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    # send 3 valid separate commands.
    for seq in range(1, 4):
        frame = build_telecommand(apid=0x0100, seq=seq, opcode=0x01, arg=seq * 10)
        sock.sendto(frame, (TARGET_IP, TARGET_PORT))
        print(f"[GROUND] Sent TC seq={seq} ({len(frame)} bytes)")
        time.sleep(1)

# Simulate immediate replay of seq=2
    replay_frame = build_telecommand(apid=0x0101, seq=2, opcode=0x01, arg=20)
    sock.sendto(replay_frame, (TARGET_IP, TARGET_PORT))
    print("[GROUND] Sent replay frame")

if __name__ == "__main__":
    main()