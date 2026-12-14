import argparse
import hashlib
import hmac
import os
import socket
import struct
import time

DEFAULT_IP = "127.0.0.1"
DEFAULT_PORT = 9001
DEFAULT_KEY = b"FLATSAT_LAB_SHARED_KEY_2026"
SYNC_WORD = 0xEB90


def build_telecommand(
    apid: int,
    seq: int,
    opcode: int,
    arg: int,
    key: bytes,
    sync_word: int = SYNC_WORD,
    corrupt_hmac: bool = False,
) -> bytes:
    header_payload = struct.pack(">HHIBB", sync_word, apid, seq, opcode, arg)
    tag = bytearray(hmac.new(key, header_payload, hashlib.sha256).digest())
    if corrupt_hmac:
        tag[0] ^= 0xFF
    return header_payload + bytes(tag)


def send_frame(sock: socket.socket, target: tuple[str, int], frame: bytes, label: str) -> None:
    sock.sendto(frame, target)
    print(f"[GROUND] Sent {label} ({len(frame)} bytes) -> {target[0]}:{target[1]}")


def run_scenario(sock: socket.socket, target: tuple[str, int], key: bytes, scenario: str) -> None:
    if scenario in ("normal", "all"):
        for seq in range(1, 4):
            frame = build_telecommand(apid=0x0100, seq=seq, opcode=0x01, arg=seq * 10, key=key)
            send_frame(sock, target, frame, f"TC apid=0x0100 seq={seq} op=0x01")
            time.sleep(0.5)

    if scenario in ("replay", "all"):
        replay = build_telecommand(apid=0x0100, seq=2, opcode=0x01, arg=20, key=key)
        send_frame(sock, target, replay, "REPLAY apid=0x0100 seq=2")
        time.sleep(0.5)

    if scenario in ("bad-hmac", "all"):
        bad_mac = build_telecommand(
            apid=0x0100, seq=4, opcode=0x02, arg=0x01, key=key, corrupt_hmac=True
        )
        send_frame(sock, target, bad_mac, "BAD_HMAC apid=0x0100 seq=4")
        time.sleep(0.5)

    if scenario in ("bad-sync", "all"):
        bad_sync = build_telecommand(
            apid=0x0100, seq=5, opcode=0x10, arg=0x00, key=key, sync_word=0x1234
        )
        send_frame(sock, target, bad_sync, "BAD_SYNC apid=0x0100 seq=5")


def main() -> None:
    parser = argparse.ArgumentParser(description="Mock spacecraft ground station telecommand sender")
    parser.add_argument("--ip", default=os.getenv("TC_TARGET_IP", DEFAULT_IP))
    parser.add_argument("--port", type=int, default=int(os.getenv("TC_TARGET_PORT", DEFAULT_PORT)))
    parser.add_argument(
        "--scenario",
        choices=["normal", "replay", "bad-hmac", "bad-sync", "all"],
        default="all",
    )
    args = parser.parse_args()

    key = os.getenv("TC_SHARED_KEY", DEFAULT_KEY.decode("utf-8")).encode("utf-8")
    target = (args.ip, args.port)

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        run_scenario(sock, target, key, args.scenario)


if __name__ == "__main__":
    main()
