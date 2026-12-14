# Spacecraft Telecommand & Ground Station Lab

Simulated UDP telecommand link between a mock ground station (`send_tc.py`) and a spacecraft receiver (`src/main.rs`), built to test frame framing, HMAC-SHA256 integrity, and replay defense.

## What This Demonstrates
- **Protocol & Framing:** Big-endian binary decoding (`0xEB90` sync word, APID, sequence counter, opcode, argument) with explicit error handling.
- **Link Security:** HMAC-SHA256 verification before state mutation, plus per-APID sequence tracking to reject replays.
- **Testability & Observability:** Decoupled parsing/verification logic with unit tests (`cargo test`), simulated attack scenarios, and optional CSV audit logging.

## Quick Start
Start the receiver:
```bash
cargo run