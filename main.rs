use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::HashMap;
use std::env;
use std::fmt;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::{SocketAddr, UdpSocket};
use std::time::{SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

const DEFAULT_BIND_ADDR: &str = "127.0.0.1:9001";
const DEFAULT_SHARED_KEY: &[u8] = b"FLATSAT_LAB_SHARED_KEY_2026";
const SYNC_WORD: u16 = 0xEB90;
const FRAME_LEN: usize = 42;
const HEADER_PAYLOAD_LEN: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TelemetryFrame {
    sync: u16,
    apid: u16,
    seq: u32,
    opcode: u8,
    arg: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FrameError {
    InvalidLength(usize),
    BadSync(u16),
    InvalidHmac,
    Replay { apid: u16, seq: u32, last_seq: u32 },
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrameError::InvalidLength(n) => write!(f, "invalid frame size ({n} bytes)"),
            FrameError::BadSync(s) => write!(f, "bad sync word: 0x{s:04X}"),
            FrameError::InvalidHmac => write!(f, "invalid HMAC signature"),
            FrameError::Replay { apid, seq, last_seq } => {
                write!(
                    f,
                    "replay detected for APID 0x{apid:04X}: seq {seq} <= last accepted {last_seq}"
                )
            }
        }
    }
}

#[derive(Default, Debug)]
struct GroundStationState {
    last_seq_by_apid: HashMap<u16, u32>,
    accepted_count: u64,
    rejected_count: u64,
}

fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn verify_frame_hmac(header_and_payload: &[u8], tag: &[u8], key: &[u8]) -> bool {
    let Ok(mut mac) = HmacSha256::new_from_slice(key) else {
        return false;
    };
    mac.update(header_and_payload);
    mac.verify_slice(tag).is_ok()
}

fn decode_frame(buf: &[u8]) -> Result<TelemetryFrame, FrameError> {
    if buf.len() != FRAME_LEN {
        return Err(FrameError::InvalidLength(buf.len()));
    }

    let sync = u16::from_be_bytes([buf[0], buf[1]]);
    if sync != SYNC_WORD {
        return Err(FrameError::BadSync(sync));
    }

    Ok(TelemetryFrame {
        sync,
        apid: u16::from_be_bytes([buf[2], buf[3]]),
        seq: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
        opcode: buf[8],
        arg: buf[9],
    })
}

fn process_datagram(
    datagram: &[u8],
    key: &[u8],
    state: &mut GroundStationState,
) -> Result<TelemetryFrame, FrameError> {
    let frame = decode_frame(datagram)?;

    let header_and_payload = &datagram[..HEADER_PAYLOAD_LEN];
    let received_tag = &datagram[HEADER_PAYLOAD_LEN..FRAME_LEN];
    if !verify_frame_hmac(header_and_payload, received_tag, key) {
        return Err(FrameError::InvalidHmac);
    }

    if let Some(&prev) = state.last_seq_by_apid.get(&frame.apid) {
        if frame.seq <= prev {
            return Err(FrameError::Replay {
                apid: frame.apid,
                seq: frame.seq,
                last_seq: prev,
            });
        }
    }

    state.last_seq_by_apid.insert(frame.apid, frame.seq);
    state.accepted_count += 1;
    Ok(frame)
}

fn opcode_name(opcode: u8) -> &'static str {
    match opcode {
        0x01 => "HEARTBEAT",
        0x02 => "TELEMETRY_REQ",
        0x10 => "SUBSYSTEM_CTRL",
        _ => "UNKNOWN",
    }
}

fn append_csv_row(
    csv_path: &str,
    status: &str,
    src: SocketAddr,
    apid: &str,
    seq: &str,
    opcode: &str,
    arg: &str,
    detail: &str,
) {
    let Ok(mut file) = OpenOptions::new().create(true).append(true).open(csv_path) else {
        return;
    };
    let _ = writeln!(
        file,
        "{},{},{},{},{},{},{},\"{}\"",
        unix_timestamp_secs(),
        status,
        src,
        apid,
        seq,
        opcode,
        arg,
        detail.replace('"', "'")
    );
}

fn main() -> std::io::Result<()> {
    let bind_addr = env::var("TC_BIND_ADDR").unwrap_or_else(|_| DEFAULT_BIND_ADDR.to_string());
    let key_string = env::var("TC_SHARED_KEY").ok();
    let key: &[u8] = key_string
        .as_deref()
        .map(str::as_bytes)
        .unwrap_or(DEFAULT_SHARED_KEY);
    let csv_log = env::var("TC_CSV_LOG").ok();

    if let Some(ref path) = csv_log {
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
            if f.metadata().map(|m| m.len() == 0).unwrap_or(false) {
                let _ = writeln!(f, "ts_unix,status,src,apid,seq,opcode,arg,detail");
            }
        }
    }

    let socket = UdpSocket::bind(&bind_addr)?;
    println!("[SPACECRAFT] Listening on {bind_addr}...");

    let mut state = GroundStationState::default();
    let mut buf = [0u8; 64];

    loop {
        let (amt, src) = socket.recv_from(&mut buf)?;
        match process_datagram(&buf[..amt], key, &mut state) {
            Ok(frame) => {
                let op_label = opcode_name(frame.opcode);
                println!(
                    "[ACCEPT] from {} | APID: 0x{:04X} | Seq: {} | Op: 0x{:02X} ({}) | Arg: 0x{:02X} | OK: {}",
                    src, frame.apid, frame.seq, frame.opcode, op_label, frame.arg, state.accepted_count
                );
                if let Some(ref path) = csv_log {
                    append_csv_row(
                        path,
                        "ACCEPT",
                        src,
                        &format!("0x{:04X}", frame.apid),
                        &frame.seq.to_string(),
                        &format!("0x{:02X}", frame.opcode),
                        &format!("0x{:02X}", frame.arg),
                        op_label,
                    );
                }
            }
            Err(err) => {
                state.rejected_count += 1;
                let alert_tag = match err {
                    FrameError::InvalidHmac | FrameError::Replay { .. } => "ALERT",
                    FrameError::InvalidLength(_) | FrameError::BadSync(_) => "REJECT",
                };
                println!(
                    "[{alert_tag}] {err} from {src} (Total dropped: {})",
                    state.rejected_count
                );
                if let Some(ref path) = csv_log {
                    append_csv_row(
                        path,
                        alert_tag,
                        src,
                        "",
                        "",
                        "",
                        "",
                        &err.to_string(),
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_test_frame(sync: u16, apid: u16, seq: u32, opcode: u8, arg: u8, key: &[u8]) -> Vec<u8> {
        let mut raw = Vec::with_capacity(FRAME_LEN);
        raw.extend_from_slice(&sync.to_be_bytes());
        raw.extend_from_slice(&apid.to_be_bytes());
        raw.extend_from_slice(&seq.to_be_bytes());
        raw.push(opcode);
        raw.push(arg);

        let mut mac = HmacSha256::new_from_slice(key).unwrap();
        mac.update(&raw);
        raw.extend_from_slice(&mac.finalize().into_bytes());
        raw
    }

    #[test]
    fn accepts_valid_frame_and_advances_seq() {
        let mut state = GroundStationState::default();
        let frame = make_test_frame(SYNC_WORD, 0x0100, 1, 0x01, 0x0A, DEFAULT_SHARED_KEY);
        let parsed = process_datagram(&frame, DEFAULT_SHARED_KEY, &mut state).unwrap();
        assert_eq!(parsed.seq, 1);
        assert_eq!(state.accepted_count, 1);
    }

    #[test]
    fn rejects_replay_same_apid() {
        let mut state = GroundStationState::default();
        let f1 = make_test_frame(SYNC_WORD, 0x0100, 5, 0x01, 0x01, DEFAULT_SHARED_KEY);
        let f2 = make_test_frame(SYNC_WORD, 0x0100, 5, 0x01, 0x01, DEFAULT_SHARED_KEY);
        assert!(process_datagram(&f1, DEFAULT_SHARED_KEY, &mut state).is_ok());
        assert!(matches!(
            process_datagram(&f2, DEFAULT_SHARED_KEY, &mut state),
            Err(FrameError::Replay { .. })
        ));
    }

    #[test]
    fn rejects_tampered_hmac() {
        let mut state = GroundStationState::default();
        let mut frame = make_test_frame(SYNC_WORD, 0x0100, 1, 0x01, 0x01, DEFAULT_SHARED_KEY);
        frame[41] ^= 0x01;
        assert_eq!(
            process_datagram(&frame, DEFAULT_SHARED_KEY, &mut state),
            Err(FrameError::InvalidHmac)
        );
    }
}
