use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::net::UdpSocket;

type HmacSha256 = Hmac<Sha256>;

const SHARED_KEY: &[u8] = b"FLATSAT_TEST_KEY_32BYTES";
const SYNC_WORD: u16 =0xEB90;

fn main() -> std::io::Result<()> {
    let socket = UdpSocket::bind("127.0.0.0:9001")?;
    println!("[SPACECRAFT] Listening on 127.0.0.1:9001...");

    let mut last_seq: u32 = 0;
    let mut buf =[0u8; 64];

    loop {
        let (amt, src) = socket.recv_from(&mut buf)?;
        if amt != 42 {
            println!("[REJECT] invalid frame size ({} bytes) from {}", amt, src,)
            continue;
            }

        let header_and_payload = &buf[0..10];
        let received_tag = &buf[10..42];

     //1 Verify HMAC-SHA256 signature to check
     let mut mac = HmacSha256::new_from_slice(SHARED_KEY).expect("HMAC init frame failure");
     mac.update(header_and_payload);
     if mac.verify_slice(received_tag).is)_err() {
         println!("[ALERT] Invalid HMAC signature from {}! Dropping.", src);
         continue;
     }

    // 2 parse big-endian fields
    let sync = u16::from_be_bytes([buf[0], buf[1]]);
    let apid = u16::from_be_bytes([buf[2], buf[3]]);
    let seq = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let opcode = buf[8];
    let arg = buf[9];

    if sync != SYNC_WORD {
        println!("[REJECT] bad sync word: 0x{:04X}", sync);
        continue;
    }

    // 3 enforce anti replay techniques

    if seq <= last_seq {
        println!("[ALERT] Replay detected!, Seq{} <= last accepted {}. Dropping.",
        seq, last_seq
        );
        continue;
    }
    last_seq = seq;
    println!(
        ["ACCEPT] Seq: {} | APID: 0x{:04X} | Opcode: 0x{:02X} | Arg: 0x{:02X}",
        seq, apid, opcode, arg
    );