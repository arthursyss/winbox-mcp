#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid hex string")]
pub struct HexError;

pub fn decode(s: &str) -> Result<Vec<u8>, HexError> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err(HexError);
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char).to_digit(16).ok_or(HexError)?;
        let lo = (bytes[i + 1] as char).to_digit(16).ok_or(HexError)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

pub fn encode(b: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &v in b {
        s.push(HEX[(v >> 4) as usize] as char);
        s.push(HEX[(v & 0x0f) as usize] as char);
    }
    s
}
