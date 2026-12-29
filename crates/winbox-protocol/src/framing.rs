use crate::error::{Error, Result};
use tokio::io::{AsyncRead, AsyncReadExt};

pub const TAG_ENCRYPTED: u8 = 0x06;
pub const TAG_CONTINUE: u8 = 0xFF;

pub fn encode_chunks(first_tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + payload.len() / 255 + 2);
    let total = payload.len();
    let mut off = 0usize;
    let mut first = true;
    loop {
        let left = total - off;
        let c = left.min(0xFF);
        out.push(c as u8);
        out.push(if first { first_tag } else { TAG_CONTINUE });
        out.extend_from_slice(&payload[off..off + c]);
        off += c;
        first = false;
        if off == total {
            break;
        }
    }
    out
}

async fn read_exact_vec<R: AsyncRead + Unpin>(r: &mut R, n: usize) -> Result<Vec<u8>> {
    let mut v = vec![0u8; n];
    r.read_exact(&mut v).await?;
    Ok(v)
}

pub async fn read_chunk<R: AsyncRead + Unpin>(r: &mut R) -> Result<(u8, Vec<u8>)> {
    let hdr = read_exact_vec(r, 2).await?;
    let clen = hdr[0] as usize;
    let tag = hdr[1];
    let payload = read_exact_vec(r, clen).await?;
    Ok((tag, payload))
}

pub async fn read_srp_payload<R: AsyncRead + Unpin>(r: &mut R) -> Result<(u8, Vec<u8>)> {
    let (tag, first_payload) = read_chunk(r).await?;
    if tag != TAG_ENCRYPTED {
        let msg = String::from_utf8_lossy(&first_payload).into_owned();
        return Err(Error::AuthRejected(format!("unexpected SRP chunk tag {tag:#x}: {msg}")));
    }
    let mut assembled = first_payload;
    while assembled.len() >= 0xFF {
        let (tag2, payload) = read_chunk(r).await?;
        if tag2 != TAG_CONTINUE {
            return Err(Error::Format(format!("expected continuation tag 0xff, got {tag2:#x}")));
        }
        let cont_full = payload.len() == 0xFF;
        assembled.extend_from_slice(&payload);
        if !cont_full {
            break;
        }
    }
    Ok((tag, assembled))
}

pub async fn read_encrypted_record<R: AsyncRead + Unpin>(r: &mut R) -> Result<Vec<u8>> {
    let (tag, first) = read_chunk(r).await?;
    if tag != TAG_ENCRYPTED {
        return Err(Error::Format(format!("expected first chunk tag 0x06, got {tag:#x}")));
    }
    let mut assembled = first;
    loop {
        if assembled.len() >= 2 {
            let expected = u16::from_be_bytes([assembled[0], assembled[1]]) as usize + 18;
            if assembled.len() == expected {
                return Ok(assembled);
            }
            if assembled.len() > expected {
                return Err(Error::LengthMismatch { expected, actual: assembled.len() });
            }
        }
        if assembled.len() > 65_536 + 64 {
            return Err(Error::Format("encrypted record exceeds maximum size".into()));
        }
        let (tag2, payload) = read_chunk(r).await?;
        if tag2 != TAG_CONTINUE {
            return Err(Error::Format(format!("expected 0xff continuation tag, got {tag2:#x}")));
        }
        assembled.extend_from_slice(&payload);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncWriteExt, DuplexStream};

    async fn write_fragmented(mut w: DuplexStream, data: Vec<u8>) {
        for chunk in data.chunks(7) {
            w.write_all(chunk).await.unwrap();
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn exact_255_record_has_no_zero_terminator() {
        let mut rec = vec![0u8; 255];
        rec[0] = 0x00;
        rec[1] = 237;
        for b in &mut rec[2..] {
            *b = 0xAB;
        }
        let enc = encode_chunks(TAG_ENCRYPTED, &rec);
        assert_eq!(enc.len(), 2 + 255);
        assert_eq!(enc[0], 0xFF);
        assert_eq!(enc[1], 0x06);

        let (r, w) = tokio::io::duplex(4096);
        tokio::spawn(write_fragmented(w, enc));
        let mut r = r;
        let got = read_encrypted_record(&mut r).await.unwrap();
        assert_eq!(got, rec);
    }

    #[tokio::test]
    async fn multi_chunk_matches_json_vector_and_reassembles_fragmented_stream() {
        let js: serde_json::Value = serde_json::from_str(include_str!("../../../docs/protocol-test-vectors.json")).unwrap();
        let hex = js["chunker_300_bytes"]["framed_hex"].as_str().unwrap();
        let expected: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
        let payload: Vec<u8> = (0..300).map(|i| (i % 256) as u8).collect();
        assert_eq!(encode_chunks(TAG_ENCRYPTED, &payload), expected);

        let mut rec = vec![0u8; 2 + 300];
        let total_minus_18 = ((rec.len() - 18) as u16).to_be_bytes();
        rec[0] = total_minus_18[0];
        rec[1] = total_minus_18[1];
        for b in &mut rec[2..] {
            *b = 0x5A;
        }
        let frame = encode_chunks(TAG_ENCRYPTED, &rec);
        let (r, w) = tokio::io::duplex(4096);
        tokio::spawn(write_fragmented(w, frame));
        let mut r = r;
        let got = read_encrypted_record(&mut r).await.unwrap();
        assert_eq!(got, rec);
    }
}
