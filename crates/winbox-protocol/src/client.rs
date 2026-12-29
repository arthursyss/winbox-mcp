use crate::crypto::{constant_time_eq, open_record, seal_record, SessionKeys, SrpClient};
use crate::error::{Error, Result};
use crate::framing::{encode_chunks, read_encrypted_record, read_srp_payload, TAG_ENCRYPTED};
use crate::m2::*;
use flate2::read::GzDecoder;
use std::collections::VecDeque;
use std::io::Read;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::{timeout, Instant};

pub struct Client {
    stream: TcpStream,
    keys: Option<SessionKeys>,
    next_reqid: u32,
    source: Vec<u32>,
    pushes: VecDeque<Message>,
    timeout: Duration,
}

pub fn decompress_gzip(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    GzDecoder::new(data).read_to_end(&mut out)?;
    Ok(out)
}

impl Client {
    pub async fn connect(host: &str, port: u16, connect_timeout: Duration) -> Result<Self> {
        let addr = format!("{host}:{port}");
        let stream = timeout(connect_timeout, TcpStream::connect(&addr))
            .await
            .map_err(|_| Error::Timeout(connect_timeout))??;
        stream.set_nodelay(true)?;
        Ok(Self {
            stream,
            keys: None,
            next_reqid: 1,
            source: vec![0, 1],
            pushes: VecDeque::new(),
            timeout: Duration::from_secs(8),
        })
    }

    pub fn set_source(&mut self, source: Vec<u32>) {
        self.source = source;
    }

    pub fn set_request_timeout(&mut self, t: Duration) {
        self.timeout = t;
    }

    pub fn is_authenticated(&self) -> bool {
        self.keys.is_some()
    }

    pub fn take_pushes(&mut self) -> Vec<Message> {
        self.pushes.drain(..).collect()
    }

    pub async fn authenticate(&mut self, username: &str, password: &str) -> Result<()> {
        let srp = SrpClient::generate();
        let hello = srp.hello_payload(username);
        self.send_framed(&hello).await?;

        let (_tag, challenge) = self.read_srp_with_timeout().await?;
        if challenge.len() != 49 {
            return Err(Error::AuthRejected(String::from_utf8_lossy(&challenge).into_owned()));
        }
        let proof = srp.compute_proof(username, password, &challenge)?;
        self.send_framed(&proof.client_cc).await?;

        let (_tag2, server_reply) = self.read_srp_with_timeout().await?;
        if server_reply.len() == 32 && constant_time_eq(&server_reply, &proof.expected_server_cc) {
            self.keys = Some(proof.keys);
            Ok(())
        } else {
            let printable: String = server_reply
                .iter()
                .map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' })
                .collect();
            Err(Error::AuthRejected(if printable.is_empty() {
                format!("unexpected server proof ({} bytes)", server_reply.len())
            } else {
                printable
            }))
        }
    }

    async fn send_framed(&mut self, inner_payload: &[u8]) -> Result<()> {
        let frame = encode_chunks(TAG_ENCRYPTED, inner_payload);
        self.stream.write_all(&frame).await?;
        self.stream.flush().await?;
        Ok(())
    }

    async fn read_srp_with_timeout(&mut self) -> Result<(u8, Vec<u8>)> {
        let dur = Duration::from_secs(6).min(self.timeout);
        timeout(dur, read_srp_payload(&mut self.stream))
            .await
            .map_err(|_| Error::Timeout(dur))?
    }

    pub async fn send_m2(&mut self, msg: &Message) -> Result<()> {
        let body = msg.to_bytes()?;
        let keys = self.keys.as_ref().ok_or_else(|| Error::Format("send_m2 before authentication".into()))?;
        let record = seal_record(&body, keys);
        self.send_framed(&record).await
    }

    pub async fn recv_m2(&mut self) -> Result<Message> {
        let dur = self.timeout;
        let record = timeout(dur, read_encrypted_record(&mut self.stream))
            .await
            .map_err(|_| Error::Timeout(dur))??;
        let keys = self.keys.as_ref().ok_or_else(|| Error::Format("recv_m2 before authentication".into()))?;
        let plain = open_record(&record, keys)?;
        Message::from_bytes(&plain)
    }

    pub fn build_request(&mut self, to: Vec<u32>, cmd: u32, extra: Vec<Field>) -> (Message, u32) {
        let reqid = self.next_reqid;
        self.next_reqid = self.next_reqid.wrapping_add(1).max(1);
        let mut msg = Message::new()
            .with(SYS_TO, Value::U32Array(to))
            .with(SYS_FROM, Value::U32Array(self.source.clone()))
            .with(SYS_REPLYEXP, Value::Bool(true))
            .with(SYS_REQID, Value::auto_uint(reqid as u64))
            .with(SYS_CMD, Value::auto_uint(cmd as u64));
        for f in extra {
            msg.push(f.key, f.value);
        }
        (msg, reqid)
    }

    pub async fn call(&mut self, to: Vec<u32>, cmd: u32, extra: Vec<Field>) -> Result<Message> {
        let (req, reqid) = self.build_request(to, cmd, extra);
        self.send_m2(&req).await?;
        let start = Instant::now();
        loop {
            if start.elapsed() > self.timeout {
                return Err(Error::Timeout(self.timeout));
            }
            let msg = self.recv_m2().await?;
            if msg.get_u64(SYS_REQID) == Some(reqid as u64) {
                return Ok(msg);
            }
            if self.pushes.len() < 4096 {
                self.pushes.push_back(msg);
            }
        }
    }

    pub async fn capabilities(&mut self) -> Result<Message> {
        let m = self.call(vec![13, 4], 7, vec![]).await?;
        Ok(m)
    }

    pub async fn get_all(&mut self, path: Vec<u32>) -> Result<Vec<Message>> {
        let m = self.call(path, CMD_GETALL, vec![]).await?;
        if let Some(err) = m.server_error() {
            return Err(err);
        }
        match m.get(STD_OBJS) {
            Some(Value::MsgArray(v)) => Ok(v.clone()),
            None => Ok(Vec::new()),
            _ => Err(Error::Format("STD_OBJS present but not a message array".into())),
        }
    }

    pub async fn set_object(&mut self, path: Vec<u32>, object_id: u64, fields: Vec<Field>) -> Result<Message> {
        let mut extra = vec![Field::new(STD_ID, Value::auto_uint(object_id))];
        extra.extend(fields);
        let m = self.call(path, CMD_SETOBJ, extra).await?;
        if let Some(err) = m.server_error() {
            return Err(err);
        }
        Ok(m)
    }

    pub async fn open_file(&mut self, filename: &str) -> Result<(u64, u64)> {
        let m = self
            .call(vec![2, 2], 7, vec![Field::new(1, Value::Str(filename.to_string()))])
            .await?;
        if let Some(err) = m.server_error() {
            return Err(err);
        }
        let fd = m
            .get_u64(STD_ID)
            .ok_or_else(|| Error::Format("open file reply missing fd (0xFE0001)".into()))?;
        let size = m
            .get_u64(2)
            .ok_or_else(|| Error::Format("open file reply missing size (key 2)".into()))?;
        Ok((fd, size))
    }

    pub async fn read_file_chunk(&mut self, fd: u64, max_bytes: u32) -> Result<(Vec<u8>, bool)> {
        let extra = vec![
            Field::new(STD_ID, Value::auto_uint(fd)),
            Field::new(2, Value::auto_uint(max_bytes as u64)),
        ];
        let m = self.call(vec![2, 2], 4, extra).await?;
        if let Some(err) = m.server_error() {
            return Err(err);
        }
        let data = match m.get(3) {
            Some(Value::Bytes(b)) => b.clone(),
            _ => return Err(Error::Format("file chunk reply missing raw key 3".into())),
        };
        let eof = m.get_bool(4).unwrap_or(false);
        Ok((data, eof))
    }

    pub async fn download_file(&mut self, filename: &str) -> Result<Vec<u8>> {
        let (fd, expected_size) = self.open_file(filename).await?;
        let mut data = Vec::with_capacity(expected_size.min(16 * 1024 * 1024) as usize);
        loop {
            let (chunk, eof) = self.read_file_chunk(fd, 32768).await?;
            data.extend_from_slice(&chunk);
            if eof || data.len() >= expected_size as usize {
                break;
            }
            if chunk.is_empty() {
                return Err(Error::Format("file read returned 0 bytes without EOF flag".into()));
            }
        }
        Ok(data)
    }
}
