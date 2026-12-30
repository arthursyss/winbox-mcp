use crate::error::{Error, Result};

pub const M2_MAGIC: &[u8; 2] = b"M2";

pub const SYS_TO: u32 = 0xFF0001;
pub const SYS_FROM: u32 = 0xFF0002;
pub const SYS_TYPE: u32 = 0xFF0003;
pub const SYS_STATUS: u32 = 0xFF0004;
pub const SYS_REPLYEXP: u32 = 0xFF0005;
pub const SYS_REQID: u32 = 0xFF0006;
pub const SYS_CMD: u32 = 0xFF0007;
pub const SYS_ERRNO: u32 = 0xFF0008;
pub const SYS_ERRSTR: u32 = 0xFF0009;
pub const SYS_PROXY_VERSION: u32 = 0xFF001C;

pub const STD_ID: u32 = 0xFE0001;
pub const STD_OBJS: u32 = 0xFE0002;
pub const STD_DESCR: u32 = 0xFE0009;
pub const STD_DISABLED: u32 = 0xFE000A;
pub const STD_FILTER: u32 = 0xFE000C;

pub const CMD_SETOBJ: u32 = 0xFE0003;
pub const CMD_GETALL: u32 = 0xFE0004;
pub const CMD_ADDOBJ: u32 = 0xFE0005;
pub const CMD_REMOVEOBJ: u32 = 0xFE0006;
pub const CMD_MOVEOBJ: u32 = 0xFE0007;
pub const CMD_GETPOLICIES: u32 = 0xFE0001;
pub const CMD_GET: u32 = 0xFE000D;
pub const CMD_SET: u32 = 0xFE000E;
pub const CMD_START: u32 = 0xFE000F;
pub const CMD_POLL: u32 = 0xFE0010;
pub const CMD_CANCEL: u32 = 0xFE0011;
pub const CMD_SUBSCRIBE: u32 = 0xFE0012;
pub const CMD_UNSUBSCRIBE: u32 = 0xFE0013;
pub const CMD_RESET: u32 = 0xFE0016;

#[derive(Debug, Clone, PartialEq)]
pub struct Field {
    pub key: u32,
    pub value: Value,
}

impl Field {
    pub fn new(key: u32, value: Value) -> Self {
        Self { key: key & 0x00FF_FFFF, value }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Bool(bool),
    U8(u8),
    U32(u32),
    U64(u64),
    Raw16([u8; 16]),
    Str(String),
    Bytes(Vec<u8>),
    Msg(Box<Message>),
    U32Array(Vec<u32>),
    U64Array(Vec<u64>),
    StrArray(Vec<String>),
    MsgArray(Vec<Message>),
}

impl Value {
    pub fn auto_uint(v: u64) -> Self {
        if v < 0x100 {
            Value::U8(v as u8)
        } else if v <= u32::MAX as u64 {
            Value::U32(v as u32)
        } else {
            Value::U64(v)
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Value::U8(v) => Some(*v as u64),
            Value::U32(v) => Some(*v as u64),
            Value::U64(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(b) => Some(b.as_slice()),
            _ => None,
        }
    }

    pub fn as_messages(&self) -> Option<&[Message]> {
        match self {
            Value::MsgArray(v) => Some(v.as_slice()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Message {
    pub fields: Vec<Field>,
}

impl Message {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with(mut self, key: u32, value: Value) -> Self {
        self.push(key, value);
        self
    }

    pub fn push(&mut self, key: u32, value: Value) {
        self.fields.push(Field::new(key, value));
    }

    pub fn insert(&mut self, key: u32, value: Value) {
        for f in &mut self.fields {
            if f.key == key {
                f.value = value;
                return;
            }
        }
        self.push(key, value);
    }

    pub fn get(&self, key: u32) -> Option<&Value> {
        self.fields.iter().find(|f| f.key == key).map(|f| &f.value)
    }

    pub fn get_u64(&self, key: u32) -> Option<u64> {
        self.get(key).and_then(Value::as_u64)
    }

    pub fn get_bool(&self, key: u32) -> Option<bool> {
        self.get(key).and_then(Value::as_bool)
    }

    pub fn get_str(&self, key: u32) -> Option<&str> {
        self.get(key).and_then(Value::as_str)
    }

    pub fn is_error(&self) -> bool {
        self.get(0xFF0008).is_some() || self.get_u64(SYS_STATUS) == Some(2)
    }

    pub fn server_error(&self) -> Option<Error> {
        if !self.is_error() {
            return None;
        }
        Some(Error::ServerError {
            status: self.get_u64(SYS_STATUS),
            errno: self.get_u64(0xFF0008),
            message: self.get_str(0xFF0009).map(|s| s.to_string()),
        })
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(M2_MAGIC);
        for f in &self.fields {
            encode_field(f, &mut out)?;
        }
        Ok(out)
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        let (msg, used) = Self::decode_prefix(data)?;
        if used != data.len() {
            return Err(Error::LengthMismatch { expected: data.len(), actual: used });
        }
        Ok(msg)
    }

    pub fn decode_prefix(data: &[u8]) -> Result<(Self, usize)> {
        if data.len() < 2 || &data[..2] != M2_MAGIC {
            return Err(Error::BadMagic);
        }
        let mut pos = 2usize;
        let mut fields = Vec::new();
        while pos < data.len() {
            if data.len() - pos < 4 {
                return Err(Error::UnexpectedEof { needed: 4, remaining: data.len() - pos });
            }
            let h = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
            pos += 4;
            let key = h & 0x00FF_FFFF;
            let t = (h >> 24) as u8;
            let value = decode_value(t, data, &mut pos)?;
            fields.push(Field { key, value });
        }
        Ok((Message { fields }, pos))
    }
}

fn put_header(out: &mut Vec<u8>, key: u32, t: u8) {
    let h = ((t as u32) << 24) | (key & 0x00FF_FFFF);
    out.extend_from_slice(&h.to_le_bytes());
}

fn encode_len_prefixed(out: &mut Vec<u8>, key: u32, short_t: u8, med_t: u8, long_t: u8, body: &[u8]) -> Result<()> {
    let n = body.len();
    if n < 0x100 {
        put_header(out, key, short_t);
        out.push(n as u8);
    } else if n < 0x10000 {
        put_header(out, key, med_t);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else {
        put_header(out, key, long_t);
        let n32 = u32::try_from(n).map_err(|_| Error::Format("field payload too large for u32 length".into()))?;
        out.extend_from_slice(&n32.to_le_bytes());
    }
    out.extend_from_slice(body);
    Ok(())
}

fn encode_field(f: &Field, out: &mut Vec<u8>) -> Result<()> {
    match &f.value {
        Value::Bool(b) => put_header(out, f.key, if *b { 0x01 } else { 0x00 }),
        Value::U8(v) => {
            put_header(out, f.key, 0x09);
            out.push(*v);
        }
        Value::U32(v) => {
            put_header(out, f.key, 0x08);
            out.extend_from_slice(&v.to_le_bytes());
        }
        Value::U64(v) => {
            put_header(out, f.key, 0x10);
            out.extend_from_slice(&v.to_le_bytes());
        }
        Value::Raw16(b) => {
            put_header(out, f.key, 0x18);
            out.extend_from_slice(b);
        }
        Value::Str(s) => encode_len_prefixed(out, f.key, 0x21, 0x20, 0x22, s.as_bytes())?,
        Value::Bytes(b) => encode_len_prefixed(out, f.key, 0x31, 0x30, 0x32, b)?,
        Value::Msg(m) => {
            let body = m.to_bytes()?;
            encode_len_prefixed(out, f.key, 0x29, 0x28, 0x2A, &body)?;
        }
        Value::U32Array(arr) => {
            let n = arr.len();
            if n < 0x10000 {
                put_header(out, f.key, 0x88);
                out.extend_from_slice(&(n as u16).to_le_bytes());
            } else {
                put_header(out, f.key, 0x8A);
                let n32 = u32::try_from(n).map_err(|_| Error::Format("array too large".into()))?;
                out.extend_from_slice(&n32.to_le_bytes());
            }
            for v in arr {
                out.extend_from_slice(&v.to_le_bytes());
            }
        }
        Value::U64Array(arr) => {
            put_header(out, f.key, 0x90);
            out.extend_from_slice(&(arr.len() as u16).to_le_bytes());
            for v in arr {
                out.extend_from_slice(&v.to_le_bytes());
            }
        }
        Value::StrArray(arr) => {
            put_header(out, f.key, 0xA0);
            out.extend_from_slice(&(arr.len() as u16).to_le_bytes());
            for s in arr {
                let b = s.as_bytes();
                let n16 = u16::try_from(b.len()).map_err(|_| Error::Format("string array element too long".into()))?;
                out.extend_from_slice(&n16.to_le_bytes());
                out.extend_from_slice(b);
            }
        }
        Value::MsgArray(arr) => {
            put_header(out, f.key, 0xA8);
            out.extend_from_slice(&(arr.len() as u16).to_le_bytes());
            for m in arr {
                let body = m.to_bytes()?;
                let n16 = u16::try_from(body.len()).map_err(|_| Error::Format("embedded message > 65535 bytes".into()))?;
                out.extend_from_slice(&n16.to_le_bytes());
                out.extend_from_slice(&body);
            }
        }
    }
    Ok(())
}

fn take<'a>(data: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8]> {
    if *pos > data.len() || data.len() - *pos < n {
        let rem = data.len().saturating_sub(*pos);
        return Err(Error::UnexpectedEof { needed: n, remaining: rem });
    }
    let s = &data[*pos..*pos + n];
    *pos += n;
    Ok(s)
}

fn read_u16(data: &[u8], pos: &mut usize) -> Result<usize> {
    let b = take(data, pos, 2)?;
    Ok(u16::from_le_bytes([b[0], b[1]]) as usize)
}

fn read_u32(data: &[u8], pos: &mut usize) -> Result<u32> {
    let b = take(data, pos, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn decode_value(t: u8, data: &[u8], pos: &mut usize) -> Result<Value> {
    match t {
        0x00 => Ok(Value::Bool(false)),
        0x01 => Ok(Value::Bool(true)),
        0x09 => Ok(Value::U8(take(data, pos, 1)?[0])),
        0x08 => Ok(Value::U32(read_u32(data, pos)?)),
        0x10 => {
            let b = take(data, pos, 8)?;
            Ok(Value::U64(u64::from_le_bytes(b.try_into().unwrap())))
        }
        0x18 => {
            let b = take(data, pos, 16)?;
            Ok(Value::Raw16(b.try_into().unwrap()))
        }
        0x20..=0x22 => {
            let n = length_for(t, data, pos, 0x21, 0x20, 0x22)?;
            let b = take(data, pos, n)?;
            let s = std::str::from_utf8(b).map_err(|_| Error::Format("invalid UTF-8 in M2 string".into()))?;
            Ok(Value::Str(s.to_string()))
        }
        0x30..=0x32 => {
            let n = length_for(t, data, pos, 0x31, 0x30, 0x32)?;
            Ok(Value::Bytes(take(data, pos, n)?.to_vec()))
        }
        0x28..=0x2A => {
            let n = length_for(t, data, pos, 0x29, 0x28, 0x2A)?;
            let b = take(data, pos, n)?;
            Ok(Value::Msg(Box::new(Message::from_bytes(b)?)))
        }
        0x88 | 0x8A => {
            let n = if t == 0x88 { read_u16(data, pos)? } else { read_u32(data, pos)? as usize };
            let mut v = Vec::with_capacity(n.min(1 << 16));
            for _ in 0..n {
                v.push(read_u32(data, pos)?);
            }
            Ok(Value::U32Array(v))
        }
        0x90 => {
            let n = read_u16(data, pos)?;
            let mut v = Vec::with_capacity(n);
            for _ in 0..n {
                let b = take(data, pos, 8)?;
                v.push(u64::from_le_bytes(b.try_into().unwrap()));
            }
            Ok(Value::U64Array(v))
        }
        0xA0 => {
            let n = read_u16(data, pos)?;
            let mut v = Vec::with_capacity(n);
            for _ in 0..n {
                let sl = read_u16(data, pos)?;
                let b = take(data, pos, sl)?;
                let s = std::str::from_utf8(b).map_err(|_| Error::Format("invalid UTF-8 in string array".into()))?;
                v.push(s.to_string());
            }
            Ok(Value::StrArray(v))
        }
        0xA8 => {
            let n = read_u16(data, pos)?;
            let mut v = Vec::with_capacity(n);
            for _ in 0..n {
                let ml = read_u16(data, pos)?;
                let b = take(data, pos, ml)?;
                v.push(Message::from_bytes(b)?);
            }
            Ok(Value::MsgArray(v))
        }
        other => Err(Error::UnknownType(other)),
    }
}

fn length_for(t: u8, data: &[u8], pos: &mut usize, short: u8, med: u8, long: u8) -> Result<usize> {
    if t == short {
        Ok(take(data, pos, 1)?[0] as usize)
    } else if t == med {
        read_u16(data, pos)
    } else if t == long {
        Ok(read_u32(data, pos)? as usize)
    } else {
        Err(Error::UnknownType(t))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn official_example_bytes_roundtrip_exact() {
        let hex = "4d320100ff8802000d000000040000000200ff88020000000000010000000500ff010600ff09000700ff0907";
        let raw: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
        let m = Message::from_bytes(&raw).unwrap();
        assert_eq!(m.get_u64(SYS_REQID), Some(0));
        assert_eq!(m.get_u64(SYS_CMD), Some(7));
        assert_eq!(m.to_bytes().unwrap(), raw);
    }

    #[test]
    fn all_value_variants_and_length_boundaries_roundtrip() {
        let mut inner = Message::new();
        inner.push(0xFE0001, Value::U8(5));
        let m = Message::new()
            .with(1, Value::Bool(true))
            .with(2, Value::Bool(false))
            .with(3, Value::U8(255))
            .with(4, Value::U32(65536))
            .with(5, Value::U64(u64::MAX))
            .with(6, Value::Raw16([0xAA; 16]))
            .with(7, Value::Str("short".into()))
            .with(8, Value::Str("x".repeat(300)))
            .with(9, Value::Bytes(vec![0x55; 70000]))
            .with(10, Value::Msg(Box::new(inner)))
            .with(11, Value::U32Array((0..300).map(|v| v * 3).collect()))
            .with(12, Value::U64Array(vec![1, u64::MAX]))
            .with(13, Value::StrArray(vec!["a".into(), "msg-proxy-7.24.8".into()]))
            .with(STD_OBJS, Value::MsgArray(vec![m2row(), m2row()]));
        let enc = m.to_bytes().unwrap();
        let dec = Message::from_bytes(&enc).unwrap();
        assert_eq!(dec, m);
        assert_eq!(dec.to_bytes().unwrap(), enc);
    }

    fn m2row() -> Message {
        let mut r = Message::new();
        r.push(0x010031, Value::Str("ether1".into()));
        r.push(STD_ID, Value::U8(2));
        r
    }

    #[test]
    fn bad_magic_and_truncation_rejected() {
        assert!(matches!(Message::from_bytes(b"XX"), Err(Error::BadMagic)));
        let m = Message::new().with(1, Value::Str("hello".into()));
        let b = m.to_bytes().unwrap();
        assert!(Message::from_bytes(&b[..b.len() - 1]).is_err());
    }
}
