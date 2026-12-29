#[derive(Debug, Clone, PartialEq)]
pub enum JgValue {
    Object(Vec<(String, JgValue)>),
    Array(Vec<JgValue>),
    Number(i64),
    Str(String),
}

impl JgValue {
    pub fn get(&self, key: &str) -> Option<&JgValue> {
        match self {
            JgValue::Object(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JgValue]> {
        match self {
            JgValue::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            JgValue::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            JgValue::Number(n) => Some(*n),
            _ => None,
        }
    }

    pub fn path_u32(&self) -> Option<Vec<u32>> {
        let arr = self.as_array()?;
        let mut out = Vec::with_capacity(arr.len());
        for v in arr {
            out.push(u32::try_from(v.as_i64()?).ok()?);
        }
        Some(out)
    }

    pub fn walk(&self, f: &mut impl FnMut(&JgValue)) {
        f(self);
        match self {
            JgValue::Object(pairs) => {
                for (_, v) in pairs {
                    v.walk(f);
                }
            }
            JgValue::Array(items) => {
                for item in items {
                    item.walk(f);
                }
            }
            _ => {}
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid .jg syntax at byte {pos}: {message}")]
pub struct JgError {
    pub pos: usize,
    pub message: String,
}

struct Parser<'a> {
    b: &'a [u8],
    pos: usize,
}

const MAX_DEPTH: usize = 4096;

impl<'a> Parser<'a> {
    fn err<T>(&self, message: &str) -> Result<T, JgError> {
        Err(JgError { pos: self.pos, message: message.to_string() })
    }

    fn skip_ws(&mut self) {
        while self.pos < self.b.len() {
            match self.b[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.pos).copied()
    }

    fn eat(&mut self, c: u8) -> bool {
        if self.peek() == Some(c) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JgValue, JgError> {
        if depth > MAX_DEPTH {
            return self.err("nesting depth limit exceeded");
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'\'') => Ok(JgValue::Str(self.parse_string()?)),
            Some(c) if c == b'-' || c.is_ascii_digit() => self.parse_number(),
            _ => self.err("expected object, array, string or number value"),
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JgValue, JgError> {
        self.pos += 1;
        let mut pairs = Vec::new();
        self.skip_ws();
        if self.eat(b'}') {
            return Ok(JgValue::Object(pairs));
        }
        loop {
            self.skip_ws();
            let key = self.parse_key()?;
            self.skip_ws();
            if !self.eat(b':') {
                return self.err("expected ':' after object key");
            }
            let val = self.parse_value(depth)?;
            pairs.push((key, val));
            self.skip_ws();
            if self.eat(b'}') {
                break;
            }
            if !self.eat(b',') {
                return self.err("expected ',' or '}' in object");
            }
        }
        Ok(JgValue::Object(pairs))
    }

    fn parse_array(&mut self, depth: usize) -> Result<JgValue, JgError> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.eat(b']') {
            return Ok(JgValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            if self.eat(b']') {
                break;
            }
            if !self.eat(b',') {
                return self.err("expected ',' or ']' in array");
            }
        }
        Ok(JgValue::Array(items))
    }

    fn parse_key(&mut self) -> Result<String, JgError> {
        match self.peek() {
            Some(b'\'') => self.parse_string(),
            Some(c) if c.is_ascii_digit() || c == b'-' => {
                let start = self.pos;
                if c == b'-' {
                    self.pos += 1;
                }
                while matches!(self.peek(), Some(d) if d.is_ascii_digit()) {
                    self.pos += 1;
                }
                if self.pos == start {
                    return self.err("empty numeric key");
                }
                Ok(String::from_utf8_lossy(&self.b[start..self.pos]).into_owned())
            }
            Some(c) if c.is_ascii_alphabetic() || c == b'_' => {
                let start = self.pos;
                self.pos += 1;
                while matches!(self.peek(), Some(d) if d.is_ascii_alphanumeric() || d == b'_') {
                    self.pos += 1;
                }
                Ok(String::from_utf8_lossy(&self.b[start..self.pos]).into_owned())
            }
            _ => self.err("invalid object key"),
        }
    }

    fn parse_number(&mut self) -> Result<JgValue, JgError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        if self.peek() == Some(b'0') && matches!(self.b.get(self.pos + 1), Some(b'x') | Some(b'X')) {
            self.pos += 2;
            let hex_start = self.pos;
            while matches!(self.peek(), Some(d) if d.is_ascii_hexdigit()) {
                self.pos += 1;
            }
            if self.pos == hex_start {
                return self.err("empty hex number");
            }
            let s = std::str::from_utf8(&self.b[hex_start..self.pos]).unwrap();
            let n = i64::from_str_radix(s, 16).map_err(|_| JgError { pos: start, message: "hex number out of i64 range".into() })?;
            return Ok(JgValue::Number(n));
        }
        let dig_start = self.pos;
        while matches!(self.peek(), Some(d) if d.is_ascii_digit()) {
            self.pos += 1;
        }
        if self.pos == dig_start {
            return self.err("number without digits");
        }
        let s = std::str::from_utf8(&self.b[start..self.pos]).unwrap();
        let n = s.parse::<i64>().map_err(|_| JgError { pos: start, message: "number out of i64 range".into() })?;
        Ok(JgValue::Number(n))
    }

    fn parse_string(&mut self) -> Result<String, JgError> {
        self.pos += 1;
        let mut out: Vec<u8> = Vec::new();
        while self.pos < self.b.len() {
            let c = self.b[self.pos];
            if c == b'\'' {
                self.pos += 1;
                return String::from_utf8(out).map_err(|_| JgError { pos: self.pos, message: "non-UTF-8 string".into() });
            }
            if c == b'\\' {
                self.pos += 1;
                if self.pos >= self.b.len() {
                    break;
                }
                let esc = self.b[self.pos];
                self.pos += 1;
                match esc {
                    b'\'' => out.push(b'\''),
                    b'\\' => out.push(b'\\'),
                    b'n' => out.push(b'\n'),
                    other => out.push(other),
                }
            } else {
                out.push(c);
                self.pos += 1;
            }
        }
        self.err("unterminated string literal")
    }
}

pub fn parse(text: &str) -> Result<JgValue, JgError> {
    let mut p = Parser { b: text.as_bytes(), pos: 0 };
    p.skip_ws();
    let v = p.parse_value(0)?;
    p.skip_ws();
    if p.pos != p.b.len() {
        return Err(JgError { pos: p.pos, message: "trailing characters after root value".into() });
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_relaxed_jg_syntax_and_escapes() {
        let src = r#" [ {name:'Don\'t stop\nnow', type:'map', path:[ 20,0 ], ro:1, values:{map:{0:'off', 32:'32'}}, c:[]} ] "#;
        let root = parse(src).unwrap();
        let arr = root.as_array().unwrap();
        assert_eq!(arr.len(), 1);
        let node = &arr[0];
        assert_eq!(node.get("name").unwrap().as_str(), Some("Don\'t stop\nnow"));
        assert_eq!(node.get("ro").unwrap().as_i64(), Some(1));
        assert_eq!(node.get("path").unwrap().path_u32(), Some(vec![20, 0]));
        let map = node.get("values").unwrap().get("map").unwrap();
        assert_eq!(map.get("32").unwrap().as_str(), Some("32"));
    }

    #[test]
    fn rejects_garbage_and_trailing_tokens() {
        assert!(parse("true").is_err());
        assert!(parse("[{name:'unterminated]").is_err());
        assert!(parse("[] []").is_err());
    }
}
