//! JSON, as much as JSON-RPC needs: any value in, any value out.

pub enum Value {
    Null,
    Bool(bool),
    /// A number, as it was written.
    Number(Vec<u8>),
    Text(Vec<u8>),
    Array(Vec<Value>),
    /// The members in the order they came.
    Object(Vec<(Vec<u8>, Value)>),
}

impl Value {
    /// The member of an object with this name.
    pub fn get(&self, name: &str) -> Option<&Value> {
        if let Value::Object(members) = self {
            for member in members {
                if member.0 == name.as_bytes() {
                    return Some(&member.1);
                }
            }
        }
        None
    }

    /// Like `get`, but it takes the member out of the object.
    pub fn take(self, name: &str) -> Option<Value> {
        if let Value::Object(members) = self {
            for member in members {
                if member.0 == name.as_bytes() {
                    return Some(member.1);
                }
            }
        }
        None
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }

    pub fn as_text(&self) -> Option<&[u8]> {
        match self {
            Value::Text(text) => Some(text),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(value) => Some(*value),
            _ => None,
        }
    }

    /// A whole number, with a sign or without. `None` for one with a fraction
    /// or an exponent, and for one that doesn't fit.
    pub fn as_i64(&self) -> Option<i64> {
        let Value::Number(text) = self else {
            return None;
        };
        let is_negative = !text.is_empty() && text[0] == b'-';
        let digits = if is_negative { &text[1..] } else { &text[..] };
        if digits.is_empty() {
            return None;
        }
        let mut value = 0i64;
        for byte in digits {
            if *byte < b'0' || *byte > b'9' {
                return None;
            }
            value = value.checked_mul(10)?.checked_add((*byte - b'0') as i64)?;
        }
        Some(if is_negative { -value } else { value })
    }
}

/// Appends `text` as a JSON string, quotes included.
pub fn push_string(out: &mut Vec<u8>, text: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push(b'"');
    for byte in text {
        let byte = *byte;
        if byte == b'"' || byte == b'\\' {
            out.push(b'\\');
            out.push(byte);
        } else if byte == b'\n' {
            out.extend_from_slice(b"\\n");
        } else if byte < 0x20 {
            out.extend_from_slice(b"\\u00");
            out.push(HEX[(byte >> 4) as usize]);
            out.push(HEX[(byte & 15) as usize]);
        } else {
            out.push(byte);
        }
    }
    out.push(b'"');
}

/// Appends `value` as JSON, with no space in it.
pub fn push(out: &mut Vec<u8>, value: &Value) {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(text) => out.extend_from_slice(text),
        Value::Text(text) => push_string(out, text),
        Value::Array(items) => {
            out.push(b'[');
            let mut is_first = true;
            for item in items {
                if !is_first {
                    out.push(b',');
                }
                is_first = false;
                push(out, item);
            }
            out.push(b']');
        }
        Value::Object(members) => {
            out.push(b'{');
            let mut is_first = true;
            for member in members {
                if !is_first {
                    out.push(b',');
                }
                is_first = false;
                push_string(out, &member.0);
                out.push(b':');
                push(out, &member.1);
            }
            out.push(b'}');
        }
    }
}

/// How deep arrays and objects may nest.
const MAX_DEPTH: usize = 64;

struct Parser<'a> {
    input: &'a [u8],
    at: usize,
}

impl Parser<'_> {
    fn peek(&self) -> u8 {
        if self.at < self.input.len() { self.input[self.at] } else { 0 }
    }

    fn skip_space(&mut self) {
        while self.at < self.input.len() && matches!(self.input[self.at], b' ' | b'\t' | b'\n' | b'\r') {
            self.at += 1;
        }
    }

    fn take(&mut self, byte: u8) -> bool {
        if self.at < self.input.len() && self.input[self.at] == byte {
            self.at += 1;
            true
        } else {
            false
        }
    }

    fn word(&mut self, word: &[u8]) -> bool {
        if self.input.len() - self.at >= word.len() && &self.input[self.at..self.at + word.len()] == word {
            self.at += word.len();
            true
        } else {
            false
        }
    }

    /// Four hex digits, as after `\u`.
    fn hex(&mut self) -> Option<u32> {
        if self.input.len() - self.at < 4 {
            return None;
        }
        let mut value = 0;
        let mut i = 0;
        while i < 4 {
            value = value * 16 + crate::hex::digit(self.input[self.at + i])? as u32;
            i += 1;
        }
        self.at += 4;
        Some(value)
    }

    /// A string, after its opening quote.
    fn string(&mut self) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            if self.at >= self.input.len() {
                return None;
            }
            let byte = self.input[self.at];
            self.at += 1;
            if byte == b'"' {
                return Some(out);
            }
            if byte < 0x20 {
                return None;
            }
            if byte != b'\\' {
                out.push(byte);
                continue;
            }
            if self.at >= self.input.len() {
                return None;
            }
            let escape = self.input[self.at];
            self.at += 1;
            match escape {
                b'"' | b'\\' | b'/' => out.push(escape),
                b'b' => out.push(8),
                b'f' => out.push(12),
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'u' => {
                    let mut code = self.hex()?;
                    if code >= 0xd800 && code < 0xdc00 {
                        // The first half of a pair, which must have its second.
                        if !self.word(b"\\u") {
                            return None;
                        }
                        let low = self.hex()?;
                        if low < 0xdc00 || low > 0xdfff {
                            return None;
                        }
                        code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
                    } else if code >= 0xdc00 && code < 0xe000 {
                        return None;
                    }
                    push_utf8(&mut out, code);
                }
                _ => return None,
            }
        }
    }

    fn digits(&mut self) -> bool {
        let start = self.at;
        while self.peek() >= b'0' && self.peek() <= b'9' {
            self.at += 1;
        }
        self.at > start
    }

    fn number(&mut self) -> Option<Vec<u8>> {
        let start = self.at;
        self.take(b'-');
        if self.take(b'0') {
            if self.peek() >= b'0' && self.peek() <= b'9' {
                return None;
            }
        } else if !self.digits() {
            return None;
        }
        if self.take(b'.') && !self.digits() {
            return None;
        }
        if self.take(b'e') || self.take(b'E') {
            if !self.take(b'+') {
                self.take(b'-');
            }
            if !self.digits() {
                return None;
            }
        }
        Some(self.input[start..self.at].to_vec())
    }

    fn value(&mut self, depth: usize) -> Option<Value> {
        if depth > MAX_DEPTH {
            return None;
        }
        self.skip_space();
        let value = match self.peek() {
            b'n' if self.word(b"null") => Value::Null,
            b't' if self.word(b"true") => Value::Bool(true),
            b'f' if self.word(b"false") => Value::Bool(false),
            b'"' => {
                self.at += 1;
                Value::Text(self.string()?)
            }
            b'[' => {
                self.at += 1;
                let mut items = Vec::new();
                self.skip_space();
                if !self.take(b']') {
                    loop {
                        items.push(self.value(depth + 1)?);
                        if self.take(b']') {
                            break;
                        }
                        if !self.take(b',') {
                            return None;
                        }
                    }
                }
                Value::Array(items)
            }
            b'{' => {
                self.at += 1;
                let mut members = Vec::new();
                self.skip_space();
                if !self.take(b'}') {
                    loop {
                        self.skip_space();
                        if !self.take(b'"') {
                            return None;
                        }
                        let name = self.string()?;
                        self.skip_space();
                        if !self.take(b':') {
                            return None;
                        }
                        members.push((name, self.value(depth + 1)?));
                        if self.take(b'}') {
                            break;
                        }
                        if !self.take(b',') {
                            return None;
                        }
                    }
                }
                Value::Object(members)
            }
            b'-' | b'0'..=b'9' => Value::Number(self.number()?),
            _ => return None,
        };
        self.skip_space();
        Some(value)
    }
}

fn push_utf8(out: &mut Vec<u8>, code: u32) {
    if code < 0x80 {
        out.push(code as u8);
    } else if code < 0x800 {
        out.push(0xc0 | (code >> 6) as u8);
        out.push(0x80 | (code & 0x3f) as u8);
    } else if code < 0x10000 {
        out.push(0xe0 | (code >> 12) as u8);
        out.push(0x80 | (code >> 6 & 0x3f) as u8);
        out.push(0x80 | (code & 0x3f) as u8);
    } else {
        out.push(0xf0 | (code >> 18) as u8);
        out.push(0x80 | (code >> 12 & 0x3f) as u8);
        out.push(0x80 | (code >> 6 & 0x3f) as u8);
        out.push(0x80 | (code & 0x3f) as u8);
    }
}

/// The value that `input` spells, if it spells exactly one.
pub fn parse(input: &[u8]) -> Option<Value> {
    let mut parser = Parser { input, at: 0 };
    let value = parser.value(0)?;
    if parser.at == input.len() { Some(value) } else { None }
}
