//! The contract ABI: how calls, their answers and events are laid out.

use crate::keccak::keccak256;
use crate::u256::U256;

/// A value to encode, or one that was decoded.
pub enum Token {
    Uint(U256),
    /// A signed number, as its 256-bit two's complement.
    Int(U256),
    Address([u8; 20]),
    Bool(bool),
    /// `bytes1` to `bytes32`.
    FixedBytes(Vec<u8>),
    Bytes(Vec<u8>),
    /// A `string`, which should be UTF-8.
    Text(Vec<u8>),
    /// `T[]`.
    Array(Vec<Token>),
    /// `T[n]`.
    FixedArray(Vec<Token>),
    Tuple(Vec<Token>),
}

impl Token {
    pub fn uint(value: u64) -> Token {
        Token::Uint(U256::from_u64(value))
    }

    pub fn text(value: &str) -> Token {
        Token::Text(value.as_bytes().to_vec())
    }

    pub fn as_uint(&self) -> Option<U256> {
        match self {
            Token::Uint(value) => Some(*value),
            Token::Int(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_address(&self) -> Option<[u8; 20]> {
        match self {
            Token::Address(address) => Some(*address),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Token::Bool(value) => Some(*value),
            _ => None,
        }
    }

    /// The bytes of `bytes`, `bytesN` or `string`.
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Token::FixedBytes(bytes) => Some(bytes),
            Token::Bytes(bytes) => Some(bytes),
            Token::Text(bytes) => Some(bytes),
            _ => None,
        }
    }

    /// The items of an array or a tuple.
    pub fn as_items(&self) -> Option<&[Token]> {
        match self {
            Token::Array(items) => Some(items),
            Token::FixedArray(items) => Some(items),
            Token::Tuple(items) => Some(items),
            _ => None,
        }
    }

    fn is_dynamic(&self) -> bool {
        match self {
            Token::Bytes(_) | Token::Text(_) | Token::Array(_) => true,
            Token::FixedArray(items) | Token::Tuple(items) => {
                for item in items {
                    if item.is_dynamic() {
                        return true;
                    }
                }
                false
            }
            _ => false,
        }
    }

    /// How many bytes the token takes where it stands, when it isn't dynamic.
    fn static_size(&self) -> usize {
        match self {
            Token::FixedArray(items) | Token::Tuple(items) => {
                let mut size = 0;
                for item in items {
                    size += item.static_size();
                }
                size
            }
            _ => 32,
        }
    }
}

fn push_word(out: &mut Vec<u8>, value: usize) {
    out.extend_from_slice(&U256::from_u64(value as u64).to_be_bytes());
}

fn push_padded(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(bytes);
    let mut length = bytes.len();
    while length % 32 != 0 {
        out.push(0);
        length += 1;
    }
}

fn encode_token(out: &mut Vec<u8>, token: &Token) {
    match token {
        Token::Uint(value) | Token::Int(value) => out.extend_from_slice(&value.to_be_bytes()),
        Token::Address(address) => {
            out.extend_from_slice(&[0u8; 12]);
            out.extend_from_slice(address);
        }
        Token::Bool(value) => push_word(out, *value as usize),
        Token::FixedBytes(bytes) => {
            let length = if bytes.len() > 32 { 32 } else { bytes.len() };
            push_padded(out, &bytes[..length]);
            if length == 0 {
                out.extend_from_slice(&[0u8; 32]);
            }
        }
        Token::Bytes(bytes) | Token::Text(bytes) => {
            push_word(out, bytes.len());
            push_padded(out, bytes);
        }
        Token::Array(items) => {
            push_word(out, items.len());
            encode_sequence(out, items);
        }
        Token::FixedArray(items) | Token::Tuple(items) => encode_sequence(out, items),
    }
}

/// The heads, one after the other, and then the tails that dynamic heads point to.
fn encode_sequence(out: &mut Vec<u8>, tokens: &[Token]) {
    let mut head = 0;
    for token in tokens {
        head += if token.is_dynamic() { 32 } else { token.static_size() };
    }
    let mut tail = Vec::new();
    for token in tokens {
        if token.is_dynamic() {
            push_word(out, head + tail.len());
            encode_token(&mut tail, token);
        } else {
            encode_token(out, token);
        }
    }
    out.extend_from_slice(&tail);
}

/// The encoding of a list of arguments or of returned values.
pub fn encode(tokens: &[Token]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_sequence(&mut out, tokens);
    out
}

/// The first four bytes of the hash of a signature such as `transfer(address,uint256)`.
pub fn selector(signature: &str) -> [u8; 4] {
    let hash = keccak256(signature.as_bytes());
    [hash[0], hash[1], hash[2], hash[3]]
}

/// The first topic of an event such as `Transfer(address,address,uint256)`.
pub fn topic(signature: &str) -> [u8; 32] {
    keccak256(signature.as_bytes())
}

/// The data of a call: the selector, then the arguments.
pub fn call(signature: &str, arguments: &[Token]) -> Vec<u8> {
    let mut out = selector(signature).to_vec();
    encode_sequence(&mut out, arguments);
    out
}

/// A type, which says how to read a value.
pub enum Kind {
    Uint,
    Int,
    Address,
    Bool,
    FixedBytes(usize),
    Bytes,
    Text,
    Array(Box<Kind>),
    FixedArray(Box<Kind>, usize),
    Tuple(Vec<Kind>),
}

impl Kind {
    fn is_dynamic(&self) -> bool {
        match self {
            Kind::Bytes | Kind::Text | Kind::Array(_) => true,
            Kind::FixedArray(inner, _) => inner.is_dynamic(),
            Kind::Tuple(kinds) => {
                for kind in kinds {
                    if kind.is_dynamic() {
                        return true;
                    }
                }
                false
            }
            _ => false,
        }
    }

    fn static_size(&self) -> Option<usize> {
        match self {
            Kind::FixedArray(inner, count) => inner.static_size()?.checked_mul(*count),
            Kind::Tuple(kinds) => {
                let mut size = 0usize;
                for kind in kinds {
                    size = size.checked_add(kind.static_size()?)?;
                }
                Some(size)
            }
            _ => Some(32),
        }
    }
}

struct TypeParser<'a> {
    text: &'a [u8],
    at: usize,
}

impl TypeParser<'_> {
    fn peek(&self) -> u8 {
        if self.at < self.text.len() { self.text[self.at] } else { 0 }
    }

    fn number(&mut self) -> Option<usize> {
        let start = self.at;
        let mut value = 0usize;
        while self.peek() >= b'0' && self.peek() <= b'9' {
            value = value.checked_mul(10)?.checked_add((self.peek() - b'0') as usize)?;
            self.at += 1;
        }
        if self.at == start { None } else { Some(value) }
    }

    /// Types with commas between them, up to a `)` or the end.
    fn list(&mut self, depth: usize) -> Option<Vec<Kind>> {
        let mut kinds = Vec::new();
        if self.peek() == b')' || self.at == self.text.len() {
            return Some(kinds);
        }
        loop {
            kinds.push(self.kind(depth)?);
            if self.peek() != b',' {
                return Some(kinds);
            }
            self.at += 1;
        }
    }

    fn kind(&mut self, depth: usize) -> Option<Kind> {
        if depth > 16 {
            return None;
        }
        let mut kind = if self.peek() == b'(' {
            self.at += 1;
            let kinds = self.list(depth + 1)?;
            if self.peek() != b')' {
                return None;
            }
            self.at += 1;
            Kind::Tuple(kinds)
        } else {
            let start = self.at;
            while self.peek() >= b'a' && self.peek() <= b'z' {
                self.at += 1;
            }
            let name = &self.text[start..self.at];
            let size = self.number();
            if name == b"uint" || name == b"int" {
                let bits = size.unwrap_or(256);
                if bits == 0 || bits > 256 || bits % 8 != 0 {
                    return None;
                }
                if name == b"uint" { Kind::Uint } else { Kind::Int }
            } else if name == b"bytes" {
                match size {
                    None => Kind::Bytes,
                    Some(count) if count >= 1 && count <= 32 => Kind::FixedBytes(count),
                    Some(_) => return None,
                }
            } else if size.is_some() {
                return None;
            } else if name == b"address" {
                Kind::Address
            } else if name == b"bool" {
                Kind::Bool
            } else if name == b"string" {
                Kind::Text
            } else {
                return None;
            }
        };
        while self.peek() == b'[' {
            self.at += 1;
            let count = self.number();
            if self.peek() != b']' {
                return None;
            }
            self.at += 1;
            kind = match count {
                Some(count) => Kind::FixedArray(Box::new(kind), count),
                None => Kind::Array(Box::new(kind)),
            };
        }
        Some(kind)
    }
}

/// The types that `text` names, such as `uint256,address[],(bool,string)`.
/// An empty text names none.
pub fn kinds(text: &str) -> Option<Vec<Kind>> {
    let mut parser = TypeParser { text: text.as_bytes(), at: 0 };
    let kinds = parser.list(0)?;
    if parser.at == text.len() { Some(kinds) } else { None }
}

fn word(data: &[u8], at: usize) -> Option<&[u8]> {
    if data.len() < 32 || at > data.len() - 32 { None } else { Some(&data[at..at + 32]) }
}

fn word_as_usize(data: &[u8], at: usize) -> Option<usize> {
    let value = U256::from_be_slice(word(data, at)?)?.as_u64()?;
    if value > data.len() as u64 { None } else { Some(value as usize) }
}

fn are_zero(bytes: &[u8]) -> bool {
    for byte in bytes {
        if *byte != 0 {
            return false;
        }
    }
    true
}

/// How deep arrays and tuples may nest in what is decoded.
const MAX_DEPTH: usize = 16;

fn decode_kind(kind: &Kind, data: &[u8], at: usize, depth: usize) -> Option<Token> {
    if depth > MAX_DEPTH {
        return None;
    }
    match kind {
        Kind::Uint => Some(Token::Uint(U256::from_be_slice(word(data, at)?)?)),
        Kind::Int => Some(Token::Int(U256::from_be_slice(word(data, at)?)?)),
        Kind::Address => {
            let word = word(data, at)?;
            if !are_zero(&word[..12]) {
                return None;
            }
            let mut address = [0u8; 20];
            let mut i = 0;
            while i < 20 {
                address[i] = word[12 + i];
                i += 1;
            }
            Some(Token::Address(address))
        }
        Kind::Bool => {
            let word = word(data, at)?;
            if !are_zero(&word[..31]) || word[31] > 1 {
                return None;
            }
            Some(Token::Bool(word[31] == 1))
        }
        Kind::FixedBytes(count) => Some(Token::FixedBytes(word(data, at)?[..*count].to_vec())),
        Kind::Bytes | Kind::Text => {
            let length = word_as_usize(data, at)?;
            let start = at + 32;
            if data.len() - start < length {
                return None;
            }
            let bytes = data[start..start + length].to_vec();
            Some(if matches!(kind, Kind::Bytes) { Token::Bytes(bytes) } else { Token::Text(bytes) })
        }
        Kind::Array(inner) => {
            let count = word_as_usize(data, at)?;
            let start = at + 32;
            // Each item takes a word at the least, which bounds the count by the data.
            if (data.len() - start) / 32 < count {
                return None;
            }
            Some(Token::Array(decode_repeated(inner, count, &data[start..], depth + 1)?))
        }
        Kind::FixedArray(inner, count) => {
            if inner.is_dynamic() {
                if at > data.len() || (data.len() - at) / 32 < *count {
                    return None;
                }
                Some(Token::FixedArray(decode_repeated(inner, *count, &data[at..], depth + 1)?))
            } else {
                let size = inner.static_size()?;
                if at > data.len() || size.checked_mul(*count)? > data.len() - at {
                    return None;
                }
                Some(Token::FixedArray(decode_repeated(inner, *count, &data[at..], depth + 1)?))
            }
        }
        Kind::Tuple(kinds) => {
            if at > data.len() {
                return None;
            }
            Some(Token::Tuple(decode_sequence(kinds, &data[at..], depth + 1)?))
        }
    }
}

/// Reads one value whose head is at `at` of `frame`: in place, or where its offset points.
fn decode_head(kind: &Kind, frame: &[u8], at: usize, depth: usize) -> Option<(Token, usize)> {
    if kind.is_dynamic() {
        let offset = word_as_usize(frame, at)?;
        Some((decode_kind(kind, frame, offset, depth)?, 32))
    } else {
        Some((decode_kind(kind, frame, at, depth)?, kind.static_size()?))
    }
}

fn decode_sequence(kinds: &[Kind], frame: &[u8], depth: usize) -> Option<Vec<Token>> {
    let mut tokens = Vec::with_capacity(kinds.len());
    let mut at = 0usize;
    for kind in kinds {
        let (token, size) = decode_head(kind, frame, at, depth)?;
        tokens.push(token);
        at = at.checked_add(size)?;
    }
    Some(tokens)
}

fn decode_repeated(kind: &Kind, count: usize, frame: &[u8], depth: usize) -> Option<Vec<Token>> {
    let mut tokens = Vec::new();
    let mut at = 0usize;
    let mut i = 0;
    while i < count {
        let (token, size) = decode_head(kind, frame, at, depth)?;
        tokens.push(token);
        at = at.checked_add(size)?;
        i += 1;
    }
    Some(tokens)
}

/// Reads values of the given types from what a call returned, or from the
/// data of an event. `None` if the data doesn't hold them.
pub fn decode(types: &str, data: &[u8]) -> Option<Vec<Token>> {
    decode_sequence(&kinds(types)?, data, 0)
}
