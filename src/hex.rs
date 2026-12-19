//! Hexadecimal text, as JSON-RPC writes every number and byte string.

const DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Appends the lowercase digits of `bytes`, with no prefix.
pub fn push(out: &mut Vec<u8>, bytes: &[u8]) {
    for byte in bytes {
        out.push(DIGITS[(*byte >> 4) as usize]);
        out.push(DIGITS[(*byte & 15) as usize]);
    }
}

/// `0x` and the digits of `bytes`.
pub fn encode(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + bytes.len() * 2);
    out.extend_from_slice(b"0x");
    push(&mut out, bytes);
    out
}

pub fn digit(byte: u8) -> Option<u8> {
    if byte >= b'0' && byte <= b'9' {
        Some(byte - b'0')
    } else if byte >= b'a' && byte <= b'f' {
        Some(byte - b'a' + 10)
    } else if byte >= b'A' && byte <= b'F' {
        Some(byte - b'A' + 10)
    } else {
        None
    }
}

/// `text` without a leading `0x`, if it has one.
pub fn strip(text: &[u8]) -> &[u8] {
    if text.len() >= 2 && text[0] == b'0' && (text[1] == b'x' || text[1] == b'X') { &text[2..] } else { text }
}

/// The bytes that `text` spells, with or without `0x`. An odd count of
/// digits is taken to lack a leading zero, as quantities do.
pub fn decode(text: &[u8]) -> Option<Vec<u8>> {
    let text = strip(text);
    let mut out = Vec::with_capacity(text.len() / 2 + 1);
    let mut i = 0;
    if text.len() % 2 == 1 {
        out.push(digit(text[0])?);
        i = 1;
    }
    while i < text.len() {
        out.push(digit(text[i])? << 4 | digit(text[i + 1])?);
        i += 2;
    }
    Some(out)
}

/// Exactly `N` bytes: an address is 20, a hash 32.
pub fn decode_fixed<const N: usize>(text: &[u8]) -> Option<[u8; N]> {
    let text = strip(text);
    if text.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = digit(text[i * 2])? << 4 | digit(text[i * 2 + 1])?;
        i += 1;
    }
    Some(out)
}
