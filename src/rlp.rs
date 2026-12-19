//! RLP, the encoding of transactions.

use crate::u256::U256;

fn header(out: &mut Vec<u8>, length: usize, short: u8) {
    if length < 56 {
        out.push(short + length as u8);
        return;
    }
    let bytes = (length as u64).to_be_bytes();
    let mut start = 0;
    while bytes[start] == 0 {
        start += 1;
    }
    out.push(short + 55 + (8 - start) as u8);
    out.extend_from_slice(&bytes[start..]);
}

/// Appends a byte string.
pub fn bytes(out: &mut Vec<u8>, value: &[u8]) {
    if value.len() == 1 && value[0] < 0x80 {
        out.push(value[0]);
        return;
    }
    header(out, value.len(), 0x80);
    out.extend_from_slice(value);
}

/// Appends a number: its bytes with no leading zero.
pub fn uint(out: &mut Vec<u8>, value: &U256) {
    bytes(out, &value.to_be_trimmed());
}

pub fn u64(out: &mut Vec<u8>, value: u64) {
    uint(out, &U256::from_u64(value));
}

/// Appends a list whose items, already encoded one after the other, are `payload`.
pub fn list(out: &mut Vec<u8>, payload: &[u8]) {
    header(out, payload.len(), 0xc0);
    out.extend_from_slice(payload);
}

pub enum Item<'a> {
    Bytes(&'a [u8]),
    /// The encoded items of a list, to be read with `decode` one at a time.
    List(&'a [u8]),
}

/// A big-endian length of `count` bytes at the start of `input`, which must
/// be written the shortest way and be at least 56.
fn long_length(input: &[u8], count: usize) -> Option<usize> {
    if count > 8 || input.len() < count || input[0] == 0 {
        return None;
    }
    let mut length = 0usize;
    let mut i = 0;
    while i < count {
        length = length << 8 | input[i] as usize;
        i += 1;
    }
    if length < 56 { None } else { Some(length) }
}

/// Reads the first item of `input`, and gives it with what follows it.
/// `None` if the input is cut short or isn't the one shortest encoding.
pub fn decode(input: &[u8]) -> Option<(Item<'_>, &[u8])> {
    if input.is_empty() {
        return None;
    }
    let first = input[0];
    if first < 0x80 {
        return Some((Item::Bytes(&input[..1]), &input[1..]));
    }
    let is_list = first >= 0xc0;
    let base = if is_list { 0xc0 } else { 0x80 };
    let (start, length) = if first - base < 56 {
        (1, (first - base) as usize)
    } else {
        let count = (first - base - 55) as usize;
        (1 + count, long_length(&input[1..], count)?)
    };
    if input.len() - start < length {
        return None;
    }
    let payload = &input[start..start + length];
    let rest = &input[start + length..];
    if is_list {
        return Some((Item::List(payload), rest));
    }
    if length == 1 && payload[0] < 0x80 {
        return None;
    }
    Some((Item::Bytes(payload), rest))
}
