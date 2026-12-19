//! Account addresses as text.

use crate::hex;
use crate::keccak::keccak256;

/// The address that `text` spells: 40 hex digits, with or without `0x`.
/// A mixed-case one must carry the right checksum of EIP-55.
pub fn parse(text: &str) -> Option<[u8; 20]> {
    let address = hex::decode_fixed::<20>(text.as_bytes())?;
    let digits = hex::strip(text.as_bytes());
    let mut has_lower = false;
    let mut has_upper = false;
    for byte in digits {
        has_lower = has_lower || (*byte >= b'a' && *byte <= b'f');
        has_upper = has_upper || (*byte >= b'A' && *byte <= b'F');
    }
    if has_lower && has_upper && &checksum(&address)[2..] != digits {
        return None;
    }
    Some(address)
}

/// The address with the mixed case of EIP-55, which catches a mistyped digit.
pub fn checksum(address: &[u8; 20]) -> Vec<u8> {
    let mut digits = Vec::with_capacity(40);
    hex::push(&mut digits, address);
    let hash = keccak256(&digits);
    let mut out = b"0x".to_vec();
    let mut i = 0;
    while i < 40 {
        let nibble = if i % 2 == 0 { hash[i / 2] >> 4 } else { hash[i / 2] & 15 };
        let digit = digits[i];
        out.push(if nibble >= 8 && digit >= b'a' { digit - 32 } else { digit });
        i += 1;
    }
    out
}
