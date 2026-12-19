//! A 256-bit unsigned number: the word of the EVM.

use crate::hex;

/// Four 64-bit limbs, the least significant first.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct U256(pub [u64; 4]);

impl U256 {
    pub const ZERO: U256 = U256([0, 0, 0, 0]);
    pub const ONE: U256 = U256([1, 0, 0, 0]);
    pub const MAX: U256 = U256([u64::MAX, u64::MAX, u64::MAX, u64::MAX]);

    pub fn from_u64(value: u64) -> U256 {
        U256([value, 0, 0, 0])
    }

    pub fn from_u128(value: u128) -> U256 {
        U256([value as u64, (value >> 64) as u64, 0, 0])
    }

    pub fn from_be_bytes(bytes: &[u8; 32]) -> U256 {
        let mut limbs = [0u64; 4];
        let mut i = 0;
        while i < 32 {
            limbs[3 - i / 8] = limbs[3 - i / 8] << 8 | bytes[i] as u64;
            i += 1;
        }
        U256(limbs)
    }

    /// From up to 32 big-endian bytes, as RLP and quantities carry numbers.
    pub fn from_be_slice(bytes: &[u8]) -> Option<U256> {
        if bytes.len() > 32 {
            return None;
        }
        let mut padded = [0u8; 32];
        let start = 32 - bytes.len();
        let mut i = 0;
        while i < bytes.len() {
            padded[start + i] = bytes[i];
            i += 1;
        }
        Some(U256::from_be_bytes(&padded))
    }

    pub fn to_be_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        let mut i = 0;
        while i < 32 {
            out[i] = (self.0[3 - i / 8] >> (56 - 8 * (i % 8))) as u8;
            i += 1;
        }
        out
    }

    /// The big-endian bytes with no leading zero: none at all for zero.
    pub fn to_be_trimmed(&self) -> Vec<u8> {
        let bytes = self.to_be_bytes();
        let mut start = 0;
        while start < 32 && bytes[start] == 0 {
            start += 1;
        }
        bytes[start..].to_vec()
    }

    pub fn is_zero(&self) -> bool {
        self.0[0] == 0 && self.0[1] == 0 && self.0[2] == 0 && self.0[3] == 0
    }

    pub fn bit(&self, index: usize) -> bool {
        index < 256 && self.0[index / 64] >> (index % 64) & 1 == 1
    }

    pub fn is_odd(&self) -> bool {
        self.0[0] & 1 == 1
    }

    /// The value, if it fits in 64 bits.
    pub fn as_u64(&self) -> Option<u64> {
        if self.0[1] == 0 && self.0[2] == 0 && self.0[3] == 0 { Some(self.0[0]) } else { None }
    }

    pub fn is_less_than(&self, other: &U256) -> bool {
        let mut i = 4;
        while i > 0 {
            i -= 1;
            if self.0[i] != other.0[i] {
                return self.0[i] < other.0[i];
            }
        }
        false
    }

    /// The sum modulo 2^256, and whether it wrapped.
    pub fn overflowing_add(&self, other: &U256) -> (U256, bool) {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        let mut i = 0;
        while i < 4 {
            let sum = self.0[i] as u128 + other.0[i] as u128 + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
            i += 1;
        }
        (U256(out), carry != 0)
    }

    /// The difference modulo 2^256, and whether it wrapped.
    pub fn overflowing_sub(&self, other: &U256) -> (U256, bool) {
        let mut out = [0u64; 4];
        let mut borrow = false;
        let mut i = 0;
        while i < 4 {
            let (first, under_first) = self.0[i].overflowing_sub(other.0[i]);
            let (second, under_second) = first.overflowing_sub(borrow as u64);
            out[i] = second;
            borrow = under_first || under_second;
            i += 1;
        }
        (U256(out), borrow)
    }

    pub fn checked_add(&self, other: &U256) -> Option<U256> {
        let (sum, wrapped) = self.overflowing_add(other);
        if wrapped { None } else { Some(sum) }
    }

    pub fn checked_sub(&self, other: &U256) -> Option<U256> {
        let (difference, wrapped) = self.overflowing_sub(other);
        if wrapped { None } else { Some(difference) }
    }

    /// The whole 512-bit product, least significant limb first.
    pub fn widening_mul(&self, other: &U256) -> [u64; 8] {
        let mut out = [0u64; 8];
        let mut i = 0;
        while i < 4 {
            let mut carry = 0u128;
            let mut j = 0;
            while j < 4 {
                let value = out[i + j] as u128 + self.0[i] as u128 * other.0[j] as u128 + carry;
                out[i + j] = value as u64;
                carry = value >> 64;
                j += 1;
            }
            out[i + 4] = carry as u64;
            i += 1;
        }
        out
    }

    pub fn checked_mul(&self, other: &U256) -> Option<U256> {
        let wide = self.widening_mul(other);
        if wide[4] != 0 || wide[5] != 0 || wide[6] != 0 || wide[7] != 0 {
            return None;
        }
        Some(U256([wide[0], wide[1], wide[2], wide[3]]))
    }

    /// The quotient and the remainder by a 64-bit divisor, which isn't zero.
    pub fn div_rem_u64(&self, divisor: u64) -> (U256, u64) {
        let mut out = [0u64; 4];
        let mut remainder = 0u128;
        let mut i = 4;
        while i > 0 {
            i -= 1;
            let value = remainder << 64 | self.0[i] as u128;
            out[i] = (value / divisor as u128) as u64;
            remainder = value % divisor as u128;
        }
        (U256(out), remainder as u64)
    }

    /// From decimal digits. `None` for anything else, and for 2^256 or more.
    pub fn from_decimal(text: &[u8]) -> Option<U256> {
        if text.is_empty() {
            return None;
        }
        let ten = U256::from_u64(10);
        let mut value = U256::ZERO;
        for byte in text {
            if *byte < b'0' || *byte > b'9' {
                return None;
            }
            value = value.checked_mul(&ten)?.checked_add(&U256::from_u64((*byte - b'0') as u64))?;
        }
        Some(value)
    }

    pub fn to_decimal(&self) -> Vec<u8> {
        let mut digits = Vec::new();
        let mut value = *self;
        loop {
            let (quotient, remainder) = value.div_rem_u64(10);
            digits.push(b'0' + remainder as u8);
            value = quotient;
            if value.is_zero() {
                break;
            }
        }
        digits.reverse();
        digits
    }

    /// From a quantity, such as `0x1b4`: up to 64 digits after `0x`.
    pub fn from_hex(text: &[u8]) -> Option<U256> {
        let digits = hex::strip(text);
        if digits.is_empty() || digits.len() > 64 {
            return None;
        }
        U256::from_be_slice(&hex::decode(digits)?)
    }

    /// A quantity as JSON-RPC wants it: `0x`, then no leading zero, and `0x0` for zero.
    pub fn to_hex(&self) -> Vec<u8> {
        let full = hex::encode(&self.to_be_bytes());
        let mut start = 2;
        while start < full.len() - 1 && full[start] == b'0' {
            start += 1;
        }
        let mut out = b"0x".to_vec();
        out.extend_from_slice(&full[start..]);
        out
    }

    /// From a decimal with a point, scaled by `10^decimals`: `parse_units(b"1.5", 18)`
    /// is 1.5 ether in wei. `None` if it has more places than `decimals`.
    pub fn parse_units(text: &[u8], decimals: usize) -> Option<U256> {
        let mut digits = Vec::with_capacity(text.len() + decimals);
        let mut places: Option<usize> = None;
        for byte in text {
            if *byte == b'.' {
                if places.is_some() {
                    return None;
                }
                places = Some(0);
            } else {
                digits.push(*byte);
                if let Some(count) = places {
                    places = Some(count + 1);
                }
            }
        }
        let places = places.unwrap_or(0);
        if places > decimals {
            return None;
        }
        let mut i = places;
        while i < decimals {
            digits.push(b'0');
            i += 1;
        }
        U256::from_decimal(&digits)
    }

    /// The reverse of `parse_units`, with no trailing zero: `1.5`, `2`, `0.001`.
    pub fn format_units(&self, decimals: usize) -> Vec<u8> {
        let mut digits = self.to_decimal();
        while digits.len() <= decimals {
            digits.insert(0, b'0');
        }
        let point = digits.len() - decimals;
        let mut end = digits.len();
        while end > point && digits[end - 1] == b'0' {
            end -= 1;
        }
        let mut out = digits[..point].to_vec();
        if end > point {
            out.push(b'.');
            out.extend_from_slice(&digits[point..end]);
        }
        out
    }
}

/// `text` as wei: `ether(b"0.25")`.
pub fn ether(text: &[u8]) -> Option<U256> {
    U256::parse_units(text, 18)
}

/// `text` as wei: `gwei(b"30")`.
pub fn gwei(text: &[u8]) -> Option<U256> {
    U256::parse_units(text, 9)
}
