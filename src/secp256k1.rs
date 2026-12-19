//! ECDSA over secp256k1: signing with the nonce of RFC 6979, and recovering
//! the key that signed.
//!
//! The arithmetic takes time that depends on the secret, so this isn't for a
//! signer that an attacker can time.

use crate::generator_table::TABLE;
use crate::keccak::keccak256;
use crate::sha256::hmac;
use crate::u256::U256;

/// A modulus close below 2^256, with what it lacks to reach it.
struct Modulus {
    value: U256,
    complement: [u64; 3],
}

/// The field of the curve's coordinates.
const FIELD: Modulus = Modulus {
    value: U256([0xFFFFFFFEFFFFFC2F, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF]),
    complement: [0x1000003D1, 0, 0],
};

/// The order of the group: how many points the curve has.
const ORDER: Modulus = Modulus {
    value: U256([0xBFD25E8CD0364141, 0xBAAEDCE6AF48A03B, 0xFFFFFFFFFFFFFFFE, 0xFFFFFFFFFFFFFFFF]),
    complement: [0x402DA1732FC9BEBF, 0x4551231950B75FC4, 1],
};

const HALF_ORDER: U256 = U256([0xDFE92F46681B20A0, 0x5D576E7357A4501D, 0xFFFFFFFFFFFFFFFF, 0x7FFFFFFFFFFFFFFF]);
/// `(p + 1) / 4`, the exponent that takes a square root in the field.
const ROOT_EXPONENT: U256 = U256([0xFFFFFFFFBFFFFF0C, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0x3FFFFFFFFFFFFFFF]);

/// Brings a 512-bit number below the modulus, folding the high half onto the
/// low one: 2^256 is the complement, modulo it.
fn reduce(wide: &[u64; 8], modulus: &Modulus) -> U256 {
    if modulus.complement[1] == 0 && modulus.complement[2] == 0 {
        return reduce_short(wide, modulus);
    }
    let mut low = [wide[0], wide[1], wide[2], wide[3]];
    let mut high = [wide[4], wide[5], wide[6], wide[7]];
    while high[0] != 0 || high[1] != 0 || high[2] != 0 || high[3] != 0 {
        let mut product = [0u64; 8];
        let mut i = 0;
        while i < 4 {
            let mut carry = 0u128;
            let mut j = 0;
            while j < 3 {
                let value = product[i + j] as u128 + high[i] as u128 * modulus.complement[j] as u128 + carry;
                product[i + j] = value as u64;
                carry = value >> 64;
                j += 1;
            }
            product[i + 3] = carry as u64;
            i += 1;
        }
        let mut carry = 0u128;
        let mut i = 0;
        while i < 4 {
            let value = low[i] as u128 + product[i] as u128 + carry;
            low[i] = value as u64;
            carry = value >> 64;
            i += 1;
        }
        let mut i = 0;
        while i < 4 {
            let value = product[4 + i] as u128 + carry;
            high[i] = value as u64;
            carry = value >> 64;
            i += 1;
        }
    }
    let mut out = U256(low);
    while !out.is_less_than(&modulus.value) {
        out = out.overflowing_sub(&modulus.value).0;
    }
    out
}

/// The same, for a complement of one limb that is below 2^62, as the field's is: two folds do.
fn reduce_short(wide: &[u64; 8], modulus: &Modulus) -> U256 {
    let complement = modulus.complement[0] as u128;
    let mut low = [0u64; 4];
    let mut carry = 0u128;
    let mut i = 0;
    while i < 4 {
        let value = wide[i] as u128 + wide[i + 4] as u128 * complement + carry;
        low[i] = value as u64;
        carry = value >> 64;
        i += 1;
    }
    // What is left above 2^256 is below 2^63, so its fold fits a limb and a bit.
    let mut value = low[0] as u128 + carry * complement;
    low[0] = value as u64;
    let mut i = 1;
    while i < 4 {
        value = low[i] as u128 + (value >> 64);
        low[i] = value as u64;
        i += 1;
    }
    let mut out = U256(low);
    if value >> 64 != 0 {
        // It wrapped once more, to a small number: the complement goes on top.
        out = out.overflowing_add(&U256([modulus.complement[0], 0, 0, 0])).0;
    }
    if !out.is_less_than(&modulus.value) {
        out = out.overflowing_sub(&modulus.value).0;
    }
    out
}

/// Each of these takes numbers below the modulus, and gives one.
fn mul(a: &U256, b: &U256, modulus: &Modulus) -> U256 {
    reduce(&a.widening_mul(b), modulus)
}

fn add(a: &U256, b: &U256, modulus: &Modulus) -> U256 {
    // The sum is below twice the modulus, so taking it away once is enough,
    // and where the sum wrapped, the difference wraps back.
    let (sum, wrapped) = a.overflowing_add(b);
    if wrapped || !sum.is_less_than(&modulus.value) { sum.overflowing_sub(&modulus.value).0 } else { sum }
}

fn sub(a: &U256, b: &U256, modulus: &Modulus) -> U256 {
    let (difference, wrapped) = a.overflowing_sub(b);
    if wrapped { difference.overflowing_add(&modulus.value).0 } else { difference }
}

/// Four bits of the exponent at a time.
fn pow(base: &U256, exponent: &U256, modulus: &Modulus) -> U256 {
    let mut powers = [U256::ONE; 16];
    let mut i = 1;
    while i < 16 {
        powers[i] = mul(&powers[i - 1], base, modulus);
        i += 1;
    }
    let mut out = U256::ONE;
    let mut window = 64;
    while window > 0 {
        window -= 1;
        out = mul(&out, &out, modulus);
        out = mul(&out, &out, modulus);
        out = mul(&out, &out, modulus);
        out = mul(&out, &out, modulus);
        let digit = (exponent.0[window / 16] >> (window % 16 * 4) & 15) as usize;
        if digit != 0 {
            out = mul(&out, &powers[digit], modulus);
        }
    }
    out
}

/// The inverse of a number that isn't zero: the modulus is prime.
fn invert(value: &U256, modulus: &Modulus) -> U256 {
    let exponent = modulus.value.overflowing_sub(&U256::from_u64(2)).0;
    pow(value, &exponent, modulus)
}

/// A point in Jacobian coordinates: the affine `(x / z^2, y / z^3)`, and the
/// point at infinity when `z` is zero.
#[derive(Clone, Copy)]
struct Point {
    x: U256,
    y: U256,
    z: U256,
}

const INFINITY: Point = Point { x: U256::ONE, y: U256::ONE, z: U256::ZERO };

fn double(point: &Point) -> Point {
    if point.z.is_zero() || point.y.is_zero() {
        return INFINITY;
    }
    let f = &FIELD;
    let a = mul(&point.x, &point.x, f);
    let b = mul(&point.y, &point.y, f);
    let c = mul(&b, &b, f);
    let x_plus_b = add(&point.x, &b, f);
    let mut d = sub(&sub(&mul(&x_plus_b, &x_plus_b, f), &a, f), &c, f);
    d = add(&d, &d, f);
    let e = add(&add(&a, &a, f), &a, f);
    let x = sub(&mul(&e, &e, f), &add(&d, &d, f), f);
    let mut eight_c = add(&c, &c, f);
    eight_c = add(&eight_c, &eight_c, f);
    eight_c = add(&eight_c, &eight_c, f);
    let y = sub(&mul(&e, &sub(&d, &x, f), f), &eight_c, f);
    let yz = mul(&point.y, &point.z, f);
    Point { x, y, z: add(&yz, &yz, f) }
}

fn sum(first: &Point, second: &Point) -> Point {
    if first.z.is_zero() {
        return *second;
    }
    if second.z.is_zero() {
        return *first;
    }
    let f = &FIELD;
    let z1z1 = mul(&first.z, &first.z, f);
    let z2z2 = mul(&second.z, &second.z, f);
    let u1 = mul(&first.x, &z2z2, f);
    let u2 = mul(&second.x, &z1z1, f);
    let s1 = mul(&mul(&first.y, &second.z, f), &z2z2, f);
    let s2 = mul(&mul(&second.y, &first.z, f), &z1z1, f);
    if u1 == u2 {
        return if s1 == s2 { double(first) } else { INFINITY };
    }
    let h = sub(&u2, &u1, f);
    let two_h = add(&h, &h, f);
    let i = mul(&two_h, &two_h, f);
    let j = mul(&h, &i, f);
    let difference = sub(&s2, &s1, f);
    let r = add(&difference, &difference, f);
    let v = mul(&u1, &i, f);
    let x = sub(&sub(&mul(&r, &r, f), &j, f), &add(&v, &v, f), f);
    let s1j = mul(&s1, &j, f);
    let y = sub(&mul(&r, &sub(&v, &x, f), f), &add(&s1j, &s1j, f), f);
    let z_sum = add(&first.z, &second.z, f);
    let z = mul(&sub(&sub(&mul(&z_sum, &z_sum, f), &z1z1, f), &z2z2, f), &h, f);
    Point { x, y, z }
}

/// Adds a point given by its affine coordinates, which isn't the point at infinity.
fn sum_affine(first: &Point, x2: &U256, y2: &U256) -> Point {
    if first.z.is_zero() {
        return Point { x: *x2, y: *y2, z: U256::ONE };
    }
    let f = &FIELD;
    let z1z1 = mul(&first.z, &first.z, f);
    let u2 = mul(x2, &z1z1, f);
    let s2 = mul(&mul(y2, &first.z, f), &z1z1, f);
    if u2 == first.x {
        return if s2 == first.y { double(first) } else { INFINITY };
    }
    let h = sub(&u2, &first.x, f);
    let hh = mul(&h, &h, f);
    let mut i = add(&hh, &hh, f);
    i = add(&i, &i, f);
    let j = mul(&h, &i, f);
    let difference = sub(&s2, &first.y, f);
    let r = add(&difference, &difference, f);
    let v = mul(&first.x, &i, f);
    let x = sub(&sub(&mul(&r, &r, f), &j, f), &add(&v, &v, f), f);
    let y1j = mul(&first.y, &j, f);
    let y = sub(&mul(&r, &sub(&v, &x, f), f), &add(&y1j, &y1j, f), f);
    let z_plus_h = add(&first.z, &h, f);
    let z = sub(&sub(&mul(&z_plus_h, &z_plus_h, f), &z1z1, f), &hh, f);
    Point { x, y, z }
}

/// The generator times a scalar, from the table of its multiples.
fn times_generator(scalar: &U256) -> Point {
    let mut out = INFINITY;
    let mut window = 0;
    while window < 64 {
        let digit = (scalar.0[window / 16] >> (window % 16 * 4) & 15) as usize;
        if digit != 0 {
            let entry = &TABLE[window * 15 + digit - 1];
            out = sum_affine(&out, &U256([entry[0], entry[1], entry[2], entry[3]]), &U256([entry[4], entry[5], entry[6], entry[7]]));
        }
        window += 1;
    }
    out
}

/// Any point times a scalar, four bits at a time.
fn times(point: &Point, scalar: &U256) -> Point {
    let mut multiples = [INFINITY; 16];
    multiples[1] = *point;
    let mut i = 2;
    while i < 16 {
        multiples[i] = if i % 2 == 0 { double(&multiples[i / 2]) } else { sum(&multiples[i - 1], point) };
        i += 1;
    }
    let mut out = INFINITY;
    let mut window = 64;
    while window > 0 {
        window -= 1;
        out = double(&double(&double(&double(&out))));
        let digit = (scalar.0[window / 16] >> (window % 16 * 4) & 15) as usize;
        if digit != 0 {
            out = sum(&out, &multiples[digit]);
        }
    }
    out
}

/// The affine coordinates, or `None` for the point at infinity.
fn affine(point: &Point) -> Option<(U256, U256)> {
    if point.z.is_zero() {
        return None;
    }
    let f = &FIELD;
    let inverse = invert(&point.z, f);
    let square = mul(&inverse, &inverse, f);
    Some((mul(&point.x, &square, f), mul(&point.y, &mul(&square, &inverse, f), f)))
}

/// A number of the group's order from 32 bytes that may exceed it.
fn scalar(bytes: &[u8; 32]) -> U256 {
    let value = U256::from_be_bytes(bytes);
    if value.is_less_than(&ORDER.value) { value } else { value.overflowing_sub(&ORDER.value).0 }
}

/// A secret key as a number, if it is one: from 1 to the order less 1.
fn secret(key: &[u8; 32]) -> Option<U256> {
    let value = U256::from_be_bytes(key);
    if value.is_zero() || !value.is_less_than(&ORDER.value) { None } else { Some(value) }
}

pub struct Signature {
    pub r: U256,
    pub s: U256,
    /// 0 or 1: which of the two keys that fit `r` and `s` is the signer's.
    /// Ethereum writes it as `v`: this, plus 27 or a number from the chain.
    pub recovery: u8,
}

impl Signature {
    /// `r`, `s` and `v` as 27 or 28: the 65 bytes of `personal_sign` and `ecrecover`.
    pub fn to_bytes(&self) -> [u8; 65] {
        let mut out = [0u8; 65];
        let r = self.r.to_be_bytes();
        let s = self.s.to_be_bytes();
        let mut i = 0;
        while i < 32 {
            out[i] = r[i];
            out[32 + i] = s[i];
            i += 1;
        }
        out[64] = 27 + self.recovery;
        out
    }

    /// The reverse of `to_bytes`. It takes `v` as 0, 1, 27 or 28.
    pub fn from_bytes(bytes: &[u8; 65]) -> Option<Signature> {
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        let mut i = 0;
        while i < 32 {
            r[i] = bytes[i];
            s[i] = bytes[32 + i];
            i += 1;
        }
        let recovery = if bytes[64] >= 27 { bytes[64] - 27 } else { bytes[64] };
        if recovery > 1 {
            return None;
        }
        Some(Signature { r: U256::from_be_bytes(&r), s: U256::from_be_bytes(&s), recovery })
    }
}

/// The public key of a secret one: `x` then `y`, 64 bytes. `None` if the
/// secret isn't a valid key.
pub fn public_key(key: &[u8; 32]) -> Option<[u8; 64]> {
    let (x, y) = affine(&times_generator(&secret(key)?))?;
    Some(join(&x, &y))
}

fn join(x: &U256, y: &U256) -> [u8; 64] {
    let mut out = [0u8; 64];
    let x = x.to_be_bytes();
    let y = y.to_be_bytes();
    let mut i = 0;
    while i < 32 {
        out[i] = x[i];
        out[32 + i] = y[i];
        i += 1;
    }
    out
}

/// The account of a public key: the last 20 bytes of its hash.
pub fn address_of(public: &[u8; 64]) -> [u8; 20] {
    let hash = keccak256(public);
    let mut out = [0u8; 20];
    let mut i = 0;
    while i < 20 {
        out[i] = hash[12 + i];
        i += 1;
    }
    out
}

/// One HMAC over the pieces that RFC 6979 strings together.
fn mac(key: &[u8; 32], v: &[u8; 32], extra: Option<(u8, &[u8; 32], &[u8; 32])>) -> [u8; 32] {
    let mut message = Vec::with_capacity(97);
    message.extend_from_slice(v);
    if let Some((tag, secret, hash)) = extra {
        message.push(tag);
        message.extend_from_slice(secret);
        message.extend_from_slice(hash);
    }
    hmac(key, &message)
}

/// Signs a 32-byte hash. The same key and hash always give the same
/// signature, and `s` is in the lower half, as Ethereum requires.
/// `None` if the key isn't a valid one.
pub fn sign(hash: &[u8; 32], key: &[u8; 32]) -> Option<Signature> {
    let d = secret(key)?;
    let z = scalar(hash);
    let reduced = z.to_be_bytes();

    let mut v = [1u8; 32];
    let mut k = [0u8; 32];
    k = mac(&k, &v, Some((0, key, &reduced)));
    v = mac(&k, &v, None);
    k = mac(&k, &v, Some((1, key, &reduced)));
    v = mac(&k, &v, None);
    loop {
        v = mac(&k, &v, None);
        if let Some(signature) = sign_with(&U256::from_be_bytes(&v), &z, &d) {
            return Some(signature);
        }
        let mut message = v.to_vec();
        message.push(0);
        k = hmac(&k, &message);
        v = mac(&k, &v, None);
    }
}

/// The signature that the nonce gives, or `None` if the nonce can't be used.
fn sign_with(nonce: &U256, z: &U256, d: &U256) -> Option<Signature> {
    if nonce.is_zero() || !nonce.is_less_than(&ORDER.value) {
        return None;
    }
    let (x, y) = affine(&times_generator(nonce))?;
    // The x of the point is below the order, but for about one nonce in 2^128.
    if !x.is_less_than(&ORDER.value) {
        return None;
    }
    let r = x;
    if r.is_zero() {
        return None;
    }
    let n = &ORDER;
    let mut s = mul(&invert(nonce, n), &add(z, &mul(&r, d, n), n), n);
    if s.is_zero() {
        return None;
    }
    let mut recovery = y.is_odd() as u8;
    if HALF_ORDER.is_less_than(&s) {
        s = n.value.overflowing_sub(&s).0;
        recovery ^= 1;
    }
    Some(Signature { r, s, recovery })
}

/// The public key that made `signature` over `hash`: what `ecrecover` does.
/// `None` if no key did.
pub fn recover(hash: &[u8; 32], signature: &Signature) -> Option<[u8; 64]> {
    let n = &ORDER;
    let f = &FIELD;
    let r = signature.r;
    let s = signature.s;
    if r.is_zero() || s.is_zero() || !r.is_less_than(&n.value) || !s.is_less_than(&n.value) || signature.recovery > 1 {
        return None;
    }
    // y^2 = x^3 + 7
    let cube = mul(&mul(&r, &r, f), &r, f);
    let square = add(&cube, &U256::from_u64(7), f);
    let mut y = pow(&square, &ROOT_EXPONENT, f);
    if mul(&y, &y, f) != square {
        return None;
    }
    if y.is_odd() != (signature.recovery == 1) {
        y = sub(&U256::ZERO, &y, f);
    }
    let point = Point { x: r, y, z: U256::ONE };
    let inverse = invert(&r, n);
    let u1 = sub(&U256::ZERO, &mul(&scalar(hash), &inverse, n), n);
    let u2 = mul(&s, &inverse, n);
    let (x, y) = affine(&sum(&times_generator(&u1), &times(&point, &u2)))?;
    Some(join(&x, &y))
}

/// Whether `signature` over `hash` was made by the key of `address`.
pub fn verify(hash: &[u8; 32], signature: &Signature, address: &[u8; 20]) -> bool {
    match recover(hash, signature) {
        Some(public) => address_of(&public) == *address,
        None => false,
    }
}
