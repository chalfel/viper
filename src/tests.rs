//! Unit tests. None needs a node. The expected values that aren't from a
//! standard come from Foundry's `cast`, an independent implementation.

use crate::abi::{self, Token};
use crate::address;
use crate::hex;
use crate::json::{self, Value};
use crate::keccak::{Keccak, keccak256};
use crate::rlp::{self, Item};
use crate::secp256k1::{self, Signature};
use crate::sha256::{hmac, sha256};
use crate::transaction::{LegacyTransaction, Transaction, create2_address, create_address};
use crate::u256::{U256, ether, gwei};
use crate::wallet::{self, Wallet};

fn h(text: &str) -> Vec<u8> {
    match hex::decode(text.as_bytes()) {
        Some(bytes) => bytes,
        None => panic!("bad hex in a test"),
    }
}

fn h32(text: &str) -> [u8; 32] {
    match hex::decode_fixed::<32>(text.as_bytes()) {
        Some(bytes) => bytes,
        None => panic!("bad hex in a test"),
    }
}

fn a(text: &str) -> [u8; 20] {
    match address::parse(text) {
        Some(address) => address,
        None => panic!("bad address in a test"),
    }
}

fn x(bytes: &[u8]) -> Vec<u8> {
    hex::encode(bytes)
}

fn dec(text: &str) -> U256 {
    match U256::from_decimal(text.as_bytes()) {
        Some(value) => value,
        None => panic!("bad number in a test"),
    }
}

const KEY: &str = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const KEY_ADDRESS: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";

// ---- Hex

#[test]
fn hex_round_trips() {
    assert!(hex::encode(&[0, 1, 0xab, 0xff]) == b"0x0001abff");
    assert!(h("0x0001abff") == [0, 1, 0xab, 0xff]);
    assert!(h("0001ABff") == [0, 1, 0xab, 0xff]);
    assert!(h("0x") == []);
    assert!(h("0xf") == [15]);
    assert!(h("0x123") == [1, 0x23]);
}

#[test]
fn hex_refuses_what_is_not_hex() {
    assert!(hex::decode(b"0xzz").is_none());
    assert!(hex::decode(b"0x1g").is_none());
    assert!(hex::decode_fixed::<4>(b"0x010203").is_none());
    assert!(hex::decode_fixed::<4>(b"0x0102030405").is_none());
    assert!(hex::decode_fixed::<2>(b"0xab0g").is_none());
    assert!(hex::decode_fixed::<2>(b"ab01") == Some([0xab, 1]));
}

// ---- Keccak

#[test]
fn keccak_of_known_messages() {
    assert!(x(&keccak256(b"")) == b"0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
    assert!(x(&keccak256(b"abc")) == b"0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45");
    assert!(
        x(&keccak256(b"The quick brown fox jumps over the lazy dog"))
            == b"0x4d741b6f1eb29cb2a9b9911c82f56fa8d73b04959d3d9d222895df6c0b28aa15"
    );
}

#[test]
fn keccak_at_and_past_the_block_size() {
    // 136 bytes fill one block exactly, so the padding takes a block of its own.
    assert!(x(&keccak256(&vec![b'a'; 136])) == b"0xa6c4d403279fe3e0af03729caada8374b5ca54d8065329a3ebcaeb4b60aa386e");
    assert!(x(&keccak256(&vec![b'b'; 300])) == b"0xfc7c8aa717dd9bb0958a45e6949f281d17b04ff68481626642fcf9daf36db4e8");
}

#[test]
fn keccak_in_pieces_is_keccak_of_the_whole() {
    let message = vec![b'b'; 300];
    let mut cut = 0;
    while cut <= 300 {
        let mut hash = Keccak::new();
        hash.update(&message[..cut]);
        hash.update(&message[cut..]);
        assert!(hash.finish() == keccak256(&message));
        cut += 17;
    }
}

// ---- SHA-256

#[test]
fn sha256_and_hmac_of_known_messages() {
    assert!(x(&sha256(b"abc")) == b"0xba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    // RFC 4231, test case 2.
    assert!(
        x(&hmac(b"Jefe", b"what do ya want for nothing?"))
            == b"0x5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
}

// ---- U256

#[test]
fn u256_bytes_round_trip() {
    let bytes = h32("0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let value = U256::from_be_bytes(&bytes);
    assert!(value.to_be_bytes() == bytes);
    assert!(value.0[0] == 0x18191a1b1c1d1e1f);
    assert!(value.0[3] == 0x0001020304050607);
    assert!(U256::from_be_slice(&[1, 0]) == Some(U256::from_u64(256)));
    assert!(U256::from_be_slice(&[]) == Some(U256::ZERO));
    assert!(U256::from_be_slice(&[0u8; 33]).is_none());
    assert!(U256::from_u64(256).to_be_trimmed() == [1, 0]);
    assert!(U256::ZERO.to_be_trimmed().is_empty());
}

#[test]
fn u256_adds_and_subtracts_with_carries() {
    let (sum, wrapped) = U256::MAX.overflowing_add(&U256::ONE);
    assert!(sum.is_zero() && wrapped);
    let (difference, wrapped) = U256::ZERO.overflowing_sub(&U256::ONE);
    assert!(difference == U256::MAX && wrapped);
    let carry = U256([u64::MAX, u64::MAX, 0, 0]);
    assert!(carry.checked_add(&U256::ONE) == Some(U256([0, 0, 1, 0])));
    assert!(U256([0, 0, 1, 0]).checked_sub(&U256::ONE) == Some(carry));
    assert!(U256::MAX.checked_add(&U256::ONE).is_none());
    assert!(U256::ONE.checked_sub(&U256::from_u64(2)).is_none());
}

#[test]
fn u256_multiplies() {
    let big = dec("340282366920938463463374607431768211456"); // 2^128
    assert!(big == U256([0, 0, 1, 0]));
    assert!(big.checked_mul(&big).is_none());
    let nearly = dec("340282366920938463463374607431768211455"); // 2^128 - 1
    let product = nearly.checked_mul(&nearly);
    assert!(product == Some(dec("115792089237316195423570985008687907852589419931798687112530834793049593217025")));
    let wide = U256::MAX.widening_mul(&U256::MAX);
    // (2^256 - 1)^2 = 2^512 - 2^257 + 1
    assert!(wide == [1, 0, 0, 0, u64::MAX - 1, u64::MAX, u64::MAX, u64::MAX]);
}

#[test]
fn u256_decimal_round_trips() {
    let max = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
    assert!(dec(max) == U256::MAX);
    assert!(U256::MAX.to_decimal() == max.as_bytes());
    assert!(U256::ZERO.to_decimal() == b"0");
    assert!(U256::from_decimal(b"115792089237316195423570985008687907853269984665640564039457584007913129639936").is_none());
    assert!(U256::from_decimal(b"").is_none());
    assert!(U256::from_decimal(b"12a").is_none());
    assert!(U256::from_decimal(b"-1").is_none());
}

#[test]
fn u256_quantities() {
    assert!(U256::ZERO.to_hex() == b"0x0");
    assert!(U256::from_u64(0x1b4).to_hex() == b"0x1b4");
    assert!(U256::MAX.to_hex().len() == 66);
    assert!(U256::from_hex(b"0x1b4") == Some(U256::from_u64(0x1b4)));
    assert!(U256::from_hex(b"0x0") == Some(U256::ZERO));
    assert!(U256::from_hex(b"0x").is_none());
    assert!(U256::from_hex(b"0xg").is_none());
    assert!(U256::from_hex(&[b'f'; 65]).is_none());
    assert!(U256::from_hex(&[b'f'; 64]) == Some(U256::MAX));
}

#[test]
fn u256_compares_and_reads_bits() {
    assert!(U256::ONE.is_less_than(&U256([0, 1, 0, 0])));
    assert!(!U256([0, 1, 0, 0]).is_less_than(&U256::ONE));
    assert!(!U256::ONE.is_less_than(&U256::ONE));
    assert!(U256([0, 0, 0, 1 << 63]).bit(255));
    assert!(!U256([0, 0, 0, 1 << 63]).bit(254));
    assert!(!U256::MAX.bit(256));
    assert!(U256::from_u64(7).as_u64() == Some(7));
    assert!(U256([0, 1, 0, 0]).as_u64().is_none());
}

#[test]
fn u256_units() {
    assert!(ether(b"1") == Some(dec("1000000000000000000")));
    assert!(ether(b"0.25") == Some(dec("250000000000000000")));
    assert!(ether(b"1.000000000000000001") == Some(dec("1000000000000000001")));
    assert!(ether(b"1.0000000000000000001").is_none());
    assert!(ether(b"1.2.3").is_none());
    assert!(ether(b"x").is_none());
    assert!(gwei(b"30") == Some(dec("30000000000")));
    assert!(dec("1500000000000000000").format_units(18) == b"1.5");
    assert!(dec("2000000000000000000").format_units(18) == b"2");
    assert!(dec("1000000000000000").format_units(18) == b"0.001");
    assert!(U256::ZERO.format_units(18) == b"0");
    assert!(U256::from_u64(1234).format_units(0) == b"1234");
}

// ---- secp256k1

#[test]
fn the_address_of_a_key() {
    let one = h32("0x0000000000000000000000000000000000000000000000000000000000000001");
    let public = secp256k1::public_key(&one);
    assert!(public.is_some());
    if let Some(public) = public {
        // The key 1 has the generator itself as its public key.
        assert!(x(&public[..32]) == b"0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
        assert!(secp256k1::address_of(&public) == a("0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"));
    }
    let public = secp256k1::public_key(&h32(KEY));
    assert!(public.is_some());
    if let Some(public) = public {
        assert!(
            x(&public)
                == b"0x8318535b54105d4a7aae60c08fc45f9687181b4fdfc625bd1a753fa7397fed753547f11ca8696646f2f3acb08e31016afac23e630c5d11f59f61fef57b0d2aa5"
        );
        assert!(secp256k1::address_of(&public) == a(KEY_ADDRESS));
    }
}

#[test]
fn keys_out_of_range_are_refused() {
    assert!(secp256k1::public_key(&[0u8; 32]).is_none());
    // The order of the group, and the order less one, which is the last valid key.
    let order = h32("0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
    assert!(secp256k1::public_key(&order).is_none());
    assert!(secp256k1::public_key(&[0xff; 32]).is_none());
    let last = h32("0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140");
    assert!(secp256k1::public_key(&last).is_some());
    assert!(secp256k1::sign(&[1u8; 32], &[0u8; 32]).is_none());
    assert!(Wallet::from_key(&[0u8; 32]).is_none());
}

fn signed(hash: &[u8; 32], key: &[u8; 32]) -> Signature {
    match secp256k1::sign(hash, key) {
        Some(signature) => signature,
        None => panic!("the key is valid"),
    }
}

#[test]
fn signatures_match_another_implementation() {
    let hash = h32("0xdaf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53");
    let signature = signed(&hash, &[0x46; 32]);
    assert!(
        x(&signature.to_bytes())
            == b"0x28ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa63627667cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d831b"
    );
    let hash = h32("0x0000000000000000000000000000000000000000000000000000000000000001");
    let signature = signed(&hash, &h32(KEY));
    assert!(
        x(&signature.to_bytes())
            == b"0xa60a6906512e182138437a161eebd743f725438c71210b926fcd721b9a7c4bfa151b0de4e4103d8b44f1539c214dc5b85a2c217c93d3f3c69dd7f9d0a93ac3061c"
    );
}

#[test]
fn the_signer_is_recovered() {
    let key = h32(KEY);
    let mut round = 0u8;
    while round < 6 {
        let hash = keccak256(&[round]);
        let signature = signed(&hash, &key);
        assert!(secp256k1::verify(&hash, &signature, &a(KEY_ADDRESS)));
        // Another hash, another signer.
        assert!(!secp256k1::verify(&keccak256(&[round, 1]), &signature, &a(KEY_ADDRESS)));
        // The other parity names the other key.
        let flipped = Signature { r: signature.r, s: signature.s, recovery: signature.recovery ^ 1 };
        assert!(!secp256k1::verify(&hash, &flipped, &a(KEY_ADDRESS)));
        round += 1;
    }
}

#[test]
fn signatures_out_of_range_recover_nothing() {
    let hash = [7u8; 32];
    let good = signed(&hash, &h32(KEY));
    assert!(secp256k1::recover(&hash, &Signature { r: U256::ZERO, s: good.s, recovery: 0 }).is_none());
    assert!(secp256k1::recover(&hash, &Signature { r: good.r, s: U256::ZERO, recovery: 0 }).is_none());
    assert!(secp256k1::recover(&hash, &Signature { r: U256::MAX, s: good.s, recovery: 0 }).is_none());
    assert!(secp256k1::recover(&hash, &Signature { r: good.r, s: U256::MAX, recovery: 0 }).is_none());
    assert!(secp256k1::recover(&hash, &Signature { r: good.r, s: good.s, recovery: 2 }).is_none());
}

#[test]
fn signature_bytes_round_trip() {
    let signature = signed(&[9u8; 32], &h32(KEY));
    let bytes = signature.to_bytes();
    let back = Signature::from_bytes(&bytes);
    assert!(back.is_some());
    if let Some(back) = back {
        assert!(back.r == signature.r && back.s == signature.s && back.recovery == signature.recovery);
    }
    let mut odd = bytes;
    odd[64] = 5;
    assert!(Signature::from_bytes(&odd).is_none());
}

#[test]
fn messages_are_signed_as_personal_sign_does() {
    let wallet = Wallet::from_hex(KEY);
    assert!(wallet.is_some());
    if let Some(wallet) = wallet {
        assert!(wallet.address() == a(KEY_ADDRESS));
        let signature = wallet.sign_message(b"hello viper");
        assert!(
            x(&signature.to_bytes())
                == b"0x7b7f4a3a4fa02be4d701c23662d415686a4b6e526c41b6c21245905f022564e315df78998404a3a58b9e1bc3a97c733416420ac62781da2946c14ec38e6689d11b"
        );
        assert!(wallet::signer_of_message(b"hello viper", &signature) == Some(a(KEY_ADDRESS)));
        assert!(wallet::signer_of_message(b"hello vipers", &signature) != Some(a(KEY_ADDRESS)));
    }
}

#[test]
fn typed_data_hash_of_the_standard_example() {
    // The "Mail" example of EIP-712.
    let domain = h32("0xf2cee375fa42b42143804025fc449deafd50cc031ca257e0b194a650a912090f");
    let message = h32("0xc52c0ee5d84264471806290a3f2c4cecfc5490626bf912d01f240d7a274b371e");
    assert!(
        x(&wallet::typed_hash(&domain, &message)) == b"0xbe609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2"
    );
    assert!(
        x(&wallet::type_hash("Mail(Person from,Person to,string contents)Person(string name,address wallet)"))
            == b"0xa0cedeb2dc280ba39b857546d74f5549c3a1d7bdc2dd96bf881f76108e23dac2"
    );
}

// ---- Addresses

#[test]
fn addresses_carry_a_checksum() {
    let address = a("0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266");
    assert!(address::checksum(&address) == KEY_ADDRESS.as_bytes());
    assert!(address::parse(KEY_ADDRESS) == Some(address));
    assert!(address::parse("F39FD6E51AAD88F6F4CE6AB8827279CFFFB92266") == Some(address));
    // One letter in the wrong case.
    assert!(address::parse("0xF39Fd6e51aad88F6F4ce6aB8827279cffFb92266").is_none());
    assert!(address::parse("0xf39fd6e51aad88f6f4ce6ab8827279cfffb922").is_none());
    assert!(address::parse("0xg39fd6e51aad88f6f4ce6ab8827279cfffb92266").is_none());
}

#[test]
fn contract_addresses() {
    assert!(create_address(&a(KEY_ADDRESS), 5) == a("0x5FC8d32690cc91D4c39d9d3abcBD16989F875707"));
    let salt = h32("0x00000000000000000000000000000000000000000000000000000000000000ab");
    let deployer = a("0x4e59b44847b379578588920cA78FbF26c0B4956C");
    assert!(create2_address(&deployer, &salt, &keccak256(b"")) == a("0xA8Fc3b3c3231f745054DAfc65bCF07A2F6994fae"));
}

// ---- RLP

fn rlp_bytes(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    rlp::bytes(&mut out, value);
    out
}

#[test]
fn rlp_encodes_the_standard_examples() {
    assert!(rlp_bytes(b"dog") == [0x83, b'd', b'o', b'g']);
    assert!(rlp_bytes(b"") == [0x80]);
    assert!(rlp_bytes(&[0]) == [0]);
    assert!(rlp_bytes(&[0x7f]) == [0x7f]);
    assert!(rlp_bytes(&[0x80]) == [0x81, 0x80]);
    let long = vec![b'x'; 56];
    let encoded = rlp_bytes(&long);
    assert!(encoded[0] == 0xb8 && encoded[1] == 56 && encoded.len() == 58);
    let longer = vec![b'x'; 1024];
    let encoded = rlp_bytes(&longer);
    assert!(encoded[0] == 0xb9 && encoded[1] == 4 && encoded[2] == 0 && encoded.len() == 1027);

    let mut out = Vec::new();
    rlp::u64(&mut out, 0);
    rlp::u64(&mut out, 15);
    rlp::u64(&mut out, 1024);
    assert!(out == [0x80, 0x0f, 0x82, 0x04, 0x00]);

    // ["", 15, 1024, ["cat", []], 0x80]
    let mut inner = Vec::new();
    rlp::bytes(&mut inner, b"cat");
    rlp::list(&mut inner, &[]);
    let mut items = Vec::new();
    rlp::bytes(&mut items, b"");
    rlp::u64(&mut items, 15);
    rlp::u64(&mut items, 1024);
    rlp::list(&mut items, &inner);
    rlp::bytes(&mut items, &[0x80]);
    let mut out = Vec::new();
    rlp::list(&mut out, &items);
    assert!(x(&out) == b"0xcd800f820400c583636174c08180");
}

#[test]
fn rlp_decodes_what_it_encodes() {
    let encoded = h("0xcd800f820400c583636174c08180");
    let decoded = rlp::decode(&encoded);
    assert!(decoded.is_some());
    if let Some((Item::List(mut payload), rest)) = decoded {
        assert!(rest.is_empty());
        let mut seen = 0;
        while let Some((item, after)) = rlp::decode(payload) {
            match (seen, item) {
                (0, Item::Bytes(bytes)) => assert!(bytes.is_empty()),
                (1, Item::Bytes(bytes)) => assert!(bytes == [15]),
                (2, Item::Bytes(bytes)) => assert!(bytes == [4, 0]),
                (3, Item::List(inner)) => assert!(inner == [0x83, b'c', b'a', b't', 0xc0]),
                (4, Item::Bytes(bytes)) => assert!(bytes == [0x80]),
                _ => assert!(false),
            }
            seen += 1;
            payload = after;
        }
        assert!(seen == 5);
    } else {
        assert!(false);
    }
    let long = rlp_bytes(&vec![7u8; 300]);
    match rlp::decode(&long) {
        Some((Item::Bytes(bytes), rest)) => assert!(bytes.len() == 300 && rest.is_empty()),
        _ => assert!(false),
    }
}

#[test]
fn rlp_refuses_what_is_cut_or_not_shortest() {
    assert!(rlp::decode(&[]).is_none());
    assert!(rlp::decode(&[0x83, b'd', b'o']).is_none());
    assert!(rlp::decode(&[0xc3, 0x01]).is_none());
    // One byte below 0x80 must stand for itself.
    assert!(rlp::decode(&[0x81, 0x05]).is_none());
    // A long form for a short length, and a length with a leading zero.
    assert!(rlp::decode(&[0xb8, 0x02, 1, 2]).is_none());
    assert!(rlp::decode(&[0xb9, 0x00, 0x40]).is_none());
    assert!(rlp::decode(&[0xb8]).is_none());
    assert!(rlp::decode(&[0xbf, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).is_none());
}

// ---- ABI

#[test]
fn selectors_and_topics() {
    assert!(abi::selector("transfer(address,uint256)") == [0xa9, 0x05, 0x9c, 0xbb]);
    assert!(abi::selector("balanceOf(address)") == [0x70, 0xa0, 0x82, 0x31]);
    assert!(abi::selector("balances(address[])") == [0xec, 0x36, 0xc8, 0x49]);
    assert!(
        x(&abi::topic("Transfer(address,address,uint256)"))
            == b"0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    );
}

#[test]
fn a_call_with_static_arguments() {
    let data = abi::call(
        "transfer(address,uint256)",
        &[Token::Address(a("0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC")), Token::uint(1000)],
    );
    assert!(
        x(&data)
            == b"0xa9059cbb0000000000000000000000003c44cdddb6a900fa2b585dd299e03d12fa4293bc00000000000000000000000000000000000000000000000000000000000003e8"
    );
}

const NESTED: &str = "000000000000000000000000000000000000000000000000000000000000004000000000000000000000000000000000000000000000000000000000000001600000000000000000000000000000000000000000000000000000000000000003000000000000000000000000000000000000000000000000000000000000006000000000000000000000000000000000000000000000000000000000000000a000000000000000000000000000000000000000000000000000000000000000e0000000000000000000000000000000000000000000000000000000000000000161000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002626300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000004000000000000000000000000000000000000000000000000000000000000000c00000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000004000000000000000000000000000000000000000000000000000000000000000017800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000400000000000000000000000000000000000000000000000000000000000000002797a000000000000000000000000000000000000000000000000000000000000";

#[test]
fn dynamic_arrays_and_tuples_encode_as_another_implementation_does() {
    let strings = Token::Array(vec![Token::text("a"), Token::text("bc"), Token::text("")]);
    let pairs = Token::Array(vec![
        Token::Tuple(vec![Token::uint(1), Token::text("x")]),
        Token::Tuple(vec![Token::uint(2), Token::text("yz")]),
    ]);
    assert!(abi::encode(&[strings, pairs]) == h(NESTED));
}

#[test]
fn dynamic_arrays_and_tuples_decode() {
    let tokens = abi::decode("string[],(uint256,string)[]", &h(NESTED));
    assert!(tokens.is_some());
    if let Some(tokens) = tokens {
        assert!(tokens.len() == 2);
        let strings = tokens[0].as_items().unwrap_or(&[]);
        assert!(strings.len() == 3);
        assert!(strings[0].as_bytes() == Some(&b"a"[..]));
        assert!(strings[1].as_bytes() == Some(&b"bc"[..]));
        assert!(strings[2].as_bytes() == Some(&b""[..]));
        let pairs = tokens[1].as_items().unwrap_or(&[]);
        assert!(pairs.len() == 2);
        let second = pairs[1].as_items().unwrap_or(&[]);
        assert!(second.len() == 2);
        assert!(second[0].as_uint() == Some(U256::from_u64(2)));
        assert!(second[1].as_bytes() == Some(&b"yz"[..]));
        // What was decoded encodes back to the same bytes.
        assert!(abi::encode(&tokens) == h(NESTED));
    }
}

#[test]
fn every_kind_round_trips() {
    let tokens = vec![
        Token::Uint(U256::MAX),
        Token::Int(U256::MAX),
        Token::Address(a(KEY_ADDRESS)),
        Token::Bool(true),
        Token::FixedBytes(vec![1, 2, 3]),
        Token::Bytes(vec![0xde, 0xad, 0xbe, 0xef, 5]),
        Token::text("thirty-three bytes of text, exact"),
        Token::FixedArray(vec![Token::uint(7), Token::uint(8)]),
        Token::FixedArray(vec![Token::text("p"), Token::text("q")]),
        Token::Tuple(vec![Token::Bool(false), Token::Bytes(Vec::new()), Token::Array(vec![Token::uint(3)])]),
        Token::Array(Vec::new()),
    ];
    let types = "uint256,int8,address,bool,bytes3,bytes,string,uint8[2],string[2],(bool,bytes,uint256[]),address[]";
    let encoded = abi::encode(&tokens);
    assert!(encoded.len() % 32 == 0);
    let decoded = abi::decode(types, &encoded);
    assert!(decoded.is_some());
    if let Some(decoded) = decoded {
        assert!(decoded.len() == tokens.len());
        assert!(decoded[0].as_uint() == Some(U256::MAX));
        assert!(decoded[2].as_address() == Some(a(KEY_ADDRESS)));
        assert!(decoded[3].as_bool() == Some(true));
        assert!(decoded[4].as_bytes() == Some(&[1u8, 2, 3][..]));
        assert!(decoded[5].as_bytes() == Some(&[0xdeu8, 0xad, 0xbe, 0xef, 5][..]));
        assert!(decoded[6].as_bytes() == Some(&b"thirty-three bytes of text, exact"[..]));
        assert!(decoded[10].as_items().unwrap_or(&[Token::Bool(true)]).is_empty());
        assert!(abi::encode(&decoded) == encoded);
    }
}

#[test]
fn types_are_parsed_strictly() {
    assert!(abi::kinds("").map(|kinds| kinds.len()) == Some(0));
    assert!(abi::kinds("uint256,(address,(bool,string)[3])[],bytes32").map(|kinds| kinds.len()) == Some(3));
    assert!(abi::kinds("uint").is_some());
    assert!(abi::kinds("uint7").is_none());
    assert!(abi::kinds("uint264").is_none());
    assert!(abi::kinds("bytes33").is_none());
    assert!(abi::kinds("bytes0").is_none());
    assert!(abi::kinds("address20").is_none());
    assert!(abi::kinds("float").is_none());
    assert!(abi::kinds("uint256,").is_none());
    assert!(abi::kinds("(uint256").is_none());
    assert!(abi::kinds("uint256)").is_none());
    assert!(abi::kinds("uint256[").is_none());
    assert!(abi::kinds("uint256 x").is_none());
}

#[test]
fn hostile_data_decodes_to_nothing() {
    // Too short for one word.
    assert!(abi::decode("uint256", &[0u8; 31]).is_none());
    // An offset past the end.
    let mut data = vec![0u8; 64];
    data[31] = 0xff;
    assert!(abi::decode("string", &data).is_none());
    // An offset of 2^255.
    let mut data = vec![0u8; 64];
    data[0] = 0x80;
    assert!(abi::decode("bytes", &data).is_none());
    // A length that the data can't hold.
    let mut data = vec![0u8; 64];
    data[31] = 0x20;
    data[63] = 0x21;
    assert!(abi::decode("bytes", &data).is_none());
    // An array that claims more items than there are words.
    let mut data = vec![0u8; 96];
    data[31] = 0x20;
    data[62] = 0xff;
    assert!(abi::decode("uint256[]", &data).is_none());
    // An array whose offset points at itself, nested without end.
    let mut data = vec![0u8; 64];
    data[31] = 0x20;
    data[63] = 0x01;
    assert!(abi::decode("uint256[][][][][][][][][][][][][][][][][][][][]", &data).is_none());
    // An address and a bool with bits where there should be none.
    let mut data = vec![0u8; 32];
    data[0] = 1;
    assert!(abi::decode("address", &data).is_none());
    data[0] = 0;
    data[31] = 2;
    assert!(abi::decode("bool", &data).is_none());
    // A fixed array far larger than the data.
    assert!(abi::decode("uint256[4294967296]", &[0u8; 64]).is_none());
    assert!(abi::decode("uint256[18446744073709551615][18446744073709551615]", &[0u8; 64]).is_none());
}

// ---- Transactions

#[test]
fn a_legacy_transaction_is_the_example_of_eip_155() {
    let transaction = LegacyTransaction {
        chain_id: 1,
        nonce: 9,
        gas_price: dec("20000000000"),
        gas_limit: 21000,
        to: Some([0x35; 20]),
        value: dec("1000000000000000000"),
        data: Vec::new(),
    };
    assert!(
        x(&transaction.signing_hash()) == b"0xdaf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53"
    );
    let signed = transaction.sign(&[0x46; 32]);
    assert!(signed.is_some());
    if let Some(signed) = signed {
        assert!(
            x(&signed.raw)
                == b"0xf86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83"
        );
        assert!(signed.hash == keccak256(&signed.raw));
    }
}

#[test]
fn a_transaction_with_a_call_matches_another_implementation() {
    let transaction = Transaction {
        chain_id: 31337,
        nonce: 7,
        max_priority_fee: dec("2000000000"),
        max_fee: dec("30000000000"),
        gas_limit: 100000,
        to: Some(a("0x70997970C51812dc3A010C7d01b50e0d17dc79C8")),
        value: U256::ZERO,
        data: abi::call(
            "transfer(address,uint256)",
            &[Token::Address(a("0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC")), Token::uint(1000)],
        ),
    };
    let signed = transaction.sign(&h32(KEY));
    assert!(signed.is_some());
    if let Some(signed) = signed {
        assert!(
            x(&signed.raw)
                == b"0x02f8b3827a690784773594008506fc23ac00830186a09470997970c51812dc3a010c7d01b50e0d17dc79c880b844a9059cbb0000000000000000000000003c44cdddb6a900fa2b585dd299e03d12fa4293bc00000000000000000000000000000000000000000000000000000000000003e8c001a01caf2f407994318fc33483c51cc76458b07b116fb6563a9400c9c7f8265ac208a0651a21e5bd577b6e242e8479dac9d1ea9e82563c4f39edad969ab7cae3c892d5"
        );
    }
}

#[test]
fn a_transaction_that_creates_a_contract_matches_another_implementation() {
    let transaction = Transaction {
        chain_id: 31337,
        nonce: 0,
        max_priority_fee: U256::ZERO,
        max_fee: dec("1000000000"),
        gas_limit: 60000,
        to: None,
        value: U256::ZERO,
        data: h("0x600a600c600039600a6000f3602a60005260206000f3"),
    };
    let signed = transaction.sign(&h32(KEY));
    assert!(signed.is_some());
    if let Some(signed) = signed {
        assert!(
            x(&signed.raw)
                == b"0x02f86a827a698080843b9aca0082ea60808096600a600c600039600a6000f3602a60005260206000f3c001a08ffefea6306a0e22f31838b0b70ae333e59b2dd297f2edc5f92351b297ee80a4a06015e85c95ccdba5790bfa98495e2af7f2bc70a35287578d7c8a05b280f90e31"
        );
    }
}

// ---- JSON

fn written(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    json::push(&mut out, value);
    out
}

#[test]
fn json_reads_an_answer() {
    let answer = json::parse(b" {\"jsonrpc\":\"2.0\", \"id\": 7,\n \"result\": [\"0x1\", null, true, {\"a\": -12.5e3}], \"s\": \"q\\\"\\n\\u00e9\\ud83d\\ude00\" } ");
    assert!(answer.is_some());
    if let Some(answer) = answer {
        assert!(answer.get("id").and_then(|id| id.as_i64()) == Some(7));
        assert!(answer.get("missing").is_none());
        let items = answer.get("result").and_then(|result| result.as_array()).unwrap_or(&[]);
        assert!(items.len() == 4);
        assert!(items[0].as_text() == Some(&b"0x1"[..]));
        assert!(items[1].is_null());
        assert!(items[2].as_bool() == Some(true));
        assert!(items[3].get("a").and_then(|a| a.as_i64()).is_none());
        assert!(answer.get("s").and_then(|s| s.as_text()) == Some("q\"\n\u{e9}\u{1f600}".as_bytes()));
        assert!(
            written(&answer)
                == "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":[\"0x1\",null,true,{\"a\":-12.5e3}],\"s\":\"q\\\"\\n\u{e9}\u{1f600}\"}"
                    .as_bytes()
        );
        assert!(answer.take("id").and_then(|id| id.as_i64()) == Some(7));
    }
}

#[test]
fn json_refuses_what_is_not_json() {
    let bad: [&[u8]; 20] = [
        b"", b"{", b"[1,]", b"{\"a\":}", b"{\"a\" 1}", b"{a:1}", b"01", b"1.", b"-", b"1e", b"tru", b"\"abc",
        b"\"\\x\"", b"\"\\u12\"", b"\"\\ud83d\"", b"\"\\ude00\"", b"1 2", b"[1 2]", b"\"a\nb\"", b"nul",
    ];
    for text in bad {
        assert!(json::parse(text).is_none());
    }
    let mut deep = Vec::new();
    let mut i = 0;
    while i < 100 {
        deep.push(b'[');
        i += 1;
    }
    assert!(json::parse(&deep).is_none());
    assert!(json::parse(b"[[[[1]]]]").is_some());
    assert!(json::parse(b"-0.5E+7").is_some());
    assert!(json::parse(b"{}").is_some());
}

#[test]
fn json_numbers_that_fit() {
    assert!(json::parse(b"-32000").and_then(|value| value.as_i64()) == Some(-32000));
    assert!(json::parse(b"9223372036854775807").and_then(|value| value.as_i64()) == Some(i64::MAX));
    assert!(json::parse(b"9223372036854775808").and_then(|value| value.as_i64()).is_none());
    assert!(json::parse(b"1.5").and_then(|value| value.as_i64()).is_none());
}

// ---- Errors and endpoints

#[test]
fn a_revert_reason_is_read() {
    let mut data = abi::selector("Error(string)").to_vec();
    data.extend_from_slice(&abi::encode(&[Token::text("not enough tokens")]));
    let error = crate::error::RpcError { code: 3, message: b"execution reverted".to_vec(), data };
    assert!(error.revert_reason() == Some(b"not enough tokens".to_vec()));
    assert!(crate::Error::Rpc(error).text() == b"error 3: execution reverted (not enough tokens)");
    let other = crate::error::RpcError { code: -32000, message: b"nonce too low".to_vec(), data: vec![1, 2, 3, 4, 5] };
    assert!(other.revert_reason().is_none());
    assert!(crate::Error::Rpc(other).text() == b"error -32000: nonce too low");
    assert!(crate::Error::Io(-111).text() == b"system call failed with error 111");
    assert!(crate::Error::Http(502).text() == b"HTTP status 502");
}

#[test]
fn endpoints_are_parsed() {
    let endpoint = crate::http::Endpoint::parse("http://127.0.0.1:8545");
    assert!(endpoint.is_some());
    if let Some(endpoint) = endpoint {
        assert!(endpoint.address == [127, 0, 0, 1] && endpoint.port == 8545);
    }
    let endpoint = crate::http::Endpoint::parse("http://localhost/rpc/v1");
    assert!(endpoint.is_some());
    if let Some(endpoint) = endpoint {
        assert!(endpoint.address == [127, 0, 0, 1] && endpoint.port == 80);
    }
    assert!(crate::http::Endpoint::parse("https://127.0.0.1:8545").is_none());
    assert!(crate::http::Endpoint::parse("http://example.com").is_none());
    assert!(crate::http::Endpoint::parse("http://1.2.3:80").is_none());
    assert!(crate::http::Endpoint::parse("http://1.2.3.4.5").is_none());
    assert!(crate::http::Endpoint::parse("http://1.2.3.4:99999").is_none());
    assert!(crate::http::Endpoint::parse("127.0.0.1:8545").is_none());
}
