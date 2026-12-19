//! How fast the pieces are, one line each: the name, then operations per second.
//! The last line needs a node: anvil at 127.0.0.1:8545, or wherever `VIPER_RPC` says.
//! `bench/` has the same work written for other libraries.

use std::time::Instant;

use coil::{Handle, Runtime};
use viper::{Provider, Signature, Token, Transaction, U256, abi, keccak256, secp256k1};

struct Fixture {
    key: [u8; 32],
    to: [u8; 20],
    word: [u8; 32],
    kilobyte: Vec<u8>,
    hash: [u8; 32],
    signature: Signature,
    returned: Vec<u8>,
}

fn keccak_32(i: u64, fixture: &Fixture) -> u64 {
    let mut input = fixture.word;
    input[0] = i as u8;
    keccak256(&input)[0] as u64
}

fn keccak_1k(i: u64, fixture: &Fixture) -> u64 {
    let _ = i;
    keccak256(&fixture.kilobyte)[0] as u64
}

/// Builds an EIP-1559 transfer, signs it, and encodes it for the node.
fn sign_transaction(i: u64, fixture: &Fixture) -> u64 {
    let transaction = Transaction {
        chain_id: 1,
        nonce: i,
        max_priority_fee: U256::from_u64(2_000_000_000),
        max_fee: U256::from_u64(30_000_000_000),
        gas_limit: 21000,
        to: Some(fixture.to),
        value: U256::from_u64(1_000_000_000_000_000_000),
        data: Vec::new(),
    };
    match transaction.sign(&fixture.key) {
        Some(signed) => signed.raw.len() as u64,
        None => 0,
    }
}

fn recover(i: u64, fixture: &Fixture) -> u64 {
    let _ = i;
    match secp256k1::recover(&fixture.hash, &fixture.signature) {
        Some(public) => secp256k1::address_of(&public)[0] as u64,
        None => 0,
    }
}

fn abi_encode(i: u64, fixture: &Fixture) -> u64 {
    abi::call("transfer(address,uint256)", &[Token::Address(fixture.to), Token::uint(i)]).len() as u64
}

/// Reads `(uint256[], string)`, ten numbers and a short text.
fn abi_decode(i: u64, fixture: &Fixture) -> u64 {
    let _ = i;
    match abi::decode("uint256[],string", &fixture.returned) {
        Some(tokens) => tokens.len() as u64,
        None => 0,
    }
}

/// Runs `work` for about a second, and prints how many times a second it ran.
fn measure(name: &str, work: fn(u64, &Fixture) -> u64, fixture: &Fixture) {
    let mut batch = 1u64;
    let mut done = 0u64;
    let mut sink = 0u64;
    let start = Instant::now();
    loop {
        let mut i = 0;
        while i < batch {
            sink = sink.wrapping_add(work(done + i, fixture));
            i += 1;
        }
        done += batch;
        let nanos = start.elapsed().as_nanos() as u64;
        if nanos >= 1_000_000_000 {
            println!("{} {} {}", name, done * 1_000_000_000 / nanos, sink % 7);
            return;
        }
        // Grows until a batch takes a few milliseconds, so the clock costs nothing.
        if nanos < 5_000_000 {
            batch *= 2;
        }
    }
}

async fn requests(handle: Handle) {
    let url = std::env::var("VIPER_RPC").unwrap_or(String::from("http://127.0.0.1:8545"));
    let Some(mut provider) = Provider::new(&handle, &url) else {
        println!("rpc_block_number 0 0");
        return;
    };
    let count = 20000u64;
    let start = Instant::now();
    let mut i = 0;
    while i < count {
        if provider.block_number().await.is_err() {
            println!("rpc_block_number 0 0");
            return;
        }
        i += 1;
    }
    let nanos = start.elapsed().as_nanos() as u64;
    println!("rpc_block_number {} 0", count * 1_000_000_000 / nanos);
}

fn main() {
    let key = [0x46u8; 32];
    let hash = keccak256(b"viper");
    let Some(signature) = secp256k1::sign(&hash, &key) else {
        return;
    };
    let mut numbers = Vec::new();
    let mut i = 0;
    while i < 10 {
        numbers.push(Token::uint(1000 + i));
        i += 1;
    }
    let returned = abi::encode(&[Token::Array(numbers), Token::text("Viper Token")]);
    let fixture = Fixture { key, to: [0x35; 20], word: [7; 32], kilobyte: vec![0xab; 1024], hash, signature, returned };

    measure("keccak256_32_bytes", keccak_32, &fixture);
    measure("keccak256_1_kilobyte", keccak_1k, &fixture);
    measure("sign_transaction", sign_transaction, &fixture);
    measure("recover_signer", recover, &fixture);
    measure("abi_encode_call", abi_encode, &fixture);
    measure("abi_decode_result", abi_decode, &fixture);

    if let Ok(runtime) = Runtime::new() {
        let handle = runtime.handle();
        runtime.block_on(requests(handle));
    }
}
