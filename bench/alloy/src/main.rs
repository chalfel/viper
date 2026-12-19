use std::hint::black_box;
use std::time::Instant;

use alloy::consensus::{SignableTransaction, TxEip1559};
use alloy::eips::eip2718::Encodable2718;
use alloy::network::TxSignerSync;
use alloy::primitives::{address, keccak256, Address, Bytes, TxKind, U256};
use alloy::providers::{Provider, ProviderBuilder};
use alloy::signers::local::PrivateKeySigner;
use alloy::signers::SignerSync;
use alloy::sol;
use alloy::sol_types::{SolCall, SolValue};

sol! {
    function transfer(address to, uint256 value) external returns (bool);
}

fn measure(name: &str, mut work: impl FnMut(u64) -> u64) {
    let mut batch = 1u64;
    let mut done = 0u64;
    let mut sink = 0u64;
    let start = Instant::now();
    loop {
        for i in 0..batch {
            sink = sink.wrapping_add(black_box(work(done + i)));
        }
        done += batch;
        let nanos = start.elapsed().as_nanos() as u64;
        if nanos >= 1_000_000_000 {
            println!("{} {} {}", name, done * 1_000_000_000 / nanos, sink % 7);
            return;
        }
        if nanos < 5_000_000 {
            batch *= 2;
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let signer = PrivateKeySigner::from_bytes(&[0x46u8; 32].into()).unwrap();
    let to: Address = address!("3535353535353535353535353535353535353535");
    let word = [7u8; 32];
    let kilobyte = vec![0xabu8; 1024];
    let hash = keccak256(b"viper");
    let signature = signer.sign_hash_sync(&hash).unwrap();
    let numbers: Vec<U256> = (0..10u64).map(|i| U256::from(1000 + i)).collect();
    let returned = (numbers, String::from("Viper Token")).abi_encode_params();

    measure("keccak256_32_bytes", |i| {
        let mut input = word;
        input[0] = i as u8;
        keccak256(black_box(&input))[0] as u64
    });
    measure("keccak256_1_kilobyte", |_| keccak256(black_box(&kilobyte))[0] as u64);
    measure("sign_transaction", |i| {
        let mut tx = TxEip1559 {
            chain_id: 1,
            nonce: i,
            gas_limit: 21000,
            max_fee_per_gas: 30_000_000_000,
            max_priority_fee_per_gas: 2_000_000_000,
            to: TxKind::Call(to),
            value: U256::from(1_000_000_000_000_000_000u64),
            access_list: Default::default(),
            input: Bytes::new(),
        };
        let signature = signer.sign_transaction_sync(&mut tx).unwrap();
        tx.into_signed(signature).encoded_2718().len() as u64
    });
    measure("recover_signer", |_| black_box(&signature).recover_address_from_prehash(black_box(&hash)).unwrap()[0] as u64);
    measure("abi_encode_call", |i| black_box(transferCall { to: black_box(to), value: U256::from(black_box(i)) }.abi_encode()).len() as u64);
    measure("abi_decode_result", |_| {
        let (numbers, _text) = <(Vec<U256>, String)>::abi_decode_params(black_box(&returned)).unwrap();
        numbers.len() as u64
    });

    let url = std::env::var("VIPER_RPC").unwrap_or(String::from("http://127.0.0.1:8545"));
    let provider = ProviderBuilder::new().connect_http(url.parse().unwrap());
    let count = 20000u64;
    let start = Instant::now();
    for _ in 0..count {
        provider.get_block_number().await.unwrap();
    }
    println!("rpc_block_number {} 0", count * 1_000_000_000 / start.elapsed().as_nanos() as u64);
}
