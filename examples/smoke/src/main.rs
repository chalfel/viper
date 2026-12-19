//! End-to-end checks against a real node, which `shim/test.sh` starts: anvil
//! on 127.0.0.1:8545, with its usual funded accounts. `VIPER_RPC` names
//! another place.
//!
//! It moves ether, deploys the token of `Token.sol`, calls it, and reads its events.

use std::time::Duration;

use coil::{Handle, Runtime};
use viper::{Call, Contract, Error, Provider, Token, U256, Wallet, abi, address, ether, hex};

mod token;

/// The first two of anvil's accounts, whose keys everybody knows.
const FIRST_KEY: &str = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const SECOND: &str = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";

fn fail(what: &str, error: &Error) -> ! {
    println!("FAILED {}: {}", what, String::from_utf8_lossy(&error.text()));
    std::process::exit(1)
}

fn ok<T>(what: &str, result: Result<T, Error>) -> T {
    match result {
        Ok(value) => value,
        Err(error) => fail(what, &error),
    }
}

fn check(what: &str, holds: bool) {
    if !holds {
        println!("FAILED {}", what);
        std::process::exit(1);
    }
}

fn some<T>(what: &str, value: Option<T>) -> T {
    match value {
        Some(value) => value,
        None => {
            println!("FAILED {}", what);
            std::process::exit(1)
        }
    }
}

async fn run(handle: Handle) {
    let url = std::env::var("VIPER_RPC").unwrap_or(String::from("http://127.0.0.1:8545"));
    let mut provider = some("the URL", Provider::new(&handle, &url));
    let wallet = some("the key", Wallet::from_hex(FIRST_KEY));
    let second = some("the address", address::parse(SECOND));
    let mine = wallet.address();
    check("the wallet's address", address::checksum(&mine) == b"0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266");

    // ---- Reading the chain
    let chain = ok("chain id", provider.chain_id().await);
    check("chain id is anvil's", chain == 31337);
    check("chain id is remembered", ok("chain id again", provider.chain_id().await) == chain);
    let start = ok("block number", provider.block_number().await);
    check("gas price", !ok("gas price", provider.gas_price().await).is_zero());
    let (most, tip) = ok("fees", provider.fees().await);
    check("the fee covers the tip", !most.is_less_than(&tip));
    let before = ok("balance", provider.balance(&second).await);
    let funds = ok("balance", provider.balance(&mine).await);
    check("the first account is funded", some("ether", ether(b"100")).is_less_than(&funds));
    check("an account has no code", ok("code", provider.code(&second).await).is_empty());

    // ---- Moving ether
    let amount = some("ether", ether(b"1.5"));
    let nonce = ok("nonce", provider.nonce(&mine).await);
    let hash = ok("transfer", wallet.transfer(&mut provider, second, amount).await);
    let receipt = ok("receipt", provider.wait(&hash, Duration::from_secs(30)).await);
    check("the transfer succeeded", receipt.succeeded);
    check("a transfer costs 21000 gas", receipt.gas_used == 21000);
    check("the receipt names its transaction", receipt.hash == hash);
    check("the receipt has a block", receipt.block > start);
    check("the receipt has a gas price", !receipt.gas_price.is_zero());
    check("a transfer creates no contract", receipt.contract.is_none());
    let after = ok("balance", provider.balance(&second).await);
    check("the ether arrived", after.checked_sub(&before) == Some(amount));
    check("the nonce moved", ok("nonce", provider.nonce(&mine).await) == nonce + 1);
    let spent = some("the cost", receipt.gas_price.checked_mul(&U256::from_u64(21000)));
    let left = ok("balance", provider.balance(&mine).await);
    check("the sender paid the amount and the gas", funds.checked_sub(&amount).and_then(|rest| rest.checked_sub(&spent)) == Some(left));

    // ---- A contract
    let code = some("the token's code", hex::decode(token::CODE.as_bytes()));
    let supply = U256::from_u64(1_000_000);
    let expected = viper::create_address(&mine, nonce + 1);
    let token = ok("deploy", Contract::deploy(&mut provider, &wallet, &code, &[Token::text("Viper Token"), Token::Uint(supply)]).await);
    check("the contract is where its creator's nonce puts it", token.address == expected);
    check("the contract has code", !ok("code", provider.code(&token.address).await).is_empty());

    let name = ok("name", token.call(&mut provider, "name()", &[], "string").await);
    check("name", name[0].as_bytes() == Some(&b"Viper Token"[..]));
    let total = ok("totalSupply", token.call(&mut provider, "totalSupply()", &[], "uint256").await);
    check("totalSupply", total[0].as_uint() == Some(supply));
    // The second slot of the contract's storage holds the supply.
    check("storage", ok("storage", provider.storage(&token.address, &U256::ONE).await) == supply);
    let balance = ok("balanceOf", token.call(&mut provider, "balanceOf(address)", &[Token::Address(mine)], "uint256").await);
    check("the deployer holds the supply", balance[0].as_uint() == Some(supply));

    let receipt = ok(
        "token transfer",
        token.send_and_wait(&mut provider, &wallet, "transfer(address,uint256)", &[Token::Address(second), Token::uint(250)], U256::ZERO).await,
    );
    check("the token transfer emitted one event", receipt.logs.len() == 1);
    let event = &receipt.logs[0];
    check("the event is the token's", event.address == token.address);
    check("the event is a Transfer", event.topics.len() == 3 && event.topics[0] == abi::topic("Transfer(address,address,uint256)"));
    check("the event names the receiver", &event.topics[2][12..] == &second[..]);
    let value = some("the event's data", abi::decode("uint256", &event.data));
    check("the event carries the amount", value[0].as_uint() == Some(U256::from_u64(250)));

    // Dynamic types both ways: an array in, an array and a string out.
    let accounts = Token::Array(vec![Token::Address(mine), Token::Address(second), Token::Address([9u8; 20])]);
    let answer = ok("balances", token.call(&mut provider, "balances(address[])", &[accounts], "uint256[],string").await);
    let amounts = some("the amounts", answer[0].as_items());
    check("three balances came back", amounts.len() == 3);
    check("the sender's balance", amounts[0].as_uint() == Some(U256::from_u64(999_750)));
    check("the receiver's balance", amounts[1].as_uint() == Some(U256::from_u64(250)));
    check("a stranger's balance", amounts[2].as_uint() == Some(U256::ZERO));
    check("the label", answer[1].as_bytes() == Some(&b"Viper Token"[..]));

    // ---- Events
    let events = ok("events", token.events(&mut provider, "Transfer(address,address,uint256)", start).await);
    check("two transfers so far: the mint and the one above", events.len() == 2);
    check("the mint comes from nobody", events[0].topics[1] == [0u8; 32]);
    check("the second event is the transfer", events[1].transaction == receipt.hash && events[1].block == receipt.block);

    // ---- Failures
    // A call that reverts, with its reason.
    let call = Call::to(token.address, abi::call("transfer(address,uint256)", &[Token::Address(mine), Token::uint(1_000_000)])).from(second);
    match provider.call(&call).await {
        Err(Error::Rpc(error)) => check("the revert reason", error.revert_reason() == Some(b"not enough tokens".to_vec())),
        Err(error) => fail("a reverting call", &error),
        Ok(_) => check("a call that should revert did", false),
    }
    // The same as a transaction: the estimate already refuses it.
    let poor = some("the key", Wallet::from_hex("59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"));
    check("the second key is the second account", poor.address() == second);
    match token.send(&mut provider, &poor, "transfer(address,uint256)", &[Token::Address(mine), Token::uint(1_000_000)], U256::ZERO).await {
        Err(Error::Rpc(_)) => {}
        Err(error) => fail("a reverting transaction", &error),
        Ok(_) => check("a transaction that should revert was refused", false),
    }
    // With a gas limit there is no estimate, so it is mined, and reverts.
    let call = Call::to(token.address, abi::call("transfer(address,uint256)", &[Token::Address(mine), Token::uint(1_000_000)])).gas(100_000);
    let hash = ok("a transaction sent to revert", poor.send(&mut provider, &call).await);
    let receipt = ok("its receipt", provider.wait(&hash, Duration::from_secs(30)).await);
    check("it reverted", !receipt.succeeded && receipt.logs.is_empty());
    // A method that the node doesn't have.
    match provider.request("viper_noSuchMethod", b"[]").await {
        Err(Error::Rpc(error)) => check("an unknown method is error -32601", error.code == -32601),
        _ => check("an unknown method is an error", false),
    }
    // A transaction that isn't mined yet has no receipt.
    check("no receipt for an unknown hash", ok("receipt", provider.receipt(&[7u8; 32]).await).is_none());
    match provider.wait(&[7u8; 32], Duration::from_millis(100)).await {
        Err(Error::Timeout) => {}
        _ => check("waiting for an unknown hash times out", false),
    }
    // Nobody listens on port 1.
    let mut nowhere = some("the URL", Provider::new(&handle, "http://127.0.0.1:1"));
    match nowhere.block_number().await {
        Err(Error::Io(_)) => {}
        _ => check("a node that isn't there is an error", false),
    }

    // ---- Many requests on the one connection
    let mut i = 0;
    while i < 200 {
        check("the block number holds", ok("block number", provider.block_number().await) >= start + 3);
        i += 1;
    }

    // ---- Two tasks, each with its own provider
    let other = handle.clone();
    let url_again = url.clone();
    let task = handle.spawn(async move {
        let mut provider = some("the URL", Provider::new(&other, &url_again));
        let mut sum = 0u64;
        let mut i = 0;
        while i < 50 {
            sum += ok("chain id", provider.request("eth_chainId", b"[]").await).as_text().map(|text| text.len() as u64).unwrap_or(0);
            i += 1;
        }
        sum
    });
    let balance = ok("balance", provider.balance(&second).await);
    check("the balance is unchanged but for gas", balance.is_less_than(&after) || balance == after);
    check("the other task finished", task.await == 50 * 6);

    println!("ok");
}

fn main() {
    let runtime = match Runtime::new() {
        Ok(runtime) => runtime,
        Err(error) => {
            println!("FAILED to start the runtime: {}", error);
            std::process::exit(1);
        }
    };
    let handle = runtime.handle();
    runtime.block_on(run(handle));
}
