//! A contract at an address: calls that read, transactions that write, and events.

use std::time::Duration;

use crate::abi::{self, Token};
use crate::error::Error;
use crate::provider::{Call, Filter, Log, Provider, Receipt};
use crate::u256::U256;
use crate::wallet::Wallet;

#[derive(Clone, Copy)]
pub struct Contract {
    pub address: [u8; 20],
}

/// How long `deploy` and `send_and_wait` wait for a transaction to be mined.
const MINING_LIMIT_SECONDS: u64 = 120;

impl Contract {
    pub fn at(address: [u8; 20]) -> Contract {
        Contract { address }
    }

    /// Creates a contract from its init code and the arguments of its
    /// constructor, and waits until it is mined.
    pub async fn deploy(provider: &mut Provider, wallet: &Wallet, code: &[u8], arguments: &[Token]) -> Result<Contract, Error> {
        let mut data = code.to_vec();
        data.extend_from_slice(&abi::encode(arguments));
        let hash = wallet.send(provider, &Call::create(data)).await?;
        let receipt = provider.wait(&hash, Duration::from_secs(MINING_LIMIT_SECONDS)).await?;
        match receipt.contract {
            Some(address) if receipt.succeeded => Ok(Contract { address }),
            _ => Err(Error::Reverted(hash)),
        }
    }

    /// Reads from the contract without a transaction: `function` is a
    /// signature such as `balanceOf(address)`, and `returns` the types of
    /// what comes back, such as `uint256`.
    pub async fn call(&self, provider: &mut Provider, function: &str, arguments: &[Token], returns: &str) -> Result<Vec<Token>, Error> {
        let answer = provider.call(&Call::to(self.address, abi::call(function, arguments))).await?;
        match abi::decode(returns, &answer) {
            Some(tokens) => Ok(tokens),
            None => Err(Error::Protocol("the contract returned something else than the types asked for")),
        }
    }

    /// Sends a transaction that calls `function`, with `value` wei, and gives its hash.
    pub async fn send(&self, provider: &mut Provider, wallet: &Wallet, function: &str, arguments: &[Token], value: U256) -> Result<[u8; 32], Error> {
        wallet.send(provider, &Call::to(self.address, abi::call(function, arguments)).value(value)).await
    }

    /// Like `send`, and then it waits for the receipt. A revert is an error.
    pub async fn send_and_wait(&self, provider: &mut Provider, wallet: &Wallet, function: &str, arguments: &[Token], value: U256) -> Result<Receipt, Error> {
        let hash = self.send(provider, wallet, function, arguments, value).await?;
        let receipt = provider.wait(&hash, Duration::from_secs(MINING_LIMIT_SECONDS)).await?;
        if receipt.succeeded { Ok(receipt) } else { Err(Error::Reverted(hash)) }
    }

    /// The events of one kind that the contract emitted from `from_block`
    /// on: `event` is a signature such as `Transfer(address,address,uint256)`.
    pub async fn events(&self, provider: &mut Provider, event: &str, from_block: u64) -> Result<Vec<Log>, Error> {
        let filter = Filter { address: Some(self.address), topics: vec![Some(abi::topic(event))], from_block, to_block: None };
        provider.logs(&filter).await
    }
}
