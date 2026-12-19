//! viper: an EVM framework for Rattle. Keys and signatures, the ABI,
//! transactions, and a JSON-RPC client over the coil runtime.

pub mod abi;
pub mod address;
mod contract;
mod error;
mod generator_table;
pub mod hex;
pub mod http;
pub mod json;
pub mod keccak;
mod provider;
pub mod rlp;
pub mod secp256k1;
pub mod sha256;
#[cfg(test)]
mod tests;
mod transaction;
mod u256;
mod wallet;

pub use abi::Token;
pub use contract::Contract;
pub use error::{Error, RpcError};
pub use keccak::keccak256;
pub use provider::{Call, Filter, Log, Provider, Receipt};
pub use secp256k1::Signature;
pub use transaction::{LegacyTransaction, Signed, Transaction, create2_address, create_address};
pub use u256::{U256, ether, gwei};
pub use wallet::{Wallet, message_hash, signer_of_message, type_hash, typed_hash};
