//! A secret key, and what it signs.

use crate::error::Error;
use crate::hex;
use crate::keccak::{Keccak, keccak256};
use crate::provider::{Call, Provider};
use crate::secp256k1::{self, Signature};
use crate::transaction::Transaction;
use crate::u256::U256;

pub struct Wallet {
    key: [u8; 32],
    address: [u8; 20],
}

/// The hash that `personal_sign` signs for a message (EIP-191).
pub fn message_hash(message: &[u8]) -> [u8; 32] {
    let mut hash = Keccak::new();
    hash.update(b"\x19Ethereum Signed Message:\n");
    hash.update(&U256::from_u64(message.len() as u64).to_decimal());
    hash.update(message);
    hash.finish()
}

/// The hash that is signed for typed data (EIP-712), from the hash of the
/// domain and the hash of the message's struct.
pub fn typed_hash(domain: &[u8; 32], message: &[u8; 32]) -> [u8; 32] {
    let mut hash = Keccak::new();
    hash.update(b"\x19\x01");
    hash.update(domain);
    hash.update(message);
    hash.finish()
}

impl Wallet {
    /// `None` if the 32 bytes aren't a valid secret key.
    pub fn from_key(key: &[u8; 32]) -> Option<Wallet> {
        let public = secp256k1::public_key(key)?;
        Some(Wallet { key: *key, address: secp256k1::address_of(&public) })
    }

    /// From 64 hex digits, with or without `0x`.
    pub fn from_hex(text: &str) -> Option<Wallet> {
        Wallet::from_key(&hex::decode_fixed::<32>(text.as_bytes())?)
    }

    pub fn address(&self) -> [u8; 20] {
        self.address
    }

    pub fn sign_hash(&self, hash: &[u8; 32]) -> Signature {
        match secp256k1::sign(hash, &self.key) {
            Some(signature) => signature,
            None => panic!("a wallet always has a valid key"),
        }
    }

    /// Signs as `personal_sign` does.
    pub fn sign_message(&self, message: &[u8]) -> Signature {
        self.sign_hash(&message_hash(message))
    }

    /// Signs typed data, from the two hashes that `typed_hash` takes.
    pub fn sign_typed(&self, domain: &[u8; 32], message: &[u8; 32]) -> Signature {
        self.sign_hash(&typed_hash(domain, message))
    }

    /// Fills in the chain, the nonce, the gas and the fees, signs, and sends.
    /// It gives the transaction's hash, and doesn't wait for it to be mined.
    /// The gas limit, when the call names none, is the node's estimate and a fifth more.
    pub async fn send(&self, provider: &mut Provider, call: &Call) -> Result<[u8; 32], Error> {
        let chain_id = provider.chain_id().await?;
        let nonce = provider.nonce(&self.address).await?;
        let gas_limit = match call.gas {
            Some(limit) => limit,
            None => {
                let asked = Call { from: Some(self.address), to: call.to, value: call.value, data: call.data.clone(), gas: None };
                let estimate = provider.estimate_gas(&asked).await?;
                estimate.saturating_add(estimate / 5)
            }
        };
        let (max_fee, max_priority_fee) = provider.fees().await?;
        let transaction = Transaction {
            chain_id,
            nonce,
            max_priority_fee,
            max_fee,
            gas_limit,
            to: call.to,
            value: call.value,
            data: call.data.clone(),
        };
        let signed = transaction.with_signature(&self.sign_hash(&transaction.signing_hash()));
        provider.send_raw(&signed.raw).await
    }

    /// Sends `value` wei to an account.
    pub async fn transfer(&self, provider: &mut Provider, to: [u8; 20], value: U256) -> Result<[u8; 32], Error> {
        self.send(provider, &Call::to(to, Vec::new()).value(value)).await
    }
}

/// The address that signed `message` as `personal_sign` does, if any did.
pub fn signer_of_message(message: &[u8], signature: &Signature) -> Option<[u8; 20]> {
    Some(secp256k1::address_of(&secp256k1::recover(&message_hash(message), signature)?))
}

/// The hash of an EIP-712 type string, such as `Mail(address to,string contents)`.
pub fn type_hash(definition: &str) -> [u8; 32] {
    keccak256(definition.as_bytes())
}
