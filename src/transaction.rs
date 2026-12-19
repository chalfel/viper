//! Transactions: what gets signed, and the bytes that a node takes.

use crate::keccak::keccak256;
use crate::rlp;
use crate::secp256k1::{self, Signature};
use crate::u256::U256;

/// A signed transaction, ready for `eth_sendRawTransaction`.
pub struct Signed {
    pub raw: Vec<u8>,
    /// The transaction's hash, by which the chain knows it.
    pub hash: [u8; 32],
}

/// A transaction with the fees of EIP-1559: type 2, what chains take today.
pub struct Transaction {
    pub chain_id: u64,
    pub nonce: u64,
    /// The tip for whoever includes it, per unit of gas.
    pub max_priority_fee: U256,
    /// The most that a unit of gas may cost, tip and base fee together.
    pub max_fee: U256,
    pub gas_limit: u64,
    /// The account or contract called. `None` creates a contract from `data`.
    pub to: Option<[u8; 20]>,
    pub value: U256,
    pub data: Vec<u8>,
}

fn push_to(out: &mut Vec<u8>, to: &Option<[u8; 20]>) {
    match to {
        Some(address) => rlp::bytes(out, address),
        None => rlp::bytes(out, &[]),
    }
}

impl Transaction {
    fn fields(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128 + self.data.len());
        rlp::u64(&mut out, self.chain_id);
        rlp::u64(&mut out, self.nonce);
        rlp::uint(&mut out, &self.max_priority_fee);
        rlp::uint(&mut out, &self.max_fee);
        rlp::u64(&mut out, self.gas_limit);
        push_to(&mut out, &self.to);
        rlp::uint(&mut out, &self.value);
        rlp::bytes(&mut out, &self.data);
        // The access list, which is left empty.
        rlp::list(&mut out, &[]);
        out
    }

    /// The hash that the sender signs.
    pub fn signing_hash(&self) -> [u8; 32] {
        let mut out = vec![2u8];
        rlp::list(&mut out, &self.fields());
        keccak256(&out)
    }

    /// The transaction with a signature made elsewhere, such as by a hardware key.
    pub fn with_signature(&self, signature: &Signature) -> Signed {
        let mut fields = self.fields();
        rlp::u64(&mut fields, signature.recovery as u64);
        rlp::uint(&mut fields, &signature.r);
        rlp::uint(&mut fields, &signature.s);
        let mut raw = vec![2u8];
        rlp::list(&mut raw, &fields);
        let hash = keccak256(&raw);
        Signed { raw, hash }
    }

    /// `None` if `key` isn't a valid secret key.
    pub fn sign(&self, key: &[u8; 32]) -> Option<Signed> {
        Some(self.with_signature(&secp256k1::sign(&self.signing_hash(), key)?))
    }
}

/// A transaction of the first kind, with one gas price, tied to its chain as
/// EIP-155 says. Some chains still take no other.
pub struct LegacyTransaction {
    pub chain_id: u64,
    pub nonce: u64,
    pub gas_price: U256,
    pub gas_limit: u64,
    pub to: Option<[u8; 20]>,
    pub value: U256,
    pub data: Vec<u8>,
}

impl LegacyTransaction {
    fn fields(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128 + self.data.len());
        rlp::u64(&mut out, self.nonce);
        rlp::uint(&mut out, &self.gas_price);
        rlp::u64(&mut out, self.gas_limit);
        push_to(&mut out, &self.to);
        rlp::uint(&mut out, &self.value);
        rlp::bytes(&mut out, &self.data);
        out
    }

    pub fn signing_hash(&self) -> [u8; 32] {
        let mut fields = self.fields();
        rlp::u64(&mut fields, self.chain_id);
        rlp::u64(&mut fields, 0);
        rlp::u64(&mut fields, 0);
        let mut out = Vec::new();
        rlp::list(&mut out, &fields);
        keccak256(&out)
    }

    pub fn with_signature(&self, signature: &Signature) -> Signed {
        let mut fields = self.fields();
        // v = recovery + 35 + 2 * chain id, which can pass 64 bits on chains with huge ids.
        let v = U256::from_u128(signature.recovery as u128 + 35 + 2 * self.chain_id as u128);
        rlp::uint(&mut fields, &v);
        rlp::uint(&mut fields, &signature.r);
        rlp::uint(&mut fields, &signature.s);
        let mut raw = Vec::new();
        rlp::list(&mut raw, &fields);
        let hash = keccak256(&raw);
        Signed { raw, hash }
    }

    pub fn sign(&self, key: &[u8; 32]) -> Option<Signed> {
        Some(self.with_signature(&secp256k1::sign(&self.signing_hash(), key)?))
    }
}

/// Where a contract lands when `sender` creates it with the transaction of `nonce`.
pub fn create_address(sender: &[u8; 20], nonce: u64) -> [u8; 20] {
    let mut fields = Vec::new();
    rlp::bytes(&mut fields, sender);
    rlp::u64(&mut fields, nonce);
    let mut out = Vec::new();
    rlp::list(&mut out, &fields);
    last_twenty(&keccak256(&out))
}

/// Where `CREATE2` puts a contract, from the deployer, a salt and the hash of the init code.
pub fn create2_address(deployer: &[u8; 20], salt: &[u8; 32], code_hash: &[u8; 32]) -> [u8; 20] {
    let mut out = vec![0xffu8];
    out.extend_from_slice(deployer);
    out.extend_from_slice(salt);
    out.extend_from_slice(code_hash);
    last_twenty(&keccak256(&out))
}

fn last_twenty(hash: &[u8; 32]) -> [u8; 20] {
    let mut out = [0u8; 20];
    let mut i = 0;
    while i < 20 {
        out[i] = hash[12 + i];
        i += 1;
    }
    out
}
