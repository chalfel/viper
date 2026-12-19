//! A node, spoken to with JSON-RPC over HTTP.

use std::time::Duration;

use coil::Handle;

use crate::error::{Error, RpcError};
use crate::hex;
use crate::http::{Connection, Endpoint};
use crate::json::{self, Value};
use crate::u256::U256;

/// A call to make or to send: what `eth_call`, `eth_estimateGas` and a
/// transaction have in common.
pub struct Call {
    pub from: Option<[u8; 20]>,
    /// `None` creates a contract from `data`.
    pub to: Option<[u8; 20]>,
    pub value: U256,
    pub data: Vec<u8>,
    /// The gas limit. `None` has the node estimate it.
    pub gas: Option<u64>,
}

impl Call {
    pub fn to(address: [u8; 20], data: Vec<u8>) -> Call {
        Call { from: None, to: Some(address), value: U256::ZERO, data, gas: None }
    }

    /// A contract creation, from its init code.
    pub fn create(code: Vec<u8>) -> Call {
        Call { from: None, to: None, value: U256::ZERO, data: code, gas: None }
    }

    pub fn from(mut self, address: [u8; 20]) -> Call {
        self.from = Some(address);
        self
    }

    pub fn value(mut self, value: U256) -> Call {
        self.value = value;
        self
    }

    pub fn gas(mut self, limit: u64) -> Call {
        self.gas = Some(limit);
        self
    }

    fn push_json(&self, out: &mut Vec<u8>) {
        out.push(b'{');
        if let Some(from) = &self.from {
            out.extend_from_slice(b"\"from\":\"");
            out.extend_from_slice(&hex::encode(from));
            out.extend_from_slice(b"\",");
        }
        if let Some(to) = &self.to {
            out.extend_from_slice(b"\"to\":\"");
            out.extend_from_slice(&hex::encode(to));
            out.extend_from_slice(b"\",");
        }
        if let Some(gas) = self.gas {
            out.extend_from_slice(b"\"gas\":\"");
            out.extend_from_slice(&U256::from_u64(gas).to_hex());
            out.extend_from_slice(b"\",");
        }
        out.extend_from_slice(b"\"value\":\"");
        out.extend_from_slice(&self.value.to_hex());
        out.extend_from_slice(b"\",\"data\":\"");
        out.extend_from_slice(&hex::encode(&self.data));
        out.extend_from_slice(b"\"}");
    }
}

/// An event that a contract emitted.
pub struct Log {
    pub address: [u8; 20],
    /// The first is the hash of the event's signature, unless it is anonymous.
    pub topics: Vec<[u8; 32]>,
    pub data: Vec<u8>,
    pub block: u64,
    pub transaction: [u8; 32],
}

/// What became of a mined transaction.
pub struct Receipt {
    pub hash: [u8; 32],
    /// `false` if it reverted.
    pub succeeded: bool,
    pub block: u64,
    pub gas_used: u64,
    /// What a unit of gas cost in the end.
    pub gas_price: U256,
    /// The contract that it created, if it created one.
    pub contract: Option<[u8; 20]>,
    pub logs: Vec<Log>,
}

/// Which logs to ask for.
pub struct Filter {
    pub address: Option<[u8; 20]>,
    /// By position: `None` takes any topic there.
    pub topics: Vec<Option<[u8; 32]>>,
    pub from_block: u64,
    /// `None` goes up to the latest block.
    pub to_block: Option<u64>,
}

pub struct Provider {
    handle: Handle,
    endpoint: Endpoint,
    connection: Option<Connection>,
    next_id: u64,
    timeout: Duration,
    chain_id: Option<u64>,
}

fn quantity(value: &Value) -> Result<U256, Error> {
    match value.as_text() {
        Some(text) => match U256::from_hex(text) {
            Some(number) => Ok(number),
            None => Err(Error::Protocol("the node sent a quantity that isn't one")),
        },
        None => Err(Error::Protocol("the node sent no quantity where one belongs")),
    }
}

fn small(value: &Value) -> Result<u64, Error> {
    match quantity(value)?.as_u64() {
        Some(number) => Ok(number),
        None => Err(Error::Protocol("the node sent a number that is too large")),
    }
}

fn bytes(value: &Value) -> Result<Vec<u8>, Error> {
    match value.as_text() {
        Some(text) if text.len() % 2 == 0 => match hex::decode(text) {
            Some(bytes) => Ok(bytes),
            None => Err(Error::Protocol("the node sent bytes that aren't hexadecimal")),
        },
        _ => Err(Error::Protocol("the node sent no bytes where they belong")),
    }
}

fn fixed<const N: usize>(value: &Value) -> Result<[u8; N], Error> {
    match value.as_text() {
        Some(text) => match hex::decode_fixed::<N>(text) {
            Some(bytes) => Ok(bytes),
            None => Err(Error::Protocol("the node sent a hash or an address of the wrong length")),
        },
        None => Err(Error::Protocol("the node sent no hash or address where one belongs")),
    }
}

fn member<'a>(value: &'a Value, name: &str) -> Result<&'a Value, Error> {
    match value.get(name) {
        Some(member) => Ok(member),
        None => Err(Error::Protocol("the node's answer lacks a field")),
    }
}

fn log(value: &Value) -> Result<Log, Error> {
    let mut topics = Vec::new();
    if let Some(items) = member(value, "topics")?.as_array() {
        for item in items {
            topics.push(fixed::<32>(item)?);
        }
    }
    let block = match value.get("blockNumber") {
        Some(number) if !number.is_null() => small(number)?,
        _ => 0,
    };
    let transaction = match value.get("transactionHash") {
        Some(hash) if !hash.is_null() => fixed::<32>(hash)?,
        _ => [0u8; 32],
    };
    Ok(Log { address: fixed::<20>(member(value, "address")?)?, topics, data: bytes(member(value, "data")?)?, block, transaction })
}

fn push_quoted(out: &mut Vec<u8>, text: &[u8]) {
    out.push(b'"');
    out.extend_from_slice(text);
    out.push(b'"');
}

impl Provider {
    /// For the node at `url`, such as `http://127.0.0.1:8545`. Nothing is
    /// sent until the first request. `None` if the URL isn't one that
    /// `Endpoint::parse` takes.
    pub fn new(handle: &Handle, url: &str) -> Option<Provider> {
        Some(Provider {
            handle: handle.clone(),
            endpoint: Endpoint::parse(url)?,
            connection: None,
            next_id: 1,
            timeout: Duration::from_secs(30),
            chain_id: None,
        })
    }

    /// How long one request may take. The default is 30 seconds.
    pub fn timeout(mut self, duration: Duration) -> Provider {
        self.timeout = duration;
        self
    }

    async fn post(&mut self, body: &[u8]) -> Result<(u16, Vec<u8>), Error> {
        let mut is_retry = false;
        loop {
            let (mut connection, is_fresh) = match self.connection.take() {
                Some(connection) => (connection, false),
                None => (Connection::open(&self.handle, &self.endpoint).await?, true),
            };
            match connection.post(&self.endpoint, body).await {
                Ok(answer) => {
                    if connection.is_reusable {
                        self.connection = Some(connection);
                    }
                    return Ok(answer);
                }
                // A kept connection that the node closed in the meantime says
                // nothing about the node: the request goes again on a new one.
                Err(Error::Closed) | Err(Error::Io(_)) if !is_fresh && !is_retry && !connection.has_answered => {
                    is_retry = true;
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Any method of the node. `parameters` is their JSON array, such as
    /// `["0x1", true]`, and the answer is the `result` of the node's.
    pub async fn request(&mut self, method: &str, parameters: &[u8]) -> Result<Value, Error> {
        let mut body = Vec::with_capacity(64 + method.len() + parameters.len());
        body.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":");
        body.extend_from_slice(&U256::from_u64(self.next_id).to_decimal());
        self.next_id += 1;
        body.extend_from_slice(b",\"method\":");
        json::push_string(&mut body, method.as_bytes());
        body.extend_from_slice(b",\"params\":");
        body.extend_from_slice(parameters);
        body.push(b'}');

        let handle = self.handle.clone();
        let timeout = self.timeout;
        let (status, answer) = match handle.timeout(timeout, self.post(&body)).await {
            Some(result) => result?,
            None => {
                // The connection is in the middle of an answer, so it goes.
                self.connection = None;
                return Err(Error::Timeout);
            }
        };
        let Some(answer) = json::parse(&answer) else {
            if status < 200 || status >= 300 {
                return Err(Error::Http(status));
            }
            return Err(Error::Protocol("the node's answer isn't JSON"));
        };
        if let Some(error) = answer.get("error") {
            if !error.is_null() {
                let code = match error.get("code") {
                    Some(code) => code.as_i64().unwrap_or(0),
                    None => 0,
                };
                let message = match error.get("message") {
                    Some(Value::Text(text)) => text.clone(),
                    _ => Vec::new(),
                };
                let data = match error.get("data") {
                    Some(Value::Text(text)) => hex::decode(text).unwrap_or(Vec::new()),
                    _ => Vec::new(),
                };
                return Err(Error::Rpc(RpcError { code, message, data }));
            }
        }
        if status < 200 || status >= 300 {
            return Err(Error::Http(status));
        }
        match answer.take("result") {
            Some(result) => Ok(result),
            None => Err(Error::Protocol("the node's answer has no result")),
        }
    }

    /// The chain's id, which is asked for once and then remembered.
    pub async fn chain_id(&mut self) -> Result<u64, Error> {
        if let Some(id) = self.chain_id {
            return Ok(id);
        }
        let id = small(&self.request("eth_chainId", b"[]").await?)?;
        self.chain_id = Some(id);
        Ok(id)
    }

    /// The number of the latest block.
    pub async fn block_number(&mut self) -> Result<u64, Error> {
        small(&self.request("eth_blockNumber", b"[]").await?)
    }

    pub async fn gas_price(&mut self) -> Result<U256, Error> {
        quantity(&self.request("eth_gasPrice", b"[]").await?)
    }

    /// The fees for a transaction to send now: the most to pay per unit of
    /// gas, and the tip within it. The first is twice the latest base fee
    /// plus the tip, which leaves room for the base fee to rise for a few blocks.
    pub async fn fees(&mut self) -> Result<(U256, U256), Error> {
        let block = self.request("eth_getBlockByNumber", b"[\"latest\",false]").await?;
        let base = match block.get("baseFeePerGas") {
            Some(fee) if !fee.is_null() => quantity(fee)?,
            _ => return Err(Error::Protocol("the chain has no base fee: it wants a LegacyTransaction")),
        };
        let tip = match self.request("eth_maxPriorityFeePerGas", b"[]").await {
            Ok(tip) => quantity(&tip)?,
            // Not every node has the method. One gwei is a common default.
            Err(Error::Rpc(_)) => U256::from_u64(1_000_000_000),
            Err(error) => return Err(error),
        };
        let most = base.checked_add(&base).and_then(|twice| twice.checked_add(&tip));
        match most {
            Some(most) => Ok((most, tip)),
            None => Err(Error::Protocol("the node sent fees that are too large")),
        }
    }

    fn address_and_block(address: &[u8; 20], block: &[u8]) -> Vec<u8> {
        let mut parameters = b"[".to_vec();
        push_quoted(&mut parameters, &hex::encode(address));
        parameters.push(b',');
        push_quoted(&mut parameters, block);
        parameters.push(b']');
        parameters
    }

    /// The balance of an account, in wei.
    pub async fn balance(&mut self, address: &[u8; 20]) -> Result<U256, Error> {
        quantity(&self.request("eth_getBalance", &Provider::address_and_block(address, b"latest")).await?)
    }

    /// The nonce for the account's next transaction, counting those that wait to be mined.
    pub async fn nonce(&mut self, address: &[u8; 20]) -> Result<u64, Error> {
        small(&self.request("eth_getTransactionCount", &Provider::address_and_block(address, b"pending")).await?)
    }

    /// The code of a contract, which is empty for an account without one.
    pub async fn code(&mut self, address: &[u8; 20]) -> Result<Vec<u8>, Error> {
        bytes(&self.request("eth_getCode", &Provider::address_and_block(address, b"latest")).await?)
    }

    /// One slot of a contract's storage.
    pub async fn storage(&mut self, address: &[u8; 20], slot: &U256) -> Result<U256, Error> {
        let mut parameters = b"[".to_vec();
        push_quoted(&mut parameters, &hex::encode(address));
        parameters.push(b',');
        push_quoted(&mut parameters, &slot.to_hex());
        parameters.extend_from_slice(b",\"latest\"]");
        match U256::from_be_slice(&bytes(&self.request("eth_getStorageAt", &parameters).await?)?) {
            Some(value) => Ok(value),
            None => Err(Error::Protocol("the node sent a storage slot of more than 32 bytes")),
        }
    }

    /// Runs a call on the latest block without sending anything, and gives what it returned.
    pub async fn call(&mut self, call: &Call) -> Result<Vec<u8>, Error> {
        let mut parameters = b"[".to_vec();
        call.push_json(&mut parameters);
        parameters.extend_from_slice(b",\"latest\"]");
        bytes(&self.request("eth_call", &parameters).await?)
    }

    /// How much gas the call would use, as the node reckons it.
    pub async fn estimate_gas(&mut self, call: &Call) -> Result<u64, Error> {
        let mut parameters = b"[".to_vec();
        call.push_json(&mut parameters);
        parameters.push(b']');
        small(&self.request("eth_estimateGas", &parameters).await?)
    }

    /// Hands a signed transaction to the node, and gives its hash.
    pub async fn send_raw(&mut self, raw: &[u8]) -> Result<[u8; 32], Error> {
        let mut parameters = b"[".to_vec();
        push_quoted(&mut parameters, &hex::encode(raw));
        parameters.push(b']');
        fixed::<32>(&self.request("eth_sendRawTransaction", &parameters).await?)
    }

    /// The receipt of a transaction, or `None` while it hasn't been mined.
    pub async fn receipt(&mut self, hash: &[u8; 32]) -> Result<Option<Receipt>, Error> {
        let mut parameters = b"[".to_vec();
        push_quoted(&mut parameters, &hex::encode(hash));
        parameters.push(b']');
        let answer = self.request("eth_getTransactionReceipt", &parameters).await?;
        if answer.is_null() {
            return Ok(None);
        }
        let mut logs = Vec::new();
        if let Some(items) = member(&answer, "logs")?.as_array() {
            for item in items {
                logs.push(log(item)?);
            }
        }
        let contract = match answer.get("contractAddress") {
            Some(address) if !address.is_null() => Some(fixed::<20>(address)?),
            _ => None,
        };
        let gas_price = match answer.get("effectiveGasPrice") {
            Some(price) if !price.is_null() => quantity(price)?,
            _ => U256::ZERO,
        };
        Ok(Some(Receipt {
            hash: *hash,
            succeeded: small(member(&answer, "status")?)? == 1,
            block: small(member(&answer, "blockNumber")?)?,
            gas_used: small(member(&answer, "gasUsed")?)?,
            gas_price,
            contract,
            logs,
        }))
    }

    /// Waits until the transaction is mined, asking again after a pause that
    /// grows up to a second. `Timeout` if `limit` passes first.
    pub async fn wait(&mut self, hash: &[u8; 32], limit: Duration) -> Result<Receipt, Error> {
        let mut pause = Duration::from_millis(20);
        let mut waited = Duration::from_millis(0);
        loop {
            if let Some(receipt) = self.receipt(hash).await? {
                return Ok(receipt);
            }
            if waited >= limit {
                return Err(Error::Timeout);
            }
            self.handle.sleep(pause).await;
            waited += pause;
            if pause < Duration::from_secs(1) {
                pause *= 2;
            }
        }
    }

    /// The logs that match the filter.
    pub async fn logs(&mut self, filter: &Filter) -> Result<Vec<Log>, Error> {
        let mut parameters = b"[{\"fromBlock\":".to_vec();
        push_quoted(&mut parameters, &U256::from_u64(filter.from_block).to_hex());
        parameters.extend_from_slice(b",\"toBlock\":");
        match filter.to_block {
            Some(block) => push_quoted(&mut parameters, &U256::from_u64(block).to_hex()),
            None => push_quoted(&mut parameters, b"latest"),
        }
        if let Some(address) = &filter.address {
            parameters.extend_from_slice(b",\"address\":");
            push_quoted(&mut parameters, &hex::encode(address));
        }
        parameters.extend_from_slice(b",\"topics\":[");
        let mut is_first = true;
        for topic in &filter.topics {
            if !is_first {
                parameters.push(b',');
            }
            is_first = false;
            match topic {
                Some(topic) => push_quoted(&mut parameters, &hex::encode(topic)),
                None => parameters.extend_from_slice(b"null"),
            }
        }
        parameters.extend_from_slice(b"]}]");
        let answer = self.request("eth_getLogs", &parameters).await?;
        let mut logs = Vec::new();
        if let Some(items) = answer.as_array() {
            for item in items {
                logs.push(log(item)?);
            }
        }
        Ok(logs)
    }
}
