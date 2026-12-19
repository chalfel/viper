//! What can go wrong between this process and a node.

use crate::abi;
use crate::hex;

/// An error that the node answered with.
pub struct RpcError {
    pub code: i64,
    pub message: Vec<u8>,
    /// What came with it: the data of a revert, when a call reverted. Often empty.
    pub data: Vec<u8>,
}

impl RpcError {
    /// The reason of a revert made by `require(condition, "reason")` or `revert("reason")`.
    pub fn revert_reason(&self) -> Option<Vec<u8>> {
        if self.data.len() < 4 || &self.data[..4] != &abi::selector("Error(string)")[..] {
            return None;
        }
        let tokens = abi::decode("string", &self.data[4..])?;
        Some(tokens[0].as_bytes()?.to_vec())
    }
}

pub enum Error {
    /// A system call failed, with this negated error number.
    Io(isize),
    /// The node closed the connection before it answered.
    Closed,
    /// The node took too long.
    Timeout,
    /// The node answered with this HTTP status, and no JSON-RPC error.
    Http(u16),
    /// The node sent something that isn't HTTP or JSON-RPC as expected.
    Protocol(&'static str),
    /// The node refused the request.
    Rpc(RpcError),
    /// A transaction was mined, and reverted.
    Reverted([u8; 32]),
}

fn push_decimal(out: &mut Vec<u8>, mut value: u64) {
    let mut digits = [0u8; 20];
    let mut at = 20;
    loop {
        at -= 1;
        digits[at] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    out.extend_from_slice(&digits[at..20]);
}

impl Error {
    /// A short description, for logs.
    pub fn text(&self) -> Vec<u8> {
        match self {
            Error::Io(number) => {
                let mut text = b"system call failed with error ".to_vec();
                push_decimal(&mut text, number.unsigned_abs() as u64);
                text
            }
            Error::Closed => b"the node closed the connection".to_vec(),
            Error::Timeout => b"the node took too long".to_vec(),
            Error::Http(status) => {
                let mut text = b"HTTP status ".to_vec();
                push_decimal(&mut text, *status as u64);
                text
            }
            Error::Protocol(what) => what.as_bytes().to_vec(),
            Error::Rpc(error) => {
                let mut text = b"error ".to_vec();
                if error.code < 0 {
                    text.push(b'-');
                }
                push_decimal(&mut text, error.code.unsigned_abs());
                text.extend_from_slice(b": ");
                text.extend_from_slice(&error.message);
                if let Some(reason) = error.revert_reason() {
                    text.extend_from_slice(b" (");
                    text.extend_from_slice(&reason);
                    text.push(b')');
                }
                text
            }
            Error::Reverted(hash) => {
                let mut text = b"transaction reverted: ".to_vec();
                text.extend_from_slice(&hex::encode(hash));
                text
            }
        }
    }
}
