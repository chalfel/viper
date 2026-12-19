# viper

An EVM framework for [Rattle](https://github.com/anthropics/rattle): keys and signatures, the
contract ABI, transactions, and a JSON-RPC client, on the [coil](https://github.com/chalfel/coil)
runtime. It is to Rattle what ethers, viem or alloy are to their languages, in a small first cut.

Rattle checks that the whole of it is memory safe, the hashing and the curve arithmetic included,
and CI checks those proofs on every commit.

**Alpha.** The API still changes. Read [what isn't there yet](#what-isnt-there-yet) before you
trust it with a key that holds anything.

```rust
use coil::{Handle, Runtime};
use viper::{Contract, Provider, Token, U256, Wallet, address, ether};

async fn run(handle: Handle) -> Result<(), viper::Error> {
    let mut provider = Provider::new(&handle, "http://127.0.0.1:8545").unwrap();
    let wallet = Wallet::from_hex("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80").unwrap();
    let friend = address::parse("0x70997970C51812dc3A010C7d01b50e0d17dc79C8").unwrap();

    // Move ether: the chain id, the nonce, the gas and the fees are filled in.
    let hash = wallet.transfer(&mut provider, friend, ether(b"1.5").unwrap()).await?;
    let receipt = provider.wait(&hash, std::time::Duration::from_secs(30)).await?;
    println!("mined in block {}", receipt.block);

    // Read a contract, and write to it.
    let token = Contract::at(address::parse("0x5FbDB2315678afecb367f032d93F642f64180aa3").unwrap());
    let balance = token.call(&mut provider, "balanceOf(address)", &[Token::Address(friend)], "uint256").await?;
    println!("{}", String::from_utf8_lossy(&balance[0].as_uint().unwrap().format_units(18)));
    token
        .send_and_wait(&mut provider, &wallet, "transfer(address,uint256)", &[Token::Address(friend), Token::uint(250)], U256::ZERO)
        .await?;
    Ok(())
}

fn main() {
    let runtime = Runtime::new().unwrap();
    let handle = runtime.handle();
    let _ = runtime.block_on(run(handle));
}
```

## What is in it

| | |
| --- | --- |
| `Wallet` | A secret key: its address, `sign_hash`, `sign_message` (EIP-191), `sign_typed` (EIP-712, from the two hashes), and `send`, which fills in a transaction, signs it and hands it to the node. |
| `Provider` | A node over JSON-RPC: `chain_id`, `block_number`, `balance`, `nonce`, `code`, `storage`, `fees`, `call`, `estimate_gas`, `send_raw`, `receipt`, `wait`, `logs`, and `request` for any other method. One connection, kept open. |
| `Contract` | `deploy`, `call`, `send`, `send_and_wait` and `events`, from signatures such as `transfer(address,uint256)`. |
| `abi` | `encode`, `decode`, `call`, `selector` and `topic`, for every type: numbers, addresses, `bytesN`, `bytes`, `string`, arrays, fixed arrays and tuples, nested as deep as 16. |
| `Transaction`, `LegacyTransaction` | EIP-1559 and EIP-155 transactions: `signing_hash`, `sign`, and `with_signature` for a signature made elsewhere. |
| `secp256k1` | `sign` (the nonce of RFC 6979, low `s`), `recover`, `verify`, `public_key`, `address_of`. |
| `U256` | The EVM's word: checked arithmetic, decimal and hex, `parse_units` and `format_units`, `ether` and `gwei`. |
| `keccak256`, `rlp`, `json`, `hex`, `address` | The pieces under the rest, each usable alone. `address::parse` checks the EIP-55 checksum. |

A revert comes back as `Error::Rpc`, and `revert_reason()` reads the text of a `require`.

## Use it

In `MODULE.bazel`, beside a checkout of Rattle with its compiler built:

```python
bazel_dep(name = "viper")
git_override(
    module_name = "viper",
    remote = "https://github.com/chalfel/viper.git",
    commit = "<a commit of this repository>",
)
bazel_dep(name = "coil")
git_override(
    module_name = "coil",
    remote = "https://github.com/chalfel/coil.git",
    commit = "<the commit that viper's MODULE.bazel names>",
)
```

and `"@viper"` and `"@coil"` in the `deps` of a `rattle_binary`.

## Test it

```sh
bazel test //:viper_test     # 41 unit tests, with every proof checked
./shim/test.sh               # the same under rustc, then examples/smoke against anvil in Docker
```

The expected values of the unit tests that no standard gives come from Foundry's `cast`, an
independent implementation: signatures, signed transactions, ABI encodings, contract addresses.
`examples/smoke` runs against a real node: it moves ether, deploys the token of
`examples/smoke/Token.sol`, calls it with dynamic types both ways, reads its events, and checks
the failures, a revert reason among them.

CI runs both, and the second with the executable that Rattle built. The proofs job uses the
[rattlec](https://github.com/chalfel/rattlec) image.

## How fast it is

Operations per second on one core of an i7-14700F, Linux, each library doing the same work
(`examples/bench` here, `bench/` for the others). viper's column is the executable that Rattle
built, with its proofs checked.

| | viper | alloy 1.8 (Rust) | go-ethereum 1.16 | viem 2.58 (Node 26) | ethers 6.18 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Sign an EIP-1559 transaction | 35,100 | 26,500 | **63,000** | 6,500 | 5,100 |
| Recover a signer | 16,500 | 10,400 | **47,200** | 1,300 | 1,200 |
| keccak256, 32 bytes | 3.45 M | **5.55 M** | 4.36 M | 0.22 M | 0.20 M |
| keccak256, 1 KiB | 366 k | **727 k** | 616 k | 29 k | 28 k |
| Encode `transfer(address,uint256)` | 3.07 M | **116 M** | 3.80 M | 1.69 M | 37 k |
| Decode `(uint256[], string)`, ten numbers | 6.60 M | **30.4 M** | 1.27 M | 386 k | 19 k |
| `eth_blockNumber` against anvil, one connection | **63,200** | 56,700 | 38,200 | 11,700 | 900 |

Read it with these in mind:

- go-ethereum signs with libsecp256k1, which is C and assembly, and constant time. viper's signing
  is neither: it is plain Rattle, and [not constant time](#what-isnt-there-yet). alloy's is k256, pure Rust and constant time.
- alloy encodes a call from types known when it compiles; viper and the rest read a signature
  string on every call.
- The last row measures the client and anvil together, on loopback: it shows what a client adds,
  not what a network costs. ethers' provider is set to send each request alone.
- One run each, about a second per row. Run `examples/bench` and `bench/run.sh` to get your own.

## What isn't there yet

- **No TLS, and no names.** A node is `http://` and an IPv4 address or `localhost`. That means a
  local node, or a proxy in front of a hosted one. TLS and DNS belong in coil, and are tracked there.
- **The signing isn't constant time.** It uses a table of the generator's multiples and windows of four bits. Its timing depends on the key, so don't sign where an
  attacker can measure it. The proofs are of memory safety: they say nothing about timing, and
  nothing about the mathematics being right, which the tests against `cast` and anvil cover.
- **Transactions:** no access lists, no blobs (EIP-4844), no EIP-7702.
- **No subscriptions:** there is no WebSocket, so new blocks and logs are polled.
- **No bindings from a JSON ABI:** calls are written from signatures.
- **No mnemonics, no keystore files, no hardware keys.** `with_signature` takes a signature from wherever.
- **One connection per `Provider`, one request at a time.** Give each task its own.

## License

Apache-2.0.
