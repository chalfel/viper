#!/bin/bash
# Builds and runs the same work as examples/bench with other libraries.
# A node must be on 127.0.0.1:8545: anvil, from Foundry. It needs cargo, node and go.
cd "$(dirname "$0")"
(cd alloy && cargo build --release 2>&1 | grep -E "^(error|warning: unused)" -A12 | head -60; echo "## alloy $(grep -A1 'name = "alloy"' Cargo.lock | tail -1)"; ./target/release/bench-alloy)
(cd js && npm install --silent 2>&1 | tail -3; echo "## viem $(node -p "require('./node_modules/viem/package.json').version") node $(node --version)"; node viem.mjs 2>&1 | tail -12; echo "## ethers $(node -p "require('./node_modules/ethers/package.json').version")"; node ethers.mjs 2>&1 | tail -12)
(cd go && go mod tidy 2>&1 | tail -3; go build -o bench-go . 2>&1 | head -20; echo "## go-ethereum $(grep go-ethereum go.mod | head -1)"; ./bench-go)
