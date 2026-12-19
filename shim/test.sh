#!/bin/bash
# Runs the unit tests, then examples/smoke against a real node.
# With VIPER_NODE=external it expects one at VIPER_RPC, or at
# http://127.0.0.1:8545, with anvil's accounts; otherwise it starts anvil with Docker.
set -euo pipefail
cd "$(dirname "$0")/.."
out=build/shim
./shim/build.sh "$out"
rustc --edition 2024 -C opt-level=2 --test --crate-name viper --extern coil="$out/libcoil.rlib" \
    src/lib.rs -o "$out/unit"
"$out/unit" --quiet

if [ "${VIPER_NODE:-docker}" = docker ]; then
  docker rm -f viper-test-anvil > /dev/null 2>&1 || true
  docker run -d --rm --name viper-test-anvil -p 127.0.0.1:8545:8545 --entrypoint anvil \
      "${VIPER_IMAGE:-ghcr.io/foundry-rs/foundry:stable}" --host 0.0.0.0 > /dev/null
  trap 'docker rm -f viper-test-anvil > /dev/null 2>&1' EXIT
  for _ in $(seq 1 60); do
    docker logs viper-test-anvil 2>&1 | grep -q 'Listening on' && break
    sleep 0.25
  done
fi
"$out/smoke"
