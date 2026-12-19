#!/bin/bash
# Builds the library and its examples with rustc, over coil's libc shim.
# This is for testing the logic on Linux; the real build is Rattle's. It needs
# a checkout of https://github.com/chalfel/coil, which is ../coil unless COIL
# says otherwise.
set -euo pipefail
cd "$(dirname "$0")/.."
out=${1:-build/shim}
coil=${COIL:-../coil}
"$coil/shim/build.sh" > /dev/null
rm -rf "$out" && mkdir -p "$out"
cp "$coil/build/shim/libcoil.rlib" "$out/"
rustc --edition 2024 -C opt-level=3 --crate-type rlib --crate-name viper --extern coil="$out/libcoil.rlib" \
    src/lib.rs -o "$out/libviper.rlib"
for example in examples/*/; do
  name=$(basename "$example")
  rustc --edition 2024 -C opt-level=3 --extern viper="$out/libviper.rlib" --extern coil="$out/libcoil.rlib" \
      -L "$out" "$example/src/main.rs" -o "$out/$name"
done
