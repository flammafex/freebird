#!/bin/sh
# Builds the browser module into pkg/, which is gitignored and must never be committed.
# Requires wasm-pack (https://rustwasm.github.io/wasm-pack/installer/).
set -eu
cd "$(dirname "$0")"
wasm-pack build --release --target web
