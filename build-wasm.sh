#!/bin/sh
set -eu
cd "$(dirname "$0")"
revision=15eb8a37d10edbfc63164f2474f2ebb0bd490917
upstream=.work/primus-fhe
if [ ! -f "$upstream/.limitloom-primus" ]; then
  if [ -e "$upstream" ]; then
    printf '%s\n' "Use an empty $upstream path for a fresh checkout." >&2
    exit 1
  fi
  mkdir -p .work
  checkout=$(mktemp -d .work/upstream.XXXXXX)
  trap 'rm -rf "$checkout"' EXIT HUP INT TERM
  git -C "$checkout" init -q
  git -C "$checkout" fetch --quiet --depth=1 https://github.com/primus-labs/primus-fhe.git "$revision"
  git -C "$checkout" checkout --quiet --detach "$revision"
  patch -d "$checkout" -p1 < primus-transport.patch
  printf '%s\n' "$revision" > "$checkout/.limitloom-primus"
  mv "$checkout" "$upstream"
  trap - EXIT HUP INT TERM
fi
test "$(cat "$upstream/.limitloom-primus")" = "$revision"
export RUSTFLAGS='--cfg getrandom_backend="custom"'
cargo build --locked --release --target wasm32-unknown-unknown "$@"
cp target/wasm32-unknown-unknown/release/limitloom.wasm client.wasm
cargo build --locked --release --target wasm32-unknown-unknown --no-default-features --features evaluator "$@"
cp target/wasm32-unknown-unknown/release/limitloom.wasm evaluator.wasm
