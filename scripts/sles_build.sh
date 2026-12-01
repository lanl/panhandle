#!/bin/bash
# Build the SLES 15 x86_64 RPM on a SLES build host from a checkout of this repo.
# Builds with the committed Cargo.lock; update dependencies with scripts/update.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
OUT="$PROJECT_ROOT/rpmbuild/sles"
TARGET=x86_64-unknown-linux-gnu
RELEASE=$(grep '^release' "$PROJECT_ROOT/panhandle/panhandle/Cargo.toml" | sed 's/release = //; s/"//g')

cd "$PROJECT_ROOT/panhandle"
mkdir -p "$OUT"
rm -f "$OUT"/panhandle*.rpm
rustup target add "$TARGET"
cargo build --locked --target="$TARGET" --bin panhandle --release --all-features
strip -s "target/$TARGET/release/panhandle"
cargo generate-rpm --arch x86_64 --package panhandle --target "$TARGET" \
    -s "release = \"$RELEASE.sle15\"" --output "$OUT/"
ls -l "$OUT"/panhandle*.rpm
