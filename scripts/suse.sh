#!/bin/bash
# can run a vanilla sles container something like this:
# podman run  -v /root/panhandle/:/root/ -it  --entrypoint /bin/bash -d registry.suse.com/suse/sle15:15.5 
zypper install -y gcc gcc7 vim
zypper update -y
curl https://sh.rustup.rs -sSf | sh -s -- -y
# shellcheck source=/dev/null
source ~/.cargo/env
set -euo pipefail
cd ~/panhandle/panhandle
~/.cargo/bin/rustup toolchain install stable
~/.cargo/bin/rustup toolchain install nightly --component rust-src
~/.cargo/bin/cargo install cargo-generate-rpm bpf-linker
~/.cargo/bin/cargo build --locked --release
strip -s target/release/panhandle
RELEASE=$(grep '^release' panhandle/Cargo.toml | sed 's/release = //; s/"//g')
~/.cargo/bin/cargo generate-rpm --package panhandle -s "release = \"$RELEASE.sle15\"" --output ../rpmbuild/sles/
