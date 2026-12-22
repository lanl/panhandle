# panhandle

## How to set up Development Environment

### Rust Toolchain (Required)

1. Stable rust toolchains: `rustup toolchain install stable`
2. bpf-linker (using pre-built binary):
   - Option 1: `cargo install cargo-binstall && cargo binstall bpf-linker` (recommended)
   - Option 2: Manual download from GitHub releases (if cargo-binstall unavailable)
3. Nightly rust toolchains:
   `rustup toolchain install nightly --component rust-src`
4. Optional: (if cross-compiling) rustup target:
   `rustup target add ${ARCH}-unknown-linux-musl`
5. Optional: (if cross-compiling) LLVM: (e.g.) `brew install llvm` (on macOS)
6. Optional: (if cross-compiling) C toolchain: (e.g.)
   [`brew install filosottile/musl-cross/musl-cross`](https://github.com/FiloSottile/homebrew-musl-cross) (on macOS)
7. Sudo for your user is required.

### Development Tools (Optional)

```bash
# From the panhandle directory
cargo install cargo-audit cargo-outdated cargo-machete cargo-deny cargo-sbom cargo-docs-rs cargo-tarpaulin

# Or run the automated install script from repo root:
./scripts/rust_install.sh
```

### Node.js Tooling (Required for Linting)

```bash
# From the repository root
npm install

# This installs:
# - markdownlint-cli (markdown linting)
# - jsonlint (JSON linting)
# yamllint is installed via pip: pip3 install --user yamllint
```

## Build & Run

Use `cargo build`, `cargo check`, etc. as normal. Run your program with:

```shell
cargo build --release && sudo ./target/release/panhandle
```

Cargo build scripts are used to automatically build the eBPF bytecode
correctly and include it in the program.

## Development Scripts

```bash
# From the repository root

# Run all linting and tests (recommended before commits)
./scripts/lint

# Update all dependencies and regenerate SBOM
./scripts/update

# Check for unused/duplicate dependencies
./scripts/check-deps

# Verify every CLI/config option actually works against a real kernel (requires
# sudo; CI only runs this on an opt-in self-hosted eBPF runner). Run before a release.
./scripts/verify-functionality

# Check that the committed SBOM matches the locked Rust dependencies
./scripts/check-sbom

# Run tests with code coverage
cd panhandle && cargo tarpaulin --all-features --workspace --exclude panhandle-ebpf --out Html --output-dir coverage

# Generate and open documentation
cd panhandle && cargo doc --open

# Or use cargo-docs-rs to view docs.rs style docs locally
cargo docs-rs

# Install git hooks for automatic pre-commit/pre-push checks
./scripts/install-hooks

# Prepare a release branch (version bump, changelog, man page, SBOM, build)
./scripts/release <version>         # e.g. 1.0.28
# After its PR is merged, tag the release commit on main
./scripts/release --tag <version>
```

## Cross-compiling on macOS

Cross compilation should work on both Intel and Apple Silicon Macs.

```shell
CC=${ARCH}-linux-musl-gcc cargo build --package panhandle --release \
  --target=${ARCH}-unknown-linux-musl \
  --config=target.${ARCH}-unknown-linux-musl.linker=\"${ARCH}-linux-musl-gcc\"
```

The cross-compiled program
`target/${ARCH}-unknown-linux-musl/release/panhandle` can be copied to a
Linux server or VM and run there.

## Limitations

The minimum kernel version supported is **5.8**, per the
[`RingBuf`](https://docs.rs/aya/latest/aya/maps/ring_buf/struct.RingBuf.html)
map type every build of panhandle loads unconditionally (used for every
event-producing probe: execve, shell, and socket events). Some individual
features need more:

- `--syscalls`/`--comm-allow`/`--comm-deny`/`--block-paths` (system-wide LSM
  blocking): kernel 5.7+ for `--syscalls execve`
  ([`Lsm`](https://docs.rs/aya/latest/aya/programs/lsm/struct.Lsm.html)),
  5.10+ for `open`/`openat`/`creat` (`bpf_d_path`).
- `--cgroup` (cgroup-scoped LSM blocking): kernel 6.0+
  ([`LsmCgroup`](https://docs.rs/aya/latest/aya/programs/lsm_cgroup/struct.LsmCgroup.html)).
- `--socket` (fentry/fexit programs): kernel 5.8+, and
  `CONFIG_DEBUG_INFO_BTF=y`.
- `--bound` (fentry/fexit programs): kernel 5.5+, and
  `CONFIG_DEBUG_INFO_BTF=y`. Network waits include TCP and UDP receives;
  IPv6 UDP waits need `udpv6_recvmsg` in vmlinux BTF, and are skipped with a
  warning when IPv6 is available but built as a module (its function is only
  in module BTF).
- `--io` uses fdinfo `ino:` values (kernel 5.14+) for unique-inode counts;
  inode identity is `(mnt_id, ino)` when fdinfo provides `mnt_id`, avoiding
  collisions between inode numbers on different filesystems.
- `--syscalls`/`--cgroup` additionally require `CONFIG_BPF_LSM=y`, kernel
  BTF, and "bpf" in the kernel's active LSM list (`/sys/kernel/security/lsm`,
  usually set via the `lsm=` boot parameter). Without it the kernel never
  runs the blocking programs, so panhandle refuses to start (with a separate
  error if the list can't be read).
