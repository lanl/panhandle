# panhandle

## Description

A project to provide user activity monitoring for High Performance Computing
systems and clusters. The goal is to provide effective user activity
monitoring with minimal performance impact on the host running this service.

## Tools

This project uses [eBPF](https://ebpf.io/) to monitor events on a Linux host,
format and output those events as desired by the user. The output includes
options for http, syslog and file output as well as standard console output.
All outputs support text and JSON formatting.

This project is written in [Rust](https://www.rust-lang.org/) and uses the
[Aya](https://aya-rs.dev/) library (v0.16) to reduce dependencies and maximize
the ability of this program to run on a variety of systems.

## Components

The RPMs in the build artifacts provide:

1. The panhandle binary `/usr/sbin/panhandle`
2. The configuration file: `/opt/panhandle/panhandle.yaml`
3. The default systemd service to run panhandle:
   `/usr/lib/systemd/system/panhandle.service`
4. The man page at `/usr/share/man/man1/panhandle.1`
5. Logrotate configuration file: `/etc/logrotate.d/panhandle`

## Configuration & Implementation

1. Install the appropriate RPM for your Linux version.
2. If log monitoring by a SIEM or Splunk server is desired, please add the
   logfile `/var/log/panhandle/panhandle.log` to your monitored rsyslog file
   inputs.
3. Enable and start the panhandle systemd service with:
   `systemctl enable --now panhandle` or your configuration manager of choice.
4. See `man panhandle` for every option. A few need care:
   - Process blocking (`--syscalls`) needs `bpf` in the kernel's active LSM
     list (`/sys/kernel/security/lsm`); panhandle refuses to start it otherwise.
   - An allow list (`--comm-allow`) blocks every program not on it, so it must be
     scoped to a cgroup below the root with `--cgroup`, or confirmed with
     `--allow-system-wide`.
   - Blocking matches process names, not identities; treat it as a guard rail,
     not a security boundary.
   - `--block-paths` matches the path of the file actually opened. Panhandle
     resolves symlinks, relative paths, and `.`/`..` at startup even when the
     final file does not exist yet, so a later file created at that resolved
     path is blocked too. Relative entries use panhandle's startup directory.
   - `--io` identifies files by fdinfo mount ID and inode number, since inode
     numbers are only unique within a filesystem.
   - HTTP output does not follow redirects; connection/request failures,
     timeouts, 5xx, HTTP 408, and HTTP 429 responses are retried twice.
   - Log timestamps are UTC.

## Development Environment Setup

### Rust Toolchain (Required)

```bash
# Install Rust toolchains
rustup toolchain install stable
rustup toolchain install nightly --component rust-src

# Install bpf-linker for eBPF compilation (using pre-built binary)
# Option 1: cargo-binstall (recommended)
cargo install cargo-binstall
cargo binstall bpf-linker

# Option 2: Manual download from GitHub releases (if cargo-binstall unavailable)
# curl -sSL https://github.com/aya-rs/bpf-linker/releases/download/v0.13.0/bpf-linker-x86_64-unknown-linux-musl.tar.zst | zstd -d | tar x
# mv bpf-linker ~/.cargo/bin/

# Install cargo-tarpaulin for code coverage
cargo install cargo-tarpaulin

# For cross-compiling (optional)
rustup target add x86_64-unknown-linux-musl

# Or run the automated install script:
./scripts/rust_install.sh
```

### Node.js Tooling (Required for Linting)

```bash
# Install Node.js dependencies for markdown, YAML, JSON linting
npm install

# This installs:
# - markdownlint-cli (markdown linting)
# - jsonlint (JSON linting)
# yamllint is installed via pip: pip3 install --user yamllint
```

### Development Scripts

```bash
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

# Build the project
cd panhandle && cargo build --release

# Run tests
cd panhandle && cargo test

# Run tests with code coverage
cd panhandle && cargo tarpaulin --all-features --workspace --exclude panhandle-ebpf --out Html --output-dir coverage

# Security audit
cd panhandle && cargo deny check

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

## Releasability

`O5058 panhandle has been acknowledged by the NNSA for open-source release.`
