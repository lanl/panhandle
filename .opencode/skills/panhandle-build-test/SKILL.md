---
name: Panhandle Build and Test
description: Build, format, lint, and test Panhandle Rust userspace and eBPF changes with the repository's locked toolchain expectations
---

# Panhandle Build and Test

Use this skill for Rust formatting, compilation, Clippy, and tests. All paths
below are repository-relative; run commands from the stated working directory.
Do not install toolchains or system packages without user approval.

## Prerequisites

Read `panhandle/README.md` for the current toolchain setup. The important
requirements are stable Rust, nightly Rust with `rust-src`, `bpf-linker`, and
the native build dependencies used by CI.

The eBPF crate is built by `aya-build` for `bpfel-unknown-none`; a successful
stable workspace build alone is not sufficient validation for eBPF changes.

## Validation workflow

Use `panhandle_change_scope` and `panhandle_validation_plan` when available,
then select the smallest plan that covers every changed area.

For userspace changes, run from `panhandle/`:

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked
cargo build --locked --config ../.runner-config.toml --release
```

For eBPF or shared userspace/eBPF ABI changes, run all userspace checks plus:

```bash
cargo +nightly clippy --locked -p panhandle-ebpf --target bpfel-unknown-none -Z build-std=core --release -- -D warnings
```

Use `cargo fmt --all` only when formatting fixes are wanted. The `--check` form
is the non-mutating validation.

## Live verification

`scripts/verify-functionality` is a separate live-kernel regression suite. It
requires a suitable Linux host, real eBPF support, and targeted sudo access. It
is not covered by `cargo test` and is not expected to run on hosted CI.

Never run it without explicit user approval. If it is not run, state that
compilation and unit/integration tests do not prove kernel-loader or verifier
behavior.

## Failure handling

- Fix the first concrete compiler or lint error, then rerun the same command.
- Do not suppress warnings globally to make a check pass.
- Distinguish pre-existing failures from failures caused by the change by
  checking the baseline or a focused diff.
- Report skipped checks and the reason, rather than treating them as passed.
