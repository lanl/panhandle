# Panhandle - Agent Configuration

This file defines the AI agent configurations for the Panhandle project.

## Project Overview

Panhandle is an eBPF-based user activity monitoring tool for HPC
environments. It monitors execve syscalls and shell activity (bash/zsh)
using the Aya Rust library for eBPF.

## Agent Roles

OpenCode V2 discovers these project agents from `.opencode/agents/`:

- `panhandle-dev` - Rust userspace and Aya eBPF implementation and validation
- `panhandle-reviewer` - read-only correctness, security, regression, and test
  review
- `panhandle-maintainer` - documentation, dependency, SBOM, OpenCode, and
  release maintenance

No agent requires a specific provider, model, username, or machine-local path.

## Project Skills

OpenCode V2 automatically discovers skills from `.opencode/skills/`:

- `panhandle-build-test` - locked formatting, Clippy, build, and test workflow
- `panhandle-ebpf-change` - eBPF verifier, ABI, and kernel-compatibility
  guidance
- `panhandle-docs-maintenance` - README, config-example, changelog, and man-page
  synchronization
- `panhandle-dependency-maintenance` - Cargo/npm updates, security checks, and
  SBOM generation
- `panhandle-release-verification` - version, changelog, man-page, and release
  readiness checks

The local plugin in `.opencode/plugins/panhandle.ts` registers read-only tools
to classify changed files and produce a fixed validation plan. It has no npm
runtime dependencies and does not accept arbitrary shell commands.

## OpenCode Commands

Project commands are available from `.opencode/commands/`:

- `/panhandle-validate` - validate the current change scope
- `/panhandle-review` - run a read-only review
- `/panhandle-docs` - synchronize documentation and the man page
- `/panhandle-deps` - review or update dependencies and the SBOM
- `/panhandle-release-check` - assess release readiness without publishing

## Workflow Commands

### Development

```bash
# Run linting
./scripts/lint

# Update dependencies
./scripts/update

# Build
cd panhandle && cargo build --release

# Test
cd panhandle && cargo test

# Security check
cd panhandle && cargo deny check

# Verify every CLI/config option against a real kernel (requires sudo; not part of
# CI - see the script's own header). Run before a release, not on every change.
./scripts/verify-functionality
```

### Code Quality

- All Rust code must pass `cargo clippy -- -D warnings`
- Code must be formatted with `cargo fmt`
- No `unsafe` code without explicit justification
- All dependencies must pass `cargo deny check`

### Git Practices

- Commit messages follow conventional commits
- All changes must pass CI checks
- No Cargo.lock in gitignore for binaries (already handled)

## Environment

- **Rust**: 2024 edition, stable (userspace) + nightly with rust-src (eBPF crate)
- **eBPF**: Aya 0.16+, kernel 5.8+ (RingBuf, always loaded); some features need
  more - see panhandle/README.md's Limitations section (5.7+ for --syscalls
  execve, 5.10+ for open blocking, 6.0+ for --cgroup, 5.17+ for --socket, 5.5+ for --bound;
  --socket, --bound and --syscalls need CONFIG_DEBUG_INFO_BTF)
- **Build**: cargo (the eBPF crate is built by aya-build from build.rs)
- **Testing**: cargo test, integration tests in `panhandle/tests/`; live CLI/config
  regression suite (needs root + real eBPF, not run by `cargo test` or CI) via
  `./scripts/verify-functionality`

## References

- [Aya GitHub](https://github.com/aya-rs/aya) - eBPF library
- [Panhandle Repo](https://github.com/lanl/panhandle) - Project repository
