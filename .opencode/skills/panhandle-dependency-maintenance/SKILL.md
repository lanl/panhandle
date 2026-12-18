---
name: Panhandle Dependency Maintenance
description: Update and validate Panhandle Cargo and npm dependencies, RustSec and cargo-deny checks, and the generated SPDX SBOM
---

# Panhandle Dependency Maintenance

Use this skill for dependency manifests, lockfiles, Dependabot configuration,
security audits, and `panhandle-sbom.spdx`. All paths are repository-relative.
Work incrementally and review every manifest and lockfile change.

## Update workflow

1. Start with a clean understanding of the current diff. Do not overwrite
   unrelated user changes to manifests or lockfiles.
2. Review `panhandle/Cargo.toml`, crate manifests, root `package.json`,
   `package-lock.json`, `.opencode/package.json`, `.github/dependabot.yml`,
   and relevant CI workflow setup.
3. Prefer compatible updates. Treat major upgrades as separate, reviewed work
   rather than incidental churn.
4. For Cargo updates, work from `panhandle/` with the project toolchain. Use
   targeted updates when possible and finish with a locked build and test.
5. For npm updates, use the root lockfile and inspect `npm audit`. Do not run
   `npm audit fix --force`; evaluate major and transitive changes explicitly.
6. Keep the local OpenCode tooling dependency-free unless a real requirement
   justifies a new package. If dependencies are added, audit and test them too.
7. Update `.github/dependabot.yml` when a package ecosystem is added or its
   manifest location changes.

Do not run `scripts/update` as a routine dependency-only step: it also
self-updates Rust, downloads a pinned `bpf-linker` into the user's home, may
install system packages with a package manager, removes build output, and
updates every Cargo dependency. Ask first and prefer the narrower commands
below.

## Validate

From `panhandle/`:

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo +nightly clippy --locked -p panhandle-ebpf --target bpfel-unknown-none -Z build-std=core --release -- -D warnings
cargo test --locked
cargo build --locked --config ../.runner-config.toml --release
cargo deny check
cargo audit --format terminal
```

From the repository root:

```bash
npm audit
npx jsonlint "opencode.json" ".opencode/package.json" -q
```

Run the eBPF Clippy command when eBPF dependencies, shared types, toolchains,
or build behavior may be affected. Report audit findings that have no fixed
upgrade; do not hide them with `|| true` in a maintenance report.

## SBOM

After the final Cargo dependency graph is known, regenerate the SPDX document
from `panhandle/`:

```bash
cargo sbom > ../panhandle-sbom.spdx
```

Review the generated diff to confirm package versions match the lockfile and
that the document contains public package metadata only. Run a locked build
after SBOM generation to ensure the checked-in dependency graph is the one that
was validated.

## Completion report

Summarize:

- direct dependency changes and why they were made;
- noteworthy transitive or lockfile changes;
- audit and `cargo deny` results, including unfixed advisories;
- tests and builds run;
- whether the SBOM changed and whether it matches `panhandle/Cargo.lock`.
